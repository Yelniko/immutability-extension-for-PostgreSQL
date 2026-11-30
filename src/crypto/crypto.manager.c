#include "postgres.h"
#include "common/cryptohash.h"
#include "common/sha2.h"
#include "utils/memutils.h"

#include <stdlib.h>
#include <sys/file.h>
#include <unistd.h>
#include <openssl/crypto.h>

#include <crypto/crypto.manager.h>
#include <file/files.manager.h>
#include <timestamp/timestamp.h>

#define BUFFER_SIZE 8192

void hash256_to_hex(const uint8_t hash[PG_SHA256_DIGEST_LENGTH],
                    char hex[PG_SHA256_DIGEST_LENGTH * 2 + 1])
{
    if (!hash || !hex)
        ereport(ERROR, (errcode(ERRCODE_NULL_VALUE_NOT_ALLOWED), errmsg("Hash and hex output must not be null")));

    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < PG_SHA256_DIGEST_LENGTH; i++)
    {
        hex[i * 2] = digits[hash[i] >> 4];
        hex[i * 2 + 1] = digits[hash[i] & 0x0f];
    }
    hex[PG_SHA256_DIGEST_LENGTH * 2] = '\0';
}

bool hash256(uint8_t *hash, const HashElement *element, size_t count)
{
    if (!hash || (!element && count != 0))
        return false;

    pg_cryptohash_ctx *ctx = pg_cryptohash_create(PG_SHA256);
    if (!ctx)
        return false;

    bool success = pg_cryptohash_init(ctx) == 0;
    for (size_t i = 0; success && i < count; i++)
    {
        if (!element[i].data && element[i].size != 0)
            success = false;
        else if (element[i].size != 0)
            success = pg_cryptohash_update(ctx, element[i].data, element[i].size) == 0;
    }
    if (success)
        success = pg_cryptohash_final(ctx, hash, PG_SHA256_DIGEST_LENGTH) == 0;

    pg_cryptohash_free(ctx);
    return success;
}

bool hash256_file(uint8_t *hash, FILE *file)
{
    if (!hash || !file)
        return false;

    pg_cryptohash_ctx *ctx = pg_cryptohash_create(PG_SHA256);
    if (!ctx)
        return false;

    uint8_t buffer[BUFFER_SIZE];
    size_t size;
    bool success = pg_cryptohash_init(ctx) == 0;
    while (success && (size = fread(buffer, 1, sizeof(buffer), file)) > 0)
        success = pg_cryptohash_update(ctx, buffer, size) == 0;

    if (success)
        success = !ferror(file) && pg_cryptohash_final(ctx, hash, PG_SHA256_DIGEST_LENGTH) == 0;

    pg_cryptohash_free(ctx);
    return success;
}

bool build_merkle_tree256(const uint8_t *leaf_hashes, size_t leaf_count, MerkleTree *tree)
{
    if (!leaf_hashes || !tree || leaf_count == 0 || (leaf_count & (leaf_count - 1)) != 0)
        return false;

    const size_t max_nodes = MaxAllocSize / PG_SHA256_DIGEST_LENGTH;
    if (leaf_count > (max_nodes + 1) / 2)
        return false;

    MerkleTree result = {0};
    result.leaf_count = leaf_count;
    result.node_count = leaf_count + (leaf_count - 1);
    result.nodes = palloc(result.node_count * PG_SHA256_DIGEST_LENGTH);
    for (size_t width = leaf_count; width > 1; width >>= 1)
        result.depth++;

    size_t first_leaf = leaf_count - 1;
    memcpy(result.nodes + first_leaf * PG_SHA256_DIGEST_LENGTH,
           leaf_hashes, leaf_count * PG_SHA256_DIGEST_LENGTH);

    for (size_t parent = first_leaf; parent != 0;)
    {
        parent--;
        size_t left = parent * 2 + 1;
        size_t right = left + 1;
        HashElement children[] = {
            {result.nodes + left * PG_SHA256_DIGEST_LENGTH, PG_SHA256_DIGEST_LENGTH},
            {result.nodes + right * PG_SHA256_DIGEST_LENGTH, PG_SHA256_DIGEST_LENGTH}
        };
        if (!hash256(result.nodes + parent * PG_SHA256_DIGEST_LENGTH, children, lengthof(children)))
        {
            pfree(result.nodes);
            return false;
        }
    }

    memcpy(result.root, result.nodes, sizeof(result.root));
    *tree = result;
    return true;
}

bool init_sparse_merkle_tree256(SparseMerkleTree *tree)
{
    if (!tree)
        return false;
    SparseMerkleTree result = {0};
    for (size_t height = 1; height <= SPARSE_MERKLE_DEPTH; height++)
    {
        HashElement children[] = {
            {result.defaults[height - 1], PG_SHA256_DIGEST_LENGTH},
            {result.defaults[height - 1], PG_SHA256_DIGEST_LENGTH}
        };
        if (!hash256(result.defaults[height], children, lengthof(children)))
            return false;
    }
    memcpy(result.root, result.defaults[SPARSE_MERKLE_DEPTH], sizeof(result.root));
    *tree = result;
    return true;
}

static bool sparse_subtree(SparseMerkleTree *tree, const uint8_t *keys,
                           size_t begin, size_t end, unsigned depth, uint8_t *out)
{
    if (begin == end)
    {
        memcpy(out, tree->defaults[SPARSE_MERKLE_DEPTH - depth], PG_SHA256_DIGEST_LENGTH);
        return true;
    }

    SparseMerkleNode *node = &tree->nodes[tree->node_count++];
    node->depth = (uint16_t)depth;
    const uint8_t *key = keys + begin * PG_SHA256_DIGEST_LENGTH;
    memcpy(node->prefix, key, sizeof(node->prefix));
    size_t whole_bytes = depth / 8;
    unsigned remaining_bits = depth % 8;
    if (remaining_bits != 0)
    {
        node->prefix[whole_bytes] &= (uint8_t)(0xffU << (8 - remaining_bits));
        whole_bytes++;
    }
    memset(node->prefix + whole_bytes, 0, sizeof(node->prefix) - whole_bytes);

    if (depth == SPARSE_MERKLE_DEPTH)
    {
        if (end - begin != 1)
            return false;
        memcpy(node->hash, key, sizeof(node->hash));
    }
    else
    {
        size_t split = begin;
        uint8_t mask = (uint8_t)(0x80U >> (depth % 8));
        while (split < end && !(keys[split * PG_SHA256_DIGEST_LENGTH + depth / 8] & mask))
            split++;
        uint8_t left[PG_SHA256_DIGEST_LENGTH];
        uint8_t right[PG_SHA256_DIGEST_LENGTH];
        if (!sparse_subtree(tree, keys, begin, split, depth + 1, left) ||
            !sparse_subtree(tree, keys, split, end, depth + 1, right))
            return false;
        HashElement children[] = {{left, sizeof(left)}, {right, sizeof(right)}};
        if (!hash256(node->hash, children, lengthof(children)))
            return false;
    }
    memcpy(out, node->hash, PG_SHA256_DIGEST_LENGTH);
    return true;
}

bool build_sparse_merkle_tree256(const uint8_t *leaf_hashes, size_t leaf_count, SparseMerkleTree *tree)
{
    if (!tree || (!leaf_hashes && leaf_count != 0))
        return false;
    const size_t max_nodes = MaxAllocSize / sizeof(SparseMerkleNode);
    if (leaf_count > (max_nodes - 1) / SPARSE_MERKLE_DEPTH)
        return false;
    const uint8_t zero[PG_SHA256_DIGEST_LENGTH] = {0};
    for (size_t i = 0; i < leaf_count; i++)
    {
        const uint8_t *key = leaf_hashes + i * PG_SHA256_DIGEST_LENGTH;
        if (memcmp(key, zero, sizeof(zero)) == 0 ||
            (i != 0 && memcmp(key - PG_SHA256_DIGEST_LENGTH, key, PG_SHA256_DIGEST_LENGTH) >= 0))
            return false;
    }
    SparseMerkleTree result;
    if (!init_sparse_merkle_tree256(&result))
        return false;
    result.leaf_count = leaf_count;
    if (leaf_count != 0)
        result.nodes = palloc((1 + leaf_count * SPARSE_MERKLE_DEPTH) * sizeof(*result.nodes));
    if (!sparse_subtree(&result, leaf_hashes, 0, leaf_count, 0, result.root))
    {
        if (result.nodes)
            pfree(result.nodes);
        return false;
    }
    *tree = result;
    return true;
}

void anchor_merkle_root256(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH],
                           const uint8_t ordinary_root[PG_SHA256_DIGEST_LENGTH],
                           const char *ca_file, uint8_t *updated_root)
{
    if (!table_hash || !ordinary_root)
        ereport(ERROR, (errcode(ERRCODE_NULL_VALUE_NOT_ALLOWED), errmsg("Table hash and Merkle root must be provided")));
    uint8_t imprint[PG_SHA256_DIGEST_LENGTH];
    memcpy(imprint, ordinary_root, sizeof(imprint));
    TsaBuffer *response = palloc0(sizeof(*response));
    PG_TRY();
    {
        *response = requestRFC3161(imprint);
        if (!verifyRFC3161(response, imprint, ca_file))
            elog(ERROR, "Cannot obtain a trusted timestamp for the Merkle root");
        append_table_sparse_root(table_hash, ordinary_root, response, updated_root);
    }
    PG_CATCH();
    {
        free(response->data);
        pfree(response);
        PG_RE_THROW();
    }
    PG_END_TRY();
    free(response->data);
    pfree(response);
}

bool verify_chain_link(const HashChainLink *link,
                       const uint8_t previous_hash[PG_SHA256_DIGEST_LENGTH],
                       const char *ca_file)
{
    if (!link || !link->hash || !link->timestamp ||
        (!link->payload.data && link->payload.size != 0))
        return false;

    const uint8_t zero_hash[PG_SHA256_DIGEST_LENGTH] = {0};
    const uint8_t *previous = previous_hash ? previous_hash : zero_hash;
    uint8_t imprint[PG_SHA256_DIGEST_LENGTH];
    HashElement imprint_elements[] = {
        {previous, PG_SHA256_DIGEST_LENGTH},
        link->payload
    };
    if (!hash256(imprint, imprint_elements, lengthof(imprint_elements)))
        return false;

    if (!verifyRFC3161(link->timestamp, imprint, ca_file))
        return false;

    uint8_t signature_hash[PG_SHA256_DIGEST_LENGTH];
    if (!tsa_extract_hash(link->timestamp, signature_hash))
        return false;

    uint8_t calculated_hash[PG_SHA256_DIGEST_LENGTH];
    HashElement link_elements[] = {
        {previous, PG_SHA256_DIGEST_LENGTH},
        link->payload,
        {signature_hash, sizeof(signature_hash)}
    };
    if (!hash256(calculated_hash, link_elements, lengthof(link_elements)))
        return false;

    return CRYPTO_memcmp(calculated_hash, link->hash, sizeof(calculated_hash)) == 0;
}

bool verify_chain(const HashChainLink *links, size_t count,
                  const uint8_t initial_hash[PG_SHA256_DIGEST_LENGTH],
                  const uint8_t expected_last_hash[PG_SHA256_DIGEST_LENGTH],
                  const char *ca_file, size_t *invalid_index)
{
    if (invalid_index)
        *invalid_index = SIZE_MAX;
    if (!links || count == 0 || count > SIZE_MAX / sizeof(*links))
        return false;

    const uint8_t zero_hash[PG_SHA256_DIGEST_LENGTH] = {0};
    const uint8_t *previous = initial_hash ? initial_hash : zero_hash;

    for (size_t i = 0; i < count; i++)
    {
        if (!verify_chain_link(&links[i], previous, ca_file))
        {
            if (invalid_index)
                *invalid_index = i;
            return false;
        }
        previous = links[i].hash;
    }

    if (expected_last_hash &&
        CRYPTO_memcmp(previous, expected_last_hash, PG_SHA256_DIGEST_LENGTH) != 0)
    {
        if (invalid_index)
            *invalid_index = count - 1;
        return false;
    }

    return true;
}

void init_data()
{
    init_file_system();

    FILE *file_table = open_file(NAME_DIR_TABLE_LIST "/" NAME_FILE_LIST_TABLE, "r+b");
    if (!file_table)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open table list file: %m")));

    FILE *file_timestamp = nullptr;
    TsaBuffer response = {0};
    const char *error = nullptr;
    TableChainRecord initial = {0};
    const size_t record_size = sizeof(initial.oid_table_hash) + sizeof(initial.hash) + sizeof(initial.timestamp_offset);

    if (flock(fileno(file_table), LOCK_EX) != 0)
    {
        error = "Cannot lock table list file";
        goto cleanup;
    }
    file_timestamp = open_file(NAME_DIR_TABLE_LIST "/" NAME_FILE_LIST_TIMESTAMP, "r+b");
    if (!file_timestamp)
    {
        error = "Cannot open initial timestamp file";
        goto cleanup;
    }
    if (fseeko(file_table, 0, SEEK_END) != 0 || fseeko(file_timestamp, 0, SEEK_END) != 0)
    {
        error = "Cannot seek initialization files";
        goto cleanup;
    }

    off_t table_size = ftello(file_table);
    off_t timestamp_size = ftello(file_timestamp);
    if (table_size < 0 || timestamp_size < 0)
    {
        error = "Cannot read initialization file sizes";
        goto cleanup;
    }
    if (table_size != 0 || timestamp_size != 0)
    {
        if (table_size < (off_t)record_size || table_size % (off_t)record_size != 0 || timestamp_size == 0)
            error = "Initialization files are incomplete; existing data has been preserved";
        goto cleanup;
    }

    if (!hash256(initial.hash, nullptr, 0))
    {
        error = "Cannot calculate the empty table list hash";
        goto cleanup;
    }
    response = requestRFC3161(initial.hash);
    uint8_t signature_hash[PG_SHA256_DIGEST_LENGTH];
    if (!tsa_extract_hash(&response, signature_hash))
    {
        error = "Cannot parse the empty table list timestamp";
        goto cleanup;
    }

    if (fwrite(response.data, 1, response.size, file_timestamp) != response.size ||
        fflush(file_timestamp) != 0 || fsync(fileno(file_timestamp)) != 0)
    {
        error = "Cannot write the empty table list timestamp";
        goto cleanup;
    }
    if (fwrite(initial.oid_table_hash, 1, sizeof(initial.oid_table_hash), file_table) != sizeof(initial.oid_table_hash) ||
        fwrite(initial.hash, 1, sizeof(initial.hash), file_table) != sizeof(initial.hash) ||
        fwrite(&initial.timestamp_offset, 1, sizeof(initial.timestamp_offset), file_table) != sizeof(initial.timestamp_offset) ||
        fflush(file_table) != 0 || fsync(fileno(file_table)) != 0)
        error = "Cannot write the initial table list state";

    cleanup:

    free(response.data);
    if (file_timestamp && fclose(file_timestamp) != 0 && !error)
        error = "Cannot close the initial timestamp file";
    if (fclose(file_table) != 0 && !error)
        error = "Cannot close the table list file";
    if (error)
        ereport(ERROR, (errcode(ERRCODE_IO_ERROR), errmsg("%s", error)));
}
