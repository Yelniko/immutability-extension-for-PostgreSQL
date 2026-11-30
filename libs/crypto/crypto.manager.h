#ifndef IMMUTABILITY_EXTENSION_CRYPTO_H
#define IMMUTABILITY_EXTENSION_CRYPTO_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include "common/sha2.h"

#include <crypto/crypto.struct.h>

bool hash256(uint8_t *hash, const HashElement *element, size_t count);
bool hash256_file(uint8_t *hash,  FILE *file);
void hash256_to_hex(const uint8_t hash[PG_SHA256_DIGEST_LENGTH],char hex[PG_SHA256_DIGEST_LENGTH * 2 + 1]);
bool build_merkle_tree256(const uint8_t *leaf_hashes, size_t leaf_count, MerkleTree *tree);
bool init_sparse_merkle_tree256(SparseMerkleTree *tree);
bool build_sparse_merkle_tree256(const uint8_t *leaf_hashes, size_t leaf_count, SparseMerkleTree *tree);
void anchor_merkle_root256(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH],
    const uint8_t ordinary_root[PG_SHA256_DIGEST_LENGTH], const char *ca_file, uint8_t *updated_root);
bool verify_chain_link(const HashChainLink *link, const uint8_t previous_hash[PG_SHA256_DIGEST_LENGTH],
    const char *ca_file);
bool verify_chain(const HashChainLink *links, size_t count, const uint8_t initial_hash[PG_SHA256_DIGEST_LENGTH],
    const uint8_t expected_last_hash[PG_SHA256_DIGEST_LENGTH], const char *ca_file, size_t *invalid_index);
void init_data();

#endif
