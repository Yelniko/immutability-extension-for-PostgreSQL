#ifndef IMMUTABILITY_EXTENSION_CRYPTO_STRUCT_H
#define IMMUTABILITY_EXTENSION_CRYPTO_STRUCT_H

#include <stddef.h>
#include <stdint.h>
#include "common/sha2.h"

#include <timestamp/timestamp.struct.h>

typedef struct
{
    const void *data;
    size_t size;
} HashElement;

typedef struct
{
    uint8_t *nodes;
    size_t node_count;
    size_t leaf_count;
    uint32_t depth;
    uint8_t root[PG_SHA256_DIGEST_LENGTH];
} MerkleTree;

#define SPARSE_MERKLE_DEPTH 256U

typedef struct
{
    uint16_t depth;
    uint8_t prefix[PG_SHA256_DIGEST_LENGTH];
    uint8_t hash[PG_SHA256_DIGEST_LENGTH];
} SparseMerkleNode;

typedef struct
{
    uint8_t defaults[SPARSE_MERKLE_DEPTH + 1][PG_SHA256_DIGEST_LENGTH];
    uint8_t root[PG_SHA256_DIGEST_LENGTH];
    SparseMerkleNode *nodes;
    size_t node_count;
    size_t leaf_count;
} SparseMerkleTree;

typedef struct
{
    HashElement payload;
    const uint8_t *hash;
    const TsaBuffer *timestamp;
} HashChainLink;

#endif
