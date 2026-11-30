#ifndef IMMUTABILITY_EXTENSION_COMMON_TYPES_H
#define IMMUTABILITY_EXTENSION_COMMON_TYPES_H

#include "postgres.h"
#include "common/sha2.h"

typedef struct
{
    uint64 current_size;
    uint32 segment_id;
    char path_segment[MAXPGPATH];
    char path_tree[MAXPGPATH];
    char path_dir[MAXPGPATH];
} info_segment;

typedef struct
{
    info_segment *sw;
    FILE *row;
    FILE *hash;
}SegmentWriter;

#pragma pack(push, 1)
typedef struct
{
    uint8_t oid[PG_SHA256_DIGEST_LENGTH];
    uint8_t hash[PG_SHA256_DIGEST_LENGTH];
} type_list_table;
#pragma pack(pop)

typedef struct
{
    Oid oid_table;
    char hash_oid_table[PG_SHA256_DIGEST_LENGTH * 2 + 1];
} thread_type_table;

typedef struct
{
    uint8 root[32];
    uint32 levels;
} merkle_root;

typedef struct {
    uint8 *data;
    uint32 count;
} HashArray;

#endif
