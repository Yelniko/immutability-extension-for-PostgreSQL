#ifndef IMMUTABILITY_EXTENSION_SQL_STRUCT_H
#define IMMUTABILITY_EXTENSION_SQL_STRUCT_H

#include "postgres.h"
#include "common/sha2.h"

typedef struct
{
    int64 id;
    uint8_t oid_table_hash[PG_SHA256_DIGEST_LENGTH];
    uint8_t hash[PG_SHA256_DIGEST_LENGTH];
} SqlTableRecord;

#endif
