#ifndef IMMUTABILITY_EXTENSION_SQL_MANAGER_H
#define IMMUTABILITY_EXTENSION_SQL_MANAGER_H

#include "sql.struct.h"
#include <file/file.struct.h>

void sql_table_insert(const uint8_t oid_table_hash[PG_SHA256_DIGEST_LENGTH],
                      const uint8_t hash[PG_SHA256_DIGEST_LENGTH]);
bool sql_table_get_last(SqlTableRecord *record);
bool sql_table_exists(const uint8_t oid_table_hash[PG_SHA256_DIGEST_LENGTH]);
void sql_table_sync(const TableChainRecord *records, size_t count);
void sql_table_verify(const TableChainRecord *records, size_t count);

#endif
