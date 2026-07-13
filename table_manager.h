#ifndef CURSES_TABLE_MANAGER_H
#define CURSES_TABLE_MANAGER_H
#include "common_types.h"
#include "postgres.h"
#include "table_manager.h"
#include "utils/rel.h"
#include "utils/lsyscache.h"

#define HASH_SIZE 32

void row_insert(char *hash_oid_table, SegmentWriter *sw, TupleDesc desc, HeapTuple tuple, Datum *values, bool *nulls);
void hash_to_hex(const unsigned char *hash, char *out);
merkle_root build_merkle_tree(const char *hash_dir);
bool check_table(const unsigned char *table_name);
void hash_table(unsigned char *hash, Oid table_oid);
void create_stat_table(const char *path);
bool check_hash(const unsigned char *old_hash, const unsigned char *new_hash);
void oid_table_add(const Oid table_oid[], int count_oid);

#endif
