#ifndef IMMUTABILITY_EXTENSION_TABLE_MANAGER_H
#define IMMUTABILITY_EXTENSION_TABLE_MANAGER_H

#include "postgres.h"

void new_oid_table_add(const Oid *tables_oid, int count_oid);
size_t verify_table_registry();

#endif
