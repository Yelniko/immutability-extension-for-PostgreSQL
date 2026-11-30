#ifndef IMEX_TABLE_VERIFIER_H
#define IMEX_TABLE_VERIFIER_H

#include "postgres.h"

void register_table_verifier();
PGDLLEXPORT void immutability_table_registry_audit_main(Datum argument);
PGDLLEXPORT void immutability_table_verifier_main(Datum argument);

#endif
