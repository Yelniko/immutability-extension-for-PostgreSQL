#ifndef IMEX_TABLE_AUDIT_H
#define IMEX_TABLE_AUDIT_H

#include "postgres.h"
#include "nodes/pg_list.h"

typedef enum
{
    IMEX_AUDIT_DATA = 0,
    IMEX_AUDIT_CLOSED,
    IMEX_AUDIT_SPARSE,
    IMEX_AUDIT_ANCHOR
} ImexAuditKind;

typedef struct
{
    uint32 values[624];
    unsigned index;
} ImexMt19937;

void imex_mt_seed(ImexMt19937 *state, uint32 seed);
uint32 imex_mt_next(ImexMt19937 *state);
uint64 imex_mt_bounded(ImexMt19937 *state, uint64 bound);

void register_table_auditor();
bool imex_audit_enabled();
void imex_note_table_request(Oid table_oid);
void imex_set_audit_dispatcher();
void imex_dispatch_table_audits(bool cpu_known, double cpu_percent);
void imex_ensure_table_audit_state(Oid table_oid);
void imex_lock_recovery_audits(List *tables);
bool imex_verify_table_data(Oid table_oid, uint64 *checked);
Oid imex_archival_root(Oid table_oid);
PGDLLEXPORT void immutability_table_audit_main(Datum argument);

#endif
