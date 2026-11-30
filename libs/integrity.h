#ifndef IMEX_INTEGRITY_H
#define IMEX_INTEGRITY_H

#include "postgres.h"
#include "utils/memutils.h"

#define IMEX_ERR_POSTGRES_CORRUPTED MAKE_SQLSTATE('I','X','0','0','1')
#define IMEX_ERR_ARCHIVE_CORRUPTED MAKE_SQLSTATE('I','X','0','0','2')

void imex_register_integrity_guard();
bool imex_integrity_failed();
void imex_mark_integrity_failed();
bool imex_is_integrity_error(int code);
bool imex_classify_integrity_error(ErrorData *error);
void imex_mark_integrity_error(int code);
int imex_integrity_error_code();
uint64 imex_integrity_checkpoint();
bool imex_recovery_clear_quarantine(uint64 checkpoint);
pg_noreturn void imex_rethrow_integrity_error(MemoryContext context);
void imex_internal_access_begin();
void imex_internal_access_end();
bool imex_internal_access_active();
bool imex_recovery_claim();
void imex_recovery_freeze();
void imex_recovery_release();
bool imex_recovery_active();
bool imex_recovery_blocks_writes();
char *imex_recovery_hint(Oid table_oid);

#endif
