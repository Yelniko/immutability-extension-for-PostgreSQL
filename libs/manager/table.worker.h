#ifndef IMMUTABILITY_EXTENSION_TABLE_WORKER_H
#define IMMUTABILITY_EXTENSION_TABLE_WORKER_H

#include "postgres.h"
#include "postmaster/bgworker.h"
#include <file/file.struct.h>
#include "access/htup.h"
#include "access/tupdesc.h"

void start_table_recording(Oid table_oid);
PGDLLEXPORT void immutability_table_writer_main(Datum argument);
BackgroundWorkerHandle *start_table_finalization(Oid table_oid);
PGDLLEXPORT void immutability_table_finalizer_main(Datum argument);
void record_table_insert(const char *table_name, TupleDesc desc, HeapTuple tuple);
void install_table_insert_trigger(Oid table_oid);
PGDLLEXPORT void immutability_table_insert_main(Datum argument);
void record_table_row_buffer(Oid table_oid, const SerializedRowBuffer *row);

#endif
