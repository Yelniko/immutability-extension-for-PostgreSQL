#ifndef IMMUTABILITY_EXTENSION_FILES_MANAGER_H
#define IMMUTABILITY_EXTENSION_FILES_MANAGER_H

#include "postgres.h"
#include <stdio.h>
#include "access/htup.h"
#include "access/tupdesc.h"
#include "nodes/pg_list.h"

#include "file.const.h"
#include "file.struct.h"
#include <timestamp/timestamp.struct.h>

void get_path_table_hash(char *path_file);
void get_path_table_time_spend(char *path_table);
FILE *open_file(const char *path, const char *mode);
void init_file_system();
void init_table_file_system(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH]);

SerializedRowBuffer serialize_table_row(TupleDesc desc, HeapTuple tuple);
HeapTuple deserialize_table_row(TupleDesc desc, const SerializedRowBuffer *row);
bool table_segment_is_full(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH]);
TableRecordWriteResult append_table_record(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH],
    const SerializedRowBuffer *row);
uint64 close_table_segment(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH]);
void finalize_table_segments(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH], const char *ca_file);
bool table_segment_is_finalized(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH], uint64 segment_id);
bool read_table_copy_progress(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH], TableCopyProgress *progress);
void write_table_copy_progress(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH],
    TableCopyStatus status, uint64 rows_written);
void save_table_insert_tuple(const uint8_t *table_hash, const TableInsertJob *job, HeapTuple tuple);
HeapTuple load_table_insert_tuple(const uint8_t *table_hash, const TableInsertJob *job);
void remove_table_insert_tuple(const uint8_t *table_hash, const TableInsertJob *job);
void write_table_snapshot_boundary(const uint8_t *table_hash, const char *snapshot);
char *read_table_snapshot_boundary(const uint8_t *table_hash);
void append_table_sparse_root(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH],
    const uint8_t ordinary_root[PG_SHA256_DIGEST_LENGTH], const TsaBuffer *response, uint8_t *updated_root);
bool verify_closed_table_trees(const uint8_t *table_hash, const char *ca_file, uint64 *checked);
bool verify_sparse_table_tree(const uint8_t *table_hash, const char *ca_file, uint64 *checked);
bool anchor_open_table_segment(const uint8_t *table_hash, const char *ca_file, bool bootstrap, uint64 *checked);
bool verify_open_table_segment(const uint8_t *table_hash, const char *ca_file, uint64 *checked);
bool capture_table_archive(const uint8_t *table_hash, TableArchiveView *view);
void release_table_archive_locks(TableArchiveView *view);
bool lock_table_archive_tail(TableArchiveView *view);
List *table_archive_pending_xids(TableArchiveView *view);
uint64 scan_table_archive(const TableArchiveView *view, TableArchiveRowVisitor visitor, void *argument);
SerializedRowBuffer read_verified_archive_row(int fd, uint64 offset, uint32 size, const uint8_t *hash, const uint8_t *table_hash);
bool verify_table_recovery_source(const uint8_t *table_hash, const TableArchiveView *view, const char *ca_file);

#endif
