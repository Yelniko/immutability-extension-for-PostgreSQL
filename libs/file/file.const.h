#ifndef IMMUTABILITY_EXTENSION_FILE_CONST_H
#define IMMUTABILITY_EXTENSION_FILE_CONST_H

#define IMEX_DIR ".imex"
#define NAME_FILE_INTEGRITY_FAILURE "integrity.failed"
#define TABLE_DIR "tables"
#define NAME_DIR_TABLE_LIST "table"
#define NAME_FILE_LIST_TABLE "tables.bin"
#define NAME_FILE_LIST_TIMESTAMP "timestamp.bin"
#define NAME_FILE_META "meta"
#define NAME_DIR_TREE "tree"
#define NAME_DIR_DATA "data"
#define NAME_DIR_TIMESTAMP "timestamp"
#define NAME_FILE_COPY_PROGRESS "snapshot.state"
#define NAME_FILE_SPARSE_TREE "sparse.bin"
#define NAME_FILE_ARCHIVE_TIMESTAMPS "timestamps.bin"
#define NAME_FILE_SPARSE_LOCK ".sparse.lock"
#define NAME_FILE_ARCHIVE_LOCK ".archive.lock"
#define NAME_FILE_FINALIZER_LOCK ".finalizer.lock"
#define NAME_FILE_ROTATION_LOCK ".rotation.lock"
#define NAME_FILE_SNAPSHOT_BOUNDARY "snapshot.boundary"

#define TABLE_SEGMENT_LEAF_LIMIT (1U << 16)
#define TABLE_META_VERSION 1U
#define TABLE_RECORD_ROW 1U
#define TABLE_RECORD_ENCRYPTED_ROW 4U
#define TABLE_RECORD_TIMESTAMP 2U
#define TABLE_RECORD_FINAL_TIMESTAMP 3U

#endif
