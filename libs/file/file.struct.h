#ifndef IMMUTABILITY_EXTENSION_FILE_STRUCT_H
#define IMMUTABILITY_EXTENSION_FILE_STRUCT_H

#include "postgres.h"
#include "common/sha2.h"

typedef struct
{
    uint8_t oid_table_hash[PG_SHA256_DIGEST_LENGTH];
    uint8_t hash[PG_SHA256_DIGEST_LENGTH];
    uint64 timestamp_offset;
} TableChainRecord;

typedef struct
{
    uint8_t *data;
    uint32 size;
} SerializedRowBuffer;

typedef struct
{
    uint64 data_file_id;
    uint64 timestamp_file_id;
    uint64 data_size;
    uint64 timestamp_size;
    uint32 leaf_count;
} TableStorageMeta;

typedef enum
{
    TABLE_RECORD_WRITTEN,
    TABLE_SEGMENT_FULL,
    TABLE_RECORD_WRITTEN_SEGMENT_FULL
} TableRecordWriteResult;

typedef enum
{
    TABLE_COPY_RUNNING = 1,
    TABLE_COPY_COMPLETE,
    TABLE_COPY_FAILED,
    TABLE_COPY_SEGMENT_FULL
} TableCopyStatus;

typedef struct
{
    uint32 status;
    uint64 rows_written;
} TableCopyProgress;

typedef struct
{
    Oid database_oid;
    Oid user_oid;
    Oid table_oid;
    TransactionId creator_xid;
    uint64 full_xid;
    uint64 sequence;
} TableInsertJob;

typedef struct
{
    uint8_t root[PG_SHA256_DIGEST_LENGTH];
    uint8_t timestamp_hash[PG_SHA256_DIGEST_LENGTH];
    uint64 timestamp_offset;
    uint64 timestamp_size;
} SparseRootRecord;

typedef enum
{
    TABLE_SEGMENT_QUEUED = 1,
    TABLE_SEGMENT_TIMESTAMPED,
    TABLE_SEGMENT_SEALED,
    TABLE_SEGMENT_TREE_READY,
    TABLE_SEGMENT_FINALIZED
} TableSegmentStage;

typedef struct
{
    uint32 stage;
    uint64 data_file_id;
    uint64 timestamp_file_id;
    uint64 data_size;
    uint64 timestamp_size;
    uint32 leaf_count;
    uint64 closing_offset;
    uint64 closing_size;
    uint8_t closing_hash[PG_SHA256_DIGEST_LENGTH];
    uint8_t merkle_root[PG_SHA256_DIGEST_LENGTH];
} TableSegmentJob;

typedef struct
{
    char directory[MAXPGPATH];
    uint8 table_hash[PG_SHA256_DIGEST_LENGTH];
    uint64 segment_count;
    uint64 *data_limits;
    int directory_fd;
    int rotation_fd;
    bool pending_inserts;
} TableArchiveView;

typedef void (*TableArchiveRowVisitor)(uint64 row_number, int fd, uint64 offset,
    uint32 size, const uint8_t *hash, void *argument);

#endif
