#include "postgres.h"
#include "access/table.h"
#include "access/transam.h"
#include "access/xact.h"
#include "catalog/pg_type_d.h"
#include "executor/spi.h"
#include "miscadmin.h"
#include "nodes/parsenodes.h"
#include "postmaster/bgworker.h"
#include "storage/ipc.h"
#include "storage/lmgr.h"
#include "tcop/tcopprot.h"
#include "utils/builtins.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/rel.h"
#include "utils/rls.h"
#include "utils/snapmgr.h"

#include <crypto/crypto.manager.h>
#include <file/files.manager.h>
#include <manager/table.worker.h>
#include <sql/sql.manager.h>
#include <integrity.h>
#include <hooks.h>

#define TABLE_COPY_BATCH_SIZE 256
#define TABLE_COPY_LOCK_NAMESPACE 0x494d4558

typedef struct
{
    Oid database_oid;
    Oid user_oid;
    Oid table_oid;
    TransactionId creator_xid;
} TableCopyJob;

typedef struct PendingTableCopy
{
    TableCopyJob job;
    SubTransactionId subid;
    BackgroundWorkerHandle *handle;
    struct PendingTableCopy *next;
} PendingTableCopy;

typedef struct
{
    uint8_t table_hash[PG_SHA256_DIGEST_LENGTH];
    uint64 rows_written;
    bool owns_copy;
    BackgroundWorkerHandle *finalizer;
    uint64 pending_segment;
} TableCopyRun;

static PendingTableCopy *pending_copies = nullptr;
static bool callbacks_registered = false;

static void table_copy_xact_callback(XactEvent event, void *argument)
{
    (void)argument;
    if (!pending_copies)
        return;
    if (event == XACT_EVENT_PRE_PREPARE)
        ereport(ERROR, (errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
                       errmsg("Table snapshot jobs cannot be prepared as two-phase transactions")));

    if (event == XACT_EVENT_PRE_COMMIT)
    {
        for (PendingTableCopy *entry = pending_copies; entry; entry = entry->next)
        {
            BackgroundWorker worker = {0};
            snprintf(worker.bgw_name, sizeof(worker.bgw_name), "immutability snapshot %u/%u",
                     entry->job.database_oid, entry->job.table_oid);
            strlcpy(worker.bgw_type, "immutability table snapshot", sizeof(worker.bgw_type));
            worker.bgw_flags = BGWORKER_SHMEM_ACCESS | BGWORKER_BACKEND_DATABASE_CONNECTION | BGWORKER_INTERRUPTIBLE;
            worker.bgw_start_time = BgWorkerStart_RecoveryFinished;
            worker.bgw_restart_time = BGW_NEVER_RESTART;
            strlcpy(worker.bgw_library_name, "immutability_extension", sizeof(worker.bgw_library_name));
            strlcpy(worker.bgw_function_name, "immutability_table_writer_main", sizeof(worker.bgw_function_name));
            StaticAssertStmt(sizeof(entry->job) <= BGW_EXTRALEN, "Table copy job does not fit bgw_extra");
            memcpy(worker.bgw_extra, &entry->job, sizeof(entry->job));
            worker.bgw_notify_pid = 0;
            if (!RegisterDynamicBackgroundWorker(&worker, &entry->handle))
                ereport(ERROR, (errcode(ERRCODE_CONFIGURATION_LIMIT_EXCEEDED),
                               errmsg("Cannot start snapshot worker for table OID %u", entry->job.table_oid),
                               errhint("Increase max_worker_processes or register fewer tables in one transaction.")));
        }
    }
    else if (event == XACT_EVENT_ABORT)
    {
        for (PendingTableCopy *entry = pending_copies; entry; entry = entry->next)
            if (entry->handle)
                TerminateBackgroundWorker(entry->handle);
        pending_copies = nullptr;
    }
    else if (event == XACT_EVENT_COMMIT)
        pending_copies = nullptr;
}

static void table_copy_subxact_callback(SubXactEvent event, SubTransactionId subid,
                                       SubTransactionId parent_subid, void *argument)
{
    (void)argument;
    PendingTableCopy **position = &pending_copies;
    while (*position)
    {
        PendingTableCopy *entry = *position;
        if (entry->subid == subid && event == SUBXACT_EVENT_ABORT_SUB)
        {
            *position = entry->next;
            pfree(entry);
        }
        else
        {
            if (entry->subid == subid && event == SUBXACT_EVENT_COMMIT_SUB)
                entry->subid = parent_subid;
            position = &entry->next;
        }
    }
}

void start_table_recording(Oid table_oid)
{
    if (!OidIsValid(table_oid) || !IsTransactionState() || IsInParallelMode())
        ereport(ERROR, (errcode(ERRCODE_INVALID_TRANSACTION_STATE),
                       errmsg("Table recording requires a valid OID and a regular transaction")));
    for (PendingTableCopy *entry = pending_copies; entry; entry = entry->next)
        if (entry->job.database_oid == MyDatabaseId && entry->job.table_oid == table_oid)
            return;

    if (!callbacks_registered)
    {
        RegisterXactCallback(table_copy_xact_callback, nullptr);
        RegisterSubXactCallback(table_copy_subxact_callback, nullptr);
        callbacks_registered = true;
    }
    PendingTableCopy *entry = MemoryContextAllocZero(TopTransactionContext, sizeof(*entry));
    entry->job = (TableCopyJob){MyDatabaseId, GetUserId(), table_oid, GetTopTransactionId()};
    entry->subid = GetCurrentSubTransactionId();
    entry->next = pending_copies;
    pending_copies = entry;
}

static bool acquire_snapshot_lock(Oid table_oid)
{
    int result = SPI_execute_with_args(
        "SELECT pg_catalog.pg_try_advisory_xact_lock($1, $2)", 2,
        (Oid[]){INT4OID, INT4OID},
        (Datum[]){Int32GetDatum(TABLE_COPY_LOCK_NAMESPACE), Int32GetDatum((int32)table_oid)},
        nullptr, true, 1);
    if (result != SPI_OK_SELECT || SPI_processed != 1)
        elog(ERROR, "Cannot acquire table snapshot lock");
    bool is_null;
    Datum value = SPI_getbinval(SPI_tuptable->vals[0], SPI_tuptable->tupdesc, 1, &is_null);
    bool locked = !is_null && DatumGetBool(value);
    SPI_freetuptable(SPI_tuptable);
    return locked;
}

BackgroundWorkerHandle *start_table_finalization(Oid table_oid)
{
    BackgroundWorker worker = {0};
    TableCopyJob job = {MyDatabaseId, GetUserId(), table_oid, InvalidTransactionId};
    snprintf(worker.bgw_name, sizeof(worker.bgw_name), "immutability finalizer %u/%u", MyDatabaseId, table_oid);
    strlcpy(worker.bgw_type, "immutability segment finalizer", sizeof(worker.bgw_type));
    worker.bgw_flags = BGWORKER_SHMEM_ACCESS | BGWORKER_BACKEND_DATABASE_CONNECTION | BGWORKER_INTERRUPTIBLE;
    worker.bgw_start_time = BgWorkerStart_RecoveryFinished;
    worker.bgw_restart_time = BGW_NEVER_RESTART;
    strlcpy(worker.bgw_library_name, "immutability_extension", sizeof(worker.bgw_library_name));
    strlcpy(worker.bgw_function_name, "immutability_table_finalizer_main", sizeof(worker.bgw_function_name));
    StaticAssertStmt(sizeof(job) <= BGW_EXTRALEN, "Finalizer job does not fit bgw_extra");
    memcpy(worker.bgw_extra, &job, sizeof(job));
    worker.bgw_notify_pid = MyProcPid;
    BackgroundWorkerHandle *handle = nullptr;
    if (!RegisterDynamicBackgroundWorker(&worker, &handle))
    {
        elog(LOG, "No background worker slot for table OID %u; finalizing in the copying process", table_oid);
        return nullptr;
    }
    return handle;
}

static void wait_for_table_finalizer(TableCopyRun *run)
{
    if (!run->finalizer)
        return;
    BgwHandleStatus status = WaitForBackgroundWorkerShutdown(run->finalizer);
    run->finalizer = nullptr;
    if (status == BGWH_POSTMASTER_DIED)
        elog(ERROR, "Postmaster stopped while waiting for segment finalization");
    if (!table_segment_is_finalized(run->table_hash, run->pending_segment))
        ereport(ERROR, (errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
                       errmsg("Segment %llu was not finalized", (unsigned long long)run->pending_segment),
                       errhint("See the finalizer worker log; its durable closing job is preserved.")));
    run->pending_segment = 0;
}

static void rotate_snapshot_segment(const TableCopyJob *job, TableCopyRun *run)
{
    wait_for_table_finalizer(run);
    uint64 segment_id = close_table_segment(run->table_hash);
    if (segment_id == 0)
        return;
    run->pending_segment = segment_id;
    MemoryContext saved = MemoryContextSwitchTo(TopTransactionContext);
    run->finalizer = start_table_finalization(job->table_oid);
    MemoryContextSwitchTo(saved);
    if (!run->finalizer)
    {
        finalize_table_segments(run->table_hash, nullptr);
        if (!table_segment_is_finalized(run->table_hash, segment_id))
            elog(ERROR, "Synchronous segment finalization did not finish");
        run->pending_segment = 0;
    }
}

void record_table_row_buffer(Oid table_oid, const SerializedRowBuffer *row)
{
    TableCopyJob job = {MyDatabaseId, GetUserId(), table_oid, InvalidTransactionId};
    TableCopyRun run = {0};
    HashElement element = {&table_oid, sizeof(table_oid)};
    if (!hash256(run.table_hash, &element, 1))
        elog(ERROR, "Cannot calculate insert table hash");
    TableRecordWriteResult result;
    do
    {
        CHECK_FOR_INTERRUPTS();
        result = append_table_record(run.table_hash, row);
        if (result == TABLE_SEGMENT_FULL)
            rotate_snapshot_segment(&job, &run);
    } while (result == TABLE_SEGMENT_FULL);
    if (result == TABLE_RECORD_WRITTEN_SEGMENT_FULL)
        rotate_snapshot_segment(&job, &run);
    wait_for_table_finalizer(&run);
}

static void copy_snapshot_rows(const TableCopyJob *job, TableCopyRun *run)
{
    if (SPI_connect() != SPI_OK_CONNECT)
        elog(ERROR, "Cannot connect snapshot worker to SPI");
    if (!(imex_integrity_failed() && imex_has_archival_trigger(job->table_oid)) &&
        !sql_table_exists(run->table_hash))
        elog(ERROR, "Table OID %u is not registered for protection", job->table_oid);
    if (!acquire_snapshot_lock(job->table_oid))
    {
        elog(LOG, "Initial snapshot of table OID %u is already running", job->table_oid);
        SPI_finish();
        return;
    }

    TableCopyProgress previous;
    if (read_table_copy_progress(run->table_hash, &previous))
    {
        if (previous.status == TABLE_COPY_COMPLETE)
        {
            SPI_finish();
            return;
        }
        ereport(ERROR, (errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
                       errmsg("An unfinished snapshot of table OID %u already exists", job->table_oid),
                       errhint("Recover or explicitly reset the partial snapshot before starting another copy.")));
    }

    run->owns_copy = true;
    write_table_copy_progress(run->table_hash, TABLE_COPY_RUNNING, 0);
    Relation relation = table_open(job->table_oid, AccessShareLock);
    if (check_enable_rls(job->table_oid, InvalidOid, true) == RLS_ENABLED)
        ereport(ERROR, (errcode(ERRCODE_INSUFFICIENT_PRIVILEGE),
                       errmsg("Initial archival snapshot requires an unfiltered SELECT"),
                       errhint("Register the table using a role that can read all rows under its RLS configuration.")));
    if (SPI_execute("SELECT pg_catalog.pg_current_snapshot()::text", true, 1) != SPI_OK_SELECT || SPI_processed != 1)
        elog(ERROR, "Cannot read initial snapshot boundary");
    char *boundary = SPI_getvalue(SPI_tuptable->vals[0], SPI_tuptable->tupdesc, 1);
    if (!boundary)
        elog(ERROR, "Initial snapshot boundary is null");
    write_table_snapshot_boundary(run->table_hash, boundary);
    pfree(boundary);
    SPI_freetuptable(SPI_tuptable);
    char *namespace_name = get_namespace_name(RelationGetNamespace(relation));
    char *qualified_name = quote_qualified_identifier(namespace_name, RelationGetRelationName(relation));
    char *query = psprintf("SELECT * FROM %s", qualified_name);
    Portal cursor = SPI_cursor_open_with_args(nullptr, query, 0, nullptr, nullptr, nullptr, true, CURSOR_OPT_NO_SCROLL);
    if (!cursor)
        elog(ERROR, "Cannot open snapshot cursor for table OID %u", job->table_oid);
    MemoryContext row_context = AllocSetContextCreate(TopTransactionContext,
                                                      "immutability snapshot row", ALLOCSET_DEFAULT_SIZES);
    for (;;)
    {
        CHECK_FOR_INTERRUPTS();
        SPI_cursor_fetch(cursor, true, TABLE_COPY_BATCH_SIZE);
        uint64 fetched = SPI_processed;
        SPITupleTable *batch = SPI_tuptable;
        if (fetched == 0)
        {
            if (batch)
                SPI_freetuptable(batch);
            break;
        }
        for (uint64 i = 0; i < fetched; i++)
        {
            CHECK_FOR_INTERRUPTS();
            MemoryContext saved = MemoryContextSwitchTo(row_context);
            SerializedRowBuffer row = serialize_table_row(batch->tupdesc, batch->vals[i]);
            TableRecordWriteResult result;
            for (;;)
            {
                result = append_table_record(run->table_hash, &row);
                if (result != TABLE_SEGMENT_FULL)
                    break;
                rotate_snapshot_segment(job, run);
                CHECK_FOR_INTERRUPTS();
            }
            run->rows_written++;
            if (result == TABLE_RECORD_WRITTEN_SEGMENT_FULL)
                rotate_snapshot_segment(job, run);
            MemoryContextSwitchTo(saved);
            MemoryContextReset(row_context);
        }
        SPI_freetuptable(batch);
    }
    MemoryContextDelete(row_context);
    SPI_cursor_close(cursor);
    table_close(relation, AccessShareLock);
    SPI_finish();
    wait_for_table_finalizer(run);
    finalize_table_segments(run->table_hash, nullptr);
    write_table_copy_progress(run->table_hash, TABLE_COPY_COMPLETE, run->rows_written);
}

PGDLLEXPORT void immutability_table_writer_main(Datum argument)
{
    (void)argument;
    TableCopyJob job;
    memcpy(&job, MyBgworkerEntry->bgw_extra, sizeof(job));
    pqsignal(SIGTERM, die);
    BackgroundWorkerUnblockSignals();
    BackgroundWorkerInitializeConnectionByOid(job.database_oid, job.user_oid, 0);

    TableCopyRun *run = MemoryContextAllocZero(TopMemoryContext, sizeof(*run));
    HashElement oid_element = {&job.table_oid, sizeof(job.table_oid)};

    PG_TRY();
    {
        StartTransactionCommand();

        if (!hash256(run->table_hash, &oid_element, 1))
            elog(ERROR, "Cannot calculate snapshot table hash");
        XactLockTableWait(job.creator_xid, nullptr, nullptr, XLTW_None);
        if (TransactionIdDidCommit(job.creator_xid))
        {
            PushActiveSnapshot(GetTransactionSnapshot());
            imex_internal_access_begin();
            PG_TRY(_copy);
            {
                copy_snapshot_rows(&job, run);
            }
            PG_FINALLY(_copy);
            {
                imex_internal_access_end();
            }
            PG_END_TRY(_copy);
            PopActiveSnapshot();
        }
        CommitTransactionCommand();
    }
    PG_CATCH();
    {
        MemoryContextSwitchTo(TopMemoryContext);
        EmitErrorReport();
        FlushErrorState();
        AbortCurrentTransaction();
        if (run->owns_copy)
        {
            PG_TRY(_progress);
            {
                write_table_copy_progress(run->table_hash, TABLE_COPY_FAILED, run->rows_written);
            }
            PG_CATCH(_progress);
            {
                EmitErrorReport();
                FlushErrorState();
            }
            PG_END_TRY(_progress);
        }
        proc_exit(1);
    }
    PG_END_TRY();
    if (run->owns_copy)
        elog(LOG, "Table snapshot worker finished for OID %u (%llu rows written)",
             job.table_oid, (unsigned long long)run->rows_written);
    proc_exit(0);
}

PGDLLEXPORT void immutability_table_finalizer_main(Datum argument)
{
    (void)argument;
    TableCopyJob job;
    memcpy(&job, MyBgworkerEntry->bgw_extra, sizeof(job));
    pqsignal(SIGTERM, die);
    BackgroundWorkerUnblockSignals();
    BackgroundWorkerInitializeConnectionByOid(job.database_oid, job.user_oid, 0);
    uint8_t table_hash[PG_SHA256_DIGEST_LENGTH];
    HashElement element = {&job.table_oid, sizeof(job.table_oid)};
    PG_TRY();
    {
        StartTransactionCommand();
        if (!hash256(table_hash, &element, 1))
            elog(ERROR, "Cannot calculate finalizer table hash");
        finalize_table_segments(table_hash, nullptr);
        CommitTransactionCommand();
    }
    PG_CATCH();
    {
        MemoryContextSwitchTo(TopMemoryContext);
        EmitErrorReport();
        FlushErrorState();
        AbortCurrentTransaction();
        proc_exit(1);
    }
    PG_END_TRY();
    elog(LOG, "Segment finalizer finished for table OID %u", job.table_oid);
    proc_exit(0);
}
