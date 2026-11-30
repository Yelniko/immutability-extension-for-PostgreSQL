#include "postgres.h"
#include "access/heaptoast.h"
#include "access/table.h"
#include "access/transam.h"
#include "access/tupconvert.h"
#include "access/xact.h"
#include "catalog/namespace.h"
#include "catalog/pg_trigger.h"
#include "commands/extension.h"
#include "commands/trigger.h"
#include "miscadmin.h"
#include "nodes/makefuncs.h"
#include "parser/parse_func.h"
#include "storage/ipc.h"
#include "storage/latch.h"
#include "storage/lmgr.h"
#include "tcop/tcopprot.h"
#include "utils/builtins.h"
#include "utils/fmgrprotos.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/regproc.h"
#include "utils/rel.h"
#include "utils/snapmgr.h"
#include "utils/wait_event.h"

#include <crypto/crypto.manager.h>
#include <file/files.manager.h>
#include <manager/table.worker.h>
#include <sql/sql.manager.h>
#include <hooks.h>
#include <integrity.h>

typedef struct PendingTableInsert
{
    TableInsertJob job;
    uint8_t table_hash[PG_SHA256_DIGEST_LENGTH];
    SubTransactionId subid;
    BackgroundWorkerHandle *handle;
    struct PendingTableInsert *next;
} PendingTableInsert;

static PendingTableInsert *pending_inserts = nullptr;
static bool insert_callbacks_registered = false;
static uint64 insert_sequence = 0;

static void discard_pending_insert(PendingTableInsert *entry)
{
    if (entry->handle)
        TerminateBackgroundWorker(entry->handle);
    PG_TRY();
    {
        remove_table_insert_tuple(entry->table_hash, &entry->job);
    }
    PG_CATCH();
    {
        EmitErrorReport();
        FlushErrorState();
    }
    PG_END_TRY();
}

static void table_insert_xact_callback(XactEvent event, void *argument)
{
    (void)argument;
    if (!pending_inserts)
        return;
    if (event == XACT_EVENT_PRE_PREPARE)
        ereport(ERROR, (errcode(ERRCODE_FEATURE_NOT_SUPPORTED),
                       errmsg("Asynchronous archival inserts cannot be prepared as two-phase transactions")));
    if (event == XACT_EVENT_PRE_COMMIT)
    {
        for (PendingTableInsert *entry = pending_inserts; entry; entry = entry->next)
        {
            BackgroundWorker worker = {0};
            snprintf(worker.bgw_name, sizeof(worker.bgw_name), "immutability insert %u/%llu",
                     entry->job.table_oid, (unsigned long long)entry->job.sequence);
            strlcpy(worker.bgw_type, "immutability inserted row", sizeof(worker.bgw_type));
            worker.bgw_flags = BGWORKER_SHMEM_ACCESS | BGWORKER_BACKEND_DATABASE_CONNECTION | BGWORKER_INTERRUPTIBLE;
            worker.bgw_start_time = BgWorkerStart_RecoveryFinished;
            worker.bgw_restart_time = BGW_NEVER_RESTART;
            strlcpy(worker.bgw_library_name, "immutability_extension", sizeof(worker.bgw_library_name));
            strlcpy(worker.bgw_function_name, "immutability_table_insert_main", sizeof(worker.bgw_function_name));
            StaticAssertStmt(sizeof(entry->job) <= BGW_EXTRALEN, "Insert job does not fit bgw_extra");
            memcpy(worker.bgw_extra, &entry->job, sizeof(entry->job));
            if (!RegisterDynamicBackgroundWorker(&worker, &entry->handle))
                ereport(ERROR, (errcode(ERRCODE_CONFIGURATION_LIMIT_EXCEEDED),
                               errmsg("Cannot start archival worker for an inserted row of table OID %u", entry->job.table_oid),
                               errhint("Increase max_worker_processes or insert fewer rows in one transaction.")));
        }
    }
    else if (event == XACT_EVENT_ABORT)
    {
        for (PendingTableInsert *entry = pending_inserts; entry; entry = entry->next)
            discard_pending_insert(entry);
        pending_inserts = nullptr;
    }
    else if (event == XACT_EVENT_COMMIT)
        pending_inserts = nullptr;
}

static void table_insert_subxact_callback(SubXactEvent event, SubTransactionId subid,
                                         SubTransactionId parent_subid, void *argument)
{
    (void)argument;
    PendingTableInsert **position = &pending_inserts;
    while (*position)
    {
        PendingTableInsert *entry = *position;
        if (entry->subid == subid && event == SUBXACT_EVENT_ABORT_SUB)
        {
            *position = entry->next;
            discard_pending_insert(entry);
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

void record_table_insert(const char *table_name, TupleDesc desc, HeapTuple tuple)
{
    if (!table_name || !desc || !tuple || !IsTransactionState() || IsInParallelMode())
        ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE),
                       errmsg("Archival insert requires a table name, tuple and regular transaction")));
    RangeVar *target = makeRangeVarFromNameList(stringToQualifiedNameList(table_name, nullptr));
    Oid table_oid = RangeVarGetRelid(target, AccessShareLock, false);
    uint8_t table_hash[PG_SHA256_DIGEST_LENGTH];
    HashElement element = {&table_oid, sizeof(table_oid)};
    if (!hash256(table_hash, &element, 1))
        elog(ERROR, "Cannot calculate insert table hash");
    if (!(imex_integrity_failed() && imex_has_archival_trigger(table_oid)) &&
        !sql_table_exists(table_hash))
        return;
    if (insert_sequence == UINT64_MAX)
        elog(ERROR, "Archival insert sequence exhausted");
    if (!insert_callbacks_registered)
    {
        RegisterXactCallback(table_insert_xact_callback, nullptr);
        RegisterSubXactCallback(table_insert_subxact_callback, nullptr);
        insert_callbacks_registered = true;
    }
    PendingTableInsert *entry = MemoryContextAllocZero(TopTransactionContext, sizeof(*entry));
    entry->job = (TableInsertJob){MyDatabaseId, GetUserId(), table_oid, GetTopTransactionId(),
                                 U64FromFullTransactionId(GetTopFullTransactionId()), ++insert_sequence};
    memcpy(entry->table_hash, table_hash, sizeof(table_hash));
    entry->subid = GetCurrentSubTransactionId();
    entry->next = pending_inserts;
    pending_inserts = entry;

    Relation relation = table_open(table_oid, NoLock);
    TupleConversionMap *map = convert_tuples_by_name(desc, RelationGetDescr(relation));
    HeapTuple converted = map ? execute_attr_map_tuple(tuple, map) : tuple;
    HeapTuple flattened = toast_flatten_tuple(converted, RelationGetDescr(relation));
    if (flattened != tuple)
        HeapTupleHeaderSetXmin(flattened->t_data, HeapTupleHeaderGetRawXmin(tuple->t_data));
    save_table_insert_tuple(table_hash, &entry->job, flattened);
    if (flattened != converted)
        heap_freetuple(flattened);
    if (map)
    {
        heap_freetuple(converted);
        free_conversion_map(map);
    }
    table_close(relation, NoLock);
}

void install_table_insert_trigger(Oid table_oid)
{
    Oid extension_oid = get_extension_oid("immutability_extension", false);
    char *function_schema = get_namespace_name(get_extension_schema(extension_oid));
    List *function_name = list_make2(makeString(function_schema), makeString("fn_stmt"));
    Oid function_oid = LookupFuncName(function_name, 0, nullptr, false);
    Relation relation = table_open(table_oid, ShareRowExclusiveLock);
    CreateTrigStmt *stmt = makeNode(CreateTrigStmt);
    stmt->trigname = psprintf("immutability_insert_%u", table_oid);
    stmt->relation = makeRangeVar(get_namespace_name(RelationGetNamespace(relation)),
                                 pstrdup(RelationGetRelationName(relation)), -1);
    stmt->funcname = function_name;
    stmt->args = list_make1(makeString(psprintf("%u", table_oid)));
    stmt->row = true;
    stmt->timing = TRIGGER_TYPE_AFTER;
    stmt->events = TRIGGER_TYPE_INSERT;
    CreateTriggerFiringOn(stmt, nullptr, table_oid, InvalidOid, InvalidOid, InvalidOid,
                         function_oid, InvalidOid, nullptr, false, false, TRIGGER_FIRES_ALWAYS);
    table_close(relation, NoLock);
}

static void wait_for_initial_snapshot(const uint8_t *table_hash)
{
    uint32 wait_event = WaitEventExtensionNew("ImmutabilityInitialSnapshot");
    for (;;)
    {
        CHECK_FOR_INTERRUPTS();
        ResetLatch(MyLatch);
        TableCopyProgress progress;
        if (read_table_copy_progress(table_hash, &progress))
        {
            if (progress.status == TABLE_COPY_COMPLETE)
                return;
            if (progress.status != TABLE_COPY_RUNNING)
                ereport(ERROR, (errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
                               errmsg("Initial table snapshot is incomplete; insert job is preserved")));
        }
        WaitLatch(MyLatch, WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH, 1000L, wait_event);
    }
}

static bool inserted_row_was_in_snapshot(const uint8_t *table_hash, const TableInsertJob *job)
{
    char *boundary = read_table_snapshot_boundary(table_hash);
    Datum snapshot = DirectFunctionCall1(pg_snapshot_in, CStringGetDatum(boundary));
    bool visible = DatumGetBool(DirectFunctionCall2(pg_visible_in_snapshot,
                                                  UInt64GetDatum(job->full_xid), snapshot));
    pfree(DatumGetPointer(snapshot));
    pfree(boundary);
    return visible;
}

PGDLLEXPORT void immutability_table_insert_main(Datum argument)
{
    (void)argument;
    TableInsertJob job;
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
            elog(ERROR, "Cannot calculate queued insert table hash");
        XactLockTableWait(job.creator_xid, nullptr, nullptr, XLTW_None);
        if (TransactionIdDidCommit(job.creator_xid))
        {
            wait_for_initial_snapshot(table_hash);
            PushActiveSnapshot(GetTransactionSnapshot());
            if (!(imex_integrity_failed() && imex_has_archival_trigger(job.table_oid)) &&
                !sql_table_exists(table_hash))
                elog(ERROR, "Inserted row targets an unregistered table OID %u", job.table_oid);
            if (!inserted_row_was_in_snapshot(table_hash, &job))
            {
                Relation relation = table_open(job.table_oid, AccessShareLock);
                HeapTuple tuple = load_table_insert_tuple(table_hash, &job);
                SerializedRowBuffer row = serialize_table_row(RelationGetDescr(relation), tuple);
                record_table_row_buffer(job.table_oid, &row);
                pfree(row.data);
                heap_freetuple(tuple);
                table_close(relation, AccessShareLock);
            }
            PopActiveSnapshot();
        }
        CommitTransactionCommand();
        remove_table_insert_tuple(table_hash, &job);
    }
    PG_CATCH();
    {
        MemoryContextSwitchTo(TopMemoryContext);
        EmitErrorReport();
        FlushErrorState();
        AbortCurrentTransaction();
        elog(LOG, "Archival insert worker failed for table %u, transaction %llu, sequence %llu; inspect the input job before recovery",
             job.table_oid, (unsigned long long)job.full_xid, (unsigned long long)job.sequence);
        proc_exit(1);
    }
    PG_END_TRY();
    proc_exit(0);
}
