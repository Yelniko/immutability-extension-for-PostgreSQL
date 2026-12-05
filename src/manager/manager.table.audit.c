#include "postgres.h"
#include "fmgr.h"
#include "access/transam.h"
#include "access/xact.h"
#include "catalog/namespace.h"
#include "catalog/pg_type_d.h"
#include "executor/spi.h"
#include "miscadmin.h"
#include "postmaster/bgworker.h"
#include "storage/ipc.h"
#include "storage/latch.h"
#include "storage/lmgr.h"
#include "storage/proc.h"
#include "storage/procarray.h"
#include "storage/shmem.h"
#include "storage/spin.h"
#include "tcop/tcopprot.h"
#include "utils/builtins.h"
#include "utils/fmgrprotos.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/snapmgr.h"
#include "utils/timestamp.h"
#include <crypto/crypto.manager.h>
#include <file/files.manager.h>
#include <integrity.h>
#include <manager/table.audit.h>
#include <manager/verification.policy.h>
#include <timestamp/timestamp.h>

#define AUDIT_SLOTS 16384
#define AUDIT_LOCK_NAMESPACE 0x494d4100

typedef struct
{
    Oid database, table;
    uint32 requests;
    bool paused, restored;
    uint64 cycle;
} RequestCounter;

typedef struct
{
    slock_t mutex;
    int dispatcher_pid;
    Oid database;
    RequestCounter slots[AUDIT_SLOTS];
} AuditShared;

typedef struct
{
    Oid database, user, table;
    TransactionId creator;
    int kind;
    uint64 cycle;
} AuditJob;

typedef struct
{
    Oid table;
    int kind;
    TimestampTz baseline;
    bool pending, running, manual;
    int worker_pid;
    TimestampTz started;
    uint32 requests;
} AuditSchedule;

static AuditShared *shared = nullptr;
static const char *kind_names[] = {"data", "closed", "sparse", "anchor"};

bool imex_audit_enabled()
{
    return shared && (!shared->database || shared->database == MyDatabaseId);
}

PG_FUNCTION_INFO_V1(imex_request_data_audit);
PG_FUNCTION_INFO_V1(imex_request_closed_audit);
PG_FUNCTION_INFO_V1(imex_request_sparse_audit);
PG_FUNCTION_INFO_V1(imex_verify_open_segment);
PG_FUNCTION_INFO_V1(imex_anchor_open_segment);

static void audit_shmem_request(void *argument)
{
    (void) argument;
    ShmemRequestStruct(.name = "immutability extension audit counters", .size = sizeof(AuditShared),
                       .ptr = (void **) &shared);
}

static void audit_shmem_init(void *argument)
{
    (void) argument;
    memset(shared, 0, sizeof(*shared));
    SpinLockInit(&shared->mutex);
}

void register_table_auditor()
{
    static const ShmemCallbacks callbacks = {.request_fn = audit_shmem_request, .init_fn = audit_shmem_init};
    RegisterShmemCallbacks(&callbacks);
}

static RequestCounter *counter_slot(Oid table, bool create)
{
    uint32 start = ((uint32) table * 2654435761U ^ MyDatabaseId) & (AUDIT_SLOTS - 1);
    for (uint32 n = 0; n < AUDIT_SLOTS; n++)
    {
        RequestCounter *entry = &shared->slots[(start + n) & (AUDIT_SLOTS - 1)];
        if (entry->database == MyDatabaseId && entry->table == table)
            return entry;
        if (!entry->database)
        {
            if (!create) return nullptr;
            entry->database = MyDatabaseId;
            entry->table = table;
            return entry;
        }
    }
    return nullptr;
}

void imex_note_table_request(Oid table_oid)
{
    if (!shared || !OidIsValid(table_oid)) return;
    int notify = 0;
    SpinLockAcquire(&shared->mutex);
    RequestCounter *entry = counter_slot(table_oid, true);
    if (entry && !entry->paused)
    {
        if (entry->requests < 1000) entry->requests++;
        if (entry->requests == 1000)
        {
            entry->paused = true;
            notify = shared->dispatcher_pid;
        }
    }
    SpinLockRelease(&shared->mutex);
    if (!entry)
        ereport(ERROR, (errcode(ERRCODE_CONFIGURATION_LIMIT_EXCEEDED), errmsg("Integrity request counter capacity is exhausted")));
    if (notify)
    {
        PGPROC *process = BackendPidGetProc(notify);
        if (process) SetLatch(&process->procLatch);
    }
}

void imex_set_audit_dispatcher()
{
    if (!shared) return;
    SpinLockAcquire(&shared->mutex);
    shared->dispatcher_pid = MyProcPid;
    shared->database = MyDatabaseId;
    SpinLockRelease(&shared->mutex);
}

static uint32 sync_counter(Oid table, uint32 saved, bool pending)
{
    uint32 requests = saved;
    SpinLockAcquire(&shared->mutex);
    RequestCounter *entry = counter_slot(table, true);
    if (entry)
    {
        if (!entry->restored)
        {
            entry->requests = Min(1000, entry->requests + saved);
            entry->paused |= pending || entry->requests >= 1000;
            entry->restored = true;
        }
        if (pending) entry->paused = true;
        requests = entry->requests;
    }
    SpinLockRelease(&shared->mutex);
    if (!entry)
        ereport(ERROR, (errcode(ERRCODE_CONFIGURATION_LIMIT_EXCEEDED), errmsg("Integrity request counter capacity is exhausted")));
    return requests;
}

static uint64 pause_counter(Oid table, bool reset, uint64 cycle)
{
    if (!shared) return 0;
    uint64 result = 0;
    SpinLockAcquire(&shared->mutex);
    RequestCounter *entry = counter_slot(table, true);
    if (entry && (!reset || entry->cycle == cycle))
    {
        if (reset) entry->requests = 0;
        else entry->cycle++;
        entry->paused = !reset;
        entry->restored = true;
        result = entry->cycle;
    }
    SpinLockRelease(&shared->mutex);
    return result;
}

static void prepare_counter_completion(Oid table)
{
    SpinLockAcquire(&shared->mutex);
    RequestCounter *entry = counter_slot(table, true);
    if (entry)
    {
        entry->requests = 0;
        entry->paused = true;
    }
    SpinLockRelease(&shared->mutex);
}

static bool state_available()
{
    Oid ns = get_namespace_oid("immutability_extension", true);
    return OidIsValid(ns) && OidIsValid(get_relname_relid("table_audit_state", ns));
}

void imex_ensure_table_audit_state(Oid table_oid)
{
    if (!state_available()) return;
    if (SPI_connect() != SPI_OK_CONNECT) elog(ERROR, "Cannot connect audit state to SPI");
    if (SPI_execute_with_args("INSERT INTO immutability_extension.table_audit_state(table_oid, kind) "
                              "SELECT $1, k FROM (VALUES ('data'), ('closed'), ('sparse'), ('anchor')) v(k) "
                              "ON CONFLICT DO NOTHING", 1, (Oid[]){OIDOID},
                              (Datum[]){ObjectIdGetDatum(table_oid)}, nullptr, false, 0) != SPI_OK_INSERT)
        elog(ERROR, "Cannot initialize table audit state");
    SPI_finish();
}

static Datum request_audit(FunctionCallInfo fcinfo, ImexAuditKind kind)
{
    if (!imex_audit_enabled())
        ereport(ERROR, (errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
                       errmsg("Background integrity scheduler is not enabled"),
                       errhint("Configure shared_preload_libraries and immutability_extension.verifier_database, then restart PostgreSQL.")));
    Oid root = imex_archival_root(PG_GETARG_OID(0));
    if (!OidIsValid(root))
        ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE), errmsg("Table is not registered for archival")));
    imex_ensure_table_audit_state(root);
    if (SPI_connect() != SPI_OK_CONNECT) elog(ERROR, "Cannot connect audit request to SPI");
    if (SPI_execute_with_args("UPDATE immutability_extension.table_audit_state SET pending = true, manual_requested = true "
                              "WHERE table_oid = $1 AND kind = $2", 2, (Oid[]){OIDOID, TEXTOID},
                              (Datum[]){ObjectIdGetDatum(root), CStringGetTextDatum(kind_names[kind])},
                              nullptr, false, 0) != SPI_OK_UPDATE)
        elog(ERROR, "Cannot queue integrity verification");
    SPI_finish();

    PG_RETURN_BOOL(true);
}

Datum imex_request_data_audit(PG_FUNCTION_ARGS) { return request_audit(fcinfo, IMEX_AUDIT_DATA); }
Datum imex_request_closed_audit(PG_FUNCTION_ARGS) { return request_audit(fcinfo, IMEX_AUDIT_CLOSED); }
Datum imex_request_sparse_audit(PG_FUNCTION_ARGS) { return request_audit(fcinfo, IMEX_AUDIT_SPARSE); }

static Datum open_segment_operation(FunctionCallInfo fcinfo, bool anchor)
{
    if (!superuser())
        ereport(ERROR, (errcode(ERRCODE_INSUFFICIENT_PRIVILEGE), errmsg("Only a superuser can inspect or anchor protected segments")));
    Oid table = imex_archival_root(PG_GETARG_OID(0));
    if (!OidIsValid(table))
        ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE), errmsg("Table is not registered for archival")));
    uint8 hash[PG_SHA256_DIGEST_LENGTH];
    HashElement element = {&table, sizeof(table)};
    if (!hash256(hash, &element, 1)) elog(ERROR, "Cannot hash active segment table");
    uint64 checked = 0;
    bool volatile complete = false;
    MemoryContext context = CurrentMemoryContext;
    imex_internal_access_begin();
    PG_TRY();
    {
        complete = anchor ? anchor_open_table_segment(hash, nullptr, true, &checked) :
                            verify_open_table_segment(hash, nullptr, &checked);
    }
    PG_CATCH();
    {
        imex_internal_access_end();
        imex_rethrow_integrity_error(context);
    }
    PG_END_TRY();
    imex_internal_access_end();
    if (!complete)
        ereport(ERROR, (errcode(ERRCODE_OBJECT_IN_USE), errmsg("Open segment is busy; retry verification")));
    PG_RETURN_INT64(checked);
}

Datum imex_verify_open_segment(PG_FUNCTION_ARGS) { return open_segment_operation(fcinfo, false); }
Datum imex_anchor_open_segment(PG_FUNCTION_ARGS) { return open_segment_operation(fcinfo, true); }

static void discover_tables()
{
    MemoryContext caller = CurrentMemoryContext;
    if (SPI_connect() != SPI_OK_CONNECT) elog(ERROR, "Cannot discover audit tables");
    if (SPI_execute("SELECT DISTINCT t.tgrelid FROM pg_catalog.pg_trigger t "
                    "JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid "
                    "JOIN pg_catalog.pg_extension e ON e.extnamespace = p.pronamespace "
                    "WHERE e.extname = 'immutability_extension' AND p.proname = 'fn_stmt'", true, 0) != SPI_OK_SELECT)
        elog(ERROR, "Cannot discover protected tables");
    List *roots = NIL;
    for (uint64 i = 0; i < SPI_processed; i++)
    {
        bool null;
        Oid table = DatumGetObjectId(SPI_getbinval(SPI_tuptable->vals[i], SPI_tuptable->tupdesc, 1, &null));
        Oid root = imex_archival_root(table);
        if (OidIsValid(root))
        {

            MemoryContext saved = MemoryContextSwitchTo(caller);
            roots = list_append_unique_oid(roots, root);
            MemoryContextSwitchTo(saved);
        }
    }
    SPI_finish();
    ListCell *cell;
    foreach(cell, roots) imex_ensure_table_audit_state(lfirst_oid(cell));
    list_free(roots);
}

void imex_dispatch_table_audits(bool cpu_known, double cpu_percent)
{
    if (!shared || !state_available() || imex_recovery_active()) return;
    discover_tables();
    if (SPI_connect() != SPI_OK_CONNECT) elog(ERROR, "Cannot connect audit dispatcher to SPI");
    if (SPI_execute("SELECT table_oid, kind, coalesce(last_finished, created_at), pending, running, "
                    "coalesce(worker_pid, 0), coalesce(last_started, created_at), request_count, "
                    "EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity a WHERE a.pid=s.worker_pid "
                    "AND a.backend_start=s.worker_started), manual_requested "
                    "FROM immutability_extension.table_audit_state s ORDER BY table_oid, kind FOR UPDATE OF s", false, 0) != SPI_OK_SELECT)
        elog(ERROR, "Cannot read table audit schedules");
    uint64 count = SPI_processed;
    AuditSchedule *schedules = palloc0(sizeof(*schedules) * count);
    for (uint64 i = 0; i < count; i++)
    {
        HeapTuple row = SPI_tuptable->vals[i];
        TupleDesc desc = SPI_tuptable->tupdesc;
        bool null;
        schedules[i].table = DatumGetObjectId(SPI_getbinval(row, desc, 1, &null));
        char *kind = SPI_getvalue(row, desc, 2);
        schedules[i].kind = !strcmp(kind, "data") ? IMEX_AUDIT_DATA :
            !strcmp(kind, "closed") ? IMEX_AUDIT_CLOSED :
            !strcmp(kind, "sparse") ? IMEX_AUDIT_SPARSE : IMEX_AUDIT_ANCHOR;
        schedules[i].baseline = DatumGetTimestampTz(SPI_getbinval(row, desc, 3, &null));
        schedules[i].pending = DatumGetBool(SPI_getbinval(row, desc, 4, &null));
        schedules[i].running = DatumGetBool(SPI_getbinval(row, desc, 5, &null));
        schedules[i].worker_pid = DatumGetInt32(SPI_getbinval(row, desc, 6, &null));
        if (!DatumGetBool(SPI_getbinval(row, desc, 9, &null))) schedules[i].worker_pid = 0;
        schedules[i].started = DatumGetTimestampTz(SPI_getbinval(row, desc, 7, &null));
        schedules[i].requests = DatumGetInt32(SPI_getbinval(row, desc, 8, &null));
        schedules[i].manual = DatumGetBool(SPI_getbinval(row, desc, 10, &null));
    }
    SPI_freetuptable(SPI_tuptable);
    TimestampTz now = GetCurrentTimestamp();
    for (uint64 i = 0; i < count; i++)
    {
        CHECK_FOR_INTERRUPTS();
        AuditSchedule *s = &schedules[i];
        if (s->kind == IMEX_AUDIT_DATA)
        {
            s->requests = sync_counter(s->table, s->requests, s->pending || s->running);
            if (SPI_execute_with_args("UPDATE immutability_extension.table_audit_state SET request_count=$2 "
                                      "WHERE table_oid=$1 AND kind='data'", 2, (Oid[]){OIDOID, INT4OID},
                                      (Datum[]){ObjectIdGetDatum(s->table), Int32GetDatum(s->requests)},
                                      nullptr, false, 0) != SPI_OK_UPDATE)
                elog(ERROR, "Cannot save request counter");
        }
        if (s->running)
        {
            if ((s->worker_pid && BackendPidGetProc(s->worker_pid)) ||
                (!s->worker_pid && now - s->started < INT64CONST(60000000)))
                continue;
            s->pending = true;
        }
        bool due;
        if (s->kind == IMEX_AUDIT_DATA)
            due = s->pending || s->requests >= 1000 || now - s->baseline >= INT64CONST(86400000000);
        else if (s->kind == IMEX_AUDIT_ANCHOR)
            due = s->pending || imex_anchor_day() > s->baseline / USECS_PER_DAY;
        else
            due = s->manual || imex_verification_due(now, s->baseline, cpu_known, cpu_percent) != IMEX_VERIFY_WAIT;
        if (!due) continue;
        uint64 cycle = s->kind == IMEX_AUDIT_DATA ? pause_counter(s->table, false, 0) : 0;
        if (SPI_execute_with_args("UPDATE immutability_extension.table_audit_state SET pending=true, running=true, "
                                  "worker_pid=NULL, last_started=clock_timestamp(), last_result='running' "
                                  "WHERE table_oid=$1 AND kind=$2", 2, (Oid[]){OIDOID, TEXTOID},
                                  (Datum[]){ObjectIdGetDatum(s->table), CStringGetTextDatum(kind_names[s->kind])},
                                  nullptr, false, 0) != SPI_OK_UPDATE)
            elog(ERROR, "Cannot reserve audit worker");
        AuditJob job = {MyDatabaseId, GetUserId(), s->table, GetTopTransactionId(), s->kind, cycle};
        BackgroundWorker worker = {0};
        snprintf(worker.bgw_name, sizeof(worker.bgw_name), "immutability %s audit %u", kind_names[s->kind], s->table);
        snprintf(worker.bgw_type, sizeof(worker.bgw_type), "immutability %s integrity", kind_names[s->kind]);
        worker.bgw_flags = BGWORKER_SHMEM_ACCESS | BGWORKER_BACKEND_DATABASE_CONNECTION | BGWORKER_INTERRUPTIBLE;
        worker.bgw_start_time = BgWorkerStart_RecoveryFinished;
        worker.bgw_restart_time = BGW_NEVER_RESTART;
        strlcpy(worker.bgw_library_name, "immutability_extension", sizeof(worker.bgw_library_name));
        strlcpy(worker.bgw_function_name, "immutability_table_audit_main", sizeof(worker.bgw_function_name));
        StaticAssertStmt(sizeof(job) <= BGW_EXTRALEN, "Audit job too large");
        memcpy(worker.bgw_extra, &job, sizeof(job));
        BackgroundWorkerHandle *handle;
        if (!RegisterDynamicBackgroundWorker(&worker, &handle))
        {
            SPI_execute_with_args("UPDATE immutability_extension.table_audit_state SET running=false, "
                                  "last_result='deferred', last_error='No free background worker slot' "
                                  "WHERE table_oid=$1 AND kind=$2", 2, (Oid[]){OIDOID, TEXTOID},
                                  (Datum[]){ObjectIdGetDatum(s->table), CStringGetTextDatum(kind_names[s->kind])},
                                  nullptr, false, 0);
        }
    }
    SPI_finish();
}

void imex_lock_recovery_audits(List *tables)
{
    ListCell *cell;
    foreach(cell, tables)
        for (int kind = IMEX_AUDIT_DATA; kind <= IMEX_AUDIT_ANCHOR; kind++)
            DirectFunctionCall2(pg_advisory_lock_int4,
                Int32GetDatum(AUDIT_LOCK_NAMESPACE + kind), ObjectIdGetDatum(lfirst_oid(cell)));

}

static void finish_audit(const AuditJob *job, bool complete, uint64 checked, const char *error)
{
    if (SPI_connect() != SPI_OK_CONNECT) elog(ERROR, "Cannot connect audit result to SPI");
    char nulls[] = {' ', ' ', ' ', ' ', error ? ' ' : 'n'};
    if (SPI_execute_with_args("UPDATE immutability_extension.table_audit_state SET running=false, worker_pid=NULL, "
                              "pending=NOT $3, last_finished=CASE WHEN $3 THEN clock_timestamp() ELSE last_finished END, "
                              "manual_requested=CASE WHEN $3 THEN false ELSE manual_requested END, "
                              "last_success=CASE WHEN $3 AND $5 IS NULL THEN clock_timestamp() ELSE last_success END, "
                              "last_result=CASE WHEN NOT $3 THEN 'deferred' WHEN $5 IS NULL THEN 'ok' ELSE 'error' END, "
                              "checked_records=$4, last_error=$5, "
                              "request_count=CASE WHEN $3 AND kind='data' THEN 0 ELSE request_count END "
                              "WHERE table_oid=$1 AND kind=$2", 5,
                              (Oid[]){OIDOID,TEXTOID,BOOLOID,INT8OID,TEXTOID},
                              (Datum[]){ObjectIdGetDatum(job->table), CStringGetTextDatum(kind_names[job->kind]),
                                        BoolGetDatum(complete), Int64GetDatum(checked), error ? CStringGetTextDatum(error) : 0},
                              nulls, false, 0) != SPI_OK_UPDATE)
        elog(ERROR, "Cannot record integrity check result");
    SPI_finish();
}

PGDLLEXPORT void immutability_table_audit_main(Datum argument)
{
    (void) argument;
    AuditJob job;
    memcpy(&job, MyBgworkerEntry->bgw_extra, sizeof(job));
    if (job.kind < 0 || job.kind > IMEX_AUDIT_ANCHOR) elog(FATAL, "Invalid audit kind");
    pqsignal(SIGTERM, die);
    BackgroundWorkerUnblockSignals();
    BackgroundWorkerInitializeConnectionByOid(job.database, job.user, 0);
    bool volatile owns_job = false;
    bool volatile complete = false;
    imex_internal_access_begin();
    PG_TRY();
    {
        StartTransactionCommand();
        XactLockTableWait(job.creator, nullptr, nullptr, XLTW_None);
        if (!TransactionIdDidCommit(job.creator))
        {
            AbortCurrentTransaction();
        }
        else
        {
            PushActiveSnapshot(GetTransactionSnapshot());
            owns_job = DatumGetBool(DirectFunctionCall2(pg_try_advisory_lock_int4,
                                   Int32GetDatum(AUDIT_LOCK_NAMESPACE + job.kind), Int32GetDatum(job.table)));
            if (owns_job)
            {
                if (SPI_connect() != SPI_OK_CONNECT) elog(ERROR, "Cannot connect audit worker");
                SPI_execute_with_args("UPDATE immutability_extension.table_audit_state SET worker_pid=$3, "
                                      "worker_started=(SELECT backend_start FROM pg_catalog.pg_stat_activity WHERE pid=$3) "
                                      "WHERE table_oid=$1 AND kind=$2", 3, (Oid[]){OIDOID,TEXTOID,INT4OID},
                                      (Datum[]){ObjectIdGetDatum(job.table),CStringGetTextDatum(kind_names[job.kind]),Int32GetDatum(MyProcPid)},
                                      nullptr, false, 0);
                SPI_finish();
            }
            PopActiveSnapshot();
            CommitTransactionCommand();
            if (owns_job)
            {
                uint64 checked = 0;
                StartTransactionCommand();
                PushActiveSnapshot(GetTransactionSnapshot());
                uint8 hash[PG_SHA256_DIGEST_LENGTH];
                HashElement element = {&job.table, sizeof(job.table)};
                if (!hash256(hash, &element, 1)) elog(ERROR, "Cannot hash audit table OID");
                TableCopyProgress progress;
                if (read_table_copy_progress(hash, &progress) && progress.status == TABLE_COPY_COMPLETE)
                {
                    if (job.kind == IMEX_AUDIT_DATA) complete = imex_verify_table_data(job.table, &checked);
                    else if (job.kind == IMEX_AUDIT_CLOSED) complete = verify_closed_table_trees(hash, nullptr, &checked);
                    else if (job.kind == IMEX_AUDIT_SPARSE) complete = verify_sparse_table_tree(hash, nullptr, &checked);
                    else complete = anchor_open_table_segment(hash, nullptr, false, &checked);
                }
                finish_audit(&job, complete, checked, nullptr);
                if (complete && job.kind == IMEX_AUDIT_DATA) prepare_counter_completion(job.table);
                PopActiveSnapshot();
                CommitTransactionCommand();
                if (complete && job.kind == IMEX_AUDIT_DATA) pause_counter(job.table, true, job.cycle);
                elog(LOG, "Table %u %s verification %s (%llu records)", job.table, kind_names[job.kind],
                     complete ? "passed" : "deferred", (unsigned long long) checked);
            }
        }
    }
    PG_CATCH();
    {
        MemoryContextSwitchTo(TopMemoryContext);
        ErrorData *error = CopyErrorData();
        EmitErrorReport();
        FlushErrorState();
        AbortCurrentTransaction();
        bool corrupted = imex_classify_integrity_error(error);
        if (corrupted)
        {
            imex_mark_integrity_error(error->sqlerrcode);
            ereport(LOG, (errcode(error->sqlerrcode), errmsg_internal("%s", error->message),
                          errhint("%s", error->hint)));
        }
        if (owns_job)
        {
            StartTransactionCommand();
            PushActiveSnapshot(GetTransactionSnapshot());
            finish_audit(&job, corrupted, 0, error->message);
            if (corrupted && job.kind == IMEX_AUDIT_DATA) prepare_counter_completion(job.table);
            PopActiveSnapshot();
            CommitTransactionCommand();
            if (corrupted && job.kind == IMEX_AUDIT_DATA) pause_counter(job.table, true, job.cycle);
        }
        FreeErrorData(error);
    }
    PG_END_TRY();
    imex_internal_access_end();
    proc_exit(0);
}
