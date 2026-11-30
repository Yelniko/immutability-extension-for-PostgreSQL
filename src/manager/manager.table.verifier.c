#include "postgres.h"
#include "fmgr.h"
#include "miscadmin.h"
#include "access/xact.h"
#include "access/transam.h"
#include "catalog/namespace.h"
#include "catalog/pg_type_d.h"
#include "executor/spi.h"
#include "postmaster/bgworker.h"
#include "postmaster/interrupt.h"
#include "storage/ipc.h"
#include "storage/latch.h"
#include "storage/lmgr.h"
#include "tcop/tcopprot.h"
#include "utils/builtins.h"
#include "utils/fmgrprotos.h"
#include "utils/guc.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/snapmgr.h"
#include "utils/timestamp.h"
#include "utils/wait_event.h"

#include <file/files.manager.h>
#include <manager/table.manager.h>
#include <manager/table.verifier.h>
#include <manager/verification.policy.h>
#include <manager/table.audit.h>
#include <integrity.h>
#include <sys/stat.h>

#define VERIFIER_LOCK_KEY INT64CONST(0x494d455856455249)

static char *verifier_database = nullptr;
static int verifier_poll_seconds = 60;
static bool session_lock_held = false;

typedef struct
{
    Oid database;
    Oid user;
    TransactionId creator;
} RegistryAuditJob;

PG_FUNCTION_INFO_V1(imex_verify_tables);

void register_table_verifier()
{
    if (!process_shared_preload_libraries_in_progress)
        return;
    DefineCustomStringVariable("immutability_extension.verifier_database",
                               "Database whose table registry is checked in the background.",
                               nullptr, &verifier_database, "", PGC_POSTMASTER, 0,
                               nullptr, nullptr, nullptr);
    DefineCustomIntVariable("immutability_extension.verifier_poll_seconds",
                            "Interval between CPU and verification schedule observations.",
                            nullptr, &verifier_poll_seconds, 60, 1, 3600, PGC_SIGHUP,
                            GUC_UNIT_S, nullptr, nullptr, nullptr);
    if (verifier_database[0] == '\0')
        return;

    register_table_auditor();

    BackgroundWorker worker = {0};
    strlcpy(worker.bgw_name, "immutability table registry verifier", sizeof(worker.bgw_name));
    strlcpy(worker.bgw_type, "immutability table verifier", sizeof(worker.bgw_type));
    worker.bgw_flags = BGWORKER_SHMEM_ACCESS | BGWORKER_BACKEND_DATABASE_CONNECTION | BGWORKER_INTERRUPTIBLE;
    worker.bgw_start_time = BgWorkerStart_RecoveryFinished;
    worker.bgw_restart_time = 60;
    strlcpy(worker.bgw_library_name, "immutability_extension", sizeof(worker.bgw_library_name));
    strlcpy(worker.bgw_function_name, "immutability_table_verifier_main", sizeof(worker.bgw_function_name));
    RegisterBackgroundWorker(&worker);
}

static bool try_verification_lock()
{
    return DatumGetBool(DirectFunctionCall1(pg_try_advisory_xact_lock_int8,
                                           Int64GetDatum(VERIFIER_LOCK_KEY)));
}

static void mark_running(const char *reason, bool cpu_known, double cpu_percent)
{
    if (SPI_connect() != SPI_OK_CONNECT)
        elog(ERROR, "Cannot connect verifier to SPI");
    char nulls[] = {' ', cpu_known ? ' ' : 'n'};
    int result = SPI_execute_with_args(
        "UPDATE immutability_extension.verification_state SET "
        "last_started = clock_timestamp(), last_result = 'running', "
        "last_trigger = $1, last_cpu_percent = $2 WHERE singleton",
        2, (Oid[]){TEXTOID, FLOAT8OID},
        (Datum[]){CStringGetTextDatum(reason), Float8GetDatum(cpu_percent)},
        nulls, false, 0);
    if (result != SPI_OK_UPDATE || SPI_processed != 1)
        elog(ERROR, "Verifier state must contain exactly one row");
    SPI_finish();
}

static void record_result(size_t records, const char *error)
{
    if (SPI_connect() != SPI_OK_CONNECT)
        elog(ERROR, "Cannot connect verifier to SPI");
    char nulls[] = {' ', error ? ' ' : 'n', error ? 'n' : ' '};
    int result = SPI_execute_with_args(
        "UPDATE immutability_extension.verification_state SET "
        "last_finished = clock_timestamp(), "
        "last_success = CASE WHEN $1 THEN clock_timestamp() ELSE last_success END, "
        "last_result = CASE WHEN $1 THEN 'ok' ELSE 'error' END, "
        "last_error = $2, checked_records = $3 WHERE singleton",
        3, (Oid[]){BOOLOID, TEXTOID, INT8OID},
        (Datum[]){BoolGetDatum(error == nullptr), error ? CStringGetTextDatum(error) : (Datum) 0,
                  Int64GetDatum((int64) records)}, nulls, false, 0);
    if (result != SPI_OK_UPDATE || SPI_processed != 1)
        elog(ERROR, "Verifier state must contain exactly one row");
    SPI_finish();
}

Datum imex_verify_tables(PG_FUNCTION_ARGS)
{
    (void) fcinfo;
    if (!try_verification_lock())
        ereport(ERROR, (errcode(ERRCODE_OBJECT_IN_USE), errmsg("Table registry verification is already running")));
    mark_running("manual", false, 0);
    size_t records = verify_table_registry();
    record_result(records, nullptr);
    PG_RETURN_INT64((int64) records);
}

static ImexVerificationDecision reserve_due_verification(bool cpu_known, double cpu_percent)
{
    Oid namespace_oid = get_namespace_oid("immutability_extension", true);
    if (!OidIsValid(namespace_oid) ||
        !OidIsValid(get_relname_relid("verification_state", namespace_oid)) ||
        !OidIsValid(get_relname_relid("list_locked_tables", namespace_oid)) ||
        !try_verification_lock())
        return IMEX_VERIFY_WAIT;

    if (SPI_connect() != SPI_OK_CONNECT)
        elog(ERROR, "Cannot connect verifier to SPI");
    if (SPI_execute("SELECT coalesce(last_finished, created_at), last_finished IS NOT NULL "
                    "FROM immutability_extension.verification_state WHERE singleton FOR UPDATE",
                    false, 0) != SPI_OK_SELECT || SPI_processed != 1)
        elog(ERROR, "Verifier state must contain exactly one row");
    bool is_null;
    Datum value = SPI_getbinval(SPI_tuptable->vals[0], SPI_tuptable->tupdesc, 1, &is_null);
    if (is_null)
        elog(ERROR, "Verifier baseline must not be null");
    TimestampTz baseline = DatumGetTimestampTz(value);
    value = SPI_getbinval(SPI_tuptable->vals[0], SPI_tuptable->tupdesc, 2, &is_null);
    bool checked_before = DatumGetBool(value);
    SPI_finish();

    char path[MAXPGPATH];
    struct stat info;
    get_path_table_hash(path);
    if (!checked_before && stat(path, &info) != 0 && errno == ENOENT)
        return IMEX_VERIFY_WAIT;

    ImexVerificationDecision decision = imex_verification_due(GetCurrentTimestamp(), baseline,
                                                              cpu_known, cpu_percent);
    if (decision == IMEX_VERIFY_WAIT)
        return decision;
    session_lock_held = DatumGetBool(DirectFunctionCall1(pg_try_advisory_lock_int8,
                                                       Int64GetDatum(VERIFIER_LOCK_KEY)));
    if (!session_lock_held)
        return IMEX_VERIFY_WAIT;
    mark_running(decision == IMEX_VERIFY_DEADLINE ? "deadline" : "idle", cpu_known, cpu_percent);
    return decision;
}

static void dispatch_audits(bool cpu_known, double cpu_percent)
{
    MemoryContext saved = CurrentMemoryContext;
    PG_TRY();
    {
        StartTransactionCommand();
        PushActiveSnapshot(GetTransactionSnapshot());
        imex_dispatch_table_audits(cpu_known, cpu_percent);
        PopActiveSnapshot();
        CommitTransactionCommand();
    }
    PG_CATCH();
    {
        MemoryContextSwitchTo(TopMemoryContext);
        EmitErrorReport();
        FlushErrorState();
        AbortCurrentTransaction();
        MemoryContextSwitchTo(saved);
    }
    PG_END_TRY();
}

static void launch_registry_audit()
{
    RegistryAuditJob job = {MyDatabaseId, GetUserId(), GetTopTransactionId()};
    BackgroundWorker worker = {0};
    strlcpy(worker.bgw_name, "immutability registry integrity", sizeof(worker.bgw_name));
    strlcpy(worker.bgw_type, "immutability registry integrity", sizeof(worker.bgw_type));
    worker.bgw_flags = BGWORKER_SHMEM_ACCESS | BGWORKER_BACKEND_DATABASE_CONNECTION | BGWORKER_INTERRUPTIBLE;
    worker.bgw_start_time = BgWorkerStart_RecoveryFinished;
    worker.bgw_restart_time = BGW_NEVER_RESTART;
    strlcpy(worker.bgw_library_name, "immutability_extension", sizeof(worker.bgw_library_name));
    strlcpy(worker.bgw_function_name, "immutability_table_registry_audit_main", sizeof(worker.bgw_function_name));
    StaticAssertStmt(sizeof(job) <= BGW_EXTRALEN, "Registry job too large");
    memcpy(worker.bgw_extra, &job, sizeof(job));
    BackgroundWorkerHandle *handle;
    if (!RegisterDynamicBackgroundWorker(&worker, &handle))
        elog(LOG, "Table registry verification deferred: no free background worker slot");

    DirectFunctionCall1(pg_advisory_unlock_int8, Int64GetDatum(VERIFIER_LOCK_KEY));
    session_lock_held = false;
}

PGDLLEXPORT void immutability_table_registry_audit_main(Datum argument)
{
    (void) argument;
    RegistryAuditJob job;
    memcpy(&job, MyBgworkerEntry->bgw_extra, sizeof(job));
    pqsignal(SIGTERM, die);
    BackgroundWorkerUnblockSignals();
    BackgroundWorkerInitializeConnectionByOid(job.database, job.user, 0);
    imex_internal_access_begin();
    PG_TRY();
    {
        StartTransactionCommand();
        XactLockTableWait(job.creator, nullptr, nullptr, XLTW_None);
        if (TransactionIdDidCommit(job.creator))
        {
            session_lock_held = DatumGetBool(DirectFunctionCall1(pg_try_advisory_lock_int8,
                                                               Int64GetDatum(VERIFIER_LOCK_KEY)));
            if (session_lock_held)
            {
                PushActiveSnapshot(GetTransactionSnapshot());
                size_t records = verify_table_registry();
                record_result(records, nullptr);
                PopActiveSnapshot();
                elog(LOG, "Table registry verification passed (%zu records and SQL cache checked)", records);
            }
        }
        CommitTransactionCommand();
    }
    PG_CATCH();
    {
        MemoryContextSwitchTo(TopMemoryContext);
        ErrorData *error = CopyErrorData();
        EmitErrorReport();
        FlushErrorState();
        AbortCurrentTransaction();
        if (session_lock_held)
        {
            StartTransactionCommand();
            PushActiveSnapshot(GetTransactionSnapshot());
            record_result(0, error->message);
            PopActiveSnapshot();
            CommitTransactionCommand();
            elog(LOG, "Table registry verification failed: %s", error->message);
        }
        FreeErrorData(error);
    }
    PG_END_TRY();
    imex_internal_access_end();
    proc_exit(0);
}

PGDLLEXPORT void immutability_table_verifier_main(Datum argument)
{
    (void) argument;
    pqsignal(SIGTERM, die);
    pqsignal(SIGHUP, SignalHandlerForConfigReload);
    BackgroundWorkerUnblockSignals();
    BackgroundWorkerInitializeConnection(verifier_database, nullptr, 0);
    imex_internal_access_begin();
    imex_set_audit_dispatcher();
    uint32 wait_event = WaitEventExtensionNew("ImmutabilityTableVerification");
    MemoryContext work = AllocSetContextCreate(TopMemoryContext, "table verifier iteration", ALLOCSET_DEFAULT_SIZES);
    ImexCpuSample previous = {0};
    bool previous_known = imex_read_cpu_sample(&previous);

    for (;;)
    {
        ResetLatch(MyLatch);
        CHECK_FOR_INTERRUPTS();
        if (ConfigReloadPending)
        {
            ConfigReloadPending = false;
            ProcessConfigFile(PGC_SIGHUP);
        }
        ImexCpuSample current = {0};
        bool current_known = imex_read_cpu_sample(&current);
        double cpu_percent = 0;
        bool cpu_known = previous_known && current_known && imex_cpu_usage(&previous, &current, &cpu_percent);
        previous = current;
        previous_known = current_known;
        MemoryContextSwitchTo(work);

        PG_TRY();
        {
            dispatch_audits(cpu_known, cpu_percent);
            StartTransactionCommand();
            PushActiveSnapshot(GetTransactionSnapshot());
            ImexVerificationDecision decision = reserve_due_verification(cpu_known, cpu_percent);
            if (decision != IMEX_VERIFY_WAIT)
            {
                elog(LOG, "Table registry verification started (%s, CPU %s)",
                     decision == IMEX_VERIFY_DEADLINE ? "48-hour deadline" : "CPU below 70 percent",
                     cpu_known ? psprintf("%.2f percent", cpu_percent) : "unavailable");
                launch_registry_audit();
            }
            PopActiveSnapshot();
            CommitTransactionCommand();
        }
        PG_CATCH();
        {
            MemoryContextSwitchTo(TopMemoryContext);
            ErrorData *error = CopyErrorData();
            EmitErrorReport();
            FlushErrorState();
            AbortCurrentTransaction();
            if (session_lock_held)
            {
                PG_TRY(_record);
                {
                    StartTransactionCommand();
                    PushActiveSnapshot(GetTransactionSnapshot());
                    record_result(0, error->message);
                    PopActiveSnapshot();
                    CommitTransactionCommand();
                    elog(LOG, "Table registry verification failed: %s", error->message);
                }
                PG_CATCH(_record);
                {
                    EmitErrorReport();
                    FlushErrorState();
                    AbortCurrentTransaction();
                }
                PG_END_TRY(_record);
            }
            FreeErrorData(error);
        }
        PG_END_TRY();
        if (session_lock_held)
        {
            DirectFunctionCall1(pg_advisory_unlock_int8, Int64GetDatum(VERIFIER_LOCK_KEY));
            session_lock_held = false;
        }
        MemoryContextSwitchTo(TopMemoryContext);
        MemoryContextReset(work);
        WaitLatch(MyLatch, WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH,
                  verifier_poll_seconds * 1000L, wait_event);
    }
}
