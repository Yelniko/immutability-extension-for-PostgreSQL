#include "postgres.h"
#include "fmgr.h"
#include "access/table.h"
#include "access/tableam.h"
#include "access/transam.h"
#include "access/tupconvert.h"
#include "access/xact.h"
#include "catalog/namespace.h"
#include "catalog/pg_am_d.h"
#include "catalog/pg_inherits.h"
#include "catalog/pg_type_d.h"
#include "commands/trigger.h"
#include "executor/executor.h"
#include "executor/spi.h"
#include "lib/stringinfo.h"
#include "mb/pg_wchar.h"
#include "miscadmin.h"
#include "postmaster/bgworker.h"
#include "storage/ipc.h"
#include "storage/latch.h"
#include "storage/lmgr.h"
#include "storage/proc.h"
#include "tcop/tcopprot.h"
#include "utils/builtins.h"
#include "utils/hsearch.h"
#include "utils/json.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/rel.h"
#include "utils/snapmgr.h"
#include "utils/wait_event.h"
#include "varatt.h"
#include <openssl/crypto.h>
#include <key/key.manager.h>
#include <crypto/crypto.manager.h>
#include <file/files.manager.h>
#include <integrity.h>
#include <manager/table.audit.h>
#include <manager/table.manager.h>
#include <manager/table.recovery.h>
#include <sql/sql.manager.h>

typedef struct {Oid database, user, table; TransactionId creator; pid_t provider;
    char channel[IMEX_KEY_CHANNEL_SIZE]; uint8 anchor_hash[32];} RecoveryJob;
typedef struct {Oid constraint, fk, pk; char *name;} RecoveryForeignKey;
typedef struct {Oid table; char *name; char enabled;} SavedTrigger;
typedef struct {TupleDesc desc; MemoryContext row_context; SPIPlanPtr plan; const uint8 *table_hash;} ArchiveLoader;
typedef struct {Oid table; SPIPlanPtr plan;} RecoveryDeletePlan;
typedef struct {uint64 scanned, inserted, deleted; Oid backup;} RecoveryResult;
typedef struct {uint8 hash[32]; Oid table;} RegisteredTable;
typedef struct {Oid table; char *name; TableArchiveView view; bool archive_ok, sql_checked, repaired;
    uint64 scanned, missing, extra; RecoveryResult result;} RecoverySource;
static char *recovery_report_json;
static bool recovery_anchor_verified, recovery_registry_verified;

PG_FUNCTION_INFO_V1(imex_request_table_recovery);

static void execute(const char *sql)
{
    if (SPI_execute(sql, false, 0) < 0) elog(ERROR, "Recovery SQL failed: %s", sql);
}

static char *relation_name(Oid table)
{
    return quote_qualified_identifier(get_namespace_name(get_rel_namespace(table)), get_rel_name(table));
}

static bytea *bytes(const void *data, Size length)
{
    bytea *value = palloc(VARHDRSZ + length);
    SET_VARSIZE(value, VARHDRSZ + length); memcpy(VARDATA(value), data, length);
    return value;
}

static bytea *row_digest(const SerializedRowBuffer *row)
{
    uint8 digest[32]; HashElement element = {row->data, row->size};
    if (!hash256(digest, &element, 1)) elog(ERROR, "Cannot hash a recovery row");
    return bytes(digest, sizeof(digest));
}

static void status(const RecoveryJob *job, const char *phase, const char *error, const RecoveryResult *result)
{
    if (SPI_connect() != SPI_OK_CONNECT) elog(ERROR, "Cannot connect recovery status");
    Oid types[] = {OIDOID,TEXTOID,INT4OID,TEXTOID,OIDOID,INT8OID,INT8OID,INT8OID,TEXTOID};
    Datum values[] = {ObjectIdGetDatum(job->table),CStringGetTextDatum(phase),Int32GetDatum(MyProcPid),
        error ? CStringGetTextDatum(error) : 0, ObjectIdGetDatum(result ? result->backup : InvalidOid),
        Int64GetDatum(result ? result->scanned : 0),Int64GetDatum(result ? result->inserted : 0),Int64GetDatum(result ? result->deleted : 0),
        CStringGetTextDatum(recovery_report_json ? recovery_report_json : "{}")};
    char nulls[] = {' ',' ',' ',error ? ' ' : 'n',result && OidIsValid(result->backup) ? ' ' : 'n',result ? ' ' : 'n',result ? ' ' : 'n',result ? ' ' : 'n',' '};
    if (SPI_execute_with_args("UPDATE immutability_extension.recovery_state SET status=$2, worker_pid=$3, "
        "started_at=coalesce(started_at,clock_timestamp()), finished_at=CASE WHEN $2 IN ('ok','error') THEN clock_timestamp() ELSE NULL END, "
        "last_error=$4, compromised_table=$5, scanned_rows=$6, inserted_rows=$7, deleted_rows=$8, report=$9::jsonb WHERE table_oid=$1",
        9, types, values, nulls, false, 0) != SPI_OK_UPDATE || SPI_processed != 1)
        elog(ERROR, "Cannot update recovery status");
    SPI_finish();
}

static void refresh_report(List *sources, const char *phase, const char *error)
{
    bool rolled_back = error && strcmp(phase, "quarantined");
    MemoryContext previous = MemoryContextSwitchTo(TopMemoryContext);
    StringInfoData json; initStringInfo(&json);
    appendStringInfoString(&json, "{\"scope\":\"global\",\"phase\":"); escape_json(&json, phase);
    appendStringInfo(&json, ",\"quarantine_cleared\":%s", !strcmp(phase, "ok") ? "true" : "false");
    appendStringInfo(&json, ",\"initial_anchor_verified\":%s,\"registry_verified\":%s,\"reason\":",
        recovery_anchor_verified ? "true" : "false", recovery_registry_verified ? "true" : "false");
    if (error) escape_json(&json, error); else appendStringInfoString(&json, "null");
    appendStringInfoString(&json, ",\"tables\":[");
    ListCell *cell;
    foreach(cell, sources)
    {
        RecoverySource *source = lfirst(cell);
        if (cell != list_head(sources)) appendStringInfoChar(&json, ',');
        appendStringInfo(&json, "{\"table_oid\":%u,\"table\":", source->table); escape_json(&json, source->name);
        appendStringInfo(&json, ",\"archive_verified\":%s,\"sql_checked\":%s,\"scanned_rows\":%llu,\"missing_rows\":%llu,\"extra_rows\":%llu,\"issue\":",
            source->archive_ok ? "true" : "false", source->sql_checked ? "true" : "false",
            (unsigned long long)source->scanned, (unsigned long long)source->missing, (unsigned long long)source->extra);
        if (source->missing || source->extra) escape_json(&json, "PostgreSQL rows differ from the verified archive; recoverable");
        else appendStringInfoString(&json, "null");
        appendStringInfoString(&json, ",\"repair\":");
        escape_json(&json, source->repaired ? (rolled_back ? "rolled_back" : "repaired") :
            source->sql_checked && !source->missing && !source->extra ? "not_needed" : "not_started");
        appendStringInfo(&json, ",\"inserted_rows\":%llu,\"deleted_rows\":%llu,\"compromised_table_oid\":",
            (unsigned long long)source->result.inserted, (unsigned long long)source->result.deleted);
        if (!rolled_back && OidIsValid(source->result.backup)) appendStringInfo(&json, "%u", source->result.backup);
        else appendStringInfoString(&json, "null");
        appendStringInfoChar(&json, '}');
    }
    appendStringInfoString(&json, "]}");
    if (recovery_report_json) pfree(recovery_report_json);
    recovery_report_json = json.data;
    MemoryContextSwitchTo(previous);
}

static Datum request_table_recovery(FunctionCallInfo fcinfo)
{
    if (!superuser()) ereport(ERROR, (errcode(ERRCODE_INSUFFICIENT_PRIVILEGE), errmsg("Only a superuser can recover protected tables")));
    if (!IsUnderPostmaster)
        ereport(ERROR, (errcode(ERRCODE_FEATURE_NOT_SUPPORTED), errmsg("Recovery requires a running PostgreSQL server")));
    if (imex_integrity_error_code() != IMEX_ERR_POSTGRES_CORRUPTED)
        ereport(ERROR, (errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
                       errmsg("Recovery requires a PostgreSQL-only integrity failure and a trusted archive")));
    Oid root = imex_archival_root(PG_GETARG_OID(0));
    if (!OidIsValid(root)) ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE), errmsg("Table is not registered for archival")));
    if (imex_recovery_active()) ereport(ERROR, (errcode(ERRCODE_OBJECT_IN_USE), errmsg("Another recovery is already waiting or running")));
    if (PG_NARGS() != 2 || PG_ARGISNULL(1))
        ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE), errmsg("The complete BEGIN/END recovery block is required"),
                       errhint("Use recover_table(table_name, recovery_block). There is no recovery path without the saved key and initial TSA response.")));
    text *bundle = PG_GETARG_TEXT_P_COPY(1);
    imex_cleanse_text(bundle);
    ImexPrivateKey *private = imex_parse_recovery_bundle(bundle);
    if (SPI_connect() != SPI_OK_CONNECT) elog(ERROR, "Cannot queue table recovery");
    if (SPI_execute_with_args("INSERT INTO immutability_extension.recovery_state(table_oid,status) VALUES($1,'queued') "
        "ON CONFLICT(table_oid) DO UPDATE SET status='queued', requested_at=clock_timestamp(), started_at=NULL, "
        "finished_at=NULL, worker_pid=NULL, compromised_table=NULL, scanned_rows=NULL, inserted_rows=NULL, deleted_rows=NULL, last_error=NULL, report='{}'::jsonb "
        "WHERE recovery_state.status IN ('ok','error') OR recovery_state.requested_at<pg_postmaster_start_time() OR "
        "(recovery_state.worker_pid IS NOT NULL AND NOT EXISTS "
        "(SELECT 1 FROM pg_catalog.pg_stat_activity a WHERE a.pid=recovery_state.worker_pid))",
        1, (Oid[]){OIDOID}, (Datum[]){ObjectIdGetDatum(root)}, nullptr, false, 0) != SPI_OK_INSERT || SPI_processed != 1)
        ereport(ERROR, (errcode(ERRCODE_OBJECT_IN_USE), errmsg("Recovery for this table is already queued or running")));
    SPI_finish();
    RecoveryJob job = {.database=MyDatabaseId,.user=GetUserId(),.table=root,.creator=GetTopTransactionId(),.provider=MyProcPid};
    imex_private_anchor_hash(private, job.anchor_hash);
    ImexKeyChannel *channel = imex_key_channel_open(job.channel);
    BackgroundWorker worker = {0};
    snprintf(worker.bgw_name, sizeof(worker.bgw_name), "immutability recovery %u", root);
    strlcpy(worker.bgw_type, "immutability table recovery", sizeof(worker.bgw_type));
    worker.bgw_flags = BGWORKER_SHMEM_ACCESS | BGWORKER_BACKEND_DATABASE_CONNECTION | BGWORKER_INTERRUPTIBLE;
    worker.bgw_start_time = BgWorkerStart_RecoveryFinished; worker.bgw_restart_time = BGW_NEVER_RESTART;
    worker.bgw_notify_pid = MyProcPid;
    strlcpy(worker.bgw_library_name, "immutability_extension", sizeof(worker.bgw_library_name));
    strlcpy(worker.bgw_function_name, "immutability_table_recovery_main", sizeof(worker.bgw_function_name));
    StaticAssertStmt(sizeof(job) <= BGW_EXTRALEN, "Recovery job does not fit");
    memcpy(worker.bgw_extra, &job, sizeof(job));
    BackgroundWorkerHandle *handle;
    if (!RegisterDynamicBackgroundWorker(&worker, &handle))
        ereport(ERROR, (errcode(ERRCODE_CONFIGURATION_LIMIT_EXCEEDED), errmsg("No background worker slot is available for recovery")));
    pid_t pid;
    if (WaitForBackgroundWorkerStartup(handle, &pid) != BGWH_STARTED)
        ereport(ERROR, (errcode(ERRCODE_CONFIGURATION_LIMIT_EXCEEDED), errmsg("Recovery worker failed to start")));
    imex_key_channel_send(channel,pid,private,handle);
    OPENSSL_cleanse(VARDATA(bundle),VARSIZE(bundle)-VARHDRSZ);
    if (SPI_connect() != SPI_OK_CONNECT) elog(ERROR, "Cannot record recovery worker");
    SPI_execute_with_args("UPDATE immutability_extension.recovery_state SET worker_pid=$2 WHERE table_oid=$1", 2,
                          (Oid[]){OIDOID,INT4OID}, (Datum[]){ObjectIdGetDatum(root),Int32GetDatum(pid)}, nullptr, false, 0);
    SPI_finish();
    ereport(NOTICE, (errmsg("Recovery will start after writes to %s have stopped and all protected archival queues have drained", relation_name(root)),
                     errdetail("Writes to all protected tables will then be blocked. The initial anchor, complete registry, every archive and all protected-table rows must be checked before global atomic repair. Each damaged table keeps its OID and gets a _compromised copy; see recovery_state.report.")));
    PG_RETURN_BOOL(true);
}

Datum imex_request_table_recovery(PG_FUNCTION_ARGS)
{
    MemoryContext context = CurrentMemoryContext;
    Datum result = 0;
    PG_TRY(); {result = request_table_recovery(fcinfo);}
    PG_CATCH();
    {
        MemoryContextSwitchTo(context);
        ErrorData *error = CopyErrorData(); FlushErrorState();
        error->hide_stmt = true; error->hide_ctx = true;
        ReThrowError(error);
    }
    PG_END_TRY();
    return result;
}

static List *append_family(List *list, Oid root)
{
    List *family = find_all_inheritors(root, NoLock, nullptr);
    ListCell *cell;
    foreach(cell, family) list = list_append_unique_oid(list, lfirst_oid(cell));
    list_free(family); return list;
}

static char *oid_set(List *tables)
{
    StringInfoData out; initStringInfo(&out);
    ListCell *cell;
    foreach(cell, tables) appendStringInfo(&out, "%s%u", out.len ? "," : "", lfirst_oid(cell));
    return out.data;
}

static List *registered_roots(size_t expected)
{
    MemoryContext context = CurrentMemoryContext;
    HASHCTL control = {.keysize=32,.entrysize=sizeof(RegisteredTable)};
    HTAB *hashes = hash_create("recovery registered roots", Max((long)expected, 16L), &control, HASH_ELEM | HASH_BLOBS);
    List *roots = NIL;
    if (SPI_connect() != SPI_OK_CONNECT) elog(ERROR, "Cannot resolve recovery registry");
    if (SPI_execute("SELECT oid_table_hash FROM immutability_extension.list_locked_tables", true, 0) != SPI_OK_SELECT)
        elog(ERROR, "Cannot read recovery registry");
    for (uint64 i = 0; i < SPI_processed; i++)
    {
        bool null, found;
        Datum datum = SPI_getbinval(SPI_tuptable->vals[i], SPI_tuptable->tupdesc, 1, &null);
        if (null) elog(ERROR, "Invalid verified registry hash");
        bytea *value = DatumGetByteaPP(datum);
        if (VARSIZE_ANY_EXHDR(value) != 32) elog(ERROR, "Invalid verified registry hash");
        RegisteredTable *entry = hash_search(hashes, VARDATA_ANY(value), HASH_ENTER, &found);
        if (found) ereport(ERROR, (errcode(IMEX_ERR_POSTGRES_CORRUPTED), errmsg("Duplicate recovery registry entry")));
        entry->table = InvalidOid;
    }
    if (SPI_execute("SELECT oid FROM pg_catalog.pg_class", true, 0) != SPI_OK_SELECT)
        elog(ERROR, "Cannot resolve registered table OIDs");
    for (uint64 i = 0; i < SPI_processed; i++)
    {
        bool null; Oid table = DatumGetObjectId(SPI_getbinval(SPI_tuptable->vals[i], SPI_tuptable->tupdesc, 1, &null));
        uint8 hash[32]; HashElement element = {&table,sizeof(table)};
        if (!hash256(hash, &element, 1)) elog(ERROR, "Cannot hash a registered table OID");
        RegisteredTable *entry = hash_search(hashes, hash, HASH_FIND, nullptr);
        if (!entry) continue;
        if (OidIsValid(entry->table)) elog(ERROR, "Ambiguous registered table hash");
        entry->table = table;
        MemoryContext previous = MemoryContextSwitchTo(context);
        roots = lappend_oid(roots, table);
        MemoryContextSwitchTo(previous);
    }
    SPI_finish(); hash_destroy(hashes);
    if ((size_t)list_length(roots) != expected)
        ereport(ERROR, (errcode(IMEX_ERR_POSTGRES_CORRUPTED), errmsg("A registered table is missing from PostgreSQL")));
    ListCell *cell;
    foreach(cell, roots)
        if (imex_archival_root(lfirst_oid(cell)) != lfirst_oid(cell))
            ereport(ERROR, (errcode(IMEX_ERR_POSTGRES_CORRUPTED), errmsg("A registered table has lost its archival trigger")));
    list_sort(roots, list_oid_cmp);
    return roots;
}

static List *collect_locks(List *target, List *roots, List **foreign_keys)
{
    List *tables = list_copy(target);
    ListCell *cell;
    foreach(cell, roots) tables = append_family(tables, lfirst_oid(cell));
    if (SPI_connect() != SPI_OK_CONNECT) elog(ERROR, "Cannot discover protected tables for recovery");
    char *set = oid_set(tables);
    if (SPI_execute(psprintf("SELECT oid,conrelid,confrelid,conname FROM pg_catalog.pg_constraint WHERE contype='f' AND conenforced "
                            "AND conparentid=0 AND (conrelid IN (%s) OR confrelid IN (%s))", set, set), true, 0) != SPI_OK_SELECT)
        elog(ERROR, "Cannot discover recovery foreign keys");
    for (uint64 i = 0; i < SPI_processed; i++)
    {
        bool null; HeapTuple row = SPI_tuptable->vals[i]; TupleDesc desc = SPI_tuptable->tupdesc;
        RecoveryForeignKey *fk = palloc0(sizeof(*fk));
        fk->constraint = DatumGetObjectId(SPI_getbinval(row, desc, 1, &null));
        fk->fk = DatumGetObjectId(SPI_getbinval(row, desc, 2, &null));
        fk->pk = DatumGetObjectId(SPI_getbinval(row, desc, 3, &null));
        fk->name = SPI_getvalue(row, desc, 4);

        MemoryContext previous = MemoryContextSwitchTo(TopMemoryContext);
        RecoveryForeignKey *saved = palloc(sizeof(*saved)); *saved = *fk; saved->name = pstrdup(fk->name);
        *foreign_keys = lappend(*foreign_keys, saved);
        MemoryContextSwitchTo(previous);
        tables = append_family(tables, fk->fk); tables = append_family(tables, fk->pk);
    }
    MemoryContext previous = MemoryContextSwitchTo(TopMemoryContext);
    List *saved = list_copy(tables);
    MemoryContextSwitchTo(previous);
    SPI_finish();
    list_sort(saved, list_oid_cmp);
    return saved;
}

static void session_locks(List *tables, List **held)
{
    ListCell *cell;
    foreach(cell, tables)
    {
        Oid table = lfirst_oid(cell);
        LockRelId lock = {.dbId = MyDatabaseId, .relId = table};
        LockRelationIdForSession(&lock, ShareRowExclusiveLock);
        MemoryContext previous = MemoryContextSwitchTo(TopMemoryContext);
        *held = lappend_oid(*held, table);
        MemoryContextSwitchTo(previous);
    }
}

static void release_locks(List **held)
{
    ListCell *cell;
    foreach(cell, *held)
    {
        LockRelId lock = {.dbId = MyDatabaseId, .relId = lfirst_oid(cell)};
        UnlockRelationIdForSession(&lock, ShareRowExclusiveLock);
    }
    list_free(*held); *held = NIL;
}

static void recovery_lock_exit(int code, Datum argument)
{
    (void) code; (void) argument;

    LockErrorCleanup();
    LockReleaseSession(DEFAULT_LOCKMETHOD);
    LockReleaseSession(USER_LOCKMETHOD);
}

static void wait_tick()
{
    CHECK_FOR_INTERRUPTS(); ResetLatch(MyLatch);
    WaitLatch(MyLatch, WL_LATCH_SET | WL_TIMEOUT | WL_EXIT_ON_PM_DEATH, 100L, WaitEventExtensionNew("ImmutabilityRecovery"));
}

static void load_archive_row(uint64 number, int fd, uint64 offset, uint32 size, const uint8 *digest, void *argument)
{
    (void) number;
    ArchiveLoader *loader = argument;
    MemoryContext previous = MemoryContextSwitchTo(loader->row_context);
    SerializedRowBuffer raw = read_verified_archive_row(fd, offset, size, digest, loader->table_hash);
    SerializedRowBuffer plain = raw;
    if (raw.size >= 8 && !memcmp(raw.data,"IMEXENC1",8)) plain = imex_decrypt_row(&raw,digest);
    HeapTuple tuple = deserialize_table_row(loader->desc, &plain);
    SerializedRowBuffer canonical = serialize_table_row(loader->desc, tuple);
    Datum args[] = {PointerGetDatum(row_digest(&canonical)),PointerGetDatum(bytes(canonical.data, canonical.size))};
    if (SPI_execute_plan(loader->plan, args, nullptr, false, 0) != SPI_OK_INSERT || SPI_processed != 1)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Conflicting archive rows have the same digest")));
    MemoryContextSwitchTo(previous); MemoryContextReset(loader->row_context);
}

static uint64 scan_original(Oid root, List *target, bool collect_bad, uint64 *extra)
{
    Relation relation = table_open(root, AccessShareLock);
    TupleDesc desc = RelationGetDescr(relation);
    MemoryContext row_context = AllocSetContextCreate(CurrentMemoryContext, "recovery SQL row", ALLOCSET_DEFAULT_SIZES);
    uint64 scanned = 0; *extra = 0;
    SPIPlanPtr match = SPI_prepare("UPDATE pg_temp.imex_restore_expected SET seen=seen+1 WHERE digest=$1 AND seen<needed", 1, (Oid[]){BYTEAOID});
    SPIPlanPtr bad = collect_bad ? SPI_prepare("INSERT INTO pg_temp.imex_restore_extra VALUES($1,$2)", 2, (Oid[]){OIDOID,TIDOID}) : nullptr;
    if (!match || (collect_bad && !bad)) elog(ERROR, "Cannot prepare recovery comparison");
    ListCell *cell;
    foreach(cell, target)
    {
        Relation leaf = table_open(lfirst_oid(cell), AccessShareLock);
        if (leaf->rd_rel->relkind == RELKIND_PARTITIONED_TABLE) {table_close(leaf, NoLock); continue;}
        TupleConversionMap *map = convert_tuples_by_name(RelationGetDescr(leaf), desc);
        TableScanDesc scan = table_beginscan_strat(leaf, GetActiveSnapshot(), 0, nullptr, false, false);
        TupleTableSlot *slot = table_slot_create(leaf, nullptr);
        while (table_scan_getnextslot(scan, ForwardScanDirection, slot))
        {
            CHECK_FOR_INTERRUPTS();
            MemoryContext previous = MemoryContextSwitchTo(row_context);
            bool free_tuple;
            HeapTuple tuple = ExecFetchSlotHeapTuple(slot, false, &free_tuple);
            HeapTuple converted = map ? execute_attr_map_tuple(tuple, map) : tuple;
            SerializedRowBuffer row = serialize_table_row(desc, converted);
            Datum hash = PointerGetDatum(row_digest(&row));
            if (SPI_execute_plan(match, &hash, nullptr, false, 0) != SPI_OK_UPDATE) elog(ERROR, "Cannot match recovery row");
            if (!SPI_processed)
            {
                (*extra)++;
                if (collect_bad && SPI_execute_plan(bad,
                    (Datum[]){ObjectIdGetDatum(RelationGetRelid(leaf)),PointerGetDatum(&slot->tts_tid)},
                    nullptr, false, 0) != SPI_OK_INSERT) elog(ERROR, "Cannot retain extra row location");
            }
            scanned++;
            if (converted != tuple) heap_freetuple(converted);
            if (free_tuple) heap_freetuple(tuple);
            MemoryContextSwitchTo(previous); MemoryContextReset(row_context);
            ExecClearTuple(slot);
        }
        ExecDropSingleTupleTableSlot(slot); table_endscan(scan);
        if (map) free_conversion_map(map);
        table_close(leaf, NoLock);
    }
    SPI_freeplan(match); if (bad) SPI_freeplan(bad);
    MemoryContextDelete(row_context); table_close(relation, NoLock);
    return scanned;
}

static List *disable_triggers(List *target)
{
    List *saved = NIL;
    ListCell *cell;
    foreach(cell, target)
    {
        Oid table = lfirst_oid(cell);
        Relation relation = table_open(table, AccessExclusiveLock);
        if (relation->rd_rel->relhasrules ||
            (relation->rd_rel->relkind != RELKIND_PARTITIONED_TABLE &&
             (relation->rd_rel->relkind != RELKIND_RELATION || relation->rd_rel->relam != HEAP_TABLE_AM_OID)))
            ereport(ERROR, (errcode(ERRCODE_FEATURE_NOT_SUPPORTED), errmsg("Recovery requires local heap tables without rewrite rules")));
        if (relation->trigdesc)
            for (int i = 0; i < relation->trigdesc->numtriggers; i++)
            {
                Trigger *trigger = &relation->trigdesc->triggers[i];
                SavedTrigger *entry = palloc(sizeof(*entry));
                *entry = (SavedTrigger){table,pstrdup(trigger->tgname),trigger->tgenabled}; saved = lappend(saved, entry);
            }
        table_close(relation, NoLock);
    }
    foreach(cell, target) execute(psprintf("ALTER TABLE ONLY %s DISABLE TRIGGER ALL", relation_name(lfirst_oid(cell))));
    return saved;
}

static void restore_triggers(List *saved)
{
    ListCell *cell;
    foreach(cell, saved)
    {
        SavedTrigger *entry = lfirst(cell);
        const char *action = entry->enabled == TRIGGER_DISABLED ? "DISABLE" :
            entry->enabled == TRIGGER_FIRES_ALWAYS ? "ENABLE ALWAYS" : entry->enabled == TRIGGER_FIRES_ON_REPLICA ? "ENABLE REPLICA" : "ENABLE";
        execute(psprintf("ALTER TABLE ONLY %s %s TRIGGER %s", relation_name(entry->table), action, quote_identifier(entry->name)));
    }
}

static void repair_rows(Oid root, List *target, TupleDesc desc, RecoveryResult *result)
{
    CommandCounterIncrement(); UpdateActiveSnapshotCommandId();
    List *deletes = NIL;
    ListCell *cell;
    foreach(cell, target)
    {
        Oid table = lfirst_oid(cell);
        if (get_rel_relkind(table) == RELKIND_PARTITIONED_TABLE) continue;
        RecoveryDeletePlan *entry = palloc(sizeof(*entry)); entry->table = table;
        entry->plan = SPI_prepare(psprintf("DELETE FROM ONLY %s WHERE ctid=$1", relation_name(table)), 1, (Oid[]){TIDOID});
        if (!entry->plan) elog(ERROR, "Cannot prepare deletion of extra rows");
        deletes = lappend(deletes, entry);
    }
    Portal cursor = SPI_cursor_open_with_args(nullptr, "SELECT physical_table,tid FROM pg_temp.imex_restore_extra", 0,
                                              nullptr, nullptr, nullptr, true, CURSOR_OPT_NO_SCROLL);
    for (;;)
    {
        SPI_cursor_fetch(cursor, true, 256);
        SPITupleTable *batch = SPI_tuptable; uint64 count = SPI_processed;
        if (!count) {if (batch) SPI_freetuptable(batch); break;}
        for (uint64 i = 0; i < count; i++)
        {
            bool null;
            Oid table = DatumGetObjectId(SPI_getbinval(batch->vals[i], batch->tupdesc, 1, &null));
            Datum tid = SPI_getbinval(batch->vals[i], batch->tupdesc, 2, &null);
            SPIPlanPtr plan = nullptr;
            foreach(cell, deletes)
            {
                RecoveryDeletePlan *entry = lfirst(cell);
                if (entry->table == table) {plan = entry->plan; break;}
            }
            if (!plan || SPI_execute_plan(plan, &tid, nullptr, false, 0) != SPI_OK_DELETE || SPI_processed != 1)
                elog(ERROR, "Cannot delete an extra recovery row");
            result->deleted++;
        }
        SPI_freetuptable(batch);
    }
    SPI_cursor_close(cursor);
    foreach(cell, deletes) SPI_freeplan(((RecoveryDeletePlan *)lfirst(cell))->plan);
    StringInfoData columns, parameters; initStringInfo(&columns); initStringInfo(&parameters);
    Oid *types = palloc(sizeof(Oid) * desc->natts);
    int *attributes = palloc(sizeof(int) * desc->natts); int nargs = 0;
    for (int i = 0; i < desc->natts; i++)
    {
        Form_pg_attribute a = TupleDescAttr(desc, i);
        if (a->attisdropped || a->attgenerated) continue;
        appendStringInfo(&columns, "%s%s", nargs ? "," : "", quote_identifier(NameStr(a->attname)));
        appendStringInfo(&parameters, "%s$%d", nargs ? "," : "", nargs+1);
        attributes[nargs] = i; types[nargs++] = a->atttypid;
    }
    char *insert = nargs ? psprintf("INSERT INTO %s(%s) OVERRIDING SYSTEM VALUE VALUES(%s)", relation_name(root), columns.data, parameters.data) :
                           psprintf("INSERT INTO %s DEFAULT VALUES", relation_name(root));
    SPIPlanPtr insert_plan = SPI_prepare(insert, nargs, types);
    if (!insert_plan) elog(ERROR, "Cannot prepare missing-row insertion");
    MemoryContext row_context = AllocSetContextCreate(CurrentMemoryContext, "recovery inserted row", ALLOCSET_DEFAULT_SIZES);
    cursor = SPI_cursor_open_with_args(nullptr, "SELECT payload,needed-seen FROM pg_temp.imex_restore_expected WHERE seen<needed", 0,
                                      nullptr, nullptr, nullptr, true, CURSOR_OPT_NO_SCROLL);
    for (;;)
    {
        SPI_cursor_fetch(cursor, true, 128);
        SPITupleTable *batch = SPI_tuptable; uint64 count = SPI_processed;
        if (!count) {if (batch) SPI_freetuptable(batch); break;}
        for (uint64 i = 0; i < count; i++)
        {
            CHECK_FOR_INTERRUPTS();
            MemoryContext previous = MemoryContextSwitchTo(row_context);
            bool null;
            bytea *payload = DatumGetByteaPP(SPI_getbinval(batch->vals[i], batch->tupdesc, 1, &null));
            int64 missing = DatumGetInt64(SPI_getbinval(batch->vals[i], batch->tupdesc, 2, &null));
            SerializedRowBuffer row = {(uint8 *)VARDATA_ANY(payload),VARSIZE_ANY_EXHDR(payload)};
            HeapTuple tuple = deserialize_table_row(desc, &row);
            Datum *values = palloc(sizeof(Datum) * desc->natts), *args = palloc(sizeof(Datum) * nargs);
            bool *nulls = palloc(sizeof(bool) * desc->natts); char *argnulls = palloc(nargs);
            heap_deform_tuple(tuple, desc, values, nulls);
            for (int a = 0; a < nargs; a++) {args[a] = values[attributes[a]]; argnulls[a] = nulls[attributes[a]] ? 'n' : ' ';}
            for (int64 n = 0; n < missing; n++)
            {
                CHECK_FOR_INTERRUPTS();
                if (SPI_execute_plan(insert_plan, args, argnulls, false, 0) != SPI_OK_INSERT || SPI_processed != 1)
                    elog(ERROR, "Cannot insert a missing recovery row");
                result->inserted++;
            }
            MemoryContextSwitchTo(previous); MemoryContextReset(row_context);
        }
        SPI_freetuptable(batch);
    }
    SPI_cursor_close(cursor); SPI_freeplan(insert_plan); MemoryContextDelete(row_context);
}

static void stage_archive(TupleDesc desc, const TableArchiveView *view)
{
    execute("CREATE TEMP TABLE imex_restore_expected(digest bytea PRIMARY KEY,payload bytea NOT NULL,needed bigint NOT NULL,seen bigint NOT NULL) ON COMMIT DROP");
    ArchiveLoader loader = {desc,AllocSetContextCreate(CurrentMemoryContext, "recovery archive row", ALLOCSET_DEFAULT_SIZES),
        SPI_prepare("INSERT INTO pg_temp.imex_restore_expected(digest,payload,needed,seen) VALUES($1,$2,1,0) "
        "ON CONFLICT(digest) DO UPDATE SET needed=imex_restore_expected.needed+1 "
        "WHERE imex_restore_expected.payload=EXCLUDED.payload", 2, (Oid[]){BYTEAOID,BYTEAOID}),view->table_hash};
    if (!loader.plan) elog(ERROR, "Cannot prepare archive staging");
    scan_table_archive(view, load_archive_row, &loader);
    SPI_freeplan(loader.plan); MemoryContextDelete(loader.row_context);
}

static void verify_recovery_archive(Oid table, TableArchiveView *view)
{
    uint8 hash[32]; HashElement element = {&table,sizeof(table)};
    if (!hash256(hash, &element, 1)) elog(ERROR, "Cannot hash recovery table");
    PG_TRY();
    {
        for (;;)
        {
            CHECK_FOR_INTERRUPTS();
            TableCopyProgress progress;
            if (!read_table_copy_progress(hash, &progress) ||
                (progress.status != TABLE_COPY_RUNNING && progress.status != TABLE_COPY_COMPLETE))
                ereport(ERROR, (errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
                    errmsg("Initial archive copy of %s is incomplete or failed; recovery cannot proceed", relation_name(table))));
            if (imex_integrity_error_code() != IMEX_ERR_POSTGRES_CORRUPTED)
                ereport(ERROR, (errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE), errmsg("An archive failure prevents recovery")));
            if (capture_table_archive(hash, view))
            {
                List *pending = table_archive_pending_xids(view);
                bool drained = pending == NIL;
                list_free(pending); release_table_archive_locks(view);
                if (drained && verify_table_recovery_source(hash, view, nullptr)) break;
            }
            if (view->data_limits) {pfree(view->data_limits); view->data_limits = nullptr;}
            wait_tick();
        }
    }
    PG_FINALLY(); {release_table_archive_locks(view);}
    PG_END_TRY();
    elog(LOG, "Recovery preflight archive verified: %s (all segments, trees, timestamps and row buffers)", relation_name(table));
}

static void verify_all_recovery_sources(const RecoveryJob *job, List *roots, List *sources)
{

    imex_verify_recovery_anchor(job->anchor_hash);
    recovery_anchor_verified = true;
    size_t count = verify_table_registry();
    List *current = registered_roots(count);
    if (!equal(current, roots))
        ereport(ERROR, (errcode(IMEX_ERR_POSTGRES_CORRUPTED), errmsg("Protected-table registry changed while recovery was waiting")));
    recovery_registry_verified = true;
    ListCell *cell;
    foreach(cell, sources)
    {
        RecoverySource *source = lfirst(cell);
        if (source->view.data_limits) {pfree(source->view.data_limits); source->view.data_limits = nullptr;}
        verify_recovery_archive(source->table, &source->view);
        source->archive_ok = true;

        if (source->view.data_limits)
        {
            uint64 *limits = MemoryContextAlloc(TopMemoryContext, sizeof(uint64) * source->view.segment_count);
            memcpy(limits, source->view.data_limits, sizeof(uint64) * source->view.segment_count);
            pfree(source->view.data_limits); source->view.data_limits = limits;
        }
    }
}

static void verify_all_sql_tables(List *sources, bool final)
{
    uint64 different = 0;
    ListCell *cell;
    foreach(cell, sources)
    {
        RecoverySource *source = lfirst(cell);
        Relation relation = table_open(source->table, AccessShareLock);
        List *family = append_family(NIL, source->table);
        if (SPI_connect() != SPI_OK_CONNECT) elog(ERROR, "Cannot compare recovery preflight rows");
        stage_archive(RelationGetDescr(relation), &source->view);
        uint64 extra;
        uint64 scanned = scan_original(source->table, family, false, &extra);
        CommandCounterIncrement(); UpdateActiveSnapshotCommandId();
        if (SPI_execute("SELECT coalesce(sum(needed-seen),0)::bigint FROM pg_temp.imex_restore_expected", true, 1) != SPI_OK_SELECT || SPI_processed != 1)
            elog(ERROR, "Cannot count preflight missing rows");
        bool null;
        uint64 missing = DatumGetInt64(SPI_getbinval(SPI_tuptable->vals[0], SPI_tuptable->tupdesc, 1, &null));
        if (!final)
        {source->scanned = scanned; source->missing = missing; source->extra = extra; source->sql_checked = true;}
        if (extra || missing) different++;
        elog(LOG, "Recovery %s SQL compared: %s (scanned %llu, missing %llu, extra %llu)", final ? "final" : "preflight", relation_name(source->table),
             (unsigned long long)scanned, (unsigned long long)missing, (unsigned long long)extra);
        execute("DROP TABLE pg_temp.imex_restore_expected");
        SPI_finish(); list_free(family); table_close(relation, NoLock);
    }

    if (final && different)
        ereport(ERROR, (errcode(IMEX_ERR_POSTGRES_CORRUPTED), errmsg("Final global verification still found SQL/archive differences; recovery is rolled back")));
    if (final)
        elog(LOG, "Recovery final verification completed: all %d protected tables match their verified archives", list_length(sources));
    else
        elog(LOG, "Recovery preflight completed: %d protected tables fully checked, %llu SQL tables differ; repair may start",
             list_length(sources), (unsigned long long)different);
}

static RecoveryResult recover(Oid table, List *target, TableArchiveView *view)
{
    RecoveryResult result = {0};
    Relation relation = table_open(table, AccessShareLock);
    TupleDesc desc = CreateTupleDescCopyConstr(RelationGetDescr(relation));
    if (relation->rd_rel->relkind == RELKIND_RELATION && list_length(target) != 1)
        ereport(ERROR, (errcode(ERRCODE_FEATURE_NOT_SUPPORTED), errmsg("Recovery of traditional inheritance tables is not supported")));
    if (SPI_connect() != SPI_OK_CONNECT) elog(ERROR, "Cannot connect recovery to SPI");
    Oid namespace = RelationGetNamespace(relation);
    char backup[NAMEDATALEN];
    for (unsigned n = 1;; n++)
    {
        char suffix[48];
        if (n == 1) strlcpy(suffix, "_compromised", sizeof(suffix));
        else snprintf(suffix, sizeof(suffix), "_compromised_%u", n);
        const char *original = RelationGetRelationName(relation);
        int length = pg_mbcliplen(original, strlen(original), NAMEDATALEN - 1 - strlen(suffix));
        snprintf(backup, sizeof(backup), "%.*s%s", length, original, suffix);
        if (!OidIsValid(get_relname_relid(backup, namespace))) break;
        if (n == UINT_MAX) elog(ERROR, "Cannot allocate a compromised table name");
    }
    char *backup_name = quote_qualified_identifier(get_namespace_name(namespace), backup);
    execute(psprintf("CREATE TABLE %s AS SELECT * FROM %s", backup_name, relation_name(table)));
    execute(psprintf("REVOKE ALL ON TABLE %s FROM PUBLIC", backup_name));
    result.backup = get_relname_relid(backup, namespace);
    table_close(relation, NoLock);
    stage_archive(desc, view);
    execute("CREATE TEMP TABLE imex_restore_extra(physical_table oid,tid tid) ON COMMIT DROP");
    uint64 extra;
    result.scanned = scan_original(table, target, true, &extra);

    repair_rows(table, target, desc, &result);
    CommandCounterIncrement(); UpdateActiveSnapshotCommandId();
    execute("UPDATE pg_temp.imex_restore_expected SET seen=0");
    scan_original(table, target, false, &extra);
    CommandCounterIncrement(); UpdateActiveSnapshotCommandId();
    if (extra || SPI_execute("SELECT 1 FROM pg_temp.imex_restore_expected WHERE seen<>needed LIMIT 1", true, 1) != SPI_OK_SELECT || SPI_processed)
        ereport(ERROR, (errcode(IMEX_ERR_POSTGRES_CORRUPTED), errmsg("Recovery output differs from the verified archive; changes are rolled back")));
    execute("DROP TABLE pg_temp.imex_restore_extra, pg_temp.imex_restore_expected");
    SPI_finish();
    return result;
}

static RecoveryResult recover_all(const RecoveryJob *job, List *sources, List *foreign_keys)
{
    RecoveryResult total = {0};
    List *damaged = NIL;
    ListCell *cell;
    foreach(cell, sources)
    {
        RecoverySource *source = lfirst(cell);
        total.scanned += source->scanned;
        if (source->missing || source->extra) damaged = append_family(damaged, source->table);
    }
    if (SPI_connect() != SPI_OK_CONNECT) elog(ERROR, "Cannot prepare global recovery");

    List *triggers = disable_triggers(damaged);
    foreach(cell, sources)
    {
        RecoverySource *source = lfirst(cell);
        if (!source->missing && !source->extra) continue;
        List *family = append_family(NIL, source->table);
        source->result = recover(source->table, family, &source->view);
        source->repaired = true; list_free(family);
        total.inserted += source->result.inserted; total.deleted += source->result.deleted;
        if (source->table == job->table) total.backup = source->result.backup;
    }
    restore_triggers(triggers);
    foreach(cell, foreign_keys)
    {
        RecoveryForeignKey *fk = lfirst(cell);
        Relation from = table_open(fk->fk, AccessShareLock), to = table_open(fk->pk, AccessShareLock);
        Trigger trigger = {.tgname = fk->name,.tgconstraint = fk->constraint,.tgconstrrelid = fk->pk};
        if (!RI_Initial_Check(&trigger, from, to))
            ereport(ERROR, (errcode(ERRCODE_FEATURE_NOT_SUPPORTED), errmsg("Cannot validate foreign key %s after recovery", fk->name)));
        table_close(from, NoLock); table_close(to, NoLock);
    }
    SPI_finish();
    return total;
}

PGDLLEXPORT void immutability_table_recovery_main(Datum argument)
{
    (void) argument;
    RecoveryJob job; memcpy(&job, MyBgworkerEntry->bgw_extra, sizeof(job));
    pqsignal(SIGTERM, die); BackgroundWorkerUnblockSignals();
    BackgroundWorkerInitializeConnectionByOid(job.database, job.user, 0);
    List *volatile held = NIL;
    List *volatile sources = NIL;
    RecoveryResult *result = MemoryContextAllocZero(TopMemoryContext, sizeof(*result));
    volatile bool claimed = false, source_verified = false, key_received = false, repair_committed = false;
    imex_internal_access_begin();
    PG_TRY();
    {
        imex_key_channel_receive(job.channel,job.provider); key_received = true;
        StartTransactionCommand(); XactLockTableWait(job.creator, nullptr, nullptr, XLTW_None);
        if (!TransactionIdDidCommit(job.creator)) {AbortCurrentTransaction(); imex_internal_access_end(); proc_exit(0);}
        PushActiveSnapshot(GetTransactionSnapshot());
        claimed = imex_recovery_claim();
        if (!claimed) ereport(ERROR, (errcode(ERRCODE_OBJECT_IN_USE), errmsg("Another recovery is waiting or running")));
        before_shmem_exit(recovery_lock_exit, (Datum)0);
        if (imex_integrity_error_code() != IMEX_ERR_POSTGRES_CORRUPTED)
            ereport(ERROR, (errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE), errmsg("Recovery is not authorized for an untrusted archive")));
        if (imex_archival_root(job.table) != job.table)
            ereport(ERROR, (errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE), errmsg("Recovery target is no longer a registered root")));
        size_t root_count = verify_table_registry();
        MemoryContext previous = MemoryContextSwitchTo(TopMemoryContext);
        List *target = append_family(NIL, job.table), *foreign_keys = NIL;
        List *roots = registered_roots(root_count);
        ListCell *cell;
        foreach(cell, roots)
        {
            RecoverySource *source = palloc0(sizeof(*source)); source->table = lfirst_oid(cell);
            source->name = relation_name(source->table);
            source->view.directory_fd = source->view.rotation_fd = -1;
            sources = lappend((List *)sources, source);
        }
        MemoryContextSwitchTo(previous);
        List *all = collect_locks(target, roots, &foreign_keys);
        status(&job, "waiting", nullptr, nullptr);
        PopActiveSnapshot(); CommitTransactionCommand();
        session_locks(target, (List **)&held);
        imex_recovery_freeze();

        release_locks((List **)&held); session_locks(all, (List **)&held);

        imex_lock_recovery_audits(roots);
        uint64 checkpoint = imex_integrity_checkpoint();
        StartTransactionCommand(); PushActiveSnapshot(GetTransactionSnapshot());
        verify_all_recovery_sources(&job, roots, (List *)sources);
        source_verified = true;
        verify_all_sql_tables((List *)sources, false);
        refresh_report((List *)sources, "preflight_complete", nullptr);
        status(&job, "recovering", nullptr, nullptr);
        PopActiveSnapshot(); CommitTransactionCommand();
        StartTransactionCommand(); PushActiveSnapshot(GetTransactionSnapshot());
        *result = recover_all(&job, (List *)sources, foreign_keys);
        source_verified = false;
        verify_all_recovery_sources(&job, roots, (List *)sources);
        source_verified = true;
        verify_all_sql_tables((List *)sources, true);
        imex_clear_recovery_private();
        if (imex_integrity_error_code() != IMEX_ERR_POSTGRES_CORRUPTED)
            ereport(ERROR, (errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE), errmsg("An archive failure interrupted recovery")));
        refresh_report((List *)sources, "verified", nullptr);
        status(&job, "recovering", nullptr, result);
        PopActiveSnapshot(); CommitTransactionCommand();
        repair_committed = true;
        if (!imex_recovery_clear_quarantine(checkpoint) || imex_integrity_failed())
            ereport(ERROR, (errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
                errmsg("Recovery committed, but a new integrity failure keeps all protected tables quarantined")));
        StartTransactionCommand(); PushActiveSnapshot(GetTransactionSnapshot());
        refresh_report((List *)sources, "ok", nullptr);
        status(&job, "ok", nullptr, result);
        PopActiveSnapshot(); CommitTransactionCommand();
        release_locks((List **)&held); imex_recovery_release();
        elog(LOG, "Recovery of table %u completed: backup %u, scanned %llu, inserted %llu, deleted %llu",
             job.table,result->backup,(unsigned long long)result->scanned,(unsigned long long)result->inserted,(unsigned long long)result->deleted);
    }
    PG_CATCH();
    {
        MemoryContextSwitchTo(TopMemoryContext);
        ErrorData *error = CopyErrorData(); FlushErrorState();
        imex_clear_recovery_private();
        ListCell *cell;
        foreach(cell, (List *)sources) release_table_archive_locks(&((RecoverySource *)lfirst(cell))->view);
        LockErrorCleanup(); AbortCurrentTransaction();
        if (!key_received)
        {
            ereport(LOG, (errmsg("Recovery key handoff for table %u failed: %s",job.table,error->message)));
            imex_internal_access_end(); proc_exit(1);
        }
        if (source_verified && error->sqlerrcode == ERRCODE_DATA_CORRUPTED) error->sqlerrcode = IMEX_ERR_POSTGRES_CORRUPTED;
        if (imex_classify_integrity_error(error)) imex_mark_integrity_error(error->sqlerrcode);
        release_locks((List **)&held);
        if (claimed) imex_recovery_release();
        StartTransactionCommand(); PushActiveSnapshot(GetTransactionSnapshot());
        refresh_report((List *)sources, repair_committed ? "quarantined" : "error", error->message);
        status(&job, "error", error->message, repair_committed ? result : nullptr);
        PopActiveSnapshot(); CommitTransactionCommand();
        ereport(LOG, (errmsg("Recovery of table %u failed: %s", job.table, error->message)));
        FreeErrorData(error);
    }
    PG_END_TRY();
    imex_internal_access_end(); proc_exit(0);
}
