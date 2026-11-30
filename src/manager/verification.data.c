#include "postgres.h"
#include "access/table.h"
#include "access/tupconvert.h"
#include "executor/spi.h"
#include "lib/stringinfo.h"
#include "miscadmin.h"
#include "utils/builtins.h"
#include "utils/hsearch.h"
#include "utils/lsyscache.h"
#include "utils/rel.h"
#include "utils/snapmgr.h"
#include <crypto/crypto.manager.h>
#include <file/files.manager.h>
#include <manager/table.audit.h>
#include <integrity.h>

typedef struct SampleHash
{
    uint8 digest[PG_SHA256_DIGEST_LENGTH];
    uint64 required;
    uint64 seen;
    struct SampleHash *group;
} SampleHash;

typedef struct {HTAB *hashes; const uint8 *table_hash;} SampleContext;

pg_noreturn static void rethrow_sql_read_error(const uint8 *hash, TableArchiveView *view, MemoryContext context)
{
    MemoryContextSwitchTo(context);
    ErrorData *error = CopyErrorData();
    FlushErrorState();
    if (error->sqlerrcode == ERRCODE_DATA_CORRUPTED)
    {
        release_table_archive_locks(view);
        if (verify_table_recovery_source(hash, view, nullptr))
            error->sqlerrcode = IMEX_ERR_POSTGRES_CORRUPTED;
        else
        {
            error->sqlerrcode = ERRCODE_OBJECT_IN_USE;
            pfree(error->message);
            error->message = pstrdup("PostgreSQL corruption detected; recovery-source verification is busy, retrying");
        }
    }
    ReThrowError(error);
}

#define SQL_READ(statement) do { \
    MemoryContext sql_context = CurrentMemoryContext; \
    PG_TRY(_sql_read); { statement; } \
    PG_CATCH(_sql_read); { rethrow_sql_read_error(table_hash, view, sql_context); } \
    PG_END_TRY(_sql_read); \
} while (0)

static void match_archive_row(uint64 number, int fd, uint64 offset, uint32 size,
                              const uint8 *digest, void *argument)
{
    (void) number;
    SampleContext *sample = argument;
    SampleHash *entry = hash_search(sample->hashes, digest, HASH_FIND, nullptr);
    if (!entry) return;
    entry = entry->group;
    if (entry->seen >= entry->required)
        return;
    SerializedRowBuffer row = read_verified_archive_row(fd, offset, size, digest, sample->table_hash);
    pfree(row.data);
    entry->seen++;
}

bool imex_verify_table_data(Oid table_oid, uint64 *checked)
{
    *checked = 0;
    uint8 table_hash[PG_SHA256_DIGEST_LENGTH];
    HashElement element = {&table_oid, sizeof(table_oid)};
    if (!hash256(table_hash, &element, 1))
        elog(ERROR, "Cannot hash verification table OID");
    TableArchiveView *view = palloc0(sizeof(*view));
    view->directory_fd = view->rotation_fd = -1;
    bool complete = false;
    PG_TRY();
    {
        if (capture_table_archive(table_hash, view))
        {
            PushActiveSnapshot(GetLatestSnapshot());
            List *pending = table_archive_pending_xids(view);
            StringInfoData filter;
            initStringInfo(&filter);
            appendStringInfoString(&filter, "true");
            ListCell *cell;
            foreach(cell, pending)
                appendStringInfo(&filter, " AND t.xmin <> '%u'::pg_catalog.xid", lfirst_oid(cell));
            Relation relation = table_open(table_oid, AccessShareLock);
            char *name = quote_qualified_identifier(get_namespace_name(RelationGetNamespace(relation)),
                                                     RelationGetRelationName(relation));
            if (SPI_connect() != SPI_OK_CONNECT)
                elog(ERROR, "Cannot connect row verification to SPI");
            char *query = psprintf("SELECT count(*) FROM %s t WHERE %s", name, filter.data);
            int count_result;
            SQL_READ(count_result = SPI_execute(query, true, 1));
            if (count_result != SPI_OK_SELECT || SPI_processed != 1)
                elog(ERROR, "Cannot count verification population");
            bool is_null;
            uint64 population = DatumGetInt64(SPI_getbinval(SPI_tuptable->vals[0], SPI_tuptable->tupdesc, 1, &is_null));
            SPI_freetuptable(SPI_tuptable);
            uint64 cap = population / 4;
            uint64 low = 0, high = 0;
            if (cap)
            {
                uint32 seed;
                if (!pg_strong_random(&seed, sizeof(seed)))
                    elog(ERROR, "Cannot seed Mersenne Twister");
                ImexMt19937 random;
                imex_mt_seed(&random, seed);
                uint64 center = imex_mt_bounded(&random, population);
                uint64 radius_max = (cap - 1) / 2;
                uint64 radius = radius_max ? 1 + imex_mt_bounded(&random, radius_max) : 0;
                low = center > radius ? center - radius : 0;
                high = Min(population, center + radius + 1);
            }
            bool touches_tail = cap && high > population - population / 4;
            bool stable = (!touches_tail || pending == NIL) && (cap || pending == NIL);
            if (!touches_tail)
                release_table_archive_locks(view);
            if (stable)
            {
                HASHCTL control = {.keysize = PG_SHA256_DIGEST_LENGTH, .entrysize = sizeof(SampleHash)};
                HTAB *sample = hash_create("immutability sampled row hashes", 1024, &control, HASH_ELEM | HASH_BLOBS);
                if (cap)
                {
                    query = psprintf("SELECT t.* FROM %s t WHERE %s "
                                     "ORDER BY pg_catalog.age(t.xmin) DESC, t.tableoid, t.ctid "
                                     "OFFSET %llu LIMIT %llu", name, filter.data,
                                     (unsigned long long) low, (unsigned long long)(high - low));
                    Portal cursor;
                    SQL_READ(cursor = SPI_cursor_open_with_args(nullptr, query, 0, nullptr, nullptr, nullptr,
                                                               true, CURSOR_OPT_NO_SCROLL));
                    if (!cursor) elog(ERROR, "Cannot open verification sample cursor");
                    for (;;)
                    {
                        CHECK_FOR_INTERRUPTS();
                        SQL_READ(SPI_cursor_fetch(cursor, true, 256));
                        SPITupleTable *batch = SPI_tuptable;
                        uint64 fetched = SPI_processed;
                        if (!fetched)
                        {
                            if (batch) SPI_freetuptable(batch);
                            break;
                        }
                        TupleConversionMap *map = convert_tuples_by_name(batch->tupdesc, RelationGetDescr(relation));
                        for (uint64 i = 0; i < fetched; i++)
                        {
                            HeapTuple tuple = map ? execute_attr_map_tuple(batch->vals[i], map) : batch->vals[i];
                            SerializedRowBuffer row = serialize_table_row(batch->tupdesc, batch->vals[i]);
                            uint8 digest[PG_SHA256_DIGEST_LENGTH];
                            HashElement row_element = {row.data, row.size};
                            if (!hash256(digest, &row_element, 1)) elog(ERROR, "Cannot hash sampled row");
                            bool found;
                            SampleHash *entry = hash_search(sample, digest, HASH_ENTER, &found);
                            if (!found)
                            {
                                entry->required = entry->seen = 0;
                                entry->group = entry;
                            }
                            entry->required++;
                            if (map)
                            {
                                pfree(row.data);
                                row = serialize_table_row(RelationGetDescr(relation), tuple);
                                HashElement physical = {row.data, row.size};
                                if (!hash256(digest, &physical, 1)) elog(ERROR, "Cannot hash physical sampled row");
                                SampleHash *alias = hash_search(sample, digest, HASH_ENTER, &found);
                                if (!found)
                                {
                                    alias->required = alias->seen = 0;
                                    alias->group = entry;
                                }
                                else if (alias->group != entry)
                                    ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Inconsistent archived row encodings")));
                            }
                            (*checked)++;
                            pfree(row.data);
                            if (map) heap_freetuple(tuple);
                        }
                        if (map) free_conversion_map(map);
                        SPI_freetuptable(batch);
                    }
                    SPI_cursor_close(cursor);
                    if (*checked != high - low)
                        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Verification sample size changed inside a snapshot")));
                }
                SampleContext sample_context = {sample,table_hash};
                uint64 archived = scan_table_archive(view, match_archive_row, &sample_context);
                const char *mismatch = !pending && archived != population ?
                    "Archived and PostgreSQL row counts differ" : nullptr;
                HASH_SEQ_STATUS scan;
                hash_seq_init(&scan, sample);
                SampleHash *entry;
                while ((entry = hash_seq_search(&scan)))
                    if (entry->group == entry && entry->seen != entry->required)
                        mismatch = "Sampled PostgreSQL rows do not match archived content";
                hash_destroy(sample);
                if (mismatch)
                {
                    release_table_archive_locks(view);
                    if (verify_table_recovery_source(table_hash, view, nullptr))
                        ereport(ERROR, (errcode(IMEX_ERR_POSTGRES_CORRUPTED), errmsg("%s", mismatch)));
                }
                else complete = true;
            }
            SPI_finish();
            table_close(relation, AccessShareLock);
            PopActiveSnapshot();
        }
    }
    PG_FINALLY();
    {
        release_table_archive_locks(view);
    }
    PG_END_TRY();
    return complete;
}
