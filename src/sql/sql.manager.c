#include "postgres.h"
#include "catalog/pg_type_d.h"
#include "executor/spi.h"
#include "fmgr.h"
#include "miscadmin.h"
#include "varatt.h"

#include <sql/sql.manager.h>
#include <integrity.h>

static int internal_spi_execute(const char *sql, bool read_only, long count)
{
    int result = 0;
    imex_internal_access_begin();
    PG_TRY();
    {
        result = SPI_execute(sql, read_only, count);
    }
    PG_FINALLY();
    {
        imex_internal_access_end();
    }
    PG_END_TRY();
    return result;
}

static int internal_spi_execute_with_args(const char *sql, int nargs, Oid *argtypes, Datum *values, const char *nulls,
    bool read_only, long count)
{
    int result = 0;
    imex_internal_access_begin();
    PG_TRY();
    {
        result = SPI_execute_with_args(sql, nargs, argtypes, values, nulls, read_only, count);
    }
    PG_FINALLY();
    {
        imex_internal_access_end();
    }
    PG_END_TRY();
    return result;
}

static bytea *hash_to_bytea(const uint8_t hash[PG_SHA256_DIGEST_LENGTH])
{
    if (!hash)
        ereport(ERROR, (errcode(ERRCODE_NULL_VALUE_NOT_ALLOWED), errmsg("Hash must not be null")));

    bytea *value = palloc(VARHDRSZ + PG_SHA256_DIGEST_LENGTH);
    SET_VARSIZE(value, VARHDRSZ + PG_SHA256_DIGEST_LENGTH);
    memcpy(VARDATA(value), hash, PG_SHA256_DIGEST_LENGTH);
    return value;
}

static void copy_hash_column(HeapTuple tuple, TupleDesc desc, int column, uint8_t hash[PG_SHA256_DIGEST_LENGTH])
{
    bool is_null;
    Datum datum = SPI_getbinval(tuple, desc, column, &is_null);
    if (is_null)
        ereport(ERROR, (errcode(IMEX_ERR_POSTGRES_CORRUPTED), errmsg("Stored hash must not be null")));

    bytea *value = DatumGetByteaPP(datum);
    if (VARSIZE_ANY_EXHDR(value) != PG_SHA256_DIGEST_LENGTH)
        ereport(ERROR, (errcode(IMEX_ERR_POSTGRES_CORRUPTED), errmsg("Stored hash must contain exactly 32 bytes")));

    memcpy(hash, VARDATA_ANY(value), PG_SHA256_DIGEST_LENGTH);
}

void sql_table_insert(const uint8_t oid_table_hash[PG_SHA256_DIGEST_LENGTH],const uint8_t hash[PG_SHA256_DIGEST_LENGTH])
{
    bytea *oid_value = hash_to_bytea(oid_table_hash);
    bytea *hash_value = hash_to_bytea(hash);

    if (SPI_connect() != SPI_OK_CONNECT)
        elog(ERROR, "Cannot connect to SPI to insert a locked table record");

    int result = internal_spi_execute_with_args(
        "INSERT INTO immutability_extension.list_locked_tables (oid_table_hash, hash) "
        "VALUES ($1, $2)",
        2,
        (Oid[]){BYTEAOID, BYTEAOID},
        (Datum[]){PointerGetDatum(oid_value), PointerGetDatum(hash_value)},
        nullptr,
        false,
        0
    );

    if (result != SPI_OK_INSERT || SPI_processed != 1)
        elog(ERROR, "Cannot insert a locked table record (SPI result: %d)", result);

    SPI_finish();
    pfree(oid_value);
    pfree(hash_value);
}

bool sql_table_get_last(SqlTableRecord *record)
{
    if (!record)
        ereport(ERROR, (errcode(ERRCODE_NULL_VALUE_NOT_ALLOWED), errmsg("Output record must not be null")));

    if (SPI_connect() != SPI_OK_CONNECT)
        elog(ERROR, "Cannot connect to SPI to read the last locked table record");

    int result = internal_spi_execute(
        "SELECT id, oid_table_hash, hash "
        "FROM immutability_extension.list_locked_tables ORDER BY id DESC LIMIT 1",
        false,
        1
    );

    if (result != SPI_OK_SELECT)
        elog(ERROR, "Cannot read the last locked table record (SPI result: %d)", result);

    bool found = SPI_processed != 0;
    SqlTableRecord last = {0};
    if (found)
    {
        HeapTuple tuple = SPI_tuptable->vals[0];
        TupleDesc desc = SPI_tuptable->tupdesc;
        bool is_null;
        Datum id = SPI_getbinval(tuple, desc, 1, &is_null);
        if (is_null)
            ereport(ERROR, (errcode(IMEX_ERR_POSTGRES_CORRUPTED), errmsg("Stored record ID must not be null")));

        last.id = DatumGetInt64(id);
        copy_hash_column(tuple, desc, 2, last.oid_table_hash);
        copy_hash_column(tuple, desc, 3, last.hash);
    }

    SPI_finish();
    if (found)
        *record = last;
    return found;
}

bool sql_table_exists(const uint8_t oid_table_hash[PG_SHA256_DIGEST_LENGTH])
{
    bytea *oid_value = hash_to_bytea(oid_table_hash);

    if (SPI_connect() != SPI_OK_CONNECT)
        elog(ERROR, "Cannot connect to SPI to find a locked table record");

    int result = internal_spi_execute_with_args(
        "SELECT 1 FROM immutability_extension.list_locked_tables "
        "WHERE oid_table_hash = $1 LIMIT 1",
        1,
        (Oid[]){BYTEAOID},
        (Datum[]){PointerGetDatum(oid_value)},
        nullptr,
        false,
        1
    );

    if (result != SPI_OK_SELECT)
        elog(ERROR, "Cannot find a locked table record (SPI result: %d)", result);

    bool found = SPI_processed != 0;
    SPI_finish();
    pfree(oid_value);
    return found;
}

void sql_table_verify(const TableChainRecord *records, size_t count)
{
    MemoryContext error_context = CurrentMemoryContext;
    PG_TRY();
    {
    if (!records && count != 0)
        elog(ERROR, "Chain records must not be null");
    if (SPI_connect() != SPI_OK_CONNECT)
        elog(ERROR, "Cannot connect to SPI to verify the locked table cache");
    int result = internal_spi_execute(
        "SELECT oid_table_hash, hash FROM immutability_extension.list_locked_tables ORDER BY id",
        true, 0);
    if (result != SPI_OK_SELECT)
        elog(ERROR, "Cannot read locked table records for verification");
    if (SPI_processed != count)
        ereport(ERROR, (errcode(IMEX_ERR_POSTGRES_CORRUPTED),
                       errmsg("SQL cache record count differs from the chain file: %llu versus %zu",
                              (unsigned long long) SPI_processed, count)));
    for (size_t i = 0; i < count; i++)
    {
        CHECK_FOR_INTERRUPTS();
        uint8_t oid_hash[PG_SHA256_DIGEST_LENGTH];
        uint8_t link_hash[PG_SHA256_DIGEST_LENGTH];
        copy_hash_column(SPI_tuptable->vals[i], SPI_tuptable->tupdesc, 1, oid_hash);
        copy_hash_column(SPI_tuptable->vals[i], SPI_tuptable->tupdesc, 2, link_hash);
        if (memcmp(oid_hash, records[i].oid_table_hash, sizeof(oid_hash)) != 0 ||
            memcmp(link_hash, records[i].hash, sizeof(link_hash)) != 0)
            ereport(ERROR, (errcode(IMEX_ERR_POSTGRES_CORRUPTED),
                           errmsg("SQL cache record %zu differs from the chain file", i + 1)));
    }
    SPI_finish();
    }
    PG_CATCH();
    {
        if (geterrcode() == ERRCODE_DATA_CORRUPTED)
        {
            MemoryContextSwitchTo(error_context);
            ErrorData *error = CopyErrorData();
            FlushErrorState();
            error->sqlerrcode = IMEX_ERR_POSTGRES_CORRUPTED;
            ReThrowError(error);
        }
        PG_RE_THROW();
    }
    PG_END_TRY();
}

void sql_table_sync(const TableChainRecord *records, size_t count)
{
    if (!records && count != 0)
        ereport(ERROR, (errcode(ERRCODE_NULL_VALUE_NOT_ALLOWED), errmsg("Chain records must not be null")));

    if (SPI_connect() != SPI_OK_CONNECT)
        elog(ERROR, "Cannot connect to SPI to synchronize locked table records");

    if (internal_spi_execute("LOCK TABLE immutability_extension.list_locked_tables IN EXCLUSIVE MODE", false, 0) != SPI_OK_UTILITY)
        elog(ERROR, "Cannot lock the locked table cache for synchronization");

    int result = internal_spi_execute(
        "SELECT oid_table_hash, hash FROM immutability_extension.list_locked_tables ORDER BY id",
        false, 0
    );
    if (result != SPI_OK_SELECT)
        elog(ERROR, "Cannot read locked table records for synchronization (SPI result: %d)", result);

    uint64 existing_count = SPI_processed;
    if (existing_count > count)
        ereport(ERROR, (errcode(IMEX_ERR_POSTGRES_CORRUPTED),
                       errmsg("SQL cache contains more records than the chain file")));

    for (uint64 i = 0; i < existing_count; i++)
    {
        uint8_t oid_hash[PG_SHA256_DIGEST_LENGTH];
        uint8_t link_hash[PG_SHA256_DIGEST_LENGTH];
        copy_hash_column(SPI_tuptable->vals[i], SPI_tuptable->tupdesc, 1, oid_hash);
        copy_hash_column(SPI_tuptable->vals[i], SPI_tuptable->tupdesc, 2, link_hash);
        if (memcmp(oid_hash, records[i].oid_table_hash, sizeof(oid_hash)) != 0 ||
            memcmp(link_hash, records[i].hash, sizeof(link_hash)) != 0)
            ereport(ERROR, (errcode(IMEX_ERR_POSTGRES_CORRUPTED),
                           errmsg("SQL cache record %llu differs from the chain file", (unsigned long long)(i + 1))));
    }

    SPI_finish();
    for (size_t i = (size_t)existing_count; i < count; i++)
        sql_table_insert(records[i].oid_table_hash, records[i].hash);
}
