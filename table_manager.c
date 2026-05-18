#include <stdio.h>
#include <threads.h>
#include <stdlib.h>
#include <string.h>
#include "table_manager.h"
#include "files_operation.h"
#include "crypto_key.h"
#include "postgres.h"
#include "fmgr.h"
#include "varatt.h"
#include "common/sha2.h"
#include "common/cryptohash.h"
#include "utils/fmgrprotos.h"
#include "utils/rel.h"
#include "access/heapam.h"
#include "utils/builtins.h"
#include "executor/spi.h"
#include "catalog/pg_type_d.h"
#include "utils/lsyscache.h"
#include "utils/jsonb.h"
#include "utils/date.h"
#include "utils/uuid.h"
#include "utils/numeric.h"

void hash_to_hex(const unsigned char *hash, char *out)
{
    for (int i = 0; i < PG_SHA256_DIGEST_LENGTH; i++)
        snprintf(out + i * 2, 3, "%02x", hash[i]);
    out[PG_SHA256_DIGEST_LENGTH * 2] = '\0';
}

bool check_table(const unsigned char *table_name)
{
    bool exists = false;

    bytea *raw = (bytea *) palloc(VARHDRSZ + PG_SHA256_DIGEST_LENGTH);
    SET_VARSIZE(raw, VARHDRSZ + PG_SHA256_DIGEST_LENGTH);
    memcpy(VARDATA(raw), table_name, PG_SHA256_DIGEST_LENGTH);

    SPI_connect();
    SPI_execute_with_args(
        "SELECT 1 FROM immutability_extension.lockguard_config "
        "WHERE table_name = $1 LIMIT 1",
        1,
        (Oid[]){BYTEAOID},
        (Datum[]){PointerGetDatum(raw)},
        NULL,
        true,
        1
    );

    exists = SPI_processed > 0;
    SPI_finish();
    return exists;
}

void hash_table(unsigned char *hash, Oid table_oid)
{
    const unsigned char *key = get_crypto_key();
    pg_cryptohash_ctx *ctx = pg_cryptohash_create(PG_SHA256);
    pg_cryptohash_init(ctx);
    pg_cryptohash_update(ctx, (const uint8_t *)&table_oid, sizeof(Oid));
    pg_cryptohash_update(ctx, key, 32);
    pg_cryptohash_final(ctx, hash, PG_SHA256_DIGEST_LENGTH);
    pg_cryptohash_free(ctx);
}

void create_stat_table(const char *path)
{
    Datum d = DirectFunctionCall1(to_regclass, CStringGetTextDatum("immutability_extension.lockguard_config"));
    Oid table_oid = DatumGetObjectId(d);
    const unsigned char *key = get_crypto_key();

    uint8_t hash[PG_SHA256_DIGEST_LENGTH];
    pg_cryptohash_ctx *ctx = pg_cryptohash_create(PG_SHA256);
    pg_cryptohash_init(ctx);
    pg_cryptohash_update(ctx, (const uint8_t *)&table_oid, sizeof(Oid));
    pg_cryptohash_update(ctx, key, 32);
    pg_cryptohash_final(ctx, hash, PG_SHA256_DIGEST_LENGTH);
    pg_cryptohash_free(ctx);

    uint8_t prev_hash[PG_SHA256_DIGEST_LENGTH] = {0};
    uint8_t new_hash[PG_SHA256_DIGEST_LENGTH];
    pg_cryptohash_ctx *ctx2 = pg_cryptohash_create(PG_SHA256);
    pg_cryptohash_init(ctx2);
    pg_cryptohash_update(ctx2, hash, PG_SHA256_DIGEST_LENGTH);
    pg_cryptohash_update(ctx2, prev_hash, 32);
    pg_cryptohash_final(ctx2, new_hash, PG_SHA256_DIGEST_LENGTH);
    pg_cryptohash_free(ctx2);

    FILE *f = fopen(path, "ab");
    type_list_table tl;
    memcpy(tl.oid, hash, PG_SHA256_DIGEST_LENGTH);
    memcpy(tl.hash, new_hash, PG_SHA256_DIGEST_LENGTH);
    fwrite(&tl, sizeof(tl), 1, f);
    fclose(f);

    bytea *raw = (bytea *) palloc(VARHDRSZ + PG_SHA256_DIGEST_LENGTH);
    SET_VARSIZE(raw, VARHDRSZ + PG_SHA256_DIGEST_LENGTH);
    memcpy(VARDATA(raw), hash, PG_SHA256_DIGEST_LENGTH);

    bytea *raw1 = (bytea *) palloc(VARHDRSZ + PG_SHA256_DIGEST_LENGTH);
    SET_VARSIZE(raw1, VARHDRSZ + PG_SHA256_DIGEST_LENGTH);
    memcpy(VARDATA(raw1), new_hash, PG_SHA256_DIGEST_LENGTH);

    SPI_connect();
    SPI_execute_with_args(
    "insert into immutability_extension.lockguard_config(table_name, hash) values($1, $2)",
        2,
        (Oid[]){BYTEAOID, BYTEAOID},
        (Datum[]){PointerGetDatum(raw), PointerGetDatum(raw1)},
        NULL,
        false,
        0
        );
    SPI_finish();
}

static bool calculation_final_hash()
{
    SPI_connect();
    SPI_execute(
        "SELECT table_name, hash FROM immutability_extension.lockguard_config ORDER BY id",
        true,
        0
    );

    uint8_t new_hash[PG_SHA256_DIGEST_LENGTH] = {0};

    for (uint64 i = 0; i < SPI_processed; i++)
    {
        pg_cryptohash_ctx *ctx = pg_cryptohash_create(PG_SHA256);
        pg_cryptohash_init(ctx);
        uint8_t hash[PG_SHA256_DIGEST_LENGTH];

        bool isnull;
        Datum d1 = SPI_getbinval(SPI_tuptable->vals[i], SPI_tuptable->tupdesc, 1, &isnull);
        Datum d2 = SPI_getbinval(SPI_tuptable->vals[i], SPI_tuptable->tupdesc, 2, &isnull);

        if (isnull)
        {
            continue;
        }

        bytea *table_name = DatumGetByteaP(d1);
        bytea *hash_table_c = DatumGetByteaP(d2);

        if (VARSIZE_ANY_EXHDR(table_name) != PG_SHA256_DIGEST_LENGTH ||
            VARSIZE_ANY_EXHDR(hash_table_c) != PG_SHA256_DIGEST_LENGTH)
        {
            SPI_finish();
            elog(WARNING, "Invalid data in lockguard_config");
            return false;
        }

        uint8_t *hash_table_8 = (uint8_t *) VARDATA(hash_table_c);

        pg_cryptohash_update(ctx, (uint8_t *) VARDATA(table_name), PG_SHA256_DIGEST_LENGTH);
        pg_cryptohash_update(ctx, new_hash, PG_SHA256_DIGEST_LENGTH);
        pg_cryptohash_final(ctx, hash, PG_SHA256_DIGEST_LENGTH);
        pg_cryptohash_free(ctx);

        if (!check_hash(hash, hash_table_8))
        {
            SPI_finish();
            elog(WARNING, "A change has been detected in the table list");
            // написать функцию востановления
            return false;
        }
        memcpy(new_hash, hash, PG_SHA256_DIGEST_LENGTH);
    }
    SPI_finish();
    return true;
}

bool check_hash(const unsigned char *old_hash, const unsigned char *new_hash)
{
    if (old_hash == NULL || new_hash == NULL)
        return false;
    return memcmp(new_hash, old_hash, PG_SHA256_DIGEST_LENGTH) == 0;
}

static uint32 get_value_size(Oid typid, Datum value)
{
    switch (typid)
    {
        case INT2OID:
            return 2;
        case INT4OID:
            return 4;
        case INT8OID:
            return 8;
        case FLOAT4OID:
            return 4;
        case FLOAT8OID:
            return 8;
        case BOOLOID:
            return 1;
        case UUIDOID:
            return 16;
        case DATEOID:
            return 4;
        case TIMEOID:
            return 8;
        case TIMESTAMPOID:
        case TIMESTAMPTZOID:
            return 8;
        case OIDOID:
            return 4;
        case TEXTOID:
        case VARCHAROID:
        case BPCHAROID:
        {
            text *t = DatumGetTextPP(value);
            uint32 size = 4 + VARSIZE_ANY_EXHDR(t);
            if ((Pointer)t != DatumGetPointer(value))
                pfree(t);
            return size;
        }
        case BYTEAOID:
        {
            bytea *b = DatumGetByteaPP(value);
            uint32 size = 4 + VARSIZE_ANY_EXHDR(b);

            if ((Pointer)b != DatumGetPointer(value))
                pfree(b);

            return size;
        }
        case JSONBOID:
        {
            Jsonb *jb = DatumGetJsonbP(value);
            uint32 size = VARSIZE_ANY_EXHDR(jb);
            if ((Pointer)jb != DatumGetPointer(value))
                pfree(jb);
            return size;
        }
        case NUMERICOID:
        {
            Numeric n = DatumGetNumeric(value);
            uint32 size = VARSIZE_ANY(n);

            if ((Pointer)n != DatumGetPointer(value))
                pfree(n);
            return size;
        }
        default:
        {
            bool isnull;
            Oid func;
            getTypeBinaryOutputInfo(typid, &func, &isnull);
            bytea *out = OidSendFunctionCall(func, value);
            uint32 size = VARSIZE_ANY_EXHDR(out);
            pfree(out);
            return size;
        }
    }
}

const uint8 *get_binary_representation(Oid typid, Datum value, uint32 *len)
{
    switch (typid)
    {
        case INT2OID:
        {
            int16 *v = palloc(sizeof(int16));
            *v = DatumGetInt16(value);
            *len = 2;
            return (uint8 *)v;
        }
        case INT4OID:
        {
            int32 *buf = palloc(sizeof(int32));
            *buf = DatumGetInt32(value);
            *len = 4;
            return (uint8 *)buf;
        }
        case INT8OID:
        {
            int64 *v = palloc(sizeof(uint64));
            *v = DatumGetInt64(value);
            *len = 8;
            return (uint8 *)v;
        }

        case OIDOID:
        {
            uint32 *v = palloc(sizeof(uint32));
            *v = DatumGetObjectId(value);
            *len = 4;
            return (uint8 *)v;
        }
        case FLOAT4OID:
        {
            float4 *v = palloc(sizeof(float4));
            *v = DatumGetFloat4(value);
            *len = 4;
            return (uint8 *)v;
        }
        case FLOAT8OID:
        {
            float8 *v = palloc(sizeof(float8));
            *v = DatumGetFloat8(value);
            *len = 8;
            return (uint8 *)v;
        }
        case BOOLOID:
        {
            uint8 *v = palloc(sizeof(int8));
            *v = DatumGetBool(value);
            *len = 1;
            return v;
        }
        case TEXTOID:
        case VARCHAROID:
        case BPCHAROID:
        {
            text *t = DatumGetTextPP(value);
            *len = VARSIZE_ANY_EXHDR(t);
            uint8 *buf = palloc(*len);
            memcpy(buf, VARDATA_ANY(t), *len);
            if ((Pointer)t != DatumGetPointer(value))
                pfree(t);
            return buf;
        }
        case BYTEAOID:
        {
            bytea *b = DatumGetByteaPP(value);
            *len = VARSIZE_ANY_EXHDR(b);
            uint8 *buf = palloc(*len);
            memcpy(buf, VARDATA_ANY(b), *len);
            if ((Pointer)b != DatumGetPointer(value))
                pfree(b);
            return buf;
        }
        case UUIDOID:
        {
            pg_uuid_t *u = DatumGetUUIDP(value);

            uint8 *buf = palloc(16);
            memcpy(buf, u->data, 16);

            *len = 16;

            if ((Pointer)u != DatumGetPointer(value))
                pfree(u);

            return buf;
        }
        case DATEOID:
        {
            int32 *v = palloc(sizeof(int32));
            *v = DatumGetDateADT(value);
            *len = 4;
            return (uint8 *)v;
        }
        case TIMEOID:
        case TIMESTAMPOID:
        case TIMESTAMPTZOID:
        {
            int64 *v = palloc(sizeof(int64));
            *v = DatumGetInt64(value);
            *len = 8;
            return (uint8 *)v;
        }
        case NUMERICOID:
        {
            Numeric n = DatumGetNumeric(value);
            Size sz = VARSIZE_ANY_EXHDR(n);

            uint8 *buf = palloc(sz);
            memcpy(buf, VARDATA_ANY(n), sz);

            *len = sz;
            if ((Pointer)n != DatumGetPointer(value))
                pfree(n);

            return buf;
        }
        case JSONBOID:
        {
            Jsonb *jb = DatumGetJsonbP(value);

            *len = VARSIZE_ANY(jb);

            uint8 *buf = palloc(*len);
            memcpy(buf, VARDATA_ANY(jb), *len);
            if ((Pointer)jb != DatumGetPointer(value))
                pfree(jb);

            return buf;
        }
        default:
        {
            bool isnull;
            Oid func;

            getTypeBinaryOutputInfo(typid, &func, &isnull);

            bytea *out = OidSendFunctionCall(func, value);
            *len = VARSIZE_ANY_EXHDR(out);
            uint8 *buf = palloc(*len);
            memcpy(buf, VARDATA_ANY(out), *len);
            pfree(out);

            return buf;
        }
    }
}

void row_insert(char *hash_oid_table, SegmentWriter *sw, TupleDesc desc, HeapTuple tuple, Datum *values, bool *nulls)
{
    heap_deform_tuple(tuple, desc, values, nulls);
    size_t total_size = 0;

    for (int i = 0; i < desc -> natts; i++)
    {
        total_size += sizeof(uint16);
        total_size += sizeof(Oid);
        total_size += sizeof(uint8);
        total_size += sizeof(uint32);

        if (!nulls[i])
        {
            total_size += get_value_size(TupleDescAttr(desc, i) -> atttypid, values[i]);
        }
    }

    uint8 *buffer = (uint8 *) palloc(total_size);
    uint32 offset = 0;

    for (int i = 0; i < desc -> natts; i++)
    {
        Oid typeid = TupleDescAttr(desc, i) -> atttypid;

        uint16 col = i;
        memcpy(buffer + offset, &col, sizeof(int16));
        offset += sizeof(uint16);
        memcpy(buffer + offset, &typeid, sizeof(Oid));
        offset += sizeof(Oid);
        uint8 isnull = nulls[i] ? 1 : 0;
        memcpy(buffer + offset, &isnull, sizeof(uint8));
        offset += sizeof(uint8);

        if (!nulls[i])
        {
            uint32 len;
            const uint8 *data = get_binary_representation(typeid, values[i], &len);
            memcpy(buffer + offset, &len, sizeof(uint32));
            offset += sizeof(uint32);
            memcpy(buffer + offset, data, len);
            offset += len;
            pfree((void *)data);
        }
        else
        {
            uint32 len = 0;
            memcpy(buffer + offset, &len, sizeof(uint32));
            offset += sizeof(uint32);
        }
    }
    segment_write_row(sw, hash_oid_table, buffer, offset);
    pfree(buffer);
    pfree(values);
    pfree(nulls);
}

static int thread_init_table(thread_type_table *table)
{
    Stored_init_file_dir(table -> hash_oid_table);

    Relation rel = table_open(table -> oid_table, AccessShareLock);
    TupleDesc desc = RelationGetDescr(rel);

    TableScanDesc scan = table_beginscan(rel, SnapshotAny, 0, NULL, 0);
    HeapTuple tuple;

    SegmentWriter *sw = palloc0(sizeof(SegmentWriter));
    sw -> sw = palloc0(sizeof(info_segment));
    segment_open(sw, table->hash_oid_table);

    while ((tuple = heap_getnext(scan, ForwardScanDirection)) != NULL)
    {
        Datum *values = (Datum *) palloc(desc -> natts * sizeof(Datum));
        bool *nulls = (bool *) palloc(desc -> natts * sizeof(bool));
        row_insert(table -> hash_oid_table, sw, desc, tuple, values, nulls);
    }
    segment_close(sw);
    pfree(sw -> sw);
    pfree(sw);
    table_endscan(scan);
    table_close(rel, AccessShareLock);
    return 0;
}

static void create_insert_trigger(Oid table_oid)
{
    Relation rel = table_open(table_oid, RowExclusiveLock);
    char *table_name = RelationGetRelationName(rel);
    StringInfoData buf;
    initStringInfo(&buf);

    char trig_name[256];

    snprintf(trig_name, sizeof(trig_name),
             "tringer_%u", table_oid);

    char *q_trigger = quote_identifier(trig_name);
    char *q_table = quote_identifier(table_name);

    appendStringInfo(&buf,
        "create trigger tringer_%s "
        "after insert on %s "
        "referencing new table as new_rows "
        "for each row "
        "execute function fn_stmt();",
        q_trigger,
        q_table
        );

    if (SPI_connect() != SPI_OK_CONNECT)
        elog(ERROR, "SPI_connect failed");

    if (SPI_execute(buf.data, false, 0) != SPI_OK_UTILITY)
        elog(ERROR, "CREATE TRIGGER failed: %s", buf.data);

    SPI_finish();
    table_close(rel, RowExclusiveLock);
}

void oid_table_add(const Oid *table_oid, const int count_oid)
{
    const unsigned char *key = get_crypto_key();
    char path[MAXPGPATH];
    get_path_file_list_table(path);
    FILE *f = fopen(path, "rb");
    type_list_table last;
    while (fread(&last, sizeof(type_list_table), 1, f) == 1){}
    fclose(f);

    if (!calculation_final_hash())
    {
        elog(WARNING, "The addition has been cancelled");
        return;
    }

    FILE *fi = fopen(path, "ab");
    if (fi == NULL)
        elog(ERROR, "cannot open file");
    uint8_t new_hash[PG_SHA256_DIGEST_LENGTH];

    SPI_connect();
    int ret = SPI_execute(
    "SELECT table_name, hash FROM immutability_extension.lockguard_config ORDER BY id DESC LIMIT 1;",
        true,
        0
    );

    if (ret != SPI_OK_SELECT)
    {
        SPI_finish();
        elog(ERROR, "SPI_execute failed");
    }

    if (SPI_tuptable == NULL)
    {
        SPI_finish();
        elog(ERROR, "SPI_tuptable is NULL");
    }

    if (SPI_processed <= 0)
    {
        SPI_finish();
        elog(ERROR, "No rows found");
    }

    bool isnull;

    Datum d = SPI_getbinval(
        SPI_tuptable->vals[0],
        SPI_tuptable->tupdesc,
        2,
        &isnull
    );

    if (isnull)
    {
        SPI_finish();
        elog(ERROR, "hash is NULL");
    }

    bytea *tmp = DatumGetByteaP(d);

    if (tmp == NULL)
    {
        SPI_finish();
        elog(ERROR, "bytea is NULL");
    }

    uint8_t *data = (uint8_t *) VARDATA(tmp);
    thrd_t *thread = malloc(sizeof(thrd_t) * count_oid);

    memcpy(new_hash, data, PG_SHA256_DIGEST_LENGTH);

    for (int i = 0; i < count_oid; i++)
    {
        Oid table = table_oid[i];
        if (!OidIsValid(table))
            continue;

        uint8_t hash_oid[PG_SHA256_DIGEST_LENGTH];
        uint8_t hash_new[PG_SHA256_DIGEST_LENGTH];

        // hash Oid
        pg_cryptohash_ctx *ctx = pg_cryptohash_create(PG_SHA256);
        pg_cryptohash_init(ctx);
        pg_cryptohash_update(ctx, (const uint8_t *)&table, sizeof(Oid));
        pg_cryptohash_update(ctx, key, 32);
        pg_cryptohash_final(ctx, hash_oid, PG_SHA256_DIGEST_LENGTH);
        pg_cryptohash_free(ctx);

        // hash
        pg_cryptohash_ctx *ctx1 = pg_cryptohash_create(PG_SHA256);
        pg_cryptohash_init(ctx1);
        pg_cryptohash_update(ctx1, hash_oid, PG_SHA256_DIGEST_LENGTH);
        pg_cryptohash_update(ctx1, new_hash, PG_SHA256_DIGEST_LENGTH);
        pg_cryptohash_final(ctx1, hash_new, PG_SHA256_DIGEST_LENGTH);
        pg_cryptohash_free(ctx1);



        bytea *raw = (bytea *) palloc(VARHDRSZ + PG_SHA256_DIGEST_LENGTH);
        SET_VARSIZE(raw, VARHDRSZ + PG_SHA256_DIGEST_LENGTH);
        memcpy(VARDATA(raw), hash_oid, PG_SHA256_DIGEST_LENGTH);

        bytea *raw2 = (bytea *) palloc(VARHDRSZ + PG_SHA256_DIGEST_LENGTH);
        SET_VARSIZE(raw2, VARHDRSZ + PG_SHA256_DIGEST_LENGTH);
        memcpy(VARDATA(raw2), hash_new, PG_SHA256_DIGEST_LENGTH);

        SPI_execute_with_args(
        "insert into immutability_extension.lockguard_config(table_name, hash) values($1, $2)",
        2,
            (Oid[]){BYTEAOID, BYTEAOID},
            (Datum[]){PointerGetDatum(raw), PointerGetDatum(raw2)},
            NULL,
            false,
            0
        );

        type_list_table tl;
        memcpy(tl.oid, hash_oid, PG_SHA256_DIGEST_LENGTH);
        memcpy(tl.hash, hash_new, PG_SHA256_DIGEST_LENGTH);
        fwrite(&tl, sizeof(type_list_table), 1, fi);

        char hex_name[PG_SHA256_DIGEST_LENGTH * 2 + 1];
        hash_to_hex(hash_oid, hex_name);

        create_insert_trigger(table);

        thread_type_table *table_type = palloc(sizeof(thread_type_table));
        table_type->oid_table = table;
        memcpy(table_type->hash_oid_table, hex_name, PG_SHA256_DIGEST_LENGTH * 2 + 1);
        thread_init_table(table_type);
        pfree(table_type);
    }
    SPI_finish();
}

static void hash_pair(const uint8 *a, const uint8 *b, uint8 out[32])
{
    pg_cryptohash_ctx *ctx = pg_cryptohash_create(PG_SHA256);
    pg_cryptohash_init(ctx);
    pg_cryptohash_update(ctx, a, PG_SHA256_DIGEST_LENGTH);
    pg_cryptohash_update(ctx, b, PG_SHA256_DIGEST_LENGTH);
    pg_cryptohash_final(ctx, out, PG_SHA256_DIGEST_LENGTH);
    pg_cryptohash_free(ctx);
}

static HashArray build_level(HashArray array)
{
    uint32 new_count = (array.count + 1) / 2;
    uint8 *out = malloc(new_count * HASH_SIZE);
    uint32 j = 0;

    for (uint32 i = 0; i < array.count; i += 2)
    {
        if (i + 1 < array.count)
        {
            hash_pair(array.data + i * HASH_SIZE,array.data + (i + 1) * HASH_SIZE, out + j * HASH_SIZE);
        }
        else
        {
            memcpy(out + j * HASH_SIZE,array.data + i * HASH_SIZE,HASH_SIZE);
        }
        j++;
    }
    free(array.data);
    return (HashArray){ out, new_count };
}

merkle_root build_merkle_tree(const char *hash_dir)
{
    HashArray level0 = load_all_segment_hashes(hash_dir);

    if (level0.count == 0)
    {
        level0.data = malloc(HASH_SIZE);
        memset(level0.data, 0, HASH_SIZE);
        level0.count = 1;
    }

    uint32 level = 0;
    char out_dir[1024];
    snprintf(out_dir, sizeof(out_dir), "%s/merkle", hash_dir);

    while (level0.count > 1)
    {
        level0 = build_level(level0);
        level++;
    }

    merkle_root r;
    memcpy(r.root, level0.data, HASH_SIZE);
    r.levels = level;
    free(level0.data);
    return r;
}