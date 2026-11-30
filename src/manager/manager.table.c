#include <stdio.h>
#include <threads.h>
#include <stdlib.h>
#include <string.h>
#include <file/files.manager.h>
#include "postgres.h"
#include "common/sha2.h"
#include "catalog/namespace.h"
#include "storage/lmgr.h"
#include "utils/rel.h"
#include "access/heapam.h"
#include "utils/lsyscache.h"
#include "utils/memutils.h"
#include "utils/snapmgr.h"
#include "miscadmin.h"

#include <crypto/crypto.manager.h>
#include <key/key.manager.h>
#include <sql/sql.manager.h>
#include <timestamp/timestamp.h>
#include <manager/table.worker.h>
#include <manager/table.manager.h>
#include <integrity.h>
#include <sys/file.h>
#include <unistd.h>

typedef struct
{
    FILE *table;
    FILE *timestamp;
    TsaBuffer response;
    off_t table_size;
    off_t timestamp_size;
    bool partial_write;
} TableAppendState;

static void verify_existing_table_chain(TableAppendState *state, TableChainRecord *last)
{
    const size_t record_size = sizeof(last->oid_table_hash) + sizeof(last->hash) + sizeof(last->timestamp_offset);
    size_t count = (size_t)(state->table_size / (off_t)record_size);
    if (count == 0 || count > MaxAllocSize / sizeof(TableChainRecord) ||
        count > MaxAllocSize / sizeof(HashChainLink) || count > MaxAllocSize / sizeof(TsaBuffer) ||
        (uint64)state->timestamp_size > MaxAllocSize)
        ereport(ERROR, (errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED), errmsg("Chain files are too large to verify")));

    TableChainRecord *records = palloc0(count * sizeof(*records));
    HashChainLink *links = palloc0(count * sizeof(*links));
    TsaBuffer *timestamps = palloc0(count * sizeof(*timestamps));
    unsigned char *timestamp_data = palloc((Size)state->timestamp_size);

    if (fseeko(state->table, 0, SEEK_SET) != 0 || fseeko(state->timestamp, 0, SEEK_SET) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot seek chain files for verification: %m")));

    for (size_t i = 0; i < count; i++)
    {
        CHECK_FOR_INTERRUPTS();
        if (fread(records[i].oid_table_hash, 1, sizeof(records[i].oid_table_hash), state->table) != sizeof(records[i].oid_table_hash) ||
            fread(records[i].hash, 1, sizeof(records[i].hash), state->table) != sizeof(records[i].hash) ||
            fread(&records[i].timestamp_offset, 1, sizeof(records[i].timestamp_offset), state->table) != sizeof(records[i].timestamp_offset))
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot read chain record for verification: %m")));
    }
    if (fread(timestamp_data, 1, (size_t)state->timestamp_size, state->timestamp) != (size_t)state->timestamp_size)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot read timestamp file for verification: %m")));

    for (size_t i = 0; i < count; i++)
    {
        uint64 start = records[i].timestamp_offset;
        uint64 end = i + 1 < count ? records[i + 1].timestamp_offset : (uint64)state->timestamp_size;
        if ((i == 0 && start != 0) || start >= end || end > (uint64)state->timestamp_size)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED),
                           errmsg("Invalid timestamp boundaries for chain record %zu", i + 1)));

        timestamps[i] = (TsaBuffer){timestamp_data + (size_t)start, (size_t)(end - start)};
        links[i] = (HashChainLink){
            {records[i].oid_table_hash, sizeof(records[i].oid_table_hash)},
            records[i].hash,
            &timestamps[i]
        };
    }

    uint8_t empty_hash[PG_SHA256_DIGEST_LENGTH];
    uint8_t zero_oid_hash[PG_SHA256_DIGEST_LENGTH] = {0};
    if (!hash256(empty_hash, nullptr, 0) ||
        memcmp(records[0].oid_table_hash, zero_oid_hash, sizeof(zero_oid_hash)) != 0 ||
        memcmp(records[0].hash, empty_hash, sizeof(empty_hash)) != 0 ||
        !verifyRFC3161(&timestamps[0], empty_hash, nullptr))
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid timestamped initial state of the table list")));

    if (count > 1)
    {
        size_t invalid_index;
        if (!verify_chain(links + 1, count - 1, records[0].hash, records[count - 1].hash, nullptr, &invalid_index))
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED),
                           errmsg("Chain verification failed at table record %zu", invalid_index + 1)));
    }
    sql_table_verify(records + 1, count - 1);

    *last = records[count - 1];
    pfree(timestamp_data);
    pfree(timestamps);
    pfree(links);
    pfree(records);

    if (fseeko(state->table, 0, SEEK_END) != 0 || fseeko(state->timestamp, 0, SEEK_END) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot seek chain files after verification: %m")));
}

size_t verify_table_registry()
{
    MemoryContext error_context = CurrentMemoryContext;
    Oid namespace_oid = get_namespace_oid("immutability_extension", false);
    Oid cache_oid = get_relname_relid("list_locked_tables", namespace_oid);
    if (!OidIsValid(cache_oid))
        elog(ERROR, "Locked table cache is not initialized");
    LockRelationOid(cache_oid, ShareLock);
    PushActiveSnapshot(GetLatestSnapshot());
    TableAppendState *state = palloc0(sizeof(*state));
    char table_path[MAXPGPATH], timestamp_path[MAXPGPATH];
    get_path_table_hash(table_path);
    get_path_table_time_spend(timestamp_path);
    size_t count = 0;
    PG_TRY();
    {
        state->table = fopen(table_path, "rb");
        if (!state->table)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open table chain file: %m"),
                           errhint("Initialize the archive with SELECT public.init().")));
        if (flock(fileno(state->table), LOCK_SH) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot lock table chain file: %m")));
        state->timestamp = fopen(timestamp_path, "rb");
        if (!state->timestamp)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open timestamp file: %m")));
        if (fseeko(state->table, 0, SEEK_END) != 0 || fseeko(state->timestamp, 0, SEEK_END) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect chain files: %m")));
        state->table_size = ftello(state->table);
        state->timestamp_size = ftello(state->timestamp);
        const size_t record_size = 72;
        if (state->table_size < (off_t) record_size || state->timestamp_size <= 0 ||
            state->table_size % record_size != 0)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Chain files are incomplete")));
        TableChainRecord last;
        verify_existing_table_chain(state, &last);
        count = state->table_size / record_size - 1;
    }
    PG_CATCH();
    {
        if (state->timestamp)
            fclose(state->timestamp);
        if (state->table)
            fclose(state->table);
        pfree(state);
        PopActiveSnapshot();
        imex_rethrow_integrity_error(error_context);
    }
    PG_END_TRY();
    fclose(state->timestamp);
    fclose(state->table);
    pfree(state);
    PopActiveSnapshot();
    return count;
}

void new_oid_table_add(const Oid *tables_oid, const int count_oid)
{
    if (imex_recovery_active())
        ereport(ERROR, (errcode(ERRCODE_OBJECT_IN_USE), errmsg("Protected-table registration is paused during recovery")));
    MemoryContext error_context = CurrentMemoryContext;
    if (count_oid < 0 || (!tables_oid && count_oid != 0))
        ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE), errmsg("Invalid table OID list")));
    if (count_oid == 0)
        return;

    Oid namespace_oid = get_namespace_oid("immutability_extension", false);
    Oid cache_oid = get_relname_relid("list_locked_tables", namespace_oid);
    if (!OidIsValid(cache_oid))
        ereport(ERROR, (errcode(ERRCODE_UNDEFINED_TABLE), errmsg("Locked table cache is not initialized")));
    LockRelationOid(cache_oid, ExclusiveLock);

    char path_hash[MAXPGPATH];
    char path_timestamp[MAXPGPATH];
    get_path_table_hash(path_hash);
    get_path_table_time_spend(path_timestamp);

    TableAppendState *state = palloc0(sizeof(*state));
    PG_TRY();
    {
        state->table = fopen(path_hash, "r+b");
        if (!state->table)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open table chain file: %m")));
        if (flock(fileno(state->table), LOCK_EX) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot lock table chain file: %m")));

        state->timestamp = fopen(path_timestamp, "r+b");
        if (!state->timestamp)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open timestamp file: %m")));

        TableChainRecord last = {0};
        const size_t record_size = sizeof(last.oid_table_hash) + sizeof(last.hash) + sizeof(last.timestamp_offset);
        if (fseeko(state->table, 0, SEEK_END) != 0 || fseeko(state->timestamp, 0, SEEK_END) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot seek chain files: %m")));

        state->table_size = ftello(state->table);
        state->timestamp_size = ftello(state->timestamp);
        if (state->table_size < (off_t)record_size || state->timestamp_size <= 0 ||
            state->table_size % (off_t)record_size != 0)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Chain files are incomplete")));

        verify_existing_table_chain(state, &last);

        for (int i = 0; i < count_oid; i++)
        {
            Oid table_oid = tables_oid[i];
            if (!OidIsValid(table_oid))
                continue;
            imex_public_key();

            TableChainRecord record = {0};
            HashElement oid_element = {&table_oid, sizeof(table_oid)};
            if (!hash256(record.oid_table_hash, &oid_element, 1))
                elog(ERROR, "Cannot calculate hash of table OID %u", table_oid);

            uint8_t imprint[PG_SHA256_DIGEST_LENGTH];
            HashElement imprint_elements[] = {
                {last.hash, sizeof(last.hash)},
                {record.oid_table_hash, sizeof(record.oid_table_hash)}
            };
            if (!hash256(imprint, imprint_elements, lengthof(imprint_elements)))
                elog(ERROR, "Cannot calculate timestamp imprint for table OID %u", table_oid);

            state->response = requestRFC3161(imprint);
            uint8_t signature_hash[PG_SHA256_DIGEST_LENGTH];
            if (!tsa_extract_hash(&state->response, signature_hash))
                elog(ERROR, "Cannot extract TSA signature hash for table OID %u", table_oid);

            HashElement link_elements[] = {
                {last.hash, sizeof(last.hash)},
                {record.oid_table_hash, sizeof(record.oid_table_hash)},
                {signature_hash, sizeof(signature_hash)}
            };
            if (!hash256(record.hash, link_elements, lengthof(link_elements)))
                elog(ERROR, "Cannot calculate chain link hash for table OID %u", table_oid);
            record.timestamp_offset = (uint64)state->timestamp_size;

            HashChainLink new_link = {
                {record.oid_table_hash, sizeof(record.oid_table_hash)},
                record.hash,
                &state->response
            };
            if (!verify_chain_link(&new_link, last.hash, nullptr))
                elog(ERROR, "New chain link verification failed for table OID %u", table_oid);

            init_table_file_system(record.oid_table_hash);
            install_table_insert_trigger(table_oid);

            state->partial_write = true;
            if (fwrite(state->response.data, 1, state->response.size, state->timestamp) != state->response.size ||
                fflush(state->timestamp) != 0 || fsync(fileno(state->timestamp)) != 0)
                ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot append timestamp response: %m")));

            if (fwrite(record.oid_table_hash, 1, sizeof(record.oid_table_hash), state->table) != sizeof(record.oid_table_hash) ||
                fwrite(record.hash, 1, sizeof(record.hash), state->table) != sizeof(record.hash) ||
                fwrite(&record.timestamp_offset, 1, sizeof(record.timestamp_offset), state->table) != sizeof(record.timestamp_offset) ||
                fflush(state->table) != 0 || fsync(fileno(state->table)) != 0)
                ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot append chain record: %m")));

            off_t table_end = ftello(state->table);
            off_t timestamp_end = ftello(state->timestamp);
            if (table_end < 0 || timestamp_end < 0)
                ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot read chain file positions: %m")));
            state->table_size = table_end;
            state->timestamp_size = timestamp_end;
            state->partial_write = false;

            sql_table_insert(record.oid_table_hash, record.hash);
            start_table_recording(table_oid);
            last = record;
            free(state->response.data);
            state->response = (TsaBuffer){0};
        }

        FILE *file = state->timestamp;
        state->timestamp = nullptr;
        if (fclose(file) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot close timestamp file: %m")));
        file = state->table;
        state->table = nullptr;
        if (fclose(file) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot close chain file: %m")));
    }
    PG_CATCH();
    {
        free(state->response.data);
        if (state->timestamp)
            fclose(state->timestamp);
        if (state->table)
            fclose(state->table);

        if (state->partial_write)
        {
            if (truncate(path_timestamp, state->timestamp_size) != 0)
                ereport(WARNING, (errmsg("Cannot remove partial timestamp response: %m")));
            if (truncate(path_hash, state->table_size) != 0)
                ereport(WARNING, (errmsg("Cannot remove partial chain record: %m")));
        }
        pfree(state);
        imex_rethrow_integrity_error(error_context);
    }
    PG_END_TRY();
    pfree(state);
}
