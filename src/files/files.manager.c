#include "postgres.h"
#include "miscadmin.h"

#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <unistd.h>
#include <dirent.h>
#include "utils/memutils.h"
#include "common/cryptohash.h"
#include "access/htup_details.h"

#include <file/files.manager.h>
#include <crypto/crypto.manager.h>
#include <key/key.manager.h>
#include <timestamp/timestamp.h>

typedef struct
{
    int lock_fd;
    int archive_lock_fd;
    int rotation_lock_fd;
    int meta_fd;
    int data_fd;
    int timestamp_fd;
    int temporary_fd;
    char directory[MAXPGPATH];
    uint8 table_hash[PG_SHA256_DIGEST_LENGTH];
    char meta_path[MAXPGPATH];
    char temporary_path[MAXPGPATH];
    char data_path[MAXPGPATH];
    char timestamp_path[MAXPGPATH];
    TsaBuffer response;
    uint64 previous_data_size;
    uint64 previous_timestamp_size;
    bool new_data_file;
    bool new_timestamp_file;
    bool data_write_started;
    bool meta_replaced;
} TableRecordState;

typedef struct
{
    uint64 start;
    uint64 timestamp_end;
    uint64 anchors;
    uint32 leaves;
    int64_t day;
    uint8 previous[PG_SHA256_DIGEST_LENGTH];
} SegmentAnchors;

static int audit_try_lock(const char *directory, const char *name);
static SegmentAnchors verify_segment_anchors(TableRecordState *state, uint64 segment,
    uint64 data_size, uint64 timestamp_size, const char *ca_file);
static void check_anchor_day(const SegmentAnchors *anchors, int64_t today);
static void finalize_table_segments_internal(const uint8_t *table_hash, const char *ca_file, bool bootstrap);

static bool make_path(char path[MAXPGPATH], const char *relative_path)
{
    if (!DataDir)
    {
        errno = EINVAL;
        return false;
    }

    int length = snprintf(path, MAXPGPATH, "%s/%s/%s", DataDir, IMEX_DIR, relative_path);
    if (length < 0 || length >= MAXPGPATH)
    {
        errno = ENAMETOOLONG;
        return false;
    }
    return true;
}

void get_path_table_hash(char *path_file)
{
    if (!make_path(path_file, NAME_DIR_TABLE_LIST "/" NAME_FILE_LIST_TABLE))
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot construct table hash file path: %m")));
}

void get_path_table_time_spend(char *path_file)
{
    if (!make_path(path_file, NAME_DIR_TABLE_LIST "/" NAME_FILE_LIST_TIMESTAMP))
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot construct timestamp file path: %m")));
}

static void ensure_directory(const char *path)
{
    if (mkdir(path, 0700) == 0)
        return;

    if (errno == EEXIST)
    {
        struct stat info;
        if (stat(path, &info) == 0 && S_ISDIR(info.st_mode))
            return;
        errno = ENOTDIR;
    }
    ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot create directory \"%s\": %m", path)));
}

FILE *open_file(const char *path, const char *mode)
{
    char path_work[MAXPGPATH];
    if (!make_path(path_work, path))
        return nullptr;
    return fopen(path_work, mode);
}

void init_file_system()
{
    char directory[MAXPGPATH];
    if (!make_path(directory, ""))
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot construct extension directory path: %m")));
    ensure_directory(directory);

    if (!make_path(directory, NAME_DIR_TABLE_LIST))
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot construct table directory path: %m")));
    ensure_directory(directory);

    const char *files[] = {
        NAME_DIR_TABLE_LIST "/" NAME_FILE_LIST_TABLE,
        NAME_DIR_TABLE_LIST "/" NAME_FILE_LIST_TIMESTAMP
    };
    for (size_t i = 0; i < lengthof(files); i++)
    {
        FILE *file = open_file(files[i], "ab");
        if (!file)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot create file \"%s\": %m", files[i])));
        if (fclose(file) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot close file \"%s\": %m", files[i])));
    }
}

static void make_child_path(char path[MAXPGPATH], const char *parent, const char *name)
{
    int length = snprintf(path, MAXPGPATH, "%s/%s", parent, name);
    if (length < 0 || length >= MAXPGPATH)
        ereport(ERROR, (errcode(ERRCODE_NAME_TOO_LONG), errmsg("Table storage path is too long")));
}

void init_table_file_system(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH])
{
    if (!table_hash)
        ereport(ERROR, (errcode(ERRCODE_NULL_VALUE_NOT_ALLOWED), errmsg("Table hash must not be null")));

    char hash_name[PG_SHA256_DIGEST_LENGTH * 2 + 1];
    hash256_to_hex(table_hash, hash_name);

    char directory[MAXPGPATH];
    if (!make_path(directory, ""))
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot construct extension directory path: %m")));
    ensure_directory(directory);
    if (!make_path(directory, TABLE_DIR))
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot construct table storage path: %m")));
    ensure_directory(directory);

    char relative_path[sizeof(TABLE_DIR) + sizeof(hash_name)];
    snprintf(relative_path, sizeof(relative_path), "%s/%s", TABLE_DIR, hash_name);
    if (!make_path(directory, relative_path))
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot construct hashed table directory path: %m")));
    ensure_directory(directory);

    char child_path[MAXPGPATH];
    const char *subdirectories[] = {NAME_DIR_TREE, NAME_DIR_DATA, NAME_DIR_TIMESTAMP};
    for (size_t i = 0; i < lengthof(subdirectories); i++)
    {
        make_child_path(child_path, directory, subdirectories[i]);
        ensure_directory(child_path);
    }

    make_child_path(child_path, directory, NAME_FILE_META);
    int fd = open(child_path, O_WRONLY | O_CREAT, 0600);
    if (fd < 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot create metadata file \"%s\": %m", child_path)));

    struct stat info;
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode))
    {
        close(fd);
        ereport(ERROR, (errcode(ERRCODE_WRONG_OBJECT_TYPE), errmsg("Metadata path must refer to a regular file")));
    }
    if (close(fd) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot close metadata file \"%s\": %m", child_path)));
}

static TableRecordState *new_record_state(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH])
{
    TableRecordState *state = palloc0(sizeof(*state));
    memcpy(state->table_hash, table_hash, sizeof(state->table_hash));
    state->lock_fd = state->archive_lock_fd = state->meta_fd = state->data_fd = state->timestamp_fd = state->temporary_fd = -1;
    state->rotation_lock_fd = -1;
    char hash_name[PG_SHA256_DIGEST_LENGTH * 2 + 1];
    hash256_to_hex(table_hash, hash_name);
    char relative_path[sizeof(TABLE_DIR) + sizeof(hash_name)];
    snprintf(relative_path, sizeof(relative_path), "%s/%s", TABLE_DIR, hash_name);
    if (!make_path(state->directory, relative_path))
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot construct table storage path: %m")));
    make_child_path(state->meta_path, state->directory, NAME_FILE_META);
    make_child_path(state->temporary_path, state->directory, NAME_FILE_META ".tmp");
    return state;
}

static void lock_table_storage(TableRecordState *state, int mode)
{

    state->lock_fd = open(state->directory, O_RDONLY | O_DIRECTORY);
    if (state->lock_fd < 0 || flock(state->lock_fd, mode) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot lock table storage: %m")));
}

static int lock_named_table_file(const TableRecordState *state, const char *name)
{
    char path[MAXPGPATH];
    make_child_path(path, state->directory, name);
    int fd = open(path, O_RDWR | O_CREAT, 0600);
    if (fd < 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open table lock file: %m")));
    if (flock(fd, LOCK_EX) != 0)
    {
        int saved_errno = errno;
        close(fd);
        errno = saved_errno;
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot acquire table lock: %m")));
    }
    return fd;
}

static void sync_storage_directory(const TableRecordState *state, const char *subdirectory)
{
    char path[MAXPGPATH];
    if (subdirectory)
        make_child_path(path, state->directory, subdirectory);
    else
        strlcpy(path, state->directory, sizeof(path));
    int fd = open(path, O_RDONLY | O_DIRECTORY);
    if (fd < 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open storage directory: %m")));
    int result = fsync(fd);
    int saved_errno = errno;
    int closed = close(fd);
    if (result != 0)
    {
        errno = saved_errno;
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush storage directory: %m")));
    }
    if (closed != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot close storage directory: %m")));
}

static void close_storage_fd(int *descriptor)
{
    if (*descriptor < 0)
        return;
    int fd = *descriptor;
    *descriptor = -1;
    if (close(fd) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot close storage file: %m")));
}

static void read_exact(int fd, void *buffer, size_t size)
{
    unsigned char *position = buffer;
    while (size != 0)
    {
        ssize_t received = read(fd, position, size);
        if (received < 0 && errno == EINTR)
            continue;
        if (received < 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot read table metadata: %m")));
        if (received == 0)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Table metadata is incomplete")));
        position += received;
        size -= (size_t)received;
    }
}

static void write_exact(int fd, const void *buffer, size_t size)
{
    const unsigned char *position = buffer;
    while (size != 0)
    {
        ssize_t written = write(fd, position, size);
        if (written < 0 && errno == EINTR)
            continue;
        if (written <= 0)
        {
            if (written == 0)
                errno = ENOSPC;
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot write table storage: %m")));
        }
        position += written;
        size -= (size_t)written;
    }
}

static bool read_storage_meta(TableRecordState *state, TableStorageMeta *meta)
{
    state->meta_fd = open(state->meta_path, O_RDONLY);
    if (state->meta_fd < 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open table metadata: %m")));
    struct stat info;
    if (fstat(state->meta_fd, &info) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect table metadata: %m")));

    bool initialized = info.st_size != 0;
    if (initialized)
    {
        char magic[8];
        uint32 version;
        const size_t expected_size = sizeof(magic) + sizeof(version) +
            sizeof(meta->data_file_id) + sizeof(meta->timestamp_file_id) +
            sizeof(meta->data_size) + sizeof(meta->timestamp_size) + sizeof(meta->leaf_count);
        if (!S_ISREG(info.st_mode) || info.st_size != (off_t)expected_size)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid table metadata size")));

        read_exact(state->meta_fd, magic, sizeof(magic));
        read_exact(state->meta_fd, &version, sizeof(version));
        if (memcmp(magic, "IMEXMETA", sizeof(magic)) != 0 || version != TABLE_META_VERSION)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Unsupported table metadata format")));
        read_exact(state->meta_fd, &meta->data_file_id, sizeof(meta->data_file_id));
        read_exact(state->meta_fd, &meta->timestamp_file_id, sizeof(meta->timestamp_file_id));
        read_exact(state->meta_fd, &meta->data_size, sizeof(meta->data_size));
        read_exact(state->meta_fd, &meta->timestamp_size, sizeof(meta->timestamp_size));
        read_exact(state->meta_fd, &meta->leaf_count, sizeof(meta->leaf_count));
        if (meta->data_file_id == 0 || meta->timestamp_file_id == 0 ||
            meta->leaf_count == 0 || meta->leaf_count > TABLE_SEGMENT_LEAF_LIMIT ||
            meta->data_size == 0 || meta->data_size > INT64_MAX ||
            meta->timestamp_size == 0 || meta->timestamp_size > INT64_MAX)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid active segment metadata")));
    }
    int fd = state->meta_fd;
    state->meta_fd = -1;
    if (close(fd) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot close table metadata: %m")));
    return initialized;
}

static void publish_storage_meta(TableRecordState *state, const TableStorageMeta *meta)
{
    state->temporary_fd = open(state->temporary_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (state->temporary_fd < 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot create temporary table metadata: %m")));
    uint32 version = TABLE_META_VERSION;
    write_exact(state->temporary_fd, "IMEXMETA", 8);
    write_exact(state->temporary_fd, &version, sizeof(version));
    write_exact(state->temporary_fd, &meta->data_file_id, sizeof(meta->data_file_id));
    write_exact(state->temporary_fd, &meta->timestamp_file_id, sizeof(meta->timestamp_file_id));
    write_exact(state->temporary_fd, &meta->data_size, sizeof(meta->data_size));
    write_exact(state->temporary_fd, &meta->timestamp_size, sizeof(meta->timestamp_size));
    write_exact(state->temporary_fd, &meta->leaf_count, sizeof(meta->leaf_count));
    if (fsync(state->temporary_fd) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush table metadata: %m")));
    int fd = state->temporary_fd;
    state->temporary_fd = -1;
    if (close(fd) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot close temporary table metadata: %m")));
    if (rename(state->temporary_path, state->meta_path) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot publish table metadata: %m")));
    state->meta_replaced = true;
    if (fsync(state->lock_fd) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush table storage directory: %m")));
}

static void segment_file_path(char path[MAXPGPATH], const TableRecordState *state,
                              const char *subdirectory, uint64 file_id)
{
    char parent[MAXPGPATH];
    char name[32];
    make_child_path(parent, state->directory, subdirectory);
    snprintf(name, sizeof(name), "%llu.bin", (unsigned long long)file_id);
    make_child_path(path, parent, name);
}

static void write_segment_record(int fd, uint8 kind, const void *payload, uint32 size,
                                 const uint8_t hash[PG_SHA256_DIGEST_LENGTH])
{
    write_exact(fd, &kind, sizeof(kind));
    write_exact(fd, &size, sizeof(size));
    write_exact(fd, payload, size);
    write_exact(fd, hash, PG_SHA256_DIGEST_LENGTH);
}

static void open_segment(TableRecordState *state, TableStorageMeta *meta, uint64 data_id, uint64 timestamp_id)
{
    meta->data_file_id = data_id;
    meta->timestamp_file_id = timestamp_id;
    segment_file_path(state->data_path, state, NAME_DIR_DATA, meta->data_file_id);
    segment_file_path(state->timestamp_path, state, NAME_DIR_TIMESTAMP, meta->timestamp_file_id);
    state->data_fd = open(state->data_path, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (state->data_fd < 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot create first data segment: %m")));
    state->new_data_file = true;
    state->timestamp_fd = open(state->timestamp_path, O_RDWR | O_CREAT | O_EXCL, 0600);
    if (state->timestamp_fd < 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot create first timestamp segment: %m")));
    state->new_timestamp_file = true;

    uint8_t empty_hash[PG_SHA256_DIGEST_LENGTH];
    if (!hash256(empty_hash, nullptr, 0))
        elog(ERROR, "Cannot calculate empty segment hash");
    state->response = requestRFC3161(empty_hash);
    uint8_t signature_hash[PG_SHA256_DIGEST_LENGTH];
    if (!tsa_extract_hash(&state->response, signature_hash))
        elog(ERROR, "Cannot parse the initial segment timestamp response");

    uint8_t response_hash[PG_SHA256_DIGEST_LENGTH];
    HashElement response_element = {state->response.data, state->response.size};
    if (!hash256(response_hash, &response_element, 1))
        elog(ERROR, "Cannot calculate initial timestamp response hash");
    write_exact(state->timestamp_fd, state->response.data, state->response.size);
    uint64 offset = 0;
    write_segment_record(state->data_fd, TABLE_RECORD_TIMESTAMP, &offset, sizeof(offset), response_hash);
    if (fsync(state->timestamp_fd) != 0 || fsync(state->data_fd) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush initial segment files: %m")));
    sync_storage_directory(state, NAME_DIR_DATA);
    sync_storage_directory(state, NAME_DIR_TIMESTAMP);
    meta->data_size = sizeof(uint8) + sizeof(uint32) + sizeof(offset) + sizeof(response_hash);
    meta->timestamp_size = state->response.size;
    meta->leaf_count = 1;
    publish_storage_meta(state, meta);
    state->new_data_file = state->new_timestamp_file = false;
    free(state->response.data);
    state->response = (TsaBuffer){0};
}

static void close_record_state(TableRecordState *state)
{
    if (state->temporary_fd >= 0)
        close(state->temporary_fd);
    if (state->meta_fd >= 0)
        close(state->meta_fd);
    if (state->timestamp_fd >= 0)
        close(state->timestamp_fd);
    if (state->data_fd >= 0)
        close(state->data_fd);
    if (state->archive_lock_fd >= 0)
        close(state->archive_lock_fd);
    free(state->response.data);
    if (state->lock_fd >= 0)
        close(state->lock_fd);
    if (state->rotation_lock_fd >= 0)
        close(state->rotation_lock_fd);
    pfree(state);
}

static bool segment_leaf_limit_reached(const TableStorageMeta *meta)
{

    return meta->leaf_count >= TABLE_SEGMENT_LEAF_LIMIT - 1;
}

bool table_segment_is_full(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH])
{
    TableRecordState *state = new_record_state(table_hash);
    bool full = false;
    PG_TRY();
    {
        lock_table_storage(state, LOCK_SH);
        TableStorageMeta meta = {0};
        full = read_storage_meta(state, &meta) && segment_leaf_limit_reached(&meta);
    }
    PG_CATCH();
    {
        close_record_state(state);
        PG_RE_THROW();
    }
    PG_END_TRY();
    close_record_state(state);
    return full;
}

bool read_table_copy_progress(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH], TableCopyProgress *progress)
{
    if (!progress)
        ereport(ERROR, (errcode(ERRCODE_NULL_VALUE_NOT_ALLOWED), errmsg("Copy progress output must not be null")));
    TableRecordState *state = new_record_state(table_hash);
    TableCopyProgress result = {0};
    bool found = false;
    PG_TRY();
    {
        lock_table_storage(state, LOCK_SH);
        make_child_path(state->meta_path, state->directory, NAME_FILE_COPY_PROGRESS);
        state->meta_fd = open(state->meta_path, O_RDONLY);
        if (state->meta_fd < 0 && errno != ENOENT)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open table copy progress: %m")));
        if (state->meta_fd >= 0)
        {
            struct stat info;
            char magic[8];
            uint32 version;
            if (fstat(state->meta_fd, &info) != 0)
                ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect table copy progress: %m")));
            if (!S_ISREG(info.st_mode) || info.st_size != 24)
                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid table copy progress size")));
            read_exact(state->meta_fd, magic, sizeof(magic));
            read_exact(state->meta_fd, &version, sizeof(version));
            read_exact(state->meta_fd, &result.status, sizeof(result.status));
            read_exact(state->meta_fd, &result.rows_written, sizeof(result.rows_written));
            if (memcmp(magic, "IMEXCOPY", sizeof(magic)) != 0 || version != 1 ||
                result.status < TABLE_COPY_RUNNING || result.status > TABLE_COPY_SEGMENT_FULL)
                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid table copy progress format")));
            found = true;
        }
    }
    PG_CATCH();
    {
        close_record_state(state);
        PG_RE_THROW();
    }
    PG_END_TRY();
    close_record_state(state);
    if (found)
        *progress = result;
    return found;
}

void write_table_copy_progress(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH],
                               TableCopyStatus status, uint64 rows_written)
{
    if (status < TABLE_COPY_RUNNING || status > TABLE_COPY_SEGMENT_FULL)
        ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE), errmsg("Invalid table copy status")));
    TableRecordState *state = new_record_state(table_hash);
    PG_TRY();
    {
        lock_table_storage(state, LOCK_EX);
        make_child_path(state->meta_path, state->directory, NAME_FILE_COPY_PROGRESS);
        make_child_path(state->temporary_path, state->directory, NAME_FILE_COPY_PROGRESS ".tmp");
        state->temporary_fd = open(state->temporary_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (state->temporary_fd < 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot create table copy progress: %m")));
        uint32 version = 1;
        uint32 value = (uint32)status;
        write_exact(state->temporary_fd, "IMEXCOPY", 8);
        write_exact(state->temporary_fd, &version, sizeof(version));
        write_exact(state->temporary_fd, &value, sizeof(value));
        write_exact(state->temporary_fd, &rows_written, sizeof(rows_written));
        if (fsync(state->temporary_fd) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush table copy progress: %m")));
        int fd = state->temporary_fd;
        state->temporary_fd = -1;
        if (close(fd) != 0 || rename(state->temporary_path, state->meta_path) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot publish table copy progress: %m")));
        if (fsync(state->lock_fd) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush table progress directory: %m")));
    }
    PG_CATCH();
    {
        if (state->temporary_path[0])
            unlink(state->temporary_path);
        close_record_state(state);
        PG_RE_THROW();
    }
    PG_END_TRY();
    close_record_state(state);
}

TableRecordWriteResult append_table_record(
    const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH], const SerializedRowBuffer *row)
{
    if (!table_hash || !row || (!row->data && row->size != 0))
        ereport(ERROR, (errcode(ERRCODE_NULL_VALUE_NOT_ALLOWED), errmsg("Table hash and row buffer must be provided")));
    uint8_t row_hash[PG_SHA256_DIGEST_LENGTH];
    HashElement element = {row->data, row->size};
    if (!hash256(row_hash, &element, 1))
        elog(ERROR, "Cannot calculate serialized row hash");

    SerializedRowBuffer encrypted = imex_encrypt_row(row, table_hash, row_hash);
    row = &encrypted;

    TableRecordState *state = new_record_state(table_hash);
    TableRecordWriteResult result = TABLE_RECORD_WRITTEN;
    PG_TRY();
    {
        lock_table_storage(state, LOCK_EX);
        TableStorageMeta meta = {0};
        if (!read_storage_meta(state, &meta))
            open_segment(state, &meta, 1, 1);

        if (segment_leaf_limit_reached(&meta))
            result = TABLE_SEGMENT_FULL;
        else
        {
            if (state->data_fd < 0)
            {
                segment_file_path(state->data_path, state, NAME_DIR_DATA, meta.data_file_id);
                state->data_fd = open(state->data_path, O_RDWR);
                if (state->data_fd < 0)
                    ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open active data segment: %m")));
            }
            if (state->timestamp_fd < 0)
            {
                segment_file_path(state->timestamp_path, state, NAME_DIR_TIMESTAMP, meta.timestamp_file_id);
                state->timestamp_fd = open(state->timestamp_path, O_RDONLY);
                if (state->timestamp_fd < 0)
                    ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open active timestamp segment: %m")));
            }
            struct stat data_info;
            struct stat timestamp_info;
            if (fstat(state->data_fd, &data_info) != 0 || fstat(state->timestamp_fd, &timestamp_info) != 0)
                ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect active segment files: %m")));
            if (!S_ISREG(data_info.st_mode) || !S_ISREG(timestamp_info.st_mode) ||
                data_info.st_size != (off_t)meta.data_size || timestamp_info.st_size != (off_t)meta.timestamp_size)
                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Active segment files do not match meta")));
            if (lseek(state->data_fd, 0, SEEK_END) < 0)
                ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot seek active data segment: %m")));

            uint64 record_size = sizeof(uint8) + sizeof(uint32) + (uint64)row->size + sizeof(row_hash);
            if (meta.data_size > (uint64)INT64_MAX - record_size)
                ereport(ERROR, (errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED), errmsg("Data segment is too large")));
            state->previous_data_size = meta.data_size;
            state->data_write_started = true;
            state->meta_replaced = false;
            write_segment_record(state->data_fd, TABLE_RECORD_ENCRYPTED_ROW, row->data, row->size, row_hash);
            if (fsync(state->data_fd) != 0)
                ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush appended table row: %m")));
            meta.data_size += record_size;
            meta.leaf_count++;
            publish_storage_meta(state, &meta);
            state->data_write_started = false;
            if (segment_leaf_limit_reached(&meta))
                result = TABLE_RECORD_WRITTEN_SEGMENT_FULL;
        }
    }
    PG_CATCH();
    {
        if (!state->meta_replaced)
        {
            if (state->data_write_started && state->data_fd >= 0)
            {
                if (ftruncate(state->data_fd, (off_t)state->previous_data_size) != 0 || fsync(state->data_fd) != 0)
                    ereport(WARNING, (errmsg("Cannot remove incomplete table record: %m")));
            }
            if (state->new_data_file)
                unlink(state->data_path);
            if (state->new_timestamp_file)
                unlink(state->timestamp_path);
            if (state->temporary_path[0])
                unlink(state->temporary_path);
        }
        close_record_state(state);
        PG_RE_THROW();
    }
    PG_END_TRY();
    close_record_state(state);
    pfree(encrypted.data);
    return result;
}

static void segment_job_path(char path[MAXPGPATH], const TableRecordState *state,
                             uint64 segment_id, bool temporary)
{
    char directory[MAXPGPATH];
    char name[48];
    make_child_path(directory, state->directory, NAME_DIR_TREE);
    snprintf(name, sizeof(name), "%llu.job%s", (unsigned long long)segment_id, temporary ? ".tmp" : "");
    make_child_path(path, directory, name);
}

static bool read_segment_job(TableRecordState *state, uint64 segment_id, TableSegmentJob *job)
{
    char path[MAXPGPATH];
    segment_job_path(path, state, segment_id, false);
    state->meta_fd = open(path, O_RDONLY);
    if (state->meta_fd < 0)
    {
        if (errno == ENOENT)
            return false;
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open segment closing job: %m")));
    }
    struct stat info;
    if (fstat(state->meta_fd, &info) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect segment closing job: %m")));
    if (!S_ISREG(info.st_mode) || info.st_size != 132)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid segment closing job size")));
    char magic[8];
    uint32 version;
    read_exact(state->meta_fd, magic, sizeof(magic));
    read_exact(state->meta_fd, &version, sizeof(version));
    read_exact(state->meta_fd, &job->stage, sizeof(job->stage));
    read_exact(state->meta_fd, &job->data_file_id, sizeof(job->data_file_id));
    read_exact(state->meta_fd, &job->timestamp_file_id, sizeof(job->timestamp_file_id));
    read_exact(state->meta_fd, &job->data_size, sizeof(job->data_size));
    read_exact(state->meta_fd, &job->timestamp_size, sizeof(job->timestamp_size));
    read_exact(state->meta_fd, &job->leaf_count, sizeof(job->leaf_count));
    read_exact(state->meta_fd, &job->closing_offset, sizeof(job->closing_offset));
    read_exact(state->meta_fd, &job->closing_size, sizeof(job->closing_size));
    read_exact(state->meta_fd, job->closing_hash, sizeof(job->closing_hash));
    read_exact(state->meta_fd, job->merkle_root, sizeof(job->merkle_root));
    close_storage_fd(&state->meta_fd);
    if (memcmp(magic, "IMEXSEG1", sizeof(magic)) != 0 || version != 1 ||
        job->data_file_id != segment_id || job->timestamp_file_id == 0 ||
        job->stage < TABLE_SEGMENT_QUEUED || job->stage > TABLE_SEGMENT_FINALIZED ||
        job->leaf_count != TABLE_SEGMENT_LEAF_LIMIT - 1 || job->data_size == 0 ||
        job->data_size > INT64_MAX || job->timestamp_size == 0 || job->timestamp_size > INT64_MAX)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid segment closing job")));
    return true;
}

static void publish_segment_job(TableRecordState *state, const TableSegmentJob *job)
{
    char path[MAXPGPATH];
    segment_job_path(path, state, job->data_file_id, false);
    segment_job_path(state->temporary_path, state, job->data_file_id, true);
    state->temporary_fd = open(state->temporary_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (state->temporary_fd < 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot create segment closing job: %m")));
    uint32 version = 1;
    write_exact(state->temporary_fd, "IMEXSEG1", 8);
    write_exact(state->temporary_fd, &version, sizeof(version));
    write_exact(state->temporary_fd, &job->stage, sizeof(job->stage));
    write_exact(state->temporary_fd, &job->data_file_id, sizeof(job->data_file_id));
    write_exact(state->temporary_fd, &job->timestamp_file_id, sizeof(job->timestamp_file_id));
    write_exact(state->temporary_fd, &job->data_size, sizeof(job->data_size));
    write_exact(state->temporary_fd, &job->timestamp_size, sizeof(job->timestamp_size));
    write_exact(state->temporary_fd, &job->leaf_count, sizeof(job->leaf_count));
    write_exact(state->temporary_fd, &job->closing_offset, sizeof(job->closing_offset));
    write_exact(state->temporary_fd, &job->closing_size, sizeof(job->closing_size));
    write_exact(state->temporary_fd, job->closing_hash, sizeof(job->closing_hash));
    write_exact(state->temporary_fd, job->merkle_root, sizeof(job->merkle_root));
    if (fsync(state->temporary_fd) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush segment closing job: %m")));
    close_storage_fd(&state->temporary_fd);
    if (rename(state->temporary_path, path) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot publish segment closing job: %m")));
    sync_storage_directory(state, NAME_DIR_TREE);
}

static uint64 close_table_segment_internal(const uint8_t *table_hash, bool bootstrap)
{
    TableRecordState *state = new_record_state(table_hash);
    uint64 detached = 0;
    PG_TRY();
    {

        state->rotation_lock_fd = lock_named_table_file(state, NAME_FILE_ROTATION_LOCK);
        finalize_table_segments_internal(table_hash, nullptr, bootstrap);
        lock_table_storage(state, LOCK_EX);
        TableStorageMeta meta = {0};
        if (read_storage_meta(state, &meta) && segment_leaf_limit_reached(&meta))
        {
            if (meta.leaf_count != TABLE_SEGMENT_LEAF_LIMIT - 1 ||
                meta.data_file_id == UINT64_MAX || meta.timestamp_file_id == UINT64_MAX ||
                meta.data_size > (uint64)INT64_MAX - (1 + sizeof(uint32) + 2 * sizeof(uint64) + PG_SHA256_DIGEST_LENGTH))
                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Cannot rotate the current segment metadata")));
            TableSegmentJob job = {0};
            bool queued = read_segment_job(state, meta.data_file_id, &job);
            if (queued && (job.data_size != meta.data_size || job.timestamp_size != meta.timestamp_size ||
                           job.timestamp_file_id != meta.timestamp_file_id || job.leaf_count != meta.leaf_count))
                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Closing job differs from the active segment")));

            segment_file_path(state->data_path, state, NAME_DIR_DATA, meta.data_file_id);
            segment_file_path(state->timestamp_path, state, NAME_DIR_TIMESTAMP, meta.timestamp_file_id);
            state->data_fd = open(state->data_path, O_RDONLY);
            state->timestamp_fd = open(state->timestamp_path, O_RDONLY);
            if (state->data_fd < 0 || state->timestamp_fd < 0)
                ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open segment files for rotation: %m")));
            struct stat data_info;
            struct stat timestamp_info;
            if (fstat(state->data_fd, &data_info) != 0 || fstat(state->timestamp_fd, &timestamp_info) != 0)
                ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect segment files for rotation: %m")));
            if (!S_ISREG(data_info.st_mode) || !S_ISREG(timestamp_info.st_mode) ||
                timestamp_info.st_size != (off_t)meta.timestamp_size ||
                data_info.st_size < (off_t)meta.data_size ||
                data_info.st_size > (off_t)(meta.data_size + 1 + sizeof(uint32) + 2 * sizeof(uint64) + PG_SHA256_DIGEST_LENGTH) ||
                (!queued && data_info.st_size != (off_t)meta.data_size))
                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Segment sizes differ from rotation metadata")));
            SegmentAnchors anchors = verify_segment_anchors(state, meta.data_file_id,
                meta.data_size, meta.timestamp_size, nullptr);
            if (!bootstrap || anchors.anchors) check_anchor_day(&anchors, imex_anchor_day());
            if (fsync(state->data_fd) != 0 || fsync(state->timestamp_fd) != 0)
                ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush segment files before rotation: %m")));
            if (!queued)
            {
                job = (TableSegmentJob){0};
                job.stage = TABLE_SEGMENT_QUEUED;
                job.data_file_id = meta.data_file_id;
                job.timestamp_file_id = meta.timestamp_file_id;
                job.data_size = meta.data_size;
                job.timestamp_size = meta.timestamp_size;
                job.leaf_count = meta.leaf_count;
                publish_segment_job(state, &job);
            }
            close_storage_fd(&state->data_fd);
            close_storage_fd(&state->timestamp_fd);
            detached = meta.data_file_id;
            make_child_path(state->temporary_path, state->directory, NAME_FILE_META ".tmp");
            state->meta_replaced = false;
            open_segment(state, &meta, job.data_file_id + 1, job.timestamp_file_id + 1);
        }
    }
    PG_CATCH();
    {
        if (!state->meta_replaced)
        {
            if (state->new_data_file)
                unlink(state->data_path);
            if (state->new_timestamp_file)
                unlink(state->timestamp_path);
        }
        if (state->temporary_path[0])
            unlink(state->temporary_path);
        close_record_state(state);
        PG_RE_THROW();
    }
    PG_END_TRY();
    close_record_state(state);
    return detached;
}

uint64 close_table_segment(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH])
{
    return close_table_segment_internal(table_hash, false);
}

bool table_segment_is_finalized(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH], uint64 segment_id)
{
    TableRecordState *state = new_record_state(table_hash);
    bool complete = false;
    PG_TRY();
    {
        TableSegmentJob job;
        complete = read_segment_job(state, segment_id, &job) && job.stage == TABLE_SEGMENT_FINALIZED;
    }
    PG_CATCH();
    {
        close_record_state(state);
        PG_RE_THROW();
    }
    PG_END_TRY();
    close_record_state(state);
    return complete;
}

static int compare_sparse_keys(const void *left, const void *right)
{
    return memcmp(left, right, PG_SHA256_DIGEST_LENGTH);
}

static void sparse_tree_from_records(const SparseRootRecord *records, size_t count, SparseMerkleTree *tree)
{
    if (count > MaxAllocSize / (2 * PG_SHA256_DIGEST_LENGTH))
        ereport(ERROR, (errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED), errmsg("Too many sparse Merkle records")));
    uint8_t *keys = count ? palloc(count * 2 * PG_SHA256_DIGEST_LENGTH) : nullptr;
    for (size_t i = 0; i < count; i++)
    {
        memcpy(keys + (2 * i) * PG_SHA256_DIGEST_LENGTH, records[i].root, PG_SHA256_DIGEST_LENGTH);
        memcpy(keys + (2 * i + 1) * PG_SHA256_DIGEST_LENGTH, records[i].timestamp_hash, PG_SHA256_DIGEST_LENGTH);
    }
    if (count)
        qsort(keys, count * 2, PG_SHA256_DIGEST_LENGTH, compare_sparse_keys);
    size_t unique = 0;
    for (size_t i = 0; i < count * 2; i++)
    {
        uint8_t *key = keys + i * PG_SHA256_DIGEST_LENGTH;
        if (unique == 0 || memcmp(keys + (unique - 1) * PG_SHA256_DIGEST_LENGTH, key, PG_SHA256_DIGEST_LENGTH) != 0)
        {
            if (unique != i)
                memcpy(keys + unique * PG_SHA256_DIGEST_LENGTH, key, PG_SHA256_DIGEST_LENGTH);
            unique++;
        }
    }
    bool valid = build_sparse_merkle_tree256(keys, unique, tree);
    if (keys)
        pfree(keys);
    if (!valid)
        ereport(ERROR, (errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED),
                       errmsg("Cannot construct sparse Merkle tree: invalid keys or too many occupied branches")));
}

static void publish_sparse_tree(TableRecordState *state, const SparseMerkleTree *tree,
                                const SparseRootRecord *records, size_t count)
{
    state->temporary_fd = open(state->temporary_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (state->temporary_fd < 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot create temporary sparse Merkle file: %m")));
    uint32 version = 1;
    uint32 depth = SPARSE_MERKLE_DEPTH;
    uint64 record_count = count;
    uint64 leaf_count = tree->leaf_count;
    uint64 node_count = tree->node_count;
    write_exact(state->temporary_fd, "IMEXSMT1", 8);
    write_exact(state->temporary_fd, &version, sizeof(version));
    write_exact(state->temporary_fd, &depth, sizeof(depth));
    write_exact(state->temporary_fd, &record_count, sizeof(record_count));
    write_exact(state->temporary_fd, &leaf_count, sizeof(leaf_count));
    write_exact(state->temporary_fd, &node_count, sizeof(node_count));
    write_exact(state->temporary_fd, tree->root, sizeof(tree->root));
    write_exact(state->temporary_fd, tree->defaults, sizeof(tree->defaults));
    for (size_t i = 0; i < count; i++)
    {
        write_exact(state->temporary_fd, records[i].root, sizeof(records[i].root));
        write_exact(state->temporary_fd, records[i].timestamp_hash, sizeof(records[i].timestamp_hash));
        write_exact(state->temporary_fd, &records[i].timestamp_offset, sizeof(records[i].timestamp_offset));
        write_exact(state->temporary_fd, &records[i].timestamp_size, sizeof(records[i].timestamp_size));
    }
    for (size_t i = 0; i < tree->node_count; i++)
    {
        write_exact(state->temporary_fd, &tree->nodes[i].depth, sizeof(tree->nodes[i].depth));
        write_exact(state->temporary_fd, tree->nodes[i].prefix, sizeof(tree->nodes[i].prefix));
        write_exact(state->temporary_fd, tree->nodes[i].hash, sizeof(tree->nodes[i].hash));
    }
    if (fsync(state->temporary_fd) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush sparse Merkle file: %m")));
    int fd = state->temporary_fd;
    state->temporary_fd = -1;
    if (close(fd) != 0 || rename(state->temporary_path, state->meta_path) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot publish sparse Merkle file: %m")));
    state->meta_replaced = true;

    char tree_directory[MAXPGPATH];
    make_child_path(tree_directory, state->directory, NAME_DIR_TREE);
    state->timestamp_fd = open(tree_directory, O_RDONLY | O_DIRECTORY);
    if (state->timestamp_fd < 0 || fsync(state->timestamp_fd) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush sparse Merkle directory: %m")));
    fd = state->timestamp_fd;
    state->timestamp_fd = -1;
    if (close(fd) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot close sparse Merkle directory: %m")));
}

static void ensure_sparse_tree(TableRecordState *state)
{
    struct stat info;
    if (stat(state->meta_path, &info) == 0)
    {
        if (!S_ISREG(info.st_mode))
            ereport(ERROR, (errcode(ERRCODE_WRONG_OBJECT_TYPE), errmsg("Sparse Merkle path is not a regular file")));
        return;
    }
    if (errno != ENOENT)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect sparse Merkle file: %m")));
    SparseMerkleTree *empty = palloc0(sizeof(*empty));
    if (!init_sparse_merkle_tree256(empty))
        elog(ERROR, "Cannot initialize default sparse Merkle branches");
    publish_sparse_tree(state, empty, nullptr, 0);
    pfree(empty);
}

static SparseRootRecord *load_sparse_tree(TableRecordState *state, size_t *count, SparseMerkleTree *tree)
{
    state->meta_fd = open(state->meta_path, O_RDONLY);
    if (state->meta_fd < 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open sparse Merkle file: %m")));
    struct stat info;
    if (fstat(state->meta_fd, &info) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect sparse Merkle file: %m")));
    char magic[8];
    uint32 version;
    uint32 depth;
    uint64 record_count;
    uint64 leaf_count;
    uint64 node_count;
    uint8_t stored_root[PG_SHA256_DIGEST_LENGTH];
    read_exact(state->meta_fd, magic, sizeof(magic));
    read_exact(state->meta_fd, &version, sizeof(version));
    read_exact(state->meta_fd, &depth, sizeof(depth));
    read_exact(state->meta_fd, &record_count, sizeof(record_count));
    read_exact(state->meta_fd, &leaf_count, sizeof(leaf_count));
    read_exact(state->meta_fd, &node_count, sizeof(node_count));
    read_exact(state->meta_fd, stored_root, sizeof(stored_root));
    if (memcmp(magic, "IMEXSMT1", sizeof(magic)) != 0 || version != 1 || depth != SPARSE_MERKLE_DEPTH ||
        record_count >= MaxAllocSize / sizeof(SparseRootRecord) ||
        node_count > MaxAllocSize / sizeof(SparseMerkleNode) || leaf_count > record_count * 2)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid sparse Merkle file header")));

    const uint64 header_size = 8 + 2 * sizeof(uint32) + 3 * sizeof(uint64) +
        PG_SHA256_DIGEST_LENGTH + (SPARSE_MERKLE_DEPTH + 1) * PG_SHA256_DIGEST_LENGTH;
    const uint64 record_size = 2 * PG_SHA256_DIGEST_LENGTH + 2 * sizeof(uint64);
    const uint64 node_size = sizeof(uint16_t) + 2 * PG_SHA256_DIGEST_LENGTH;
    if ((uint64)info.st_size != header_size + record_count * record_size + node_count * node_size)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Sparse Merkle file size does not match its header")));

    SparseMerkleTree *empty = palloc0(sizeof(*empty));
    if (!init_sparse_merkle_tree256(empty))
        elog(ERROR, "Cannot calculate default sparse Merkle branches");
    for (size_t i = 0; i <= SPARSE_MERKLE_DEPTH; i++)
    {
        uint8_t stored[PG_SHA256_DIGEST_LENGTH];
        read_exact(state->meta_fd, stored, sizeof(stored));
        if (memcmp(stored, empty->defaults[i], sizeof(stored)) != 0)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid default sparse Merkle branch")));
    }
    pfree(empty);

    SparseRootRecord *records = palloc0(((size_t)record_count + 1) * sizeof(*records));
    for (size_t i = 0; i < record_count; i++)
    {
        read_exact(state->meta_fd, records[i].root, sizeof(records[i].root));
        read_exact(state->meta_fd, records[i].timestamp_hash, sizeof(records[i].timestamp_hash));
        read_exact(state->meta_fd, &records[i].timestamp_offset, sizeof(records[i].timestamp_offset));
        read_exact(state->meta_fd, &records[i].timestamp_size, sizeof(records[i].timestamp_size));
    }
    sparse_tree_from_records(records, (size_t)record_count, tree);
    if (tree->leaf_count != leaf_count || tree->node_count != node_count ||
        memcmp(tree->root, stored_root, sizeof(stored_root)) != 0)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Stored sparse Merkle root does not match its leaves")));
    for (size_t i = 0; i < node_count; i++)
    {
        SparseMerkleNode stored;
        read_exact(state->meta_fd, &stored.depth, sizeof(stored.depth));
        read_exact(state->meta_fd, stored.prefix, sizeof(stored.prefix));
        read_exact(state->meta_fd, stored.hash, sizeof(stored.hash));
        if (stored.depth != tree->nodes[i].depth ||
            memcmp(stored.prefix, tree->nodes[i].prefix, sizeof(stored.prefix)) != 0 ||
            memcmp(stored.hash, tree->nodes[i].hash, sizeof(stored.hash)) != 0)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Stored sparse Merkle branch does not match its leaves")));
    }
    int fd = state->meta_fd;
    state->meta_fd = -1;
    if (close(fd) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot close sparse Merkle file: %m")));
    *count = (size_t)record_count;
    return records;
}

void append_table_sparse_root(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH],
                              const uint8_t ordinary_root[PG_SHA256_DIGEST_LENGTH],
                              const TsaBuffer *response, uint8_t *updated_root)
{
    if (!table_hash || !ordinary_root || !response || !response->data || response->size == 0 || response->size > INT64_MAX)
        ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE), errmsg("Table root and timestamp response must be provided")));
    uint8_t response_hash[PG_SHA256_DIGEST_LENGTH];
    HashElement response_element = {response->data, response->size};
    if (!hash256(response_hash, &response_element, 1))
        elog(ERROR, "Cannot hash the complete Merkle timestamp response");

    TableRecordState *state = new_record_state(table_hash);
    SparseMerkleTree *previous = palloc0(sizeof(*previous));
    SparseMerkleTree *next = palloc0(sizeof(*next));
    SparseRootRecord *records = nullptr;
    PG_TRY();
    {
        state->lock_fd = lock_named_table_file(state, NAME_FILE_SPARSE_LOCK);
        char tree_directory[MAXPGPATH];
        make_child_path(tree_directory, state->directory, NAME_DIR_TREE);
        make_child_path(state->meta_path, tree_directory, NAME_FILE_SPARSE_TREE);
        make_child_path(state->temporary_path, tree_directory, NAME_FILE_SPARSE_TREE ".tmp");
        make_child_path(state->data_path, state->directory, NAME_FILE_ARCHIVE_TIMESTAMPS);
        ensure_sparse_tree(state);
        size_t count;
        records = load_sparse_tree(state, &count, previous);

        state->archive_lock_fd = lock_named_table_file(state, NAME_FILE_ARCHIVE_LOCK);
        state->data_fd = open(state->data_path, O_RDWR | (count == 0 ? O_CREAT : 0), 0600);
        if (state->data_fd < 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open archive timestamp file: %m")));
        struct stat archive;
        if (fstat(state->data_fd, &archive) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect archive timestamp file: %m")));
        if (!S_ISREG(archive.st_mode) || archive.st_size < 0)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Archive timestamp path is not a regular file")));

        bool duplicate = false;
        for (size_t i = 0; i < count; i++)
        {
            if (records[i].timestamp_size == 0 || records[i].timestamp_offset > (uint64)archive.st_size ||
                records[i].timestamp_size > (uint64)archive.st_size - records[i].timestamp_offset)
                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Sparse Merkle timestamp reference is outside its archive")));
            if (memcmp(records[i].root, ordinary_root, PG_SHA256_DIGEST_LENGTH) == 0 &&
                memcmp(records[i].timestamp_hash, response_hash, PG_SHA256_DIGEST_LENGTH) == 0)
                duplicate = true;
        }
        if (duplicate)
        {
            if (updated_root)
                memcpy(updated_root, previous->root, sizeof(previous->root));
        }
        else
        {
            if ((uint64)archive.st_size > (uint64)INT64_MAX - response->size)
                ereport(ERROR, (errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED), errmsg("Archive timestamp file is too large")));
            memcpy(records[count].root, ordinary_root, PG_SHA256_DIGEST_LENGTH);
            memcpy(records[count].timestamp_hash, response_hash, PG_SHA256_DIGEST_LENGTH);
            records[count].timestamp_offset = (uint64)archive.st_size;
            records[count].timestamp_size = response->size;
            sparse_tree_from_records(records, count + 1, next);

            if (lseek(state->data_fd, 0, SEEK_END) < 0)
                ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot seek archive timestamp file: %m")));
            state->previous_data_size = (uint64)archive.st_size;
            state->meta_replaced = false;
            state->data_write_started = true;
            write_exact(state->data_fd, response->data, response->size);
            if (fsync(state->data_fd) != 0)
                ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush Merkle timestamp archive: %m")));
            sync_storage_directory(state, nullptr);
            publish_sparse_tree(state, next, records, count + 1);
            state->data_write_started = false;
            if (updated_root)
                memcpy(updated_root, next->root, sizeof(next->root));
        }
    }
    PG_CATCH();
    {
        if (!state->meta_replaced && state->data_write_started && state->data_fd >= 0)
        {
            if (ftruncate(state->data_fd, (off_t)state->previous_data_size) != 0 || fsync(state->data_fd) != 0)
                ereport(WARNING, (errmsg("Cannot remove incomplete Merkle timestamp response: %m")));
        }
        if (state->temporary_path[0])
            unlink(state->temporary_path);
        close_record_state(state);
        PG_RE_THROW();
    }
    PG_END_TRY();
    if (previous->nodes)
        pfree(previous->nodes);
    if (next->nodes)
        pfree(next->nodes);
    if (records)
        pfree(records);
    pfree(previous);
    pfree(next);
    close_record_state(state);
}

static void read_storage_at(int fd, uint64 offset, void *buffer, size_t size)
{
    unsigned char *position = buffer;
    if (offset > INT64_MAX || size > (uint64)INT64_MAX - offset)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Storage reference exceeds file offset range")));
    while (size)
    {
        CHECK_FOR_INTERRUPTS();
        ssize_t received = pread(fd, position, size, (off_t)offset);
        if (received < 0 && errno == EINTR)
            continue;
        if (received < 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot read segment data: %m")));
        if (received == 0)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Segment data is truncated")));
        position += received;
        offset += (uint64)received;
        size -= (size_t)received;
    }
}

static void hash_storage_range(int fd, uint64 offset, uint64 size, uint8_t *hash)
{
    pg_cryptohash_ctx *ctx = pg_cryptohash_create(PG_SHA256);
    if (!ctx || pg_cryptohash_init(ctx) != 0)
    {
        if (ctx)
            pg_cryptohash_free(ctx);
        elog(ERROR, "Cannot initialize segment SHA-256");
    }
    PG_TRY();
    {
        uint8_t buffer[8192];
        while (size)
        {
            CHECK_FOR_INTERRUPTS();
            size_t chunk = (size_t)Min(size, (uint64)sizeof(buffer));
            read_storage_at(fd, offset, buffer, chunk);
            if (pg_cryptohash_update(ctx, buffer, chunk) != 0)
                elog(ERROR, "Cannot hash segment contents");
            offset += chunk;
            size -= chunk;
        }
        if (pg_cryptohash_final(ctx, hash, PG_SHA256_DIGEST_LENGTH) != 0)
            elog(ERROR, "Cannot finalize segment SHA-256");
    }
    PG_CATCH();
    {
        pg_cryptohash_free(ctx);
        PG_RE_THROW();
    }
    PG_END_TRY();
    pg_cryptohash_free(ctx);
}

static uint64 append_archive_response(const uint8_t *table_hash, const TsaBuffer *response)
{
    TableRecordState *state = new_record_state(table_hash);
    uint64 offset = 0;
    PG_TRY();
    {
        state->lock_fd = lock_named_table_file(state, NAME_FILE_ARCHIVE_LOCK);
        make_child_path(state->data_path, state->directory, NAME_FILE_ARCHIVE_TIMESTAMPS);
        state->data_fd = open(state->data_path, O_RDWR | O_CREAT, 0600);
        if (state->data_fd < 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open closing timestamp archive: %m")));
        struct stat info;
        if (fstat(state->data_fd, &info) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect closing timestamp archive: %m")));
        if (!S_ISREG(info.st_mode) || info.st_size < 0 || response->size > (uint64)INT64_MAX - (uint64)info.st_size)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid closing timestamp archive size")));
        offset = (uint64)info.st_size;
        state->previous_data_size = offset;
        state->data_write_started = true;
        if (lseek(state->data_fd, 0, SEEK_END) < 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot seek closing timestamp archive: %m")));
        write_exact(state->data_fd, response->data, response->size);
        if (fsync(state->data_fd) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush closing timestamp response: %m")));
        sync_storage_directory(state, nullptr);
        state->data_write_started = false;
    }
    PG_CATCH();
    {
        if (state->data_write_started && state->data_fd >= 0)
        {
            if (ftruncate(state->data_fd, (off_t)state->previous_data_size) != 0 || fsync(state->data_fd) != 0)
                ereport(WARNING, (errmsg("Cannot remove incomplete closing timestamp: %m")));
        }
        close_record_state(state);
        PG_RE_THROW();
    }
    PG_END_TRY();
    close_record_state(state);
    return offset;
}

static TsaBuffer read_archived_response(TableRecordState *state, uint64 offset, uint64 size)
{
    if (size == 0 || size > MaxAllocSize)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid archived timestamp response length")));
    char path[MAXPGPATH];
    make_child_path(path, state->directory, NAME_FILE_ARCHIVE_TIMESTAMPS);
    state->meta_fd = open(path, O_RDONLY);
    if (state->meta_fd < 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open archived timestamp response: %m")));
    struct stat info;
    if (fstat(state->meta_fd, &info) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect archived timestamp response: %m")));
    if (!S_ISREG(info.st_mode) || info.st_size < 0 || offset > (uint64)info.st_size || size > (uint64)info.st_size - offset)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Timestamp reference is outside its archive")));
    TsaBuffer response = {palloc((Size)size), (size_t)size};
    read_storage_at(state->meta_fd, offset, response.data, response.size);
    close_storage_fd(&state->meta_fd);
    return response;
}

static void segment_closing_imprint(TableRecordState *state, const uint8_t *table_hash,
                                    const TableSegmentJob *job, uint8_t *imprint)
{
    uint8_t data_hash[PG_SHA256_DIGEST_LENGTH];
    uint8_t timestamp_hash[PG_SHA256_DIGEST_LENGTH];
    hash_storage_range(state->data_fd, 0, job->data_size, data_hash);
    hash_storage_range(state->timestamp_fd, 0, job->timestamp_size, timestamp_hash);
    HashElement manifest[] = {
        {"IMEXSEG1", 8}, {table_hash, PG_SHA256_DIGEST_LENGTH},
        {&job->data_file_id, sizeof(job->data_file_id)},
        {&job->timestamp_file_id, sizeof(job->timestamp_file_id)},
        {&job->data_size, sizeof(job->data_size)},
        {&job->timestamp_size, sizeof(job->timestamp_size)},
        {data_hash, sizeof(data_hash)}, {timestamp_hash, sizeof(timestamp_hash)}
    };
    if (!hash256(imprint, manifest, lengthof(manifest)))
        elog(ERROR, "Cannot calculate closing timestamp manifest");
}

static void seal_table_segment(TableRecordState *state, const uint8_t *table_hash,
                               TableSegmentJob *job, const char *ca_file, bool bootstrap)
{
    segment_file_path(state->data_path, state, NAME_DIR_DATA, job->data_file_id);
    segment_file_path(state->timestamp_path, state, NAME_DIR_TIMESTAMP, job->timestamp_file_id);
    state->data_fd = open(state->data_path, O_RDWR);
    state->timestamp_fd = open(state->timestamp_path, O_RDONLY);
    if (state->data_fd < 0 || state->timestamp_fd < 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open sealed segment inputs: %m")));
    struct stat data_info;
    struct stat timestamp_info;
    if (fstat(state->data_fd, &data_info) != 0 || fstat(state->timestamp_fd, &timestamp_info) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect sealed segment inputs: %m")));
    const uint64 final_size = sizeof(uint8) + sizeof(uint32) + 2 * sizeof(uint64) + PG_SHA256_DIGEST_LENGTH;
    if (!S_ISREG(data_info.st_mode) || !S_ISREG(timestamp_info.st_mode) ||
        job->data_size > (uint64)INT64_MAX - final_size || data_info.st_size < (off_t)job->data_size ||
        data_info.st_size > (off_t)(job->data_size + final_size) ||
        timestamp_info.st_size != (off_t)job->timestamp_size)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid closed segment input sizes")));

    uint8_t imprint[PG_SHA256_DIGEST_LENGTH];
    segment_closing_imprint(state, table_hash, job, imprint);
    if (job->stage == TABLE_SEGMENT_QUEUED)
    {
        SegmentAnchors anchors = verify_segment_anchors(state, job->data_file_id,
            job->data_size, job->timestamp_size, ca_file);
        if (!bootstrap || anchors.anchors) check_anchor_day(&anchors, imex_anchor_day());
        if (data_info.st_size != (off_t)job->data_size)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Unstamped segment contains an unexpected tail")));
        state->response = requestRFC3161(imprint);
        if (!verifyRFC3161(&state->response, imprint, ca_file))
            elog(ERROR, "Cannot obtain a trusted segment closing timestamp");
        HashElement response_element = {state->response.data, state->response.size};
        if (!hash256(job->closing_hash, &response_element, 1))
            elog(ERROR, "Cannot hash segment closing response");
        job->closing_offset = append_archive_response(table_hash, &state->response);
        job->closing_size = state->response.size;
        job->stage = TABLE_SEGMENT_TIMESTAMPED;
        publish_segment_job(state, job);
        free(state->response.data);
        state->response = (TsaBuffer){0};
    }
    else
    {
        TsaBuffer response = read_archived_response(state, job->closing_offset, job->closing_size);
        HashElement element = {response.data, response.size};
        uint8_t response_hash[PG_SHA256_DIGEST_LENGTH];
        if (!hash256(response_hash, &element, 1) ||
            memcmp(response_hash, job->closing_hash, sizeof(response_hash)) != 0 ||
            !verifyRFC3161(&response, imprint, ca_file))
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid persisted closing timestamp")));
        pfree(response.data);
    }

    uint8 final_record[1 + sizeof(uint32) + 2 * sizeof(uint64) + PG_SHA256_DIGEST_LENGTH];
    uint8 kind = TABLE_RECORD_FINAL_TIMESTAMP;
    uint32 payload_size = 2 * sizeof(uint64);
    size_t position = 0;
    memcpy(final_record + position, &kind, sizeof(kind)); position += sizeof(kind);
    memcpy(final_record + position, &payload_size, sizeof(payload_size)); position += sizeof(payload_size);
    memcpy(final_record + position, &job->closing_offset, sizeof(job->closing_offset)); position += sizeof(job->closing_offset);
    memcpy(final_record + position, &job->closing_size, sizeof(job->closing_size)); position += sizeof(job->closing_size);
    memcpy(final_record + position, job->closing_hash, sizeof(job->closing_hash));

    if (data_info.st_size == (off_t)(job->data_size + sizeof(final_record)))
    {
        uint8 stored[sizeof(final_record)];
        read_storage_at(state->data_fd, job->data_size, stored, sizeof(stored));
        if (memcmp(stored, final_record, sizeof(stored)) != 0)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Existing closing record differs from its job")));
    }
    else
    {
        if (job->stage != TABLE_SEGMENT_TIMESTAMPED)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Closed segment has lost its final record")));

        if (ftruncate(state->data_fd, (off_t)job->data_size) != 0 || lseek(state->data_fd, 0, SEEK_END) < 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot position the segment closing record: %m")));
        write_exact(state->data_fd, final_record, sizeof(final_record));
        if (fsync(state->data_fd) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush the final segment record: %m")));
    }
    if (job->stage == TABLE_SEGMENT_TIMESTAMPED)
    {
        job->stage = TABLE_SEGMENT_SEALED;
        publish_segment_job(state, job);
    }
}

static uint64 timestamp_der_size(int fd, uint64 offset, uint64 file_size)
{
    uint8 header[2];
    if (offset > file_size || file_size - offset < sizeof(header))
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid segment timestamp offset")));
    read_storage_at(fd, offset, header, sizeof(header));
    if (header[0] != 0x30)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Segment timestamp is not a DER sequence")));
    uint64 length = header[1];
    uint64 header_size = 2;
    if (header[1] & 0x80)
    {
        unsigned bytes = header[1] & 0x7f;
        if (bytes == 0 || bytes > sizeof(uint64) || file_size - offset - 2 < bytes)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid timestamp DER length")));
        uint8 encoded[sizeof(uint64)];
        read_storage_at(fd, offset + 2, encoded, bytes);
        length = 0;
        for (unsigned i = 0; i < bytes; i++)
            length = (length << 8) | encoded[i];
        header_size += bytes;
    }
    if (length > file_size - offset - header_size)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Timestamp DER response is truncated")));
    return header_size + length;
}

static void daily_anchor_imprint(TableRecordState *state, uint64 segment, int64_t day,
                                 uint64 start, uint64 end, uint64 timestamp_offset,
                                 const uint8 *previous, uint8 *imprint)
{
    uint8 digest[PG_SHA256_DIGEST_LENGTH];
    if (start > end)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid daily anchor coverage")));
    hash_storage_range(state->data_fd, start, end - start, digest);
    HashElement manifest[] = {
        {"IMEXDAY1", 8}, {state->table_hash, PG_SHA256_DIGEST_LENGTH},
        {&segment, sizeof(segment)}, {&day, sizeof(day)},
        {&start, sizeof(start)}, {&end, sizeof(end)},
        {&timestamp_offset, sizeof(timestamp_offset)},
        {previous, PG_SHA256_DIGEST_LENGTH}, {digest, sizeof(digest)}
    };
    if (!hash256(imprint, manifest, lengthof(manifest)))
        elog(ERROR, "Cannot hash daily segment anchor");
}

static SegmentAnchors verify_segment_anchors(TableRecordState *state, uint64 segment,
                                              uint64 data_size, uint64 timestamp_size,
                                              const char *ca_file)
{
    SegmentAnchors result = {0};
    uint64 position = 0;
    while (position < data_size)
    {
        CHECK_FOR_INTERRUPTS();
        uint64 record_start = position;
        uint8 kind, stored[PG_SHA256_DIGEST_LENGTH], calculated[PG_SHA256_DIGEST_LENGTH];
        uint32 size;
        if (data_size - position < 5 + sizeof(stored))
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Truncated active segment frame")));
        read_storage_at(state->data_fd, position, &kind, 1);
        read_storage_at(state->data_fd, position + 1, &size, 4);
        position += 5;
        if (size > data_size - position - sizeof(stored))
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Truncated active segment payload")));
        read_storage_at(state->data_fd, position + size, stored, sizeof(stored));
        if (result.leaves == 0 && kind != TABLE_RECORD_TIMESTAMP)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Active segment has no opening timestamp")));
        if (kind == TABLE_RECORD_TIMESTAMP && size == sizeof(uint64))
        {
            uint64 offset;
            read_storage_at(state->data_fd, position, &offset, sizeof(offset));
            if (offset != result.timestamp_end)
                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Daily timestamp sequence has a gap")));
            uint64 length = timestamp_der_size(state->timestamp_fd, offset, timestamp_size);
            if (length > MaxAllocSize)
                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Daily timestamp is too large")));
            TsaBuffer response = {palloc(length), length};
            read_storage_at(state->timestamp_fd, offset, response.data, response.size);
            HashElement element = {response.data, response.size};
            int64_t day;
            if (!hash256(calculated, &element, 1) || memcmp(calculated, stored, sizeof(stored)) ||
                !tsa_timestamp_day(&response, &day))
                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid active segment timestamp")));
            uint8 imprint[PG_SHA256_DIGEST_LENGTH];
            if (result.leaves == 0)
            {
                if (!hash256(imprint, nullptr, 0)) elog(ERROR, "Cannot hash empty segment");
            }
            else
            {
                if (day < result.day || (result.anchors && day != result.day + 1))
                    ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Daily segment anchor sequence has a missing or repeated UTC day")));
                daily_anchor_imprint(state, segment, day, result.start, record_start,
                                     offset, result.previous, imprint);
            }
            if (!verifyRFC3161(&response, imprint, ca_file))
                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Daily segment timestamp does not match its covered data")));
            pfree(response.data);
            result.timestamp_end = offset + length;
            result.day = day;
            memcpy(result.previous, calculated, sizeof(result.previous));
            if (result.leaves != 0)
            {
                result.anchors++;
                result.start = position + size + sizeof(stored);
            }
        }
        else if (kind == TABLE_RECORD_ROW)
        {
            hash_storage_range(state->data_fd, position, size, calculated);
            if (memcmp(calculated, stored, sizeof(stored)))
                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Active segment row hash mismatch")));
        }
        else if (kind == TABLE_RECORD_ENCRYPTED_ROW)
        {
            SerializedRowBuffer row = read_verified_archive_row(state->data_fd, position, size, stored, state->table_hash);
            pfree(row.data);
        }
        else
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid active segment record type")));
        position += size + sizeof(stored);
        if (++result.leaves >= TABLE_SEGMENT_LEAF_LIMIT)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Active segment has too many leaves")));
    }
    if (!result.leaves || result.timestamp_end != timestamp_size)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Active segment timestamp archive has an unexpected tail")));
    return result;
}

static void open_anchor_inputs(TableRecordState *state, const TableStorageMeta *meta, bool write)
{
    segment_file_path(state->data_path, state, NAME_DIR_DATA, meta->data_file_id);
    segment_file_path(state->timestamp_path, state, NAME_DIR_TIMESTAMP, meta->timestamp_file_id);
    if (state->data_fd < 0) state->data_fd = open(state->data_path, (write ? O_RDWR : O_RDONLY) | O_NOFOLLOW);
    if (state->timestamp_fd < 0) state->timestamp_fd = open(state->timestamp_path, (write ? O_RDWR : O_RDONLY) | O_NOFOLLOW);
    struct stat data, timestamps;
    if (state->data_fd < 0 || state->timestamp_fd < 0 ||
        fstat(state->data_fd, &data) || fstat(state->timestamp_fd, &timestamps))
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Cannot read active segment anchor inputs: %m")));
    if (!S_ISREG(data.st_mode) || !S_ISREG(timestamps.st_mode) ||
        data.st_size != meta->data_size || timestamps.st_size != meta->timestamp_size)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Active segment anchor inputs differ from metadata")));
}

static void check_anchor_day(const SegmentAnchors *anchors, int64_t today)
{
    if (anchors->day > today || today - anchors->day > 1)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Active segment has a missing daily checkpoint or a future timestamp")));
}

bool verify_open_table_segment(const uint8_t *table_hash, const char *ca_file, uint64 *checked)
{
    TableRecordState *state = new_record_state(table_hash);
    bool volatile complete = false;
    *checked = 0;
    PG_TRY();
    {
        state->rotation_lock_fd = audit_try_lock(state->directory, NAME_FILE_ROTATION_LOCK);
        if (state->rotation_lock_fd >= 0)
        {
            state->lock_fd = audit_try_lock(state->directory, nullptr);
            if (state->lock_fd >= 0)
            {
                TableStorageMeta meta = {0};
                if (read_storage_meta(state, &meta))
                {
                    open_anchor_inputs(state, &meta, false);
                    SegmentAnchors anchors = verify_segment_anchors(state, meta.data_file_id,
                        meta.data_size, meta.timestamp_size, ca_file);
                    if (anchors.leaves != meta.leaf_count)
                        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Active anchor leaf count differs from metadata")));
                    check_anchor_day(&anchors, imex_anchor_day());
                    *checked = anchors.anchors;
                }
                complete = true;
            }
        }
    }
    PG_FINALLY(); {close_record_state(state);}
    PG_END_TRY();
    return complete;
}

bool anchor_open_table_segment(const uint8_t *table_hash, const char *ca_file, bool bootstrap, uint64 *checked)
{
    for (;;)
    {
        CHECK_FOR_INTERRUPTS();
        TableRecordState *state = new_record_state(table_hash);
        bool volatile rotate = false;
        *checked = 0;
        PG_TRY();
        {
            state->rotation_lock_fd = lock_named_table_file(state, NAME_FILE_ROTATION_LOCK);
            lock_table_storage(state, LOCK_EX);
            TableStorageMeta meta = {0};
            if (!read_storage_meta(state, &meta)) open_segment(state, &meta, 1, 1);
            open_anchor_inputs(state, &meta, true);
            SegmentAnchors anchors = verify_segment_anchors(state, meta.data_file_id,
                meta.data_size, meta.timestamp_size, ca_file);
            if (anchors.leaves != meta.leaf_count)
                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Active anchor leaf count differs from metadata")));
            int64_t today = imex_anchor_day();
            if (!bootstrap || anchors.anchors) check_anchor_day(&anchors, today);
            if (anchors.day > today)
                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Active segment timestamp is in the future")));
            if (anchors.anchors && anchors.day == today)
                *checked = anchors.anchors;
            else if (segment_leaf_limit_reached(&meta))
                rotate = true;
            else
            {
                uint8 imprint[PG_SHA256_DIGEST_LENGTH], digest[PG_SHA256_DIGEST_LENGTH];
                daily_anchor_imprint(state, meta.data_file_id, today, anchors.start,
                    meta.data_size, meta.timestamp_size, anchors.previous, imprint);
                state->response = requestRFC3161(imprint);
                int64_t signed_day;
                if (!verifyRFC3161(&state->response, imprint, ca_file) ||
                    !tsa_timestamp_day(&state->response, &signed_day) || signed_day != today)
                    ereport(ERROR, (errcode(ERRCODE_EXTERNAL_ROUTINE_EXCEPTION), errmsg("Cannot obtain a trusted daily timestamp for the current UTC day")));
                HashElement element = {state->response.data, state->response.size};
                if (!hash256(digest, &element, 1)) elog(ERROR, "Cannot hash daily timestamp");
                if (meta.data_size > INT64_MAX - 45 || state->response.size > INT64_MAX - meta.timestamp_size)
                    ereport(ERROR, (errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED), errmsg("Daily segment anchor is too large")));
                state->previous_data_size = meta.data_size;
                state->previous_timestamp_size = meta.timestamp_size;
                state->meta_replaced = false;
                state->data_write_started = true;
                if (lseek(state->data_fd, 0, SEEK_END) < 0 || lseek(state->timestamp_fd, 0, SEEK_END) < 0)
                    ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot append daily timestamp: %m")));
                write_exact(state->timestamp_fd, state->response.data, state->response.size);
                write_segment_record(state->data_fd, TABLE_RECORD_TIMESTAMP, &meta.timestamp_size,
                                     sizeof(meta.timestamp_size), digest);
                if (fsync(state->timestamp_fd) || fsync(state->data_fd))
                    ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush daily timestamp: %m")));
                meta.data_size += 45;
                meta.timestamp_size += state->response.size;
                meta.leaf_count++;
                publish_storage_meta(state, &meta);
                state->data_write_started = false;
                *checked = anchors.anchors + 1;
            }
        }
        PG_CATCH();
        {
            if (!state->meta_replaced)
            {
                if (state->data_write_started)
                {
                    bool data_clean = ftruncate(state->data_fd, state->previous_data_size) == 0 && fsync(state->data_fd) == 0;
                    bool timestamp_clean = ftruncate(state->timestamp_fd, state->previous_timestamp_size) == 0 && fsync(state->timestamp_fd) == 0;
                    if (!data_clean || !timestamp_clean)
                        ereport(WARNING, (errmsg("Cannot remove incomplete daily anchor: %m")));
                }
                if (state->new_data_file) unlink(state->data_path);
                if (state->new_timestamp_file) unlink(state->timestamp_path);
                unlink(state->temporary_path);
            }
            close_record_state(state);
            PG_RE_THROW();
        }
        PG_END_TRY();
        close_record_state(state);
        if (!rotate) return true;
        close_table_segment_internal(table_hash, bootstrap);
        finalize_table_segments_internal(table_hash, ca_file, bootstrap);
    }
}

static MerkleTree calculate_closed_segment_tree(TableRecordState *state, const TableSegmentJob *job, const char *ca_file)
{
    SegmentAnchors anchors = verify_segment_anchors(state, job->data_file_id,
        job->data_size, job->timestamp_size, ca_file);
    if (anchors.leaves != job->leaf_count)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Closed anchor leaf count differs from its job")));
    const uint64 end = job->data_size + 1 + sizeof(uint32) + 2 * sizeof(uint64) + PG_SHA256_DIGEST_LENGTH;
    uint8_t *leaves = palloc((Size)TABLE_SEGMENT_LEAF_LIMIT * PG_SHA256_DIGEST_LENGTH);
    uint64 position = 0;
    uint32 count = 0;
    while (position < end)
    {
        CHECK_FOR_INTERRUPTS();
        if (count >= TABLE_SEGMENT_LEAF_LIMIT || end - position < 1 + sizeof(uint32) + PG_SHA256_DIGEST_LENGTH)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid closed segment record boundary")));
        uint64 record_start = position;
        uint8 kind;
        uint32 size;
        read_storage_at(state->data_fd, position, &kind, sizeof(kind)); position += sizeof(kind);
        read_storage_at(state->data_fd, position, &size, sizeof(size)); position += sizeof(size);
        if ((uint64)size > end - position - PG_SHA256_DIGEST_LENGTH)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Closed segment payload is truncated")));
        uint8_t calculated[PG_SHA256_DIGEST_LENGTH];
        if (kind == TABLE_RECORD_ROW)
            hash_storage_range(state->data_fd, position, size, calculated);
        else if (kind == TABLE_RECORD_ENCRYPTED_ROW)
        {
            read_storage_at(state->data_fd, position+size, calculated, sizeof(calculated));
            SerializedRowBuffer row = read_verified_archive_row(state->data_fd, position, size, calculated, state->table_hash);
            pfree(row.data);
        }
        else if (kind == TABLE_RECORD_TIMESTAMP && size == sizeof(uint64))
        {
            uint64 offset;
            read_storage_at(state->data_fd, position, &offset, sizeof(offset));
            uint64 length = timestamp_der_size(state->timestamp_fd, offset, job->timestamp_size);
            hash_storage_range(state->timestamp_fd, offset, length, calculated);
        }
        else if (kind == TABLE_RECORD_FINAL_TIMESTAMP && size == 2 * sizeof(uint64) &&
                 record_start == job->data_size && count == TABLE_SEGMENT_LEAF_LIMIT - 1)
            memcpy(calculated, job->closing_hash, sizeof(calculated));
        else
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Unsupported closed segment record type")));
        if (count == 0 && kind != TABLE_RECORD_TIMESTAMP)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Segment does not begin with a timestamp")));
        position += size;
        read_storage_at(state->data_fd, position, leaves + (Size)count * PG_SHA256_DIGEST_LENGTH, PG_SHA256_DIGEST_LENGTH);
        if (memcmp(calculated, leaves + (Size)count * PG_SHA256_DIGEST_LENGTH, sizeof(calculated)) != 0)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Segment record %u has an invalid payload hash", count + 1)));
        position += PG_SHA256_DIGEST_LENGTH;
        count++;
    }
    if (count != TABLE_SEGMENT_LEAF_LIMIT || position != end)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Closed segment does not contain exactly 65536 leaves")));
    MerkleTree tree = {0};
    if (!build_merkle_tree256(leaves, count, &tree))
        elog(ERROR, "Cannot build the closed segment Merkle tree");
    if (job->stage >= TABLE_SEGMENT_TREE_READY && memcmp(job->merkle_root, tree.root, sizeof(tree.root)) != 0)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Closed segment Merkle root differs from its persisted job")));
    pfree(leaves);
    return tree;
}

static void build_closed_segment_tree(TableRecordState *state, TableSegmentJob *job, const char *ca_file)
{
    MerkleTree tree = calculate_closed_segment_tree(state, job, ca_file);
    char path[MAXPGPATH];
    segment_file_path(path, state, NAME_DIR_TREE, job->data_file_id);
    int length = snprintf(state->temporary_path, sizeof(state->temporary_path), "%s.tmp", path);
    if (length < 0 || (size_t)length >= sizeof(state->temporary_path))
        ereport(ERROR, (errcode(ERRCODE_NAME_TOO_LONG), errmsg("Merkle tree path is too long")));
    state->temporary_fd = open(state->temporary_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (state->temporary_fd < 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot create the segment Merkle file: %m")));
    uint32 version = 1;
    uint32 depth = tree.depth;
    uint64 leaf_count = tree.leaf_count;
    uint64 node_count = tree.node_count;
    write_exact(state->temporary_fd, "IMEXTRE1", 8);
    write_exact(state->temporary_fd, &version, sizeof(version));
    write_exact(state->temporary_fd, &depth, sizeof(depth));
    write_exact(state->temporary_fd, &leaf_count, sizeof(leaf_count));
    write_exact(state->temporary_fd, &node_count, sizeof(node_count));
    write_exact(state->temporary_fd, tree.root, sizeof(tree.root));
    write_exact(state->temporary_fd, tree.nodes, tree.node_count * PG_SHA256_DIGEST_LENGTH);
    if (fsync(state->temporary_fd) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush the segment Merkle file: %m")));
    close_storage_fd(&state->temporary_fd);
    if (rename(state->temporary_path, path) != 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot publish the segment Merkle file: %m")));
    sync_storage_directory(state, NAME_DIR_TREE);
    memcpy(job->merkle_root, tree.root, sizeof(job->merkle_root));
    job->stage = TABLE_SEGMENT_TREE_READY;
    publish_segment_job(state, job);
    pfree(tree.nodes);
}

static bool sparse_root_is_anchored(const uint8_t *table_hash, const uint8_t *root, const char *ca_file)
{
    TableRecordState *state = new_record_state(table_hash);
    SparseMerkleTree *tree = palloc0(sizeof(*tree));
    SparseRootRecord *records = nullptr;
    bool anchored = false;
    PG_TRY();
    {
        state->lock_fd = lock_named_table_file(state, NAME_FILE_SPARSE_LOCK);
        char directory[MAXPGPATH];
        make_child_path(directory, state->directory, NAME_DIR_TREE);
        make_child_path(state->meta_path, directory, NAME_FILE_SPARSE_TREE);
        struct stat info;
        if (stat(state->meta_path, &info) == 0)
        {
            size_t count;
            records = load_sparse_tree(state, &count, tree);
            for (size_t i = 0; i < count; i++)
            {
                if (memcmp(records[i].root, root, PG_SHA256_DIGEST_LENGTH) != 0)
                    continue;
                TsaBuffer response = read_archived_response(state, records[i].timestamp_offset, records[i].timestamp_size);
                HashElement element = {response.data, response.size};
                uint8_t hash[PG_SHA256_DIGEST_LENGTH];
                if (!hash256(hash, &element, 1) || memcmp(hash, records[i].timestamp_hash, sizeof(hash)) != 0 ||
                    !verifyRFC3161(&response, root, ca_file))
                    ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid timestamp for an anchored Merkle root")));
                pfree(response.data);
                anchored = true;
                break;
            }
        }
        else if (errno != ENOENT)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect anchored Merkle roots: %m")));
    }
    PG_CATCH();
    {
        close_record_state(state);
        PG_RE_THROW();
    }
    PG_END_TRY();
    if (records)
        pfree(records);
    if (tree->nodes)
        pfree(tree->nodes);
    pfree(tree);
    close_record_state(state);
    return anchored;
}

static void finalize_table_segments_internal(const uint8_t *table_hash, const char *ca_file, bool bootstrap)
{
    TableRecordState *state = new_record_state(table_hash);
    PG_TRY();
    {
        state->lock_fd = lock_named_table_file(state, NAME_FILE_FINALIZER_LOCK);
        TableStorageMeta meta = {0};

        if (read_storage_meta(state, &meta))
        {
            for (uint64 segment_id = 1; segment_id < meta.data_file_id; segment_id++)
            {
                CHECK_FOR_INTERRUPTS();
                TableSegmentJob job;
                if (!read_segment_job(state, segment_id, &job))
                    ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Missing closing job for segment %llu", (unsigned long long)segment_id)));
                if (job.stage == TABLE_SEGMENT_FINALIZED)
                    continue;
                seal_table_segment(state, table_hash, &job, ca_file, bootstrap);
                build_closed_segment_tree(state, &job, ca_file);
                close_storage_fd(&state->data_fd);
                close_storage_fd(&state->timestamp_fd);
                if (!sparse_root_is_anchored(table_hash, job.merkle_root, ca_file))
                    anchor_merkle_root256(table_hash, job.merkle_root, ca_file, nullptr);
                job.stage = TABLE_SEGMENT_FINALIZED;
                publish_segment_job(state, &job);
            }
        }
    }
    PG_CATCH();
    {
        if (state->temporary_path[0])
            unlink(state->temporary_path);
        close_record_state(state);
        PG_RE_THROW();
    }
    PG_END_TRY();
    close_record_state(state);
}

void finalize_table_segments(const uint8_t table_hash[PG_SHA256_DIGEST_LENGTH], const char *ca_file)
{
    finalize_table_segments_internal(table_hash, ca_file, false);
}

static void insert_job_path(TableRecordState *state, const TableInsertJob *job)
{
    int length = snprintf(state->data_path, sizeof(state->data_path), "%s/insert.%llu.%llu.job",
                          state->directory, (unsigned long long)job->full_xid,
                          (unsigned long long)job->sequence);
    if (length < 0 || (size_t)length >= sizeof(state->data_path))
        ereport(ERROR, (errcode(ERRCODE_NAME_TOO_LONG), errmsg("Insert job path is too long")));
}

void save_table_insert_tuple(const uint8_t *table_hash, const TableInsertJob *job, HeapTuple tuple)
{
    TableRecordState *state = new_record_state(table_hash);
    PG_TRY();
    {
        lock_table_storage(state, LOCK_EX);
        insert_job_path(state, job);
        state->data_fd = open(state->data_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (state->data_fd < 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot create insert job: %m")));
        state->new_data_file = true;
        uint32 version = 1;
        uint8_t digest[PG_SHA256_DIGEST_LENGTH];
        HashElement element = {tuple->t_data, tuple->t_len};
        if (!hash256(digest, &element, 1))
            elog(ERROR, "Cannot hash queued tuple");
        write_exact(state->data_fd, "IMEXINS1", 8);
        write_exact(state->data_fd, &version, sizeof(version));
        write_exact(state->data_fd, &tuple->t_len, sizeof(tuple->t_len));
        write_exact(state->data_fd, &job->database_oid, sizeof(job->database_oid));
        write_exact(state->data_fd, &job->user_oid, sizeof(job->user_oid));
        write_exact(state->data_fd, &job->table_oid, sizeof(job->table_oid));
        write_exact(state->data_fd, &job->creator_xid, sizeof(job->creator_xid));
        write_exact(state->data_fd, &job->full_xid, sizeof(job->full_xid));
        write_exact(state->data_fd, &job->sequence, sizeof(job->sequence));
        write_exact(state->data_fd, digest, sizeof(digest));
        write_exact(state->data_fd, tuple->t_data, tuple->t_len);
        if (fsync(state->data_fd) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush insert job: %m")));
        close_storage_fd(&state->data_fd);
        sync_storage_directory(state, nullptr);
    }
    PG_CATCH();
    {
        if (state->new_data_file)
            unlink(state->data_path);
        close_record_state(state);
        PG_RE_THROW();
    }
    PG_END_TRY();
    close_record_state(state);
}

HeapTuple load_table_insert_tuple(const uint8_t *table_hash, const TableInsertJob *job)
{
    TableRecordState *state = new_record_state(table_hash);
    HeapTuple tuple = nullptr;
    PG_TRY();
    {
        insert_job_path(state, job);
        state->data_fd = open(state->data_path, O_RDONLY);
        if (state->data_fd < 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open insert job: %m")));
        struct stat info;
        if (fstat(state->data_fd, &info) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect insert job: %m")));
        char magic[8];
        uint32 version, size;
        TableInsertJob stored;
        uint8_t digest[PG_SHA256_DIGEST_LENGTH], calculated[PG_SHA256_DIGEST_LENGTH];
        read_exact(state->data_fd, magic, sizeof(magic));
        read_exact(state->data_fd, &version, sizeof(version));
        read_exact(state->data_fd, &size, sizeof(size));
        read_exact(state->data_fd, &stored.database_oid, sizeof(stored.database_oid));
        read_exact(state->data_fd, &stored.user_oid, sizeof(stored.user_oid));
        read_exact(state->data_fd, &stored.table_oid, sizeof(stored.table_oid));
        read_exact(state->data_fd, &stored.creator_xid, sizeof(stored.creator_xid));
        read_exact(state->data_fd, &stored.full_xid, sizeof(stored.full_xid));
        read_exact(state->data_fd, &stored.sequence, sizeof(stored.sequence));
        read_exact(state->data_fd, digest, sizeof(digest));
        if (!S_ISREG(info.st_mode) || memcmp(magic, "IMEXINS1", 8) != 0 || version != 1 ||
            size < SizeofHeapTupleHeader || size > MaxAllocSize - HEAPTUPLESIZE ||
            info.st_size != (off_t)(80 + (uint64)size) ||
            stored.database_oid != job->database_oid || stored.user_oid != job->user_oid ||
            stored.table_oid != job->table_oid || stored.creator_xid != job->creator_xid ||
            stored.full_xid != job->full_xid || stored.sequence != job->sequence)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid insert job header")));
        tuple = palloc0(HEAPTUPLESIZE + size);
        tuple->t_len = size;
        tuple->t_tableOid = job->table_oid;
        ItemPointerSetInvalid(&tuple->t_self);
        tuple->t_data = (HeapTupleHeader)((char *)tuple + HEAPTUPLESIZE);
        read_exact(state->data_fd, tuple->t_data, size);
        HashElement element = {tuple->t_data, size};
        if (!hash256(calculated, &element, 1) || memcmp(calculated, digest, sizeof(digest)) != 0 ||
            tuple->t_data->t_hoff < SizeofHeapTupleHeader || tuple->t_data->t_hoff > size ||
            HeapTupleHasExternal(tuple))
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid queued tuple contents")));
    }
    PG_CATCH();
    {
        close_record_state(state);
        PG_RE_THROW();
    }
    PG_END_TRY();
    close_record_state(state);
    return tuple;
}

void remove_table_insert_tuple(const uint8_t *table_hash, const TableInsertJob *job)
{
    TableRecordState *state = new_record_state(table_hash);
    PG_TRY();
    {
        lock_table_storage(state, LOCK_EX);
        insert_job_path(state, job);
        if (unlink(state->data_path) != 0 && errno != ENOENT)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot remove insert job: %m")));
        sync_storage_directory(state, nullptr);
    }
    PG_CATCH();
    {
        close_record_state(state);
        PG_RE_THROW();
    }
    PG_END_TRY();
    close_record_state(state);
}

void write_table_snapshot_boundary(const uint8_t *table_hash, const char *snapshot)
{
    TableRecordState *state = new_record_state(table_hash);
    PG_TRY();
    {
        lock_table_storage(state, LOCK_EX);
        make_child_path(state->meta_path, state->directory, NAME_FILE_SNAPSHOT_BOUNDARY);
        make_child_path(state->temporary_path, state->directory, NAME_FILE_SNAPSHOT_BOUNDARY ".tmp");
        state->temporary_fd = open(state->temporary_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (state->temporary_fd < 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot create snapshot boundary: %m")));
        state->new_data_file = true;

        struct stat info;
        if (lstat(state->meta_path, &info) == 0 || errno != ENOENT)
            ereport(ERROR, (errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE), errmsg("Snapshot boundary already exists or cannot be inspected")));
        write_exact(state->temporary_fd, snapshot, strlen(snapshot));
        if (fsync(state->temporary_fd) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush snapshot boundary: %m")));
        close_storage_fd(&state->temporary_fd);
        if (rename(state->temporary_path, state->meta_path) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot publish snapshot boundary: %m")));
        sync_storage_directory(state, nullptr);
    }
    PG_CATCH();
    {
        if (state->new_data_file)
            unlink(state->temporary_path);
        close_record_state(state);
        PG_RE_THROW();
    }
    PG_END_TRY();
    close_record_state(state);
}

char *read_table_snapshot_boundary(const uint8_t *table_hash)
{
    TableRecordState *state = new_record_state(table_hash);
    char *snapshot = nullptr;
    PG_TRY();
    {
        make_child_path(state->meta_path, state->directory, NAME_FILE_SNAPSHOT_BOUNDARY);
        state->meta_fd = open(state->meta_path, O_RDONLY);
        if (state->meta_fd < 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open snapshot boundary: %m")));
        struct stat info;
        if (fstat(state->meta_fd, &info) != 0)
            ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect snapshot boundary: %m")));
        if (!S_ISREG(info.st_mode) || info.st_size <= 0 || (uint64)info.st_size >= MaxAllocSize)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid snapshot boundary size")));
        snapshot = palloc((Size)info.st_size + 1);
        read_exact(state->meta_fd, snapshot, (size_t)info.st_size);
        snapshot[info.st_size] = '\0';
        if (strlen(snapshot) != (size_t)info.st_size)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid snapshot boundary text")));
    }
    PG_CATCH();
    {
        close_record_state(state);
        PG_RE_THROW();
    }
    PG_END_TRY();
    close_record_state(state);
    return snapshot;
}

static int audit_open(const char *path)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0)
    {
        int code = errno == ENOENT ? ERRCODE_DATA_CORRUPTED : errcode_for_file_access();
        ereport(ERROR, (errcode(code),
                        errmsg("Cannot open verification input \"%s\": %m", path)));
    }
    return fd;
}

static int audit_try_lock(const char *directory, const char *name)
{
    char path[MAXPGPATH];
    if (name)
        make_child_path(path, directory, name);
    else
        strlcpy(path, directory, sizeof(path));
    int fd = open(path, name ? O_RDWR | O_CREAT : O_RDONLY | O_DIRECTORY, 0600);
    if (fd < 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open verification lock: %m")));
    if (flock(fd, LOCK_SH | LOCK_NB) == 0)
        return fd;
    int saved = errno;
    close(fd);
    if (saved == EWOULDBLOCK || saved == EAGAIN)
        return -1;
    errno = saved;
    ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot acquire verification lock: %m")));
    return -1;
}

void release_table_archive_locks(TableArchiveView *view)
{
    close_storage_fd(&view->directory_fd);
    close_storage_fd(&view->rotation_fd);
}

bool lock_table_archive_tail(TableArchiveView *view)
{
    view->rotation_fd = audit_try_lock(view->directory, NAME_FILE_ROTATION_LOCK);
    if (view->rotation_fd < 0)
        return false;
    view->directory_fd = audit_try_lock(view->directory, nullptr);
    if (view->directory_fd < 0)
    {
        release_table_archive_locks(view);
        return false;
    }
    return true;
}

List *table_archive_pending_xids(TableArchiveView *view)
{
    Assert(view->directory_fd >= 0);
    DIR *directory = opendir(view->directory);
    if (!directory)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect insert queue: %m")));
    List *xids = NIL;
    int volatile fd = -1;
    PG_TRY();
    {
        struct dirent *entry;
        while ((entry = readdir(directory)) != nullptr)
        {
            unsigned long long xid, sequence;
            int consumed = 0;
            if (sscanf(entry->d_name, "insert.%llu.%llu.job%n", &xid, &sequence, &consumed) == 2 &&
                consumed > 0 && entry->d_name[consumed] == '\0')
            {
                xids = list_append_unique_oid(xids, (Oid) xid);

                char path[MAXPGPATH], magic[8];
                make_child_path(path, view->directory, entry->d_name);
                fd = audit_open(path);
                struct stat info;
                uint32 version, tuple_size;
                TransactionId row_xmin;
                if (fstat(fd, &info))
                    ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect pending insert: %m")));
                read_storage_at(fd, 0, magic, sizeof(magic));
                read_storage_at(fd, 8, &version, sizeof(version));
                read_storage_at(fd, 12, &tuple_size, sizeof(tuple_size));
                if (memcmp(magic, "IMEXINS1", 8) || version != 1 ||
                    tuple_size < SizeofHeapTupleHeader || info.st_size != (off_t)(80 + (uint64)tuple_size))
                    ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid pending insert frame")));
                read_storage_at(fd, 80 + offsetof(HeapTupleHeaderData, t_choice.t_heap.t_xmin), &row_xmin, sizeof(row_xmin));
                close(fd);
                fd = -1;
                if (TransactionIdIsNormal(row_xmin)) xids = list_append_unique_oid(xids, row_xmin);
            }
        }
    }
    PG_FINALLY();
    {
        if (fd >= 0) close(fd);
        closedir(directory);
    }
    PG_END_TRY();
    view->pending_inserts = xids != NIL;
    return xids;
}

bool capture_table_archive(const uint8_t *table_hash, TableArchiveView *view)
{
    memset(view, 0, sizeof(*view));
    view->directory_fd = view->rotation_fd = -1;
    TableRecordState *state = new_record_state(table_hash);
    strlcpy(view->directory, state->directory, sizeof(view->directory));
    memcpy(view->table_hash, table_hash, sizeof(view->table_hash));
    bool ready = false;
    PG_TRY();
    {
        if (lock_table_archive_tail(view))
        {
            TableCopyProgress progress;
            if (read_table_copy_progress(table_hash, &progress) && progress.status == TABLE_COPY_COMPLETE)
            {
                TableStorageMeta meta = {0};
                if (read_storage_meta(state, &meta))
                {
                    if (meta.data_file_id > MaxAllocSize / sizeof(uint64))
                        ereport(ERROR, (errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED), errmsg("Too many archive segments")));
                    view->segment_count = meta.data_file_id;
                    view->data_limits = palloc0(sizeof(uint64) * view->segment_count);
                    for (uint64 i = 1; i < meta.data_file_id; i++)
                    {
                        TableSegmentJob job;
                        if (!read_segment_job(state, i, &job))
                            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Missing closing job for segment %llu", (unsigned long long) i)));
                        view->data_limits[i - 1] = job.data_size;
                    }
                    view->data_limits[meta.data_file_id - 1] = meta.data_size;
                }
                else if (progress.rows_written != 0)
                    ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Completed nonempty snapshot has lost its archive metadata")));
                ready = true;
            }
            if (!ready)
                release_table_archive_locks(view);
        }
    }
    PG_CATCH();
    {
        release_table_archive_locks(view);
        close_record_state(state);
        PG_RE_THROW();
    }
    PG_END_TRY();
    close_record_state(state);
    return ready;
}

uint64 scan_table_archive(const TableArchiveView *view, TableArchiveRowVisitor visitor, void *argument)
{
    uint64 rows = 0;
    int volatile fd = -1;
    PG_TRY();
    {
        for (uint64 i = 0; i < view->segment_count; i++)
        {
            char path[MAXPGPATH], name[64], directory[MAXPGPATH];
            make_child_path(directory, view->directory, NAME_DIR_DATA);
            snprintf(name, sizeof(name), "%llu.bin", (unsigned long long) (i + 1));
            make_child_path(path, directory, name);
            fd = audit_open(path);
            uint64 position = 0, end = view->data_limits[i];
            while (position < end)
            {
                CHECK_FOR_INTERRUPTS();
                uint8 kind;
                uint32 size;
                uint8 digest[PG_SHA256_DIGEST_LENGTH];
                if (end - position < 5 + sizeof(digest))
                    ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid archive frame boundary")));
                read_storage_at(fd, position, &kind, 1);
                read_storage_at(fd, position + 1, &size, sizeof(size));
                position += 5;
                if ((uint64) size > end - position - sizeof(digest) ||
                    (kind != TABLE_RECORD_ROW && kind != TABLE_RECORD_ENCRYPTED_ROW && !(kind == TABLE_RECORD_TIMESTAMP && size == sizeof(uint64))))
                    ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid archive frame")));
                read_storage_at(fd, position + size, digest, sizeof(digest));
                if (kind == TABLE_RECORD_ROW || kind == TABLE_RECORD_ENCRYPTED_ROW)
                {
                    if (visitor)
                        visitor(rows, fd, position, size, digest, argument);
                    rows++;
                }
                position += size + sizeof(digest);
            }
            close(fd);
            fd = -1;
        }
    }
    PG_FINALLY();
    {
        if (fd >= 0)
            close(fd);
    }
    PG_END_TRY();
    return rows;
}

SerializedRowBuffer read_verified_archive_row(int fd, uint64 offset, uint32 size, const uint8_t *hash, const uint8_t *table_hash)
{
    if (size > MaxAllocSize)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Archived row is too large")));
    SerializedRowBuffer row = {palloc(size ? size : 1), size};
    read_storage_at(fd, offset, row.data, size);
    uint8 kind;
    if (offset < 5) ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid archive row offset")));
    read_storage_at(fd, offset-5, &kind, 1);
    if (kind == TABLE_RECORD_ENCRYPTED_ROW)
    {
        imex_verify_encrypted_row(&row, table_hash, hash);
        return row;
    }
    uint8 digest[PG_SHA256_DIGEST_LENGTH];
    HashElement element = {row.data, size};
    if (!hash256(digest, &element, 1) || memcmp(digest, hash, sizeof(digest)))
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Archived row payload hash does not match")));
    return row;
}

static bool audit_closed_jobs(TableRecordState *state, uint64 *count)
{
    TableStorageMeta meta = {0};
    *count = 0;
    if (!read_storage_meta(state, &meta))
        return true;

    close_storage_fd(&state->lock_fd);
    for (uint64 id = 1; id < meta.data_file_id; id++)
    {
        TableSegmentJob job;
        if (!read_segment_job(state, id, &job))
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Missing closed segment job")));
        if (job.stage != TABLE_SEGMENT_FINALIZED)
            return false;
    }
    *count = meta.data_file_id - 1;
    return true;
}

bool verify_closed_table_trees(const uint8_t *table_hash, const char *ca_file, uint64 *checked)
{
    TableRecordState *state = new_record_state(table_hash);
    bool ready = false;
    *checked = 0;
    PG_TRY();
    {
        state->rotation_lock_fd = audit_try_lock(state->directory, NAME_FILE_FINALIZER_LOCK);
        if (state->rotation_lock_fd >= 0)
        {
            state->lock_fd = audit_try_lock(state->directory, nullptr);
            uint64 count = 0;
            if (state->lock_fd >= 0 && audit_closed_jobs(state, &count))
            {
                close_storage_fd(&state->lock_fd);
                close_storage_fd(&state->rotation_lock_fd);
                for (uint64 id = 1; id <= count; id++)
                {
                    CHECK_FOR_INTERRUPTS();
                    TableSegmentJob job;
                    if (!read_segment_job(state, id, &job))
                        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Missing closed segment job")));
                    segment_file_path(state->data_path, state, NAME_DIR_DATA, id);
                    segment_file_path(state->timestamp_path, state, NAME_DIR_TIMESTAMP, job.timestamp_file_id);
                    state->data_fd = audit_open(state->data_path);
                    state->timestamp_fd = audit_open(state->timestamp_path);
                    struct stat data_info, timestamp_info;
                    if (fstat(state->data_fd, &data_info) || fstat(state->timestamp_fd, &timestamp_info))
                        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect closed segment: %m")));
                    if (data_info.st_size != (off_t)(job.data_size + 53) || timestamp_info.st_size != (off_t) job.timestamp_size)
                        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Closed segment size mismatch")));
                    uint64 opening_offset;
                    read_storage_at(state->data_fd, 5, &opening_offset, sizeof(opening_offset));
                    uint64 opening_size = timestamp_der_size(state->timestamp_fd, opening_offset, job.timestamp_size);
                    if (opening_size > MaxAllocSize)
                        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Opening timestamp is too large")));
                    TsaBuffer opening = {palloc(opening_size), opening_size};
                    read_storage_at(state->timestamp_fd, opening_offset, opening.data, opening.size);
                    uint8 empty_hash[PG_SHA256_DIGEST_LENGTH];
                    HashElement empty = {nullptr, 0};
                    if (!hash256(empty_hash, &empty, 1) || !verifyRFC3161(&opening, empty_hash, ca_file))
                        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid opening segment timestamp")));
                    pfree(opening.data);
                    uint8 imprint[PG_SHA256_DIGEST_LENGTH], digest[PG_SHA256_DIGEST_LENGTH];
                    segment_closing_imprint(state, table_hash, &job, imprint);
                    TsaBuffer response = read_archived_response(state, job.closing_offset, job.closing_size);
                    HashElement element = {response.data, response.size};
                    if (!hash256(digest, &element, 1) || memcmp(digest, job.closing_hash, sizeof(digest)) ||
                        !verifyRFC3161(&response, imprint, ca_file))
                        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid segment closing timestamp")));
                    pfree(response.data);
                    uint64 closing[2];
                    read_storage_at(state->data_fd, job.data_size + 5, closing, sizeof(closing));
                    if (closing[0] != job.closing_offset || closing[1] != job.closing_size)
                        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Closing timestamp reference mismatch")));
                    MerkleTree tree = calculate_closed_segment_tree(state, &job, ca_file);
                    char path[MAXPGPATH];
                    segment_file_path(path, state, NAME_DIR_TREE, id);
                    state->meta_fd = audit_open(path);
                    struct stat info;
                    if (fstat(state->meta_fd, &info))
                        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect Merkle tree: %m")));
                    char magic[8];
                    uint32 version, depth;
                    uint64 leaves, nodes;
                    read_exact(state->meta_fd, magic, 8);
                    read_exact(state->meta_fd, &version, 4);
                    read_exact(state->meta_fd, &depth, 4);
                    read_exact(state->meta_fd, &leaves, 8);
                    read_exact(state->meta_fd, &nodes, 8);
                    read_exact(state->meta_fd, digest, sizeof(digest));
                    if (memcmp(magic, "IMEXTRE1", 8) || version != 1 || depth != tree.depth ||
                        leaves != tree.leaf_count || nodes != tree.node_count ||
                        memcmp(digest, tree.root, sizeof(digest)) || info.st_size != (off_t)(64 + nodes * sizeof(digest)))
                        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid ordinary Merkle tree header")));
                    for (size_t n = 0; n < tree.node_count; n++)
                    {
                        if ((n & 1023) == 0) CHECK_FOR_INTERRUPTS();
                        read_exact(state->meta_fd, digest, sizeof(digest));
                        if (memcmp(digest, tree.nodes + n * sizeof(digest), sizeof(digest)))
                            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Ordinary Merkle node mismatch in segment %llu", (unsigned long long)id)));
                    }
                    pfree(tree.nodes);
                    close_storage_fd(&state->meta_fd);
                    close_storage_fd(&state->data_fd);
                    close_storage_fd(&state->timestamp_fd);
                    (*checked)++;
                }
                ready = true;
            }
        }
    }
    PG_FINALLY();
    {
        close_record_state(state);
    }
    PG_END_TRY();
    return ready;
}

bool verify_sparse_table_tree(const uint8_t *table_hash, const char *ca_file, uint64 *checked)
{
    TableRecordState *state = new_record_state(table_hash);
    bool ready = false;
    *checked = 0;
    PG_TRY();
    {
        state->rotation_lock_fd = audit_try_lock(state->directory, NAME_FILE_FINALIZER_LOCK);
        if (state->rotation_lock_fd >= 0)
        {
            state->archive_lock_fd = audit_try_lock(state->directory, NAME_FILE_SPARSE_LOCK);
            if (state->archive_lock_fd >= 0)
            {
                state->lock_fd = audit_try_lock(state->directory, nullptr);
                uint64 closed = 0;
                if (state->lock_fd >= 0 && audit_closed_jobs(state, &closed))
                {
                    close_storage_fd(&state->lock_fd);
                    char directory[MAXPGPATH];
                    make_child_path(directory, state->directory, NAME_DIR_TREE);
                    make_child_path(state->meta_path, directory, NAME_FILE_SPARSE_TREE);
                    struct stat info;
                    if (stat(state->meta_path, &info) != 0 && errno == ENOENT && closed == 0)
                        ready = true;
                    else
                    {
                        SparseMerkleTree tree = {0};
                        size_t count;
                        SparseRootRecord *records = load_sparse_tree(state, &count, &tree);
                        close_storage_fd(&state->archive_lock_fd);
                        close_storage_fd(&state->rotation_lock_fd);
                        if (count != closed)
                            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Sparse root count differs from finalized segments")));
                        bool *matched = palloc0(count ? count : 1);
                        for (size_t i = 0; i < count; i++)
                        {
                            CHECK_FOR_INTERRUPTS();
                            TsaBuffer response = read_archived_response(state, records[i].timestamp_offset, records[i].timestamp_size);
                            uint8 digest[PG_SHA256_DIGEST_LENGTH];
                            HashElement element = {response.data, response.size};
                            if (!hash256(digest, &element, 1) || memcmp(digest, records[i].timestamp_hash, sizeof(digest)) ||
                                !verifyRFC3161(&response, records[i].root, ca_file))
                                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid sparse root timestamp")));
                            pfree(response.data);
                        }
                        for (uint64 id = 1; id <= closed; id++)
                        {
                            TableSegmentJob job;
                            if (!read_segment_job(state, id, &job))
                                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Missing sparse root segment")));
                            bool found = false;
                            for (size_t i = 0; i < count; i++)
                                if (!matched[i] && !memcmp(records[i].root, job.merkle_root, PG_SHA256_DIGEST_LENGTH))
                                {
                                    matched[i] = found = true;
                                    break;
                                }
                            if (!found)
                                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Finalized segment root is absent from sparse tree")));
                        }
                        if (tree.nodes) pfree(tree.nodes);
                        pfree(records);
                        pfree(matched);
                        *checked = count;
                        ready = true;
                    }
                }
            }
        }
    }
    PG_FINALLY();
    {
        close_record_state(state);
    }
    PG_END_TRY();
    return ready;
}

static void verify_recovery_row(uint64 number, int fd, uint64 offset, uint32 size,
                                const uint8 *digest, void *argument)
{
    (void) number;
    SerializedRowBuffer row = read_verified_archive_row(fd, offset, size, digest, argument);
    if (row.size >= 8 && !memcmp(row.data,"IMEXENC1",8) && imex_recovery_private())
    {
        SerializedRowBuffer plain = imex_decrypt_row(&row,digest);
        pfree(plain.data);
    }
    pfree(row.data);
}

bool verify_table_recovery_source(const uint8_t *table_hash, const TableArchiveView *view, const char *ca_file)
{
    uint64 checked;
    if (!verify_closed_table_trees(table_hash, ca_file, &checked) ||
        !verify_sparse_table_tree(table_hash, ca_file, &checked))
        return false;
    scan_table_archive(view, verify_recovery_row, (void *)table_hash);
    return verify_open_table_segment(table_hash, ca_file, &checked);
}
