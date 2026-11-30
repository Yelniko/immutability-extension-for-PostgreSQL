#include "postgres.h"
#include "miscadmin.h"
#include "port/atomics.h"
#include "storage/shmem.h"
#include "access/xact.h"
#include "storage/ipc.h"
#include "storage/procarray.h"
#include "commands/extension.h"
#include "utils/builtins.h"
#include "utils/lsyscache.h"

#include <integrity.h>
#include <file/file.const.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <unistd.h>

typedef struct
{

    pg_atomic_uint64 failure;
    pg_atomic_uint32 restored;
    pg_atomic_uint32 recovery;
} ImexIntegrityState;

#define FAILURE_POSTGRES 1U
#define FAILURE_ARCHIVE 2U
#define FAILURE_MASK UINT64CONST(3)
#define RECOVERY_FROZEN 0x80000000U

static ImexIntegrityState *integrity_state = nullptr;
static ImexIntegrityState standalone_state;
static bool registered = false;
static unsigned int internal_access_depth = 0;

static void ensure_standalone_state()
{
    if (!integrity_state && !IsUnderPostmaster && !IsPostmasterEnvironment)
    {
        pg_atomic_init_u64(&standalone_state.failure, 0);
        pg_atomic_init_u32(&standalone_state.restored, 0);
        pg_atomic_init_u32(&standalone_state.recovery, 0);
        integrity_state = &standalone_state;
    }
}

static void integrity_shmem_request(void *argument)
{
    (void) argument;
    ShmemRequestStruct(.name = "immutability extension integrity state",
                       .size = sizeof(ImexIntegrityState),
                       .ptr = (void **) &integrity_state);
}

static void integrity_shmem_init(void *argument)
{
    (void) argument;
    pg_atomic_init_u64(&integrity_state->failure, 0);
    pg_atomic_init_u32(&integrity_state->restored, 0);
    pg_atomic_init_u32(&integrity_state->recovery, 0);
}

static bool integrity_marker_paths(char *path, char *directory)
{
    if (!DataDir)
        return false;
    int dir_length = snprintf(directory, MAXPGPATH, "%s/%s", DataDir, IMEX_DIR);
    int path_length = snprintf(path, MAXPGPATH, "%s/%s", directory, NAME_FILE_INTEGRITY_FAILURE);
    return dir_length >= 0 && dir_length < MAXPGPATH && path_length >= 0 && path_length < MAXPGPATH;
}

static uint32 marker_flags(char marker)
{
    switch (marker)
    {
        case 'S': return FAILURE_POSTGRES;
        case 'A': return FAILURE_ARCHIVE;
        case 'B': return FAILURE_POSTGRES | FAILURE_ARCHIVE;
        default: return FAILURE_ARCHIVE;
    }
}

static int lock_integrity_marker(const char *directory)
{
    char path[MAXPGPATH];
    if (snprintf(path, sizeof(path), "%s/.integrity.lock", directory) >= sizeof(path))
        return -1;
    int fd = open(path, O_RDWR | O_CREAT | O_NOFOLLOW, 0600);
    if (fd < 0) return -1;
    int result;
    do {result = flock(fd, LOCK_EX);} while (result && errno == EINTR);
    if (result) {int saved = errno; close(fd); errno = saved; return -1;}
    return fd;
}

static void restore_integrity_failure()
{
    if (!integrity_state || !DataDir || pg_atomic_read_u32(&integrity_state->restored))
        return;
    char path[MAXPGPATH], directory[MAXPGPATH];
    uint32 flags = 0;
    if (!integrity_marker_paths(path, directory))
        flags = FAILURE_ARCHIVE;
    else
    {
        int lock = lock_integrity_marker(directory);
        if (lock < 0 && errno != ENOENT)
            flags = FAILURE_ARCHIVE;

        if (lock >= 0 && pg_atomic_read_u32(&integrity_state->restored))
        {close(lock); return;}
        int fd = open(path, O_RDONLY | O_NOFOLLOW);
        if (fd >= 0)
        {
            char marker;
            struct stat info;
            flags |= fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_size == 1 &&
                    pread(fd, &marker, 1, 0) == 1 ? marker_flags(marker) : FAILURE_ARCHIVE;
            close(fd);
        }
        else if (errno != ENOENT)
        {
            flags = FAILURE_ARCHIVE;
            ereport(WARNING, (errcode_for_file_access(), errmsg("Cannot inspect the extension integrity marker: %m")));
        }
        if (flags) pg_atomic_fetch_or_u64(&integrity_state->failure, flags);
        pg_atomic_write_u32(&integrity_state->restored, 1);
        if (lock >= 0) close(lock);
        return;
    }
    if (flags) pg_atomic_fetch_or_u64(&integrity_state->failure, flags);
    pg_atomic_write_u32(&integrity_state->restored, 1);
}

static void persist_integrity_failure()
{
    char path[MAXPGPATH], directory[MAXPGPATH];
    if (!integrity_marker_paths(path, directory))
    {
        elog(WARNING, "Cannot persist the extension integrity state: invalid archive path");
        return;
    }
    bool created = true;
    int fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0 && errno == EEXIST)
    {
        created = false;
        fd = open(path, O_RDWR | O_NOFOLLOW);
    }
    if (fd < 0)
    {
        ereport(WARNING, (errcode_for_file_access(), errmsg("Cannot persist the extension integrity marker: %m")));
        return;
    }
    bool written = flock(fd, LOCK_EX) == 0;
    if (written && !created)
    {
        char old;
        if (pread(fd, &old, 1, 0) == 1)
            pg_atomic_fetch_or_u64(&integrity_state->failure, marker_flags(old));
    }
    uint32 flags = pg_atomic_read_u64(&integrity_state->failure) & FAILURE_MASK;
    char marker = flags == FAILURE_POSTGRES ? 'S' : flags == FAILURE_ARCHIVE ? 'A' : 'B';
    written = written && pwrite(fd, &marker, 1, 0) == 1 && ftruncate(fd, 1) == 0 && fsync(fd) == 0;
    int saved_errno = errno;
    if (close(fd) != 0) {written = false; saved_errno = errno;}
    if (written)
    {
        fd = open(directory, O_RDONLY | O_DIRECTORY);
        if (fd < 0) {written = false; saved_errno = errno;}
        else
        {
            if (fsync(fd) != 0) {written = false; saved_errno = errno;}
            close(fd);
        }
    }
    if (!written)
    {
        errno = saved_errno;
        ereport(WARNING, (errcode_for_file_access(), errmsg("Cannot flush the extension integrity marker: %m")));
    }
}

void imex_register_integrity_guard()
{
    if (registered)
        return;
    static const ShmemCallbacks callbacks = {
        .flags = SHMEM_CALLBACKS_ALLOW_AFTER_STARTUP,
        .request_fn = integrity_shmem_request,
        .init_fn = integrity_shmem_init
    };
    RegisterShmemCallbacks(&callbacks);
    registered = true;
}

bool imex_integrity_failed()
{
    ensure_standalone_state();
    restore_integrity_failure();
    return integrity_state && (pg_atomic_read_u64(&integrity_state->failure) & FAILURE_MASK) != 0;
}

bool imex_is_integrity_error(int code)
{
    return code == IMEX_ERR_POSTGRES_CORRUPTED || code == IMEX_ERR_ARCHIVE_CORRUPTED ||
           code == ERRCODE_DATA_CORRUPTED || code == ERRCODE_UNDEFINED_FILE;
}

bool imex_classify_integrity_error(ErrorData *error)
{
    if (!imex_is_integrity_error(error->sqlerrcode)) return false;
    bool postgres = error->sqlerrcode == IMEX_ERR_POSTGRES_CORRUPTED;
    error->sqlerrcode = postgres ? IMEX_ERR_POSTGRES_CORRUPTED : IMEX_ERR_ARCHIVE_CORRUPTED;
    const char *prefix = postgres ? "[IMEX_POSTGRES_CORRUPTED]" : "[IMEX_ARCHIVE_CORRUPTED]";
    if (strncmp(error->message, prefix, strlen(prefix)))
    {
        char *message = psprintf("%s %s", prefix, error->message);
        pfree(error->message);
        error->message = message;
    }
    if (error->hint) pfree(error->hint);
    bool archive_failed_before = postgres && imex_integrity_error_code() == IMEX_ERR_ARCHIVE_CORRUPTED;
    error->hint = pstrdup(archive_failed_before ?
        "A previous archive failure remains latched. Recovery from this archive is not authorized despite the current SQL mismatch." : postgres ?
        imex_recovery_hint(InvalidOid) :
        "The archive is not trusted. Recovery from this archive is not available; an independent intact copy is required.");
    return true;
}

void imex_mark_integrity_error(int code)
{
    ensure_standalone_state();
    restore_integrity_failure();
    Assert(integrity_state != nullptr);
    uint64 previous = pg_atomic_read_u64(&integrity_state->failure), next;
    uint32 flag = code == IMEX_ERR_POSTGRES_CORRUPTED ? FAILURE_POSTGRES : FAILURE_ARCHIVE;
    do {next = (previous + UINT64CONST(4)) | (previous & FAILURE_MASK) | flag;}
    while (!pg_atomic_compare_exchange_u64(&integrity_state->failure, &previous, next));
    pg_atomic_write_u32(&integrity_state->restored, 1);
    char path[MAXPGPATH], directory[MAXPGPATH];
    int lock = integrity_marker_paths(path, directory) ? lock_integrity_marker(directory) : -1;
    persist_integrity_failure();
    if (lock >= 0) close(lock);
}

void imex_mark_integrity_failed()
{
    imex_mark_integrity_error(IMEX_ERR_ARCHIVE_CORRUPTED);
}

int imex_integrity_error_code()
{
    if (!imex_integrity_failed()) return 0;
    return (pg_atomic_read_u64(&integrity_state->failure) & FAILURE_ARCHIVE) ?
           IMEX_ERR_ARCHIVE_CORRUPTED : IMEX_ERR_POSTGRES_CORRUPTED;
}

uint64 imex_integrity_checkpoint()
{
    (void) imex_integrity_failed();
    return integrity_state ? pg_atomic_read_u64(&integrity_state->failure) : 0;
}

bool imex_recovery_clear_quarantine(uint64 checkpoint)
{
    if (!integrity_state ||
        pg_atomic_read_u32(&integrity_state->recovery) != ((uint32)MyProcPid | RECOVERY_FROZEN) ||
        (checkpoint & FAILURE_MASK) != FAILURE_POSTGRES)
        elog(ERROR, "Only the frozen recovery owner can clear a PostgreSQL-only quarantine");
    char path[MAXPGPATH], directory[MAXPGPATH];
    if (!integrity_marker_paths(path, directory)) elog(ERROR, "Invalid integrity marker path");
    int lock = lock_integrity_marker(directory);
    if (lock < 0)
        ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot lock recovery quarantine marker: %m")));
    bool cleared = false;
    PG_TRY();
    {
        if (pg_atomic_read_u64(&integrity_state->failure) == checkpoint)
        {
            int fd = open(path, O_RDONLY | O_NOFOLLOW);
            if (fd >= 0)
            {
                char marker; struct stat info;
                bool valid = fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_size == 1 &&
                             pread(fd, &marker, 1, 0) == 1 && marker == 'S';
                close(fd);
                if (!valid)
                    ereport(ERROR, (errcode(IMEX_ERR_ARCHIVE_CORRUPTED), errmsg("Recovery quarantine marker is not PostgreSQL-only")));
            }
            else if (errno != ENOENT)
                ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot inspect recovery quarantine marker: %m")));
            if (unlink(path) && errno != ENOENT)
                ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot remove recovery quarantine marker: %m")));
            int directory_fd = open(directory, O_RDONLY | O_DIRECTORY);
            bool durable = directory_fd >= 0 && fsync(directory_fd) == 0;
            if (directory_fd >= 0) close(directory_fd);
            if (!durable)
            {
                persist_integrity_failure();
                ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush cleared recovery quarantine: %m")));
            }
            uint64 expected = checkpoint;
            cleared = pg_atomic_compare_exchange_u64(&integrity_state->failure, &expected, checkpoint & ~FAILURE_MASK);
            if (!cleared) persist_integrity_failure();
        }
    }
    PG_FINALLY(); {close(lock);}
    PG_END_TRY();
    return cleared;
}

void imex_rethrow_integrity_error(MemoryContext context)
{
    MemoryContextSwitchTo(context);
    ErrorData *error = CopyErrorData();
    FlushErrorState();
    if (imex_classify_integrity_error(error)) imex_mark_integrity_error(error->sqlerrcode);
    ReThrowError(error);
}

void imex_internal_access_begin()
{
    internal_access_depth++;
}

void imex_internal_access_end()
{
    Assert(internal_access_depth > 0);
    internal_access_depth--;
}

bool imex_internal_access_active()
{
    return internal_access_depth != 0;
}

char *imex_recovery_hint(Oid table_oid)
{
    bool catalogs_available = IsTransactionState() && !IsAbortedTransactionBlockState();
    Oid extension = catalogs_available ? get_extension_oid("immutability_extension", true) : InvalidOid;
    char *schema = OidIsValid(extension) ? get_namespace_name(get_extension_schema(extension)) : "public";
    char *table = catalogs_available && OidIsValid(table_oid) ? quote_qualified_identifier(get_namespace_name(get_rel_namespace(table_oid)),
                                                                  get_rel_name(table_oid)) : "schema.table";
    return psprintf("Recovery from verified archived data is possible. Run SELECT %s.recover_table(%s::regclass, $1); "
                    "Supply the complete saved BEGIN/END recovery block as parameter $1. "
                    "Recovery waits for writes to finish, then temporarily blocks writes to all protected tables.",
                    quote_identifier(schema), quote_literal_cstr(table));
}

static uint32 recovery_state()
{
    ensure_standalone_state();
    if (!integrity_state) return 0;
    uint32 state = pg_atomic_read_u32(&integrity_state->recovery);
    if (state && !BackendPidGetProc(state & ~RECOVERY_FROZEN))
        pg_atomic_compare_exchange_u32(&integrity_state->recovery, &state, 0);
    return pg_atomic_read_u32(&integrity_state->recovery);
}

void imex_recovery_release()
{
    if (!integrity_state) return;
    uint32 state = pg_atomic_read_u32(&integrity_state->recovery);
    if ((state & ~RECOVERY_FROZEN) == (uint32)MyProcPid)
        pg_atomic_compare_exchange_u32(&integrity_state->recovery, &state, 0);
}

static void recovery_exit(int code, Datum argument)
{
    (void) code; (void) argument;
    imex_recovery_release();
}

bool imex_recovery_claim()
{
    if (recovery_state()) return false;
    uint32 expected = 0;
    if (!integrity_state || !pg_atomic_compare_exchange_u32(&integrity_state->recovery, &expected, MyProcPid)) return false;
    before_shmem_exit(recovery_exit, (Datum)0);
    return true;
}

void imex_recovery_freeze()
{
    uint32 expected = MyProcPid;
    if (!integrity_state || !pg_atomic_compare_exchange_u32(&integrity_state->recovery, &expected, MyProcPid | RECOVERY_FROZEN))
        elog(ERROR, "Recovery worker does not own the write barrier");
}

bool imex_recovery_active() {return recovery_state() != 0;}
bool imex_recovery_blocks_writes() {return (recovery_state() & RECOVERY_FROZEN) != 0;}
