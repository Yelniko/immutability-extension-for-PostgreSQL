#include "postgres.h"
#include "miscadmin.h"
#include "storage/ipc.h"
#include "utils/builtins.h"
#include "utils/memutils.h"
#include "varatt.h"
#include <openssl/crypto.h>
#include <openssl/pem.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <crypto/crypto.manager.h>
#include <file/file.const.h>
#include <key/key.manager.h>
#include <timestamp/timestamp.h>

struct ImexPrivateKey {EVP_PKEY *key; uint8 anchor_hash[32]; MemoryContextCallback cleanup;};
typedef struct {MemoryContextCallback cleanup; void *data; Size size;} SecretBuffer;
typedef struct {TsaBuffer response; uint8 record[72];} InitialAnchor;
static EVP_PKEY *public_key, *recovery_key;
static char public_directory[MAXPGPATH];

static void wipe_buffer(void *argument)
{
    SecretBuffer *buffer = argument;
    OPENSSL_cleanse(buffer->data, buffer->size);
}

void imex_cleanse_text(text *value)
{
    SecretBuffer *buffer = palloc(sizeof(*buffer));
    *buffer = (SecretBuffer){.cleanup = {.func = wipe_buffer,.arg = buffer},
                             .data = VARDATA(value),.size = VARSIZE(value)-VARHDRSZ};
    MemoryContextRegisterResetCallback(CurrentMemoryContext, &buffer->cleanup);
}

void imex_private_free(ImexPrivateKey *key)
{
    if (key) {EVP_PKEY_free(key->key); key->key = nullptr;}
}

static void private_cleanup(void *argument) {imex_private_free(argument);}

static ImexPrivateKey *private_handle()
{
    ImexPrivateKey *key = palloc0(sizeof(*key));
    key->cleanup = (MemoryContextCallback){.func = private_cleanup,.arg = key};
    MemoryContextRegisterResetCallback(CurrentMemoryContext, &key->cleanup);
    return key;
}

static void key_path(char *path, const char *name)
{
    if (!DataDir || snprintf(path, MAXPGPATH, "%s/%s/%s", DataDir, IMEX_DIR, name) >= MAXPGPATH)
        elog(ERROR, "Invalid archive key path");
}

EVP_PKEY *imex_public_key()
{
    if (public_key && !strcmp(public_directory, DataDir)) return public_key;
    char path[MAXPGPATH]; key_path(path, IMEX_PUBLIC_KEY_FILE);
    FILE *file = fopen(path, "rb");
    if (!file) ereport(ERROR, (errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE),
        errmsg("Archive public key is not initialized"), errhint("Upgrade the extension and call init() to obtain the one-time recovery block.")));
    EVP_PKEY *key = PEM_read_PUBKEY(file, nullptr, nullptr, nullptr);
    fclose(file);
    if (!key || !EVP_PKEY_is_a(key, "X25519"))
    {EVP_PKEY_free(key); ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid archive X25519 public key")));}
    BIO *canonical = BIO_new(BIO_s_mem());
    uint8 fingerprint[32], stored[32];
    bool matches = canonical && PEM_write_bio_PUBKEY(canonical,key);
    if (matches)
    {
        char *data; long length = BIO_get_mem_data(canonical,&data);
        HashElement element = {data,length}; matches = hash256(fingerprint,&element,1);
    }
    key_path(path,"key.identity");
    int fd = open(path,O_RDONLY|O_NOFOLLOW);
    struct stat info;
    matches = matches && fd >= 0 && fstat(fd,&info)==0 && S_ISREG(info.st_mode) && info.st_size==32 &&
              pread(fd,stored,sizeof(stored),0)==sizeof(stored) && CRYPTO_memcmp(stored,fingerprint,32)==0;
    if (fd >= 0) close(fd);
    BIO_free(canonical);
    if (!matches)
    {EVP_PKEY_free(key); ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Archive public-key fingerprint is missing or does not match")));}
    EVP_PKEY_free(public_key); public_key = key;
    strlcpy(public_directory, DataDir, sizeof(public_directory));
    return public_key;
}

static void read_exact(int fd, void *out, Size size)
{
    uint8 *p = out;
    while (size)
    {
        ssize_t count = read(fd, p, size);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Initial archive anchor is truncated")));
        p += count; size -= count;
    }
}

static InitialAnchor initial_anchor()
{
    InitialAnchor result = {0};
    char path[MAXPGPATH]; key_path(path, NAME_DIR_TABLE_LIST "/" NAME_FILE_LIST_TABLE);
    int fd = open(path, O_RDONLY);
    volatile int tsa = -1;
    if (fd < 0) ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot open initial archive anchor: %m")));
    PG_TRY();
    {
        struct stat info;
        if (flock(fd, LOCK_SH) || fstat(fd, &info)) elog(ERROR, "Cannot lock initial archive anchor");
        if (info.st_size < 72 || info.st_size % 72)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid initial table registry")));
        bool next = info.st_size > 72;
        read_exact(fd, result.record, 72);
        uint8 zero[32] = {0}, empty[32]; uint64 offset, size = 0;
        memcpy(&offset, result.record+64, 8);
        if (!hash256(empty, nullptr, 0) || memcmp(result.record, zero, 32) || memcmp(result.record+32, empty, 32) || offset)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid archive starting state")));
        if (next)
        {
            uint8 record[72]; read_exact(fd, record, 72); memcpy(&size, record+64, 8);
        }
        key_path(path, NAME_DIR_TABLE_LIST "/" NAME_FILE_LIST_TIMESTAMP);
        tsa = open(path, O_RDONLY);
        if (tsa < 0 || fstat(tsa, &info)) elog(ERROR, "Cannot open initial TSA response");
        if (!next) size = info.st_size;
        if (!size || size > 16*1024*1024 || size > (uint64)info.st_size)
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Invalid initial TSA response length")));
        result.response = (TsaBuffer){palloc(size),size}; read_exact(tsa, result.response.data, size);
        if (!verifyRFC3161(&result.response, empty, nullptr))
            ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Initial TSA signature or imprint does not match")));
    }
    PG_FINALLY(); {if (tsa >= 0) close(tsa); close(fd);}
    PG_END_TRY();
    return result;
}

void imex_verify_recovery_anchor(const uint8 expected[32])
{
    InitialAnchor anchor = initial_anchor();
    uint8 actual[32]; HashElement element = {anchor.response.data, anchor.response.size};
    bool matches = hash256(actual, &element, 1) && CRYPTO_memcmp(actual, expected, 32) == 0;
    pfree(anchor.response.data);
    if (!matches)
        ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED),
                       errmsg("Initial TSA anchor changed after the recovery block was validated")));
}

static void write_public_file(const char *path, const void *data, Size size)
{
    int fd = open(path, O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW, 0600);
    if (fd < 0) ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot create archive public-key metadata: %m")));
    bool ok = true; const uint8 *p = data;
    while (size)
    {
        ssize_t written = write(fd, p, size);
        if (written < 0 && errno == EINTR) continue;
        if (written <= 0) {ok = false; break;}
        p += written; size -= written;
    }
    ok = ok && fsync(fd) == 0;
    if (close(fd)) ok = false;
    if (!ok) {unlink(path); ereport(ERROR, (errcode_for_file_access(), errmsg("Cannot flush archive public-key metadata: %m")));}
}

text *imex_initialize_recovery_key()
{
    char directory[MAXPGPATH], path[MAXPGPATH], identity[MAXPGPATH];
    key_path(directory, ""); key_path(path, IMEX_PUBLIC_KEY_FILE); key_path(identity, "key.identity");
    int lock = open(directory, O_RDONLY|O_DIRECTORY);
    if (lock < 0) elog(ERROR, "Archive directory is not initialized");
    typedef struct {EVP_PKEY_CTX *generation; BIO *private, *public; ImexPrivateKey *key; bool published, identity, complete;} Resources;
    Resources *state = palloc0(sizeof(*state));
    text *result = nullptr;
    PG_TRY();
    {
        if (flock(lock, LOCK_EX)) elog(ERROR, "Cannot lock archive key initialization");
        struct stat info;
        if (!lstat(path, &info))
        {
            imex_public_key();
            ereport(NOTICE, (errmsg("Recovery key is already initialized; the private recovery block cannot be displayed again")));
        }
        else
        {
            if (errno != ENOENT) elog(ERROR, "Cannot inspect archive public key");
            if (!lstat(identity, &info) || errno != ENOENT)
                ereport(ERROR, (errcode(ERRCODE_DATA_CORRUPTED), errmsg("Archive public key is missing; generating a replacement would lose access to encrypted rows")));
            InitialAnchor anchor = initial_anchor();
            state->generation = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr);
            state->key = private_handle(); state->private = BIO_new(BIO_s_mem()); state->public = BIO_new(BIO_s_mem());
            if (!state->generation || !state->private || !state->public || EVP_PKEY_keygen_init(state->generation) <= 0 ||
                EVP_PKEY_keygen(state->generation, &state->key->key) <= 0 ||
                !PEM_write_bio_PrivateKey(state->private, state->key->key, nullptr, nullptr, 0, nullptr, nullptr) ||
                !PEM_write_bio_PUBKEY(state->public, state->key->key)) elog(ERROR, "Cannot generate archive X25519 key pair");
            char *private_data, *public_data;
            long private_size = BIO_get_mem_data(state->private, &private_data), public_size = BIO_get_mem_data(state->public, &public_data);
            char *base64 = palloc(4*((anchor.response.size+2)/3)+1);
            int encoded = EVP_EncodeBlock((uint8 *)base64, anchor.response.data, anchor.response.size);
            if (encoded <= 0) elog(ERROR, "Cannot encode initial TSA response");
            Size lines = (encoded+63)/64;
            char *wrapped = palloc(encoded+lines+1), *position = wrapped;
            for (int offset = 0; offset < encoded; offset += 64)
            {
                int width = Min(64, encoded-offset);
                memcpy(position, base64+offset, width); position += width;
                *position++ = '\n';
            }
            *position = 0;
            Size size = strlen(IMEX_BUNDLE_BEGIN)+1+private_size+encoded+lines+strlen(IMEX_BUNDLE_END)+1;
            result = palloc(VARHDRSZ+size+1); SET_VARSIZE(result, VARHDRSZ+size);
            snprintf(VARDATA(result), size+1, "%s\n%.*s%s%s\n", IMEX_BUNDLE_BEGIN, (int)private_size, private_data, wrapped, IMEX_BUNDLE_END);
            pfree(wrapped); pfree(base64);
            imex_cleanse_text(result);
            write_public_file(path, public_data, public_size); state->published = true;
            uint8 digest[32]; HashElement element = {public_data,public_size};
            if (!hash256(digest, &element, 1)) elog(ERROR, "Cannot fingerprint public key");
            write_public_file(identity, digest, sizeof(digest)); state->identity = true;
            if (fsync(lock)) elog(ERROR, "Cannot flush archive public-key directory");
            ereport(NOTICE, (errmsg("Данные ниже нужны для восстановления таблиц. Сохраните весь блок вне PostgreSQL: он выводится только один раз.")));
        }
        state->complete = true;
    }
    PG_FINALLY();
    {
        if (!state->complete)
        {
            if (state->published) unlink(path);
            if (state->identity) unlink(identity);
        }
        if (state->private)
        {
            char *data; long size = BIO_get_mem_data(state->private, &data);
            if (size > 0) OPENSSL_cleanse(data, size);
        }
        BIO_free(state->private); BIO_free(state->public); EVP_PKEY_CTX_free(state->generation);
        imex_private_free(state->key); close(lock);
    }
    PG_END_TRY();
    return result;
}

static int no_passphrase(char *buffer, int size, int writing, void *argument)
{
    (void)buffer;
    (void)size;
    (void)writing;
    (void)argument;
    return 0;
}

ImexPrivateKey *imex_parse_recovery_bundle(const text *bundle)
{
    Size size = VARSIZE_ANY_EXHDR(bundle);
    if (size > 24*1024*1024 || memchr(VARDATA_ANY(bundle), 0, size))
        ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE), errmsg("Invalid recovery data block")));
    char *copy = text_to_cstring(bundle);
    SecretBuffer *wipe = palloc(sizeof(*wipe));
    *wipe = (SecretBuffer){.cleanup = {.func=wipe_buffer,.arg=wipe},.data=copy,.size=size};
    MemoryContextRegisterResetCallback(CurrentMemoryContext, &wipe->cleanup);

    char *to = copy;
    for (char *from = copy; *from; from++) if (*from != '\r') *to++ = *from;
    *to = 0;
    char *first = copy;
    while (*first == '\n') first++;
    if (first != copy) memmove(copy,first,strlen(first)+1);
    Size begin = strlen(IMEX_BUNDLE_BEGIN), end = strlen(IMEX_BUNDLE_END);
    Size actual = strlen(copy);
    while (actual && copy[actual-1] == '\n') copy[--actual] = 0;
    if (actual < begin+end+3 || strncmp(copy, IMEX_BUNDLE_BEGIN, begin) || copy[begin] != '\n' ||
        strcmp(copy+actual-end, IMEX_BUNDLE_END) || copy[actual-end-1] != '\n')
        ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE), errmsg("Recovery block must have BEGIN and END markers on separate lines")));
    copy[actual-end-1] = 0;
    BIO *bio = BIO_new_mem_buf(copy+begin+1, -1);
    ImexPrivateKey *key = private_handle();
    PG_TRY();
    {
        key->key = bio ? PEM_read_bio_PrivateKey(bio, nullptr, no_passphrase, nullptr) : nullptr;
        if (!key->key || !EVP_PKEY_is_a(key->key, "X25519"))
            ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE), errmsg("Recovery block does not contain an X25519 private key")));
        char *rest; long remaining = BIO_get_mem_data(bio, &rest);
        uint8 *encoded = palloc(remaining+1); Size length = 0;
        for (long i = 0; i < remaining; i++)
        {
            char c = rest[i];
            if (c == '\n' || c == ' ' || c == '\t') continue;
            if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '='))
                ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE), errmsg("Invalid TSA base64 in recovery block")));
            encoded[length++] = c;
        }
        if (!length || length%4) ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE), errmsg("Invalid TSA base64 length")));
        uint8 *decoded = palloc(3*(length/4));
        int decoded_size = EVP_DecodeBlock(decoded, encoded, length);
        if (decoded_size < 0) ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE), errmsg("Invalid TSA base64")));
        if (encoded[length-1] == '=') decoded_size--;
        if (length > 1 && encoded[length-2] == '=') decoded_size--;
        InitialAnchor anchor = initial_anchor();
        if (decoded_size != anchor.response.size || CRYPTO_memcmp(decoded, anchor.response.data, decoded_size))
            ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE), errmsg("Recovery TSA response does not match this archive's initial anchor")));
        HashElement element = {decoded, decoded_size};
        if (!hash256(key->anchor_hash, &element, 1)) elog(ERROR, "Cannot pin the recovery TSA anchor");
        pfree(anchor.response.data);
        uint8 supplied[32], expected[32]; size_t a = 32, b = 32;
        if (EVP_PKEY_get_raw_public_key(key->key, supplied, &a) != 1 || a != 32 ||
            EVP_PKEY_get_raw_public_key(imex_public_key(), expected, &b) != 1 || b != 32 || CRYPTO_memcmp(supplied, expected, 32))
            ereport(ERROR, (errcode(ERRCODE_INVALID_PARAMETER_VALUE), errmsg("Recovery private key does not match the archive public key")));
    }
    PG_FINALLY(); {BIO_free(bio); OPENSSL_cleanse(copy, size);}
    PG_END_TRY();
    return key;
}

void imex_private_export(ImexPrivateKey *key, uint8 raw[32])
{
    size_t size = 32;
    if (!key || !key->key || EVP_PKEY_get_raw_private_key(key->key, raw, &size) != 1 || size != 32)
        elog(ERROR, "Cannot export the in-memory recovery key");
}

void imex_private_anchor_hash(ImexPrivateKey *key, uint8 hash[32])
{
    memcpy(hash, key->anchor_hash, 32);
}

void imex_clear_recovery_private()
{
    EVP_PKEY_free(recovery_key);
    recovery_key = nullptr;
}

static void recovery_private_exit(int code, Datum argument)
{
    (void)code;
    (void)argument;
    imex_clear_recovery_private();
}

void imex_set_recovery_private(const uint8 raw[32])
{
    imex_clear_recovery_private();
    recovery_key = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, raw, 32);
    if (!recovery_key) elog(ERROR, "Cannot load in-memory recovery key");
    before_shmem_exit(recovery_private_exit, (Datum)0);
}
EVP_PKEY *imex_recovery_private() {return recovery_key;}
