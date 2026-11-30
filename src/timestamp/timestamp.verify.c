#include <stdlib.h>
#include <openssl/opensslv.h>
#include <openssl/ts.h>
#include <openssl/x509.h>

#include <timestamp/timestamp.h>

bool verifyRFC3161(const TsaBuffer *buffer, const unsigned char hash[HASH_SIZE], const char *ca_file)
{
    if (!buffer || !buffer->data || !hash || buffer->size == 0 || buffer->size > LONG_MAX)
        return false;

    const unsigned char *ptr = buffer->data;
    TS_RESP *resp = d2i_TS_RESP(nullptr, &ptr, (long)buffer->size);

    TS_VERIFY_CTX *ctx = TS_VERIFY_CTX_new();
    X509_STORE *store = X509_STORE_new();

    unsigned char *imprint = OPENSSL_memdup(hash, HASH_SIZE);

    bool valid = false;

    if (!resp || !ctx || !store || !imprint)
        goto cleanup;

    if (ptr != buffer->data + buffer->size)
        goto cleanup;

    int loaded = ca_file ? X509_STORE_load_file(store, ca_file) : X509_STORE_set_default_paths(store);

    if (loaded != 1)
        goto cleanup;

    TS_VERIFY_CTX_set_flags(ctx, TS_VFY_SIGNATURE | TS_VFY_VERSION | TS_VFY_IMPRINT | TS_VFY_SIGNER);

#if OPENSSL_VERSION_NUMBER >= 0x30400000L
    if (!TS_VERIFY_CTX_set0_imprint(ctx, imprint, HASH_SIZE))
#else
    if (!TS_VERIFY_CTX_set_imprint(ctx, imprint, HASH_SIZE))
#endif
        goto cleanup;

    imprint = nullptr;
#if OPENSSL_VERSION_NUMBER >= 0x30400000L
    if (!TS_VERIFY_CTX_set0_store(ctx, store))
#else
    if (!TS_VERIFY_CTX_set_store(ctx, store))
#endif
        goto cleanup;

    store = nullptr;
    valid = TS_RESP_verify_response(ctx, resp) == 1;

    cleanup:

    OPENSSL_free(imprint);
    X509_STORE_free(store);
    TS_VERIFY_CTX_free(ctx);
    TS_RESP_free(resp);

    return valid;
}
