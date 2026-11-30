#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <curl/curl.h>
#include <openssl/evp.h>
#include <openssl/pkcs7.h>
#include <openssl/ts.h>
#include <openssl/objects.h>
#include <openssl/x509.h>

#include <timestamp/timestamp.h>

#include "timestamp.const.h"
#include "timestamp.h"

static size_t tsa_write_callback(char *ptr, size_t size, size_t n, void *userdata)
{
    TsaBuffer *buffer = userdata;
    if (size != 0 && n > SIZE_MAX / size)
        return 0;

    size_t received = size * n;
    if (received > MAX_RESPONSE_SIZE || buffer->size > MAX_RESPONSE_SIZE - received)
        return 0;

    if (received == 0)
        return 0;

    unsigned char *new_data = realloc(buffer->data, buffer->size + received);

    if (new_data == NULL)
        return 0;

    buffer->data = new_data;
    memcpy(buffer->data + buffer->size, ptr, received);
    buffer->size += received;

    return received;
}

int tsa_extract_hash(const TsaBuffer *buffer, unsigned char hash[HASH_SIZE])
{
    if (!buffer || !buffer->data || !hash || buffer->size == 0 || buffer->size > LONG_MAX)
        return 0;

    const unsigned char *ptr = buffer->data;

    TS_RESP *resp = d2i_TS_RESP(nullptr, &ptr, (long)buffer->size);
    if (!resp)
        return 0;

    int success = 0;
    if (ptr != buffer->data + buffer->size)
        goto cleanup;

    PKCS7 *token = TS_RESP_get_token(resp);
    if (!token || !PKCS7_type_is_signed(token))
        goto cleanup;

    STACK_OF(PKCS7_SIGNER_INFO) *signers = PKCS7_get_signer_info(token);
    if (!signers || sk_PKCS7_SIGNER_INFO_num(signers) != 1)
        goto cleanup;

    PKCS7_SIGNER_INFO *signer = sk_PKCS7_SIGNER_INFO_value(signers, 0);
    if (!signer || !signer->enc_digest)
        goto cleanup;

    int signature_size = ASN1_STRING_length(signer->enc_digest);
    const unsigned char *signature = ASN1_STRING_get0_data(signer->enc_digest);
    if (!signature || signature_size <= 0)
        goto cleanup;

    unsigned char digest[HASH_SIZE];
    unsigned int digest_size = 0;

    if (EVP_Digest(signature, (size_t)signature_size, digest, &digest_size, EVP_sha256(), nullptr) != 1 ||
        digest_size != HASH_SIZE)
        goto cleanup;

    memcpy(hash, digest, HASH_SIZE);
    success = 1;

    cleanup:

    TS_RESP_free(resp);
    return success;
}

TsaBuffer requestRFC3161(unsigned char hash[HASH_SIZE])
{
    if (hash == nullptr)
        return (TsaBuffer){0};

    CURLcode curl_global = curl_global_init(CURL_GLOBAL_DEFAULT);
    if(curl_global != CURLE_OK)
        return (TsaBuffer){0};

    TS_REQ *req = TS_REQ_new();
    TS_MSG_IMPRINT *imprint = TS_MSG_IMPRINT_new();
    X509_ALGOR *alg = X509_ALGOR_new();

    unsigned char *der = nullptr;

    CURL *curl = nullptr;
    struct curl_slist *headers = nullptr;

    TsaBuffer response = {0};
    bool success = false;

    if (!req || !imprint || !alg)
        goto cleanup;

    if (!X509_ALGOR_set0(alg, OBJ_nid2obj(NID_sha256), V_ASN1_NULL, NULL))
        goto cleanup;

    if (!TS_REQ_set_version(req, 1) ||
        !TS_MSG_IMPRINT_set_algo(imprint, alg) ||
        !TS_MSG_IMPRINT_set_msg(imprint, hash, HASH_SIZE) ||
        !TS_REQ_set_msg_imprint(req, imprint) ||
        !TS_REQ_set_cert_req(req, 1))
        goto cleanup;

    int der_size = i2d_TS_REQ(req, &der);

    if (der_size <= 0)
        goto cleanup;

    curl = curl_easy_init();

    if (!curl)
        goto cleanup;

    headers = curl_slist_append(
        nullptr,
        "Content-Type: application/timestamp-query"
    );

    if (!headers)
        goto cleanup;

    if (curl_easy_setopt(curl, CURLOPT_URL, TSA_URL) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_POSTFIELDS, der) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE, (long) der_size) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, tsa_write_callback) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &response) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, 10L) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_TIMEOUT, 30L) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L) != CURLE_OK)
        goto cleanup;

    CURLcode result = curl_easy_perform(curl);
    long http_status = 0;

    if (result != CURLE_OK ||
        curl_easy_getinfo(
            curl,
            CURLINFO_RESPONSE_CODE,
            &http_status
        ) != CURLE_OK ||
        http_status != 200 ||
        response.size == 0)
        goto cleanup;

    success = true;

    cleanup:

    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    curl_global_cleanup();

    OPENSSL_free(der);
    X509_ALGOR_free(alg);
    TS_MSG_IMPRINT_free(imprint);
    TS_REQ_free(req);

    if (!success)
    {
        free(response.data);
        return (TsaBuffer){0};
    }

    return  response;
}
