#include "postgres.h"
#include "utils/memutils.h"
#include <openssl/crypto.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <crypto/crypto.manager.h>
#include <key/key.manager.h>
#include <integrity.h>

static const uint8 domain[] = "IMEX-ROW-X25519-AES256GCM-v1";

static uint32 plaintext_size(const uint8 *packet)
{return ((uint32)packet[8]<<24)|((uint32)packet[9]<<16)|((uint32)packet[10]<<8)|packet[11];}

static bool envelope_hash(uint8 *out, const SerializedRowBuffer *payload, const uint8 *digest)
{
    HashElement elements[] = {{domain,sizeof(domain)-1},{payload->data,payload->size-32},{digest,32}};
    return hash256(out, elements, lengthof(elements));
}

void imex_verify_encrypted_row(const SerializedRowBuffer *payload, const uint8 *table_hash, const uint8 *digest)
{
    uint8 calculated[32];
    if (!payload || payload->size < IMEX_ENCRYPTED_OVERHEAD || memcmp(payload->data,"IMEXENC1",8) ||
        plaintext_size(payload->data) != payload->size-IMEX_ENCRYPTED_OVERHEAD ||
        (table_hash && memcmp(payload->data+12,table_hash,32)) ||
        !envelope_hash(calculated,payload,digest) || CRYPTO_memcmp(calculated,payload->data+payload->size-32,32))
        ereport(ERROR, (errcode(IMEX_ERR_ARCHIVE_CORRUPTED), errmsg("Encrypted archive buffer checksum or header does not match")));
}

static bool derive_key(EVP_PKEY *private, EVP_PKEY *peer, const uint8 *packet, const uint8 *digest,
                       const uint8 *recipient, uint8 key[32])
{
    uint8 shared[32] = {0}; size_t size = 32;
    EVP_PKEY_CTX *exchange = EVP_PKEY_CTX_new(private,nullptr), *hkdf = nullptr;
    bool ok = exchange && EVP_PKEY_derive_init(exchange)>0 && EVP_PKEY_derive_set_peer(exchange,peer)>0 &&
              EVP_PKEY_derive(exchange,shared,&size)>0 && size == 32;
    if (ok)
    {
        hkdf = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF,nullptr); size = 32;
        ok = hkdf && EVP_PKEY_derive_init(hkdf)>0 && EVP_PKEY_CTX_set_hkdf_md(hkdf,EVP_sha256())>0 &&
             EVP_PKEY_CTX_set1_hkdf_salt(hkdf,packet+108,32)>0 && EVP_PKEY_CTX_set1_hkdf_key(hkdf,shared,32)>0 &&
             EVP_PKEY_CTX_add1_hkdf_info(hkdf,domain,sizeof(domain)-1)>0 && EVP_PKEY_CTX_add1_hkdf_info(hkdf,recipient,32)>0 &&
             EVP_PKEY_CTX_add1_hkdf_info(hkdf,packet+76,32)>0 && EVP_PKEY_CTX_add1_hkdf_info(hkdf,packet+12,32)>0 &&
             EVP_PKEY_CTX_add1_hkdf_info(hkdf,digest,32)>0 && EVP_PKEY_derive(hkdf,key,&size)>0 && size == 32;
    }
    EVP_PKEY_CTX_free(exchange); EVP_PKEY_CTX_free(hkdf); OPENSSL_cleanse(shared,sizeof(shared));
    return ok;
}

SerializedRowBuffer imex_encrypt_row(const SerializedRowBuffer *row, const uint8 *table_hash, const uint8 *digest)
{
    EVP_PKEY *recipient = imex_public_key();
    if (row->size > MaxAllocSize-IMEX_ENCRYPTED_OVERHEAD || row->size > INT_MAX)
        ereport(ERROR, (errcode(ERRCODE_PROGRAM_LIMIT_EXCEEDED), errmsg("Row is too large to encrypt")));
    SerializedRowBuffer result = {palloc(row->size+IMEX_ENCRYPTED_OVERHEAD),row->size+IMEX_ENCRYPTED_OVERHEAD};
    uint8 *packet = result.data, recipient_raw[32], key[32] = {0}; size_t size = 32;
    memcpy(packet,"IMEXENC1",8);
    packet[8]=row->size>>24; packet[9]=row->size>>16; packet[10]=row->size>>8; packet[11]=row->size;
    memcpy(packet+12,table_hash,32);
    EVP_PKEY_CTX *generation = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519,nullptr);
    EVP_PKEY *ephemeral = nullptr; EVP_CIPHER_CTX *cipher = nullptr;
    bool ok = EVP_PKEY_get_raw_public_key(recipient,recipient_raw,&size)==1 && size == 32;
    HashElement element = {recipient_raw,32};
    ok = ok && hash256(packet+44,&element,1) && generation && EVP_PKEY_keygen_init(generation)>0 &&
         EVP_PKEY_keygen(generation,&ephemeral)>0;
    if (ok)
    {
        size = 32;
        ok = EVP_PKEY_get_raw_public_key(ephemeral,packet+76,&size)==1 && size==32 &&
             RAND_bytes(packet+108,32)==1 && RAND_bytes(packet+140,12)==1 &&
             derive_key(ephemeral,recipient,packet,digest,recipient_raw,key);
    }
    if (ok)
    {
        cipher = EVP_CIPHER_CTX_new(); int length=0,final=0;
        ok = cipher && EVP_EncryptInit_ex(cipher,EVP_aes_256_gcm(),nullptr,key,packet+140)>0 &&
             EVP_EncryptUpdate(cipher,nullptr,&length,domain,sizeof(domain)-1)>0 &&
             EVP_EncryptUpdate(cipher,nullptr,&length,packet,IMEX_ENCRYPTED_HEADER_SIZE)>0 &&
             EVP_EncryptUpdate(cipher,nullptr,&length,digest,32)>0 &&
             EVP_EncryptUpdate(cipher,packet+IMEX_ENCRYPTED_HEADER_SIZE,&length,row->data,row->size)>0 && length == row->size &&
             EVP_EncryptFinal_ex(cipher,packet+IMEX_ENCRYPTED_HEADER_SIZE+length,&final)>0 && final==0 &&
             EVP_CIPHER_CTX_ctrl(cipher,EVP_CTRL_GCM_GET_TAG,16,packet+IMEX_ENCRYPTED_HEADER_SIZE+row->size)>0;
    }
    EVP_CIPHER_CTX_free(cipher); EVP_PKEY_CTX_free(generation); EVP_PKEY_free(ephemeral); OPENSSL_cleanse(key,sizeof(key));
    if (!ok || !envelope_hash(packet+result.size-32,&result,digest))
    {OPENSSL_cleanse(result.data,result.size); pfree(result.data); elog(ERROR, "Cannot encrypt archive row using X25519/AES-256-GCM");}
    return result;
}

SerializedRowBuffer imex_decrypt_row(const SerializedRowBuffer *row, const uint8 *digest)
{
    imex_verify_encrypted_row(row,nullptr,digest);
    EVP_PKEY *private = imex_recovery_private();
    if (!private) ereport(ERROR, (errcode(ERRCODE_OBJECT_NOT_IN_PREREQUISITE_STATE), errmsg("The recovery data block is required to decrypt archive rows")));
    const uint8 *packet = row->data; uint32 size = row->size-IMEX_ENCRYPTED_OVERHEAD;
    uint8 recipient[32], recipient_hash[32], key[32] = {0}; size_t public_size=32;
    bool ok = EVP_PKEY_get_raw_public_key(private,recipient,&public_size)==1 && public_size==32;
    HashElement element = {recipient,32};
    ok = ok && hash256(recipient_hash,&element,1) && CRYPTO_memcmp(recipient_hash,packet+44,32)==0;
    EVP_PKEY *ephemeral = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519,nullptr,packet+76,32);
    ok = ok && ephemeral && derive_key(private,ephemeral,packet,digest,recipient,key);
    SerializedRowBuffer plain = {palloc(size ? size : 1),size};
    EVP_CIPHER_CTX *cipher = nullptr;
    if (ok)
    {
        cipher = EVP_CIPHER_CTX_new(); int length=0,final=0;
        ok = cipher && EVP_DecryptInit_ex(cipher,EVP_aes_256_gcm(),nullptr,key,packet+140)>0 &&
             EVP_DecryptUpdate(cipher,nullptr,&length,domain,sizeof(domain)-1)>0 &&
             EVP_DecryptUpdate(cipher,nullptr,&length,packet,IMEX_ENCRYPTED_HEADER_SIZE)>0 &&
             EVP_DecryptUpdate(cipher,nullptr,&length,digest,32)>0 &&
             EVP_DecryptUpdate(cipher,plain.data,&length,packet+IMEX_ENCRYPTED_HEADER_SIZE,size)>0 && length==size &&
             EVP_CIPHER_CTX_ctrl(cipher,EVP_CTRL_GCM_SET_TAG,16,(void *)(packet+IMEX_ENCRYPTED_HEADER_SIZE+size))>0 &&
             EVP_DecryptFinal_ex(cipher,plain.data+length,&final)>0 && final==0;
    }
    EVP_CIPHER_CTX_free(cipher); EVP_PKEY_free(ephemeral); OPENSSL_cleanse(key,sizeof(key));
    uint8 calculated[32]; HashElement plain_element = {plain.data,plain.size};
    if (!ok || !hash256(calculated,&plain_element,1) || CRYPTO_memcmp(calculated,digest,32))
    {
        OPENSSL_cleanse(plain.data,plain.size); pfree(plain.data);
        ereport(ERROR, (errcode(IMEX_ERR_ARCHIVE_CORRUPTED), errmsg("Archive row authentication or decrypted payload hash does not match")));
    }
    return plain;
}
