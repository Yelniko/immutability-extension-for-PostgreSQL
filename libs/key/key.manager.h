#ifndef IMEX_KEY_MANAGER_H
#define IMEX_KEY_MANAGER_H

#include "postgres.h"
#include "postmaster/bgworker.h"
#include <openssl/evp.h>
#include <file/file.struct.h>

#define IMEX_PUBLIC_KEY_FILE "x25519-public.pem"
#define IMEX_BUNDLE_BEGIN "-----BEGIN IMEX RECOVERY DATA-----"
#define IMEX_BUNDLE_END "-----END IMEX RECOVERY DATA-----"
#define IMEX_ENCRYPTED_HEADER_SIZE 152U
#define IMEX_ENCRYPTED_OVERHEAD 200U
#define IMEX_KEY_CHANNEL_SIZE 64

typedef struct ImexPrivateKey ImexPrivateKey;
typedef struct ImexKeyChannel ImexKeyChannel;

text *imex_initialize_recovery_key();
EVP_PKEY *imex_public_key();
ImexPrivateKey *imex_parse_recovery_bundle(const text *bundle);
void imex_private_export(ImexPrivateKey *key, uint8 raw[32]);
void imex_private_anchor_hash(ImexPrivateKey *key, uint8 hash[32]);
void imex_verify_recovery_anchor(const uint8 expected[32]);
void imex_private_free(ImexPrivateKey *key);
void imex_cleanse_text(text *value);
void imex_set_recovery_private(const uint8 raw[32]);
EVP_PKEY *imex_recovery_private();
void imex_clear_recovery_private();

SerializedRowBuffer imex_encrypt_row(const SerializedRowBuffer *row, const uint8 *table_hash, const uint8 *plain_hash);
void imex_verify_encrypted_row(const SerializedRowBuffer *row, const uint8 *table_hash, const uint8 *plain_hash);
SerializedRowBuffer imex_decrypt_row(const SerializedRowBuffer *row, const uint8 *plain_hash);

ImexKeyChannel *imex_key_channel_open(char address[IMEX_KEY_CHANNEL_SIZE]);
void imex_key_channel_send(ImexKeyChannel *channel, pid_t worker, ImexPrivateKey *key, BackgroundWorkerHandle *handle);
void imex_key_channel_receive(const char *address, pid_t provider);

#endif
