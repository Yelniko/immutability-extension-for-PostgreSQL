#ifndef IMMUTABILITY_EXTENSION_TIMESTAMP_H
#define IMMUTABILITY_EXTENSION_TIMESTAMP_H

#include "timestamp.struct.h"
#include "timestapm.const.h"
#include <stdint.h>

TsaBuffer requestRFC3161(unsigned char hash[HASH_SIZE]);
int tsa_extract_hash(const TsaBuffer *buffer, unsigned char hash[HASH_SIZE]);
bool verifyRFC3161(const TsaBuffer *buffer, const unsigned char hash[HASH_SIZE], const char *ca_file);
int64_t imex_anchor_day();
bool tsa_timestamp_day(const TsaBuffer *buffer, int64_t *day);

#endif
