#ifndef IMMUTABILITY_EXTENSION_TIMESTAMP_H
#define IMMUTABILITY_EXTENSION_TIMESTAMP_H

#include "timestamp.struct.h"
#include "timestapm.const.h"

TsaBuffer requestRFC3161(unsigned char hash[HASH_SIZE]);
int tsa_extract_hash(const TsaBuffer *buffer, unsigned char hash[HASH_SIZE]);
bool verifyRFC3161(const TsaBuffer *buffer, const unsigned char hash[HASH_SIZE], const char *ca_file);

#endif
