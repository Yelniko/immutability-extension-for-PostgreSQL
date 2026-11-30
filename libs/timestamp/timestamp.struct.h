#ifndef IMMUTABILITY_EXTENSION_TIMESTAMP_STRUCT_H
#define IMMUTABILITY_EXTENSION_TIMESTAMP_STRUCT_H

#include <stddef.h>

typedef struct
{
    unsigned char *data;
    size_t size;
} TsaBuffer;

#endif
