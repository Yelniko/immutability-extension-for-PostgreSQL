#ifndef IMMUTABILITY_EXTENSION_HOOKS_H
#define IMMUTABILITY_EXTENSION_HOOKS_H

#include "postgres.h"

void imax_register_hooks();
bool imex_has_archival_trigger(Oid table_oid);

#endif
