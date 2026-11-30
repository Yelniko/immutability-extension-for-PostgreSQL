#include "postgres.h"
#include "fmgr.h"
#include <hooks.h>
#include <manager/table.verifier.h>

PG_MODULE_MAGIC;

void _PG_init()
{
    imax_register_hooks();
    register_table_verifier();
}
