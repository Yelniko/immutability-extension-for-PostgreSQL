#include <common/sha2.h>
#include "postgres.h"
#include "tcop/utility.h"
#include "fmgr.h"
#include "utils/builtins.h"
#include "nodes/makefuncs.h"
#include "catalog/namespace.h"
#include "catalog/partition.h"
#include "executor/spi.h"
#include "access/table.h"
#include "commands/trigger.h"
#include "utils/fmgrprotos.h"
#include "utils/lsyscache.h"
#include "miscadmin.h"
#include "catalog/pg_type_d.h"
#include <key/key.manager.h>
#include <crypto/crypto.manager.h>
#include <manager/table.worker.h>
#include <manager/table.manager.h>

PG_FUNCTION_INFO_V1(table_add);
PG_FUNCTION_INFO_V1(my_init);
PG_FUNCTION_INFO_V1(fn_stmt);

Datum fn_stmt(PG_FUNCTION_ARGS)
{
    if (!CALLED_AS_TRIGGER(fcinfo))
        elog(ERROR, "Not called by trigger");
    TriggerData *trig_data = (TriggerData *) fcinfo->context;
    if (!TRIGGER_FIRED_AFTER(trig_data->tg_event) ||
        !TRIGGER_FIRED_FOR_ROW(trig_data->tg_event) ||
        !TRIGGER_FIRED_BY_INSERT(trig_data->tg_event))
        elog(ERROR, "fn_stmt requires an AFTER INSERT FOR EACH ROW trigger");
    Relation source = trig_data->tg_relation;
    Oid table_oid = RelationGetRelid(source);
    if (trig_data->tg_trigger->tgnargs == 1)
        table_oid = DatumGetObjectId(DirectFunctionCall1(oidin,
                                    CStringGetDatum(trig_data->tg_trigger->tgargs[0])));
    else if (trig_data->tg_trigger->tgnargs != 0)
        elog(ERROR, "fn_stmt accepts at most one registered table OID argument");
    if (table_oid != RelationGetRelid(source))
    {
        List *ancestors = get_partition_ancestors(RelationGetRelid(source));
        bool valid_target = list_member_oid(ancestors, table_oid);
        list_free(ancestors);
        if (!valid_target)
            elog(ERROR, "Archival trigger target is not an ancestor of its source partition");
    }
    Relation target = table_open(table_oid, AccessShareLock);
    char *table_name = quote_qualified_identifier(get_namespace_name(RelationGetNamespace(target)),
                                                 RelationGetRelationName(target));
    record_table_insert(table_name, RelationGetDescr(source), trig_data->tg_trigtuple);
    pfree(table_name);
    table_close(target, AccessShareLock);
    PG_RETURN_POINTER(nullptr);
}

Datum table_add(PG_FUNCTION_ARGS)
{
    Datum arg0 = PG_GETARG_DATUM(0);
    ArrayType *arr = DatumGetArrayTypeP(arg0);
    int count_element;
    Datum *elems;
    bool *nulls;

    deconstruct_array(arr,TEXTOID,-1,false,'i', &elems,
        &nulls, &count_element
    );

    Oid *table_list = palloc0(sizeof(Oid)*(count_element + 1));

    for (int i = 0; i < count_element; i++)
    {
        if (nulls[i]) continue;

        char *table_name = TextDatumGetCString(elems[i]);
        Oid table_oid = RelnameGetRelid(table_name);

        if (!OidIsValid(table_oid))
            elog(WARNING, "Table %s NOT found", table_name);
        else
        {
            elog(INFO, "Table %s connect", table_name);
        }
        table_list[i] = table_oid;
    }
    new_oid_table_add(table_list, count_element);
    PG_RETURN_VOID();
}

Datum my_init(PG_FUNCTION_ARGS)
{
    if (!superuser()) ereport(ERROR, (errcode(ERRCODE_INSUFFICIENT_PRIVILEGE), errmsg("Only a superuser can initialize archive recovery keys")));
    init_data();

    if (get_func_rettype(fcinfo->flinfo->fn_oid) == VOIDOID) PG_RETURN_VOID();
    text *bundle = imex_initialize_recovery_key();
    if (!bundle) PG_RETURN_NULL();
    PG_RETURN_TEXT_P(bundle);
}
