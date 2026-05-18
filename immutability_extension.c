#include <stdio.h>
#include "postgres.h"
#include "executor/executor.h"
#include "tcop/utility.h"
#include "fmgr.h"
#include "utils/builtins.h"
#include "nodes/makefuncs.h"
#include "catalog/namespace.h"
#include "utils/regproc.h"
#include "executor/spi.h"
#include "utils/hsearch.h"
#include "crypto_key.h"
#include "table_manager.h"
#include "files_operation.h"

#define EXPECTED_ENTRIES 1000

PG_MODULE_MAGIC;
PG_FUNCTION_INFO_V1(table_add);
PG_FUNCTION_INFO_V1(my_init);
PG_FUNCTION_INFO_V1(fn_stmt);

static ExecutorRun_hook_type executor_hook = NULL;
static ProcessUtility_hook_type utility_hook = NULL;

static bool imex_initialized = false;

Datum fn_stmt(PG_FUNCTION_ARGS)
{
    TriggerData *trigdata;
    Relation rel;
    Oid table_oid;

    if (!CALLED_AS_TRIGGER(fcinfo))
        elog(ERROR, "Not called by trigger");


    elog(LOG, "1");
    trigdata = (TriggerData *) fcinfo->context;
    elog(LOG, "2");
    rel = trigdata->tg_relation;
    elog(LOG, "3");
    table_oid = RelationGetRelid(rel);
    elog(LOG, "4");
    uint8_t hash[PG_SHA256_DIGEST_LENGTH];
    elog(LOG, "5");
    hash_table(hash, table_oid);
    elog(LOG, "6");
    if (!check_table(hash))
        PG_RETURN_VOID();
    elog(LOG, "7");
    char hash_oid_table[PG_SHA256_DIGEST_LENGTH * 2 + 1];
    hash_to_hex(hash, hash_oid_table);
    elog(LOG, "8");

    HeapTuple tuple = trigdata->tg_trigtuple;
    TupleDesc desc = trigdata->tg_relation->rd_att;
    elog(LOG, "9");
    Datum *values = palloc(desc->natts * sizeof(Datum));
    bool *nulls = palloc(desc->natts * sizeof(bool));
    elog(LOG, "10");
    SegmentWriter *sw = palloc0(sizeof(SegmentWriter));
    sw -> sw = palloc0(sizeof(info_segment));
    segment_open(sw, hash_oid_table);
    elog(LOG, "11");
    elog(LOG, "tuple = %p", tuple);
    elog(LOG, "HeapTupleIsValid = %d", HeapTupleIsValid(tuple));
    elog(LOG, "desc = %p", desc);
    elog(LOG, "desc->natts = %d", desc->natts);
    elog(LOG, "tuple->t_len = %u", tuple->t_len);
    row_insert(hash_oid_table, sw, desc, tuple, values, nulls);
    elog(LOG, "12");
    segment_close(sw);
    elog(LOG, "13");
    pfree(sw -> sw);
    pfree(sw);
    PG_RETURN_VOID();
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

    Oid *table_list = palloc(sizeof(Oid)*(count_element + 1));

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
    oid_table_add(table_list, count_element);
    PG_RETURN_VOID();
}

static void error_generation(char name[])
{
    ereport(ERROR, (errmsg("This table is immutability. Firewall: operation blocked for protected table. The %s operation is not possible!", name)));
}

static void firewall_executor_run(QueryDesc *query_desc, ScanDirection direction, uint64 count)
{
    CmdType s = query_desc -> operation;
    if (s == CMD_DELETE || s == CMD_UPDATE)
    {
        Bitmapset *rels = query_desc -> plannedstmt -> resultRelationRelids;
        uint8_t hash_oid[PG_SHA256_DIGEST_LENGTH];

        int rtindex = -1;
        while ((rtindex = bms_next_member(rels, rtindex)) >= 0)
        {
            RangeTblEntry *rte = list_nth(query_desc -> plannedstmt -> rtable, rtindex - 1);

            if (rte->rtekind != RTE_RELATION)
                continue;

            hash_table(hash_oid, rte -> relid);

            if (check_table(hash_oid))
            {
                error_generation("The table cannot be modified");
            }
        }
    }

    if (executor_hook)
        executor_hook(query_desc, direction, count);
    else
        standard_ExecutorRun(query_desc, direction, count);
}

static bool extract_from_utility(Node *node)
{
    uint8_t hash_oid[PG_SHA256_DIGEST_LENGTH];

    if (!node)
        return false;

    if (IsA(node, AlterTableStmt))
    {
        AlterTableStmt *stmt = (AlterTableStmt *) node;
        hash_table(hash_oid, RangeVarGetRelid(stmt->relation, NoLock, false));
        return check_table(hash_oid);
    }

    if (IsA(node, DropStmt))
    {
        DropStmt *stmt = (DropStmt *) node;

        if (stmt->removeType != OBJECT_TABLE)
            return false;

        ListCell *cell;

        foreach(cell, stmt->objects)
        {
            List *names = (List *) lfirst(cell);

            RangeVar *rv = makeRangeVarFromNameList(names);

            Oid relid = RangeVarGetRelid(rv, AccessShareLock, stmt->missing_ok);

            if (OidIsValid(relid))
            {
                hash_table(hash_oid, relid);
                if (check_table(hash_oid))
                {
                    return true;
                }
            }
        }
        return false;
    }

    if (IsA(node, TruncateStmt))
    {
        TruncateStmt *stmt = (TruncateStmt *) node;
        RangeVar *rv = linitial(stmt->relations);
        hash_table(hash_oid, RangeVarGetRelid(rv, NoLock, false));
        return check_table(hash_oid);
    }

    return false;
}

static void firewall_process_utility(PlannedStmt *pstmt, const char *queryString,
    bool readOnlyTree, ProcessUtilityContext context, ParamListInfo params,
    QueryEnvironment *queryEnv, DestReceiver *dest, QueryCompletion *qc)
{
    Node *parsetree = pstmt -> utilityStmt;

    if (IsA(parsetree, DropStmt) || IsA(parsetree, AlterTableStmt) || IsA(parsetree, TruncateStmt))
    {
        if (extract_from_utility(parsetree))
        {
            error_generation("Modification forbidden for this table");
        }
    }

    if (utility_hook)
        utility_hook(pstmt, queryString, readOnlyTree, context, params, queryEnv, dest, qc);
    else
        standard_ProcessUtility(pstmt, queryString, readOnlyTree, context, params, queryEnv, dest, qc);
}

Datum my_init(PG_FUNCTION_ARGS)
{
    if (imex_initialized)
        PG_RETURN_VOID();

    load_crypto_key();
    loading_files_sistem();

    elog(LOG, "IME extension hooks registered");
    imex_initialized = true;
    PG_RETURN_VOID();
}

void _PG_init(void)
{
    executor_hook = ExecutorRun_hook;
    ExecutorRun_hook = firewall_executor_run;

    utility_hook = ProcessUtility_hook;
    ProcessUtility_hook = firewall_process_utility;
}
