#include <stdio.h>
#include <common/sha2.h>
#include "postgres.h"
#include "executor/executor.h"
#include "tcop/utility.h"
#include "fmgr.h"
#include "utils/builtins.h"
#include "nodes/makefuncs.h"
#include "nodes/nodeFuncs.h"
#include "nodes/plannodes.h"
#include "catalog/namespace.h"
#include "catalog/heap.h"
#include "catalog/pg_inherits.h"
#include "catalog/partition.h"
#include "storage/lmgr.h"
#include "utils/regproc.h"
#include "utils/lsyscache.h"
#include "executor/spi.h"
#include "access/relation.h"
#include "catalog/index.h"
#include "catalog/objectaccess.h"
#include "catalog/objectaddress.h"
#include "catalog/pg_class_d.h"
#include "commands/extension.h"
#include "commands/trigger.h"
#include "parser/parse_func.h"
#include "utils/rel.h"
#include "miscadmin.h"
#include "access/parallel.h"
#include <crypto/crypto.manager.h>
#include <sql/sql.manager.h>
#include <hooks.h>
#include <integrity.h>
#include <manager/table.audit.h>

#define EXPECTED_ENTRIES 1000

static ExecutorRun_hook_type executor_hook = nullptr;
static ExecutorStart_hook_type executor_start_hook = nullptr;
static ProcessUtility_hook_type utility_hook = nullptr;
static object_access_hook_type object_hook = nullptr;
static unsigned request_depth = 0;
static List *request_tables = NIL;
static MemoryContext request_context = nullptr;

Oid imex_archival_root(Oid table_oid)
{
    Oid extension_oid = get_extension_oid("immutability_extension", true);
    if (!OidIsValid(extension_oid))
        return InvalidOid;
    List *name = list_make2(makeString(get_namespace_name(get_extension_schema(extension_oid))),
                           makeString(pstrdup("fn_stmt")));
    Oid function_oid = LookupFuncName(name, 0, nullptr, true);
    list_free_deep(name);
    if (!OidIsValid(function_oid))
        return InvalidOid;
    Relation relation = relation_open(table_oid, AccessShareLock);
    if (!relation->trigdesc && relation->rd_rel->relhastriggers)
        RelationBuildTriggers(relation);
    Oid root = InvalidOid;
    if (relation->trigdesc)
        for (int i = 0; i < relation->trigdesc->numtriggers; i++)
            if (relation->trigdesc->triggers[i].tgfoid == function_oid)
            {
                Trigger *trigger = &relation->trigdesc->triggers[i];
                root = trigger->tgnargs == 1 ?
                    DatumGetObjectId(DirectFunctionCall1(oidin, CStringGetDatum(trigger->tgargs[0]))) :
                    table_oid;
                break;
            }
    relation_close(relation, AccessShareLock);
    return root;
}

bool imex_has_archival_trigger(Oid table_oid)
{
    return OidIsValid(imex_archival_root(table_oid));
}

static bool is_locked_table(Oid table_oid)
{
    Oid namespace_oid = get_namespace_oid("immutability_extension", true);
    if (!OidIsValid(namespace_oid))
        return false;
    Oid cache_oid = get_relname_relid("list_locked_tables", namespace_oid);
    if (table_oid == cache_oid)
        return true;

    if ((imex_integrity_failed() || imex_recovery_blocks_writes()) && imex_has_archival_trigger(table_oid))
        return true;
    if (!OidIsValid(cache_oid))
        return false;

    uint8_t oid_hash[PG_SHA256_DIGEST_LENGTH];
    HashElement element = {&table_oid, sizeof(table_oid)};
    if (!hash256(oid_hash, &element, 1))
        elog(ERROR, "Cannot calculate hash of table OID %u", table_oid);

    if (sql_table_exists(oid_hash))
        return true;

    List *ancestors = get_partition_ancestors(table_oid);
    bool locked = false;
    ListCell *cell;
    foreach(cell, ancestors)
    {
        Oid ancestor = lfirst_oid(cell);
        HashElement parent = {&ancestor, sizeof(ancestor)};
        if (!hash256(oid_hash, &parent, 1))
            elog(ERROR, "Cannot calculate hash of parent table OID %u", ancestor);
        if (sql_table_exists(oid_hash))
        {
            locked = true;
            break;
        }
    }
    list_free(ancestors);
    return locked;
}

static void integrity_operation_error(Oid table_oid);

static void error_generation(char name[], Oid table_oid)
{
    if (!imex_internal_access_active() && imex_integrity_failed())
        integrity_operation_error(table_oid);
    ereport(ERROR, (errmsg("This table is immutability. Firewall: operation blocked for protected table. The %s operation is not possible!", name)));
}

static void integrity_operation_error(Oid table_oid)
{
    int code = imex_integrity_error_code();
    bool postgres = code == IMEX_ERR_POSTGRES_CORRUPTED;
    ereport(ERROR, (errcode(code ? code : IMEX_ERR_ARCHIVE_CORRUPTED),
                   errmsg("Firewall: %s; only appending to protected tables is allowed",
                          postgres ? "[IMEX_POSTGRES_CORRUPTED] PostgreSQL data differ from a verified archive" :
                                     "[IMEX_ARCHIVE_CORRUPTED] the archive is not trusted"),
                   errhint("%s", postgres ? imex_recovery_hint(table_oid) :
                                           "Recovery from this archive is not available; an independent intact copy is required.")));
}

static bool integrity_blocks_access()
{
    return !imex_internal_access_active() && imex_integrity_failed();
}

static bool locked_relation_or_children(Oid relid, bool inherit)
{
    if (is_locked_table(relid))
        return true;
    if (!inherit)
        return false;
    List *children = find_all_inheritors(relid, NoLock, nullptr);
    bool locked = false;
    ListCell *cell;
    foreach(cell, children)
        if (is_locked_table(lfirst_oid(cell)))
        {
            locked = true;
            break;
        }
    list_free(children);
    return locked;
}

static void check_integrity_permissions(const PlannedStmt *stmt)
{
    if (!imex_internal_access_active() && imex_recovery_blocks_writes())
    {
        ListCell *cell;
        foreach(cell, stmt->permInfos)
        {
            RTEPermissionInfo *permission = lfirst_node(RTEPermissionInfo, cell);
            if ((permission->requiredPerms & (ACL_INSERT | ACL_UPDATE | ACL_DELETE)) &&
                locked_relation_or_children(permission->relid, permission->inh))
                ereport(ERROR, (errcode(ERRCODE_OBJECT_IN_USE), errmsg("Recovery in progress: writes to all protected tables are temporarily blocked")));
        }
    }
    if (!integrity_blocks_access())
        return;
    ListCell *cell;
    foreach(cell, stmt->permInfos)
    {
        RTEPermissionInfo *permission = lfirst_node(RTEPermissionInfo, cell);

        if (stmt->commandType != CMD_MERGE && (permission->requiredPerms & ACL_INSERT) &&
            !(permission->requiredPerms & (ACL_UPDATE | ACL_DELETE)))
            continue;
        if (locked_relation_or_children(permission->relid, permission->inh))
            integrity_operation_error(permission->relid);
    }
}

static void firewall_executor_start(QueryDesc *query_desc, int eflags)
{
    check_integrity_permissions(query_desc->plannedstmt);
    if (executor_start_hook)
        executor_start_hook(query_desc, eflags);
    else
        standard_ExecutorStart(query_desc, eflags);
}

typedef struct
{
    PlannedStmt *stmt;
    Bitmapset *checked_relations;
} FirewallPlanContext;

static bool changes_existing_rows(const ModifyTable *plan)
{
    if (plan->operation == CMD_UPDATE || plan->operation == CMD_DELETE)
        return true;
    if (plan->operation == CMD_INSERT)
        return plan->onConflictAction == ONCONFLICT_UPDATE;
    if (plan->operation == CMD_MERGE)
    {
        if (integrity_blocks_access())
            return true;
        ListCell *target;
        foreach(target, plan->mergeActionLists)
        {
            ListCell *item;
            foreach(item, (List *)lfirst(target))
            {
                MergeAction *action = lfirst_node(MergeAction, item);
                if (action->commandType == CMD_UPDATE || action->commandType == CMD_DELETE)
                    return true;
            }
        }
    }
    return false;
}

static void check_target_relation(Index rtindex, FirewallPlanContext *context)
{
    if (imex_internal_access_active()) return;
    if (rtindex == 0 || bms_is_member(rtindex, context->checked_relations))
        return;

    context->checked_relations = bms_add_member(context->checked_relations, rtindex);
    RangeTblEntry *rte = list_nth(context->stmt->rtable, rtindex - 1);
    if (rte->rtekind == RTE_RELATION && is_locked_table(rte->relid))
        error_generation("The table cannot be modified", rte->relid);
}

static bool check_plan_state(PlanState *state, void *data)
{
    if (!state)
        return false;

    FirewallPlanContext *context = data;
    if (IsA(state->plan, ModifyTable))
    {
        ModifyTable *plan = (ModifyTable *)state->plan;
        if (changes_existing_rows(plan))
        {

            check_target_relation(plan->nominalRelation, context);
            check_target_relation(plan->rootRelation, context);
            ListCell *cell;
            foreach(cell, plan->resultRelations)
                check_target_relation(lfirst_int(cell), context);
        }
    }
    return planstate_tree_walker(state, check_plan_state, context);
}

static void firewall_executor_run(QueryDesc *query_desc, ScanDirection direction, uint64 count)
{
    check_integrity_permissions(query_desc->plannedstmt);
    FirewallPlanContext context = {query_desc->plannedstmt, nullptr};
    check_plan_state(query_desc->planstate, &context);

    ListCell *cell;
    foreach(cell, query_desc->estate->es_subplanstates)
        check_plan_state((PlanState *)lfirst(cell), &context);
    bms_free(context.checked_relations);

    bool track = imex_audit_enabled() && !imex_internal_access_active() &&
                 !AmBackgroundWorkerProcess() && !IsParallelWorker();
    bool outer = track && request_depth == 0;
    if (track)
    {
        if (outer)
        {
            request_tables = NIL;
            request_context = CurrentMemoryContext;
        }
        request_depth++;
    }
    PG_TRY();
    {
        if (executor_hook)
            executor_hook(query_desc, direction, count);
        else
            standard_ExecutorRun(query_desc, direction, count);
        if (track)
        {
            MemoryContext previous = MemoryContextSwitchTo(request_context);
            foreach(cell, query_desc->plannedstmt->permInfos)
            {
                RTEPermissionInfo *permission = lfirst_node(RTEPermissionInfo, cell);
                Oid root = imex_archival_root(permission->relid);
                if (OidIsValid(root)) request_tables = list_append_unique_oid(request_tables, root);
                if (permission->inh)
                {
                    List *children = find_all_inheritors(permission->relid, NoLock, nullptr);
                    ListCell *child;
                    foreach(child, children)
                    {
                        root = imex_archival_root(lfirst_oid(child));
                        if (OidIsValid(root)) request_tables = list_append_unique_oid(request_tables, root);
                    }
                    list_free(children);
                }
            }
            MemoryContextSwitchTo(previous);
            if (outer)
                foreach(cell, request_tables) imex_note_table_request(lfirst_oid(cell));
        }
    }
    PG_FINALLY();
    {
        if (track) request_depth--;
        if (outer)
        {
            list_free(request_tables);
            request_tables = NIL;
            request_context = nullptr;
        }
    }
    PG_END_TRY();
}

static List *append_truncate_targets(List *relations, Oid relid, bool inherit)
{
    List *targets;
    if (inherit)
        targets = find_all_inheritors(relid, AccessExclusiveLock, nullptr);
    else
    {
        LockRelationOid(relid, AccessExclusiveLock);
        targets = list_make1_oid(relid);
    }

    ListCell *cell;
    foreach(cell, targets)
        relations = list_append_unique_oid(relations, lfirst_oid(cell));
    list_free(targets);
    return relations;
}

static bool truncate_affects_locked_table(TruncateStmt *stmt)
{
    List *relations = NIL;
    ListCell *cell;
    foreach(cell, stmt->relations)
    {
        RangeVar *rv = lfirst_node(RangeVar, cell);
        Oid relid = RangeVarGetRelid(rv, AccessExclusiveLock, false);
        relations = append_truncate_targets(relations, relid, rv->inh);
    }

    if (stmt->behavior == DROP_CASCADE)
    {
        int previous_count;
        do
        {
            previous_count = list_length(relations);
            List *referencing = heap_truncate_find_FKs(relations);
            foreach(cell, referencing)
            {
                Oid relid = lfirst_oid(cell);
                if (!list_member_oid(relations, relid))
                    relations = append_truncate_targets(relations, relid, true);
            }
            list_free(referencing);
        } while (list_length(relations) != previous_count);
    }

    bool locked = false;
    foreach(cell, relations)
    {
        if (is_locked_table(lfirst_oid(cell)))
        {
            locked = true;
            break;
        }
    }
    list_free(relations);
    return locked;
}

static bool extract_from_utility(Node *node)
{
    if (!node)
        return false;

    if (IsA(node, AlterTableStmt))
    {
        AlterTableStmt *stmt = (AlterTableStmt *) node;
        return is_locked_table(RangeVarGetRelid(stmt->relation, NoLock, false));
    }

    if (IsA(node, DropStmt))
    {
        DropStmt *stmt = (DropStmt *) node;
        ListCell *cell;

        if (stmt->removeType != OBJECT_TABLE)
            return false;

        foreach(cell, stmt->objects)
        {
            List *names = (List *) lfirst(cell);

            RangeVar *rv = makeRangeVarFromNameList(names);

            Oid relid = RangeVarGetRelid(rv, AccessShareLock, stmt->missing_ok);

            if (OidIsValid(relid))
            {
                if (is_locked_table(relid))
                {
                    return true;
                }
            }
        }
        return false;
    }

    if (IsA(node, TruncateStmt))
    {
        return truncate_affects_locked_table((TruncateStmt *)node);
    }

    return false;
}

static bool integrity_blocks_rangevar(RangeVar *relation)
{
    if (!relation)
        return false;
    Oid relid = RangeVarGetRelid(relation, NoLock, true);
    return OidIsValid(relid) && locked_relation_or_children(relid, relation->inh);
}

static bool has_protected_registry()
{
    Oid namespace_oid = get_namespace_oid("immutability_extension", true);
    return OidIsValid(namespace_oid) &&
           OidIsValid(get_relname_relid("list_locked_tables", namespace_oid));
}

static bool integrity_blocks_utility(Node *node)
{
    if (IsA(node, CopyStmt))
    {
        CopyStmt *stmt = (CopyStmt *) node;

        return (!stmt->is_from || imex_recovery_blocks_writes()) && integrity_blocks_rangevar(stmt->relation);
    }
    if (IsA(node, LockStmt))
    {
        ListCell *cell;
        foreach(cell, ((LockStmt *) node)->relations)
            if (integrity_blocks_rangevar(lfirst_node(RangeVar, cell)))
                return true;
    }
    if (IsA(node, VacuumStmt))
    {
        VacuumStmt *stmt = (VacuumStmt *) node;

        if (stmt->rels == NIL)
            return has_protected_registry();
        ListCell *cell;
        foreach(cell, stmt->rels)
        {
            VacuumRelation *relation = lfirst_node(VacuumRelation, cell);
            if ((OidIsValid(relation->oid) && is_locked_table(relation->oid)) ||
                integrity_blocks_rangevar(relation->relation))
                return true;
        }
    }
    if (IsA(node, ReindexStmt))
    {
        ReindexStmt *stmt = (ReindexStmt *) node;
        if (!stmt->relation)
            return has_protected_registry();
        Oid relid = RangeVarGetRelid(stmt->relation, NoLock, true);
        if (OidIsValid(relid) && get_rel_relkind(relid) == RELKIND_INDEX)
            relid = IndexGetRelation(relid, false);
        return OidIsValid(relid) && locked_relation_or_children(relid, true);
    }
    if (IsA(node, RepackStmt))
    {
        RepackStmt *stmt = (RepackStmt *) node;
        if (!stmt->relation)
            return has_protected_registry();
        return (OidIsValid(stmt->relation->oid) && is_locked_table(stmt->relation->oid)) ||
               integrity_blocks_rangevar(stmt->relation->relation);
    }
    if (IsA(node, IndexStmt))
        return integrity_blocks_rangevar(((IndexStmt *) node)->relation);
    if (IsA(node, CreateTrigStmt))
        return integrity_blocks_rangevar(((CreateTrigStmt *) node)->relation);
    if (IsA(node, RuleStmt))
        return integrity_blocks_rangevar(((RuleStmt *) node)->relation);
    if (IsA(node, RenameStmt))
        return integrity_blocks_rangevar(((RenameStmt *) node)->relation);
    if (IsA(node, DropStmt))
    {
        DropStmt *stmt = (DropStmt *) node;
        ListCell *cell;
        foreach(cell, stmt->objects)
        {
            Relation relation = nullptr;
            get_object_address(stmt->removeType, lfirst(cell), &relation,
                               AccessShareLock, stmt->missing_ok);
            if (relation)
            {
                Oid relid = RelationGetRelid(relation);
                char kind = relation->rd_rel->relkind;
                if (kind == RELKIND_INDEX || kind == RELKIND_PARTITIONED_INDEX)
                    relid = IndexGetRelation(relid, true);
                bool blocked = OidIsValid(relid) && is_locked_table(relid);
                relation_close(relation, NoLock);
                if (blocked)
                    return true;
            }
        }
    }
    if (IsA(node, GrantStmt))
    {
        GrantStmt *stmt = (GrantStmt *) node;
        if (stmt->objtype == OBJECT_TABLE && stmt->targtype == ACL_TARGET_OBJECT)
        {
            ListCell *cell;
            foreach(cell, stmt->objects)
                if (integrity_blocks_rangevar(lfirst_node(RangeVar, cell)))
                    return true;
        }
    }
    return false;
}

static void firewall_object_access(ObjectAccessType access, Oid class_id,
                                  Oid object_id, int sub_id, void *argument)
{
    if (integrity_blocks_access() && class_id == RelationRelationId)
    {
        Oid relid = object_id;
        char kind = get_rel_relkind(relid);
        if (kind == RELKIND_INDEX || kind == RELKIND_PARTITIONED_INDEX)
            relid = IndexGetRelation(relid, true);
        if (OidIsValid(relid) && is_locked_table(relid))
            integrity_operation_error(relid);
    }
    if (object_hook)
        object_hook(access, class_id, object_id, sub_id, argument);
}

static void firewall_process_utility(PlannedStmt *pstmt, const char *queryString,
    bool readOnlyTree, ProcessUtilityContext context, ParamListInfo params,
    QueryEnvironment *queryEnv, DestReceiver *dest, QueryCompletion *qc)
{
    Node *parsetree = pstmt -> utilityStmt;

    if (!imex_internal_access_active() && imex_recovery_blocks_writes() && IsA(parsetree, CopyStmt) &&
        ((CopyStmt *)parsetree)->is_from && integrity_blocks_rangevar(((CopyStmt *)parsetree)->relation))
        ereport(ERROR, (errcode(ERRCODE_OBJECT_IN_USE), errmsg("Recovery in progress: writes to all protected tables are temporarily blocked")));

    if (integrity_blocks_access() && integrity_blocks_utility(parsetree))
        integrity_operation_error(InvalidOid);

    if (!imex_internal_access_active() && (IsA(parsetree, DropStmt) || IsA(parsetree, AlterTableStmt) || IsA(parsetree, TruncateStmt)))
    {
        if (extract_from_utility(parsetree))
        {
            error_generation("Modification forbidden for this table", InvalidOid);
        }
    }

    bool track = IsA(parsetree, CopyStmt) && ((CopyStmt *) parsetree)->relation &&
                 imex_audit_enabled() && !imex_internal_access_active() &&
                 !AmBackgroundWorkerProcess() && !IsParallelWorker();
    bool outer = track && request_depth == 0;
    if (track)
    {
        if (outer)
        {
            request_tables = NIL;
            request_context = CurrentMemoryContext;
        }
        request_depth++;
    }
    PG_TRY();
    {
        if (utility_hook)
            utility_hook(pstmt, queryString, readOnlyTree, context, params, queryEnv, dest, qc);
        else
            standard_ProcessUtility(pstmt, queryString, readOnlyTree, context, params, queryEnv, dest, qc);
        if (track)
        {
            Oid relid = RangeVarGetRelid(((CopyStmt *) parsetree)->relation, NoLock, false);
            Oid root = imex_archival_root(relid);
            MemoryContext previous = MemoryContextSwitchTo(request_context);
            if (OidIsValid(root)) request_tables = list_append_unique_oid(request_tables, root);
            MemoryContextSwitchTo(previous);
            if (outer)
            {
                ListCell *cell;
                foreach(cell, request_tables) imex_note_table_request(lfirst_oid(cell));
            }
        }
    }
    PG_FINALLY();
    {
        if (track) request_depth--;
        if (outer)
        {
            list_free(request_tables);
            request_tables = NIL;
            request_context = nullptr;
        }
    }
    PG_END_TRY();
}

void imax_register_hooks()
{
    imex_register_integrity_guard();
    executor_start_hook = ExecutorStart_hook;
    ExecutorStart_hook = firewall_executor_start;
    executor_hook = ExecutorRun_hook;
    ExecutorRun_hook = firewall_executor_run;

    utility_hook = ProcessUtility_hook;
    ProcessUtility_hook = firewall_process_utility;
    object_hook = object_access_hook;
    object_access_hook = firewall_object_access;
}
