CREATE TABLE immutability_extension.table_audit_state
(
    table_oid oid NOT NULL,
    kind text NOT NULL CHECK (kind IN ('data', 'closed', 'sparse')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_started timestamptz,
    last_finished timestamptz,
    last_success timestamptz,
    request_count integer NOT NULL DEFAULT 0 CHECK (request_count BETWEEN 0 AND 1000),
    pending boolean NOT NULL DEFAULT false,
    manual_requested boolean NOT NULL DEFAULT false,
    running boolean NOT NULL DEFAULT false,
    worker_pid integer,
    worker_started timestamptz,
    last_result text NOT NULL DEFAULT 'never' CHECK (last_result IN ('never','running','deferred','ok','error')),
    checked_records bigint,
    last_error text,
    PRIMARY KEY (table_oid, kind)
);
REVOKE ALL ON immutability_extension.table_audit_state FROM PUBLIC;

CREATE FUNCTION verify_table_data(regclass) RETURNS boolean
AS 'MODULE_PATHNAME', 'imex_request_data_audit' LANGUAGE C STRICT;
CREATE FUNCTION verify_closed_trees(regclass) RETURNS boolean
AS 'MODULE_PATHNAME', 'imex_request_closed_audit' LANGUAGE C STRICT;
CREATE FUNCTION verify_sparse_tree(regclass) RETURNS boolean
AS 'MODULE_PATHNAME', 'imex_request_sparse_audit' LANGUAGE C STRICT;

REVOKE ALL ON FUNCTION verify_table_data(regclass), verify_closed_trees(regclass), verify_sparse_tree(regclass) FROM PUBLIC;
