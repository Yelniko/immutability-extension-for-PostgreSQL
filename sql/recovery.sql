CREATE TABLE immutability_extension.recovery_state
(
    table_oid oid PRIMARY KEY,
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    started_at timestamptz,
    finished_at timestamptz,
    worker_pid integer,
    status text NOT NULL CHECK (status IN ('queued', 'waiting', 'recovering', 'ok', 'error')),
    compromised_table regclass,
    scanned_rows bigint,
    inserted_rows bigint,
    deleted_rows bigint,
    last_error text
);
REVOKE ALL ON immutability_extension.recovery_state FROM PUBLIC;
CREATE FUNCTION recover_table(regclass) RETURNS boolean
AS 'MODULE_PATHNAME', 'imex_request_table_recovery' LANGUAGE C STRICT;

REVOKE ALL ON FUNCTION recover_table(regclass) FROM PUBLIC;
