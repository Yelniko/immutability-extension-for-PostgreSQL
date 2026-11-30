CREATE TABLE immutability_extension.verification_state
(
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    last_started timestamptz,
    last_finished timestamptz,
    last_success timestamptz,
    last_result text NOT NULL DEFAULT 'never' CHECK (last_result IN ('never', 'running', 'ok', 'error')),
    last_trigger text CHECK (last_trigger IN ('manual', 'idle', 'deadline')),
    last_cpu_percent double precision,
    checked_records bigint,
    last_error text
);
INSERT INTO immutability_extension.verification_state DEFAULT VALUES;

CREATE FUNCTION verify_tables() RETURNS bigint
AS 'MODULE_PATHNAME', 'imex_verify_tables'
LANGUAGE C STRICT;

REVOKE ALL ON FUNCTION verify_tables() FROM PUBLIC;
