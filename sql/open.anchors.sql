ALTER TABLE immutability_extension.table_audit_state
    DROP CONSTRAINT IF EXISTS table_audit_state_kind_check;
ALTER TABLE immutability_extension.table_audit_state
    ADD CONSTRAINT table_audit_state_kind_check
    CHECK (kind IN ('data', 'closed', 'sparse', 'anchor'));

INSERT INTO immutability_extension.table_audit_state(table_oid, kind)
    SELECT DISTINCT table_oid, 'anchor'
    FROM immutability_extension.table_audit_state
    ON CONFLICT DO NOTHING;

CREATE OR REPLACE FUNCTION verify_open_segment(regclass) RETURNS bigint
AS '$libdir/immutability_extension', 'imex_verify_open_segment' LANGUAGE C STRICT;
REVOKE ALL ON FUNCTION verify_open_segment(regclass) FROM PUBLIC;

CREATE OR REPLACE FUNCTION anchor_open_segment(regclass) RETURNS bigint
AS '$libdir/immutability_extension', 'imex_anchor_open_segment' LANGUAGE C STRICT;
REVOKE ALL ON FUNCTION anchor_open_segment(regclass) FROM PUBLIC;

DO $$
DECLARE
    routine regprocedure;
BEGIN
    FOREACH routine IN ARRAY ARRAY['verify_open_segment(regclass)'::regprocedure,
                                  'anchor_open_segment(regclass)'::regprocedure]
    LOOP
        IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_depend d
                       JOIN pg_catalog.pg_extension e ON e.oid = d.refobjid
                       WHERE d.classid = 'pg_catalog.pg_proc'::regclass AND d.objid = routine::oid
                         AND d.refclassid = 'pg_catalog.pg_extension'::regclass
                         AND d.deptype = 'e' AND e.extname = 'immutability_extension') THEN
            EXECUTE format('ALTER EXTENSION immutability_extension ADD FUNCTION %s', routine);
        END IF;
    END LOOP;
END;
$$;

SELECT anchor_open_segment(table_oid::regclass)
    FROM immutability_extension.table_audit_state WHERE kind = 'anchor';
