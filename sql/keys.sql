DROP FUNCTION init();
CREATE FUNCTION init() RETURNS text
AS 'MODULE_PATHNAME', 'my_init' LANGUAGE C;
REVOKE ALL ON FUNCTION init() FROM PUBLIC;

DROP FUNCTION recover_table(regclass);
CREATE FUNCTION recover_table(regclass,text) RETURNS boolean
AS 'MODULE_PATHNAME', 'imex_request_table_recovery' LANGUAGE C STRICT;
REVOKE ALL ON FUNCTION recover_table(regclass,text) FROM PUBLIC;
