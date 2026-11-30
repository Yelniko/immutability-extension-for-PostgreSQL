DROP FUNCTION IF EXISTS table_add(VARIADIC TEXT[]);
create function table_add(VARIADIC TEXT[])
returns  void
as 'MODULE_PATHNAME', 'table_add'
language c strict;

create function init()
returns  void
as 'MODULE_PATHNAME', 'my_init'
language c strict;

CREATE FUNCTION fn_stmt()
RETURNS trigger
AS 'MODULE_PATHNAME', 'fn_stmt'
LANGUAGE C;
