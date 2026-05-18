create schema if not exists immutability_extension;
create table immutability_extension.lockguard_config
(
    id bigint generated always as identity primary key,
    table_name bytea not null,
    hash bytea not null
);

CREATE INDEX lockguard_config_table_name_hash_idx
ON immutability_extension.lockguard_config
USING hash (table_name);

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

