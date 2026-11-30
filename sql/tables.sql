create schema if not exists immutability_extension;
create table immutability_extension.list_locked_tables
(
    id bigint generated always as identity primary key,
    oid_table_hash bytea not null check (octet_length(oid_table_hash) = 32),
    hash bytea not null check (octet_length(hash) = 32)
);

CREATE INDEX list_locked_tables_table_name_hash_idx
ON immutability_extension.list_locked_tables
USING hash (oid_table_hash);
