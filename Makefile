EXTENSION = immutability_extension
MODULE_big = immutability_extension

OBJS = src/core/main.o\
	   src/hooks/hooks.o\
	   src/hooks/integrity.o\
	   src/hooks/hooks.sql.o\
	   src/crypto/crypto.manager.o\
	   src/key/key.manager.o\
	   src/key/key.envelope.o\
	   src/key/key.channel.o\
	   src/files/files.manager.o\
	   src/files/files.serialize.o\
	   src/manager/manager.table.o\
	   src/manager/manager.table.worker.o\
	   src/manager/manager.table.insert.o\
	   src/manager/manager.table.verifier.o\
	   src/manager/manager.table.audit.o\
	   src/manager/manager.table.recovery.o\
	   src/manager/verification.random.o\
	   src/manager/verification.data.o\
	   src/manager/verification.policy.o\
	   src/timestamp/timestamp.request.o\
	   src/timestamp/timestamp.verify.o\
	   src/timestamp/timestamp.update.o\
	   src/sql/sql.manager.o

SQL_PARTS = sql/tables.sql sql/functions.sql sql/verification.sql sql/audit.sql
SQL_PARTS += sql/recovery.sql sql/keys.sql sql/recovery.global.sql
SQL_PARTS += sql/open.anchors.sql
DATA_built = sql/built/immutability_extension--2.0.sql

PG_CONFIG ?= pg_config
PG_CFLAGS += -std=c23 -Wno-declaration-after-statement
PG_CPPFLAGS += -I"$(srcdir)/libs"
SHLIB_LINK += -lcurl -lcrypto
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)

$(DATA_built): $(SQL_PARTS)
	mkdir -p "$(@D)"
	cat $^ > "$@"
