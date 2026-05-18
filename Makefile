EXTENSION = immutability_extension
MODULE_big = immutability_extension

OBJS = immutability_extension.o \
       crypto_key.o \
       files_operation.o \
       table_manager.o

DATA = immutability_extension--1.0.sql

PG_CONFIG = /home/yelniko/pgdev/bin/pg_config
PGXS := $(shell $(PG_CONFIG) --pgxs)
include $(PGXS)