#include <sys/stat.h>
#include "files_operation.h"
#include "table_manager.h"
#include "pg_config_manual.h"
#include "common/sha2.h"
#include "common/cryptohash.h"
#include "crypto_key.h"
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define IMEX_DIR ".imex"
#define TABLE_DIR "tables"
#define NAME_FILE_LIST_TABLE "tablesList.bin"
#define TEST "/home/yelniko"
#define MAX_SIZE 50 // update

static int dir_exists(const char *path)
{
    struct stat s;
    return stat(path, &s) == 0;
}

static void create_core(const char *path_file)
{
    char path[MAXPGPATH];
    snprintf(path, MAXPGPATH, "%s/%s", TEST, IMEX_DIR);
    if (mkdir(path, 0700) != 0 && errno != EEXIST) {
        ereport(ERROR, (errcode(ERRCODE_INTERNAL_ERROR),
                errmsg("Cannot create directory %s: %m", path)));
    }

    snprintf(path, MAXPGPATH, "%s/%s/%s", TEST, IMEX_DIR, TABLE_DIR);
    if (mkdir(path, 0750) != 0 && errno != EEXIST) {
        ereport(ERROR, (errcode(ERRCODE_INTERNAL_ERROR),
                errmsg("Cannot create directory %s: %m", path)));
    }

    create_stat_table(path_file);
}

static void create_bir(const char *base_path)
{
    mkdir(base_path, 0700);

    char path[1024];

    snprintf(path, sizeof(path), "%s/segments", base_path);
    mkdir(path, 0700);

    snprintf(path, sizeof(path), "%s/segments_hash", base_path);
    mkdir(path, 0700);

    snprintf(path, sizeof(path), "%s/merkle", base_path);
    mkdir(path, 0700);
}

static void create_path(char *path, char *table_name)
{
    snprintf(path, MAXPGPATH, "%s/%s/%s", TEST, IMEX_DIR, table_name);
}

static void segment_update(info_segment *sw, uint32 id)
{
    sw -> segment_id = id;
    sw -> current_size = 0;
    snprintf(sw -> path_segment, sizeof(sw -> path_segment), "%s/segments/segment_%06u.dat", sw -> path_dir, id);
}

static void tree_update(info_segment *sw, uint32 id)
{
    sw -> segment_id = id;
    sw -> current_size = 0;
    snprintf(sw -> path_tree, sizeof(sw -> path_tree), "%s/segments_hash/hash_%06u.hash", sw -> path_dir, id);
}

void segment_open(SegmentWriter *sw, char *table_name)
{
    char path[MAXPGPATH];
    char path_now[MAXPGPATH];
    create_path(path, table_name);
    snprintf(path_now, MAXPGPATH, "%s/meta.bin", path);
    FILE *f = fopen(path_now, "rb");
    if (f)
    {
        fread(sw -> sw, sizeof(info_segment), 1, f);
        fclose(f);

        memcpy(sw -> sw -> path_dir, path, MAXPGPATH);
        segment_update(sw -> sw, sw -> sw -> segment_id);
        tree_update(sw -> sw, sw -> sw -> segment_id);

    }
    else
    {
        memcpy(sw -> sw -> path_dir, path, MAXPGPATH);
        segment_update(sw -> sw, 0);
        tree_update(sw -> sw, 0);
    }

    FILE *segment = fopen(sw -> sw -> path_segment, "wb");
    FILE *tree = fopen(sw -> sw -> path_tree, "wb");
    sw -> row = segment;
    sw -> hash = tree;
}

void segment_write_row(SegmentWriter *sw, char *table_name, const uint8 *row, uint32 row_len)
{
    if (sw -> sw -> current_size + row_len + sizeof(row_len) >= MAX_SIZE)
    {
        elog(LOG, "1");
        fclose(sw -> row);
        fclose(sw -> hash);
        elog(LOG, "2");
        sw -> sw -> segment_id = sw -> sw -> segment_id + 1;
        elog(LOG, "3");
        rebuild_merkle(sw -> sw -> path_dir);
        elog(LOG, "4");
        char path[MAXPGPATH];
        snprintf(path, MAXPGPATH, "%s/meta.bin", sw -> sw -> path_dir);
        elog(LOG, "5");
        FILE *f = fopen(path, "w");
        elog(LOG, "6");
        fwrite(sw -> sw, sizeof(info_segment), 1, f);
        elog(LOG, "7");
        fclose(f);
        elog(LOG, "8");
        segment_open(sw, table_name);
        elog(LOG, "9");
    }

    fwrite(&row_len, sizeof(uint32), 1, sw -> row);
    fwrite(row, row_len, 1, sw->row);

    uint8_t hash[PG_SHA256_DIGEST_LENGTH];
    const unsigned char *key = get_crypto_key();
    pg_cryptohash_ctx *ctx = pg_cryptohash_create(PG_SHA256);
    pg_cryptohash_init(ctx);
    pg_cryptohash_update(ctx, row, row_len);
    pg_cryptohash_update(ctx, key, PG_SHA256_DIGEST_LENGTH);
    pg_cryptohash_final(ctx, hash, PG_SHA256_DIGEST_LENGTH);
    pg_cryptohash_free(ctx);

    fwrite(hash, PG_SHA256_DIGEST_LENGTH, 1, sw->hash);
    sw -> sw -> current_size += sizeof(uint32) + row_len;
}

void segment_close(SegmentWriter *sw)
{
    char path[MAXPGPATH];
    fclose(sw -> row);
    fclose(sw -> hash);
    snprintf(path, MAXPGPATH, "%s/meta.bin", sw -> sw -> path_dir);
    FILE *f = fopen(path, "w");
    fwrite(sw -> sw, sizeof(info_segment), 1, f);
    fclose(f);
}

void Stored_init_file_dir(char *table_name)
{
    char path[MAXPGPATH];
    create_path(path, table_name);
    create_bir(path);
}

void get_path_file_list_table(char *path_file)
{
    snprintf(path_file, MAXPGPATH, "%s/%s/%s/%s", TEST, IMEX_DIR, TABLE_DIR, NAME_FILE_LIST_TABLE);
}

void loading_files_sistem()
{
    char base[MAXPGPATH];
    get_path_file_list_table(base);
    elog(LOG, "path %s", base);
    if (!dir_exists(base)){create_core(base);}
}

static HashArray load_hash_file(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f)
        return (HashArray){NULL, 0};

    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    uint32 count = size / HASH_SIZE;
    uint8 *buf = malloc(size);
    fread(buf, HASH_SIZE, count, f);
    fclose(f);

    return (HashArray){ buf, count };
}

HashArray load_all_segment_hashes(const char *dir)
{
    DIR *d = opendir(dir);
    struct dirent *e;
    uint8 *all = NULL;
    uint32 total = 0;

    while ((e = readdir(d)) != NULL)
    {
        if (strstr(e->d_name, ".hash"))
        {
            char path[1024];
            snprintf(path, sizeof(path), "%s/%s", dir, e->d_name);
            HashArray h = load_hash_file(path);

            all = realloc(all, (total + h.count) * HASH_SIZE);
            memcpy(all + total * HASH_SIZE,
                   h.data,
                   h.count * HASH_SIZE);

            total += h.count;
            free(h.data);
        }
    }
    closedir(d);
    return (HashArray){ all, total };
}

static void save_merkle_root(const char *dir, merkle_root *r)
{
    char path[1024];
    snprintf(path, sizeof(path), "%s/merkle/root.hash", dir);
    FILE *f = fopen(path, "wb");
    fwrite(r->root, HASH_SIZE, 1, f);
    fclose(f);
}

void rebuild_merkle(const char *table_dir)
{
    char hash_dir[1024];
    snprintf(hash_dir, sizeof(hash_dir), "%s/hashes", table_dir);
    merkle_root r = build_merkle_tree(hash_dir);
    save_merkle_root(table_dir, &r);
}