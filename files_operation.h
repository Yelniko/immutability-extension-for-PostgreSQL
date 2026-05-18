#ifndef CURSES_SAVE_FILE_H
#define CURSES_SAVE_FILE_H

#include "common_types.h"
#include "files_operation.h"
#include "table_manager.h"

void rebuild_merkle(const char *table_dir);
HashArray load_all_segment_hashes(const char *dir);
void segment_write_row(SegmentWriter *sw, char *table_name, const uint8 *row, uint32 row_len);
void segment_close(SegmentWriter *sw);
void segment_open(SegmentWriter *sw, char *table_name);
void get_path_file_list_table(char *path_file);
void loading_files_sistem();
void Stored_init_file_dir(char *table_name);

#endif