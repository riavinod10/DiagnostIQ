#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CT_WRAP_MALLOC
#include "calltrace.h"

#define N_RECORDS 4096
#define PARSE_PASSES 11000

static int records[N_RECORDS];

static void build_index(void)
{
    int i;
    char *scratch = (char *)malloc(16384);
    for (i = 0; i < N_RECORDS; i++)
        records[i] = (int)(((unsigned)i * 2654435761u) & 0x7FFFFFFF);
    if (scratch) {
        memset(scratch, 0, 16384);
        free(scratch);
    }
}

static long parse_records(void)
{
    long acc = 0;
    int i, j;
    for (i = 0; i < PARSE_PASSES; i++)
        for (j = 0; j < N_RECORDS; j++)
            acc += (long)((records[j] * 31 + i) ^ (j << 1));
    return acc;
}

static void fetch_config(void)
{
    Sleep(180);
}

static char *cache_blocks[400];
static int cache_count;

static void cache_put(int which)
{
    char *block = (char *)malloc(4096);
    if (block) {
        memset(block, which & 0xFF, 4096);
        cache_blocks[cache_count % 400] = block;
        cache_count++;
    }
}

static void log_line(int i)
{
    volatile int x = i * 2 + 1;
    (void)x;
}

static long walk_tree(int depth)
{
    if (depth <= 0) return 1;
    return walk_tree(depth - 1) + walk_tree(depth - 1);
}

static void run_workload(void)
{
    int i;
    long sink;
    build_index();
    fetch_config();
    sink = parse_records();
    for (i = 0; i < 300; i++) cache_put(i);
    for (i = 0; i < 120000; i++) log_line(i);
    sink += walk_tree(16);
    printf("workload checksum %ld\n", sink);
}

int main(void)
{
    printf("demo workload starting\n");
    ct_start();
    run_workload();
    ct_stop();
    printf("demo workload done\n");
    return 0;
}
