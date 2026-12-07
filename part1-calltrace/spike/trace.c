#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <string.h>
#include <ctype.h>

#pragma comment(lib, "dbghelp.lib")

#define MAX_EVENTS 100000
#define MAX_DEPTH 512
#define MAX_SYMS 1024

typedef struct {
    void *fn;
    LONGLONG t;
    int kind;
} Event;

typedef struct {
    void *addr;
    int keep;
    int line;
    char name[256];
    char file[MAX_PATH];
} Sym;

static Event events[MAX_EVENTS];
static int n_events;
static volatile int active;
static int in_hook;
static LARGE_INTEGER freq;
static Sym syms[MAX_SYMS];
static int n_syms;

static void record(void *fn, int kind)
{
    LARGE_INTEGER now;
    if (!active || in_hook || n_events >= MAX_EVENTS) return;
    in_hook = 1;
    QueryPerformanceCounter(&now);
    events[n_events].fn = fn;
    events[n_events].t = now.QuadPart;
    events[n_events].kind = kind;
    n_events++;
    in_hook = 0;
}

void __cyg_profile_func_enter(void *fn, void *caller)
{
    (void)caller;
    record(fn, 1);
}

void __cyg_profile_func_exit(void *fn, void *caller)
{
    (void)caller;
    record(fn, 0);
}

void ct_start(void)
{
    QueryPerformanceFrequency(&freq);
    n_events = 0;
    active = 1;
}

static int is_system_path(const char *path)
{
    char low[MAX_PATH];
    size_t i;
    for (i = 0; path[i] && i < sizeof low - 1; i++)
        low[i] = (char)tolower((unsigned char)path[i]);
    low[i] = 0;
    return strstr(low, "windows kits") != NULL
        || strstr(low, "microsoft visual studio") != NULL
        || strstr(low, "\\llvm\\") != NULL;
}

static Sym *lookup(void *addr)
{
    char sbuf[sizeof(SYMBOL_INFO) + 256];
    SYMBOL_INFO *s = (SYMBOL_INFO *)sbuf;
    IMAGEHLP_LINE64 li;
    DWORD64 disp = 0;
    DWORD ldisp = 0;
    Sym *sym;
    int i;

    for (i = 0; i < n_syms; i++)
        if (syms[i].addr == addr) return &syms[i];
    if (n_syms >= MAX_SYMS) return NULL;

    sym = &syms[n_syms++];
    memset(sym, 0, sizeof *sym);
    sym->addr = addr;
    sym->keep = 1;

    memset(sbuf, 0, sizeof sbuf);
    s->SizeOfStruct = sizeof(SYMBOL_INFO);
    s->MaxNameLen = 255;
    if (SymFromAddr(GetCurrentProcess(), (DWORD64)(ULONG_PTR)addr, &disp, s))
        snprintf(sym->name, sizeof sym->name, "%s", s->Name);
    else
        snprintf(sym->name, sizeof sym->name, "%p", addr);

    memset(&li, 0, sizeof li);
    li.SizeOfStruct = sizeof li;
    if (SymGetLineFromAddr64(GetCurrentProcess(), (DWORD64)(ULONG_PTR)addr, &ldisp, &li)) {
        snprintf(sym->file, sizeof sym->file, "%s", li.FileName);
        sym->line = (int)li.LineNumber;
        if (is_system_path(li.FileName)) sym->keep = 0;
    }
    return sym;
}

void ct_stop(void)
{
    LONGLONG starts[MAX_DEPTH];
    int depth = 0, kept = 0, hidden = 0, i;

    active = 0;
    SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_LOAD_LINES);
    if (!SymInitialize(GetCurrentProcess(), NULL, TRUE)) {
        printf("SymInitialize failed: %lu\n", GetLastError());
        return;
    }

    for (i = 0; i < n_events; i++) {
        Sym *sym = lookup(events[i].fn);
        const char *base;
        if (!sym || !sym->keep) {
            hidden++;
            continue;
        }
        kept++;
        base = strrchr(sym->file, '\\');
        base = base ? base + 1 : sym->file;
        if (events[i].kind) {
            printf("%*s-> %s  (%s:%d)\n", depth * 2, "", sym->name, base, sym->line);
            if (depth < MAX_DEPTH) starts[depth] = events[i].t;
            depth++;
        } else {
            double ms = 0.0;
            if (depth > 0) depth--;
            if (depth < MAX_DEPTH)
                ms = (double)(events[i].t - starts[depth]) * 1000.0 / (double)freq.QuadPart;
            printf("%*s<- %s  %.3f ms\n", depth * 2, "", sym->name, ms);
        }
    }

    printf("\n%d events recorded, %d shown, %d from system headers hidden\n", n_events, kept, hidden);
    SymCleanup(GetCurrentProcess());
}
