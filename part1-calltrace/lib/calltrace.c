#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <ctype.h>
#include "calltrace.h"

#pragma comment(lib, "dbghelp.lib")

#define MAX_EVENTS 4000000
#define MAX_DEPTH 2048
#define FUNC_SLOTS 16384
#define FOLD_SLOTS 65536
#define NAME_LEN 160
#define STACK_STR 2048

enum { EV_EXIT = 0, EV_ENTER = 1, EV_ALLOC = 2, EV_FREE = 3 };

typedef struct {
    void *fn;
    LONGLONG t;
    LONGLONG cpu;
    LONGLONG bytes;
    int kind;
} Event;

typedef struct {
    void *fn;
    int used;
    int keep;
    int line;
    int active;
    long count;
    double incl;
    double self;
    double incl_cpu;
    double self_cpu;
    LONGLONG max_incl;
    LONGLONG alloc;
    LONGLONG freed;
    long alloc_n;
    char name[NAME_LEN];
    char file[MAX_PATH];
} Func;

typedef struct {
    char *key;
    double self;
    long samples;
} Fold;

typedef struct {
    Func *f;
    LONGLONG t_enter;
    LONGLONG cpu_enter;
    LONGLONG child_incl;
    LONGLONG child_cpu;
    long nchild;
    long desc;
} Frame;

static Event *g_ev;
static volatile LONG g_n;
static volatile LONG g_active;
static __declspec(thread) int t_in;
static LARGE_INTEGER g_freq;
static LONGLONG g_start;
static double g_ovh_own_t, g_ovh_gap_t, g_ovh_own_c, g_ovh_gap_c;
static double g_cps = 1.0;
static Func g_func[FUNC_SLOTS];
static int g_nfunc;
static Fold g_fold[FOLD_SLOTS];
static int g_nfold;

static LONGLONG thread_cycles(void)
{
    ULONG64 c = 0;
    QueryThreadCycleTime(GetCurrentThread(), &c);
    return (LONGLONG)c;
}

static void rec(void *fn, int kind, LONGLONG bytes)
{
    LARGE_INTEGER now;
    LONG i;
    if (!g_active || t_in) return;
    t_in = 1;
    i = InterlockedIncrement(&g_n) - 1;
    if (i >= 0 && i < MAX_EVENTS) {
        QueryPerformanceCounter(&now);
        g_ev[i].fn = fn;
        g_ev[i].t = now.QuadPart;
        g_ev[i].cpu = (kind == EV_ENTER || kind == EV_EXIT) ? thread_cycles() : 0;
        g_ev[i].kind = kind;
        g_ev[i].bytes = bytes;
    }
    t_in = 0;
}

void __cyg_profile_func_enter(void *fn, void *caller) { (void)caller; rec(fn, EV_ENTER, 0); }
void __cyg_profile_func_exit(void *fn, void *caller) { (void)caller; rec(fn, EV_EXIT, 0); }

void *ct_alloc(size_t n)
{
    size_t *p = (size_t *)malloc(n + sizeof(size_t));
    if (!p) return NULL;
    *p = n;
    rec(NULL, EV_ALLOC, (LONGLONG)n);
    return p + 1;
}

void ct_free_impl(void *q)
{
    size_t *p;
    if (!q) return;
    p = ((size_t *)q) - 1;
    rec(NULL, EV_FREE, (LONGLONG)*p);
    free(p);
}

void *ct_realloc(void *q, size_t n)
{
    size_t *p, *np;
    size_t old;
    if (!q) return ct_alloc(n);
    p = ((size_t *)q) - 1;
    old = *p;
    np = (size_t *)realloc(p, n + sizeof(size_t));
    if (!np) return NULL;
    *np = n;
    rec(NULL, EV_FREE, (LONGLONG)old);
    rec(NULL, EV_ALLOC, (LONGLONG)n);
    return np + 1;
}

static int cmp_ll(const void *a, const void *b)
{
    LONGLONG x = *(const LONGLONG *)a, y = *(const LONGLONG *)b;
    return (x > y) - (x < y);
}

static double trimmed_mean(int gap, int n, int cycles)
{
    static LONGLONG v[20000];
    double sum = 0;
    int i, keep;
    for (i = 0; i < n; i++) {
        Event *a = &g_ev[2 * i + gap];
        Event *b = &g_ev[2 * i + gap + 1];
        v[i] = cycles ? (b->cpu - a->cpu) : (b->t - a->t);
    }
    qsort(v, n, sizeof v[0], cmp_ll);
    keep = n - n / 100;
    for (i = 0; i < keep; i++) sum += (double)v[i];
    return keep ? sum / keep : 0.0;
}

void ct_start(void)
{
    LARGE_INTEGER now;
    if (!g_ev) g_ev = (Event *)VirtualAlloc(NULL, (SIZE_T)MAX_EVENTS * sizeof(Event), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    QueryPerformanceFrequency(&g_freq);
    g_n = 0;
    g_nfunc = 0;
    g_nfold = 0;
    memset(g_func, 0, sizeof g_func);
    {
        LARGE_INTEGER a, b;
        LONGLONG c0, c1;
        volatile unsigned spin = 0;
        QueryPerformanceCounter(&a);
        c0 = thread_cycles();
        do {
            for (int k = 0; k < 20000; k++) spin += (unsigned)k;
            QueryPerformanceCounter(&b);
        } while ((b.QuadPart - a.QuadPart) < g_freq.QuadPart / 40);
        c1 = thread_cycles();
        g_cps = (double)(c1 - c0) / ((double)(b.QuadPart - a.QuadPart) / (double)g_freq.QuadPart);
        if (g_cps < 1.0) g_cps = 1.0;
    }
    InterlockedExchange(&g_active, 1);
    {
        enum { PAIRS = 20000 };
        int k;
        for (k = 0; k < PAIRS; k++) {
            rec((void *)ct_start, EV_ENTER, 0);
            rec((void *)ct_start, EV_EXIT, 0);
        }
        g_ovh_own_t = trimmed_mean(0, PAIRS, 0);
        g_ovh_gap_t = trimmed_mean(1, PAIRS - 1, 0);
        g_ovh_own_c = trimmed_mean(0, PAIRS, 1);
        g_ovh_gap_c = trimmed_mean(1, PAIRS - 1, 1);
        InterlockedExchange(&g_n, 0);
    }
    QueryPerformanceCounter(&now);
    g_start = now.QuadPart;
}

static int is_system_path(const char *path)
{
    char low[MAX_PATH];
    size_t i;
    for (i = 0; path[i] && i < sizeof low - 1; i++) low[i] = (char)tolower((unsigned char)path[i]);
    low[i] = 0;
    return strstr(low, "windows kits") != NULL || strstr(low, "microsoft visual studio") != NULL
        || strstr(low, "\\llvm\\") != NULL || strstr(low, "vc\\tools") != NULL;
}

static Func *get_func(void *fn)
{
    unsigned idx = (unsigned)(((ULONG_PTR)fn >> 4) % FUNC_SLOTS);
    unsigned start = idx;
    char sbuf[sizeof(SYMBOL_INFO) + 256];
    SYMBOL_INFO *s = (SYMBOL_INFO *)sbuf;
    IMAGEHLP_LINE64 li;
    DWORD64 disp = 0;
    DWORD ld = 0;
    Func *f;

    for (;;) {
        f = &g_func[idx];
        if (f->used && f->fn == fn) return f;
        if (!f->used) break;
        idx = (idx + 1) % FUNC_SLOTS;
        if (idx == start) return NULL;
    }
    f->used = 1;
    f->fn = fn;
    f->keep = 1;
    g_nfunc++;

    memset(sbuf, 0, sizeof sbuf);
    s->SizeOfStruct = sizeof(SYMBOL_INFO);
    s->MaxNameLen = 255;
    if (SymFromAddr(GetCurrentProcess(), (DWORD64)(ULONG_PTR)fn, &disp, s))
        snprintf(f->name, sizeof f->name, "%s", s->Name);
    else
        snprintf(f->name, sizeof f->name, "0x%p", fn);
    memset(&li, 0, sizeof li);
    li.SizeOfStruct = sizeof li;
    if (SymGetLineFromAddr64(GetCurrentProcess(), (DWORD64)(ULONG_PTR)fn, &ld, &li)) {
        snprintf(f->file, sizeof f->file, "%s", li.FileName);
        f->line = (int)li.LineNumber;
        if (is_system_path(li.FileName)) f->keep = 0;
    }
    return f;
}

static unsigned str_hash(const char *s)
{
    unsigned h = 2166136261u;
    for (; *s; s++) h = (h ^ (unsigned char)*s) * 16777619u;
    return h;
}

static void fold_add(const char *stackstr, double self)
{
    unsigned idx = str_hash(stackstr) % FOLD_SLOTS;
    unsigned start = idx;
    for (;;) {
        Fold *e = &g_fold[idx];
        if (e->key && strcmp(e->key, stackstr) == 0) { e->self += self; e->samples++; return; }
        if (!e->key) { e->key = _strdup(stackstr); e->self = self; e->samples = 1; g_nfold++; return; }
        idx = (idx + 1) % FOLD_SLOTS;
        if (idx == start) return;
    }
}

static const char *base_name(const char *path)
{
    const char *b = strrchr(path, '\\');
    return b ? b + 1 : path;
}

static double ms(LONGLONG t) { return (double)t * 1000.0 / (double)g_freq.QuadPart; }
static LONGLONG pos(LONGLONG v) { return v < 0 ? 0 : v; }
static double msd(double t) { return t < 0 ? 0.0 : t * 1000.0 / (double)g_freq.QuadPart; }
static double cpu_msd(double t) { return t < 0 ? 0.0 : t * 1000.0 / g_cps; }

static int cmp_self(const void *a, const void *b)
{
    const Func *x = *(const Func * const *)a, *y = *(const Func * const *)b;
    if (y->self != x->self) return y->self > x->self ? 1 : -1;
    return 0;
}

static int cmp_fold(const void *a, const void *b)
{
    const Fold *x = *(const Fold * const *)a, *y = *(const Fold * const *)b;
    if (y->self != x->self) return y->self > x->self ? 1 : -1;
    return 0;
}

static void json_str(HANDLE out, const char *s)
{
    char buf[STACK_STR * 2];
    int j = 0;
    DWORD w;
    buf[j++] = '"';
    for (; *s && j < (int)sizeof buf - 8; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { buf[j++] = '\\'; buf[j++] = (char)c; }
        else if (c == '\n') { buf[j++] = '\\'; buf[j++] = 'n'; }
        else if (c < 0x20) { j += sprintf_s(buf + j, sizeof buf - j, "\\u%04x", c); }
        else buf[j++] = (char)c;
    }
    buf[j++] = '"';
    WriteFile(out, buf, (DWORD)j, &w, NULL);
}

static void outf(HANDLE out, const char *fmt, ...)
{
    char buf[4096];
    DWORD w;
    int n;
    va_list ap;
    va_start(ap, fmt);
    n = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n >= (int)sizeof buf) n = (int)sizeof buf - 1;
    WriteFile(out, buf, (DWORD)n, &w, NULL);
}

static void get_out_paths(WCHAR *json_path, WCHAR *fold_path, char *prog, size_t prog_len)
{
    WCHAR exe[MAX_PATH], envdir[MAX_PATH], *slash;
    SYSTEMTIME st;
    char base[128];
    DWORD got;

    GetModuleFileNameW(NULL, exe, MAX_PATH);
    slash = wcsrchr(exe, L'\\');
    WideCharToMultiByte(CP_UTF8, 0, slash ? slash + 1 : exe, -1, prog, (int)prog_len, NULL, NULL);
    snprintf(base, sizeof base, "%s", prog);
    { char *dot = strrchr(base, '.'); if (dot) *dot = 0; }

    got = GetEnvironmentVariableW(L"DIQ_TRACE_OUT", envdir, MAX_PATH);
    if (!got || got >= MAX_PATH) GetCurrentDirectoryW(MAX_PATH, envdir);
    if (envdir[wcslen(envdir) - 1] != L'\\') wcscat_s(envdir, MAX_PATH, L"\\");
    CreateDirectoryW(envdir, NULL);

    GetLocalTime(&st);
    swprintf_s(json_path, MAX_PATH, L"%scalltrace_%hs_%04u%02u%02u_%02u%02u%02u.json", envdir, base,
               st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    swprintf_s(fold_path, MAX_PATH, L"%scalltrace_%hs_%04u%02u%02u_%02u%02u%02u.folded.txt", envdir, base,
               st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
}

void ct_stop(void)
{
    static Frame stack[MAX_DEPTH];
    static char stackstr[STACK_STR];
    static Func *order[FUNC_SLOTS];
    static Fold *forder[FOLD_SLOTS];
    long total = g_n, i;
    int sp = 0, nf = 0, hidden = 0, overflow = 0, kept = 0, nfold = 0, j;
    LONGLONG end, wall;
    LARGE_INTEGER now;
    WCHAR json_path[MAX_PATH], fold_path[MAX_PATH];
    char prog[MAX_PATH];
    HANDLE out;
    double dur;

    InterlockedExchange(&g_active, 0);
    QueryPerformanceCounter(&now);
    end = now.QuadPart;
    wall = end - g_start;
    if (total > MAX_EVENTS) { overflow = 1; total = MAX_EVENTS; }

    SymSetOptions(SYMOPT_UNDNAME | SYMOPT_DEFERRED_LOADS | SYMOPT_LOAD_LINES);
    SymInitialize(GetCurrentProcess(), NULL, TRUE);

    for (i = 0; i < total; i++) {
        Event *e = &g_ev[i];
        if (e->kind == EV_ENTER) {
            Func *f = get_func(e->fn);
            if (!f) continue;
            if (sp < MAX_DEPTH) {
                stack[sp].f = f;
                stack[sp].t_enter = e->t;
                stack[sp].cpu_enter = e->cpu;
                stack[sp].child_incl = 0;
                stack[sp].child_cpu = 0;
                stack[sp].nchild = 0;
                stack[sp].desc = 0;
                f->active++;
            }
            sp++;
        } else if (e->kind == EV_EXIT) {
            Frame *fr;
            LONGLONG incl, incl_cpu;
            double self_adj, incl_adj, cpu_self_adj, cpu_incl_adj;
            if (sp <= 0) continue;
            sp--;
            if (sp >= MAX_DEPTH) continue;
            fr = &stack[sp];
            incl = e->t - fr->t_enter;
            incl_cpu = e->cpu - fr->cpu_enter;
            if (incl_cpu < 0) incl_cpu = 0;
            self_adj = (double)(incl - fr->child_incl) - (g_ovh_own_t + g_ovh_gap_t * fr->nchild);
            incl_adj = (double)incl - (g_ovh_own_t + (g_ovh_own_t + g_ovh_gap_t) * fr->desc);
            cpu_self_adj = (double)(incl_cpu - fr->child_cpu) - (g_ovh_own_c + g_ovh_gap_c * fr->nchild);
            cpu_incl_adj = (double)incl_cpu - (g_ovh_own_c + (g_ovh_own_c + g_ovh_gap_c) * fr->desc);
            fr->f->count++;
            fr->f->self += self_adj;
            fr->f->self_cpu += cpu_self_adj;
            fr->f->active--;
            if (fr->f->active <= 0) {
                fr->f->active = 0;
                fr->f->incl += incl_adj;
                fr->f->incl_cpu += cpu_incl_adj;
            }
            if (incl_adj > (double)fr->f->max_incl) fr->f->max_incl = (LONGLONG)incl_adj;
            if (sp > 0) {
                stack[sp - 1].child_incl += incl;
                stack[sp - 1].child_cpu += incl_cpu;
                stack[sp - 1].nchild++;
                stack[sp - 1].desc += 1 + fr->desc;
            }

            if (fr->f->keep) {
                int pos = 0, k;
                stackstr[0] = 0;
                for (k = 0; k <= sp && k < MAX_DEPTH; k++) {
                    Func *sf = (k < sp) ? stack[k].f : fr->f;
                    if (!sf->keep) continue;
                    pos += snprintf(stackstr + pos, sizeof stackstr - pos, "%s%s", pos ? ";" : "", sf->name);
                    if (pos >= (int)sizeof stackstr - 1) break;
                }
                if (stackstr[0]) fold_add(stackstr, self_adj);
            }
        } else {
            int k;
            for (k = sp - 1; k >= 0 && k < MAX_DEPTH; k--) {
                if (stack[k].f->keep) {
                    if (e->kind == EV_ALLOC) { stack[k].f->alloc += e->bytes; stack[k].f->alloc_n++; }
                    else stack[k].f->freed += e->bytes;
                    break;
                }
            }
        }
    }

    for (i = 0; i < FUNC_SLOTS; i++) {
        if (!g_func[i].used) continue;
        if (g_func[i].keep) order[nf++] = &g_func[i];
        else hidden++;
    }
    qsort(order, nf, sizeof order[0], cmp_self);
    kept = nf;

    for (i = 0; i < FOLD_SLOTS; i++)
        if (g_fold[i].key) forder[nfold++] = &g_fold[i];
    qsort(forder, nfold, sizeof forder[0], cmp_fold);

    get_out_paths(json_path, fold_path, prog, sizeof prog);
    dur = ms(wall) / 1000.0;

    out = CreateFileW(json_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (out == INVALID_HANDLE_VALUE) { SymCleanup(GetCurrentProcess()); return; }
    outf(out, "{\n  \"tool\": \"diagnostiq-calltrace\",\n  \"program\": ");
    json_str(out, prog);
    outf(out, ",\n  \"duration_s\": %.4f,\n  \"events\": %ld,\n  \"events_overflow\": %s,\n",
         dur, total, overflow ? "true" : "false");
    outf(out, "  \"overhead_ns_per_event\": %.1f,\n  \"estimated_overhead_ms\": %.2f,\n  \"cpu_clock\": \"thread cycle counter\",\n  \"cycles_per_second\": %.0f,\n  \"overhead_cycles_per_event\": %.0f,\n",
         (g_ovh_own_t + g_ovh_gap_t) / 2 * 1e9 / (double)g_freq.QuadPart, ms((LONGLONG)((g_ovh_own_t + g_ovh_gap_t) / 2 * total)),
         g_cps, (g_ovh_own_c + g_ovh_gap_c) / 2);
    outf(out, "  \"functions_shown\": %d,\n  \"functions_hidden\": %d,\n  \"functions\": [\n", kept, hidden);
    for (j = 0; j < nf; j++) {
        Func *f = order[j];
        outf(out, "%s    {\"name\": ", j ? ",\n" : "");
        json_str(out, f->name);
        outf(out, ", \"file\": ");
        json_str(out, base_name(f->file));
        outf(out, ", \"line\": %d, \"count\": %ld, \"self_ms\": %.4f, \"incl_ms\": %.4f, \"self_cpu_ms\": %.4f, "
                  "\"incl_cpu_ms\": %.4f, \"max_ms\": %.4f, \"avg_ms\": %.5f, \"alloc_bytes\": %lld, "
                  "\"freed_bytes\": %lld, \"alloc_count\": %ld}",
             f->line, f->count, msd(f->self), msd(f->incl), cpu_msd(f->self_cpu), cpu_msd(f->incl_cpu),
             ms(pos(f->max_incl)), f->count ? msd(f->self) / f->count : 0.0, f->alloc, f->freed, f->alloc_n);
    }
    outf(out, "\n  ],\n  \"flamegraph\": [\n");
    for (j = 0; j < nfold && j < 400; j++) {
        outf(out, "%s    {\"stack\": ", j ? ",\n" : "");
        json_str(out, forder[j]->key);
        outf(out, ", \"self_ms\": %.4f}", msd(forder[j]->self));
    }
    outf(out, "\n  ]\n}\n");
    CloseHandle(out);

    out = CreateFileW(fold_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (out != INVALID_HANDLE_VALUE) {
        for (j = 0; j < nfold; j++) {
            LONGLONG us = (LONGLONG)(msd(forder[j]->self) * 1000.0);
            if (us <= 0) us = 1;
            outf(out, "%s %lld\n", forder[j]->key, us);
        }
        CloseHandle(out);
    }

    { char u8[MAX_PATH]; WideCharToMultiByte(CP_UTF8, 0, json_path, -1, u8, MAX_PATH, NULL, NULL);
      printf("[calltrace] %ld events, %d functions. Saved %s\n", total, kept, u8); }
    SymCleanup(GetCurrentProcess());
}

int ct_callstack(char *buf, size_t len)
{
    return _snprintf_s(buf, len, _TRUNCATE, "(call stack available in report)");
}
