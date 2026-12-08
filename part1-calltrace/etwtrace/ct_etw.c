#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <tlhelp32.h>
#include <sddl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <wchar.h>

#pragma comment(lib, "tdh.lib")
#pragma comment(lib, "advapi32.lib")

#ifndef INVALID_PROCESSTRACE_HANDLE
#define INVALID_PROCESSTRACE_HANDLE ((TRACEHANDLE)INVALID_HANDLE_VALUE)
#endif

static const GUID G_FILE = {0xEDD08927, 0x9CC4, 0x4E65, {0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89}};
static const GUID G_REG  = {0x70EB4F03, 0xC1DE, 0x4F73, {0xA0, 0x51, 0x33, 0xD1, 0x3D, 0x54, 0x13, 0xBD}};
static const GUID G_NET  = {0x7DD42A49, 0x5329, 0x4832, {0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88}};
static const GUID G_PROC = {0x22FB2CD6, 0x0E7B, 0x422B, {0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16}};

enum {
    T_UNICODESTRING = 1, T_ANSISTRING = 2, T_INT8 = 3, T_UINT8 = 4, T_INT16 = 5, T_UINT16 = 6, T_INT32 = 7,
    T_UINT32 = 8, T_INT64 = 9, T_UINT64 = 10, T_FLOAT = 11, T_DOUBLE = 12, T_BOOLEAN = 13, T_BINARY = 14,
    T_GUID = 15, T_POINTER = 16, T_FILETIME = 17, T_SYSTEMTIME = 18, T_SID = 19, T_HEXINT32 = 20, T_HEXINT64 = 21,
    T_UNICODECHAR = 306, T_ANSICHAR = 307, T_SIZET = 308, T_WBEMSID = 310, O_IPV6 = 24
};

enum { P_FILE, P_REG, P_NET, P_PROC, P_COUNT };
static const char *PROV_NAME[P_COUNT] = {"Kernel-File", "Kernel-Registry", "Kernel-Network", "Kernel-Process"};
static const GUID *PROV_GUID[P_COUNT] = {&G_FILE, &G_REG, &G_NET, &G_PROC};
static const ULONGLONG PROV_KW[P_COUNT] = {0xFF0ULL, 0xFFFFFFFFFFFFFFFFULL, 0xFFFFFFFFFFFFFFFFULL, 0x70ULL};

enum { F_OTHER, F_CREATE, F_READ, F_WRITE, F_CLOSE, F_CLEANUP, F_FLUSH, F_SETINFO, F_QUERYINFO,
       F_DIRENUM, F_DELETE, F_RENAME, F_FSCTL, F_NAME, F_END, F_DIRNOTIFY, F_COUNT };
static const char *FK[F_COUNT] = {"Other", "Create", "Read", "Write", "Close", "Cleanup", "Flush", "SetInfo",
                                  "QueryInfo", "DirEnum", "Delete", "Rename", "FSCTL", "Name", "OperationEnd", "DirNotify"};

enum { K_OTHER, K_PSTART, K_PSTOP, K_TSTART, K_TSTOP, K_IMAGE };
enum { N_OTHER, N_SEND, N_RECV, N_CONNECT, N_ACCEPT, N_DISCONNECT, N_RETRANS };

#define MAX_SEC 3601
#define MAX_FILES 60000
#define MAX_KEYS 60000
#define MAX_NET 2000
#define MAX_IMAGES 4000
#define NSLOW 40
#define NSCH 2048

static uint64_t mix64(uint64_t x)
{
    x ^= x >> 33; x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33; x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33; return x;
}

typedef struct { uint64_t *k; int *v; int cap, used, live; } U64Map;

static void um_init(U64Map *m, int cap)
{
    m->cap = cap; m->k = (uint64_t *)calloc(cap, sizeof(uint64_t));
    m->v = (int *)malloc(cap * sizeof(int)); m->used = m->live = 0;
}

static int um_get(U64Map *m, uint64_t key)
{
    if (!key) return -1;
    size_t i = mix64(key) & (m->cap - 1);
    while (m->k[i]) { if (m->k[i] == key) return m->v[i]; i = (i + 1) & (m->cap - 1); }
    return -1;
}

static void um_set(U64Map *m, uint64_t key, int val);

static void um_rehash(U64Map *m)
{
    int nc = 1024; while (nc < m->live * 4) nc <<= 1;
    U64Map n; um_init(&n, nc);
    for (int i = 0; i < m->cap; i++) if (m->k[i] && m->v[i] >= 0) um_set(&n, m->k[i], m->v[i]);
    free(m->k); free(m->v); *m = n;
}

static void um_set(U64Map *m, uint64_t key, int val)
{
    if (!key) return;
    if ((m->used + 1) * 2 > m->cap) um_rehash(m);
    size_t i = mix64(key) & (m->cap - 1);
    while (m->k[i]) {
        if (m->k[i] == key) {
            if (m->v[i] < 0 && val >= 0) m->live++;
            else if (m->v[i] >= 0 && val < 0) m->live--;
            m->v[i] = val; return;
        }
        i = (i + 1) & (m->cap - 1);
    }
    if (val < 0) return;
    m->k[i] = key; m->v[i] = val; m->used++; m->live++;
}

typedef struct { char **k; int *v; int cap, n; } SMap;

static uint64_t fnv(const char *s)
{
    uint64_t h = 1469598103934665603ULL;
    while (*s) { h ^= (unsigned char)*s++; h *= 1099511628211ULL; }
    return h;
}

static void sm_init(SMap *m, int cap)
{
    m->cap = cap; m->k = (char **)calloc(cap, sizeof(char *)); m->v = (int *)malloc(cap * sizeof(int)); m->n = 0;
}

static int sm_get(SMap *m, const char *key)
{
    size_t i = fnv(key) & (m->cap - 1);
    while (m->k[i]) { if (!strcmp(m->k[i], key)) return m->v[i]; i = (i + 1) & (m->cap - 1); }
    return -1;
}

static const char *sm_put(SMap *m, const char *key, int val)
{
    if ((m->n + 1) * 2 > m->cap) {
        SMap n; sm_init(&n, m->cap * 2);
        for (int i = 0; i < m->cap; i++) if (m->k[i]) {
            size_t j = fnv(m->k[i]) & (n.cap - 1);
            while (n.k[j]) j = (j + 1) & (n.cap - 1);
            n.k[j] = m->k[i]; n.v[j] = m->v[i]; n.n++;
        }
        free(m->k); free(m->v); *m = n;
    }
    size_t i = fnv(key) & (m->cap - 1);
    while (m->k[i]) { if (!strcmp(m->k[i], key)) { m->v[i] = val; return m->k[i]; } i = (i + 1) & (m->cap - 1); }
    m->k[i] = _strdup(key); m->v[i] = val; m->n++;
    return m->k[i];
}

#define GROW(arr, n, cap) do { if ((n) >= (cap)) { (cap) = (cap) ? (cap) * 2 : 256; \
    (arr) = realloc((arr), (size_t)(cap) * sizeof(*(arr))); } } while (0)

typedef struct { char name[64]; int64_t count, failures; double total_ms, max_ms; } OpStat;

typedef struct {
    const char *path; int opens, reads, writes, other, failures, notfound;
    uint64_t rb, wb; double total_ms, max_ms, first_t;
} FileRec;

typedef struct { LONGLONG ts; int file, kind; uint32_t pid; } Pend;

typedef struct { const char *path; const char *value; int count, failures, notfound, writes; double first_t; } RegRec;

typedef struct {
    const char *key; char proto[4]; char addr[64]; int port;
    uint64_t sent, recv; int sends, recvs, connects, accepts, disconnects, retrans; double first_t;
} NetRec;

typedef struct {
    uint32_t pid, ppid; char *image; int root, exited, threads, has_stop;
    double start_s, end_s; uint32_t exit_code;
    uint64_t commit_peak, handles, cycles, read_kb, write_kb, hard_faults;
} ProcRec;

typedef struct { const char *path; uint32_t pid; double t; int loads, before; } ImgRec;

typedef struct {
    int file_ops, reg_ops, threads, images, net_events, reg_failures, file_failures;
    uint64_t rb, wb, ns, nr; double file_ms;
} Bucket;

typedef struct { int kind, file; double ms, t; uint32_t status, pid; } SlowRec;

typedef struct {
    int used; uint64_t key; TRACE_EVENT_INFO *tei; int kind, prov; USHORT id, ver;
    char task[64]; char norm[64]; int64_t count;
} Schema;

typedef struct { const wchar_t *name; const BYTE *p; ULONG n; USHORT in, out; uint64_t iv; } Fld;

static LARGE_INTEGER g_qpf_li;
static double g_qpf;
static volatile LONGLONG g_t0;
static LONGLONG g_tend;
static DWORD g_self;
static int g_no_children, g_debug, g_json_status, g_keep_running;
static volatile LONG g_stop;
static volatile LONG g_alive;
static TRACEHANDLE g_hsess, g_htrace = INVALID_PROCESSTRACE_HANDLE;
static ULONG g_trace_status;
static ULONG g_prov_status[P_COUNT];

static volatile int64_t g_seen, g_matched, g_file_ops, g_reg_ops, g_net_sent, g_net_recv, g_connects;
static int64_t g_read_b, g_write_b, g_reg_fail, g_file_fail, g_threads_started, g_threads_ended, g_unmatched, g_completed;
static double g_file_ms;

static FileRec *g_files; static int g_nfiles, g_capfiles; static SMap g_filemap; static U64Map g_fomap, g_fkmap;
static int g_ph_before = -1, g_ph_mapped = -1, g_pre_files, g_pre_keys, g_pre_mods, g_snap_status = -2;
static Pend *g_pend; static int g_npend, g_cappend; static int *g_free; static int g_nfree, g_capfree; static U64Map g_irpmap;
static OpStat g_fops[F_COUNT];
static RegRec *g_regs; static int g_nregs, g_capregs; static SMap g_regmap; static U64Map g_kobj;
static OpStat *g_regops; static int g_nregops, g_capregops; static SMap g_regopmap;
static NetRec *g_net; static int g_nnet, g_capnet; static SMap g_netmap;
static ProcRec *g_procs; static int g_nprocs, g_capprocs; static U64Map g_pidmap;
static ImgRec *g_imgs; static int g_nimgs, g_capimgs; static SMap g_imgmap;
static Bucket g_tl[MAX_SEC]; static int g_maxsec;
static SlowRec g_slow[NSLOW]; static int g_nslow;
static Schema g_sch[NSCH]; static int g_nsch; static Schema g_dummy;

static struct { wchar_t dev[MAX_PATH]; size_t len; wchar_t letter; } g_dev[26];
static int g_ndev;
static char g_sid[256];

static void w2u(const wchar_t *w, char *out, int cap)
{
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, out, cap, NULL, NULL);
    if (n <= 0) out[0] = 0; else out[cap - 1] = 0;
}

static double ts_s(LONGLONG ts)
{
    double v = (double)(ts - g_t0) / g_qpf;
    return v < 0 ? 0 : v;
}

static int bucket(double t)
{
    int b = (int)t;
    if (b >= MAX_SEC) b = MAX_SEC - 1;
    if (b > g_maxsec) g_maxsec = b;
    return b;
}

static void norm(const char *in, char *out, int cap)
{
    int j = 0;
    for (; *in && j < cap - 1; in++) {
        char c = *in;
        if (c >= 'A' && c <= 'Z') c += 32;
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) out[j++] = c;
    }
    out[j] = 0;
}

static int has(const char *s, const char *sub) { return strstr(s, sub) != NULL; }

static int file_kind(const char *n, USHORT id)
{
    if (!*n) {
        switch (id) {
        case 10: case 11: return F_NAME; case 12: return F_CREATE; case 13: return F_CLEANUP;
        case 14: return F_CLOSE; case 15: return F_READ; case 16: return F_WRITE; case 17: return F_SETINFO;
        case 18: return F_DELETE; case 19: return F_RENAME; case 20: return F_DIRENUM; case 21: return F_FLUSH;
        case 22: return F_QUERYINFO; case 23: return F_FSCTL; case 24: return F_END; case 25: return F_DIRNOTIFY;
        case 26: return F_DELETE; case 27: case 28: return F_RENAME; default: return F_OTHER;
        }
    }
    if (has(n, "operationend") || has(n, "opend")) return F_END;
    if (has(n, "namecreate") || has(n, "namedelete") || has(n, "rundown")) return F_NAME;
    if (has(n, "createnewfile")) return F_OTHER;
    if (has(n, "setdelete") || has(n, "deletepath")) return F_DELETE;
    if (has(n, "rename") || has(n, "setlinkpath")) return F_RENAME;
    if (has(n, "create")) return F_CREATE;
    if (has(n, "read")) return F_READ;
    if (has(n, "write")) return F_WRITE;
    if (has(n, "cleanup")) return F_CLEANUP;
    if (has(n, "close")) return F_CLOSE;
    if (has(n, "flush")) return F_FLUSH;
    if (has(n, "setinfo")) return F_SETINFO;
    if (has(n, "queryinfo")) return F_QUERYINFO;
    if (has(n, "direnum")) return F_DIRENUM;
    if (has(n, "dirnotify")) return F_DIRNOTIFY;
    if (has(n, "fsctl")) return F_FSCTL;
    return F_OTHER;
}

static int proc_kind(const char *n, USHORT id)
{
    if (has(n, "processstart")) return K_PSTART;
    if (has(n, "processstop")) return K_PSTOP;
    if (has(n, "threadstart")) return K_TSTART;
    if (has(n, "threadstop")) return K_TSTOP;
    if (has(n, "imageload")) return K_IMAGE;
    if (*n) return K_OTHER;
    switch (id) { case 1: return K_PSTART; case 2: return K_PSTOP; case 3: return K_TSTART; case 4: return K_TSTOP; case 5: return K_IMAGE; }
    return K_OTHER;
}

static int net_kind(USHORT id)
{
    switch (id) {
    case 10: case 26: case 42: case 58: return N_SEND;
    case 11: case 27: case 43: case 59: return N_RECV;
    case 12: case 28: return N_CONNECT;
    case 15: case 31: return N_ACCEPT;
    case 13: case 29: return N_DISCONNECT;
    case 14: case 30: return N_RETRANS;
    }
    return N_OTHER;
}

static const char *reg_name(USHORT id)
{
    static const char *names[] = {"", "CreateKey", "OpenKey", "DeleteKey", "QueryKey", "SetValueKey", "DeleteValueKey",
                                  "QueryValueKey", "EnumerateKey", "EnumerateValueKey", "QueryMultipleValueKey",
                                  "SetInformationKey", "FlushKey", "CloseKey", "QuerySecurityKey", "SetSecurityKey"};
    return id < 16 ? names[id] : "";
}

static Schema *schema_of(PEVENT_RECORD r, int prov)
{
    USHORT id = r->EventHeader.EventDescriptor.Id;
    UCHAR ver = r->EventHeader.EventDescriptor.Version;
    uint64_t key = ((uint64_t)(prov + 1) << 40) | ((uint64_t)id << 8) | ver;
    size_t i = mix64(key) & (NSCH - 1);
    while (g_sch[i].used) { if (g_sch[i].key == key) return &g_sch[i]; i = (i + 1) & (NSCH - 1); }
    if (g_nsch >= NSCH * 3 / 4) return &g_dummy;
    Schema *s = &g_sch[i];
    memset(s, 0, sizeof(*s));
    s->used = 1; s->key = key; s->prov = prov; s->id = id; s->ver = ver; g_nsch++;
    ULONG sz = 0;
    if (TdhGetEventInformation(r, 0, NULL, NULL, &sz) == ERROR_INSUFFICIENT_BUFFER) {
        s->tei = (TRACE_EVENT_INFO *)malloc(sz);
        if (TdhGetEventInformation(r, 0, NULL, s->tei, &sz) != ERROR_SUCCESS) { free(s->tei); s->tei = NULL; }
    }
    if (s->tei && s->tei->TaskNameOffset)
        w2u((const wchar_t *)((const BYTE *)s->tei + s->tei->TaskNameOffset), s->task, sizeof(s->task));
    if (!s->task[0] && prov == P_REG) strcpy(s->task, reg_name(id));
    if (!s->task[0]) sprintf(s->task, "Event%u", id);
    else {
        size_t L = strlen(s->task);
        while (L && (s->task[L - 1] == ' ')) s->task[--L] = 0;
    }
    char t[64]; norm(s->task, t, sizeof(t));
    if (!strncmp(t, "event", 5) && t[5] >= '0' && t[5] <= '9') t[0] = 0;
    strcpy(s->norm, t);
    if (prov == P_FILE) s->kind = file_kind(t, id);
    else if (prov == P_PROC) s->kind = proc_kind(t, id);
    else if (prov == P_NET) s->kind = net_kind(id);
    return s;
}

static uint64_t rdle(const BYTE *p, ULONG n)
{
    uint64_t v = 0;
    if (n > 8) return 0;
    for (ULONG i = 0; i < n; i++) v |= (uint64_t)p[i] << (8 * i);
    return v;
}

static int decode(PEVENT_RECORD r, Schema *s, Fld *f, int maxf)
{
    if (!s->tei) return 0;
    TRACE_EVENT_INFO *t = s->tei;
    const BYTE *p = (const BYTE *)r->UserData;
    ULONG left = r->UserDataLength;
    ULONG ps = (r->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4 : 8;
    int n = 0;
    for (ULONG i = 0; i < t->TopLevelPropertyCount && n < maxf; i++) {
        EVENT_PROPERTY_INFO *e = &t->EventPropertyInfoArray[i];
        if (e->Flags & PropertyStruct) break;
        ULONG cnt = e->count, len = e->length;
        if (e->Flags & PropertyParamCount) cnt = e->countPropertyIndex < n ? (ULONG)f[e->countPropertyIndex].iv : 0;
        if (e->Flags & PropertyParamLength) len = e->lengthPropertyIndex < n ? (ULONG)f[e->lengthPropertyIndex].iv : 0;
        if (!(e->Flags & PropertyParamCount) && cnt == 0) cnt = 1;
        USHORT in = e->nonStructType.InType, out = e->nonStructType.OutType;
        ULONG total = 0; int ok = 1;
        for (ULONG c = 0; c < cnt && ok; c++) {
            const BYTE *q = p + total; ULONG rem = left - total, sz = 0, k;
            switch (in) {
            case T_INT8: case T_UINT8: case T_ANSICHAR: sz = 1; break;
            case T_INT16: case T_UINT16: case T_UNICODECHAR: sz = 2; break;
            case T_INT32: case T_UINT32: case T_HEXINT32:
            case T_FLOAT: case T_BOOLEAN: sz = 4; break;
            case T_INT64: case T_UINT64: case T_HEXINT64:
            case T_DOUBLE: case T_FILETIME: sz = 8; break;
            case T_POINTER: case T_SIZET: sz = ps; break;
            case T_GUID: case T_SYSTEMTIME: sz = 16; break;
            case T_UNICODESTRING:
                if (len) sz = len * 2;
                else { k = 0; while (k + 1 < rem && !(q[k] == 0 && q[k + 1] == 0)) k += 2; sz = (k + 1 < rem) ? k + 2 : rem; }
                break;
            case T_ANSISTRING:
                if (len) sz = len;
                else { k = 0; while (k < rem && q[k]) k++; sz = (k < rem) ? k + 1 : rem; }
                break;
            case T_BINARY:
                if (len) sz = len; else if (out == O_IPV6) sz = 16; else ok = 0;
                break;
            case T_SID:
                if (rem < 8) ok = 0; else sz = 8 + 4 * q[1];
                break;
            case T_WBEMSID:
                if (rem < ps * 2 + 8) ok = 0; else sz = ps * 2 + 8 + 4 * q[ps * 2 + 1];
                break;
            default: ok = 0;
            }
            if (!ok || sz > rem) { ok = 0; break; }
            total += sz;
        }
        if (!ok) break;
        f[n].name = (const wchar_t *)((const BYTE *)t + e->NameOffset);
        f[n].p = p; f[n].n = total; f[n].in = in; f[n].out = out;
        f[n].iv = rdle(p, total);
        p += total; left -= total; n++;
    }
    return n;
}

static Fld *FF(Fld *f, int n, const wchar_t *name)
{
    for (int i = 0; i < n; i++) if (!_wcsicmp(f[i].name, name)) return &f[i];
    return NULL;
}

static uint64_t FU(Fld *f, int n, const wchar_t *name)
{
    Fld *x = FF(f, n, name);
    return x ? x->iv : 0;
}

static void FS(Fld *f, int n, const wchar_t *name, wchar_t *out, int cap)
{
    out[0] = 0;
    Fld *x = FF(f, n, name);
    if (!x || (x->in != T_UNICODESTRING)) return;
    int chars = (int)(x->n / 2);
    if (chars >= cap) chars = cap - 1;
    memcpy(out, x->p, chars * sizeof(wchar_t));
    out[chars] = 0;
}

static void init_devices(void)
{
    wchar_t d[3] = L"A:";
    for (wchar_t L = L'A'; L <= L'Z'; L++) {
        d[0] = L;
        if (QueryDosDeviceW(d, g_dev[g_ndev].dev, MAX_PATH)) {
            g_dev[g_ndev].len = wcslen(g_dev[g_ndev].dev);
            g_dev[g_ndev].letter = L;
            g_ndev++;
        }
    }
}

static void dos_path(const wchar_t *in, char *out, int cap)
{
    static wchar_t tmp[2048];
    const wchar_t *s = in;
    if (!wcsncmp(s, L"\\??\\", 4)) s += 4;
    for (int i = 0; i < g_ndev; i++) {
        size_t L = g_dev[i].len;
        if (L && !_wcsnicmp(s, g_dev[i].dev, L) && (s[L] == L'\\' || s[L] == 0)) {
            _snwprintf(tmp, 2047, L"%c:%s", g_dev[i].letter, s + L);
            tmp[2047] = 0; s = tmp; break;
        }
    }
    w2u(s, out, cap);
}

static void init_sid(void)
{
    HANDLE tok; BYTE buf[512]; DWORD len = 0;
    g_sid[0] = 0;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) return;
    if (GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &len)) {
        LPSTR s = NULL;
        if (ConvertSidToStringSidA(((TOKEN_USER *)buf)->User.Sid, &s)) {
            strncpy(g_sid, s, sizeof(g_sid) - 1);
            LocalFree(s);
        }
    }
    CloseHandle(tok);
}

static void reg_map(const char *in, char *out, int cap)
{
    if (!_strnicmp(in, "\\REGISTRY\\MACHINE", 17)) { snprintf(out, cap, "HKLM%s", in + 17); return; }
    if (!_strnicmp(in, "\\REGISTRY\\USER\\", 15)) {
        const char *r = in + 15;
        size_t sl = strlen(g_sid);
        if (sl && !_strnicmp(r, g_sid, sl)) {
            const char *rest = r + sl;
            if (!_strnicmp(rest, "_Classes", 8)) { snprintf(out, cap, "HKCU\\Software\\Classes%s", rest + 8); return; }
            if (*rest == '\\' || *rest == 0) { snprintf(out, cap, "HKCU%s", rest); return; }
        }
        snprintf(out, cap, "HKU\\%s", r); return;
    }
    snprintf(out, cap, "%s", in);
}

static int tracked(uint32_t pid)
{
    if (!pid || pid == g_self) return 0;
    return um_get(&g_pidmap, pid) >= 0;
}

static int file_idx(const char *path, double t)
{
    int i = sm_get(&g_filemap, path);
    if (i >= 0) return i;
    if (g_nfiles >= MAX_FILES) {
        i = sm_get(&g_filemap, "(other files)");
        if (i >= 0) return i;
        path = "(other files)";
    }
    GROW(g_files, g_nfiles, g_capfiles);
    FileRec *f = &g_files[g_nfiles];
    memset(f, 0, sizeof(*f));
    f->path = sm_put(&g_filemap, path, g_nfiles);
    f->first_t = t;
    return g_nfiles++;
}

static void pend_add(uint64_t irp, LONGLONG ts, int file, int kind, uint32_t pid)
{
    int old = um_get(&g_irpmap, irp);
    int idx;
    if (old >= 0) { g_unmatched++; idx = old; }
    else if (g_nfree) idx = g_free[--g_nfree];
    else { GROW(g_pend, g_npend, g_cappend); idx = g_npend++; }
    g_pend[idx].ts = ts; g_pend[idx].file = file; g_pend[idx].kind = kind; g_pend[idx].pid = pid;
    um_set(&g_irpmap, irp, idx);
}

static void slow_add(int kind, int file, double ms, double t, uint32_t st, uint32_t pid)
{
    int slot = -1;
    if (g_nslow < NSLOW) slot = g_nslow++;
    else {
        int mi = 0;
        for (int i = 1; i < NSLOW; i++) if (g_slow[i].ms < g_slow[mi].ms) mi = i;
        if (ms > g_slow[mi].ms) slot = mi;
    }
    if (slot < 0) return;
    g_slow[slot].kind = kind; g_slow[slot].file = file; g_slow[slot].ms = ms;
    g_slow[slot].t = t; g_slow[slot].status = st; g_slow[slot].pid = pid;
}

static int is_fail(uint32_t st) { return st >= 0xC0000000u && st != 0xC0000023u; }
static int is_notfound(uint32_t st) { return st == 0xC0000034u || st == 0xC000003Au || st == 0xC000000Fu; }

static void on_file(PEVENT_RECORD r, Schema *s)
{
    LONGLONG ts = r->EventHeader.TimeStamp.QuadPart;
    Fld f[24]; int n;
    if (s->kind == F_END) {
        n = decode(r, s, f, 24);
        uint64_t irp = FU(f, n, L"Irp");
        int pi = um_get(&g_irpmap, irp);
        if (pi < 0) return;
        um_set(&g_irpmap, irp, -1);
        Pend pd = g_pend[pi];
        GROW(g_free, g_nfree, g_capfree); g_free[g_nfree++] = pi;
        double ms = (double)(ts - pd.ts) * 1000.0 / g_qpf;
        if (ms < 0) ms = 0;
        uint32_t st = FF(f, n, L"Status") ? (uint32_t)FU(f, n, L"Status") : (uint32_t)FU(f, n, L"NtStatus");
        FileRec *fr = &g_files[pd.file];
        OpStat *os = &g_fops[pd.kind];
        double t = ts_s(pd.ts);
        fr->total_ms += ms; if (ms > fr->max_ms) fr->max_ms = ms;
        os->total_ms += ms; if (ms > os->max_ms) os->max_ms = ms;
        if (is_fail(st)) { fr->failures++; os->failures++; g_file_fail++; g_tl[bucket(t)].file_failures++; }
        if (is_notfound(st)) fr->notfound++;
        g_tl[bucket(t)].file_ms += ms;
        g_file_ms += ms; g_completed++;
        slow_add(pd.kind, pd.file, ms, t, st, pd.pid);
        return;
    }
    uint32_t pid = r->EventHeader.ProcessId;
    if (!tracked(pid)) return;
    s->count++; g_matched++;
    n = decode(r, s, f, 24);
    uint64_t fo = FU(f, n, L"FileObject");
    uint64_t irp = FU(f, n, L"Irp");
    double t = ts_s(ts);
    int b = bucket(t);
    int fi = -1;
    static wchar_t wname[2048]; static char path[4096];
    if (s->kind == F_CREATE || s->kind == F_NAME || s->kind == F_DELETE || s->kind == F_RENAME) {
        FS(f, n, L"FileName", wname, 2048);
        if (!wname[0]) FS(f, n, L"OpenPath", wname, 2048);
        if (wname[0]) {
            dos_path(wname, path, sizeof(path));
            if (s->kind == F_RENAME) {
                int cur = um_get(&g_fomap, fo);
                if (cur >= 0) fi = cur;
            }
            if (fi < 0) fi = file_idx(path, t);
            if (fo && (s->kind == F_CREATE || s->kind == F_NAME)) um_set(&g_fomap, fo, fi);
        }
    }
    if (s->kind == F_NAME) return;
    uint64_t fk = FU(f, n, L"FileKey");
    if (fi < 0) fi = um_get(&g_fomap, fo);
    if (fi < 0 && fk) {
        fi = um_get(&g_fkmap, fk);
        if (fi >= 0 && fo) um_set(&g_fomap, fo, fi);
    }
    if (fi < 0) {
        if (FU(f, n, L"IOFlags") & 0x2) {
            if (g_ph_mapped < 0) g_ph_mapped = file_idx("(memory-mapped files paged in from disk)", t);
            fi = g_ph_mapped;
        } else {
            if (g_ph_before < 0) g_ph_before = file_idx("(files opened before tracing started)", t);
            fi = g_ph_before;
        }
    } else if (fk && fi != g_ph_before && fi != g_ph_mapped) um_set(&g_fkmap, fk, fi);
    FileRec *fr = &g_files[fi];
    g_fops[s->kind].count++;
    g_file_ops++; g_tl[b].file_ops++;
    if (s->kind == F_CREATE) fr->opens++;
    else if (s->kind == F_READ) {
        uint64_t sz = FU(f, n, L"IOSize");
        fr->reads++; fr->rb += sz; g_tl[b].rb += sz; g_read_b += sz;
    } else if (s->kind == F_WRITE) {
        uint64_t sz = FU(f, n, L"IOSize");
        fr->writes++; fr->wb += sz; g_tl[b].wb += sz; g_write_b += sz;
    } else fr->other++;
    if (irp) pend_add(irp, ts, fi, s->kind, pid);
}

static int regop_idx(const char *name)
{
    int i = sm_get(&g_regopmap, name);
    if (i >= 0) return i;
    GROW(g_regops, g_nregops, g_capregops);
    memset(&g_regops[g_nregops], 0, sizeof(OpStat));
    strncpy(g_regops[g_nregops].name, name, sizeof(g_regops[0].name) - 1);
    sm_put(&g_regopmap, name, g_nregops);
    return g_nregops++;
}

static int reg_idx(const char *path, const char *value, double t)
{
    static char key[6144];
    snprintf(key, sizeof(key), "%s\x01%s", path, value ? value : "");
    int i = sm_get(&g_regmap, key);
    if (i >= 0) return i;
    if (g_nregs >= MAX_KEYS) {
        i = sm_get(&g_regmap, "(other keys)\x01");
        if (i >= 0) return i;
        path = "(other keys)"; value = NULL;
        snprintf(key, sizeof(key), "%s\x01", path);
    }
    GROW(g_regs, g_nregs, g_capregs);
    RegRec *rr = &g_regs[g_nregs];
    memset(rr, 0, sizeof(*rr));
    sm_put(&g_regmap, key, g_nregs);
    rr->path = _strdup(path);
    rr->value = (value && *value) ? _strdup(value) : NULL;
    rr->first_t = t;
    return g_nregs++;
}

static void on_reg(PEVENT_RECORD r, Schema *s)
{
    static wchar_t rel[2048], base[2048], kname[2048], vname[1024];
    static char a[4096], b2[4096], path[4096], val[2048];
    Fld f[24];
    s->count++; g_matched++;
    int n = decode(r, s, f, 24);
    double t = ts_s(r->EventHeader.TimeStamp.QuadPart);
    uint32_t st = (uint32_t)FU(f, n, L"Status");
    uint64_t kobj = FU(f, n, L"KeyObject");
    uint64_t bobj = FU(f, n, L"BaseObject");
    FS(f, n, L"RelativeName", rel, 2048);
    FS(f, n, L"BaseName", base, 2048);
    FS(f, n, L"KeyName", kname, 2048);
    FS(f, n, L"ValueName", vname, 1024);
    path[0] = 0;
    if (rel[0]) {
        w2u(rel, a, sizeof(a));
        if (!_strnicmp(a, "\\REGISTRY", 9)) reg_map(a, path, sizeof(path));
        else {
            int bi = um_get(&g_kobj, bobj);
            if (bi >= 0) snprintf(path, sizeof(path), "%s\\%s", g_regs[bi].path, a);
            else if (base[0]) { w2u(base, b2, sizeof(b2)); reg_map(b2, path, sizeof(path)); size_t L = strlen(path); snprintf(path + L, sizeof(path) - L, "\\%s", a); }
            else snprintf(path, sizeof(path), "%s", a);
        }
    } else if (kname[0]) {
        w2u(kname, a, sizeof(a));
        if (!_strnicmp(a, "\\REGISTRY", 9)) reg_map(a, path, sizeof(path));
        else {
            int ki = um_get(&g_kobj, kobj);
            if (ki >= 0) snprintf(path, sizeof(path), "%s", g_regs[ki].path);
            else snprintf(path, sizeof(path), "%s", a);
        }
    } else {
        int ki = um_get(&g_kobj, kobj);
        snprintf(path, sizeof(path), "%s", ki >= 0 ? g_regs[ki].path : "(key opened before tracing started)");
    }
    char *x = strchr(path, '\x01'); if (x) *x = 0;
    int isopen = has(s->norm, "createkey") || has(s->norm, "openkey") || (!s->norm[0] && (s->id == 1 || s->id == 2));
    int iswrite = has(s->norm, "setvalue") || has(s->norm, "deletevalue") || has(s->norm, "deletekey") ||
                  has(s->norm, "createkey") || has(s->norm, "setinformation") || has(s->norm, "setsecurity");
    int ki = reg_idx(path, NULL, t);
    if (isopen && !is_fail(st) && kobj) um_set(&g_kobj, kobj, ki);
    int ri = ki;
    if (vname[0]) { w2u(vname, val, sizeof(val)); ri = reg_idx(g_regs[ki].path, val, t); }
    RegRec *rr = &g_regs[ri];
    rr->count++;
    if (iswrite) rr->writes++;
    OpStat *os = &g_regops[regop_idx(s->task)];
    os->count++;
    int bb = bucket(t);
    if (is_fail(st)) { rr->failures++; os->failures++; g_reg_fail++; g_tl[bb].reg_failures++; }
    if (is_notfound(st)) rr->notfound++;
    g_reg_ops++; g_tl[bb].reg_ops++;
}

static void fmt_ip(Fld *a, char *out, int cap)
{
    if (!a || !a->n) { snprintf(out, cap, "?"); return; }
    const BYTE *p = a->p;
    if (a->n == 4) { snprintf(out, cap, "%u.%u.%u.%u", p[0], p[1], p[2], p[3]); return; }
    if (a->n == 16) {
        unsigned g[8]; int bs = -1, bl = 0;
        for (int i = 0; i < 8; i++) g[i] = (p[2 * i] << 8) | p[2 * i + 1];
        for (int i = 0; i < 8;) {
            if (g[i]) { i++; continue; }
            int j = i; while (j < 8 && !g[j]) j++;
            if (j - i > bl && j - i > 1) { bs = i; bl = j - i; }
            i = j;
        }
        int o = 0;
        for (int i = 0; i < 8 && o < cap - 6; i++) {
            if (i == bs) { o += snprintf(out + o, cap - o, "::"); i += bl - 1; continue; }
            if (o && out[o - 1] != ':') out[o++] = ':';
            o += snprintf(out + o, cap - o, "%x", g[i]);
        }
        out[o] = 0;
        if (o == 0) snprintf(out, cap, "::");
        return;
    }
    snprintf(out, cap, "?");
}

static void on_net(PEVENT_RECORD r, Schema *s)
{
    Fld f[24];
    int n = decode(r, s, f, 24);
    uint32_t pid = FF(f, n, L"PID") ? (uint32_t)FU(f, n, L"PID") : r->EventHeader.ProcessId;
    if (!tracked(pid)) return;
    s->count++; g_matched++;
    double t = ts_s(r->EventHeader.TimeStamp.QuadPart);
    int b = bucket(t);
    uint64_t size = FU(f, n, L"size");
    int udp = (s->id == 42 || s->id == 43 || s->id == 58 || s->id == 59);
    char addr[64], key[128];
    fmt_ip(FF(f, n, L"daddr"), addr, sizeof(addr));
    unsigned port = (unsigned)FU(f, n, L"dport") & 0xFFFF;
    port = ((port & 0xFF) << 8) | (port >> 8);
    int v6 = strchr(addr, ':') != NULL;
    snprintf(key, sizeof(key), v6 ? "%s [%s]:%u" : "%s %s:%u", udp ? "UDP" : "TCP", addr, port);
    int i = sm_get(&g_netmap, key);
    if (i < 0) {
        if (g_nnet >= MAX_NET) return;
        GROW(g_net, g_nnet, g_capnet);
        NetRec *nr = &g_net[g_nnet];
        memset(nr, 0, sizeof(*nr));
        nr->key = sm_put(&g_netmap, key, g_nnet);
        strcpy(nr->proto, udp ? "UDP" : "TCP");
        strncpy(nr->addr, addr, sizeof(nr->addr) - 1);
        nr->port = (int)port; nr->first_t = t;
        i = g_nnet++;
    }
    NetRec *nr = &g_net[i];
    g_tl[b].net_events++;
    switch (s->kind) {
    case N_SEND: nr->sent += size; nr->sends++; g_net_sent += size; g_tl[b].ns += size; break;
    case N_RECV: nr->recv += size; nr->recvs++; g_net_recv += size; g_tl[b].nr += size; break;
    case N_CONNECT: nr->connects++; g_connects++; break;
    case N_ACCEPT: nr->accepts++; break;
    case N_DISCONNECT: nr->disconnects++; break;
    case N_RETRANS: nr->retrans++; break;
    }
}

static int add_proc(uint32_t pid, uint32_t ppid, const char *image, double t, int root)
{
    GROW(g_procs, g_nprocs, g_capprocs);
    ProcRec *p = &g_procs[g_nprocs];
    memset(p, 0, sizeof(*p));
    p->pid = pid; p->ppid = ppid; p->image = _strdup(image ? image : ""); p->start_s = t; p->root = root; p->end_s = -1;
    um_set(&g_pidmap, pid, g_nprocs);
    InterlockedIncrement(&g_alive);
    return g_nprocs++;
}

static void on_proc(PEVENT_RECORD r, Schema *s)
{
    if (s->kind == K_OTHER) return;
    Fld f[40];
    int n = decode(r, s, f, 40);
    uint32_t pid = (uint32_t)FU(f, n, L"ProcessID");
    double t = ts_s(r->EventHeader.TimeStamp.QuadPart);
    static wchar_t w[2048]; static char path[4096];
    if (s->kind == K_PSTART) {
        uint32_t ppid = (uint32_t)FU(f, n, L"ParentProcessID");
        if (g_no_children || !tracked(ppid)) return;
        int cur = um_get(&g_pidmap, pid);
        if (cur >= 0 && !g_procs[cur].exited) return;
        s->count++; g_matched++;
        FS(f, n, L"ImageName", w, 2048);
        dos_path(w, path, sizeof(path));
        add_proc(pid, ppid, path, t, 0);
        return;
    }
    int idx = um_get(&g_pidmap, pid);
    if (idx < 0 || pid == g_self) return;
    ProcRec *p = &g_procs[idx];
    s->count++; g_matched++;
    if (s->kind == K_PSTOP) {
        if (p->exited) return;
        p->exited = 1; p->end_s = t; p->has_stop = 1;
        p->exit_code = (uint32_t)FU(f, n, L"ExitCode");
        p->commit_peak = FU(f, n, L"CommitPeak");
        p->handles = FU(f, n, L"HandleCount");
        p->cycles = FU(f, n, L"CPUCycleCount");
        p->read_kb = FU(f, n, L"ReadTransferKiloBytes");
        p->write_kb = FU(f, n, L"WriteTransferKiloBytes");
        p->hard_faults = FU(f, n, L"HardFaultCount");
        InterlockedDecrement(&g_alive);
    } else if (s->kind == K_TSTART) {
        p->threads++; g_threads_started++; g_tl[bucket(t)].threads++;
    } else if (s->kind == K_TSTOP) {
        g_threads_ended++;
    } else if (s->kind == K_IMAGE) {
        FS(f, n, L"ImageName", w, 2048);
        if (!w[0]) return;
        dos_path(w, path, sizeof(path));
        int i = sm_get(&g_imgmap, path);
        if (i >= 0) { g_imgs[i].loads++; return; }
        if (g_nimgs >= MAX_IMAGES) return;
        GROW(g_imgs, g_nimgs, g_capimgs);
        g_imgs[g_nimgs].path = sm_put(&g_imgmap, path, g_nimgs);
        g_imgs[g_nimgs].pid = pid; g_imgs[g_nimgs].t = t; g_imgs[g_nimgs].loads = 1; g_imgs[g_nimgs].before = 0;
        g_nimgs++;
        g_tl[bucket(t)].images++;
    }
}

typedef LONG (NTAPI *NtQSI_t)(ULONG, PVOID, ULONG, PULONG);
typedef LONG (NTAPI *NtQK_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef struct { PVOID Object; ULONG_PTR Pid; ULONG_PTR Handle; ULONG Access; USHORT Bt; USHORT Type; ULONG Attr; ULONG Res; } HEntry;
typedef struct { ULONG_PTR Count; ULONG_PTR Res; HEntry H[1]; } HInfo;
typedef struct { uint64_t obj; int is_key; wchar_t *name; } HName;

typedef struct {
    HEntry **list; int n; volatile LONG idx;
    HName *out; volatile LONG nout;
    HANDLE *ph; uint32_t *pp; int nph;
    NtQK_t qk;
} SnapJob;

static HANDLE job_proc(SnapJob *j, uint32_t pid)
{
    for (int i = 0; i < j->nph; i++) if (j->pp[i] == pid) return j->ph[i];
    return NULL;
}

static DWORD WINAPI snap_worker(LPVOID a)
{
    SnapJob *j = (SnapJob *)a;
    BYTE *kb = (BYTE *)malloc(8192);
    while (j->idx < j->n) {
        HEntry *e = j->list[j->idx];
        HANDLE hp = job_proc(j, (uint32_t)e->Pid), d = NULL;
        if (hp && DuplicateHandle(hp, (HANDLE)e->Handle, GetCurrentProcess(), &d, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
            ULONG r = 0;
            wchar_t *nm = NULL; int key = 0;
            if (j->qk && j->qk(d, 3, kb, 8188, &r) == 0) {
                ULONG nl = *(ULONG *)kb;
                if (nl > 8184) nl = 8184;
                nm = (wchar_t *)calloc(nl / 2 + 1, sizeof(wchar_t));
                memcpy(nm, kb + 4, nl);
                key = 1;
            } else if (GetFileType(d) == FILE_TYPE_DISK) {
                wchar_t p[2048];
                DWORD k = GetFinalPathNameByHandleW(d, p, 2048, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
                if (k && k < 2048) {
                    const wchar_t *sp = p;
                    if (!wcsncmp(sp, L"\\\\?\\UNC\\", 8)) { sp += 6; p[6] = L'\\'; }
                    else if (!wcsncmp(sp, L"\\\\?\\", 4)) sp += 4;
                    nm = _wcsdup(sp);
                }
            }
            if (nm) {
                LONG o = j->nout;
                j->out[o].obj = (uint64_t)(ULONG_PTR)e->Object; j->out[o].is_key = key; j->out[o].name = nm;
                InterlockedIncrement(&j->nout);
            }
            CloseHandle(d);
        }
        InterlockedIncrement(&j->idx);
    }
    free(kb);
    return 0;
}

static int skip_access(ULONG acc)
{
    return acc == 0x0012019f || acc == 0x00120189 || acc == 0x0012008d || acc == 0x00100000 ||
           acc == 0x00160001 || acc == 0x001a019f;
}

static void enable_debug_priv(void)
{
    HANDLE tok; TOKEN_PRIVILEGES tp;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok)) return;
    if (LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &tp.Privileges[0].Luid)) {
        tp.PrivilegeCount = 1; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), NULL, NULL);
    }
    CloseHandle(tok);
}

static void snapshot_handles(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    NtQSI_t qsi = (NtQSI_t)GetProcAddress(nt, "NtQuerySystemInformation");
    if (!qsi) { g_snap_status = -1; return; }
    ULONG sz = 1 << 22; HInfo *hi = NULL; LONG st = -1;
    for (int t = 0; t < 10; t++) {
        hi = (HInfo *)realloc(hi, sz);
        ULONG ret = 0;
        st = qsi(64, hi, sz, &ret);
        if (st == (LONG)0xC0000004) { sz = (ret > sz ? ret : sz) + (1 << 21); continue; }
        break;
    }
    g_snap_status = st;
    if (st != 0) { free(hi); return; }
    SnapJob j; memset(&j, 0, sizeof(j));
    j.qk = (NtQK_t)GetProcAddress(nt, "NtQueryKey");
    j.list = (HEntry **)malloc(sizeof(HEntry *) * (hi->Count ? hi->Count : 1));
    j.ph = (HANDLE *)calloc(g_nprocs + 1, sizeof(HANDLE));
    j.pp = (uint32_t *)calloc(g_nprocs + 1, sizeof(uint32_t));
    for (int i = 0; i < g_nprocs; i++) {
        HANDLE h = OpenProcess(PROCESS_DUP_HANDLE, FALSE, g_procs[i].pid);
        if (h) { j.ph[j.nph] = h; j.pp[j.nph] = g_procs[i].pid; j.nph++; }
    }
    for (ULONG_PTR i = 0; i < hi->Count; i++) {
        HEntry *e = &hi->H[i];
        if (!e->Object || !tracked((uint32_t)e->Pid) || skip_access(e->Access)) continue;
        if (!job_proc(&j, (uint32_t)e->Pid)) continue;
        j.list[j.n++] = e;
    }
    j.out = (HName *)calloc(j.n + 1, sizeof(HName));
    DWORD t0 = GetTickCount();
    while (j.idx < j.n && GetTickCount() - t0 < 8000) {
        HANDLE th = CreateThread(NULL, 0, snap_worker, &j, 0, NULL);
        if (!th) break;
        LONG last = j.idx; DWORD lt = GetTickCount();
        for (;;) {
            if (WaitForSingleObject(th, 50) == WAIT_OBJECT_0) break;
            if (j.idx != last) { last = j.idx; lt = GetTickCount(); }
            else if (GetTickCount() - lt > 300) { TerminateThread(th, 1); InterlockedIncrement(&j.idx); break; }
        }
        CloseHandle(th);
    }
    static char a[4096], path[4096];
    for (LONG i = 0; i < j.nout; i++) {
        HName *h = &j.out[i];
        w2u(h->name, a, sizeof(a));
        if (h->is_key) {
            reg_map(a, path, sizeof(path));
            um_set(&g_kobj, h->obj, reg_idx(path, NULL, 0));
            g_pre_keys++;
        } else {
            um_set(&g_fomap, h->obj, file_idx(a, 0));
            g_pre_files++;
        }
        free(h->name);
    }
    for (int i = 0; i < j.nph; i++) CloseHandle(j.ph[i]);
    free(j.ph); free(j.pp); free(j.list); free(j.out); free(hi);
}

static void snapshot_modules(uint32_t pid)
{
    HANDLE snap = INVALID_HANDLE_VALUE;
    for (int t = 0; t < 5 && snap == INVALID_HANDLE_VALUE; t++) {
        snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if (snap == INVALID_HANDLE_VALUE && GetLastError() != ERROR_BAD_LENGTH) return;
    }
    if (snap == INVALID_HANDLE_VALUE) return;
    MODULEENTRY32W me; me.dwSize = sizeof(me);
    static char path[4096];
    if (Module32FirstW(snap, &me)) {
        do {
            w2u(me.szExePath, path, sizeof(path));
            if (sm_get(&g_imgmap, path) >= 0 || g_nimgs >= MAX_IMAGES) continue;
            GROW(g_imgs, g_nimgs, g_capimgs);
            g_imgs[g_nimgs].path = sm_put(&g_imgmap, path, g_nimgs);
            g_imgs[g_nimgs].pid = pid; g_imgs[g_nimgs].t = 0; g_imgs[g_nimgs].loads = 0; g_imgs[g_nimgs].before = 1;
            g_nimgs++; g_pre_mods++;
        } while (Module32NextW(snap, &me));
    }
    CloseHandle(snap);
}

static void WINAPI on_event(PEVENT_RECORD r)
{
    const GUID *g = &r->EventHeader.ProviderId;
    int prov = -1;
    for (int i = 0; i < P_COUNT; i++) if (IsEqualGUID(g, PROV_GUID[i])) { prov = i; break; }
    if (prov < 0) return;
    g_seen++;
    if (prov == P_REG && !tracked(r->EventHeader.ProcessId)) return;
    Schema *s = schema_of(r, prov);
    switch (prov) {
    case P_FILE: on_file(r, s); break;
    case P_REG: on_reg(r, s); break;
    case P_NET: on_net(r, s); break;
    case P_PROC: on_proc(r, s); break;
    }
}

static void js(FILE *o, const char *s)
{
    fputc('"', o);
    for (; s && *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { fputc('\\', o); fputc(c, o); }
        else if (c < 0x20) fprintf(o, "\\u%04x", c);
        else fputc(c, o);
    }
    fputc('"', o);
}

static int cmp_files(const void *a, const void *b)
{
    const FileRec *x = &g_files[*(const int *)a], *y = &g_files[*(const int *)b];
    if (x->total_ms != y->total_ms) return x->total_ms < y->total_ms ? 1 : -1;
    int ox = x->opens + x->reads + x->writes + x->other, oy = y->opens + y->reads + y->writes + y->other;
    return oy - ox;
}

static int cmp_regs(const void *a, const void *b)
{
    return g_regs[*(const int *)b].count - g_regs[*(const int *)a].count;
}

static int cmp_net(const void *a, const void *b)
{
    const NetRec *x = &g_net[*(const int *)a], *y = &g_net[*(const int *)b];
    uint64_t tx = x->sent + x->recv, ty = y->sent + y->recv;
    if (tx != ty) return tx < ty ? 1 : -1;
    return (y->connects + y->sends + y->recvs) - (x->connects + x->sends + x->recvs);
}

static int cmp_imgs(const void *a, const void *b)
{
    double d = g_imgs[*(const int *)a].t - g_imgs[*(const int *)b].t;
    return d < 0 ? -1 : d > 0 ? 1 : 0;
}

static int cmp_slow(const void *a, const void *b)
{
    double d = ((const SlowRec *)b)->ms - ((const SlowRec *)a)->ms;
    return d < 0 ? -1 : d > 0 ? 1 : 0;
}

static int *order(int n, int (*cmp)(const void *, const void *))
{
    int *ix = (int *)malloc((n ? n : 1) * sizeof(int));
    for (int i = 0; i < n; i++) ix[i] = i;
    qsort(ix, n, sizeof(int), cmp);
    return ix;
}

static const char *base_name(const char *p)
{
    const char *b = strrchr(p, '\\');
    return b ? b + 1 : p;
}

static int active_files(void)
{
    int c = 0;
    for (int i = 0; i < g_nfiles; i++) if (g_files[i].opens + g_files[i].reads + g_files[i].writes + g_files[i].other) c++;
    return c;
}

static int active_keys(void)
{
    int c = 0;
    for (int i = 0; i < g_nregs; i++) if (g_regs[i].count) c++;
    return c;
}

static int loaded_during(void)
{
    int c = 0;
    for (int i = 0; i < g_nimgs; i++) if (!g_imgs[i].before) c++;
    return c;
}

static void write_json(const wchar_t *outpath, const char *target, const char *mode, const char *cmdline,
                       const char *started, double dur, ULONG lost, ULONG rtlost, ULONG bufs)
{
    FILE *o = _wfopen(outpath, L"wb");
    if (!o) { fwprintf(stderr, L"cannot write %ls\n", outpath); return; }
    fprintf(o, "{\n\"tool\":\"ct-etw\",\"version\":1,\"mode\":"); js(o, mode);
    fprintf(o, ",\n\"target\":"); js(o, target);
    fprintf(o, ",\"cmdline\":"); js(o, cmdline);
    fprintf(o, ",\"started_utc\":"); js(o, started);
    fprintf(o, ",\"duration_s\":%.3f,\"follow_children\":%s,", dur, g_no_children ? "false" : "true");
    fprintf(o, "\n\"collection\":{\"events_seen\":%lld,\"events_matched\":%lld,\"events_lost\":%lu,"
               "\"realtime_buffers_lost\":%lu,\"buffers_written\":%lu,\"trace_status\":%lu,\"providers\":[",
            (long long)g_seen, (long long)g_matched, lost, rtlost, bufs, g_trace_status);
    for (int i = 0; i < P_COUNT; i++) {
        fprintf(o, "%s{\"name\":\"%s\",\"enabled\":%s,\"status\":%lu}", i ? "," : "", PROV_NAME[i],
                g_prov_status[i] == ERROR_SUCCESS ? "true" : "false", g_prov_status[i]);
    }
    fprintf(o, "],\"handle_snapshot_status\":%d,\"preopen_files_resolved\":%d,\"preopen_keys_resolved\":%d,\"modules_before_trace\":%d},\n", g_snap_status, g_pre_files, g_pre_keys, g_pre_mods);
    fprintf(o, "\"summary\":{\"file_ops\":%lld,\"file_ms\":%.3f,\"read_bytes\":%lld,\"write_bytes\":%lld,"
               "\"file_failures\":%lld,\"unique_files\":%d,\"file_ops_completed\":%lld,\"file_ops_unmatched\":%lld,"
               "\"registry_ops\":%lld,\"registry_failures\":%lld,\"unique_keys\":%d,"
               "\"net_sent\":%lld,\"net_recv\":%lld,\"connects\":%lld,\"endpoints\":%d,"
               "\"processes\":%d,\"threads_started\":%lld,\"threads_ended\":%lld,\"images_loaded\":%d},\n",
            (long long)g_file_ops, g_file_ms, (long long)g_read_b, (long long)g_write_b, (long long)g_file_fail,
            active_files(), (long long)g_completed, (long long)(g_unmatched + g_irpmap.live), (long long)g_reg_ops,
            (long long)g_reg_fail, active_keys(), (long long)g_net_sent, (long long)g_net_recv, (long long)g_connects,
            g_nnet, g_nprocs, (long long)g_threads_started, (long long)g_threads_ended, loaded_during());

    fprintf(o, "\"processes\":[");
    for (int i = 0; i < g_nprocs; i++) {
        ProcRec *p = &g_procs[i];
        fprintf(o, "%s\n{\"pid\":%u,\"ppid\":%u,\"image\":", i ? "," : "", p->pid, p->ppid); js(o, p->image);
        fprintf(o, ",\"name\":"); js(o, base_name(p->image));
        fprintf(o, ",\"root\":%s,\"start_s\":%.3f,\"end_s\":%.3f,\"exited\":%s,\"exit_code\":%u,\"threads_started\":%d",
                p->root ? "true" : "false", p->start_s, p->exited ? p->end_s : dur, p->exited ? "true" : "false",
                p->exit_code, p->threads);
        if (p->has_stop)
            fprintf(o, ",\"commit_peak\":%llu,\"handles\":%llu,\"cpu_cycles\":%llu,\"read_kb\":%llu,\"write_kb\":%llu,\"hard_faults\":%llu",
                    (unsigned long long)p->commit_peak, (unsigned long long)p->handles, (unsigned long long)p->cycles,
                    (unsigned long long)p->read_kb, (unsigned long long)p->write_kb, (unsigned long long)p->hard_faults);
        fprintf(o, "}");
    }
    fprintf(o, "],\n");

    fprintf(o, "\"file_ops\":[");
    int first = 1;
    for (int k = 0; k < F_COUNT; k++) {
        OpStat *s = &g_fops[k];
        if (!s->count) continue;
        fprintf(o, "%s\n{\"op\":\"%s\",\"count\":%lld,\"total_ms\":%.3f,\"max_ms\":%.3f,\"failures\":%lld}",
                first ? "" : ",", FK[k], (long long)s->count, s->total_ms, s->max_ms, (long long)s->failures);
        first = 0;
    }
    fprintf(o, "],\n");

    int *fx = order(g_nfiles, cmp_files);
    fprintf(o, "\"files\":[");
    first = 1;
    for (int i = 0, w = 0; i < g_nfiles && w < 1500; i++) {
        FileRec *f = &g_files[fx[i]];
        if (!(f->opens + f->reads + f->writes + f->other)) continue;
        w++;
        fprintf(o, "%s\n{\"path\":", first ? "" : ","); js(o, f->path); first = 0;
        fprintf(o, ",\"opens\":%d,\"reads\":%d,\"writes\":%d,\"other\":%d,\"bytes_read\":%llu,\"bytes_written\":%llu,"
                   "\"total_ms\":%.3f,\"max_ms\":%.3f,\"failures\":%d,\"not_found\":%d,\"first_s\":%.3f}",
                f->opens, f->reads, f->writes, f->other, (unsigned long long)f->rb, (unsigned long long)f->wb,
                f->total_ms, f->max_ms, f->failures, f->notfound, f->first_t);
    }
    fprintf(o, "],\n");
    free(fx);

    qsort(g_slow, g_nslow, sizeof(SlowRec), cmp_slow);
    fprintf(o, "\"slowest_file_ops\":[");
    for (int i = 0; i < g_nslow; i++) {
        SlowRec *s = &g_slow[i];
        fprintf(o, "%s\n{\"op\":\"%s\",\"path\":", i ? "," : "", FK[s->kind]); js(o, g_files[s->file].path);
        fprintf(o, ",\"ms\":%.3f,\"t\":%.3f,\"status\":\"0x%08X\",\"pid\":%u}", s->ms, s->t, s->status, s->pid);
    }
    fprintf(o, "],\n");

    fprintf(o, "\"registry_ops\":[");
    for (int i = 0; i < g_nregops; i++) {
        OpStat *s = &g_regops[i];
        fprintf(o, "%s\n{\"op\":", i ? "," : ""); js(o, s->name);
        fprintf(o, ",\"count\":%lld,\"failures\":%lld}", (long long)s->count, (long long)s->failures);
    }
    fprintf(o, "],\n");

    int *rx = order(g_nregs, cmp_regs);
    int rl = g_nregs < 1500 ? g_nregs : 1500;
    fprintf(o, "\"registry\":[");
    first = 1;
    for (int i = 0, w = 0; i < g_nregs && w < rl; i++) {
        RegRec *rr = &g_regs[rx[i]];
        if (!rr->count) continue;
        w++;
        fprintf(o, "%s\n{\"key\":", first ? "" : ","); js(o, rr->path); first = 0;
        if (rr->value) { fprintf(o, ",\"value\":"); js(o, rr->value); }
        fprintf(o, ",\"count\":%d,\"writes\":%d,\"failures\":%d,\"not_found\":%d,\"first_s\":%.3f}",
                rr->count, rr->writes, rr->failures, rr->notfound, rr->first_t);
    }
    fprintf(o, "],\n");
    free(rx);

    int *nx = order(g_nnet, cmp_net);
    fprintf(o, "\"network\":[");
    for (int i = 0; i < g_nnet; i++) {
        NetRec *nr = &g_net[nx[i]];
        fprintf(o, "%s\n{\"proto\":\"%s\",\"remote\":", i ? "," : "", nr->proto); js(o, nr->addr);
        fprintf(o, ",\"port\":%d,\"sent\":%llu,\"recv\":%llu,\"sends\":%d,\"recvs\":%d,\"connects\":%d,"
                   "\"accepts\":%d,\"disconnects\":%d,\"retransmits\":%d,\"first_s\":%.3f}",
                nr->port, (unsigned long long)nr->sent, (unsigned long long)nr->recv, nr->sends, nr->recvs,
                nr->connects, nr->accepts, nr->disconnects, nr->retrans, nr->first_t);
    }
    fprintf(o, "],\n");
    free(nx);

    int *ix = order(g_nimgs, cmp_imgs);
    fprintf(o, "\"images\":[");
    for (int i = 0; i < g_nimgs; i++) {
        ImgRec *im = &g_imgs[ix[i]];
        fprintf(o, "%s\n{\"path\":", i ? "," : ""); js(o, im->path);
        fprintf(o, ",\"pid\":%u,\"t\":%.3f,\"loads\":%d,\"before_trace\":%s}", im->pid, im->t, im->loads, im->before ? "true" : "false");
    }
    fprintf(o, "],\n");
    free(ix);

    int last = (int)dur;
    if (last > g_maxsec) last = g_maxsec;
    if (last >= MAX_SEC) last = MAX_SEC - 1;
    fprintf(o, "\"timeline\":[");
    for (int i = 0; i <= last; i++) {
        Bucket *b = &g_tl[i];
        fprintf(o, "%s\n{\"t\":%d,\"file_ops\":%d,\"read_bytes\":%llu,\"write_bytes\":%llu,\"file_ms\":%.3f,"
                   "\"file_failures\":%d,\"reg_ops\":%d,\"reg_failures\":%d,\"net_sent\":%llu,\"net_recv\":%llu,"
                   "\"net_events\":%d,\"threads\":%d,\"images\":%d}",
                i ? "," : "", i, b->file_ops, (unsigned long long)b->rb, (unsigned long long)b->wb, b->file_ms,
                b->file_failures, b->reg_ops, b->reg_failures, (unsigned long long)b->ns, (unsigned long long)b->nr,
                b->net_events, b->threads, b->images);
    }
    fprintf(o, "],\n");

    fprintf(o, "\"event_kinds\":[");
    first = 1;
    for (int i = 0; i < NSCH; i++) {
        Schema *s = &g_sch[i];
        if (!s->used || (!s->count && !g_debug)) continue;
        fprintf(o, "%s\n{\"provider\":\"%s\",\"id\":%u,\"version\":%u,\"task\":", first ? "" : ",",
                PROV_NAME[s->prov], s->id, s->ver);
        js(o, s->task);
        fprintf(o, ",\"count\":%lld", (long long)s->count);
        if (g_debug && s->tei) {
            fprintf(o, ",\"fields\":[");
            for (ULONG k = 0; k < s->tei->TopLevelPropertyCount; k++) {
                char nm[128];
                w2u((const wchar_t *)((const BYTE *)s->tei + s->tei->EventPropertyInfoArray[k].NameOffset), nm, sizeof(nm));
                fprintf(o, "%s", k ? "," : ""); js(o, nm);
            }
            fprintf(o, "]");
        }
        fprintf(o, "}");
        first = 0;
    }
    fprintf(o, "]\n}\n");
    fclose(o);
}

static int is_elevated(void)
{
    HANDLE tok; TOKEN_ELEVATION e; DWORD len = 0; int r = 0;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        if (GetTokenInformation(tok, TokenElevation, &e, sizeof(e), &len)) r = e.TokenIsElevated != 0;
        CloseHandle(tok);
    }
    return r;
}

static EVENT_TRACE_PROPERTIES *mkprops(const wchar_t *name)
{
    size_t sz = sizeof(EVENT_TRACE_PROPERTIES) + (wcslen(name) + 1) * sizeof(wchar_t) + 2048;
    EVENT_TRACE_PROPERTIES *p = (EVENT_TRACE_PROPERTIES *)calloc(1, sz);
    p->Wnode.BufferSize = (ULONG)sz;
    p->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    p->Wnode.ClientContext = 1;
    p->LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    p->BufferSize = 256;
    p->MinimumBuffers = 64;
    p->MaximumBuffers = 512;
    p->FlushTimer = 1;
    p->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    wcscpy((wchar_t *)((BYTE *)p + p->LoggerNameOffset), name);
    return p;
}

static int pid_alive(DWORD pid)
{
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return 0;
    DWORD code = 0; int alive = GetExitCodeProcess(h, &code) && code == STILL_ACTIVE;
    CloseHandle(h);
    return alive;
}

static void cleanup_stale(void)
{
    enum { MAXS = 64 };
    EVENT_TRACE_PROPERTIES *arr[MAXS];
    size_t sz = sizeof(EVENT_TRACE_PROPERTIES) + 2 * 1024 * sizeof(wchar_t);
    for (int i = 0; i < MAXS; i++) {
        arr[i] = (EVENT_TRACE_PROPERTIES *)calloc(1, sz);
        arr[i]->Wnode.BufferSize = (ULONG)sz;
        arr[i]->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        arr[i]->LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) + 1024 * sizeof(wchar_t);
    }
    ULONG cnt = 0;
    if (QueryAllTracesW(arr, MAXS, &cnt) == ERROR_SUCCESS) {
        for (ULONG i = 0; i < cnt; i++) {
            const wchar_t *nm = (const wchar_t *)((BYTE *)arr[i] + arr[i]->LoggerNameOffset);
            if (wcsncmp(nm, L"DiagnostIQ-ETW-", 15)) continue;
            DWORD pid = (DWORD)wcstoul(nm + 15, NULL, 10);
            if (pid == g_self || pid_alive(pid)) continue;
            EVENT_TRACE_PROPERTIES *p = mkprops(nm);
            ControlTraceW(0, nm, p, EVENT_TRACE_CONTROL_STOP);
            free(p);
        }
    }
    for (int i = 0; i < MAXS; i++) free(arr[i]);
}

static DWORD WINAPI worker(LPVOID a)
{
    (void)a;
    g_trace_status = ProcessTrace(&g_htrace, 1, NULL, NULL);
    return 0;
}

static BOOL WINAPI on_ctrl(DWORD t)
{
    (void)t;
    InterlockedExchange(&g_stop, 1);
    return TRUE;
}

static void proc_image(DWORD pid, char *out, int cap)
{
    wchar_t w[2048]; DWORD n = 2048;
    out[0] = 0;
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!h) return;
    if (QueryFullProcessImageNameW(h, 0, w, &n)) w2u(w, out, cap);
    CloseHandle(h);
}

static void fail(const char *code, const char *msg)
{
    if (g_json_status) {
        printf("{\"type\":\"error\",\"error\":\"%s\",\"message\":", code);
        js(stdout, msg);
        printf("}\n");
    } else fprintf(stderr, "ct-etw: %s\n", msg);
    fflush(stdout);
    exit(code[0] == 'n' && code[1] == 'e' ? 5 : 2);
}

static void usage(void)
{
    fprintf(stderr,
            "usage: ct-etw (--pid N[,N] | --name app.exe | --launch path [--args \"...\"])\n"
            "              [--seconds S] [--out file.json] [--stop-file path] [--json-status]\n"
            "              [--no-children] [--keep-running] [--debug]\n");
    exit(2);
}

static void human_bytes(uint64_t b, char *out, int cap)
{
    if (b >= 1024ull * 1024 * 1024) snprintf(out, cap, "%.1f GB", b / 1073741824.0);
    else if (b >= 1024ull * 1024) snprintf(out, cap, "%.1f MB", b / 1048576.0);
    else if (b >= 1024) snprintf(out, cap, "%.1f KB", b / 1024.0);
    else snprintf(out, cap, "%llu B", (unsigned long long)b);
}

int wmain(int argc, wchar_t **argv)
{
    const wchar_t *a_pid = NULL, *a_name = NULL, *a_launch = NULL, *a_args = NULL, *a_out = NULL, *a_stop = NULL;
    double seconds = 0;
    for (int i = 1; i < argc; i++) {
        const wchar_t *k = argv[i];
        const wchar_t *v = (i + 1 < argc) ? argv[i + 1] : NULL;
        if (!wcscmp(k, L"--pid") && v) { a_pid = v; i++; }
        else if (!wcscmp(k, L"--name") && v) { a_name = v; i++; }
        else if (!wcscmp(k, L"--launch") && v) { a_launch = v; i++; }
        else if (!wcscmp(k, L"--args") && v) { a_args = v; i++; }
        else if (!wcscmp(k, L"--seconds") && v) { seconds = _wtof(v); i++; }
        else if (!wcscmp(k, L"--out") && v) { a_out = v; i++; }
        else if (!wcscmp(k, L"--stop-file") && v) { a_stop = v; i++; }
        else if (!wcscmp(k, L"--json-status")) g_json_status = 1;
        else if (!wcscmp(k, L"--no-children")) g_no_children = 1;
        else if (!wcscmp(k, L"--keep-running")) g_keep_running = 1;
        else if (!wcscmp(k, L"--debug")) g_debug = 1;
        else usage();
    }
    if (!a_pid && !a_name && !a_launch) usage();
    if (seconds <= 0 || seconds > 3600) seconds = seconds > 3600 ? 3600 : 0;

    g_self = GetCurrentProcessId();
    QueryPerformanceFrequency(&g_qpf_li);
    g_qpf = (double)g_qpf_li.QuadPart;
    if (!is_elevated()) fail("needs_admin", "ETW kernel tracing needs an Administrator terminal. Right-click the terminal and choose 'Run as administrator'.");

    init_devices();
    init_sid();
    um_init(&g_pidmap, 1024); um_init(&g_fomap, 1 << 16); um_init(&g_irpmap, 1 << 16); um_init(&g_kobj, 1 << 14);
    sm_init(&g_filemap, 1 << 14); sm_init(&g_regmap, 1 << 14); sm_init(&g_regopmap, 64);
    sm_init(&g_netmap, 1024); sm_init(&g_imgmap, 2048);
    strcpy(g_dummy.task, "unknown");

    char target[512] = "", cmdline[4096] = "", mode[16] = "";
    PROCESS_INFORMATION pi; memset(&pi, 0, sizeof(pi));
    if (a_launch) {
        static wchar_t cl[8192];
        _snwprintf(cl, 8191, L"\"%ls\"%ls%ls", a_launch, a_args ? L" " : L"", a_args ? a_args : L"");
        cl[8191] = 0;
        STARTUPINFOW si; memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
        if (!CreateProcessW(NULL, cl, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NEW_CONSOLE, NULL, NULL, &si, &pi)) {
            char m[600], lp[512]; w2u(a_launch, lp, sizeof(lp));
            snprintf(m, sizeof(m), "could not launch %s (error %lu)", lp, GetLastError());
            fail("launch_failed", m);
        }
        char img[2048]; w2u(a_launch, img, sizeof(img));
        add_proc(pi.dwProcessId, g_self, img, 0, 1);
        w2u(cl, cmdline, sizeof(cmdline));
        snprintf(target, sizeof(target), "%s", base_name(img));
        strcpy(mode, "launch");
    } else if (a_pid) {
        const wchar_t *p = a_pid;
        while (*p) {
            DWORD pid = (DWORD)wcstoul(p, (wchar_t **)&p, 10);
            if (pid && pid != g_self && um_get(&g_pidmap, pid) < 0) {
                if (!pid_alive(pid)) { char m[128]; snprintf(m, sizeof(m), "process %lu is not running or cannot be opened", pid); fail("no_process", m); }
                char img[2048]; proc_image(pid, img, sizeof(img));
                add_proc(pid, 0, img, 0, 1);
                if (!target[0]) snprintf(target, sizeof(target), "%s", img[0] ? base_name(img) : "process");
            }
            while (*p && (*p < L'0' || *p > L'9')) p++;
        }
        strcpy(mode, "attach");
    } else {
        wchar_t want[MAX_PATH];
        _snwprintf(want, MAX_PATH - 1, L"%ls", a_name); want[MAX_PATH - 1] = 0;
        size_t L = wcslen(want);
        if (L < 4 || _wcsicmp(want + L - 4, L".exe")) wcsncat(want, L".exe", MAX_PATH - L - 1);
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        PROCESSENTRY32W pe; pe.dwSize = sizeof(pe);
        if (snap != INVALID_HANDLE_VALUE && Process32FirstW(snap, &pe)) {
            do {
                if (!_wcsicmp(pe.szExeFile, want) && pe.th32ProcessID != g_self) {
                    char img[2048]; proc_image(pe.th32ProcessID, img, sizeof(img));
                    if (!img[0]) w2u(pe.szExeFile, img, sizeof(img));
                    add_proc(pe.th32ProcessID, pe.th32ParentProcessID, img, 0, 1);
                }
            } while (Process32NextW(snap, &pe));
        }
        if (snap != INVALID_HANDLE_VALUE) CloseHandle(snap);
        w2u(want, target, sizeof(target));
        if (!g_nprocs) { char m[700]; snprintf(m, sizeof(m), "no running process named %s", target); fail("no_process", m); }
        strcpy(mode, "attach");
    }

    if (!g_no_children && !a_launch) {
        int changed = 1;
        while (changed) {
            changed = 0;
            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            PROCESSENTRY32W pe; pe.dwSize = sizeof(pe);
            if (snap != INVALID_HANDLE_VALUE && Process32FirstW(snap, &pe)) {
                do {
                    if (pe.th32ProcessID != g_self && um_get(&g_pidmap, pe.th32ProcessID) < 0 && tracked(pe.th32ParentProcessID)) {
                        char img[2048]; proc_image(pe.th32ProcessID, img, sizeof(img));
                        if (!img[0]) w2u(pe.szExeFile, img, sizeof(img));
                        add_proc(pe.th32ProcessID, pe.th32ParentProcessID, img, 0, 0);
                        changed = 1;
                    }
                } while (Process32NextW(snap, &pe));
            }
            if (snap != INVALID_HANDLE_VALUE) CloseHandle(snap);
        }
    }

    enable_debug_priv();
    um_init(&g_fkmap, 1 << 14);
    if (!a_launch) {
        snapshot_handles();
        for (int i = 0; i < g_nprocs; i++) snapshot_modules(g_procs[i].pid);
    }

    cleanup_stale();
    wchar_t sess[64];
    _snwprintf(sess, 63, L"DiagnostIQ-ETW-%lu", g_self); sess[63] = 0;
    EVENT_TRACE_PROPERTIES *props = mkprops(sess);
    ULONG st = StartTraceW(&g_hsess, sess, props);
    if (st == ERROR_ALREADY_EXISTS) {
        ControlTraceW(0, sess, props, EVENT_TRACE_CONTROL_STOP);
        free(props); props = mkprops(sess);
        st = StartTraceW(&g_hsess, sess, props);
    }
    if (st != ERROR_SUCCESS) {
        if (pi.hProcess) { TerminateProcess(pi.hProcess, 1); }
        char m[128]; snprintf(m, sizeof(m), "StartTrace failed (error %lu)", st); fail("etw_start_failed", m);
    }
    for (int i = 0; i < P_COUNT; i++)
        g_prov_status[i] = EnableTraceEx2(g_hsess, PROV_GUID[i], EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                                          TRACE_LEVEL_VERBOSE, PROV_KW[i], 0, 0, NULL);

    EVENT_TRACE_LOGFILEW lf; memset(&lf, 0, sizeof(lf));
    lf.LoggerName = sess;
    lf.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD | PROCESS_TRACE_MODE_RAW_TIMESTAMP;
    lf.EventRecordCallback = on_event;
    LARGE_INTEGER q; QueryPerformanceCounter(&q); g_t0 = q.QuadPart;
    g_htrace = OpenTraceW(&lf);
    if (g_htrace == INVALID_PROCESSTRACE_HANDLE) {
        ULONG e = GetLastError();
        ControlTraceW(g_hsess, NULL, props, EVENT_TRACE_CONTROL_STOP);
        if (pi.hProcess) TerminateProcess(pi.hProcess, 1);
        char m[128]; snprintf(m, sizeof(m), "OpenTrace failed (error %lu)", e); fail("etw_open_failed", m);
    }
    HANDLE th = CreateThread(NULL, 0, worker, NULL, 0, NULL);
    Sleep(500);
    QueryPerformanceCounter(&q); g_t0 = q.QuadPart;
    if (pi.hThread) { ResumeThread(pi.hThread); CloseHandle(pi.hThread); }

    SYSTEMTIME stime; GetSystemTime(&stime);
    char started[40];
    snprintf(started, sizeof(started), "%04u-%02u-%02uT%02u:%02u:%02uZ", stime.wYear, stime.wMonth, stime.wDay,
             stime.wHour, stime.wMinute, stime.wSecond);
    SetConsoleCtrlHandler(on_ctrl, TRUE);

    if (g_json_status) {
        printf("{\"type\":\"started\",\"mode\":\"%s\",\"target\":", mode); js(stdout, target);
        printf(",\"pids\":[");
        for (int i = 0; i < g_nprocs; i++) printf("%s%u", i ? "," : "", g_procs[i].pid);
        printf("],\"providers\":[");
        for (int i = 0; i < P_COUNT; i++) printf("%s{\"name\":\"%s\",\"status\":%lu}", i ? "," : "", PROV_NAME[i], g_prov_status[i]);
        printf("]}\n");
    } else {
        printf("ct-etw: tracing %s (%d process%s)%s. Press Ctrl+C to stop.\n", target, g_nprocs, g_nprocs == 1 ? "" : "es",
               seconds > 0 ? "" : ", stops when the app closes");
        if (!a_launch)
            printf("  found %d open files, %d open registry keys and %d loaded modules before tracing\n", g_pre_files, g_pre_keys, g_pre_mods);
        for (int i = 0; i < P_COUNT; i++)
            if (g_prov_status[i] != ERROR_SUCCESS) printf("  warning: %s provider not enabled (error %lu)\n", PROV_NAME[i], g_prov_status[i]);
    }
    fflush(stdout);

    DWORD tick = GetTickCount();
    double gone_at = -1;
    for (;;) {
        Sleep(200);
        QueryPerformanceCounter(&q);
        double el = (double)(q.QuadPart - g_t0) / g_qpf;
        int stop = g_stop;
        if (seconds > 0 && el >= seconds) stop = 1;
        if (el >= 3600) stop = 1;
        if (a_stop && GetFileAttributesW(a_stop) != INVALID_FILE_ATTRIBUTES) stop = 1;
        if (WaitForSingleObject(th, 0) == WAIT_OBJECT_0) stop = 1;
        if (!g_keep_running && seconds <= 0) {
            if (g_alive <= 0) { if (gone_at < 0) gone_at = el; else if (el - gone_at >= 1.0) stop = 1; }
            else gone_at = -1;
        }
        if (GetTickCount() - tick >= 1000 || stop) {
            tick = GetTickCount();
            if (g_json_status)
                printf("{\"type\":\"status\",\"t\":%.1f,\"events\":%lld,\"matched\":%lld,\"file_ops\":%lld,"
                       "\"reg_ops\":%lld,\"net_sent\":%lld,\"net_recv\":%lld,\"alive\":%ld}\n",
                       el, (long long)g_seen, (long long)g_matched, (long long)g_file_ops, (long long)g_reg_ops,
                       (long long)g_net_sent, (long long)g_net_recv, g_alive);
            else {
                char nb[32]; human_bytes((uint64_t)(g_net_sent + g_net_recv), nb, sizeof(nb));
                printf("\r  %6.1fs  file ops %-8lld registry %-8lld network %-10s processes %-3ld ",
                       el, (long long)g_file_ops, (long long)g_reg_ops, nb, g_alive);
            }
            fflush(stdout);
        }
        if (stop) break;
    }
    QueryPerformanceCounter(&q); g_tend = q.QuadPart;
    double dur = (double)(g_tend - g_t0) / g_qpf;

    ControlTraceW(g_hsess, NULL, props, EVENT_TRACE_CONTROL_STOP);
    WaitForSingleObject(th, 10000);
    CloseTrace(g_htrace);
    if (pi.hProcess) CloseHandle(pi.hProcess);

    wchar_t outpath[MAX_PATH * 2];
    if (a_out) { _snwprintf(outpath, MAX_PATH * 2 - 1, L"%ls", a_out); outpath[MAX_PATH * 2 - 1] = 0; }
    else {
        wchar_t exe[MAX_PATH]; GetModuleFileNameW(NULL, exe, MAX_PATH);
        wchar_t *sl = wcsrchr(exe, L'\\'); if (sl) *sl = 0;
        wchar_t dir[MAX_PATH * 2];
        _snwprintf(dir, MAX_PATH * 2 - 1, L"%ls\\..\\out", exe); dir[MAX_PATH * 2 - 1] = 0;
        CreateDirectoryW(dir, NULL);
        wchar_t tw[256]; MultiByteToWideChar(CP_UTF8, 0, target, -1, tw, 256);
        wchar_t *dot = wcsrchr(tw, L'.'); if (dot && !_wcsicmp(dot, L".exe")) *dot = 0;
        for (wchar_t *c = tw; *c; c++) if (!iswalnum(*c) && *c != L'-' && *c != L'_') *c = L'_';
        SYSTEMTIME lt; GetLocalTime(&lt);
        _snwprintf(outpath, MAX_PATH * 2 - 1, L"%ls\\etw_%ls_%04u%02u%02u_%02u%02u%02u.json", dir, tw,
                   lt.wYear, lt.wMonth, lt.wDay, lt.wHour, lt.wMinute, lt.wSecond);
        outpath[MAX_PATH * 2 - 1] = 0;
    }
    wchar_t full[MAX_PATH * 2];
    if (GetFullPathNameW(outpath, MAX_PATH * 2, full, NULL)) wcscpy(outpath, full);
    write_json(outpath, target, mode, cmdline, started, dur, props->EventsLost, props->RealTimeBuffersLost, props->BuffersWritten);

    char op[MAX_PATH * 4]; w2u(outpath, op, sizeof(op));
    if (g_json_status) {
        printf("{\"type\":\"done\",\"out\":"); js(stdout, op);
        printf(",\"duration_s\":%.2f,\"events_lost\":%lu}\n", dur, props->EventsLost);
    } else {
        char rb[32], wb[32], ns[32], nr[32];
        human_bytes((uint64_t)g_read_b, rb, sizeof(rb)); human_bytes((uint64_t)g_write_b, wb, sizeof(wb));
        human_bytes((uint64_t)g_net_sent, ns, sizeof(ns)); human_bytes((uint64_t)g_net_recv, nr, sizeof(nr));
        printf("\n\nct-etw: %.1fs traced, %d process%s\n", dur, g_nprocs, g_nprocs == 1 ? "" : "es");
        printf("  files     %lld ops on %d files, read %s, wrote %s, %.0f ms waiting\n",
               (long long)g_file_ops, active_files(), rb, wb, g_file_ms);
        printf("  registry  %lld ops on %d keys/values, %lld failed\n", (long long)g_reg_ops, active_keys(), (long long)g_reg_fail);
        printf("  network   sent %s, received %s, %d endpoints\n", ns, nr, g_nnet);
        printf("  loaded    %d DLLs during the trace (%d already loaded), %lld threads started\n", loaded_during(), g_pre_mods, (long long)g_threads_started);
        if (props->EventsLost || props->RealTimeBuffersLost)
            printf("  warning   %lu events lost (%lu buffers) - numbers may be undercounted\n", props->EventsLost, props->RealTimeBuffersLost);
        printf("  saved     %s\n", op);
    }
    fflush(stdout);
    free(props);
    return 0;
}
