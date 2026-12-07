#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <wchar.h>
#include "detours.h"

#pragma comment(lib, "detours.lib")

#define ARG_SLOTS 256
#define ARG_LEN 200
#define TIMELINE_S 3600
#define MAX_RUN_S 3600

enum Category { CAT_FILE, CAT_REGISTRY, CAT_MEMORY, CAT_MODULE, CAT_THREAD, CAT_WAIT, CAT_NETWORK, CAT_UI };
static const char *CAT_NAMES[] = { "file", "registry", "memory", "module", "thread", "wait", "network", "ui" };

typedef struct {
    WCHAR key[ARG_LEN];
    LONGLONG count;
    LONGLONG ticks;
} ArgEntry;

typedef struct {
    const char *name;
    const char *modules[3];
    int category;
    int track_args;
    PVOID *real;
    PVOID hook;
    int attached;
    const char *module_used;
    volatile LONGLONG count;
    volatile LONGLONG ticks;
    volatile LONGLONG max_ticks;
    volatile LONGLONG bytes;
    volatile LONGLONG failures;
    SRWLOCK lock;
    WCHAR slowest_arg[ARG_LEN];
    ArgEntry *args;
    LONGLONG args_overflow;
} ApiStat;

enum {
    H_CreateFileW, H_ReadFile, H_WriteFile, H_GetFileAttributesW, H_FindFirstFileExW, H_DeleteFileW,
    H_RegOpenKeyExW, H_RegQueryValueExW, H_RegSetValueExW,
    H_RtlAllocateHeap, H_RtlFreeHeap, H_VirtualAlloc,
    H_LoadLibraryExW, H_CreateThread, H_CreateProcessW,
    H_SleepEx, H_WaitForSingleObjectEx, H_WaitForMultipleObjectsEx, H_MsgWaitForMultipleObjectsEx,
    H_connect, H_send, H_recv, H_GetAddrInfoW,
    H_GetMessageW, H_SendMessageW,
    H_COUNT
};

static __declspec(thread) int t_depth;
static volatile LONG g_active;
static LARGE_INTEGER g_freq;
static LONGLONG g_start;
static volatile LONGLONG g_tl_calls[TIMELINE_S];
static volatile LONGLONG g_tl_ticks[TIMELINE_S];
static volatile LONGLONG g_tl_wait[TIMELINE_S];
static WCHAR g_dir[MAX_PATH];
static WCHAR g_stop_path[MAX_PATH];
static WCHAR g_out_path[MAX_PATH];
static WCHAR g_tmp_path[MAX_PATH];
static WCHAR g_status_path[MAX_PATH];
static HINSTANCE g_inst;
static int g_hooked;
static char g_process[MAX_PATH];
static SYSTEMTIME g_started;
static HANDLE g_out;

static ArgEntry g_args_createfile[ARG_SLOTS];
static ArgEntry g_args_regopen[ARG_SLOTS];
static ArgEntry g_args_regquery[ARG_SLOTS];
static ArgEntry g_args_loadlib[ARG_SLOTS];
static ArgEntry g_args_connect[ARG_SLOTS];
static ArgEntry g_args_dns[ARG_SLOTS];

typedef HANDLE (WINAPI *CreateFileW_t)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef BOOL (WINAPI *ReadFile_t)(HANDLE, LPVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef BOOL (WINAPI *WriteFile_t)(HANDLE, LPCVOID, DWORD, LPDWORD, LPOVERLAPPED);
typedef DWORD (WINAPI *GetFileAttributesW_t)(LPCWSTR);
typedef HANDLE (WINAPI *FindFirstFileExW_t)(LPCWSTR, FINDEX_INFO_LEVELS, LPVOID, FINDEX_SEARCH_OPS, LPVOID, DWORD);
typedef BOOL (WINAPI *DeleteFileW_t)(LPCWSTR);
typedef LSTATUS (WINAPI *RegOpenKeyExW_t)(HKEY, LPCWSTR, DWORD, REGSAM, PHKEY);
typedef LSTATUS (WINAPI *RegQueryValueExW_t)(HKEY, LPCWSTR, LPDWORD, LPDWORD, LPBYTE, LPDWORD);
typedef LSTATUS (WINAPI *RegSetValueExW_t)(HKEY, LPCWSTR, DWORD, DWORD, const BYTE *, DWORD);
typedef PVOID (NTAPI *RtlAllocateHeap_t)(PVOID, ULONG, SIZE_T);
typedef BOOLEAN (NTAPI *RtlFreeHeap_t)(PVOID, ULONG, PVOID);
typedef LPVOID (WINAPI *VirtualAlloc_t)(LPVOID, SIZE_T, DWORD, DWORD);
typedef HMODULE (WINAPI *LoadLibraryExW_t)(LPCWSTR, HANDLE, DWORD);
typedef HANDLE (WINAPI *CreateThread_t)(LPSECURITY_ATTRIBUTES, SIZE_T, LPTHREAD_START_ROUTINE, LPVOID, DWORD, LPDWORD);
typedef BOOL (WINAPI *CreateProcessW_t)(LPCWSTR, LPWSTR, LPSECURITY_ATTRIBUTES, LPSECURITY_ATTRIBUTES, BOOL, DWORD, LPVOID, LPCWSTR, LPSTARTUPINFOW, LPPROCESS_INFORMATION);
typedef DWORD (WINAPI *SleepEx_t)(DWORD, BOOL);
typedef DWORD (WINAPI *WaitForSingleObjectEx_t)(HANDLE, DWORD, BOOL);
typedef DWORD (WINAPI *WaitForMultipleObjectsEx_t)(DWORD, const HANDLE *, BOOL, DWORD, BOOL);
typedef DWORD (WINAPI *MsgWaitForMultipleObjectsEx_t)(DWORD, const HANDLE *, DWORD, DWORD, DWORD);
typedef int (WSAAPI *connect_t)(SOCKET, const struct sockaddr *, int);
typedef int (WSAAPI *send_t)(SOCKET, const char *, int, int);
typedef int (WSAAPI *recv_t)(SOCKET, char *, int, int);
typedef INT (WSAAPI *GetAddrInfoW_t)(PCWSTR, PCWSTR, const ADDRINFOW *, PADDRINFOW *);
typedef BOOL (WINAPI *GetMessageW_t)(LPMSG, HWND, UINT, UINT);
typedef LRESULT (WINAPI *SendMessageW_t)(HWND, UINT, WPARAM, LPARAM);

static CreateFileW_t Real_CreateFileW;
static ReadFile_t Real_ReadFile;
static WriteFile_t Real_WriteFile;
static GetFileAttributesW_t Real_GetFileAttributesW;
static FindFirstFileExW_t Real_FindFirstFileExW;
static DeleteFileW_t Real_DeleteFileW;
static RegOpenKeyExW_t Real_RegOpenKeyExW;
static RegQueryValueExW_t Real_RegQueryValueExW;
static RegSetValueExW_t Real_RegSetValueExW;
static RtlAllocateHeap_t Real_RtlAllocateHeap;
static RtlFreeHeap_t Real_RtlFreeHeap;
static VirtualAlloc_t Real_VirtualAlloc;
static LoadLibraryExW_t Real_LoadLibraryExW;
static CreateThread_t Real_CreateThread;
static CreateProcessW_t Real_CreateProcessW;
static SleepEx_t Real_SleepEx;
static WaitForSingleObjectEx_t Real_WaitForSingleObjectEx;
static WaitForMultipleObjectsEx_t Real_WaitForMultipleObjectsEx;
static MsgWaitForMultipleObjectsEx_t Real_MsgWaitForMultipleObjectsEx;
static connect_t Real_connect;
static send_t Real_send;
static recv_t Real_recv;
static GetAddrInfoW_t Real_GetAddrInfoW;
static GetMessageW_t Real_GetMessageW;
static SendMessageW_t Real_SendMessageW;

static ApiStat g_api[H_COUNT];

static int begin_call(LONGLONG *t0)
{
    LARGE_INTEGER now;
    if (!g_active || t_depth) return 0;
    t_depth = 1;
    QueryPerformanceCounter(&now);
    *t0 = now.QuadPart;
    return 1;
}

static void max_update(volatile LONGLONG *target, LONGLONG value)
{
    LONGLONG cur = *target;
    while (value > cur) {
        LONGLONG prev = InterlockedCompareExchange64(target, value, cur);
        if (prev == cur) break;
        cur = prev;
    }
}

static DWORD hash_key(const WCHAR *s)
{
    DWORD h = 2166136261u;
    for (; *s; s++) h = (h ^ (DWORD)towlower(*s)) * 16777619u;
    return h;
}

static void record_arg(ApiStat *a, const WCHAR *arg, LONGLONG dt)
{
    DWORD h, i;
    if (!a->args || !arg || !arg[0]) return;
    h = hash_key(arg) % ARG_SLOTS;
    AcquireSRWLockExclusive(&a->lock);
    for (i = 0; i < ARG_SLOTS; i++) {
        ArgEntry *e = &a->args[(h + i) % ARG_SLOTS];
        if (e->key[0] == 0) {
            wcsncpy_s(e->key, ARG_LEN, arg, _TRUNCATE);
            e->count = 1;
            e->ticks = dt;
            break;
        }
        if (_wcsicmp(e->key, arg) == 0) {
            e->count++;
            e->ticks += dt;
            break;
        }
    }
    if (i == ARG_SLOTS) a->args_overflow++;
    ReleaseSRWLockExclusive(&a->lock);
}

static void end_call(int id, LONGLONG t0, LONGLONG bytes, const WCHAR *arg, int failed)
{
    LARGE_INTEGER now;
    DWORD err = GetLastError();
    ApiStat *a = &g_api[id];
    LONGLONG dt, sec;

    QueryPerformanceCounter(&now);
    dt = now.QuadPart - t0;
    InterlockedIncrement64(&a->count);
    InterlockedAdd64(&a->ticks, dt);
    if (bytes > 0) InterlockedAdd64(&a->bytes, bytes);
    if (failed) InterlockedIncrement64(&a->failures);
    if (dt > a->max_ticks) {
        max_update(&a->max_ticks, dt);
        if (arg && a->max_ticks == dt) {
            AcquireSRWLockExclusive(&a->lock);
            wcsncpy_s(a->slowest_arg, ARG_LEN, arg, _TRUNCATE);
            ReleaseSRWLockExclusive(&a->lock);
        }
    }
    record_arg(a, arg, dt);

    sec = (t0 - g_start) / g_freq.QuadPart;
    if (sec >= 0 && sec < TIMELINE_S) {
        if (a->category == CAT_WAIT) {
            InterlockedAdd64(&g_tl_wait[sec], dt);
        } else {
            InterlockedIncrement64(&g_tl_calls[sec]);
            InterlockedAdd64(&g_tl_ticks[sec], dt);
        }
    }
    t_depth = 0;
    SetLastError(err);
}

#define CALL_BEGIN LONGLONG t0_ = 0; int on_ = begin_call(&t0_)
#define CALL_END(id, bytes, arg, failed) if (on_) end_call(id, t0_, (LONGLONG)(bytes), arg, failed)

static HANDLE WINAPI Hook_CreateFileW(LPCWSTR n, DWORD a, DWORD s, LPSECURITY_ATTRIBUTES sa, DWORD c, DWORD f, HANDLE t)
{
    CALL_BEGIN;
    HANDLE r = Real_CreateFileW(n, a, s, sa, c, f, t);
    CALL_END(H_CreateFileW, 0, n, r == INVALID_HANDLE_VALUE);
    return r;
}

static BOOL WINAPI Hook_ReadFile(HANDLE h, LPVOID b, DWORD n, LPDWORD rd, LPOVERLAPPED o)
{
    CALL_BEGIN;
    BOOL r = Real_ReadFile(h, b, n, rd, o);
    CALL_END(H_ReadFile, (r && rd) ? *rd : 0, NULL, !r);
    return r;
}

static BOOL WINAPI Hook_WriteFile(HANDLE h, LPCVOID b, DWORD n, LPDWORD wr, LPOVERLAPPED o)
{
    CALL_BEGIN;
    BOOL r = Real_WriteFile(h, b, n, wr, o);
    CALL_END(H_WriteFile, (r && wr) ? *wr : 0, NULL, !r);
    return r;
}

static DWORD WINAPI Hook_GetFileAttributesW(LPCWSTR n)
{
    CALL_BEGIN;
    DWORD r = Real_GetFileAttributesW(n);
    CALL_END(H_GetFileAttributesW, 0, NULL, r == INVALID_FILE_ATTRIBUTES);
    return r;
}

static HANDLE WINAPI Hook_FindFirstFileExW(LPCWSTR n, FINDEX_INFO_LEVELS l, LPVOID d, FINDEX_SEARCH_OPS o, LPVOID f, DWORD fl)
{
    CALL_BEGIN;
    HANDLE r = Real_FindFirstFileExW(n, l, d, o, f, fl);
    CALL_END(H_FindFirstFileExW, 0, NULL, r == INVALID_HANDLE_VALUE);
    return r;
}

static BOOL WINAPI Hook_DeleteFileW(LPCWSTR n)
{
    CALL_BEGIN;
    BOOL r = Real_DeleteFileW(n);
    CALL_END(H_DeleteFileW, 0, NULL, !r);
    return r;
}

static LSTATUS WINAPI Hook_RegOpenKeyExW(HKEY k, LPCWSTR sub, DWORD o, REGSAM sam, PHKEY out)
{
    CALL_BEGIN;
    LSTATUS r = Real_RegOpenKeyExW(k, sub, o, sam, out);
    CALL_END(H_RegOpenKeyExW, 0, sub, r != ERROR_SUCCESS);
    return r;
}

static LSTATUS WINAPI Hook_RegQueryValueExW(HKEY k, LPCWSTR v, LPDWORD res, LPDWORD type, LPBYTE data, LPDWORD cb)
{
    CALL_BEGIN;
    LSTATUS r = Real_RegQueryValueExW(k, v, res, type, data, cb);
    CALL_END(H_RegQueryValueExW, 0, (v && v[0]) ? v : L"(default)", r != ERROR_SUCCESS);
    return r;
}

static LSTATUS WINAPI Hook_RegSetValueExW(HKEY k, LPCWSTR v, DWORD res, DWORD type, const BYTE *data, DWORD cb)
{
    CALL_BEGIN;
    LSTATUS r = Real_RegSetValueExW(k, v, res, type, data, cb);
    CALL_END(H_RegSetValueExW, cb, NULL, r != ERROR_SUCCESS);
    return r;
}

static PVOID NTAPI Hook_RtlAllocateHeap(PVOID heap, ULONG flags, SIZE_T size)
{
    CALL_BEGIN;
    PVOID r = Real_RtlAllocateHeap(heap, flags, size);
    CALL_END(H_RtlAllocateHeap, r ? size : 0, NULL, r == NULL);
    return r;
}

static BOOLEAN NTAPI Hook_RtlFreeHeap(PVOID heap, ULONG flags, PVOID p)
{
    CALL_BEGIN;
    BOOLEAN r = Real_RtlFreeHeap(heap, flags, p);
    CALL_END(H_RtlFreeHeap, 0, NULL, !r);
    return r;
}

static LPVOID WINAPI Hook_VirtualAlloc(LPVOID addr, SIZE_T size, DWORD type, DWORD prot)
{
    CALL_BEGIN;
    LPVOID r = Real_VirtualAlloc(addr, size, type, prot);
    CALL_END(H_VirtualAlloc, r ? size : 0, NULL, r == NULL);
    return r;
}

static HMODULE WINAPI Hook_LoadLibraryExW(LPCWSTR n, HANDLE f, DWORD fl)
{
    CALL_BEGIN;
    HMODULE r = Real_LoadLibraryExW(n, f, fl);
    CALL_END(H_LoadLibraryExW, 0, n, r == NULL);
    return r;
}

static HANDLE WINAPI Hook_CreateThread(LPSECURITY_ATTRIBUTES sa, SIZE_T st, LPTHREAD_START_ROUTINE fn, LPVOID p, DWORD fl, LPDWORD id)
{
    CALL_BEGIN;
    HANDLE r = Real_CreateThread(sa, st, fn, p, fl, id);
    CALL_END(H_CreateThread, 0, NULL, r == NULL);
    return r;
}

static BOOL WINAPI Hook_CreateProcessW(LPCWSTR app, LPWSTR cmd, LPSECURITY_ATTRIBUTES pa, LPSECURITY_ATTRIBUTES ta, BOOL inh,
                                       DWORD fl, LPVOID env, LPCWSTR dir, LPSTARTUPINFOW si, LPPROCESS_INFORMATION pi)
{
    CALL_BEGIN;
    BOOL r = Real_CreateProcessW(app, cmd, pa, ta, inh, fl, env, dir, si, pi);
    CALL_END(H_CreateProcessW, 0, app ? app : cmd, !r);
    return r;
}

static DWORD WINAPI Hook_SleepEx(DWORD ms, BOOL alertable)
{
    CALL_BEGIN;
    DWORD r = Real_SleepEx(ms, alertable);
    CALL_END(H_SleepEx, 0, NULL, 0);
    return r;
}

static DWORD WINAPI Hook_WaitForSingleObjectEx(HANDLE h, DWORD ms, BOOL alertable)
{
    CALL_BEGIN;
    DWORD r = Real_WaitForSingleObjectEx(h, ms, alertable);
    CALL_END(H_WaitForSingleObjectEx, 0, NULL, r == WAIT_FAILED);
    return r;
}

static DWORD WINAPI Hook_WaitForMultipleObjectsEx(DWORD n, const HANDLE *h, BOOL all, DWORD ms, BOOL alertable)
{
    CALL_BEGIN;
    DWORD r = Real_WaitForMultipleObjectsEx(n, h, all, ms, alertable);
    CALL_END(H_WaitForMultipleObjectsEx, 0, NULL, r == WAIT_FAILED);
    return r;
}

static DWORD WINAPI Hook_MsgWaitForMultipleObjectsEx(DWORD n, const HANDLE *h, DWORD ms, DWORD mask, DWORD fl)
{
    CALL_BEGIN;
    DWORD r = Real_MsgWaitForMultipleObjectsEx(n, h, ms, mask, fl);
    CALL_END(H_MsgWaitForMultipleObjectsEx, 0, NULL, r == WAIT_FAILED);
    return r;
}

static unsigned port_of(USHORT net)
{
    return (unsigned)(((net & 0xFF) << 8) | (net >> 8));
}

static void addr_to_text(const struct sockaddr *sa, WCHAR *out, size_t len)
{
    out[0] = 0;
    if (!sa) return;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *v4 = (const struct sockaddr_in *)sa;
        const unsigned char *b = (const unsigned char *)&v4->sin_addr;
        swprintf_s(out, len, L"%u.%u.%u.%u:%u", b[0], b[1], b[2], b[3], port_of(v4->sin_port));
    } else if (sa->sa_family == AF_INET6) {
        const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)sa;
        swprintf_s(out, len, L"[ipv6]:%u", port_of(v6->sin6_port));
    }
}

static int WSAAPI Hook_connect(SOCKET s, const struct sockaddr *name, int namelen)
{
    WCHAR text[64];
    CALL_BEGIN;
    int r = Real_connect(s, name, namelen);
    if (on_) addr_to_text(name, text, 64);
    CALL_END(H_connect, 0, on_ ? text : NULL, r == SOCKET_ERROR);
    return r;
}

static int WSAAPI Hook_send(SOCKET s, const char *buf, int len, int fl)
{
    CALL_BEGIN;
    int r = Real_send(s, buf, len, fl);
    CALL_END(H_send, r > 0 ? r : 0, NULL, r == SOCKET_ERROR);
    return r;
}

static int WSAAPI Hook_recv(SOCKET s, char *buf, int len, int fl)
{
    CALL_BEGIN;
    int r = Real_recv(s, buf, len, fl);
    CALL_END(H_recv, r > 0 ? r : 0, NULL, r == SOCKET_ERROR);
    return r;
}

static INT WSAAPI Hook_GetAddrInfoW(PCWSTR node, PCWSTR svc, const ADDRINFOW *hints, PADDRINFOW *res)
{
    CALL_BEGIN;
    INT r = Real_GetAddrInfoW(node, svc, hints, res);
    CALL_END(H_GetAddrInfoW, 0, node, r != 0);
    return r;
}

static BOOL WINAPI Hook_GetMessageW(LPMSG m, HWND h, UINT lo, UINT hi)
{
    CALL_BEGIN;
    BOOL r = Real_GetMessageW(m, h, lo, hi);
    CALL_END(H_GetMessageW, 0, NULL, r == -1);
    return r;
}

static LRESULT WINAPI Hook_SendMessageW(HWND h, UINT msg, WPARAM w, LPARAM l)
{
    CALL_BEGIN;
    LRESULT r = Real_SendMessageW(h, msg, w, l);
    CALL_END(H_SendMessageW, 0, NULL, 0);
    return r;
}

#define DEF(id, nm, m1, m2, cat, trk, tbl) \
    g_api[id].name = #nm; g_api[id].modules[0] = m1; g_api[id].modules[1] = m2; g_api[id].category = cat; \
    g_api[id].track_args = trk; g_api[id].real = (PVOID *)&Real_##nm; g_api[id].hook = (PVOID)Hook_##nm; g_api[id].args = tbl; \
    InitializeSRWLock(&g_api[id].lock)

static void define_apis(void)
{
    DEF(H_CreateFileW, CreateFileW, "kernelbase.dll", "kernel32.dll", CAT_FILE, 1, g_args_createfile);
    DEF(H_ReadFile, ReadFile, "kernelbase.dll", "kernel32.dll", CAT_FILE, 0, NULL);
    DEF(H_WriteFile, WriteFile, "kernelbase.dll", "kernel32.dll", CAT_FILE, 0, NULL);
    DEF(H_GetFileAttributesW, GetFileAttributesW, "kernelbase.dll", "kernel32.dll", CAT_FILE, 0, NULL);
    DEF(H_FindFirstFileExW, FindFirstFileExW, "kernelbase.dll", "kernel32.dll", CAT_FILE, 0, NULL);
    DEF(H_DeleteFileW, DeleteFileW, "kernelbase.dll", "kernel32.dll", CAT_FILE, 0, NULL);
    DEF(H_RegOpenKeyExW, RegOpenKeyExW, "kernelbase.dll", "advapi32.dll", CAT_REGISTRY, 1, g_args_regopen);
    DEF(H_RegQueryValueExW, RegQueryValueExW, "kernelbase.dll", "advapi32.dll", CAT_REGISTRY, 1, g_args_regquery);
    DEF(H_RegSetValueExW, RegSetValueExW, "kernelbase.dll", "advapi32.dll", CAT_REGISTRY, 0, NULL);
    DEF(H_RtlAllocateHeap, RtlAllocateHeap, "ntdll.dll", NULL, CAT_MEMORY, 0, NULL);
    DEF(H_RtlFreeHeap, RtlFreeHeap, "ntdll.dll", NULL, CAT_MEMORY, 0, NULL);
    DEF(H_VirtualAlloc, VirtualAlloc, "kernelbase.dll", "kernel32.dll", CAT_MEMORY, 0, NULL);
    DEF(H_LoadLibraryExW, LoadLibraryExW, "kernelbase.dll", "kernel32.dll", CAT_MODULE, 1, g_args_loadlib);
    DEF(H_CreateThread, CreateThread, "kernelbase.dll", "kernel32.dll", CAT_THREAD, 0, NULL);
    DEF(H_CreateProcessW, CreateProcessW, "kernelbase.dll", "kernel32.dll", CAT_THREAD, 0, NULL);
    DEF(H_SleepEx, SleepEx, "kernelbase.dll", "kernel32.dll", CAT_WAIT, 0, NULL);
    DEF(H_WaitForSingleObjectEx, WaitForSingleObjectEx, "kernelbase.dll", "kernel32.dll", CAT_WAIT, 0, NULL);
    DEF(H_WaitForMultipleObjectsEx, WaitForMultipleObjectsEx, "kernelbase.dll", "kernel32.dll", CAT_WAIT, 0, NULL);
    DEF(H_MsgWaitForMultipleObjectsEx, MsgWaitForMultipleObjectsEx, "user32.dll", NULL, CAT_WAIT, 0, NULL);
    DEF(H_connect, connect, "ws2_32.dll", NULL, CAT_NETWORK, 1, g_args_connect);
    DEF(H_send, send, "ws2_32.dll", NULL, CAT_NETWORK, 0, NULL);
    DEF(H_recv, recv, "ws2_32.dll", NULL, CAT_NETWORK, 0, NULL);
    DEF(H_GetAddrInfoW, GetAddrInfoW, "ws2_32.dll", NULL, CAT_NETWORK, 1, g_args_dns);
    DEF(H_GetMessageW, GetMessageW, "user32.dll", NULL, CAT_WAIT, 0, NULL);
    DEF(H_SendMessageW, SendMessageW, "user32.dll", NULL, CAT_UI, 0, NULL);
}

static int attach_hooks(void)
{
    int i, n = 0;
    for (i = 0; i < H_COUNT; i++) {
        int m;
        for (m = 0; m < 2 && g_api[i].modules[m]; m++) {
            HMODULE mod = GetModuleHandleA(g_api[i].modules[m]);
            FARPROC fn = mod ? GetProcAddress(mod, g_api[i].name) : NULL;
            if (fn) {
                *g_api[i].real = (PVOID)fn;
                g_api[i].module_used = g_api[i].modules[m];
                break;
            }
        }
    }
    DetourTransactionBegin();
    DetourUpdateThread(GetCurrentThread());
    for (i = 0; i < H_COUNT; i++) {
        if (*g_api[i].real && DetourAttach(g_api[i].real, g_api[i].hook) == NO_ERROR) {
            g_api[i].attached = 1;
            n++;
        }
    }
    if (DetourTransactionCommit() != NO_ERROR) return -1;
    return n;
}

static void out_write(const char *fmt, ...)
{
    char buf[4096];
    DWORD wrote;
    int len;
    va_list ap;
    va_start(ap, fmt);
    len = vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    if (len < 0) return;
    if (len >= (int)sizeof buf) len = (int)sizeof buf - 1;
    WriteFile(g_out, buf, (DWORD)len, &wrote, NULL);
}

static void json_wstr(const WCHAR *w)
{
    char utf8[ARG_LEN * 4];
    char esc[ARG_LEN * 8];
    int i, j = 0;
    if (!w) {
        out_write("null");
        return;
    }
    if (!WideCharToMultiByte(CP_UTF8, 0, w, -1, utf8, sizeof utf8, NULL, NULL)) utf8[0] = 0;
    for (i = 0; utf8[i] && j < (int)sizeof esc - 7; i++) {
        unsigned char c = (unsigned char)utf8[i];
        if (c == '"' || c == '\\') {
            esc[j++] = '\\';
            esc[j++] = (char)c;
        } else if (c < 0x20) {
            j += sprintf_s(esc + j, sizeof esc - j, "\\u%04x", c);
        } else {
            esc[j++] = (char)c;
        }
    }
    esc[j] = 0;
    out_write("\"%s\"", esc);
}

static double ms(LONGLONG ticks)
{
    return (double)ticks * 1000.0 / (double)g_freq.QuadPart;
}

static int cmp_args(const void *a, const void *b)
{
    const ArgEntry *x = (const ArgEntry *)a, *y = (const ArgEntry *)b;
    if (y->count != x->count) return y->count > x->count ? 1 : -1;
    return 0;
}

static void write_report(LONGLONG end)
{
    static ArgEntry sorted[ARG_SLOTS];
    int i, j, first = 1, last_sec;
    double duration = (double)(end - g_start) / (double)g_freq.QuadPart;

    g_out = CreateFileW(g_tmp_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (g_out == INVALID_HANDLE_VALUE) return;

    out_write("{\n  \"tool\": \"diagnostiq-apitrace\",\n  \"pid\": %lu,\n  \"process\": ", GetCurrentProcessId());
    {
        WCHAR wp[MAX_PATH];
        MultiByteToWideChar(CP_ACP, 0, g_process, -1, wp, MAX_PATH);
        json_wstr(wp);
    }
    out_write(",\n  \"started\": \"%04u-%02u-%02uT%02u:%02u:%02u\",\n  \"duration_s\": %.3f,\n  \"apis\": [\n",
              g_started.wYear, g_started.wMonth, g_started.wDay, g_started.wHour, g_started.wMinute, g_started.wSecond, duration);

    for (i = 0; i < H_COUNT; i++) {
        ApiStat *a = &g_api[i];
        out_write("%s    {\"name\": \"%s\", \"category\": \"%s\", \"module\": \"%s\", \"hooked\": %s, \"count\": %lld, "
                  "\"total_ms\": %.3f, \"max_ms\": %.3f, \"bytes\": %lld, \"failures\": %lld, \"slowest_arg\": ",
                  first ? "" : ",\n", a->name, CAT_NAMES[a->category], a->module_used ? a->module_used : "",
                  a->attached ? "true" : "false", a->count, ms(a->ticks), ms(a->max_ticks), a->bytes, a->failures);
        first = 0;
        json_wstr(a->slowest_arg[0] ? a->slowest_arg : NULL);
        out_write(", \"top_args\": [");
        if (a->args) {
            int n = 0;
            for (j = 0; j < ARG_SLOTS; j++)
                if (a->args[j].key[0]) sorted[n++] = a->args[j];
            qsort(sorted, n, sizeof sorted[0], cmp_args);
            for (j = 0; j < n && j < 15; j++) {
                out_write("%s{\"arg\": ", j ? ", " : "");
                json_wstr(sorted[j].key);
                out_write(", \"count\": %lld, \"total_ms\": %.3f}", sorted[j].count, ms(sorted[j].ticks));
            }
        }
        out_write("], \"args_overflow\": %lld}", a->args_overflow);
    }

    last_sec = (int)duration;
    if (last_sec >= TIMELINE_S) last_sec = TIMELINE_S - 1;
    out_write("\n  ],\n  \"timeline\": [\n");
    for (i = 0; i <= last_sec; i++)
        out_write("%s    {\"s\": %d, \"calls\": %lld, \"busy_ms\": %.3f, \"wait_ms\": %.3f}", i ? ",\n" : "", i,
                  g_tl_calls[i], ms(g_tl_ticks[i]), ms(g_tl_wait[i]));
    out_write("\n  ]\n}\n");
    CloseHandle(g_out);
    MoveFileExW(g_tmp_path, g_out_path, MOVEFILE_REPLACE_EXISTING);
}

static LONGLONG total_calls(void)
{
    LONGLONG n = 0;
    int i;
    for (i = 0; i < H_COUNT; i++) n += g_api[i].count;
    return n;
}

static void write_status(const char *state)
{
    char buf[160];
    DWORD wrote;
    int len = sprintf_s(buf, sizeof buf, "hooked=%d calls=%lld state=%s\n", g_hooked, total_calls(), state);
    HANDLE f = CreateFileW(g_status_path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
                           CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return;
    if (len > 0) WriteFile(f, buf, (DWORD)len, &wrote, NULL);
    CloseHandle(f);
}

static DWORD WINAPI worker(LPVOID unused)
{
    LARGE_INTEGER now;
    DWORD pid = GetCurrentProcessId();
    (void)unused;
    t_depth = 1;

    GetModuleFileNameA(NULL, g_process, MAX_PATH);
    {
        char *slash = strrchr(g_process, '\\');
        if (slash) memmove(g_process, slash + 1, strlen(slash));
    }
    GetModuleFileNameW(g_inst, g_dir, MAX_PATH);
    {
        WCHAR *cut = wcsrchr(g_dir, L'\\');
        if (cut) cut[1] = 0;
        else GetTempPathW(MAX_PATH, g_dir);
    }
    swprintf_s(g_status_path, MAX_PATH, L"%sdiq_trace_%lu.status", g_dir, pid);
    swprintf_s(g_stop_path, MAX_PATH, L"%sdiq_trace_%lu.stop", g_dir, pid);
    swprintf_s(g_out_path, MAX_PATH, L"%sdiq_trace_%lu.json", g_dir, pid);
    swprintf_s(g_tmp_path, MAX_PATH, L"%sdiq_trace_%lu.tmp", g_dir, pid);

    QueryPerformanceFrequency(&g_freq);
    QueryPerformanceCounter(&now);
    g_start = now.QuadPart;
    GetLocalTime(&g_started);
    define_apis();
    g_hooked = attach_hooks();
    if (g_hooked <= 0) {
        g_hooked = 0;
        write_status("failed");
        return 1;
    }
    InterlockedExchange(&g_active, 1);
    write_status("running");

    for (int tick = 1;; tick++) {
        Sleep(250);
        QueryPerformanceCounter(&now);
        if (GetFileAttributesW(g_stop_path) != INVALID_FILE_ATTRIBUTES) break;
        if ((now.QuadPart - g_start) / g_freq.QuadPart > MAX_RUN_S) break;
        if (tick % 4 == 0) write_status("running");
    }
    InterlockedExchange(&g_active, 0);
    Sleep(100);
    QueryPerformanceCounter(&now);
    write_report(now.QuadPart);
    write_status("done");
    DeleteFileW(g_stop_path);
    return 0;
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (DetourIsHelperProcess()) return TRUE;
    if (reason == DLL_PROCESS_ATTACH) {
        HANDLE th;
        g_inst = inst;
        DisableThreadLibraryCalls(inst);
        th = CreateThread(NULL, 0, worker, NULL, 0, NULL);
        if (th) CloseHandle(th);
    }
    return TRUE;
}
