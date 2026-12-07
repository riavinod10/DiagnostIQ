#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <tlhelp32.h>
#include <conio.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

typedef LONG (WINAPI *GetPackageFamilyName_t)(HANDLE, UINT32 *, PWSTR);

static void usage(void)
{
    wprintf(L"DiagnostIQ Trace: attach to a running Windows app and record the system calls it makes.\n\n"
            L"usage:\n"
            L"  ct-attach --name CalculatorApp.exe [--seconds N] [--out DIR]\n"
            L"  ct-attach --pid 1234 [--seconds N] [--out DIR]\n"
            L"  ct-attach --launch C:\\path\\app.exe [--seconds N] [--out DIR]\n\n"
            L"Without --seconds it records until you press Enter.\n");
}

static DWORD find_process(const WCHAR *name, int *matches)
{
    PROCESSENTRY32W pe;
    DWORD ids[512], parents[512], chosen = 0;
    int n = 0, i, j;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    *matches = 0;
    if (snap == INVALID_HANDLE_VALUE) return 0;
    pe.dwSize = sizeof pe;
    if (Process32FirstW(snap, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, name) == 0 && n < 512) {
                ids[n] = pe.th32ProcessID;
                parents[n] = pe.th32ParentProcessID;
                n++;
            }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    *matches = n;
    for (i = 0; i < n && !chosen; i++) {
        int parent_is_same = 0;
        for (j = 0; j < n; j++)
            if (parents[i] == ids[j]) parent_is_same = 1;
        if (!parent_is_same) chosen = ids[i];
    }
    return chosen ? chosen : (n ? ids[0] : 0);
}

static int process_name(DWORD pid, WCHAR *out, DWORD len)
{
    WCHAR full[MAX_PATH];
    DWORD size = MAX_PATH;
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    WCHAR *slash;
    out[0] = 0;
    if (!hp) return 0;
    if (QueryFullProcessImageNameW(hp, 0, full, &size)) {
        slash = wcsrchr(full, L'\\');
        wcsncpy_s(out, len, slash ? slash + 1 : full, _TRUNCATE);
    }
    CloseHandle(hp);
    return out[0] != 0;
}

static int target_dirs(DWORD pid, WCHAR dirs[2][MAX_PATH], int *packaged)
{
    WCHAR family[256], local[MAX_PATH];
    UINT32 len = 256;
    int n = 0;
    HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    GetPackageFamilyName_t gpfn = (GetPackageFamilyName_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetPackageFamilyName");
    *packaged = 0;
    if (hp && gpfn && gpfn(hp, &len, family) == ERROR_SUCCESS && GetEnvironmentVariableW(L"LOCALAPPDATA", local, MAX_PATH)) {
        swprintf_s(dirs[n], MAX_PATH, L"%s\\Packages\\%s\\AC\\Temp\\", local, family);
        CreateDirectoryW(dirs[n], NULL);
        *packaged = 1;
        n++;
    }
    if (hp) CloseHandle(hp);
    GetTempPathW(MAX_PATH, dirs[n]);
    n++;
    return n;
}

static int read_status(const WCHAR *path, int *hooked, long long *calls, char *state, size_t state_len)
{
    char buf[200];
    DWORD got = 0;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    ReadFile(f, buf, sizeof buf - 1, &got, NULL);
    CloseHandle(f);
    buf[got] = 0;
    return sscanf_s(buf, "hooked=%d calls=%lld state=%15s", hooked, calls, state, (unsigned)state_len) == 3;
}

static int inject(DWORD pid, const WCHAR *dll)
{
    SIZE_T size = (wcslen(dll) + 1) * sizeof(WCHAR);
    HANDLE hp, th;
    LPVOID remote;
    DWORD code = 0;
    BOOL wow = FALSE;
    LPTHREAD_START_ROUTINE loader = (LPTHREAD_START_ROUTINE)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");

    hp = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_WRITE | PROCESS_VM_READ,
                     FALSE, pid);
    if (!hp) {
        wprintf(L"Cannot open process %lu (error %lu). If it runs as administrator, run this terminal as administrator too.\n",
                pid, GetLastError());
        return 0;
    }
    if (IsWow64Process(hp, &wow) && wow) {
        wprintf(L"Process %lu is 32-bit; only 64-bit apps are supported.\n", pid);
        CloseHandle(hp);
        return 0;
    }
    remote = VirtualAllocEx(hp, NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote || !WriteProcessMemory(hp, remote, dll, size, NULL)) {
        wprintf(L"Cannot write into process %lu (error %lu).\n", pid, GetLastError());
        CloseHandle(hp);
        return 0;
    }
    th = CreateRemoteThread(hp, NULL, 0, loader, remote, 0, NULL);
    if (!th) {
        wprintf(L"Cannot start a thread in process %lu (error %lu).\n", pid, GetLastError());
        VirtualFreeEx(hp, remote, 0, MEM_RELEASE);
        CloseHandle(hp);
        return 0;
    }
    WaitForSingleObject(th, 15000);
    GetExitCodeThread(th, &code);
    CloseHandle(th);
    VirtualFreeEx(hp, remote, 0, MEM_RELEASE);
    CloseHandle(hp);
    if (!code) {
        wprintf(L"The app refused to load the trace DLL. It may block third-party code (for example a browser sandbox).\n");
        return 0;
    }
    return 1;
}

int wmain(int argc, WCHAR **argv)
{
    const WCHAR *name = NULL, *launch = NULL, *out_arg = NULL;
    DWORD pid = 0, seconds = 0, waited;
    WCHAR exe_dir[MAX_PATH], hook_src[MAX_PATH], hook_dst[MAX_PATH], out_dir[MAX_PATH], proc[MAX_PATH];
    WCHAR dirs[2][MAX_PATH], path[MAX_PATH], final_path[MAX_PATH], status_path[MAX_PATH];
    int hooked = 0, warned = 0;
    long long calls = 0;
    char state[16] = "";
    WCHAR *slash;
    int i, ndirs, packaged, matches = 0, found = -1;
    SYSTEMTIME st;
    ULONGLONG started;

    for (i = 1; i < argc; i++) {
        if (!wcscmp(argv[i], L"--name") && i + 1 < argc) name = argv[++i];
        else if (!wcscmp(argv[i], L"--pid") && i + 1 < argc) pid = (DWORD)_wtoi(argv[++i]);
        else if (!wcscmp(argv[i], L"--launch") && i + 1 < argc) launch = argv[++i];
        else if (!wcscmp(argv[i], L"--seconds") && i + 1 < argc) seconds = (DWORD)_wtoi(argv[++i]);
        else if (!wcscmp(argv[i], L"--out") && i + 1 < argc) out_arg = argv[++i];
        else {
            usage();
            return 2;
        }
    }
    if (!name && !pid && !launch) {
        usage();
        return 2;
    }

    GetModuleFileNameW(NULL, exe_dir, MAX_PATH);
    slash = wcsrchr(exe_dir, L'\\');
    if (slash) *slash = 0;
    swprintf_s(hook_src, MAX_PATH, L"%s\\apihook.dll", exe_dir);
    if (GetFileAttributesW(hook_src) == INVALID_FILE_ATTRIBUTES) {
        wprintf(L"apihook.dll not found next to ct-attach.exe. Run build.bat first.\n");
        return 1;
    }
    if (out_arg) wcsncpy_s(out_dir, MAX_PATH, out_arg, _TRUNCATE);
    else swprintf_s(out_dir, MAX_PATH, L"%s\\..\\out", exe_dir);
    CreateDirectoryW(out_dir, NULL);

    if (launch) {
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        ZeroMemory(&si, sizeof si);
        si.cb = sizeof si;
        if (!CreateProcessW(launch, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            wprintf(L"Cannot launch %s (error %lu).\n", launch, GetLastError());
            return 1;
        }
        WaitForInputIdle(pi.hProcess, 5000);
        pid = pi.dwProcessId;
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else if (name) {
        pid = find_process(name, &matches);
        if (!pid) {
            wprintf(L"No running process named %s. Start the app first, or check the name in Task Manager > Details.\n", name);
            return 1;
        }
        if (matches > 1) wprintf(L"%d processes are named %s; attaching to the main one (pid %lu). Use --pid to choose.\n", matches, name, pid);
    }
    if (!process_name(pid, proc, MAX_PATH)) wcsncpy_s(proc, MAX_PATH, name ? name : L"process", _TRUNCATE);

    ndirs = target_dirs(pid, dirs, &packaged);
    swprintf_s(hook_dst, MAX_PATH, L"%sdiq_hook_%lu_%llu.dll", dirs[0], pid, GetTickCount64());
    if (!CopyFileW(hook_src, hook_dst, FALSE)) {
        wprintf(L"Cannot copy the trace DLL to %s (error %lu).\n", dirs[0], GetLastError());
        return 1;
    }
    ndirs = 1;
    swprintf_s(status_path, MAX_PATH, L"%sdiq_trace_%lu.status", dirs[0], pid);
    DeleteFileW(status_path);
    swprintf_s(path, MAX_PATH, L"%sdiq_trace_%lu.stop", dirs[0], pid);
    DeleteFileW(path);
    swprintf_s(path, MAX_PATH, L"%sdiq_trace_%lu.json", dirs[0], pid);
    DeleteFileW(path);

    wprintf(L"Attaching to %s (pid %lu%s)...\n", proc, pid, packaged ? L", Store app" : L"");
    if (!inject(pid, hook_dst)) return 1;

    started = GetTickCount64();
    wprintf(L"Tracing. Use the app normally. %s\n", seconds ? L"" : L"Press Enter to stop.");
    for (;;) {
        DWORD elapsed = (DWORD)((GetTickCount64() - started) / 1000);
        if (read_status(status_path, &hooked, &calls, state, sizeof state)) {
            if (!strcmp(state, "failed")) {
                wprintf(L"\nThe trace DLL loaded but could not hook any functions in this app.\n");
                return 1;
            }
            wprintf(L"\r  %lus recorded, %lld calls captured (%d functions hooked)   ", elapsed, calls, hooked);
        } else {
            wprintf(L"\r  %lus recorded, waiting for the trace DLL to report...   ", elapsed);
            if (elapsed >= 5 && !warned) {
                wprintf(L"\n  No status from the DLL after 5s; results may not come back from this app.\n");
                warned = 1;
            }
        }
        fflush(stdout);
        if (seconds && elapsed >= seconds) break;
        if (_kbhit()) {
            int c = _getwch();
            if (c == L'\r' || c == L'\n') break;
        }
        Sleep(200);
    }
    wprintf(L"\nStopping...\n");

    for (i = 0; i < ndirs; i++) {
        HANDLE f;
        swprintf_s(path, MAX_PATH, L"%sdiq_trace_%lu.stop", dirs[i], pid);
        f = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
    }
    for (waited = 0; waited < 15000 && found < 0; waited += 250) {
        for (i = 0; i < ndirs; i++) {
            swprintf_s(path, MAX_PATH, L"%sdiq_trace_%lu.json", dirs[i], pid);
            if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) {
                found = i;
                break;
            }
        }
        if (found < 0) Sleep(250);
    }
    for (i = 0; i < ndirs; i++) {
        swprintf_s(path, MAX_PATH, L"%sdiq_trace_%lu.stop", dirs[i], pid);
        DeleteFileW(path);
    }
    if (found < 0) {
        WIN32_FIND_DATAW fd;
        WCHAR pat[MAX_PATH];
        HANDLE h;
        int seen = 0;
        if (read_status(status_path, &hooked, &calls, state, sizeof state))
            wprintf(L"Last report from the DLL: %d functions hooked, %lld calls, state '%hs'.\n", hooked, calls, state);
        else
            wprintf(L"The DLL left no status file in %s\n", dirs[0]);
        swprintf_s(pat, MAX_PATH, L"%sdiq_trace_%lu.*", dirs[0], pid);
        h = FindFirstFileW(pat, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do { wprintf(L"  found leftover: %s%s\n", dirs[0], fd.cFileName); seen++; } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        if (!seen) wprintf(L"  no diq_trace files for pid %lu are visible in %s\n", pid, dirs[0]);
        DeleteFileW(status_path);
        wprintf(L"No results file came back from the app.\n");
        return 1;
    }
    DeleteFileW(status_path);

    swprintf_s(path, MAX_PATH, L"%sdiq_trace_%lu.json", dirs[found], pid);
    GetLocalTime(&st);
    slash = wcsrchr(proc, L'.');
    if (slash) *slash = 0;
    swprintf_s(final_path, MAX_PATH, L"%s\\apitrace_%s_%04u%02u%02u_%02u%02u%02u.json", out_dir, proc,
               st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
    if (!CopyFileW(path, final_path, FALSE)) {
        wprintf(L"Results are at %s but could not be copied (error %lu).\n", path, GetLastError());
        return 1;
    }
    DeleteFileW(path);
    wprintf(L"Saved %s\n", final_path);
    return 0;
}
