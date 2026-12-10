# Part 1 · Why is this app slow?

Function-level tracing for Windows programs, with an AI-written root cause analysis.

Part 1 has two ways in, because there are two kinds of app:

| | **Profile** (`lib/`) | **Trace** (`etwtrace/`) |
|---|---|---|
| For | a C/C++ program you can rebuild | any app already installed, such as Notepad, Calculator or curl |
| How | a small C library is compiled into the program and runs on every function entry and exit | Windows' own event tracing (ETW) watches the running process from outside |
| Records | every function call: count, own time, total time, CPU time vs waiting, memory allocated and freed, call stacks | every file, registry key, network connection, DLL and child process the app touches, with timings |
| Finds | blocking waits, CPU hotspots, memory leaks, chatty functions, deep recursion | slow file operations, waiting on the disk, missing files, registry probing and errors, many tiny reads, network retransmissions, crashes, outside DLLs loaded into the app |
| Needs | clang (to rebuild the program) | administrator rights |

Both write a JSON trace, which a Python analyzer turns into findings, and a report generator turns into an HTML report and PDF with an AI explanation.

```mermaid
flowchart LR
  A[program built with<br>calltrace.c] -->|calltrace_*.json| C[analyze_calls.py]
  B[any running app] -->|ct-etw.exe| D[analyze_etw.py]
  C -->|*_analysis.json| E[report_calls.py]
  D -->|*_analysis.json| F[report_etw.py]
  E --> G[HTML + PDF report<br>with AI root cause]
  F --> G
```

## The C library (`lib/calltrace.c`)

The library uses clang's `-finstrument-functions`, so the compiler inserts a call to the library at the start and end of every function. Nothing in the program's own code has to change.

What it records for each function:

- **calls**: how many times it ran
- **own time and total time**: time in the function itself, and including everything it called
- **CPU time vs waiting**: CPU time comes from the thread's cycle counter, so a function that sleeps, waits on disk or network, or holds a lock shows up as *waiting*, not *computing*
- **memory**: bytes allocated and freed and the number of allocations, when the program defines `CT_WRAP_MALLOC` before including `calltrace.h`
- **call stacks**: folded stacks for a call tree and flame graph
- **names and line numbers**: resolved from the program's `.pdb` with DbgHelp

The library measures its own cost per event and subtracts it, so timings are not inflated by the measurement.

### Using it in your own program

```bat
clang -O0 -g -gcodeview -c lib\calltrace.c -Ilib -o calltrace.obj
clang -O1 -g -gcodeview -finstrument-functions -c myapp.c -Ilib -o myapp.obj
clang -g -fuse-ld=lld -Wl,/DEBUG myapp.obj calltrace.obj -o myapp.exe
myapp.exe
```

When the program exits, the library prints `[calltrace] ... Saved <path>.json`. Set `DIQ_TRACE_OUT` to choose the folder. Then:

```bat
python part1-calltrace\analyze_calls.py
python part1-calltrace\report_calls.py
```

Both take the newest trace by default; pass a path to choose another. `--no-ai` writes a report without the AI section.

In the app, **Profile → My own program** does all of this from one button.

## The demo program (`demo/demo_app.c`)

A small C program with five problems built in, so there is something known to find:

| Built-in problem | Function | What the profile reported |
|---|---|---|
| a 180 ms `Sleep` | `fetch_config` | Blocking wait: 187.8 ms waiting, 22.7 µs of CPU |
| a 4,096 × 11,000 loop | `parse_records` | CPU hotspot: 29.8 ms computing, 100% on CPU |
| 300 × 4 KB allocations never freed | `cache_put` | Memory leak: 1.2 MB never freed |
| a function called 120,000 times | `log_line` | Chatty function: 120,000 calls |
| a binary tree walked recursively | `walk_tree` | Deep recursion: 17 levels, 131,071 calls |

All five were found and nothing else was flagged. `build_index` allocates and frees a scratch buffer and was correctly left out. The run recorded 503,058 events in 0.56 s. The measured cost was about 670 ns per event, which the analyzer subtracts.

Build it with `demo\build.bat` (needs clang in `PATH`).

## How findings are decided (`analyze_calls.py`)

| Finding | Rule |
|---|---|
| Blocking wait | among the top three by own time, at least 10% of all own time and 20 ms, and under 30% of it on the CPU |
| CPU hotspot | among the top three by own time, at least 10% of all own time and 5 ms, mostly on the CPU |
| Memory leak | at least 64 KB still held at exit, and more than half of what it allocated |
| Chatty function | 10,000 calls or more at under 50 µs each |
| Deep recursion | calls itself 5 or more levels deep |

High severity when a function takes 30% or more of all own time, and for every leak. The rules decide *what* is wrong; the AI is given the findings, the hot path and the numbers, and explains *why* in plain language, with what to change.

## The tracer for any app (`etwtrace/ct_etw.c`)

`ct-etw.exe` starts a real-time ETW session with the Kernel-Process, Kernel-File, Kernel-Registry and Kernel-Network providers and keeps only the events from the chosen process and its children.

```bat
ct-etw.exe --launch notepad.exe --seconds 20
ct-etw.exe --name chrome.exe --seconds 30
ct-etw.exe --pid 1234 --seconds 10
```

It needs administrator rights, because ETW kernel providers do. Build it from an "x64 Native Tools Command Prompt for VS" with `etwtrace\build.bat`.

`analyze_etw.py` groups the events into files, registry keys, network endpoints and loaded modules, measures how long each operation took and separates Windows, Microsoft and third-party DLLs. It then checks 14 rules, among them a slow file operation (50 ms or more), waiting on the disk (5% of the session or more), files and registry settings that don't exist, the same setting read again and again, many tiny reads, network retransmissions, a crash exit code and third-party code injected into the app. `report_etw.py` writes the report.

In the app, **Trace** does this for a running app or one it launches.

## Other files

| Path | What it is |
|---|---|
| `apitrace/` | an earlier approach that injects `apihook.dll` with Microsoft Detours to hook Win32 API calls. It is kept for reference; ETW replaced it because it needs no injection and works for any app. Building it needs Detours in `third_party/Detours`. |
| `spike/` | the first test of `-finstrument-functions` on Windows |
| `analyze.py`, `report.py` | analyzer and report for `apitrace` output |
| `templates/` | the report templates |
| `out/`, `reports/` | traces, analyses and reports (not committed) |

## Limits

- Profiling needs the source and a rebuild with clang. For anything else, use Trace.
- Function names come from the `.pdb`, so build with `-g -gcodeview` and keep the `.pdb` next to the `.exe`.
- Very short functions called millions of times are close to the measurement cost; the report marks those timings as approximate.
- ETW reports what the app did, not which of its own functions did it.
