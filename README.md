# DiagnostIQ

**▶ [Watch the 8-minute demo video](https://drive.google.com/drive/folders/1XiSkZeu56uw2ESUl-49BdxuCaMgQ4Bpb)**: the profiler, app tracing, the live system monitor and the CVSS gate in action.

**📄 [Read the documentation (PDF)](docs/DiagnostIQ-documentation.pdf)**: the project report, covering the design, how each part works, testing, results and limits.

DiagnostIQ answers three questions about a Windows PC and the software on it, and explains each answer in a report written with AI:

| | Question | What DiagnostIQ does |
|---|---|---|
| **Part 1** | Why is this app slow? | A C library records every function call inside a program: how often, how long, CPU vs waiting, memory and call stacks. For apps that can't be rebuilt, Windows event tracing records their files, registry and network activity. The AI explains the root cause. |
| **Part 2** | Is this PC healthy right now? | Captures CPU, memory, disk, network, latency and TCP counters live between start and stop, finds what is unusual for this PC with three detectors, and writes an anomaly report. |
| **Part 3** | Is this project safe to ship? | Autonomous agents in the build pipeline find every third-party library in a Python, Java or C/C++ project, look up each vulnerability's CVSS score at NIST, block the build at 7.0 or above, and move each library to a safe version. For Python they also re-test, repair the code and open a pull request. |

It runs locally as a Windows app with a dashboard in the browser. Nothing is uploaded except the short AI prompts described [below](#ai-and-privacy).

![DiagnostIQ start page](docs/images/app-home.png)

## Contents

- [Download and run](#download-and-run)
- [A tour of the app](#a-tour-of-the-app)
- [Measured results](#measured-results)
- [Sample reports](#sample-reports)
- [How it works](#how-it-works)
- [AI and privacy](#ai-and-privacy)
- [Run from source](#run-from-source)
- [Repository layout](#repository-layout)
- [Limits](#limits)

Each part has its own README with the details: [Part 1](part1-calltrace/README.md), [Part 2](part2-sysmon/README.md), [Part 3](part3-devsecops/README.md).

## Download and run

1. Download `DiagnostIQ-windows.zip` from the [latest release](../../releases/latest) and unzip it anywhere.
2. Open the `DiagnostIQ` folder and double-click `DiagnostIQ.exe`.
3. Windows asks for administrator permission, because tracing other apps reads Windows' system events. Choose **Yes**.
4. The dashboard opens in your browser by itself. The black window shows that DiagnostIQ is running; close it to stop.

The app isn't code-signed, so the first time Windows SmartScreen may show "Windows protected your PC". Choose **More info**, then **Run anyway**.

| Needs | For |
|---|---|
| Windows 10 or 11, 64-bit | everything |
| Microsoft Edge or Google Chrome | PDF reports (Windows already has Edge) |
| Python 3.9 or newer from python.org | only **Security → Scan and fix**, which builds a clean test environment for the upgraded packages |
| clang | only to profile your own C/C++ program; the included demo program is already built |

Reports are saved inside the `DiagnostIQ` folder, next to the `.exe`.

## A tour of the app

The left rail is grouped by part, and each part has its own colour: purple for Part 1, pink for Part 2, green for Part 3.

**Profile (Part 1).** Runs a program built with DiagnostIQ's C library and shows where its time went. The included demo program has five problems built in.

![Profile page](docs/images/app-profile.png)

**Trace (Part 1).** Records what any running app does (files, registry, network, DLLs, child processes) without rebuilding it.

**System (Part 2).** Starts watching as soon as DiagnostIQ opens. Amber dots are moments that are unusual for this PC; **Save PDF report** analyses everything since the start.

![System page](docs/images/app-system.png)

**Security (Part 3).** Checks one of the included demo projects (Python, Java or C/C++) or any folder with a `requirements.txt`, `pom.xml`, `build.gradle`, `conanfile.txt`, `conanfile.py` or `vcpkg.json`. **Scan** runs the gate; **Scan and fix** runs all four agents.

![Security page](docs/images/app-security.png)

**Reports** lists every saved report as a web page and a PDF. **Settings** chooses the AI and hides your Windows user name in reports.

## Measured results

Every number here comes from a real run, not from the AI.

**Part 1: the demo program's five built-in problems were all found**, with nothing else flagged.

| Built-in problem | Reported as |
|---|---|
| `Sleep(180)` in `fetch_config` | Blocking wait: 187.8 ms waiting, 22.7 µs on the CPU |
| a long loop in `parse_records` | CPU hotspot: 29.8 ms, 100% on the CPU |
| 300 blocks never freed in `cache_put` | Memory leak: 1.2 MB never freed |
| `log_line` called 120,000 times | Chatty function |
| recursive `walk_tree` | Deep recursion: 17 levels, 131,071 calls |

The run recorded 503,058 events in 0.56 s. The library measured its own cost at about 670 ns per event and subtracts it from the timings.

**Part 2: every deliberate event was detected.** `scenarios.py` creates CPU, memory, disk and network load at logged times while the collector runs, and `detect.py` checks whether each one was caught.

| Machine | CPU | Memory | Disk | Network |
|---|---|---|---|---|
| Windows 11 laptop, 1 run | caught after 0.8 s | 14.7 s | 0.3 s | 3.2 s |
| Linux VM, 3 runs | 0.4 to 0.5 s | up to 6.4 s | 0.1 to 0.2 s | not run |

All 13 test events were detected. The memory test grows memory gradually, so it is caught last. [Part 2's README](part2-sysmon/README.md#measured-results) has every run and the incidents outside the test windows.

**Part 3: the demo project went from blocked to passing.** It had 33 known vulnerabilities in 5 of 6 packages: 14 at CVSS 7.0 or above (the highest 9.8) and 5 without a score. The agents upgraded 6 packages. The tests failed on the new versions, the AI repaired 2 files of the app's code, and all 6 tests passed. A re-scan found no vulnerability at or above 7.0. The impact check then undid each change on its own, proving which upgrade needed which change (PyYAML 6 and Jinja2 3) and that the others needed none. In GitHub Actions the gate failed on `main`, the fix run opened [a pull request](https://github.com/riavinod10/DiagnostIQ/pull/1), and the gate passed on it. The demo projects on `main` stay vulnerable on purpose, so the red ✗ next to commits there is the gate doing its job.

**Part 3: the Java and C/C++ demos, 16 Dec.** The Java demo (Maven) had 61 known vulnerabilities across all 6 packages, 48 at CVSS 7.0 or above, the highest Log4Shell at 10.0. The agents proposed 6 upgrades in `pom.xml` and the re-scan found no known vulnerability. The C++ demo (Conan) had 145 known vulnerabilities in 5 of 6 libraries, 77 at CVSS 7.0 or above, the highest 9.8; fmt is not in the C/C++ product list, so it was reported as not checked. The agents proposed 5 upgrades to real ConanCenter releases in `conanfile.txt` (OpenSSL moved to the 3.x line, because the later 1.1.1 fixes are only sold under paid support) and the re-scan found no known vulnerability. Neither was built or tested, and the reports say so.

## Sample reports

These are real reports from the runs above, with the computer name and user name replaced.

| Report | Part |
|---|---|
| [Function profile of the demo program](docs/samples/part1-function-profile.html) | 1 |
| [App trace of `curl`](docs/samples/part1-app-trace.html) | 1 |
| [System monitor with four test events](docs/samples/part2-system-monitor.html) | 2 |
| [Dependency check and fix of the demo project](docs/samples/part3-dependency-security.html) | 3 |

GitHub shows `.html` files as source code. To read them as pages, open the [project site](https://riavinod10.github.io/DiagnostIQ/), or download a file and open it in a browser.

| Part 1 | Part 2 | Part 3 |
|---|---|---|
| ![Part 1 report](docs/images/report-part1.png) | ![Part 2 report](docs/images/report-part2.png) | ![Part 3 report](docs/images/report-part3.png) |

## How it works

```mermaid
flowchart TB
  subgraph UI[DiagnostIQ.exe]
    W[dashboard/static<br>the pages] <--> D[dashboard/server.py<br>local web server]
  end
  subgraph P1[Part 1 · part1-calltrace]
    L[lib/calltrace.c<br>compiled into a program] --> AC[analyze_calls.py]
    E[etwtrace/ct-etw.exe<br>Windows event tracing] --> AE[analyze_etw.py]
  end
  subgraph P2[Part 2 · part2-sysmon]
    C[collector.py] --> DT[detect.py<br>z-score, isolation forest, rules]
  end
  subgraph P3[Part 3 · part3-devsecops]
    I[inventory<br>Python, Java, C/C++] --> V[vulnerabilities<br>OSV and NIST NVD] --> G[CVSS gate] --> A[advisor] --> R[remediator or proposer<br>and impact check]
  end
  D --> P1
  D --> P2
  D --> P3
  GH[GitHub Actions<br>devsecops.yml] --> P3
  AC --> RP[report generators<br>HTML and PDF]
  AE --> RP
  DT --> RP
  R --> RP
  RP --> AI[common/llm.py<br>AI explanation]
```

Each part follows the same pattern: **collect** raw data, **analyse** it with deterministic code into findings with numbers, then **report**, with the AI explaining the findings. The analysis decides what is wrong; the AI explains why and what to change. A report is still correct and complete with the AI turned off.

| Part | Collect | Analyse | Report |
|---|---|---|---|
| 1 | `lib/calltrace.c` (in the program, via `-finstrument-functions`) or `etwtrace/ct_etw.c` (ETW kernel providers) | `analyze_calls.py`, `analyze_etw.py` | `report_calls.py`, `report_etw.py` |
| 2 | `collector.py` (psutil and Windows TCP counters, one sample a second) | `detect.py` | `report.py` |
| 3 | `agents/inventory.py`, `agents/manifests.py`, `agents/vulns.py` | `agents/gate.py`, `agents/advisor.py`, `agents/remediator.py` (Python), `agents/proposer.py` (Java, C/C++), `agents/impact.py` | `report.py`, and `pr_body.md` for the pull request |

## AI and privacy

Reports use AI for the written explanation only. **Settings** offers four choices:

| Choice | What happens |
|---|---|
| **Built-in** | prompts go through DiagnostIQ's relay to Groq (model `openai/gpt-oss-120b`). The relay holds the API key, so no key is shipped in the app, and it allows 8 requests a minute per IP address. See [relay/](relay/README.md). |
| **My own API key** | any OpenAI-compatible service, such as Groq or OpenAI. The key is stored on this PC only. |
| **Ollama on this PC** | a local model, so nothing leaves the computer |
| **Off** | reports list the findings without an AI summary |

The AI is sent the findings and their numbers: function names and timings, file paths and timings for traced apps, metric values and baselines, package names and CVE IDs. Raw traces, file contents and metric logs are not sent. With **Hide my Windows user name in reports** on (the default), paths like `C:\Users\you\Documents` become `C:\Users\<user>\Documents`.

Part 3 also queries the public OSV and NIST NVD databases with package names and versions, and reads ConanCenter's and vcpkg's public release lists from GitHub.

## Run from source

```bat
git clone https://github.com/riavinod10/DiagnostIQ.git
cd DiagnostIQ
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt -r part3-devsecops\requirements.txt
copy .env.example .env
python dashboard\server.py
```

`.env` chooses the AI for runs from source: `LLM_PROVIDER=api` with `LLM_API_BASE`, `LLM_API_KEY` and `LLM_MODEL`, or `LLM_PROVIDER=ollama`. `NVD_API_KEY` is optional and makes Part 3 faster. `.env` is never committed.

Each part also runs on its own from the command line; see its README.

### Build the Windows app

The native parts are built once, then PyInstaller packages everything:

```bat
rem in "x64 Native Tools Command Prompt for VS"
part1-calltrace\etwtrace\build.bat
rem with clang in PATH
part1-calltrace\demo\build.bat
rem then
packaging\build.bat
```

This creates `dist\DiagnostIQ\DiagnostIQ.exe` and `dist\DiagnostIQ-windows.zip`.

## Repository layout

| Path | What it is |
|---|---|
| `dashboard/` | the local web server and the pages |
| `part1-calltrace/` | Part 1: C library, ETW tracer, demo program, analyzers and report templates |
| `part2-sysmon/` | Part 2: collector, detectors, test scenarios and report |
| `part3-devsecops/` | Part 3: agents, pipeline, demo projects (Python, Java, C/C++), tests and report |
| `.github/workflows/devsecops.yml` | Part 3 in GitHub Actions: the CVSS gate on all three demo projects on every push, and the fix run that opens a pull request |
| `common/` | AI client, relay settings, charts and the shared report theme |
| `relay/` | the Cloudflare Worker behind the Built-in AI |
| `packaging/` | PyInstaller spec, launcher, icon and build script |
| `docs/` | screenshots, sample reports and the project site |

## Limits

- Windows only. The system monitor also runs on Linux from source, but app tracing, function names and the packaged app are Windows-specific.
- Function profiling needs the program's source and a rebuild with clang. Any other app can be traced, at the level of files, registry and network rather than functions.
- App tracing needs administrator rights.
- Part 2 judges "unusual" against the same session, so a PC that is overloaded the whole time shows up as session-wide issues rather than incidents.
- Part 3 reads pinned versions from Python, Java and C/C++ dependency files. C/C++ libraries are matched to NIST records by name from a list of about 40 common libraries; others are reported as not checked.
- Scan and fix installs, tests and repairs Python projects. For Java and C/C++ it proposes the safe versions without building them, so the project's own build and tests have to confirm the change. A fix is only as trustworthy as the tests.
- The explanations in reports are AI-written and can be wrong. The findings and numbers next to them are not AI-generated.
