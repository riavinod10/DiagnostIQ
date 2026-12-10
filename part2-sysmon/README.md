# Part 2 · Is this PC healthy right now?

Captures live system and network metrics between a start and a stop, finds anything unusual for *this* machine, and writes an AI report on what happened and why.

```mermaid
flowchart LR
  A[collector.py<br>1 sample a second] -->|session_*.csv| B[detect.py]
  B -->|*_analysis.json| C[report.py]
  C --> D[HTML + PDF report<br>with AI explanation]
  S[scenarios.py<br>known events] -.->|scenarios_*.json<br>ground truth| B
```

## What is measured (`collector.py`)

One sample a second (change it with `--interval`), using `psutil` and, on Windows, the TCP counters:

| Area | Metrics |
|---|---|
| CPU | total usage % |
| Memory | used %, available MB |
| Disk | read and write KB/s, free space on the system drive |
| Network | upload and download KB/s, TCP retransmissions per second |
| Latency | ping time to a host (8.8.8.8 by default) and lost pings |
| Processes | number of processes |
| One app (optional) | its CPU, memory, disk reads and writes, threads and open connections, with `--process chrome.exe` or `--pid 1234` |

```bat
python part2-sysmon\collector.py --label "after update"
```

Press Ctrl+C to stop, or pass `--duration 120`. The session is saved to `sessions/` as a CSV with a small JSON file describing it.

In the app, the **System** page starts collecting as soon as DiagnostIQ opens and shows the last minute live. **Save PDF report** runs the next two steps on everything since the start.

## How anomalies are found (`detect.py`)

Three detectors run on every metric, because each one catches what the others miss:

| Detector | What it catches | How |
|---|---|---|
| Rolling robust z-score | sudden spikes and drops | each sample compared with the median of the previous 30, scaled by the median absolute deviation; flagged above 3.5 (high above 7) |
| Isolation forest | unusual *combinations*, such as disk and network busy together while CPU is idle | scikit-learn `IsolationForest` on all metrics at once, 200 trees, 3% expected outliers, needs 40 samples |
| Rules | known-bad states that can build up slowly and never look like a spike | CPU above 90% for 10 s, available memory falling more than 300 MB a minute (leak-like growth), available memory under 300 MB, lost pings, latency above 150 ms, more than 10 TCP retransmissions a second |

The z-score uses the median and median absolute deviation instead of the mean and standard deviation, so one big spike does not hide the next one. Because it compares each sample with the previous 30 seconds on the same PC, "unusual" means unusual for this machine, not for some generic threshold.

Anomalies within 5 seconds of each other are grouped into one **incident**, with the metrics involved, their peaks and the detectors that agreed. Conditions that last almost the whole session, such as a nearly full disk or constant memory pressure, are reported once as **session findings** instead of as hundreds of anomalies.

```bat
python part2-sysmon\detect.py
python part2-sysmon\report.py
```

Both take the newest session by default. `report.py --no-ai` writes the report without the AI section.

## The report (`report.py`)

The report has the session at a glance, session-wide issues, one card per incident, the AI analysis, a chart of every metric over time (hover to read each second) and, when a scenario log matches, a detection check. The AI is given the numbers for each incident (metric, value, the PC's own baseline, how long it lasted, which detectors agreed) and explains the most likely cause and what to check. The numbers on the page always come from the detectors, never from the AI.

## Checking that detection works (`scenarios.py`)

Detection is only useful if it can be checked against events whose time is known. `scenarios.py` creates them while the collector runs:

| Scenario | What it does |
|---|---|
| `cpu` | keeps every core busy for 20 s |
| `memory` | allocates 100 MB every 2 s up to 800 MB, holds it 10 s, then frees it |
| `disk` | writes 1 GB to the temp folder |
| `network` | downloads from a public speed-test server for 20 s |
| `latency` | asks you to turn Wi-Fi off for 10 s |

```bat
python part2-sysmon\collector.py --duration 200 --label scenario-test
python part2-sysmon\scenarios.py
python part2-sysmon\detect.py
```

The second command runs in another terminal. `detect.py` picks up the matching `scenarios_*.json` and prints which events were detected, by which detector and how many seconds after they started.

## Measured results

Two machines, four runs, with the defaults above. A test event counts as detected when a detector flags one of its metrics between 2 s before it starts and 5 s after it ends. The delay is from the logged start to the first flag.

| Machine | Run | CPU | Memory | Disk | Network | Incidents outside the test windows |
|---|---|---|---|---|---|---|
| Windows 10 laptop, 12 cores, 10 GB | 7 Dec | 0.8 s | 14.7 s | 0.3 s | 3.2 s | 2 |
| Linux VM, 2 cores, 8 GB | 10 Dec, 1 | 0.5 s | at the start | 0.1 s | not run | 0 |
| | 10 Dec, 2 | 0.4 s | 6.4 s | 0.2 s | not run | 2 |
| | 10 Dec, 3 | 0.4 s | 6.4 s | 0.1 s | not run | 4 |

All 13 test events were detected. On the VM the network test was not run, because that machine's network blocks the download servers; it used 600 MB and 512 MB for the memory and disk tests.

Memory is the slowest to flag because the test grows it gradually, 100 MB every 2 s, instead of in one jump, so it takes a few steps to stand out from the previous 30 seconds. In VM run 1 the first step landed in the same second as the logged start.

The last column counts incidents that don't overlap any test event or the 15 seconds after it, while values settle. These 8 aren't scored as false alarms, because nothing says they weren't real activity. 6 of them came in the first 30 seconds, while Python and the test script were starting and the 30-sample baseline was still filling; the other 2 were background CPU, network and disk activity on the VM.

The Windows run is the [sample report](../docs/samples/part2-system-monitor.html).

## Limits

- TCP retransmissions come from Windows' TCP counters; on other systems that column stays empty.
- The first 8 samples have no baseline yet, so nothing is flagged in the first few seconds.
- The isolation forest needs at least 40 samples; shorter sessions use the other two detectors only.
- "Unusual" is relative to the session itself. A PC that is overloaded from start to finish shows up as session findings, not as incidents.
