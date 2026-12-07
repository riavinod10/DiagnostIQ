# DiagnostIQ

Root-cause diagnostics across three layers: function calls inside a program, live system and network behaviour, and security of the build pipeline.

| Module | Folder | What it does |
|---|---|---|
| Trace | `part1-calltrace/` | C library that records function calls, timings, memory and call stacks, then uses AI to explain what is slowing the program down |
| Monitor | `part2-sysmon/` | Captures live CPU, memory, network, disk and latency between start and stop, detects anomalies and generates an AI-written report |
| Secure | `part3-devsecops/` | Autonomous agents in the CI pipeline that find vulnerable dependencies, check CVSS scores and fix them |

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
copy .env.example .env
```

Full documentation is in progress.
