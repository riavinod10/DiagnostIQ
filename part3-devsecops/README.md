# Part 3 · Is this project safe to ship?

An autonomous DevSecOps pipeline for Python projects. Agents find every third-party library, look up each known vulnerability and its CVSS score at NIST, block the build at CVSS 7.0 or above, and can fix it themselves: upgrade, re-test, repair the code if the upgrade broke it, re-scan and open a pull request.

It runs three ways: in the app (**Security**), from the command line, and in GitHub Actions on every push.

```mermaid
flowchart LR
  R[requirements.txt] --> A1[1 · Inventory]
  A1 --> A2[2 · Vulnerabilities<br>OSV + NIST NVD]
  A2 --> G{CVSS gate<br>≥ 7.0?}
  G -- pass --> OK[build continues]
  G -- fail, scan --> STOP[build fails]
  G -- fail, fix --> A3[3 · Advisor<br>safe versions]
  A3 --> A4[4 · Remediator<br>install, test, AI repair]
  A4 --> RS[re-scan]
  RS --> PR[pull request<br>+ report]
```

## The agents (`agents/`)

| Agent | File | What it does |
|---|---|---|
| 1 · Inventory | `inventory.py` | reads `requirements.txt` and records the exact pinned version of every package |
| 2 · Vulnerabilities | `vulns.py`, `sources.py`, `cvss31.py` | queries the OSV database for every package version, then takes each vulnerability's CVSS score from NIST's National Vulnerability Database. Where NVD has no score of its own, it uses the one NVD publishes from the reporting organisation or GitHub, and says which. CVSS 3.1 vectors are scored with the official formula. |
| Gate | `gate.py` | fails when any score is at or above the limit (7.0 by default). A vulnerability with no published score also fails the gate, because an unknown risk should not pass silently. |
| 3 · Advisor | `advisor.py` | for each vulnerable package, finds the smallest version that fixes every known vulnerability and the latest stable release on PyPI, prefers the latest, and checks with `pip` that the whole new set installs together. It adds a package if one is needed to make the set install (MarkupSafe in the demo). |
| 4 · Remediator | `remediator.py`, `pyenv.py` | copies the project to a temporary folder, creates a clean virtual environment, installs the upgraded versions and runs the tests. If they fail, it gives the AI the failing output and the version changes and asks it to repair the **app's code, never the tests**, up to twice. If the latest versions can't be made to pass, it tries the smallest safe versions instead. Then it re-scans the upgraded set. |
| Impact check | `impact.py` | after a successful fix, undoes each code change on its own and re-runs the tests, so the pull request says *which* upgrade needed *which* change, with the actual error as evidence |

Nothing in the real project changes unless `--apply` is given (or **Write the fix into the project folder** is ticked in the app).

## The demo project (`demo-app/`)

A small Python app (fetches a URL, reads a YAML config, renders a Jinja2 template, formats SQL) with six tests, pinned to old versions so there is something to find:

```
requests==2.19.1
urllib3==1.23
PyYAML==5.3
Jinja2==2.11.2
MarkupSafe==1.1.1
sqlparse==0.4.1
```

Result of a fix run on 9 Dec 2026:

| | Before | After |
|---|---|---|
| Known vulnerabilities | 33 in 5 of 6 packages | 0 |
| At or above CVSS 7.0 | 14 (and 5 without a score) | 0 |
| Highest CVSS | 9.8 (PyYAML: CVE-2020-1747, CVE-2020-14343) | none |
| Gate | fail | pass |
| Tests on the upgraded versions | | failed at first; 6 of 6 passed after the AI repaired 2 files |

What the impact check proved, by undoing each change:

| Upgrade | Effect on the app | Evidence |
|---|---|---|
| PyYAML 5.3 → 6.0.4 | code change needed | without it: `TypeError: load() missing 1 required positional argument: 'Loader'` |
| Jinja2 2.11.2 → 3.1.6 | code change needed | without it: `ImportError: cannot import name 'Markup' from 'jinja2'` |
| requests 2.19.1 → 2.34.2 | no change needed | tests pass |
| sqlparse 0.4.1 → 0.6.1 | no change needed | tests pass |
| urllib3 1.23 → 2.8.0 | not imported by the app | installed for requests |
| MarkupSafe 1.1.1 → 3.0.4 | used by the Jinja2 fix | replaces the import that broke |

## Running it

```bat
pip install -r part3-devsecops\requirements.txt
python part3-devsecops\pipeline.py scan
python part3-devsecops\pipeline.py fix
python part3-devsecops\pipeline.py fix --apply
```

| Option | Meaning |
|---|---|
| `--project PATH` | the folder with `requirements.txt` and `tests/` (default: `demo-app`) |
| `--threshold 7.0` | the CVSS limit |
| `--apply` | write the fix back into the project |
| `--no-ai` | no AI repair and no AI text in the report |
| `--offline` | use cached lookups only |
| `--no-report` | skip the HTML report |

Exit codes: `0` gate passes (or the fix made it pass), `1` gate fails, `2` the databases could not be reached or no usable Python was found, so nothing was decided.

Each run writes `out/devsecops_<command>_<time>.json`, an HTML report in `reports/`, and for a successful fix `out/pr_body.md` and `out/fix.diff`.

An NVD API key is optional but makes lookups about ten times faster (NVD allows one request every 6.5 s without a key, 0.7 s with one). Put it in `.env` as `NVD_API_KEY`. Lookups are cached in `.cache/` for a week.

## In GitHub Actions (`.github/workflows/devsecops.yml`)

| Trigger | What runs |
|---|---|
| push or pull request that touches `part3-devsecops/` | agents 1 and 2 and the gate. The job fails at CVSS 7.0 or above, so a vulnerable dependency can't be merged unnoticed. |
| **Run workflow → fix** (manual) | all four agents with `--apply`, then a pull request from a `diq/security-fix-<run>` branch with the evidence table as its description. The gate then runs again on that branch. |

Both upload the report as a build artifact.

The red ✗ next to commits on `main` is this gate working as intended: the demo project on `main` is pinned to vulnerable versions on purpose, so every scan there fails. The agents' fix is in [pull request #1](https://github.com/riavinod10/DiagnostIQ/pull/1), where the gate passes.

Repository settings it needs:

- **Secrets:** `LLM_API_KEY` (a Groq API key, for the AI repair and report text) and optionally `NVD_API_KEY`
- **Settings → Actions → General → Workflow permissions:** "Read and write permissions" and "Allow GitHub Actions to create and approve pull requests"

## Limits

- Python projects with a pinned `requirements.txt` only.
- A fix is only as trustworthy as the project's tests. The pull request says how many tests passed, and the impact check only proves what the tests cover.
- The AI repair may fail on large breaking changes; then the run reports each attempt and nothing is applied.
- Known vulnerabilities only: OSV and NVD list what has been disclosed.
