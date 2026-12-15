# Part 3 · Is this project safe to ship?

An autonomous DevSecOps pipeline for Python, Java and C/C++ projects. Agents find every third-party library, look up each known vulnerability and its CVSS score at NIST, block the build at CVSS 7.0 or above, and move each vulnerable library to a safe version. For Python projects they go all the way: upgrade, re-test, repair the code if the upgrade broke it, re-scan and open a pull request.

| | Reads | Vulnerabilities from | Scan and fix |
|---|---|---|---|
| **Python** | `requirements.txt` | OSV, CVSS from NIST NVD | upgrades in a clean environment, runs the tests, AI repairs the code, re-scans |
| **Java** | `pom.xml`, `build.gradle`, `build.gradle.kts` | OSV (Maven), CVSS from NIST NVD | writes the smallest safe versions and re-scans; not built or tested |
| **C/C++** | `conanfile.txt`, `conanfile.py`, `vcpkg.json` | NIST NVD product records (CPE version ranges) | writes the smallest safe ConanCenter or vcpkg release and re-scans; not built or tested |

Java and C/C++ fixes are proposed rather than tested because building them needs a JDK and Maven or Gradle, or a compiler, CMake and Conan or vcpkg, and C/C++ projects have no standard way to run their tests. The report and the pull request text say so plainly.

It runs three ways: in the app (**Security**), from the command line, and in GitHub Actions on every push.

```mermaid
flowchart LR
  R[requirements.txt<br>pom.xml · build.gradle<br>conanfile · vcpkg.json] --> A1[1 · Inventory]
  A1 --> A2[2 · Vulnerabilities<br>OSV + NIST NVD]
  A2 --> G{CVSS gate<br>≥ 7.0?}
  G -- pass --> OK[build continues]
  G -- fail, scan --> STOP[build fails]
  G -- fail, fix --> A3[3 · Advisor<br>safe versions]
  A3 --> A4[4 · Remediator<br>Python: install, test, AI repair<br>Java, C/C++: write safe versions]
  A4 --> RS[re-scan]
  RS --> PR[pull request<br>+ report]
```

## The agents (`agents/`)

| Agent | File | What it does |
|---|---|---|
| 1 · Inventory | `inventory.py`, `manifests.py` | finds the project's dependency file and records the exact pinned version of every package. Maven `${property}` versions are resolved; versions left to a parent POM, a BOM or the vcpkg baseline are listed as not pinned. |
| 2 · Vulnerabilities | `vulns.py`, `sources.py`, `cpe.py`, `cvss31.py`, `versions.py` | Python and Java: queries the OSV database for every package version, then takes each vulnerability's CVSS score from NIST's National Vulnerability Database. Where NVD has no score of its own, it uses the one NVD publishes from the reporting organisation or GitHub, and says which. CVSS 3.1 vectors are scored with the official formula. C/C++: OSV has almost no data for Conan or vcpkg, so each library is looked up in NVD by its product name (for example `openssl` → `cpe:2.3:a:openssl:openssl`) and every CVE whose affected version range includes the pinned version is kept, with the score and the first fixed version from the same record. Libraries outside the list of about 40 common C/C++ libraries are reported as not checked, never as safe. |
| Gate | `gate.py` | fails when any score is at or above the limit (7.0 by default). A vulnerability with no published score also fails the gate, because an unknown risk should not pass silently. |
| 3 · Advisor | `advisor.py` | for each vulnerable package, finds the smallest version that fixes every known vulnerability and the latest stable release on PyPI, prefers the latest, and checks with `pip` that the whole new set installs together. It adds a package if one is needed to make the set install (MarkupSafe in the demo). |
| 3 · Advisor (Java, C/C++) | `advisor.py` | picks the smallest version that fixes every listed vulnerability. For C/C++ it reads ConanCenter's or vcpkg's list of real releases and picks the smallest release at or above that version, so the proposal can actually be installed. Guava's `-jre` or `-android` flavour is kept. |
| 4 · Remediator | `remediator.py`, `pyenv.py` | copies the project to a temporary folder, creates a clean virtual environment, installs the upgraded versions and runs the tests. If they fail, it gives the AI the failing output and the version changes and asks it to repair the **app's code, never the tests**, up to twice. If the latest versions can't be made to pass, it tries the smallest safe versions instead. Then it re-scans the upgraded set. |
| 4 · Fix and re-scan (Java, C/C++) | `proposer.py` | writes the safe versions into a copy of the dependency file (into the project too with `--apply`) and scans it again. If a proposed version still has a known vulnerability with a later fix, it moves that package up and checks again. |
| Impact check | `impact.py` | after a successful fix, undoes each code change on its own and re-runs the tests, so the pull request says *which* upgrade needed *which* change, with the actual error as evidence |

Nothing in the real project changes unless `--apply` is given (or **Write the fix into the project folder** is ticked in the app).

## The demo projects

| Folder | Language | Pinned to |
|---|---|---|
| `demo-app/` | Python | the six packages below, with six tests |
| `demo-java/` | Java (Maven) | Log4j 2.14.1 (Log4Shell), Jackson Databind 2.9.10.1, Commons Text 1.9, Guava 29.0-jre, JUnit 4.12 |
| `demo-cpp/` | C++ (Conan) | OpenSSL 1.1.1k, zlib 1.2.11, libcurl 7.79.1, libpng 1.6.37, SQLite 3.36.0, fmt 8.1.1 |

### The Python demo (`demo-app/`)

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

### The Java and C/C++ demos

Results of fix runs on 16 Dec 2026. The upgrades are proposed: the re-scan checks them, nothing builds them.

| | Java (`demo-java/pom.xml`) | C++ (`demo-cpp/conanfile.txt`) |
|---|---|---|
| Known vulnerabilities before | 61 in 6 of 6 packages | 145 in 5 of 6 libraries (fmt not checked) |
| At or above CVSS 7.0 | 48 | 77 |
| Highest CVSS | 10.0 (Log4j: CVE-2021-44228, Log4Shell) | 9.8 (OpenSSL, libcurl, zlib) |
| Upgrades proposed | 6 | 5, all real ConanCenter releases |
| After the proposed upgrade | no known vulnerabilities, gate passes | no known vulnerabilities, gate passes |

Two choices in the C++ fix are worth knowing. OpenSSL went from 1.1.1k to the 3.x line, because the 1.1.1 releases after 1.1.1w are only available under paid OpenSSL support and are not in ConanCenter; the report marks it as a major version change. Two zlib CVEs have no fixed version in NIST's records, only "after 1.2.12" and "after 1.3.1.2", so the advisor chose the next ConanCenter release past both.

CVE scores looked up during these runs ship with the app in `seed/nvd_scores.json` (93 CVEs). A CVE found there is not looked up at NIST again, which makes the first scan of a demo take seconds instead of minutes; any CVE not in it is looked up live.

## Running it

```bat
pip install -r part3-devsecops\requirements.txt
python part3-devsecops\pipeline.py scan
python part3-devsecops\pipeline.py fix
python part3-devsecops\pipeline.py fix --apply
python part3-devsecops\pipeline.py scan --project part3-devsecops\demo-java
python part3-devsecops\pipeline.py fix --project part3-devsecops\demo-cpp
python -m pytest part3-devsecops\tests
```

| Option | Meaning |
|---|---|
| `--project PATH` | the project folder (default: `demo-app`). Python projects need `tests/` for the fix. |
| `--threshold 7.0` | the CVSS limit |
| `--apply` | write the fix back into the project |
| `--no-ai` | no AI repair and no AI text in the report |
| `--offline` | use cached lookups only |
| `--no-report` | skip the HTML report |

Exit codes: `0` gate passes (or the fix made it pass), `1` gate fails, `2` the databases could not be reached or no usable Python was found, so nothing was decided.

Each run writes `out/devsecops_<command>_<time>.json`, an HTML report in `reports/`, and for a successful fix `out/pr_body.md` and `out/fix.diff`. A Java or C/C++ fix also leaves the proposed dependency file in `out/proposed/`.

An NVD API key is optional but makes lookups about ten times faster (NVD allows one request every 6.5 s without a key, 0.7 s with one). Put it in `.env` as `NVD_API_KEY`. Lookups are cached in `.cache/` for a week.

## In GitHub Actions (`.github/workflows/devsecops.yml`)

| Trigger | What runs |
|---|---|
| push or pull request that touches `part3-devsecops/` | agents 1 and 2 and the gate, once for each demo project (Python, Java, C/C++). The job fails at CVSS 7.0 or above, so a vulnerable dependency can't be merged unnoticed. |
| **Run workflow → fix** (manual) | all four agents on the Python demo with `--apply`, then a pull request from a `diq/security-fix-<run>` branch with the evidence table as its description. The gate then runs again on that branch. |

Both upload the report as a build artifact.

The red ✗ next to commits on `main` is this gate working as intended: the demo projects on `main` are pinned to vulnerable versions on purpose, so every scan there fails. The agents' fix is in [pull request #1](https://github.com/riavinod10/DiagnostIQ/pull/1), where the gate passes.

Repository settings it needs:

- **Secrets:** `LLM_API_KEY` (a Groq API key, for the AI repair and report text) and optionally `NVD_API_KEY`
- **Settings → Actions → General → Workflow permissions:** "Read and write permissions" and "Allow GitHub Actions to create and approve pull requests"

## Limits

- Pinned versions only. A version left to a Maven parent or BOM, a Gradle variable or the vcpkg baseline is listed as not pinned.
- C/C++ libraries are matched to NIST records by name, using a list of about 40 common libraries in `cpe.py`. Others are reported as not checked. Libraries copied into the source tree have no version on record, so no dependency scanner can see them.
- NIST records sometimes give only the last affected version, not the first fixed one. Then the fix is "a version newer than X", and the advisor needs ConanCenter's or vcpkg's release list to pick one.
- Java and C/C++ fixes are not built or tested here; the project's own build and tests have to confirm them.
- A Python fix is only as trustworthy as the project's tests. The pull request says how many tests passed, and the impact check only proves what the tests cover.
- The AI repair may fail on large breaking changes; then the run reports each attempt and nothing is applied.
- Known vulnerabilities only: OSV and NVD list what has been disclosed.
