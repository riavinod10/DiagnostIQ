import argparse
import collections
import ctypes
import html
import json
import mimetypes
import os
import platform
import re
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import webbrowser
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import psutil

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
STATIC = HERE / "static"
P1 = ROOT / "part1-calltrace"
P2 = ROOT / "part2-sysmon"
CT_ETW = P1 / "etwtrace" / "ct-etw.exe"
P1_DEMO = P1 / "demo" / "demo_app.exe"
P1_OUT, P1_REPORTS = P1 / "out", P1 / "reports"
P2_SESSIONS, P2_REPORTS = P2 / "sessions", P2 / "reports"
P3 = ROOT / "part3-devsecops"
P3_DEMO, P3_REPORTS = P3 / "demo-app", P3 / "reports"
P3_DEMOS = {"demo": P3 / "demo-app", "demo-java": P3 / "demo-java", "demo-cpp": P3 / "demo-cpp"}
P3_MANIFESTS = [("requirements.txt", "Python"), ("requirements-prod.txt", "Python"), ("requirements/base.txt", "Python"),
                ("pom.xml", "Java"), ("build.gradle", "Java"), ("build.gradle.kts", "Java"),
                ("conanfile.txt", "C/C++"), ("conanfile.py", "C/C++"), ("vcpkg.json", "C/C++")]


def p3_language(project):
    for name, lang in P3_MANIFESTS:
        if (project / name).is_file():
            return lang
    return None
REPORT_DIRS = [P1_REPORTS, P2_REPORTS, P3_REPORTS]
IS_WINDOWS = platform.system() == "Windows"
FROZEN = getattr(sys, "frozen", False)
NO_WINDOW = subprocess.CREATE_NO_WINDOW if IS_WINDOWS else 0

sys.path.insert(0, str(P2))
sys.path.insert(0, str(ROOT))
import collector as p2collector
from common import relay

SETTINGS_DIR = Path(os.environ.get("APPDATA", str(Path.home()))) / "DiagnostIQ"
SETTINGS_FILE = SETTINGS_DIR / "settings.json"
DEFAULT_SETTINGS = {
    "ai_mode": "builtin",
    "api_base": "https://api.groq.com/openai/v1",
    "api_key": "",
    "api_model": "openai/gpt-oss-120b",
    "ollama_model": "llama3.2",
    "hide_username": True,
}
BROWSERS = {"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "arc.exe"}
HIDDEN = {"system idle process", "system", "registry", "memory compression", "secure system", "smss.exe", "csrss.exe",
          "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe", "fontdrvhost.exe", "dwm.exe", "lsaiso.exe"}

settings_lock = threading.Lock()


def load_settings():
    try:
        data = json.loads(SETTINGS_FILE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    return {**DEFAULT_SETTINGS, **{k: v for k, v in data.items() if k in DEFAULT_SETTINGS}}


def save_settings(data):
    with settings_lock:
        current = load_settings()
        for k, v in data.items():
            if k in DEFAULT_SETTINGS and isinstance(v, type(DEFAULT_SETTINGS[k])):
                current[k] = v
        SETTINGS_DIR.mkdir(parents=True, exist_ok=True)
        SETTINGS_FILE.write_text(json.dumps(current, indent=2), encoding="utf-8")
        return current


def builtin_source():
    if (ROOT / ".env").exists():
        return "env"
    return "relay" if relay.configured() else None


def ai_env(s):
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = "utf-8"
    if s["ai_mode"] == "builtin" and builtin_source() == "relay":
        env.update(relay.env())
    elif s["ai_mode"] == "own" and s["api_key"]:
        env.update(LLM_PROVIDER="api", LLM_API_BASE=s["api_base"], LLM_API_KEY=s["api_key"], LLM_MODEL=s["api_model"])
    elif s["ai_mode"] == "ollama":
        env.update(LLM_PROVIDER="ollama", OLLAMA_MODEL=s["ollama_model"])
    return env


def ai_flags(s):
    return ["--no-ai"] if s["ai_mode"] == "off" else []


def is_admin():
    if not IS_WINDOWS:
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def find_pdf_engines():
    names = [r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe"]
    roots = [os.environ.get(k) for k in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA")]
    found = []
    for n in names:
        for r in roots:
            if r and Path(r, n).exists() and str(Path(r, n)) not in found:
                found.append(str(Path(r, n)))
    for w in ("msedge", "chrome"):
        x = shutil.which(w)
        if x and x not in found:
            found.append(x)
    return found


def find_pdf_engine():
    e = find_pdf_engines()
    return e[0] if e else None


def last_error(text, default=""):
    lines = [l.strip() for l in (text or "").splitlines() if l.strip() and not l.strip().startswith("[PYI-")]
    return lines[-1] if lines else default


def py_cmd(script, *args):
    return [sys.executable, "--run", str(script), *args] if FROZEN else [sys.executable, "-u", str(script), *args]


def run_py(script, args, env, timeout=600):
    cmd = py_cmd(script, *args)
    p = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True, encoding="utf-8",
                       errors="replace", timeout=timeout, creationflags=NO_WINDOW)
    if p.returncode != 0:
        raise RuntimeError(last_error(p.stderr or p.stdout, f"{Path(script).name} failed"))
    return p.stdout


def last_path(text, suffix):
    for line in reversed(text.splitlines()):
        m = re.search(r"([A-Za-z]:\\[^\r\n]*?" + re.escape(suffix) + r"|/[^\r\n]*?" + re.escape(suffix) + r")", line)
        if m:
            return Path(m.group(1).strip())
    return None


PRINT_CSS = '@page { size:A4; margin:12mm 11mm; } @media print { html { -webkit-print-color-adjust:exact; print-color-adjust:exact; } body { background:#fff !important; font-size:13.5px; } .wrap { max-width:none; padding:0; } .hero { border-radius:12px; padding:24px 26px 66px; } .hero h1 { font-size:27px; } .kpis { grid-template-columns:repeat(4,1fr); gap:10px; margin-top:-44px; padding:0 14px; } .kpi { padding:12px 14px; } .kpi .v { font-size:23px; } section { margin-top:24px; } .card { padding:16px 18px; break-inside:auto; } .finding { padding:13px 15px; } .findings { grid-template-columns:1fr; gap:10px; } .chart { margin-top:10px; } .scroll { overflow:visible !important; } .scroll svg, svg[viewBox] { min-width:0 !important; max-width:100%; height:auto; } .finding, .kpi, .chart, tr, .verdict { break-inside:avoid; } .sh, .chart h3, summary { break-after:avoid; } .note, #tt { display:none !important; } details summary { padding:12px 18px; } details summary::after { display:none; } details .inner { overflow:visible !important; padding:0 14px 14px; } table { font-size:11px; table-layout:auto; } th { font-size:10px; padding:5px 6px; } td { padding:5px 6px; } td, td div, .mono { overflow-wrap:anywhere; word-break:break-word; } tbody tr:nth-child(n+41) { display:none; } details .inner:has(tbody tr:nth-child(41))::after { content:"The PDF shows the first 40 rows. Download the web page version for the full list."; display:block; margin-top:10px; font-size:11px; color:var(--ink-3); } footer { margin:26px 0 0; } }'


def make_pdf(report):
    report = Path(report)
    if not report.is_absolute():
        report = ROOT / report
    report = report.resolve()
    pdf = report.with_suffix(".pdf")
    fresh = max(report.stat().st_mtime, Path(__file__).stat().st_mtime)
    if pdf.exists() and pdf.stat().st_mtime >= fresh and pdf.stat().st_size > 1000:
        return pdf
    engines = find_pdf_engines()
    if not engines:
        raise RuntimeError("No PDF engine found. Install Microsoft Edge or Google Chrome.")
    page = report.read_text(encoding="utf-8")
    page = re.sub(r"<details(?![^>]*\bopen\b)", "<details open", page)
    css = "<style>" + PRINT_CSS + "</style>"
    page = page.replace("</head>", css + "</head>", 1)
    tmp = report.with_name(f".print_{report.stem}.html")
    tmp.write_text(page, encoding="utf-8")
    problems = []
    try:
        for engine in engines:
            for mode in ("--headless=new", "--headless"):
                pdf.unlink(missing_ok=True)
                profile = tempfile.mkdtemp(prefix="diq-pdf-")
                cmd = [engine, mode, "--disable-gpu", "--no-first-run", "--no-default-browser-check",
                       "--disable-extensions", "--do-not-de-elevate", f"--user-data-dir={profile}",
                       "--no-pdf-header-footer", "--virtual-time-budget=4000", f"--print-to-pdf={pdf}",
                       tmp.resolve().as_uri()]
                if not IS_WINDOWS:
                    cmd.insert(1, "--no-sandbox")
                detail = ""
                try:
                    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                                       timeout=120, creationflags=NO_WINDOW)
                    lines = [l for l in (p.stderr + "\n" + p.stdout).splitlines() if l.strip()]
                    detail = f"exit code {p.returncode}" + (f", {lines[-1].strip()[:160]}" if lines else "")
                except subprocess.TimeoutExpired:
                    detail = "timed out after 2 minutes"
                last = -1
                for _ in range(60):
                    size = pdf.stat().st_size if pdf.exists() else -1
                    if size > 1000 and size == last:
                        break
                    last = size
                    time.sleep(0.25)
                shutil.rmtree(profile, ignore_errors=True)
                if pdf.exists() and pdf.stat().st_size > 1000:
                    return pdf
                problems.append(f"{Path(engine).stem} {mode}: {detail or 'no file was written'}")
    finally:
        tmp.unlink(missing_ok=True)
    raise RuntimeError("The PDF could not be created. " + " | ".join(problems))


class Live:
    METRICS = {
        "cpu": {"min_jump": 15.0},
        "mem": {"min_jump": 5.0},
        "disk": {"min_jump": 5.0},
        "net": {"min_jump": 1.0},
    }
    VERB = {"cpu": "CPU jumped to", "mem": "Memory rose to", "disk": "Disk jumped to", "net": "Network jumped to"}
    UNIT = {"cpu": "%", "mem": "%", "disk": "MB/s", "net": "MB/s"}

    def __init__(self):
        self.lock = threading.Lock()
        self.rows = collections.deque(maxlen=900)
        self.noticed = collections.deque(maxlen=60)
        self.seq = 0
        self.started = datetime.now()
        P2_SESSIONS.mkdir(parents=True, exist_ok=True)
        for old in P2_SESSIONS.glob("live_*.csv"):
            try:
                old.unlink()
            except OSError:
                pass
        self.csv = P2_SESSIONS / f"live_{self.started:%Y%m%d_%H%M%S}.csv"
        self.col = p2collector.Collector(1.0, "8.8.8.8")
        threading.Thread(target=self.col.run, args=(self.csv, self.on_row), daemon=True).start()

    @staticmethod
    def fmt(k, v):
        if Live.UNIT[k] == "%":
            return f"{v:.0f}%"
        return f"{v:.1f} MB/s" if v < 10 else f"{v:.0f} MB/s"

    def unusual(self, k, v):
        hist = [r[k] for r in list(self.rows)[-30:]]
        if len(hist) < 8:
            return False, ""
        med = statistics.median(hist)
        mad = statistics.median([abs(x - med) for x in hist]) or 1e-6
        z = (v - med) / (1.4826 * mad)
        if z < 3.5 or v - med < self.METRICS[k]["min_jump"]:
            return False, ""
        q = sorted(hist)
        lo, hi = q[len(q) // 4], q[(3 * len(q)) // 4]
        if self.UNIT[k] == "%":
            usual = f"usually {lo:.0f}–{hi:.0f}%"
        elif hi < 0.05:
            usual = "usually near 0 MB/s"
        else:
            usual = f"usually {lo:.1f}–{hi:.1f} MB/s"
        return True, usual

    def on_row(self, row):
        r = {
            "cpu": float(row["cpu_pct"] or 0),
            "mem": float(row["mem_used_pct"] or 0),
            "disk": ((row["disk_read_kbps"] or 0) + (row["disk_write_kbps"] or 0)) / 1024,
            "net": ((row["net_sent_kbps"] or 0) + (row["net_recv_kbps"] or 0)) / 1024,
        }
        flags = {}
        with self.lock:
            when = datetime.now()
            for k in self.METRICS:
                hit, usual = self.unusual(k, r[k])
                flags[k] = hit
                if hit:
                    self.noticed.appendleft({"k": k, "text": f"{self.VERB[k]} {self.fmt(k, r[k])}", "usual": usual,
                                             "time": when.strftime("%H:%M:%S")})
            self.seq += 1
            self.rows.append({**r, "seq": self.seq, "time": when.strftime("%H:%M:%S"), "flags": flags})

    def since(self, seq):
        with self.lock:
            rows = [r for r in self.rows if r["seq"] > seq]
            return {"rows": rows, "noticed": list(self.noticed), "started": self.started.isoformat(timespec="seconds"),
                    "elapsed": int((datetime.now() - self.started).total_seconds())}

    def snapshot(self):
        now = datetime.now()
        sid = now.strftime("session_%Y%m%d_%H%M%S")
        csv_path = P2_SESSIONS / f"{sid}.csv"
        shutil.copyfile(self.csv, csv_path)
        rows = max(sum(1 for _ in open(csv_path, encoding="utf-8")) - 1, 0)
        meta = {
            "session_id": sid, "label": "Saved from the DiagnostIQ dashboard", "host": socket.gethostname(),
            "os": p2collector.os_name(), "cpu_count": psutil.cpu_count(),
            "total_mem_mb": round(psutil.virtual_memory().total / 1048576), "interval_s": 1.0,
            "target": "whole system", "ping_host": "8.8.8.8", "tcp_retrans_available": self.col.retrans.ok,
            "started_at": self.started.isoformat(timespec="seconds"), "stopped_at": now.isoformat(timespec="seconds"),
            "duration_s": round((now - self.started).total_seconds(), 1), "samples": rows, "csv": csv_path.name,
        }
        (P2_SESSIONS / f"{sid}.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
        return csv_path, rows


class Job:
    def __init__(self):
        self.lock = threading.Lock()
        self.state = {"state": "idle"}

    def get(self):
        with self.lock:
            return dict(self.state)

    def set(self, **kw):
        with self.lock:
            self.state.update(kw)

    def reset(self, **kw):
        with self.lock:
            self.state = kw

    def busy(self):
        return self.get().get("state") in ("running", "analyzing", "writing", "pdf")


class SaveJob(Job):
    def start(self, live):
        if self.busy():
            return False
        self.reset(state="running", step="Saving the readings", started=time.time())
        threading.Thread(target=self.work, args=(live,), daemon=True).start()
        return True

    def work(self, live):
        try:
            s = load_settings()
            env = ai_env(s)
            csv_path, rows = live.snapshot()
            if rows < 10:
                raise RuntimeError("Watch for at least 10 seconds before saving a report.")
            self.set(step="Looking for anything unusual")
            run_py(P2 / "detect.py", [str(csv_path)], env)
            analysis = csv_path.with_name(csv_path.stem + "_analysis.json")
            self.set(state="writing", step="Writing the report" + ("" if s["ai_mode"] == "off" else " with AI"))
            out = run_py(P2 / "report.py", [str(analysis), *ai_flags(s)], env)
            report = P2_REPORTS / f"{csv_path.stem}_report.html"
            if not report.exists():
                report = last_path(out, ".html") or report
            self.set(state="pdf", step="Making the PDF")
            pdf = make_pdf(report)
            self.set(state="done", step="Report ready", report=rel(report), pdf=rel(pdf))
        except Exception as e:
            self.set(state="error", step=str(e))


class TraceJob(Job):
    def start(self, req):
        if self.busy():
            return "A trace is already running."
        if not is_admin():
            return "Tracing needs administrator rights. Close DiagnostIQ and start it again as administrator."
        if not CT_ETW.exists():
            return "The tracer (ct-etw.exe) has not been built yet."
        seconds = int(req.get("seconds") or 0)
        args = [str(CT_ETW), "--json-status"]
        if req.get("launch"):
            args += ["--launch", req["launch"]]
            if req.get("args"):
                args += ["--args", req["args"]]
            label = Path(req["launch"]).name
        elif req.get("name"):
            args += ["--name", req["name"]]
            label = req.get("title") or req["name"]
        else:
            return "Choose an app to trace."
        if seconds > 0:
            args += ["--seconds", str(seconds)]
        self.stop_file = Path(tempfile.gettempdir()) / f"diq_stop_{os.getpid()}_{int(time.time())}"
        args += ["--stop-file", str(self.stop_file)]
        self.reset(state="running", label=label, seconds=seconds, t=0, file_ops=0, reg_ops=0, net=0,
                   alive=1, history=[], step="Starting the tracer")
        threading.Thread(target=self.work, args=(args,), daemon=True).start()
        return None

    def stop(self):
        if getattr(self, "stop_file", None) and self.get().get("state") == "running":
            self.stop_file.write_text("stop")

    def work(self, args):
        prev = {"file_ops": 0, "reg_ops": 0, "net": 0}
        try:
            p = subprocess.Popen(args, cwd=str(CT_ETW.parent), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                 text=True, encoding="utf-8", errors="replace", creationflags=NO_WINDOW)
            out_json = None
            for line in p.stdout:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    msg = json.loads(line)
                except ValueError:
                    continue
                kind = msg.get("type")
                if kind == "started":
                    self.set(step="Recording", pids=msg.get("pids", []))
                elif kind == "status":
                    cur = {"file_ops": msg["file_ops"], "reg_ops": msg["reg_ops"], "net": msg["net_sent"] + msg["net_recv"]}
                    st = self.get()
                    hist = (st.get("history") or [])[-299:] + [{k: max(cur[k] - prev[k], 0) for k in cur}]
                    prev = cur
                    self.set(t=msg["t"], alive=msg["alive"], history=hist, **cur)
                elif kind == "error":
                    raise RuntimeError(msg.get("message", "The tracer stopped with an error."))
                elif kind == "done":
                    out_json = msg.get("out")
            p.wait()
            if not out_json:
                raise RuntimeError("The tracer stopped before saving its results.")
            s = load_settings()
            env = ai_env(s)
            self.set(state="analyzing", step="Analysing what the app did")
            aargs = [out_json] + ([] if s["hide_username"] else ["--keep-paths"])
            run_py(P1 / "analyze_etw.py", aargs, env)
            analysis = str(Path(out_json).with_name(Path(out_json).stem + "_analysis.json"))
            self.set(state="writing", step="Writing the report" + ("" if s["ai_mode"] == "off" else " with AI"))
            out = run_py(P1 / "report_etw.py", [analysis, *ai_flags(s)], env)
            report = P1_REPORTS / (Path(out_json).stem + "_report.html")
            if not report.exists():
                report = last_path(out, ".html") or report
            a = json.loads(Path(analysis).read_text(encoding="utf-8"))
            lead = next((f for f in a["findings"] if f["severity"] in ("high", "medium")), None)
            self.set(state="done", step="Report ready", report=rel(report),
                     verdict=(f"{lead['title']}: {lead['metric']}" if lead else "No significant problems found"),
                     found=bool(lead))
        except Exception as e:
            self.set(state="error", step=str(e))
        finally:
            if getattr(self, "stop_file", None):
                self.stop_file.unlink(missing_ok=True)


def profile_result(a):
    lead = next((f for f in a["findings"] if f["severity"] == "high"), a["findings"][0] if a["findings"] else None)
    result = {
        "program": a["program"], "duration_ms": round(a["duration_s"] * 1000, 1), "events": a["events"],
        "functions": a["functions_shown"], "self_ms": round(a["total_self_ms"], 1), "cpu_ms": round(a["total_cpu_ms"], 1),
        "wait_ms": round(a.get("total_wait_ms", 0), 1), "overflow": a["events_overflow"],
        "top": [{"name": f["name"], "where": f"{f['file']}:{f['line']}" if f.get("file") else "", "count": f["count"],
                 "self_ms": round(f["self_ms"], 2), "cpu_ms": round(f["self_cpu_ms"], 2), "alloc": f.get("alloc_bytes", 0)}
                for f in a["top_by_self"][:7]],
        "findings": [{"severity": f["severity"], "title": f["title"], "function": f["function"], "metric": f["metric"]}
                     for f in a["findings"][:6]],
        "verdict": f"{lead['title']} in {lead['function']}: {lead['metric']}" if lead else "No significant problems found",
        "found": bool(lead and lead["severity"] in ("high", "medium")),
    }
    return result


def last_profile():
    found = []
    for folder in (P1_OUT, P1 / "demo"):
        if folder.is_dir():
            found += folder.glob("calltrace_*_analysis.json")
    for analysis in sorted(found, key=lambda p: p.stat().st_mtime, reverse=True):
        stem = analysis.name[:-len("_analysis.json")]
        report = P1_REPORTS / f"{stem}_report.html"
        if not report.exists():
            continue
        try:
            a = json.loads(analysis.read_text(encoding="utf-8"))
            result = profile_result(a)
        except (OSError, ValueError, KeyError):
            continue
        pdf = report.with_suffix(".pdf")
        return {"report": rel(report), "pdf": rel(pdf) if pdf.exists() else None, "when": analysis.stat().st_mtime, "result": result}
    return {}


class ProfileJob(Job):
    STEPS = ["Running the program", "Analysing every function call", "Writing the report"]
    SAVED = re.compile(r"\[calltrace\].*?Saved (.+\.json)\s*$")

    def start(self, req):
        if self.busy():
            return "A profile is already running."
        if req.get("program") in (None, "", "demo"):
            exe, label = P1_DEMO, "demo_app"
            if not exe.exists():
                return "The demo app has not been built yet. Run part1-calltrace\\demo\\build.bat."
        else:
            exe = Path(str(req["program"]).strip().strip('"')).expanduser()
            if not exe.is_file() or exe.suffix.lower() != ".exe":
                return "Choose a program (.exe) built with DiagnostIQ's library."
            label = exe.stem
        args = [a.strip('"') for a in re.findall(r'"[^"]*"|\S+', str(req.get("args") or ""))]
        self.reset(state="running", label=label, steps=self.STEPS, at=0, log=[], step=self.STEPS[0], started=time.time())
        threading.Thread(target=self.work, args=(exe, args), daemon=True).start()
        return None

    def stop(self):
        p = getattr(self, "proc", None)
        if p and p.poll() is None:
            self.stopped = True
            p.kill()

    def work(self, exe, args):
        self.stopped = False
        try:
            s = load_settings()
            env = ai_env(s)
            env["DIQ_TRACE_OUT"] = str(P1_OUT)
            P1_OUT.mkdir(parents=True, exist_ok=True)
            self.proc = p = subprocess.Popen([str(exe), *args], cwd=str(exe.parent), env=env, stdout=subprocess.PIPE,
                                             stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="replace",
                                             creationflags=NO_WINDOW)
            trace = None
            for raw in p.stdout:
                line = raw.rstrip()
                if not line.strip():
                    continue
                m = self.SAVED.search(line)
                if m:
                    trace = Path(m.group(1).strip())
                self.set(log=(self.get()["log"] + [line])[-40:])
            code = p.wait()
            self.proc = None
            if self.stopped:
                raise RuntimeError("Stopped before the program finished, so no function trace was written.")
            if not trace or not trace.exists():
                raise RuntimeError(f"{exe.name} finished (exit code {code}) without writing a function trace. "
                                   "The program has to be built with DiagnostIQ's library and call ct_start() and ct_stop().")
            self.set(state="analyzing", at=1, step=self.STEPS[1])
            run_py(P1 / "analyze_calls.py", [str(trace)], env)
            analysis = trace.with_name(trace.stem + "_analysis.json")
            self.set(state="writing", at=2, step=self.STEPS[2] + ("" if s["ai_mode"] == "off" else " with AI"))
            out = run_py(P1 / "report_calls.py", [str(analysis), *ai_flags(s)], env)
            report = P1_REPORTS / (trace.stem + "_report.html")
            if not report.exists():
                report = last_path(out, ".html") or report
            a = json.loads(analysis.read_text(encoding="utf-8"))
            pdf = None
            self.set(state="pdf", step="Making the PDF")
            try:
                pdf = rel(make_pdf(report))
            except Exception:
                pass
            result = profile_result(a)
            self.set(state="done", step="Report ready", report=rel(report), pdf=pdf, result=result)
        except Exception as e:
            self.set(state="error", step=str(e))
        finally:
            self.proc = None


class SecurityJob(Job):
    STEPS = {"scan": ["Reading the dependencies", "Looking up vulnerabilities and CVSS scores", "Writing the report"],
             "fix": ["Reading the dependencies", "Looking up vulnerabilities and CVSS scores", "Choosing safe versions",
                     "Upgrading, testing and repairing", "Writing the report"],
             "propose": ["Reading the dependencies", "Looking up vulnerabilities and CVSS scores", "Choosing safe versions",
                         "Writing the safe versions and re-scanning", "Writing the report"]}

    def start(self, req):
        if self.busy():
            return "A security check is already running."
        mode = "fix" if req.get("mode") == "fix" else "scan"
        if req.get("project") in (None, "") or req.get("project") in P3_DEMOS:
            project = P3_DEMOS.get(req.get("project") or "demo")
            label = project.name
        else:
            project = Path(str(req["project"]).strip().strip('"')).expanduser()
            if not project.is_dir():
                return "That folder doesn't exist."
            if not p3_language(project):
                return ("That folder has no dependency file to check. DiagnostIQ reads requirements.txt (Python), "
                        "pom.xml or build.gradle (Java), and conanfile.txt, conanfile.py or vcpkg.json (C/C++).")
            label = project.name
        language = p3_language(project)
        try:
            threshold = float(req.get("threshold") or 7.0)
        except ValueError:
            return "The CVSS limit must be a number."
        s = load_settings()
        args = py_cmd(P3 / "pipeline.py", mode, "--project", str(project), "--threshold", str(threshold),
                      *(["--apply"] if mode == "fix" and req.get("apply") else []), *ai_flags(s))
        steps = self.STEPS["propose" if mode == "fix" and language != "Python" else mode]
        self.reset(state="running", mode=mode, label=label, language=language, threshold=threshold, apply=bool(req.get("apply")),
                   steps=steps, at=0, lookups=0, log=[], step="Starting", started=time.time())
        threading.Thread(target=self.work, args=(args, ai_env(s)), daemon=True).start()
        return None

    def stop(self):
        p = getattr(self, "proc", None)
        if p and p.poll() is None:
            self.stopped = True
            p.kill()

    def work(self, args, env):
        self.stopped = False
        steps = self.get()["steps"]
        results = report = None
        try:
            self.proc = p = subprocess.Popen(args, cwd=str(ROOT), env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                             text=True, encoding="utf-8", errors="replace", creationflags=NO_WINDOW)
            for raw in p.stdout:
                line = raw.rstrip()
                if not line.strip():
                    continue
                st = self.get()
                upd = {"log": (st["log"] + [line])[-60:]}
                m = re.match(r"Agent (\d)", line)
                if m:
                    upd["at"] = min(int(m.group(1)) - 1, len(steps) - 2)
                    upd["step"] = steps[upd["at"]]
                if "NIST NVD lookup" in line:
                    upd["lookups"] = st["lookups"] + 1
                if line.startswith("Gate (CVSS"):
                    upd["gate_line"] = line
                if line.startswith("Results saved to"):
                    results = Path(line.split("Results saved to", 1)[1].strip())
                    upd.update(at=len(steps) - 1, step=steps[-1])
                if line.startswith("Report saved to"):
                    report = Path(line.split("Report saved to", 1)[1].strip())
                self.set(**upd)
            p.wait()
            if self.stopped:
                raise RuntimeError("Stopped before it finished.")
            if not results or not results.exists():
                raise RuntimeError(last_error("\n".join(self.get()["log"]), "The security check stopped without saving results."))
            r = json.loads(results.read_text(encoding="utf-8"))
            g, fix = r["before"]["gate"], r.get("fix")
            out = {"blocking": len(g["blocking"]), "total": len(r["before"]["vulns"]["findings"]), "worst": g["worst"],
                   "passed": g["passed"], "reason": g["reason"]}
            if fix:
                ga = fix.get("gate_after") or {}
                out.update(fixed=bool(fix["success"] and ga.get("passed")), fix_ok=fix["success"], applied=fix.get("applied"),
                           worst_after=ga.get("worst"), reason_after=ga.get("reason"),
                           files=[f for f in fix.get("files_changed", []) if not f.endswith(".txt")] if fix.get("verified", True) else [],
                           upgrades=len([p for p in r["plan"]["plans"] if p.get("target")]), verified=fix.get("verified", True),
                           manifest=Path(r["before"]["inventory"]["manifest"]).name, build_tools=fix.get("build_tools"),
                           still_open=len(ga.get("blocking", [])) + len(ga.get("unscored", [])))
            pdf = None
            if report and report.exists():
                self.set(state="pdf", step="Making the PDF")
                try:
                    pdf = rel(make_pdf(report))
                except Exception:
                    pdf = None
            self.set(state="done", step="Finished", report=rel(report) if report and report.exists() else None, pdf=pdf, result=out)
        except Exception as e:
            self.set(state="error", step=str(e))
        finally:
            self.proc = None


def rel(p):
    return Path(p).resolve().relative_to(ROOT).as_posix()


def safe_report(relpath):
    p = (ROOT / urllib.parse.unquote(relpath)).resolve()
    if p.suffix.lower() not in (".html", ".pdf") or not any(d.resolve() in p.parents for d in REPORT_DIRS) or not p.exists():
        return None
    return p


TS = re.compile(r"(\d{8})_(\d{6})")


def report_info(p):
    stem = p.stem.replace("_report", "")
    kind = ("trace" if stem.startswith(("etw_", "apitrace_")) else "profile" if stem.startswith("calltrace") else
            "monitor" if stem.startswith("session_") else "security" if stem.startswith("devsecops_") else "other")
    m = TS.search(stem)
    when = datetime.strptime(m.group(1) + m.group(2), "%Y%m%d%H%M%S") if m else datetime.fromtimestamp(p.stat().st_mtime)
    head = p.read_text(encoding="utf-8", errors="replace")[:800000]
    t = re.search(r"<title>(.*?)</title>", head, re.S)
    name = html.unescape(t.group(1)).split("·")[-1].strip() if t else stem
    tag = re.search(r'<span class="tag( [a-z]+)?">(.*?)</span>', head)
    found = bool(tag) and (tag.group(1) or "").strip() not in ("ok", "info")
    verdict_p = re.search(r'<div class="verdict">.*?<p>(.*?)</p>', head, re.S)
    verdict = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", html.unescape(verdict_p.group(1)))).strip() if verdict_p else ""
    if kind == "monitor":
        meta = P2_SESSIONS / f"{stem}.json"
        try:
            d = json.loads(meta.read_text(encoding="utf-8"))["duration_s"]
            title = f"This PC, {d / 60:.0f} min" if d >= 90 else f"This PC, {d:.0f} s"
        except (OSError, ValueError, KeyError):
            title = "This PC"
    elif kind == "trace":
        title = f"{name} traced"
    elif kind == "profile":
        title = f"{name} profiled"
    elif kind == "security":
        proposed = tag and tag.group(2) == "Fix proposed"
        title = f"{name} {'fix proposed' if proposed else 'fixed' if '_fix_' in stem and not found else 'fix attempt' if '_fix_' in stem else 'security scan'}"
    else:
        title = name
    label = {"trace": "Part 1 · app trace", "monitor": "Part 2 · system monitor", "profile": "Part 1 · function profile",
             "security": "Part 3 · dependency security"}.get(kind, "report")
    return {"path": rel(p), "title": title, "kind": kind, "label": label, "when": when.isoformat(timespec="seconds"),
            "found": found, "tag": tag.group(2) if tag else "", "verdict": verdict[:180],
            "pdf": p.with_suffix(".pdf").exists()}


def list_reports():
    items = []
    for d in REPORT_DIRS:
        if d.exists():
            for p in d.glob("*_report.html"):
                try:
                    items.append(report_info(p))
                except Exception:
                    pass
    return sorted(items, key=lambda r: r["when"], reverse=True)


_title_cache = {}


def windows_by_pid():
    out = {}
    if not IS_WINDOWS:
        return out
    try:
        import win32gui
        import win32process
    except ImportError:
        return out

    def cb(h, _):
        if win32gui.IsWindowVisible(h) and not win32gui.GetWindow(h, 4):
            title = win32gui.GetWindowText(h)
            if title:
                _, pid = win32process.GetWindowThreadProcessId(h)
                out.setdefault(pid, title)
        return True
    try:
        win32gui.EnumWindows(cb, None)
    except Exception:
        pass
    return out


def describe(exe):
    if not exe:
        return None
    if exe in _title_cache:
        return _title_cache[exe]
    desc = None
    try:
        import win32api
        lang, cp = win32api.GetFileVersionInfo(exe, "\\VarFileInfo\\Translation")[0]
        desc = win32api.GetFileVersionInfo(exe, f"\\StringFileInfo\\{lang:04x}{cp:04x}\\FileDescription") or None
    except Exception:
        pass
    _title_cache[exe] = desc
    return desc


def list_processes():
    me = os.getpid()
    wins = windows_by_pid()
    sysroot = os.environ.get("SystemRoot", r"C:\Windows").lower()
    groups = {}
    for p in psutil.process_iter(["pid", "name", "exe", "username"]):
        name = (p.info["name"] or "").strip()
        if not name or p.info["pid"] in (0, 4, me) or name.lower() in HIDDEN:
            continue
        g = groups.setdefault(name.lower(), {"name": name, "pids": [], "exe": None, "window": None, "user": False})
        g["pids"].append(p.info["pid"])
        g["exe"] = g["exe"] or p.info["exe"]
        g["user"] = g["user"] or bool(p.info["username"])
        if p.info["pid"] in wins and not g["window"]:
            g["window"] = wins[p.info["pid"]]
    out = []
    for g in groups.values():
        exe = g["exe"] or ""
        el = exe.lower()
        n = g["name"].lower()
        if n in BROWSERS:
            kind = "Browser"
        elif "\\windowsapps\\" in el:
            kind = "Microsoft Store app"
        elif not exe:
            kind = "Protected process"
        elif el.startswith(sysroot) and not g["window"]:
            kind = "Windows background process"
        elif g["window"]:
            kind = "Desktop app"
        else:
            kind = "Background process"
        title = describe(exe) if g["window"] or kind in ("Browser", "Microsoft Store app") else None
        out.append({"name": g["name"], "title": title or g["name"].rsplit(".", 1)[0], "count": len(g["pids"]),
                    "pids": g["pids"][:50], "kind": kind, "window": bool(g["window"]), "exe": exe})
    out.sort(key=lambda x: (not x["window"], x["kind"] != "Desktop app", x["title"].lower()))
    return out


def status():
    s = load_settings()
    return {
        "admin": is_admin(), "frozen": FROZEN, "tracer": CT_ETW.exists(), "profiler": P1_DEMO.exists(), "pdf_engine": find_pdf_engine(), "windows": IS_WINDOWS,
        "python": platform.python_version(), "host": socket.gethostname(),
        "builtin_ai": builtin_source() is not None, "builtin_source": builtin_source(), "ai_mode": s["ai_mode"],
        "folders": {"App traces and profiles": str(P1_REPORTS), "System monitor": str(P2_REPORTS), "Dependency security": str(P3_REPORTS)},
    }


def test_ai(s):
    env = ai_env(s)
    if s["ai_mode"] == "off":
        return {"ok": False, "message": "AI is turned off."}
    code = ("import sys,json;sys.path.insert(0,r'%s');from common import llm;"
            "print(json.dumps(llm.ask('Reply with exactly: ready', 'You are a test.', timeout=60)))") % str(ROOT)
    try:
        cmd = [sys.executable, "--exec", code] if FROZEN else [sys.executable, "-c", code]
        p = subprocess.run(cmd, cwd=str(ROOT), env=env, capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=135, creationflags=NO_WINDOW)
        if p.returncode == 0:
            reply = json.loads(p.stdout.strip().splitlines()[-1])
            return {"ok": True, "message": f"Connected. The model replied: {str(reply)[:80]}"}
        return {"ok": False, "message": last_error(p.stderr or p.stdout, "The test failed.")[:300]}
    except Exception as e:
        return {"ok": False, "message": str(e)[:300]}


LIVE = None
SAVE = SaveJob()
TRACE = TraceJob()
SECURITY = SecurityJob()
PROFILE = ProfileJob()


class Handler(BaseHTTPRequestHandler):
    server_version = "DiagnostIQ/1.0"

    def log_message(self, *a):
        pass

    def send_json(self, obj, code=200):
        body = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def send_file(self, path, download=None):
        data = Path(path).read_bytes()
        ctype = mimetypes.guess_type(str(path))[0] or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript",):
            ctype += "; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-cache")
        if download:
            self.send_header("Content-Disposition", f'attachment; filename="{download}"')
        self.end_headers()
        self.wfile.write(data)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        if not n:
            return {}
        try:
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except ValueError:
            return {}

    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        q = urllib.parse.parse_qs(u.query)
        path = u.path
        if path == "/api/live":
            return self.send_json(LIVE.since(int(q.get("since", ["0"])[0])))
        if path == "/api/save":
            return self.send_json(SAVE.get())
        if path == "/api/trace":
            return self.send_json(TRACE.get())
        if path == "/api/security":
            return self.send_json(SECURITY.get())
        if path == "/api/profile":
            return self.send_json(PROFILE.get())
        if path == "/api/profile/last":
            return self.send_json(last_profile())
        if path == "/api/processes":
            return self.send_json(list_processes())
        if path == "/api/reports":
            return self.send_json(list_reports())
        if path == "/api/settings":
            s = load_settings()
            s["api_key"] = ("•" * 8 + s["api_key"][-4:]) if s["api_key"] else ""
            return self.send_json(s)
        if path == "/api/status":
            return self.send_json(status())
        if path.startswith("/report/"):
            p = safe_report(path[len("/report/"):])
            return self.send_file(p) if p else self.send_error(404)
        if path == "/download":
            p = safe_report(q.get("path", [""])[0])
            if not p:
                return self.send_error(404)
            if q.get("as", ["html"])[0] == "pdf":
                try:
                    p = make_pdf(p)
                except Exception as e:
                    return self.send_json({"error": str(e)}, 500)
            return self.send_file(p, download=p.name.replace("_report", "-diagnostiq-report"))
        rel_path = "index.html" if path in ("/", "") else path.lstrip("/")
        f = (STATIC / rel_path).resolve()
        if STATIC.resolve() in f.parents and f.is_file():
            return self.send_file(f)
        return self.send_error(404)

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        data = self.body()
        if path == "/api/save":
            ok = SAVE.start(LIVE)
            return self.send_json({"ok": ok, **SAVE.get()}, 200 if ok else 409)
        if path == "/api/trace":
            err = TRACE.start(data)
            return self.send_json({"ok": not err, "error": err, **TRACE.get()}, 200 if not err else 400)
        if path == "/api/trace/stop":
            TRACE.stop()
            return self.send_json({"ok": True})
        if path == "/api/profile":
            err = PROFILE.start(data)
            return self.send_json({"ok": not err, "error": err, **PROFILE.get()}, 200 if not err else 400)
        if path == "/api/profile/stop":
            PROFILE.stop()
            return self.send_json({"ok": True})
        if path == "/api/security":
            err = SECURITY.start(data)
            return self.send_json({"ok": not err, "error": err, **SECURITY.get()}, 200 if not err else 400)
        if path == "/api/security/stop":
            SECURITY.stop()
            return self.send_json({"ok": True})
        if path == "/api/settings":
            if "api_key" in data and data["api_key"].startswith("•"):
                data.pop("api_key")
            s = save_settings(data)
            s["api_key"] = ("•" * 8 + s["api_key"][-4:]) if s["api_key"] else ""
            return self.send_json(s)
        if path == "/api/ai-test":
            s = load_settings()
            for k in ("ai_mode", "api_base", "api_model", "ollama_model"):
                if k in data:
                    s[k] = data[k]
            if data.get("api_key") and not data["api_key"].startswith("•"):
                s["api_key"] = data["api_key"]
            return self.send_json(test_ai(s))
        return self.send_error(404)


def open_browser(url):
    if IS_WINDOWS and is_admin():
        try:
            subprocess.Popen(["explorer.exe", url], creationflags=NO_WINDOW)
            return
        except OSError:
            pass
    webbrowser.open(url)


def main():
    global LIVE
    ap = argparse.ArgumentParser(description="DiagnostIQ dashboard")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()
    url = f"http://127.0.0.1:{args.port}/"
    ThreadingHTTPServer.allow_reuse_address = not IS_WINDOWS
    try:
        with socket.create_connection(("127.0.0.1", args.port), timeout=0.5):
            in_use = True
    except OSError:
        in_use = False
    try:
        if in_use:
            raise OSError("port in use")
        srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    except OSError:
        print(f"DiagnostIQ is already running at {url}")
        if not args.no_browser:
            open_browser(url)
        return
    LIVE = Live()
    print(f"DiagnostIQ dashboard running at {url}")
    print("Administrator: " + ("yes, app tracing is available" if is_admin() else "no, app tracing needs an administrator terminal"))
    print("Close this window to stop DiagnostIQ." if FROZEN else "Press Ctrl+C to stop.")
    if not args.no_browser:
        threading.Timer(0.8, lambda: open_browser(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        LIVE.col.stop()
        srv.server_close()


if __name__ == "__main__":
    main()
