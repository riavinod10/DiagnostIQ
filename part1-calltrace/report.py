import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path

import markdown
from jinja2 import Environment, FileSystemLoader, select_autoescape

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from common.llm import ask_or_fallback
from common import theme
from common import svgcharts as sc

OUT_DIR = HERE / "out"
REPORTS_DIR = HERE / "reports"
TEMPLATES_DIR = HERE / "templates"

CAT_COLOR = {
    "file": sc.SERIES[0], "registry": sc.SERIES[1], "memory": sc.SERIES[2], "module": sc.SERIES[3],
    "thread": sc.SERIES[4], "network": sc.SERIES[5], "ui": sc.SERIES[6], "wait": sc.OTHER,
}
ACTIVITY = "#7c3aed"

SYSTEM_PROMPT = (
    "You are a performance engineer explaining what a Windows application did while it was traced. "
    "You are given counts and timings of the Windows system calls the app made. Use only the numbers provided; "
    "never invent functions, values or causes. Time spent in GetMessageW or other waiting calls means the app was "
    "idle waiting for input, not doing slow work."
)


def fmt_ms(v):
    if v <= 0:
        return "0 ms"
    if v >= 1000:
        return f"{v / 1000:.1f} s"
    return f"{v:.1f} ms" if v >= 1 else f"{v * 1000:.0f} µs"


def fmt_us(v):
    if v >= 1000:
        return f"{v / 1000:.1f} ms"
    return f"{v:.0f} µs" if v >= 1 else f"{v * 1000:.0f} ns"


def fmt_count(v):
    if v >= 1_000_000:
        return f"{v / 1_000_000:.1f}M"
    if v >= 1000:
        return f"{v / 1000:.0f}k"
    return f"{v:.0f}"


def build_charts(a):
    charts = {}
    segs = [(v["label"], v["ms"], CAT_COLOR.get(k, sc.OTHER)) for k, v in a["by_category"].items() if v["ms"] > 0]
    charts["share"] = sc.share_bar(segs, fmt_ms, "Active system-call time by category") if segs else None

    tl = a.get("timeline", [])
    if tl:
        charts["activity"] = sc.columns([t["s"] for t in tl], [t["calls"] for t in tl], ACTIVITY,
                                        lambda v: f"{v:,.0f} calls", lambda v: f"{v:.0f}s",
                                        "System calls per second", x_label="seconds since attach")

    rows = [(f["name"], f["total_ms"], CAT_COLOR.get(f["category"], sc.OTHER)) for f in a["top_by_time"][:10] if f["total_ms"] > 0]
    charts["top"] = sc.hbar(rows, fmt_ms, "Busiest Windows calls by time")

    pts = [(f["name"], f["count"], max(f["avg_ms"] * 1000, 0.001), f["total_ms"], CAT_COLOR.get(f["category"], sc.OTHER))
           for f in a["top_by_count"][:10] if f["count"] > 0 and f["total_ms"] > 0]
    charts["bubble"] = sc.bubble(pts, "number of calls (log scale)", "time per call (log scale)", fmt_count, fmt_us, fmt_ms,
                                 guides=(1000, 1000),
                                 quadrants=("Few calls, each slow → a stall risk",
                                            "Many calls, each cheap → call volume adds up"),
                                 label="Calls versus time per call") if len(pts) > 1 else None
    return charts


def facts(a):
    lines = [
        f"Application: {a['process']}, traced for {a['duration_s']:.1f} seconds, {a['hooked']} Windows functions watched.",
        f"It made {a['total_calls']:,} system calls ({a['calls_per_s']:.0f} per second). Active system-call time was "
        f"{fmt_ms(a['work_ms'])}; time in waiting/idle calls was {fmt_ms(a['wait_ms'])}.",
        "",
        "Active time by category:",
    ]
    for v in a["by_category"].values():
        mb = f", {v['bytes'] / 1048576:.1f} MB moved" if v["bytes"] else ""
        lines.append(f"- {v['label']}: {v['calls']:,} calls, {fmt_ms(v['ms'])}{mb}")
    lines += ["", "Busiest Windows calls by active time (already ranked):"]
    for f in a["top_by_time"][:6]:
        arg = f", slowest involved '{f['slowest_arg']}'" if f.get("slowest_arg") else ""
        lines.append(f"- {f['name']} ({f['label']}): {f['count']:,} calls, {fmt_ms(f['total_ms'])} total, "
                     f"{fmt_ms(f['max_ms'])} slowest, {f['failures']} failures{arg}")
    lines += ["", "Detector findings (mention every one):"]
    for f in a["findings"]:
        lines.append(f"- {f.get('title', f['kind'])} ({f['severity']}): {f['text']}")
    return "\n".join(lines)


def narrative(a, use_ai):
    prompt = (
        f"FACTS:\n{facts(a)}\n\n"
        "Write a short report in Markdown with exactly these three sections and nothing else:\n"
        "## What the app was doing\nTwo or three sentences: what kind of work it did (files, registry, UI, memory, network) "
        "and whether it was mostly busy or mostly waiting for input.\n"
        "## Where the time went\nExplain the busiest calls and what they mean. If most time was in a waiting call such as "
        "GetMessageW, say clearly that this is idle time, not a performance problem.\n"
        "## What to look at\nThree specific bullets based only on the findings. If the app was simply idle, say there is "
        "nothing to fix and what you would watch under heavier use.\n"
        "Use only numbers from the FACTS. Under 230 words."
    )
    if not use_ai:
        return None
    text = ask_or_fallback(prompt, SYSTEM_PROMPT, fallback="")
    if not text.strip() or text.startswith(" (") or "##" not in text:
        return None
    return text


def fallback_md(a):
    md = ["## What the app was doing",
          f"{a['process']} made {a['total_calls']:,} system calls in {a['duration_s']:.1f} s. "
          f"AI analysis was unavailable, so the findings are listed below.", "", "## Findings"]
    for f in a["findings"]:
        md.append(f"- **{f.get('title', f['kind'])}**: {f['text']}")
    return "\n".join(md)


def main():
    parser = argparse.ArgumentParser(description="DiagnostIQ Trace (Mode B): build the HTML report for an API trace")
    parser.add_argument("analysis", nargs="?", help="apitrace_*_analysis.json from analyze.py (default: latest)")
    parser.add_argument("--no-ai", action="store_true")
    parser.add_argument("--out")
    args = parser.parse_args()

    if args.analysis:
        path = Path(args.analysis)
    else:
        files = sorted(OUT_DIR.glob("apitrace_*_analysis.json"), key=lambda p: p.stat().st_mtime)
        path = files[-1] if files else None
    if not path or not path.exists():
        sys.exit("No analysis JSON found. Run analyze.py first.")
    a = json.loads(path.read_text(encoding="utf-8"))

    print("Building charts...")
    charts = build_charts(a)
    print("Skipping AI." if args.no_ai else "Asking the AI (this can take a minute)...")
    text = narrative(a, not args.no_ai)
    ai_used = text is not None
    narr = markdown.markdown(text if ai_used else fallback_md(a), extensions=["sane_lists"])

    seen = {}
    for f in a["top_by_time"] + a["top_by_count"]:
        f["color"] = CAT_COLOR.get(f["category"], sc.OTHER)
        f["total_fmt"] = fmt_ms(f["total_ms"])
        f["avg_fmt"] = fmt_us(f["avg_ms"] * 1000)
        f["max_fmt"] = fmt_ms(f["max_ms"])
        f["bytes_fmt"] = (f"{f['bytes'] / 1048576:.1f} MB" if f["bytes"] >= 1048576 else
                          (f"{f['bytes'] / 1024:.0f} KB" if f["bytes"] else ""))
        seen[f["name"]] = f
    all_calls = sorted(seen.values(), key=lambda f: -f["total_ms"])
    names = {f["name"]: f for f in all_calls}
    for x in a["findings"]:
        x.setdefault("title", x["kind"].replace("_", " ").title())
        x.setdefault("function", "")
        x.setdefault("metric", "")
        x.setdefault("location", "")
        fn = names.get(x["function"])
        x["color"] = fn["color"] if fn else sc.OTHER

    lead = next((f for f in a["findings"] if f["severity"] in ("high", "medium")), None)
    idle = next((f for f in a["findings"] if f["kind"] == "wait_bound"), None)
    busy_pct = a["work_ms"] / (a["work_ms"] + a["wait_ms"]) * 100 if (a["work_ms"] + a["wait_ms"]) else 0
    env = Environment(loader=FileSystemLoader([TEMPLATES_DIR, HERE.parent / "common" / "templates"]),
                      autoescape=select_autoescape(["html"]))
    env.globals["font_css"] = theme.font_css()
    html = env.get_template("report.html").render(
        a=a, lead=lead, idle=idle, busy_pct=busy_pct, charts=charts, narrative=narr, ai_used=ai_used, calls=all_calls,
        model=os.getenv("OLLAMA_MODEL", "") if os.getenv("LLM_PROVIDER", "ollama") == "ollama" else os.getenv("LLM_MODEL", ""),
        generated=datetime.now().strftime("%d %b %Y, %H:%M"), fmt_ms=fmt_ms,
        cat_legend=[(v["label"], CAT_COLOR.get(k, sc.OTHER)) for k, v in a["by_category"].items()])
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out = Path(args.out) if args.out else REPORTS_DIR / (path.stem.replace("_analysis", "") + "_report.html")
    out.write_text(html, encoding="utf-8")
    print(f"Report saved to {out}")


if __name__ == "__main__":
    main()
