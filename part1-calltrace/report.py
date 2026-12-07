import argparse
import base64
import io
import json
import os
import sys
from datetime import datetime
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import markdown
from jinja2 import Environment, FileSystemLoader, select_autoescape

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from common.llm import ask_or_fallback

OUT_DIR = HERE / "out"
REPORTS_DIR = HERE / "reports"
TEMPLATES_DIR = HERE / "templates"

INK, INK_2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
BLUE, ORANGE, AQUA = "#257de0", "#f47230", "#00b894"
CAT_COLORS = {
    "file": "#257de0", "registry": "#f47230", "memory": "#00b894", "module": "#f2a600",
    "thread": "#ee7fac", "network": "#6a4ce2", "ui": "#008a17",
}

SYSTEM_PROMPT = (
    "You are a performance engineer explaining what a Windows application did while it was traced. "
    "You are given counts and timings of the Windows system calls the app made. Use only the numbers provided; "
    "never invent functions, values or causes. Explain clearly for a technical reader. Remember that time spent in "
    "GetMessageW or other waiting calls means the app was idle waiting for input, not doing slow work."
)


def style(ax):
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(AXIS)
    ax.tick_params(colors=INK_2, labelsize=8, length=0)
    ax.set_axisbelow(True)


def uri(fig):
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=144, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def fmt_ms(ms):
    if ms >= 1000:
        return f"{ms / 1000:.1f} s"
    if ms >= 1:
        return f"{ms:.1f} ms"
    return f"{ms * 1000:.0f} µs"


def chart_timeline(tl):
    fig, ax = plt.subplots(figsize=(9, 2.5))
    style(ax)
    secs = [t["s"] for t in tl]
    ax.bar(secs, [t["calls"] for t in tl], color=BLUE, width=0.85, label="system calls")
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_xlabel("seconds since attach", fontsize=8, color=INK_2)
    ax.set_ylabel("calls", fontsize=8, color=INK_2)
    ax.set_title("System calls per second", loc="left", fontsize=10, color=INK)
    ax.set_xlim(-0.5, (secs[-1] if secs else 0) + 0.5)
    ax2 = ax.twiny()
    ax2.set_xticks([])
    return uri(fig)


def chart_busy_wait(tl):
    fig, ax = plt.subplots(figsize=(9, 2.2))
    style(ax)
    secs = [t["s"] for t in tl]
    ax.bar(secs, [t["busy_ms"] for t in tl], color=ORANGE, width=0.85, label="active (working)")
    ax.bar(secs, [t["wait_ms"] for t in tl], bottom=[t["busy_ms"] for t in tl], color="#d7d7d7", width=0.85, label="waiting / idle")
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_xlabel("seconds since attach", fontsize=8, color=INK_2)
    ax.set_ylabel("ms", fontsize=8, color=INK_2)
    ax.set_title("Time spent working vs waiting, each second", loc="left", fontsize=10, color=INK)
    ax.legend(loc="upper right", fontsize=7, frameon=False, labelcolor=INK_2)
    ax.set_xlim(-0.5, (secs[-1] if secs else 0) + 0.5)
    return uri(fig)


def chart_categories(by_cat):
    items = [(v["label"], v["ms"], k) for k, v in by_cat.items() if v["ms"] > 0]
    if not items:
        return None
    items.reverse()
    fig, ax = plt.subplots(figsize=(9, max(1.4, 0.5 * len(items) + 0.6)))
    style(ax)
    ax.tick_params(axis="x", length=0)
    labels = [i[0] for i in items]
    vals = [i[1] for i in items]
    colors = [CAT_COLORS.get(i[2], BLUE) for i in items]
    bars = ax.barh(labels, vals, color=colors, height=0.6)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_xlabel("active system-call time (ms)", fontsize=8, color=INK_2)
    ax.set_title("Where active time went, by category", loc="left", fontsize=10, color=INK)
    for b, v in zip(bars, vals):
        ax.text(b.get_width(), b.get_y() + b.get_height() / 2, f"  {fmt_ms(v)}", va="center", fontsize=8, color=INK_2)
    ax.margins(x=0.12)
    return uri(fig)


def facts(analysis):
    lines = [
        f"Application: {analysis['process']}, traced for {analysis['duration_s']:.1f} seconds, "
        f"{analysis['hooked']} Windows functions watched.",
        f"It made {analysis['total_calls']} system calls ({analysis['calls_per_s']:.0f} per second). "
        f"Active system-call time was {analysis['work_ms']:.1f} ms; time in waiting/idle calls was {analysis['wait_ms']:.0f} ms.",
        "",
        "Active time by category:",
    ]
    for v in analysis["by_category"].values():
        mb = f", {v['bytes'] / 1048576:.1f} MB moved" if v["bytes"] else ""
        lines.append(f"- {v['label']}: {v['calls']} calls, {v['ms']:.1f} ms{mb}")
    lines += ["", "Busiest functions by active time:"]
    for a in analysis["top_by_time"][:6]:
        arg = f", slowest involved '{a['slowest_arg']}'" if a.get("slowest_arg") else ""
        lines.append(f"- {a['name']} ({a['label']}): {a['count']} calls, {a['total_ms']:.1f} ms total, "
                     f"{a['avg_ms'] * 1000:.1f} us average, {a['max_ms']:.1f} ms slowest, {a['failures']} failures{arg}")
    lines += ["", "Detector findings (must all be reflected):"]
    for f in analysis["findings"]:
        lines.append(f"- [{f['severity']}] {f['text']}")
    return "\n".join(lines)


def ai_narrative(analysis, use_ai):
    f = facts(analysis)
    prompt = (
        f"FACTS:\n{f}\n\n"
        "Write a short root-cause report in Markdown with exactly these sections:\n"
        "## What the app was doing\nTwo or three sentences: what kind of work this app did while traced "
        "(file access, registry, UI, memory, network), and whether it was mostly busy or mostly waiting for input.\n"
        "## Where the time went\nExplain the busiest functions and what they mean. If most time was in a waiting "
        "call like GetMessageW, say clearly that this is idle time, not a performance problem.\n"
        "## What to look at\nThree or four specific, practical bullets based only on the findings above. If the app "
        "was simply idle, say there is no performance problem to fix and what you would watch under heavier use.\n"
        "Use only numbers from the FACTS. Under 250 words."
    )
    if not use_ai:
        return None, f
    text = ask_or_fallback(prompt, SYSTEM_PROMPT, fallback="")
    if not text.strip() or text.startswith(" (") or "##" not in text:
        return None, f
    return text, f


def fallback_md(analysis):
    md = ["## What the app was doing",
          f"{analysis['process']} made {analysis['total_calls']} system calls in {analysis['duration_s']:.1f}s. "
          f"AI analysis was unavailable, so this lists the findings only.", "", "## Findings"]
    for f in analysis["findings"]:
        md.append(f"- **{f['severity']}**: {f['text']}")
    return "\n".join(md)


def main():
    parser = argparse.ArgumentParser(description="DiagnostIQ Trace: build an HTML report from an analysis JSON")
    parser.add_argument("analysis", nargs="?", help="*_analysis.json from analyze.py (default: latest)")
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
    analysis = json.loads(path.read_text(encoding="utf-8"))

    print("Building charts...")
    charts = {"timeline": chart_timeline(analysis["timeline"]) if analysis["timeline"] else None,
              "busy_wait": chart_busy_wait(analysis["timeline"]) if analysis["timeline"] else None,
              "categories": chart_categories(analysis["by_category"])}
    print("Asking the AI..." if not args.no_ai else "Skipping AI.")
    text, _ = ai_narrative(analysis, not args.no_ai)
    ai_used = text is not None
    narrative = markdown.markdown(text if ai_used else fallback_md(analysis), extensions=["sane_lists"])

    for a in analysis["top_by_time"] + analysis["top_by_count"] + analysis["slowest_single"]:
        a["total_fmt"] = fmt_ms(a["total_ms"])
        a["avg_fmt"] = fmt_ms(a["avg_ms"])
        a["max_fmt"] = fmt_ms(a["max_ms"])
        a["bytes_fmt"] = f"{a['bytes'] / 1048576:.1f} MB" if a["bytes"] >= 1048576 else (f"{a['bytes'] / 1024:.0f} KB" if a["bytes"] else "")

    env = Environment(loader=FileSystemLoader(TEMPLATES_DIR), autoescape=select_autoescape(["html"]))
    html = env.get_template("report.html").render(
        a=analysis,
        generated=datetime.now().strftime("%d %b %Y, %H:%M"),
        narrative=narrative,
        ai_used=ai_used,
        model=os.getenv("OLLAMA_MODEL", "") if os.getenv("LLM_PROVIDER", "ollama") == "ollama" else os.getenv("LLM_MODEL", ""),
        charts=charts,
        fmt_ms=fmt_ms,
    )
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out = Path(args.out) if args.out else REPORTS_DIR / (path.stem.replace("_analysis", "") + "_report.html")
    out.write_text(html, encoding="utf-8")
    print(f"Report saved to {out}")


if __name__ == "__main__":
    main()
