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

REPORTS_DIR = HERE / "reports"
TEMPLATES_DIR = HERE / "templates"

INK, INK_2, GRID, AXIS = "#191919", "#666666", "#e7e7e7", "#c2c2c2"
FLAME = ["#f47230", "#f2a600", "#ee7fac", "#e76624", "#f18a59", "#dc8a3d", "#e8a04f"]

SYSTEM_PROMPT = (
    "You are a performance engineer explaining a function-level profile of a C program. You are given each function's "
    "call count, self-time (time in the function's own code), inclusive-time (including functions it calls), and memory "
    "allocated and freed. Use only the numbers given; never invent functions or values. Self-time shows where the "
    "program spends its own time. Remember that a single long call with nothing underneath it may be heavy computation "
    "OR a blocking wait, and timing alone cannot distinguish them."
)


def style(ax):
    for s in ("top", "right", "left"):
        ax.spines[s].set_visible(False)
    ax.spines["bottom"].set_color(AXIS)
    ax.tick_params(colors=INK_2, labelsize=8, length=0)
    ax.set_axisbelow(True)


def fmt_ms(v):
    return f"{v / 1000:.2f} s" if v >= 1000 else (f"{v:.1f} ms" if v >= 1 else f"{v * 1000:.0f} µs")


def chart_self(funcs):
    items = [(f["name"], f["self_ms"]) for f in funcs[:10] if f["self_ms"] > 0][::-1]
    if not items:
        return None
    fig, ax = plt.subplots(figsize=(9, max(1.6, 0.5 * len(items) + 0.5)))
    style(ax)
    ax.tick_params(axis="x", length=0)
    bars = ax.barh([i[0] for i in items], [i[1] for i in items], color="#257de0", height=0.62)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_xlabel("self-time (ms)", fontsize=8, color=INK_2)
    ax.set_title("Functions by self-time (own CPU/wall time)", loc="left", fontsize=10, color=INK)
    for b, i in zip(bars, items):
        ax.text(b.get_width(), b.get_y() + b.get_height() / 2, f"  {fmt_ms(i[1])}", va="center", fontsize=8, color=INK_2)
    ax.margins(x=0.14)
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=144, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def build_tree(flame):
    roots = {}
    for g in flame:
        parts = g["stack"].split(";")
        val = g["self_ms"]
        level = roots
        node = None
        for p in parts:
            node = level.setdefault(p, {"name": p, "self": 0.0, "incl": 0.0, "children": {}})
            node["incl"] += val
            level = node["children"]
        if node:
            node["self"] += val
    return roots


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def flame_svg(flame):
    roots = build_tree(flame)
    if not roots:
        return None
    total = sum(n["incl"] for n in roots.values())
    if total <= 0:
        return None
    W, ROW, PAD = 900, 21, 2
    rects = []
    max_depth = [0]

    def draw(nodes, x0, depth):
        x = x0
        for name in sorted(nodes, key=lambda k: -nodes[k]["incl"]):
            n = nodes[name]
            w = n["incl"] / total * W
            if w < 0.5:
                x += w
                continue
            max_depth[0] = max(max_depth[0], depth)
            color = FLAME[(depth + len(name)) % len(FLAME)]
            label = ""
            if w > 46:
                txt = f"{name} ({fmt_ms(n['incl'])})"
                maxchars = int(w / 6.2)
                label = txt if len(txt) <= maxchars else (txt[:max(1, maxchars - 1)] + "…")
            rects.append((x, depth * ROW, max(w - PAD, 1), ROW - PAD, color, label, name, n["incl"], n["self"]))
            draw(n["children"], x, depth + 1)
            x += w

    draw(roots, 0, 0)
    height = (max_depth[0] + 1) * ROW + 2
    parts = [f'<svg viewBox="0 0 {W} {height}" width="100%" xmlns="http://www.w3.org/2000/svg" '
             f'font-family="Segoe UI, system-ui, sans-serif" style="min-width:640px">']
    for x, y, w, h, color, label, name, incl, self in rects:
        parts.append(f'<g><title>{esc(name)}\ninclusive {fmt_ms(incl)}, self {fmt_ms(self)}</title>'
                     f'<rect x="{x:.1f}" y="{y}" width="{w:.1f}" height="{h}" rx="2" fill="{color}" '
                     f'stroke="#ffffff" stroke-width="1"/>')
        if label:
            parts.append(f'<text x="{x + 4:.1f}" y="{y + h - 6}" font-size="11" fill="#191919">{esc(label)}</text>')
        parts.append("</g>")
    parts.append("</svg>")
    return "".join(parts)


def facts(a):
    lines = [
        f"Program: {a['program']}, traced {a['duration_s']:.2f}s, {a['events']:,} function-enter/exit events, "
        f"{a['functions_shown']} functions shown ({a['functions_hidden']} system functions hidden). "
        f"Total self-time {a['total_self_ms']:.1f} ms."
        + (" NOTE: the event buffer overflowed, so later activity is missing." if a["events_overflow"] else ""),
        "",
        "Functions by self-time:",
    ]
    for f in a["top_by_self"][:8]:
        net = f["alloc_bytes"] - f["freed_bytes"]
        mem = f", allocated {f['alloc_bytes'] / 1024:.0f} KB / freed {f['freed_bytes'] / 1024:.0f} KB (net {net / 1024:+.0f} KB)" if f["alloc_bytes"] else ""
        lines.append(f"- {f['name']} ({f['file']}:{f['line']}): {f['count']:,} calls, self {f['self_ms']:.1f} ms, "
                     f"inclusive {f['incl_ms']:.1f} ms, max {f['max_ms']:.2f} ms{mem}")
    if a["hot_path"]:
        lines += ["", f"Hottest single path: {a['hot_path']['stack']} ({a['hot_path']['self_ms']:.1f} ms of self-time)."]
    lines += ["", "Detector findings (reflect all of them):"]
    for f in a["findings"]:
        lines.append(f"- [{f['severity']}] {f['text']}")
    return "\n".join(lines)


def narrative(a, use_ai):
    f = facts(a)
    prompt = (
        f"FACTS:\n{f}\n\n"
        "Write a short root-cause report in Markdown with exactly these sections:\n"
        "## Summary\nTwo or three sentences on where this program spends its time and the main issues found.\n"
        "## Hotspots and issues\nExplain the important findings: the self-time hotspots, any memory leak, chatty "
        "functions and deep recursion. Explain what each means for performance.\n"
        "## What to fix first\nThree or four specific, ordered bullets, most impactful first, based only on the findings.\n"
        "Use only numbers from the FACTS. Under 250 words."
    )
    if not use_ai:
        return None, f
    text = ask_or_fallback(prompt, SYSTEM_PROMPT, fallback="")
    if not text.strip() or text.startswith(" (") or "##" not in text:
        return None, f
    return text, f


def fallback_md(a):
    md = ["## Summary", f"{a['program']} ran {a['events']:,} traced calls. AI analysis was unavailable; findings only.",
          "", "## Findings"]
    for x in a["findings"]:
        md.append(f"- **{x['severity']}**: {x['text']}")
    return "\n".join(md)


def main():
    parser = argparse.ArgumentParser(description="DiagnostIQ Trace (Mode A): build an HTML report with a flame graph")
    parser.add_argument("analysis", nargs="?", help="calltrace_*_analysis.json (default: latest)")
    parser.add_argument("--no-ai", action="store_true")
    parser.add_argument("--out")
    args = parser.parse_args()

    if args.analysis:
        path = Path(args.analysis)
    else:
        cands = list(HERE.glob("**/calltrace_*_analysis.json"))
        path = max(cands, key=lambda p: p.stat().st_mtime) if cands else None
    if not path or not path.exists():
        sys.exit("No analysis JSON found. Run analyze_calls.py first.")
    a = json.loads(path.read_text(encoding="utf-8"))

    print("Building flame graph and charts...")
    chart = chart_self(a["top_by_self"])
    svg = flame_svg(a.get("flamegraph", []))
    print("Asking the AI..." if not args.no_ai else "Skipping AI.")
    text, _ = narrative(a, not args.no_ai)
    ai_used = text is not None
    narr = markdown.markdown(text if ai_used else fallback_md(a), extensions=["sane_lists"])

    for f in a["top_by_self"] + a["top_by_count"]:
        f["self_fmt"] = fmt_ms(f["self_ms"])
        f["incl_fmt"] = fmt_ms(f["incl_ms"])
        f["max_fmt"] = fmt_ms(f["max_ms"])
        net = f["alloc_bytes"] - f["freed_bytes"]
        f["net_kb"] = f"{net / 1024:+.0f} KB" if f["alloc_bytes"] else ""

    env = Environment(loader=FileSystemLoader(TEMPLATES_DIR), autoescape=select_autoescape(["html"]))
    html = env.get_template("report_calls.html").render(
        a=a, generated=datetime.now().strftime("%d %b %Y, %H:%M"), narrative=narr, ai_used=ai_used,
        model=os.getenv("OLLAMA_MODEL", "") if os.getenv("LLM_PROVIDER", "ollama") == "ollama" else os.getenv("LLM_MODEL", ""),
        chart=chart, flame_svg=svg, fmt_ms=fmt_ms)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out = Path(args.out) if args.out else REPORTS_DIR / (path.stem.replace("_analysis", "") + "_report.html")
    out.write_text(html, encoding="utf-8")
    print(f"Report saved to {out}")


if __name__ == "__main__":
    main()
