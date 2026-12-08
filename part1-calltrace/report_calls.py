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
from analyze_calls import runs, fmt_ms, fmt_bytes

REPORTS_DIR = HERE / "reports"
TEMPLATES_DIR = HERE / "templates"

SYSTEM_PROMPT = (
    "You are a performance engineer explaining a function-level profile of a C program to a technical reader. "
    "Self-time is time spent in a function's own code. 'On CPU' is how much of that self-time the CPU was actually "
    "working; the rest was waiting (sleep, I/O, locks). Inclusive time adds everything a function calls and must never "
    "be described as self-time. Use only the facts and numbers given; never invent functions, numbers or causes."
)


def color_map(funcs):
    cmap = {}
    for i, f in enumerate(sorted(funcs, key=lambda x: -x["self_ms"])):
        cmap[f["name"]] = sc.SERIES[i] if i < len(sc.SERIES) else sc.OTHER
    return cmap


def collapsed_tree(flame):
    roots = {}
    for g in flame:
        val = max(g["self_ms"], 0.0)
        level, node = roots, None
        for name, k in runs(g["stack"]):
            node = level.setdefault(name, {"name": name, "self": 0.0, "incl": 0.0, "rec": 1, "children": {}})
            node["incl"] += val
            node["rec"] = max(node["rec"], k)
            level = node["children"]
        if node:
            node["self"] += val
    return roots


def fmt_count(v):
    if v >= 1_000_000:
        return f"{v / 1_000_000:.0f}M" if v >= 10_000_000 else f"{v / 1_000_000:.1f}M"
    if v >= 1000:
        return f"{v / 1000:.0f}k"
    return f"{v:.0f}"


def fmt_us(v):
    if v >= 1000:
        return f"{v / 1000:.0f} ms" if v >= 10000 else f"{v / 1000:.1f} ms"
    if v >= 1:
        return f"{v:.0f} µs"
    return f"{v * 1000:.0f} ns"


def build_charts(a, cmap):
    funcs = a["functions"]
    total = a["total_self_ms"] or 1e-9
    charts = {}

    top = [f for f in funcs if f["self_ms"] > 0][:6]
    rest = sum(f["self_ms"] for f in funcs[6:] if f["self_ms"] > 0)
    segs = [(f["name"], f["self_ms"], cmap[f["name"]]) for f in top]
    if rest > total * 0.005:
        segs.append(("other functions", rest, sc.OTHER))
    charts["share"] = sc.share_bar(segs, fmt_ms, "Where the program's time went")

    rows = [(f["name"], f["self_cpu_ms"], f["wait_ms"], cmap[f["name"]])
            for f in funcs if f["self_ms"] >= max(total * 0.02, 0.5)][:8]
    charts["mode"] = sc.mode_bars(rows, fmt_ms, "Computing versus waiting per function")

    pts = [(f["name"], f["count"], max(f["avg_self_us"], 0.001), f["self_ms"], cmap[f["name"]])
           for f in funcs if f["count"] > 0 and f["self_ms"] > 0]
    charts["bubble"] = sc.bubble(pts, "number of calls (log scale)", "time per call (log scale)",
                                 fmt_count, fmt_us, fmt_ms, guides=(1000, 1000),
                                 quadrants=("Few calls, each slow → optimize the function",
                                            "Many calls, each cheap → call it less often"),
                                 label="Number of calls versus time per call")

    mem = [(f["name"], f["alloc_bytes"], f["freed_bytes"], cmap[f["name"]]) for f in funcs if f["alloc_bytes"] > 0]
    mem.sort(key=lambda r: -(r[1] - r[2]))
    charts["memory"] = sc.alloc_bars(mem[:8], fmt_bytes, "Memory allocated versus freed per function")

    tree = collapsed_tree(a.get("flamegraph", []))
    charts["tree"] = sc.icicle(tree, lambda n: cmap.get(n, sc.OTHER), fmt_ms, "Call tree") if tree else None
    return charts


def facts(a):
    lines = [
        f"Program {a['program']} was traced for {a['duration_s']:.2f} s ({a['events']:,} function calls recorded; "
        f"measurement overhead already subtracted). Total self-time {fmt_ms(a['total_self_ms'])}, of which "
        f"{fmt_ms(a['total_cpu_ms'])} was on the CPU and {fmt_ms(a['total_wait_ms'])} was waiting.",
        "",
        "Functions ranked by SELF-time (already ranked, keep this order):",
    ]
    for i, f in enumerate(a["top_by_self"][:7], 1):
        mem = ""
        if f["alloc_bytes"]:
            mem = f"; allocated {fmt_bytes(f['alloc_bytes'])}, freed {fmt_bytes(f['freed_bytes'])}"
        rec = (f"; it IS recursive, calling itself about {a['recursive'][f['name']]} levels deep"
               if f["name"] in a.get("recursive", {}) else "; it is NOT recursive")
        who = a.get("callers", {}).get(f["name"])
        rec += f"; called by {', '.join(who)}" if who else "; this is the top-level function"
        lines.append(f"{i}. {f['name']}: self {fmt_ms(f['self_ms'])} ({fmt_ms(f['self_cpu_ms'])} on CPU, "
                     f"{fmt_ms(f['wait_ms'])} waiting), {f['count']:,} calls{mem}{rec}")
    lines += ["", "Detector findings (mention every one):"]
    for f in a["findings"]:
        lines.append(f"- {f['title']} in {f['function']} ({f['location']}): {f['metric']}. {f['text']}")
    return "\n".join(lines)


def narrative(a, use_ai):
    prompt = (
        f"FACTS:\n{facts(a)}\n\n"
        "Write a short report in Markdown with exactly these three sections and nothing else:\n"
        "## Summary\nTwo or three sentences: where the time goes and the most important problem.\n"
        "## What each finding means\nOne bullet per finding, starting with the finding title in bold. Explain in plain "
        "words why it matters for this program. A function that is called many times is NOT calling itself unless the "
        "facts say it is recursive.\n"
        "## Fix first\nThree numbered steps, most impactful first, each naming the function to change.\n"
        "Rules: describe a function's time as self-time only as given above, never use inclusive time as self-time, "
        "use only numbers from the FACTS, and keep it under 230 words."
    )
    if not use_ai:
        return None
    text = ask_or_fallback(prompt, SYSTEM_PROMPT, fallback="")
    if not text.strip() or text.startswith(" (") or "##" not in text:
        return None
    return text


def fallback_md(a):
    md = ["## Summary", f"{a['program']} spent {fmt_ms(a['total_self_ms'])} in traced functions, "
          f"{fmt_ms(a['total_cpu_ms'])} of it on the CPU. AI analysis was unavailable, so the findings are listed below.",
          "", "## What each finding means"]
    for f in a["findings"]:
        md.append(f"- **{f['title']}** in `{f['function']}`: {f['text']}")
    return "\n".join(md)


def main():
    parser = argparse.ArgumentParser(description="DiagnostIQ Trace (Mode A): build the HTML report")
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

    cmap = color_map(a["functions"])
    print("Building charts...")
    charts = build_charts(a, cmap)
    print("Skipping AI." if args.no_ai else "Asking the AI (this can take a minute)...")
    text = narrative(a, not args.no_ai)
    ai_used = text is not None
    narr = markdown.markdown(text if ai_used else fallback_md(a), extensions=["sane_lists"])

    for f in a["functions"]:
        f["color"] = cmap[f["name"]]
        f["self_fmt"] = fmt_ms(f["self_ms"])
        f["cpu_fmt"] = fmt_ms(f["self_cpu_ms"])
        f["wait_fmt"] = fmt_ms(f["wait_ms"])
        f["incl_fmt"] = fmt_ms(f["incl_ms"])
        f["avg_fmt"] = fmt_us(f["avg_self_us"])
        f["alloc_fmt"] = fmt_bytes(f["alloc_bytes"]) if f["alloc_bytes"] else ""
        f["freed_fmt"] = fmt_bytes(f["freed_bytes"]) if f["alloc_bytes"] else ""
        f["rec"] = a.get("recursive", {}).get(f["name"])
    for x in a["findings"]:
        x["color"] = cmap.get(x["function"], sc.OTHER)

    lead = a["findings"][0] if a["findings"] else None
    cpu_pct = a["total_cpu_ms"] / a["total_self_ms"] * 100 if a["total_self_ms"] else 0
    env = Environment(loader=FileSystemLoader([TEMPLATES_DIR, HERE.parent / "common" / "templates"]),
                      autoescape=select_autoescape(["html"]))
    env.globals["font_css"] = theme.font_css()
    html = env.get_template("report_calls.html").render(
        a=a, lead=lead, cpu_pct=cpu_pct, charts=charts, narrative=narr, ai_used=ai_used,
        model=os.getenv("OLLAMA_MODEL", "") if os.getenv("LLM_PROVIDER", "ollama") == "ollama" else os.getenv("LLM_MODEL", ""),
        generated=datetime.now().strftime("%d %b %Y, %H:%M"),
        high=sum(1 for f in a["findings"] if f["severity"] == "high"),
        fmt_ms=fmt_ms)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out = Path(args.out) if args.out else REPORTS_DIR / (path.stem.replace("_analysis", "") + "_report.html")
    out.write_text(html, encoding="utf-8")
    print(f"Report saved to {out}")


if __name__ == "__main__":
    main()
