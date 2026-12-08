import argparse
import json
import ntpath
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

GROUP_COLOR = {
    "Program & system code": sc.SERIES[0], "Settings & app data": sc.SERIES[1], "User files": sc.SERIES[2],
    "Fonts": sc.SERIES[3], "Temp files": sc.SERIES[4], "Folders": sc.SERIES[5], "Memory-mapped pages": sc.SERIES[6],
    "Windows prefetch": "#c8c8c4", "Other files": sc.OTHER, "Opened before tracing": "#dedfdb",
}
HIVE_COLOR = {"HKLM": sc.SERIES[0], "HKCU": sc.SERIES[1], "HKU": sc.SERIES[2], "Other": sc.OTHER}
KIND_COLOR = {"App's own": sc.SERIES[0], "Windows": "#b5b5b1", "Microsoft frameworks": sc.SERIES[2], "Third-party": sc.SERIES[1]}
FILE_LINE, REG_LINE = sc.SERIES[0], sc.SERIES[1]
RECV_LINE, SENT_LINE = sc.SERIES[2], sc.SERIES[6]

SYSTEM_PROMPT = (
    "You are a performance engineer explaining what a Windows application did while Windows' own event tracing "
    "watched it. You are given counts and timings of its file, registry, network and process activity. Use only the "
    "numbers provided; never invent files, values or causes. Registry lookups that return 'not found' are usually "
    "optional settings Windows checks, not errors."
)


def fmt_ms(v):
    if v <= 0:
        return "0 ms"
    if v >= 1000:
        return f"{v / 1000:.1f} s"
    return f"{v:.1f} ms" if v >= 1 else f"{v * 1000:.0f} µs"


def fmt_bytes(b):
    if b >= 1 << 30:
        return f"{b / (1 << 30):.1f} GB"
    if b >= 1 << 20:
        return f"{b / (1 << 20):.1f} MB"
    if b >= 1024:
        return f"{b / 1024:.0f} KB"
    return f"{b:.0f} B"


def fmt_count(v):
    if v >= 1_000_000:
        return f"{v / 1_000_000:.1f}M"
    if v >= 10_000:
        return f"{v / 1000:.0f}k"
    return f"{v:,.0f}"


def base(p):
    return ntpath.basename(p.rstrip("\\")) or p


def short_key(label):
    if label in ("HKLM", "HKCU", "HKU"):
        return label + " (root)"
    parts = [p for p in label.replace(" \u2192 ", "\\").split("\\") if p]
    text = "\\".join(parts[-2:]) if len(parts) >= 2 else label
    if len(text) > 22:
        text = parts[-1]
    return text if len(text) <= 22 else text[:20] + "\u2026"


def build_charts(a):
    charts = {}
    tl = a["timeline"]
    xs = [t["t"] for t in tl]
    xf = (lambda v: f"{v:.0f}s") if a["duration_s"] >= 12 else (lambda v: f"{v:.1f}s")
    if len(xs) > 1:
        charts["activity"] = sc.line_chart(
            xs, [("File operations", [t["file_ops"] for t in tl], FILE_LINE),
                 ("Registry operations", [t["reg_ops"] for t in tl], REG_LINE)],
            lambda v: fmt_count(v), xf, label="File and registry operations per second",
            x_label="seconds since tracing started")
        if a["summary"]["net_sent"] + a["summary"]["net_recv"] > 0:
            charts["network"] = sc.line_chart(
                xs, [("Received", [t["net_recv"] for t in tl], RECV_LINE), ("Sent", [t["net_sent"] for t in tl], SENT_LINE)],
                lambda v: fmt_bytes(v) + "/s", xf, label="Network traffic per second",
                height=180, x_label="seconds since tracing started")

    groups = a["file_groups"]
    if sum(g["ms"] for g in groups.values()) > 0:
        segs = [(k, g["ms"], GROUP_COLOR[k]) for k, g in groups.items() if g["ms"] > 0]
        charts["groups"] = sc.share_bar(segs, fmt_ms, "Time waiting on files, by kind of file")
        charts["groups_by"] = "time"
    elif groups:
        segs = [(k, g["ops"], GROUP_COLOR[k]) for k, g in groups.items() if g["ops"] > 0]
        charts["groups"] = sc.share_bar(segs, lambda v: f"{v:,.0f} ops", "File operations by kind of file")
        charts["groups_by"] = "ops"

    rows = [(base(f["path"]), f["total_ms"], GROUP_COLOR[f["group"]]) for f in a["files"][:10] if f["total_ms"] > 0]
    charts["files"] = sc.hbar(rows, fmt_ms, "Files the app waited on longest") if rows else None

    rows = [(short_key(r["label"]), r["count"], HIVE_COLOR[r["hive"]]) for r in a["registry"][:10]]
    charts["registry"] = sc.hbar(rows, lambda v: f"{v:,.0f} ops", "Most-used registry keys and values") if rows else None

    rows = [(n["label"], n["bytes"], RECV_LINE) for n in a["network"][:8] if n["bytes"] > 0]
    charts["endpoints"] = sc.hbar(rows, fmt_bytes, "Data exchanged per server") if rows else None

    counts = [(k, v, KIND_COLOR[k]) for k, v in a["module_counts"].items() if v > 0]
    charts["modules"] = sc.share_bar(counts, lambda v: f"{v:,.0f} modules", "Loaded modules by origin") if counts else None
    return charts


def facts(a):
    s = a["summary"]
    lines = [
        f"Application: {a['process']}, {'launched by DiagnostIQ' if a['mode'] == 'launch' else 'already running when tracing started'}, "
        f"traced for {a['duration_s']:.1f} s with Windows event tracing. {len(a['processes'])} process(es) were followed.",
        f"Files: {s['file_ops']:,} operations on {s['unique_files']} files; {fmt_bytes(s['read_bytes'])} read, "
        f"{fmt_bytes(s['write_bytes'])} written; {fmt_ms(s['file_ms'])} spent waiting on file operations "
        f"({a['file_wait_share_pct']:.1f}% of the session).",
        "File activity by kind of file:",
    ]
    for k, g in a["file_groups"].items():
        lines.append(f"- {k}: {g['ops']:,} operations on {g['files']} files, {fmt_ms(g['ms'])} waiting")
    if a["slowest_file_ops"]:
        lines.append("Slowest single file operations:")
        for o in a["slowest_file_ops"][:4]:
            lines.append(f"- {o['op']} {o['path']}: {fmt_ms(o['ms'])} at {o['t']:.1f} s")
    lines += [f"Registry: {s['registry_ops']:,} operations, {a['registry_not_found']:,} asked for settings that do not exist, "
              f"{a['registry_other_failures']:,} other errors.", "Most-used registry keys:"]
    for r in a["registry"][:5]:
        lines.append(f"- {r['label']}: {r['count']} operations, {r['not_found']} not found")
    if a["network"]:
        lines.append(f"Network: {fmt_bytes(s['net_sent'])} sent, {fmt_bytes(s['net_recv'])} received, "
                     f"{len(a['network'])} addresses, {a['retransmits']} retransmits.")
        for n in a["network"][:3]:
            lines.append(f"- {n['proto']} {n['label']}: {fmt_bytes(n['sent'])} sent, {fmt_bytes(n['recv'])} received")
    else:
        lines.append("Network: no traffic.")
    lines.append("Processes: " + "; ".join(
        f"{p['name']} (pid {p['pid']}, {'exited with code 0x%08X' % p['exit_code'] if p['exited'] else 'still running'})"
        for p in a["processes"][:6]))
    mc = a["module_counts"]
    third = [m for m in a["modules"] if m["kind"] == "Third-party"]
    lines.append(f"Modules: {mc['Windows']} Windows, {mc['App' + chr(39) + 's own']} from the app itself, "
                 f"{mc['Microsoft frameworks']} Microsoft frameworks, {mc['Third-party']} third-party"
                 + (": " + ", ".join(f"{m['name']}{' (' + m['vendor'] + ')' if m['vendor'] else ''}" for m in third[:5]) if third else "")
                 + ".")
    lines += ["", "Detector findings (mention every one):"]
    for f in a["findings"]:
        lines.append(f"- {f['title']} ({f['severity']}): {f['text']}")
    return "\n".join(lines)


def narrative(a, use_ai):
    if not use_ai:
        return None
    prompt = (
        f"FACTS:\n{facts(a)}\n\n"
        "Write a short report in Markdown with exactly these three sections and nothing else:\n"
        "## What the app was doing\nTwo or three sentences: which kinds of activity dominated (code loading, settings, "
        "user files, network) and whether it was busy or mostly idle.\n"
        "## Where the time went\nExplain where the waiting happened and what the busiest files, keys or servers mean. "
        "If waiting was tiny, say so plainly.\n"
        "## What to look at\nThree specific bullets based only on the findings. If nothing is wrong, say so and say what "
        "you would watch under heavier use.\n"
        "Use only numbers from the FACTS. Under 230 words."
    )
    text = ask_or_fallback(prompt, SYSTEM_PROMPT, fallback="")
    if not text.strip() or text.startswith(" (") or "##" not in text:
        return None
    return text


def fallback_md(a):
    s = a["summary"]
    md = ["## What the app was doing",
          f"{a['process']} made {s['file_ops']:,} file and {s['registry_ops']:,} registry operations in "
          f"{a['duration_s']:.1f} s. AI analysis was unavailable, so the findings are listed below.", "", "## Findings"]
    for f in a["findings"]:
        md.append(f"- **{f['title']}**: {f['text']}")
    return "\n".join(md)


def main():
    parser = argparse.ArgumentParser(description="DiagnostIQ Trace (ETW mode): build the HTML report")
    parser.add_argument("analysis", nargs="?", help="etw_*_analysis.json from analyze_etw.py (default: latest)")
    parser.add_argument("--no-ai", action="store_true")
    parser.add_argument("--out")
    args = parser.parse_args()

    if args.analysis:
        path = Path(args.analysis)
    else:
        files = sorted(OUT_DIR.glob("etw_*_analysis.json"), key=lambda p: p.stat().st_mtime)
        path = files[-1] if files else None
    if not path or not path.exists():
        sys.exit("No analysis JSON found. Run analyze_etw.py first.")
    a = json.loads(path.read_text(encoding="utf-8"))

    print("Building charts...")
    charts = build_charts(a)
    print("Skipping AI." if args.no_ai else "Asking the AI (this can take a minute)...")
    text = narrative(a, not args.no_ai)
    ai_used = text is not None
    narr = markdown.markdown(text if ai_used else fallback_md(a), extensions=["sane_lists"])

    for f in a["files"]:
        f["color"] = GROUP_COLOR[f["group"]]
        f["name"] = base(f["path"])
        f["dir"] = f["path"][: -len(f["name"])].rstrip("\\") if f["path"].endswith(f["name"]) else ""
        f["total_fmt"] = fmt_ms(f["total_ms"])
        f["max_fmt"] = fmt_ms(f["max_ms"])
        f["bytes_fmt"] = fmt_bytes(f["bytes_read"] + f["bytes_written"]) if f["bytes_read"] + f["bytes_written"] else ""
    for r in a["registry"]:
        r["color"] = HIVE_COLOR[r["hive"]]
    for n in a["network"]:
        n["sent_fmt"], n["recv_fmt"] = fmt_bytes(n["sent"]), fmt_bytes(n["recv"])
    for m in a["modules"]:
        m["color"] = KIND_COLOR[m["kind"]]
    color_by_name = {f["name"]: f["color"] for f in a["files"]}
    for x in a["findings"]:
        x["color"] = color_by_name.get(x.get("function"), sc.OTHER)

    s = a["summary"]
    lead = next((f for f in a["findings"] if f["severity"] in ("high", "medium")), None)
    idle = next((f for f in a["findings"] if f["kind"] == "idle"), None)
    reg_miss_pct = a["registry_not_found"] / s["registry_ops"] * 100 if s["registry_ops"] else 0
    modules = sorted(a["modules"], key=lambda m: (["Third-party", "App's own", "Microsoft frameworks", "Windows"].index(m["kind"]), m["name"].lower()))
    env = Environment(loader=FileSystemLoader([TEMPLATES_DIR, HERE.parent / "common" / "templates"]),
                      autoescape=select_autoescape(["html"]))
    env.globals["font_css"] = theme.font_css()
    html = env.get_template("report_etw.html").render(
        a=a, s=s, lead=lead, idle=idle, charts=charts, narrative=narr, ai_used=ai_used, reg_miss_pct=reg_miss_pct,
        modules=modules, fmt_ms=fmt_ms, fmt_bytes=fmt_bytes,
        group_legend=[(k, GROUP_COLOR[k]) for k in a["file_groups"]],
        hive_legend=[(k, HIVE_COLOR[k]) for k in a["hives"]],
        model=os.getenv("OLLAMA_MODEL", "") if os.getenv("LLM_PROVIDER", "ollama") == "ollama" else os.getenv("LLM_MODEL", ""),
        generated=datetime.now().strftime("%d %b %Y, %H:%M"))
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out = Path(args.out) if args.out else REPORTS_DIR / (path.stem.replace("_analysis", "") + "_report.html")
    out.write_text(html, encoding="utf-8")
    print(f"Report saved to {out}")


if __name__ == "__main__":
    main()
