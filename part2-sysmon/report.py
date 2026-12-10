import argparse
import json
import os
import sys
from datetime import datetime
from pathlib import Path

import markdown
import pandas as pd
from jinja2 import Environment, FileSystemLoader, select_autoescape

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from common.llm import ask_or_fallback
from common import theme
from common import svgcharts

SESSIONS_DIR = HERE / "sessions"
REPORTS_DIR = HERE / "reports"
TEMPLATES_DIR = HERE / "templates"

from detect import METRICS


CHARTS = [
    ("CPU usage", "%", ["cpu_pct"]),
    ("Memory available", "MB", ["mem_avail_mb"]),
    ("Network throughput", "KB/s", ["net_recv_kbps", "net_sent_kbps"]),
    ("Disk throughput", "KB/s", ["disk_write_kbps", "disk_read_kbps"]),
    ("Latency to ping host", "ms", ["latency_ms"]),
    ("TCP retransmits", "per second", ["tcp_retrans_per_s"]),
    ("Watched process CPU", "%", ["proc_cpu_pct"]),
    ("Watched process memory", "MB", ["proc_rss_mb"]),
]

SYSTEM_PROMPT = (
    "You are a systems performance analyst writing a short incident report for a laptop monitoring session. "
    "Use only the facts and numbers provided. Never invent values, processes or causes that the data does not support; "
    "when a cause is uncertain, say it is likely or possible. Only mention metrics that appear in the facts: "
    "temperature, fans, battery and GPU are not measured, so never comment on them. "
    "Write in plain, clear English for a technical reader."
)


def latest_analysis():
    files = sorted(SESSIONS_DIR.glob("session_*_analysis.json"), key=lambda p: p.stat().st_mtime)
    return files[-1] if files else None


def human(value, unit):
    if value is None:
        return "n/a"
    if unit == "KB/s":
        if abs(value) >= 1024:
            return f"{value / 1024:.1f} MB/s"
        return f"{value:.0f} KB/s" if abs(value) >= 10 else f"{value:.1f} KB/s"
    if unit in ("%", "ms"):
        return f"{value:.0f}{unit if unit == '%' else ' ms'}"
    if unit == "MB":
        return f"{value:,.0f} MB"
    if unit == "pings lost":
        n = int(round(value))
        return f"{n} ping{'s' if n != 1 else ''} lost"
    return f"{value:g} {unit}"


def label(metric):
    if metric == "packet_loss":
        return "Packet loss"
    if metric == "disk_free_pct":
        return "Disk free"
    return METRICS.get(metric, {}).get("label", metric)


def unit_of(metric):
    if metric == "packet_loss":
        return "pings lost"
    if metric == "disk_free_pct":
        return "%"
    return METRICS.get(metric, {}).get("unit", "")


def clock(ts):
    return datetime.fromisoformat(ts).strftime("%H:%M:%S")


def series_scale(df, cols, unit):
    peak = max((df[c].max() for c in cols if c in df.columns and df[c].notna().any()), default=0)
    if unit == "KB/s" and peak >= 1024:
        return 1 / 1024, "MB/s"
    return 1.0, unit


def axis_fmt(unit):
    if unit == "%":
        return lambda v: f"{v:.0f}%"
    if unit == "MB":
        return lambda v: f"{v:,.0f} MB"
    if unit == "MB/s":
        return lambda v: f"{v:,.1f} MB/s" if v < 10 else f"{v:,.0f} MB/s"
    if unit == "KB/s":
        return lambda v: f"{v:,.0f} KB/s"
    if unit == "ms":
        return lambda v: f"{v:.0f} ms"
    return lambda v: f"{v:,.1f}" if v < 10 else f"{v:,.0f}"


def build_charts(df, analysis):
    charts = []
    anomalies = analysis.get("anomalies", [])
    scenarios = [e for e in analysis.get("evaluation", []) if e.get("status") != "not run"]
    t0 = df["timestamp"].iloc[0]
    bands = [((pd.Timestamp(sc_["start"]) - t0).total_seconds(), (pd.Timestamp(sc_["end"]) - t0).total_seconds(), sc_["scenario"])
             for sc_ in scenarios]
    xs = [float(v) for v in df["elapsed_s"]]
    for title, unit, cols in CHARTS:
        cols = [c for c in cols if c in df.columns and df[c].notna().any()]
        if not cols:
            continue
        k, shown = series_scale(df, cols, unit)
        fmt = axis_fmt(shown)
        series = []
        for i, col in enumerate(cols):
            ys = [None if pd.isna(v) else float(v) * k for v in df[col]]
            series.append((label(col), ys, svgcharts.SERIES[i]))
        markers = []
        for an in anomalies:
            if an["metric"] in cols and an["value"] is not None:
                markers.append((an["elapsed_s"], an["value"] * k,
                                f"{clock(an['timestamp'])} \u00b7 {label(an['metric'])} {fmt(an['value'] * k)}\n"
                                f"{an['note'] or 'anomaly'} ({an['detector'].replace('_', ' ')})"))
        svg = svgcharts.line_chart(xs, series, fmt, lambda v: f"{v:.0f}s", markers=markers, bands=bands,
                                   label=f"{title} over time", height=170)
        if svg:
            charts.append({"title": title, "svg": svg, "count": len(markers)})
    return charts


def overview_chart(df, analysis):
    duration = float(df["elapsed_s"].max() or 0)
    scenarios = [e for e in analysis.get("evaluation", []) if e.get("status") != "not run"]
    t0 = df["timestamp"].iloc[0]
    bands = [((pd.Timestamp(e["start"]) - t0).total_seconds(), (pd.Timestamp(e["end"]) - t0).total_seconds(), e["scenario"])
             for e in scenarios]
    events = []
    for inc in analysis.get("incidents", []):
        tip = (f"Incident #{inc['id']} at {clock(inc['start'])} ({inc['severity']})\n" + "\n".join(inc.get("changes", [])[:4]))
        events.append({"id": inc["id"], "start": inc["start_s"], "end": inc["end_s"], "severity": inc["severity"], "tip": tip})
    return svgcharts.event_strip(duration, events, bands)


def annotate_incidents(analysis, df):
    windows = []
    for e in analysis.get("evaluation", []):
        if e.get("status") == "not run":
            continue
        windows.append((pd.Timestamp(e["start"]) - pd.Timedelta(seconds=2), pd.Timestamp(e["end"]) + pd.Timedelta(seconds=5),
                        e["scenario"], e.get("note", "")))
    for inc in analysis.get("incidents", []):
        s, e = pd.Timestamp(inc["start"]), pd.Timestamp(inc["end"])
        hit = next((w for w in windows if e >= w[0] and s <= w[1]), None)
        inc["test_event"] = hit[2] if hit else None
        inc["test_note"] = hit[3] if hit else ""
        changes = []
        for m, p in inc["peaks"].items():
            u = unit_of(m)
            typical = float(df[m].median()) if m in df.columns and df[m].notna().any() else None
            note = p.get("note") or ""
            extra = f", {note}" if note and not note.startswith(("sudden", "unusual")) else ""
            if typical is None or p["value"] is None:
                changes.append(f"{label(m)} {human(p['value'], u)}{extra}")
                continue
            verb = "rose to" if p["value"] >= typical else "fell to"
            changes.append(f"{label(m)} {verb} {human(p['value'], u)} (typical {human(typical, u)}{extra})")
        inc["changes"] = changes


def importance(inc):
    return ({"high": 0, "medium": 1, "low": 2}[inc["severity"]], -len(inc["peaks"]), -inc["anomaly_count"])


def facts_for_llm(analysis, max_incidents=8):
    meta = analysis.get("session", {})
    lines = [
        f"Machine: {meta.get('host', '?')}, {meta.get('os', '?')}, {meta.get('cpu_count', '?')} logical CPUs, "
        f"{meta.get('total_mem_mb', '?')} MB RAM. Session length {meta.get('duration_s', '?')} s, watching {meta.get('target', 'whole system')}.",
    ]
    evaluation = [e for e in analysis.get("evaluation", []) if e.get("status") != "not run"]
    if evaluation:
        lines.append("This session included deliberate test events to check the detector: " +
                     "; ".join(f"{e['scenario']} at {clock(e['start'])} ({e.get('note', '')})" for e in evaluation) + ".")
    findings = analysis.get("findings", [])
    lines.append("Whole-session findings (must be mentioned): " +
                 ("; ".join(f["note"] for f in findings) if findings else "none") + ".")
    incidents = sorted(analysis.get("incidents", []), key=importance)[:max_incidents]
    lines.append(f"Most important incidents ({len(incidents)} of {len(analysis.get('incidents', []))}):")
    for inc in sorted(incidents, key=lambda i: i["start_s"]):
        where = (f"DURING the deliberate '{inc['test_event']}' test event" if inc["test_event"]
                 else "NOT during any test event, so it is real background activity on the machine")
        lines.append(f"- Incident {inc['id']} at {clock(inc['start'])}, lasted {inc['duration_s']:.0f} s, severity {inc['severity']}, "
                     f"{where}: " + "; ".join(inc["changes"]) + ".")
    return "\n".join(lines)


BANNED_ADVICE = ("defrag", "increase the system's network bandwidth", "increase network bandwidth", "upgrade your hardware",
                 "contact support", "reinstall windows")


def clean_ai_text(text):
    kept = []
    for line in text.splitlines():
        low = line.lower()
        if line.lstrip().startswith(("-", "*", "+")) and any(b in low for b in BANNED_ADVICE):
            continue
        kept.append(line)
    return "\n".join(kept)


def ai_narrative(analysis, use_ai):
    facts = facts_for_llm(analysis)
    prompt = (
        f"FACTS:\n{facts}\n\n"
        "Write a short report in Markdown with exactly these three sections and nothing else:\n"
        "## Summary\n"
        "Two or three sentences: overall health of the machine, the whole-session findings, and whether the detector "
        "caught the test events.\n"
        "## Key incidents\n"
        "Pick the four or five most important incidents. For each, one bullet starting with '**Incident N (HH:MM:SS)**' "
        "that says what changed, the likely cause and the impact. If the facts say it was during a test event, "
        "say the test event caused it. If the facts say it was not during a test event, call it background activity. "
        "When one incident changed several metrics, explain the connection (for example, CPU at 100% slowing network latency).\n"
        "## Recommendations\n"
        "Three or four specific bullets that follow directly from the facts above.\n\n"
        "RULES: use only numbers that appear in the FACTS. Copy 'rose to' and 'fell to' exactly as given. "
        "Do not recommend defragmentation, generic monitoring, or hardware checks unless the facts point to them. "
        "Keep the whole report under 250 words."
    )
    if not use_ai:
        return None, facts
    text = ask_or_fallback(prompt, SYSTEM_PROMPT, fallback="")
    if not text.strip() or text.startswith(" (") or "##" not in text:
        return None, facts
    return clean_ai_text(text), facts


def fallback_narrative(analysis):
    incidents = analysis.get("incidents", [])
    high = sum(1 for i in incidents if i["severity"] == "high")
    md = ["## Summary", f"{len(incidents)} incidents were detected, {high} of them high severity. "
          "AI analysis was not available, so this section lists the facts only.", "", "## Incidents"]
    for inc in incidents:
        peaks = ", ".join(f"{label(m)} {human(p['value'], unit_of(m))}" for m, p in inc["peaks"].items())
        md.append(f"- **#{inc['id']} at {clock(inc['start'])}** ({inc['severity']}): {peaks}")
    if analysis.get("findings"):
        md += ["", "## Session-level issues"] + [f"- {f['note']}" for f in analysis["findings"]]
    return "\n".join(md)


def main():
    parser = argparse.ArgumentParser(description="DiagnostIQ Monitor: build an HTML report with AI analysis")
    parser.add_argument("analysis", nargs="?", help="*_analysis.json from detect.py (default: latest)")
    parser.add_argument("--no-ai", action="store_true", help="skip the LLM and write a facts-only report")
    parser.add_argument("--out", help="output HTML path")
    args = parser.parse_args()

    analysis_path = Path(args.analysis) if args.analysis else latest_analysis()
    if not analysis_path or not analysis_path.exists():
        sys.exit("No analysis found. Run detect.py first.")
    analysis = json.loads(analysis_path.read_text(encoding="utf-8"))
    csv_path = analysis_path.with_name(analysis_path.name.replace("_analysis.json", ".csv"))
    df = pd.read_csv(csv_path)
    df["timestamp"] = pd.to_datetime(df["timestamp"])

    print("Building charts...")
    annotate_incidents(analysis, df)
    charts = build_charts(df, analysis)
    print("Asking the AI for analysis..." if not args.no_ai else "Skipping AI analysis.")
    text, _ = ai_narrative(analysis, not args.no_ai)
    ai_used = text is not None
    narrative_html = markdown.markdown(text if ai_used else fallback_narrative(analysis), extensions=["sane_lists"])

    overview = overview_chart(df, analysis)
    meta = analysis.get("session", {})
    incidents = analysis.get("incidents", [])
    evaluation = analysis.get("evaluation", [])
    findings = analysis.get("findings", [])
    ran = [e for e in evaluation if e.get("status") != "not run"]
    for inc in incidents:
        inc["clock"] = clock(inc["start"])
        inc["headline"] = " \u00b7 ".join(label(m) for m in inc["metrics"][:3]) + (" \u2026" if len(inc["metrics"]) > 3 else "")
    for e in evaluation:
        e["clock"] = clock(e["start"])
    stats = [{"label": label(m), "unit": unit_of(m), **{k: human(v, unit_of(m)) for k, v in st.items()}}
             for m, st in analysis.get("summary", {}).items()]
    background = [i for i in incidents if not i.get("test_event")]
    high = sum(1 for i in incidents if i["severity"] == "high")
    detected = sum(1 for e in ran if e["detected"])

    if findings:
        worst = sorted(findings, key=lambda f: {"high": 0, "medium": 1}.get(f["severity"], 2))[0]
        verdict = {"tag": "Main issue", "cls": "", "html": f"<b>{worst['note'][0].upper() + worst['note'][1:]}</b>."}
    elif background:
        verdict = {"tag": "Attention", "cls": "", "html": f"<b>{len(background)} incident(s)</b> happened outside the test events &mdash; real activity worth a look."}
    elif incidents:
        verdict = {"tag": "Summary", "cls": "info", "html": f"<b>{len(incidents)} incidents</b> detected, all during the deliberate test events."}
    else:
        verdict = {"tag": "Healthy", "cls": "ok", "html": "No unusual behaviour was detected in this session."}
    if ran:
        verdict["html"] += f" The detector caught <b>{detected} of {len(ran)}</b> test events."

    env = Environment(loader=FileSystemLoader([TEMPLATES_DIR, HERE.parent / "common" / "templates"]),
                      autoescape=select_autoescape(["html"]))

    env.globals["font_css"] = theme.font_css()
    html = env.get_template("report.html").render(
        meta=meta,
        generated=datetime.now().strftime("%d %b %Y, %H:%M"),
        verdict=verdict,
        kpis={
            "duration": f"{meta.get('duration_s', len(df)):.0f} s" if isinstance(meta.get("duration_s"), (int, float)) else f"{len(df)} s",
            "samples": analysis.get("samples", len(df)),
            "incidents": len(incidents),
            "high": high,
            "background": len(background),
            "findings": len(findings),
            "detected": detected,
            "ran": len(ran),
        },
        narrative_html=narrative_html,
        ai_used=ai_used,
        model=os.getenv("OLLAMA_MODEL", "") if os.getenv("LLM_PROVIDER", "ollama") == "ollama" else os.getenv("LLM_MODEL", ""),
        overview=overview,
        charts=charts,
        incidents=incidents,
        findings=findings,
        evaluation=evaluation,
        stats=stats,
        detectors=analysis.get("detectors", {}),
    )

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    out = Path(args.out) if args.out else REPORTS_DIR / analysis_path.name.replace("_analysis.json", "_report.html")
    out.write_text(html, encoding="utf-8")
    print(f"Report saved to {out}")


if __name__ == "__main__":
    main()
