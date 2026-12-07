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
import pandas as pd
from jinja2 import Environment, FileSystemLoader, select_autoescape

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from common.llm import ask_or_fallback

SESSIONS_DIR = HERE / "sessions"
REPORTS_DIR = HERE / "reports"
TEMPLATES_DIR = HERE / "templates"

from detect import METRICS

INK = "#191919"
INK_2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"
SERIES = ["#257de0", "#f47230"]
CRITICAL = "#dc3c3d"
BAND = "#efefef"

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
    "when a cause is uncertain, say it is likely or possible. Write in plain, clear English for a technical reader."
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


def fig_to_data_uri(fig):
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=144, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")


def style_axes(ax):
    for side in ("top", "right", "left"):
        ax.spines[side].set_visible(False)
    ax.spines["bottom"].set_color(AXIS)
    ax.tick_params(colors=INK_2, labelsize=8, length=0)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def build_charts(df, analysis):
    charts = []
    anomalies = analysis.get("anomalies", [])
    scenarios = [e for e in analysis.get("evaluation", []) if e.get("status") != "not run"]
    t0 = df["timestamp"].iloc[0]
    for title, unit, cols in CHARTS:
        cols = [c for c in cols if c in df.columns and df[c].notna().any()]
        if not cols:
            continue
        fig, ax = plt.subplots(figsize=(9, 2.4))
        style_axes(ax)
        for sc in scenarios:
            a = (pd.Timestamp(sc["start"]) - t0).total_seconds()
            b = (pd.Timestamp(sc["end"]) - t0).total_seconds()
            ax.axvspan(a, b, color=BAND, zorder=0, linewidth=0)
            ax.text((a + b) / 2, 1.0, sc["scenario"], transform=ax.get_xaxis_transform(), ha="center", va="bottom",
                     fontsize=7, color=INK_2)
        for i, col in enumerate(cols):
            ax.plot(df["elapsed_s"], df[col], color=SERIES[i], linewidth=1.6, label=label(col), zorder=2)
        marks = [a for a in anomalies if a["metric"] in cols and a["value"] is not None]
        if marks:
            ax.scatter([m["elapsed_s"] for m in marks], [m["value"] for m in marks], s=34, color=CRITICAL,
                       edgecolors="white", linewidths=1.2, zorder=3, label="Anomaly")
        ax.set_xlim(df["elapsed_s"].min(), df["elapsed_s"].max())
        ax.set_ylim(bottom=0)
        ax.set_xlabel("seconds since start", fontsize=8, color=INK_2)
        ax.set_ylabel(unit, fontsize=8, color=INK_2)
        ax.set_title(title, loc="left", fontsize=10, color=INK, pad=14 if scenarios else 6)
        if len(cols) > 1 or marks:
            ax.legend(loc="upper right", fontsize=7, frameon=False, ncol=len(cols) + (1 if marks else 0),
                      labelcolor=INK_2, bbox_to_anchor=(1, 1.22 if scenarios else 1.15))
        charts.append({"title": title, "uri": fig_to_data_uri(fig), "count": len(marks)})
    return charts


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

    meta = analysis.get("session", {})
    incidents = analysis.get("incidents", [])
    evaluation = analysis.get("evaluation", [])
    ran = [e for e in evaluation if e.get("status") != "not run"]
    for inc in incidents:
        inc["clock"] = clock(inc["start"])
        inc["peaks_text"] = "; ".join(inc["changes"])
    for e in evaluation:
        e["clock"] = clock(e["start"])
    stats = [{"label": label(m), "unit": unit_of(m), **{k: human(v, unit_of(m)) for k, v in s.items()}}
             for m, s in analysis.get("summary", {}).items()]

    env = Environment(loader=FileSystemLoader(TEMPLATES_DIR), autoescape=select_autoescape(["html"]))
    html = env.get_template("report.html").render(
        meta=meta,
        generated=datetime.now().strftime("%d %b %Y, %H:%M"),
        kpis={
            "duration": f"{meta.get('duration_s', len(df))} s",
            "samples": analysis.get("samples", len(df)),
            "incidents": len(incidents),
            "high": sum(1 for i in incidents if i["severity"] == "high"),
            "findings": len(analysis.get("findings", [])),
            "scenarios": f"{sum(1 for e in ran if e['detected'])}/{len(ran)}" if ran else None,
        },
        narrative_html=narrative_html,
        ai_used=ai_used,
        model=os.getenv("OLLAMA_MODEL", "") if os.getenv("LLM_PROVIDER", "ollama") == "ollama" else os.getenv("LLM_MODEL", ""),
        charts=charts,
        incidents=incidents,
        findings=analysis.get("findings", []),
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
