import argparse
import json
import sys
from datetime import datetime, timedelta
from pathlib import Path

import numpy as np
import pandas as pd

SESSIONS_DIR = Path(__file__).resolve().parent / "sessions"

METRICS = {
    "cpu_pct": {"label": "CPU usage", "unit": "%", "min_delta": 15},
    "mem_used_pct": {"label": "Memory used", "unit": "%", "min_delta": 4},
    "mem_avail_mb": {"label": "Memory available", "unit": "MB", "min_delta": 300},
    "net_sent_kbps": {"label": "Network upload", "unit": "KB/s", "min_delta": 300},
    "net_recv_kbps": {"label": "Network download", "unit": "KB/s", "min_delta": 500},
    "disk_read_kbps": {"label": "Disk read", "unit": "KB/s", "min_delta": 20000},
    "disk_write_kbps": {"label": "Disk write", "unit": "KB/s", "min_delta": 20000},
    "latency_ms": {"label": "Latency", "unit": "ms", "min_delta": 50},
    "tcp_retrans_per_s": {"label": "TCP retransmits", "unit": "/s", "min_delta": 5},
    "proc_cpu_pct": {"label": "Process CPU", "unit": "%", "min_delta": 15},
    "proc_rss_mb": {"label": "Process memory", "unit": "MB", "min_delta": 200},
    "proc_read_kbps": {"label": "Process disk read", "unit": "KB/s", "min_delta": 10000},
    "proc_write_kbps": {"label": "Process disk write", "unit": "KB/s", "min_delta": 10000},
}

SCENARIO_METRICS = {
    "cpu": {"cpu_pct", "proc_cpu_pct"},
    "memory": {"mem_used_pct", "mem_avail_mb", "proc_rss_mb"},
    "disk": {"disk_write_kbps", "disk_read_kbps", "proc_write_kbps"},
    "network": {"net_recv_kbps", "net_sent_kbps"},
    "latency": {"latency_ms", "packet_loss", "tcp_retrans_per_s"},
}

SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


def latest(pattern):
    files = sorted(SESSIONS_DIR.glob(pattern), key=lambda p: p.stat().st_mtime)
    return files[-1] if files else None


def load_session(csv_path):
    df = pd.read_csv(csv_path)
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    meta_path = csv_path.with_suffix(".json")
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.exists() else {}
    present = [m for m in METRICS if m in df.columns and df[m].notna().any()]
    return df, meta, present


def summarize(df, present):
    out = {}
    for m in present + ["packet_loss"]:
        if m not in df.columns or df[m].dropna().empty:
            continue
        s = df[m].dropna().astype(float)
        out[m] = {
            "min": round(s.min(), 2),
            "mean": round(s.mean(), 2),
            "p95": round(s.quantile(0.95), 2),
            "max": round(s.max(), 2),
        }
    return out


def anomaly(df, i, metric, value, baseline, score, detector, severity, note=""):
    return {
        "elapsed_s": float(df["elapsed_s"].iloc[i]),
        "timestamp": df["timestamp"].iloc[i].isoformat(timespec="seconds"),
        "metric": metric,
        "value": None if value is None or pd.isna(value) else round(float(value), 2),
        "baseline": None if baseline is None or pd.isna(baseline) else round(float(baseline), 2),
        "score": round(float(score), 2),
        "detector": detector,
        "severity": severity,
        "note": note,
    }


def detect_zscore(df, present, window=30, threshold=3.5, min_periods=8):
    found = []
    for m in present:
        s = df[m].astype(float)
        med = s.shift(1).rolling(window, min_periods=min_periods).median()
        mad = (s.shift(1) - med).abs().rolling(window, min_periods=min_periods).median()
        scale = 1.4826 * mad
        floor = METRICS[m]["min_delta"] / 3.0
        z = (s - med) / np.maximum(scale.fillna(0), floor)
        delta = (s - med).abs()
        hits = (z.abs() > threshold) & (delta >= METRICS[m]["min_delta"])
        for i in np.flatnonzero(hits.fillna(False).to_numpy()):
            sev = "high" if abs(z.iloc[i]) > 2 * threshold else "medium"
            direction = "spike" if z.iloc[i] > 0 else "drop"
            found.append(anomaly(df, i, m, s.iloc[i], med.iloc[i], z.iloc[i], "zscore", sev, f"sudden {direction}"))
    return found


def detect_isolation(df, present, contamination=0.03, min_samples=40):
    if len(df) < min_samples:
        return [], f"skipped: needs at least {min_samples} samples"
    from sklearn.ensemble import IsolationForest

    X = df[present].astype(float).fillna(0.0)
    std = X.std().replace(0, 1.0)
    Z = (X - X.median()) / std
    model = IsolationForest(n_estimators=200, contamination=contamination, random_state=42)
    labels = model.fit_predict(Z)
    scores = -model.score_samples(Z)
    found = []
    for i in np.flatnonzero(labels == -1):
        row = Z.iloc[i].abs().sort_values(ascending=False)
        drivers = [m for m in row.index[:2] if row[m] > 1.0] or [row.index[0]]
        for m in drivers:
            found.append(anomaly(df, i, m, X[m].iloc[i], X[m].median(), scores[i], "isolation_forest", "medium",
                                 "unusual combination of metrics"))
    return found, "ok"


def sustained(mask, min_len):
    runs, start = [], None
    arr = mask.fillna(False).to_numpy()
    for i, v in enumerate(arr):
        if v and start is None:
            start = i
        elif not v and start is not None:
            if i - start >= min_len:
                runs.append((start, i - 1))
            start = None
    if start is not None and len(arr) - start >= min_len:
        runs.append((start, len(arr) - 1))
    return runs


def run_rule(df, mask, metric, limit, severity, label, found):
    for a, b in sustained(mask, 1):
        peak = int(df[metric].iloc[a:b + 1].astype(float).idxmax())
        secs = b - a + 1
        note = label if secs == 1 else f"{label} for {secs} samples"
        found.append(anomaly(df, peak, metric, df[metric].iloc[peak], limit, df[metric].iloc[peak], "rule", severity, note))


def detect_rules(df, interval, chronic_share=0.8):
    found, findings = [], []
    per10 = max(1, int(round(10 / interval)))
    n = len(df)

    if "cpu_pct" in df:
        for a, b in sustained(df["cpu_pct"] > 90, per10):
            peak = int(df["cpu_pct"].iloc[a:b + 1].idxmax())
            found.append(anomaly(df, peak, "cpu_pct", df["cpu_pct"].iloc[peak], 90, df["cpu_pct"].iloc[peak], "rule", "high",
                                 f"CPU above 90% for {round((b - a + 1) * interval)}s"))

    if "mem_avail_mb" in df and n >= 2 * per10:
        win = 3 * per10
        s = df["mem_avail_mb"].astype(float)
        slope = s.rolling(win, min_periods=win).apply(lambda y: np.polyfit(np.arange(len(y)), y, 1)[0], raw=True) / interval * 60
        for a, b in sustained(slope < -300, per10):
            worst = int(slope.iloc[a:b + 1].idxmin())
            found.append(anomaly(df, worst, "mem_avail_mb", s.iloc[worst], s.iloc[max(0, a - win)], slope.iloc[worst], "rule",
                                 "high", f"available memory falling {abs(round(slope.iloc[worst]))} MB/min (leak-like growth)"))
        low = s < 300
        if low.mean() >= chronic_share:
            findings.append({"metric": "mem_avail_mb", "severity": "medium", "value": round(float(s.median()), 1),
                             "note": f"available memory below 300 MB for {round(low.mean() * 100)}% of the session (chronic memory pressure)"})
        else:
            for a, b in sustained(low, per10):
                found.append(anomaly(df, a, "mem_avail_mb", s.iloc[a], 300, s.iloc[a], "rule", "medium",
                                     "available memory below 300 MB (memory pressure)"))

    if "packet_loss" in df:
        lost = df["packet_loss"].fillna(0) > 0
        no_latency = df["latency_ms"].isna().mean() if "latency_ms" in df else 1.0
        if lost.mean() >= chronic_share or no_latency >= chronic_share:
            findings.append({"metric": "packet_loss", "severity": "high", "value": int(df["packet_loss"].fillna(0).sum()),
                             "note": "ping host unreachable for most of the session; latency and packet-loss analysis unavailable"})
        else:
            run_rule(df, lost, "packet_loss", 0, "high", "ping lost (no reply)", found)

    if "latency_ms" in df and df["latency_ms"].notna().any():
        run_rule(df, df["latency_ms"] > 150, "latency_ms", 150, "medium", "latency above 150 ms", found)

    if "tcp_retrans_per_s" in df and df["tcp_retrans_per_s"].notna().any():
        run_rule(df, df["tcp_retrans_per_s"] > 10, "tcp_retrans_per_s", 10, "medium", "high TCP retransmission rate", found)

    if "disk_free_pct" in df:
        low = float(df["disk_free_pct"].min())
        if low < 10:
            findings.append({"metric": "disk_free_pct", "severity": "high" if low < 5 else "medium", "value": round(low, 2),
                             "note": f"system drive only {round(low, 1)}% free"})
    return found, findings


def group_incidents(anomalies, gap_s=5.0):
    items = sorted(anomalies, key=lambda a: a["elapsed_s"])
    incidents = []
    for a in items:
        if incidents and a["elapsed_s"] - incidents[-1]["end_s"] <= gap_s:
            inc = incidents[-1]
            inc["end_s"] = max(inc["end_s"], a["elapsed_s"])
            inc["end"] = a["timestamp"] if a["elapsed_s"] >= inc["end_s"] else inc["end"]
            inc["items"].append(a)
        else:
            incidents.append({"start_s": a["elapsed_s"], "end_s": a["elapsed_s"], "start": a["timestamp"], "end": a["timestamp"],
                              "items": [a]})
    result = []
    for n, inc in enumerate(incidents, 1):
        metrics = sorted({a["metric"] for a in inc["items"]})
        detectors = sorted({a["detector"] for a in inc["items"]})
        sev = max((a["severity"] for a in inc["items"]), key=SEVERITY_RANK.get)
        if len(detectors) >= 2 and sev == "medium":
            sev = "high"
        peaks = {}
        for m in metrics:
            vals = [a for a in inc["items"] if a["metric"] == m and a["value"] is not None]
            if vals:
                top = max(vals, key=lambda a: abs(a["score"]))
                peaks[m] = {"value": top["value"], "baseline": top["baseline"], "note": top["note"]}
        result.append({
            "id": n,
            "start": inc["start"],
            "end": inc["end"],
            "start_s": inc["start_s"],
            "end_s": inc["end_s"],
            "duration_s": round(inc["end_s"] - inc["start_s"], 1),
            "severity": sev,
            "metrics": metrics,
            "detectors": detectors,
            "peaks": peaks,
            "anomaly_count": len(inc["items"]),
        })
    return result


def evaluate(anomalies, incidents, truth_path, session_start, session_end):
    truth = json.loads(Path(truth_path).read_text(encoding="utf-8"))
    rows = []
    for sc in truth.get("scenarios", []):
        start = datetime.fromisoformat(sc["start"])
        end = datetime.fromisoformat(sc["end"])
        base = {"scenario": sc["name"], "start": sc["start"], "end": sc["end"], "note": sc.get("note", "")}
        if end < session_start or start > session_end:
            continue
        if not sc.get("ok", True):
            rows.append({**base, "detected": None, "status": "not run"})
            continue
        expected = SCENARIO_METRICS.get(sc["name"], set())
        lo, hi = start - timedelta(seconds=2), end + timedelta(seconds=5)
        hits = [a for a in anomalies if a["metric"] in expected and lo <= datetime.fromisoformat(a["timestamp"]) <= hi]
        if not hits:
            rows.append({**base, "detected": False, "status": "missed", "detectors": [], "metrics": []})
            continue
        first = min(hits, key=lambda a: a["timestamp"])
        inc_ids = sorted({inc["id"] for inc in incidents for a in hits
                          if inc["start"] <= a["timestamp"] <= inc["end"]})
        rows.append({
            **base,
            "detected": True,
            "status": "detected",
            "detection_delay_s": round((datetime.fromisoformat(first["timestamp"]) - start).total_seconds(), 1),
            "detectors": sorted({a["detector"] for a in hits}),
            "metrics": sorted({a["metric"] for a in hits}),
            "incident_ids": inc_ids,
        })
    return rows


def main():
    parser = argparse.ArgumentParser(description="DiagnostIQ Monitor: detect anomalies in a captured session")
    parser.add_argument("csv", nargs="?", help="session CSV (default: latest in sessions/)")
    parser.add_argument("--truth", help="scenarios log to score detection against (default: latest scenarios_*.json if it overlaps)")
    parser.add_argument("--window", type=int, default=30, help="rolling window in samples for the z-score detector")
    args = parser.parse_args()

    csv_path = Path(args.csv) if args.csv else latest("session_*.csv")
    if not csv_path or not csv_path.exists():
        sys.exit("No session CSV found. Run collector.py first.")

    df, meta, present = load_session(csv_path)
    if len(df) < 5:
        sys.exit(f"{csv_path.name} has only {len(df)} samples; capture at least 30 seconds.")
    interval = float(meta.get("interval_s", 1.0))

    z = detect_zscore(df, present, window=args.window)
    iso, iso_status = detect_isolation(df, present)
    rules, findings = detect_rules(df, interval)
    anomalies = z + iso + rules
    incidents = group_incidents(anomalies)

    session_start = df["timestamp"].iloc[0].to_pydatetime()
    session_end = df["timestamp"].iloc[-1].to_pydatetime()
    truth_path = args.truth or latest("scenarios_*.json")
    evaluation = evaluate(anomalies, incidents, truth_path, session_start, session_end) if truth_path else []

    result = {
        "session": meta or {"csv": csv_path.name},
        "analyzed_at": datetime.now().isoformat(timespec="seconds"),
        "samples": len(df),
        "metrics_analyzed": present,
        "detectors": {
            "zscore": {"count": len(z), "window": args.window, "threshold": 3.5},
            "isolation_forest": {"count": len(iso), "status": iso_status},
            "rules": {"count": len(rules)},
        },
        "summary": summarize(df, present),
        "findings": findings,
        "anomalies": anomalies,
        "incidents": incidents,
        "evaluation": evaluation,
        "truth_file": Path(truth_path).name if truth_path and evaluation else None,
    }
    out_path = csv_path.with_name(csv_path.stem + "_analysis.json")
    out_path.write_text(json.dumps(result, indent=2), encoding="utf-8")

    print(f"Session {csv_path.name}: {len(df)} samples, {len(present)} metrics")
    print(f"Detectors: z-score {len(z)}, isolation forest {len(iso)} ({iso_status}), rules {len(rules)}")
    for f in findings:
        print(f"Session finding [{f['severity']}]: {f['note']}")
    print(f"Incidents: {len(incidents)}")
    for inc in incidents:
        peaks = ", ".join(f"{METRICS.get(m, {}).get('label', m)}={p['value']}" for m, p in inc["peaks"].items())
        print(f"  #{inc['id']} [{inc['severity']:6}] t={inc['start_s']:.0f}-{inc['end_s']:.0f}s  {peaks}  via {'+'.join(inc['detectors'])}")
    if evaluation:
        ran = [e for e in evaluation if e["detected"] is not None]
        hit = sum(1 for e in ran if e["detected"])
        print(f"Scenario check ({Path(truth_path).name}): {hit}/{len(ran)} detected")
        for e in evaluation:
            if e["status"] == "detected":
                status = f"detected after {e['detection_delay_s']}s via {'+'.join(e['detectors'])} on {', '.join(e['metrics'])}"
            elif e["status"] == "not run":
                status = f"not run ({e['note']})"
            else:
                status = "MISSED"
            print(f"  {e['scenario']:8} {status}")
    print(f"Saved {out_path.name}")


if __name__ == "__main__":
    main()
