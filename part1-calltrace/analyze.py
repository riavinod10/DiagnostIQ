import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT_DIR = HERE / "out"

CATEGORY_LABEL = {
    "file": "File I/O", "registry": "Registry", "memory": "Memory", "module": "Module loading",
    "thread": "Threads & processes", "wait": "Waiting / idle", "network": "Network", "ui": "UI messages",
}


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def summarize(data):
    apis = [a for a in data["apis"] if a["count"] > 0]
    duration = data["duration_s"] or 1e-9

    work = [a for a in apis if a["category"] != "wait"]
    wait = [a for a in apis if a["category"] == "wait"]
    total_calls = sum(a["count"] for a in work)
    work_ms = sum(a["total_ms"] for a in work)
    wait_ms = sum(a["total_ms"] for a in wait)

    by_cat = {}
    for a in work:
        c = by_cat.setdefault(a["category"], {"calls": 0, "ms": 0.0, "bytes": 0})
        c["calls"] += a["count"]
        c["ms"] += a["total_ms"]
        c["bytes"] += a["bytes"]

    for a in apis:
        a["avg_ms"] = a["total_ms"] / a["count"] if a["count"] else 0.0
        a["calls_per_s"] = a["count"] / duration

    by_time = sorted(work, key=lambda a: -a["total_ms"])
    by_count = sorted(work, key=lambda a: -a["count"])
    slowest_single = sorted(work, key=lambda a: -a["max_ms"])

    findings = []

    busy_share = work_ms / (work_ms + wait_ms) * 100 if (work_ms + wait_ms) else 0
    if wait and wait_ms > work_ms * 3:
        findings.append({"kind": "wait_bound", "severity": "info",
                         "text": f"The app spent most of its time waiting or idle ({wait_ms:.0f} ms waiting vs "
                                 f"{work_ms:.1f} ms of active system calls). It is limited by waiting for input or events, "
                                 f"not by CPU work."})

    if by_time:
        top = by_time[0]
        share = top["total_ms"] / work_ms * 100 if work_ms else 0
        if share >= 40:
            findings.append({"kind": "time_hotspot", "severity": "high" if share >= 60 else "medium",
                             "text": f"{top['name']} ({CATEGORY_LABEL[top['category']]}) accounts for {share:.0f}% of active "
                                     f"system-call time ({top['total_ms']:.1f} ms over {top['count']} calls)."})

    for a in by_count[:8]:
        if a["count"] >= 500 and a["avg_ms"] < 0.05:
            findings.append({"kind": "chatty", "severity": "medium",
                             "text": f"{a['name']} was called {a['count']} times ({a['calls_per_s']:.0f}/s) but each call is "
                                     f"tiny ({a['avg_ms'] * 1000:.1f} µs). High call volume like this is a common, cheap "
                                     f"way to lose performance; batching or caching these calls would help."})
            break

    for a in slowest_single[:5]:
        if a["max_ms"] >= 50 and a["max_ms"] > a["avg_ms"] * 10:
            arg = f" (slowest involved {a['slowest_arg']})" if a.get("slowest_arg") else ""
            findings.append({"kind": "slow_outlier", "severity": "medium",
                             "text": f"One {a['name']} call took {a['max_ms']:.0f} ms, far above its {a['avg_ms']:.2f} ms "
                                     f"average{arg}. A single slow call like this can cause a visible stall."})

    total_fail = sum(a["failures"] for a in work)
    if total_fail:
        worst = max(work, key=lambda a: a["failures"])
        if worst["failures"] >= 10:
            findings.append({"kind": "failures", "severity": "medium",
                             "text": f"{worst['name']} failed {worst['failures']} times. Repeated failing calls often mean the "
                                     f"app is probing for files or keys that do not exist, which wastes time."})

    for a in work:
        if a["category"] == "file" and a["bytes"] > 50 * 1024 * 1024:
            findings.append({"kind": "heavy_io", "severity": "medium",
                             "text": f"{a['name']} moved {a['bytes'] / 1048576:.0f} MB of data. Heavy file I/O can dominate "
                                     f"wall-clock time even when CPU use is low."})

    hot = sorted(data.get("timeline", []), key=lambda t: -t["busy_ms"])[:1]
    busiest_second = hot[0] if hot and hot[0]["busy_ms"] > 0 else None

    return {
        "process": data["process"],
        "duration_s": data["duration_s"],
        "started": data.get("started"),
        "hooked": sum(1 for a in data["apis"] if a["hooked"]),
        "total_calls": total_calls,
        "work_ms": round(work_ms, 2),
        "wait_ms": round(wait_ms, 2),
        "busy_share_pct": round(busy_share, 1),
        "calls_per_s": round(total_calls / duration, 1),
        "by_category": {k: {"calls": v["calls"], "ms": round(v["ms"], 2), "bytes": v["bytes"],
                            "label": CATEGORY_LABEL[k]} for k, v in sorted(by_cat.items(), key=lambda kv: -kv[1]["ms"])},
        "top_by_time": [brief(a) for a in by_time[:10]],
        "top_by_count": [brief(a) for a in by_count[:10]],
        "slowest_single": [brief(a) for a in slowest_single[:6] if a["max_ms"] > 0],
        "busiest_second": busiest_second,
        "findings": findings,
        "timeline": data.get("timeline", []),
    }


def brief(a):
    return {
        "name": a["name"], "category": a["category"], "label": CATEGORY_LABEL[a["category"]],
        "count": a["count"], "total_ms": round(a["total_ms"], 2), "avg_ms": round(a["avg_ms"], 4),
        "max_ms": round(a["max_ms"], 2), "bytes": a["bytes"], "failures": a["failures"],
        "calls_per_s": round(a["calls_per_s"], 1), "slowest_arg": a.get("slowest_arg"),
        "top_args": a.get("top_args", [])[:5],
    }


def main():
    parser = argparse.ArgumentParser(description="DiagnostIQ Trace: analyze an API-trace JSON into findings")
    parser.add_argument("trace", nargs="?", help="apitrace_*.json (default: latest in out/)")
    parser.add_argument("--out", help="output analysis JSON path")
    args = parser.parse_args()

    if args.trace:
        trace_path = Path(args.trace)
    else:
        files = sorted(OUT_DIR.glob("apitrace_*.json"), key=lambda p: p.stat().st_mtime)
        trace_path = files[-1] if files else None
    if not trace_path or not trace_path.exists():
        sys.exit("No apitrace JSON found. Run ct-attach.exe first.")

    data = load(trace_path)
    analysis = summarize(data)
    out = Path(args.out) if args.out else trace_path.with_name(trace_path.stem + "_analysis.json")
    out.write_text(json.dumps(analysis, indent=2), encoding="utf-8")

    print(f"{analysis['process']}: {analysis['total_calls']} calls in {analysis['duration_s']:.1f}s "
          f"({analysis['calls_per_s']:.0f}/s), {analysis['busy_share_pct']:.0f}% active vs waiting")
    print("By category (active system-call time):")
    for k, v in analysis["by_category"].items():
        print(f"  {v['label']:22} {v['calls']:6} calls  {v['ms']:9.1f} ms" + (f"  {v['bytes'] / 1048576:.1f} MB" if v['bytes'] else ""))
    print("Top functions by time:")
    for a in analysis["top_by_time"][:5]:
        print(f"  {a['name']:24} {a['count']:6} calls  {a['total_ms']:9.1f} ms  avg {a['avg_ms'] * 1000:.1f} us  max {a['max_ms']:.1f} ms")
    print(f"Findings: {len(analysis['findings'])}")
    for f in analysis["findings"]:
        print(f"  [{f['severity']}] {f['text']}")
    print(f"Saved {out.name}")


if __name__ == "__main__":
    main()
