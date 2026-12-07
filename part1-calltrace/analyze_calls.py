import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_latest():
    cands = list(HERE.glob("**/calltrace_*.json"))
    cands = [p for p in cands if "_analysis" not in p.name]
    return max(cands, key=lambda p: p.stat().st_mtime) if cands else None


def compress_stack(stack):
    parts = stack.split(";")
    out = []
    i = 0
    while i < len(parts):
        j = i
        while j < len(parts) and parts[j] == parts[i]:
            j += 1
        run = j - i
        out.append(parts[i] if run == 1 else f"{parts[i]}×{run}")
        i = j
    return ";".join(out)


def recursion_depth(stack):
    parts = stack.split(";")
    best = 1
    i = 0
    while i < len(parts):
        j = i
        while j < len(parts) and parts[j] == parts[i]:
            j += 1
        best = max(best, j - i)
        i = j
    return best


def analyze(data):
    funcs = data["functions"]
    total_self = sum(f["self_ms"] for f in funcs) or 1e-9
    by_self = sorted(funcs, key=lambda f: -f["self_ms"])
    by_count = sorted(funcs, key=lambda f: -f["count"])
    findings = []

    for f in by_self[:3]:
        share = f["self_ms"] / total_self * 100
        if f["self_ms"] < 5 or share < 10:
            continue
        loc = f"{f['file']}:{f['line']}"
        leaf = f["count"] <= 2 and f["alloc_bytes"] == 0 and abs(f["self_ms"] - f["incl_ms"]) < 0.5
        if leaf and f["self_ms"] >= 20:
            findings.append({"kind": "hotspot_leaf", "severity": "high" if share >= 40 else "medium",
                             "text": f"{f['name']} ({loc}) accounts for {f['self_ms']:.0f} ms ({share:.0f}% of all "
                                     f"self-time) in {f['count']} call(s), with no traced work underneath it. That is "
                                     f"either heavy computation or a blocking wait (sleep, disk or network I/O, or a lock) — "
                                     f"wall-clock timing alone cannot tell these apart, so check {loc}."})
        else:
            findings.append({"kind": "hotspot", "severity": "high" if share >= 40 else "medium",
                             "text": f"{f['name']} ({loc}) is a hotspot: {f['self_ms']:.0f} ms of self-time "
                                     f"({share:.0f}% of the total) over {f['count']} call(s), in the work it does itself "
                                     f"rather than in functions it calls."})

    for f in funcs:
        net = f["alloc_bytes"] - f["freed_bytes"]
        if f["alloc_bytes"] > 0 and net >= 65536 and (f["freed_bytes"] == 0 or net > 0.5 * f["alloc_bytes"]):
            findings.append({"kind": "leak", "severity": "high",
                             "text": f"{f['name']} ({f['file']}:{f['line']}) allocated {f['alloc_bytes'] / 1024:.0f} KB "
                                     f"across {f['alloc_count']} allocation(s) and freed "
                                     f"{f['freed_bytes'] / 1024:.0f} KB. The {net / 1024:.0f} KB difference is never "
                                     f"released while tracing — a likely memory leak."})

    for f in by_count[:5]:
        avg_us = f["avg_ms"] * 1000
        if f["count"] >= 10000 and avg_us < 50:
            findings.append({"kind": "chatty", "severity": "medium",
                             "text": f"{f['name']} ({f['file']}:{f['line']}) was called {f['count']:,} times but each call "
                                     f"takes only {avg_us:.2f} µs. Very high call counts add up and often show work that "
                                     f"could be batched, cached or hoisted out of a loop."})
            break

    flame = data.get("flamegraph", [])
    deepest = max((recursion_depth(g["stack"]) for g in flame), default=1)
    if deepest >= 5:
        name = ""
        for g in flame:
            if recursion_depth(g["stack"]) == deepest:
                parts = g["stack"].split(";")
                for k in range(len(parts) - 1):
                    if parts[k] == parts[k + 1]:
                        name = parts[k]
                        break
                break
        rec_fn = next((f for f in funcs if f["name"] == name), None)
        if rec_fn:
            findings.append({"kind": "recursion", "severity": "medium",
                             "text": f"{name} ({rec_fn['file']}:{rec_fn['line']}) recurses about {deepest} levels deep and "
                                     f"ran {rec_fn['count']:,} times. Deep or wide recursion uses stack space and can be a "
                                     f"performance risk; an iterative version or memoization may help."})

    hot_path = None
    if flame:
        top = max(flame, key=lambda g: g["self_ms"])
        hot_path = {"stack": compress_stack(top["stack"]), "self_ms": top["self_ms"]}

    return {
        "program": data["program"],
        "duration_s": data["duration_s"],
        "events": data["events"],
        "events_overflow": data.get("events_overflow", False),
        "functions_shown": data["functions_shown"],
        "functions_hidden": data["functions_hidden"],
        "total_self_ms": round(total_self, 2),
        "top_by_self": by_self[:12],
        "top_by_count": by_count[:12],
        "hot_path": hot_path,
        "findings": findings,
        "flamegraph": flame,
    }


def main():
    parser = argparse.ArgumentParser(description="DiagnostIQ Trace (Mode A): analyze an internal function trace")
    parser.add_argument("trace", nargs="?", help="calltrace_*.json (default: latest)")
    parser.add_argument("--out")
    args = parser.parse_args()

    path = Path(args.trace) if args.trace else find_latest()
    if not path or not path.exists():
        sys.exit("No calltrace JSON found. Build and run the demo first.")
    data = json.loads(path.read_text(encoding="utf-8"))
    result = analyze(data)
    out = Path(args.out) if args.out else path.with_name(path.stem + "_analysis.json")
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")

    print(f"{result['program']}: {result['events']:,} events, {result['functions_shown']} functions, "
          f"{result['total_self_ms']:.0f} ms self-time total" + (" (BUFFER OVERFLOWED)" if result["events_overflow"] else ""))
    print("Top by self-time:")
    for f in result["top_by_self"][:6]:
        print(f"  {f['name']:16} {f['count']:>8,} calls  self {f['self_ms']:8.2f} ms  incl {f['incl_ms']:8.2f} ms"
              + (f"  net mem {(f['alloc_bytes'] - f['freed_bytes']) / 1024:+.0f} KB" if f["alloc_bytes"] else ""))
    if result["hot_path"]:
        print(f"Hottest path: {result['hot_path']['stack']}  ({result['hot_path']['self_ms']:.1f} ms)")
    print(f"Findings: {len(result['findings'])}")
    for f in result["findings"]:
        print(f"  [{f['severity']}] {f['text']}")
    print(f"Saved {out.name}")


if __name__ == "__main__":
    main()
