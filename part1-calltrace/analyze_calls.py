import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def find_latest():
    cands = [p for p in HERE.glob("**/calltrace_*.json") if "_analysis" not in p.name]
    return max(cands, key=lambda p: p.stat().st_mtime) if cands else None


def runs(stack):
    parts = stack.split(";")
    out, i = [], 0
    while i < len(parts):
        j = i
        while j < len(parts) and parts[j] == parts[i]:
            j += 1
        out.append((parts[i], j - i))
        i = j
    return out


def compress_stack(stack):
    return ";".join(n if k == 1 else f"{n}×{k}" for n, k in runs(stack))


def fmt_ms(v):
    if v <= 0:
        return "0 ms"
    return f"{v / 1000:.2f} s" if v >= 1000 else (f"{v:.1f} ms" if v >= 1 else f"{v * 1000:.1f} µs")


def fmt_us(us):
    if us >= 1000:
        return fmt_ms(us / 1000)
    return f"{us:.1f} µs" if us >= 1 else f"{us * 1000:.0f} ns"


def fmt_bytes(b):
    if b >= 1048576:
        return f"{b / 1048576:.1f} MB"
    if b >= 1024:
        return f"{b / 1024:.0f} KB"
    return f"{b} B"


def analyze(data):
    funcs = data["functions"]
    for f in funcs:
        f.setdefault("self_cpu_ms", 0.0)
        f.setdefault("incl_cpu_ms", 0.0)
        f["self_cpu_ms"] = min(f["self_cpu_ms"], f["self_ms"]) if f["self_ms"] > 0 else 0.0
        f["wait_ms"] = max(f["self_ms"] - f["self_cpu_ms"], 0.0)
        f["avg_self_us"] = f["self_ms"] / f["count"] * 1000 if f["count"] else 0.0

    ovh_ns = data.get("overhead_ns_per_event") or 0
    for f in funcs:
        f["approx"] = bool(ovh_ns) and f["count"] > 1 and f["avg_self_us"] * 1000 < 3 * ovh_ns
    total_self = sum(f["self_ms"] for f in funcs) or 1e-9
    by_self = sorted(funcs, key=lambda f: -f["self_ms"])
    by_count = sorted(funcs, key=lambda f: -f["count"])
    flame = data.get("flamegraph", [])

    recursion = {}
    for g in flame:
        for name, k in runs(g["stack"]):
            if k > recursion.get(name, 1):
                recursion[name] = k
    recursive = {n: d for n, d in recursion.items() if d >= 5}
    callers = {}
    for g in flame:
        r = runs(g["stack"])
        for i in range(1, len(r)):
            callers.setdefault(r[i][0], set()).add(r[i - 1][0])

    findings = []

    for f in by_self[:3]:
        share = f["self_ms"] / total_self * 100
        if f["self_ms"] < 5 or share < 10:
            continue
        loc = f"{f['file']}:{f['line']}"
        cpu_ratio = f["self_cpu_ms"] / f["self_ms"] if f["self_ms"] > 0 else 0
        sev = "high" if share >= 30 else "medium"
        if f["self_ms"] >= 20 and cpu_ratio < 0.3:
            findings.append({"kind": "blocking", "title": "Blocking wait", "severity": sev, "function": f["name"], "location": loc,
                             "metric": f"{fmt_ms(f['self_ms'])} waiting",
                             "text": f"Spent {fmt_ms(f['self_ms'])} ({share:.0f}% of all self-time) but used only "
                                     f"{fmt_ms(f['self_cpu_ms'])} of CPU. It was waiting, not computing — a sleep, disk or "
                                     f"network I/O, or a lock. Moving it off the main path or removing the wait saves that time."})
        else:
            findings.append({"kind": "hotspot", "title": "CPU hotspot", "severity": sev, "function": f["name"], "location": loc,
                             "metric": f"{fmt_ms(f['self_ms'])} computing",
                             "text": f"{fmt_ms(f['self_ms'])} of self-time ({share:.0f}% of the total), "
                                     f"{cpu_ratio * 100:.0f}% of it on the CPU, over {f['count']:,} call(s). This is real "
                                     f"computation in its own code — the place to optimize the algorithm."})

    for f in funcs:
        net = f["alloc_bytes"] - f["freed_bytes"]
        if f["alloc_bytes"] > 0 and net >= 65536 and (f["freed_bytes"] == 0 or net > 0.5 * f["alloc_bytes"]):
            findings.append({"kind": "leak", "title": "Memory leak", "severity": "high", "function": f["name"],
                             "location": f"{f['file']}:{f['line']}", "metric": f"{fmt_bytes(net)} never freed",
                             "text": f"Allocated {fmt_bytes(f['alloc_bytes'])} in {f['alloc_count']:,} allocation(s) and freed "
                                     f"{fmt_bytes(f['freed_bytes'])}. The rest was still held when tracing stopped — if it "
                                     f"keeps growing while the program runs, memory use climbs until it runs out."})

    for f in by_count[:6]:
        if f["name"] in recursive:
            continue
        if f["count"] >= 10000 and f["avg_self_us"] < 50:
            findings.append({"kind": "chatty", "title": "Chatty function", "severity": "medium", "function": f["name"],
                             "location": f"{f['file']}:{f['line']}", "metric": f"{f['count']:,} calls",
                             "text": f"Called {f['count']:,} times at about {fmt_us(f['avg_self_us'])} each "
                                     f"({fmt_ms(f['self_ms'])} in total). Each call is cheap, but the call itself has a cost; "
                                     f"batching, caching or moving it out of the loop removes most of it."})
            break

    for name, depth in sorted(recursive.items(), key=lambda kv: -kv[1])[:2]:
        rf = next((f for f in funcs if f["name"] == name), None)
        if not rf:
            continue
        findings.append({"kind": "recursion", "title": "Deep recursion", "severity": "medium", "function": name,
                         "location": f"{rf['file']}:{rf['line']}", "metric": f"{depth} levels · {rf['count']:,} calls",
                         "text": f"Calls itself about {depth} levels deep and ran {rf['count']:,} times in total "
                                 f"({fmt_ms(rf['incl_ms'])} including everything below it). Each extra level can double "
                                 f"the work; an iterative version or memoization usually helps."})

    order = {"high": 0, "medium": 1, "info": 2}
    findings.sort(key=lambda x: order.get(x["severity"], 3))

    hot_path = None
    if flame:
        top = max(flame, key=lambda g: g["self_ms"])
        hot_path = {"stack": compress_stack(top["stack"]), "self_ms": top["self_ms"]}

    cpu_total = sum(f["self_cpu_ms"] for f in funcs)
    return {
        "program": data["program"],
        "duration_s": data["duration_s"],
        "events": data["events"],
        "events_overflow": data.get("events_overflow", False),
        "overhead_ns_per_event": data.get("overhead_ns_per_event"),
        "estimated_overhead_ms": data.get("estimated_overhead_ms"),
        "cycles_per_second": data.get("cycles_per_second"),
        "functions_shown": data["functions_shown"],
        "functions_hidden": data["functions_hidden"],
        "total_self_ms": round(total_self, 3),
        "total_cpu_ms": round(cpu_total, 3),
        "total_wait_ms": round(max(total_self - cpu_total, 0), 3),
        "recursive": recursive,
        "callers": {k: sorted(v) for k, v in callers.items()},
        "functions": by_self,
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
    result = analyze(json.loads(path.read_text(encoding="utf-8")))
    out = Path(args.out) if args.out else path.with_name(path.stem + "_analysis.json")
    out.write_text(json.dumps(result, indent=2), encoding="utf-8")

    ovh = result["overhead_ns_per_event"]
    print(f"{result['program']}: {result['events']:,} events, {result['functions_shown']} functions, "
          f"{fmt_ms(result['total_self_ms'])} self-time ({fmt_ms(result['total_cpu_ms'])} on CPU)"
          + (f", overhead compensated at {ovh:.0f} ns/event" if ovh else "")
          + (" (BUFFER OVERFLOWED)" if result["events_overflow"] else ""))
    print(f"  {'function':16}{'calls':>9}{'self':>11}{'on CPU':>11}{'inclusive':>12}")
    for f in result["top_by_self"][:8]:
        print(f"  {f['name']:16}{f['count']:>9,}{fmt_ms(f['self_ms']):>11}{fmt_ms(f['self_cpu_ms']):>11}{fmt_ms(f['incl_ms']):>12}")
    print(f"Findings: {len(result['findings'])}")
    for f in result["findings"]:
        print(f"  [{f['severity']:6}] {f['title']:16} {f['function']:14} {f['metric']}")
    print(f"Saved {out.name}")


if __name__ == "__main__":
    main()
