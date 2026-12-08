import argparse
import json
import ntpath
import os
import re
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, wait
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT_DIR = HERE / "out"

FILE_GROUPS = ["Program & system code", "Settings & app data", "User files", "Fonts", "Temp files", "Folders",
               "Memory-mapped pages", "Windows prefetch", "Other files", "Opened before tracing"]

KNOWN_VENDORS = {"aswhook.dll": "Avast antivirus", "sysfer.dll": "Symantec Endpoint Protection"}

NOT_PROBLEM_EXIT = {0, 1, 0x40010004, 0xC000013A}


def load(path):
    return json.loads(Path(path).read_text(encoding="utf-8"))


def anonymizer(enabled):
    user_re = re.compile(r"(?i)([a-z]:\\users\\)([^\\]+)")
    sid_re = re.compile(r"(?i)S-1-5-21-[\d-]+")
    me = os.environ.get("USERNAME", "")

    def anon(s):
        if not enabled or not isinstance(s, str):
            return s
        s = user_re.sub(lambda m: m.group(1) + ("<user>" if m.group(2).lower() not in ("public", "default") else m.group(2)), s)
        s = sid_re.sub("<user-sid>", s)
        if me and len(me) > 2:
            s = re.sub(re.escape(me), "<user>", s, flags=re.I)
        return s
    return anon


def file_group(path):
    p = path.lower()
    if p.startswith("(memory-mapped"):
        return "Memory-mapped pages"
    if p.startswith("("):
        return "Opened before tracing"
    ext = ntpath.splitext(p)[1]
    if "\\prefetch\\" in p:
        return "Windows prefetch"
    if "\\fonts\\" in p or ext in (".ttf", ".ttc", ".otf", ".fon", ".fnt"):
        return "Fonts"
    if "\\temp\\" in p or "\\tmp\\" in p or "\\inetcache\\" in p:
        return "Temp files"
    if ext in (".dll", ".exe", ".mui", ".nls", ".sys", ".drv", ".winmd", ".pri", ".ocx", ".cpl") or "\\winsxs\\" in p:
        return "Program & system code"
    if re.search(r"\\users\\[^\\]+\\(documents|desktop|downloads|pictures|music|videos|onedrive)\\", p):
        return "User files"
    if ("\\appdata\\" in p or "\\programdata\\" in p or
            ext in (".ini", ".json", ".xml", ".config", ".dat", ".db", ".sqlite", ".log", ".etl", ".reg", ".cfg", ".toml", ".yaml")):
        return "Settings & app data"
    if p.endswith("\\"):
        return "Folders"
    return "Other files"


def merge_files(files):
    merged = {}
    for f in files:
        key = f["path"].lower()
        if key not in merged:
            merged[key] = dict(f)
            continue
        m = merged[key]
        for k in ("opens", "reads", "writes", "other", "bytes_read", "bytes_written", "failures", "not_found"):
            m[k] += f[k]
        m["total_ms"] += f["total_ms"]
        m["max_ms"] = max(m["max_ms"], f["max_ms"])
        m["first_s"] = min(m["first_s"], f["first_s"])
    out = list(merged.values())
    for f in out:
        f["ops"] = f["opens"] + f["reads"] + f["writes"] + f["other"]
        f["group"] = file_group(f["path"])
    return sorted(out, key=lambda f: (-f["total_ms"], -f["ops"]))


def hive_of(key):
    k = key.upper()
    if k.startswith("HKLM"):
        return "HKLM"
    if k.startswith("HKCU"):
        return "HKCU"
    if k.startswith("HKU"):
        return "HKU"
    return "Other"


def company_of(path):
    try:
        import win32api
        info = win32api.GetFileVersionInfo(path, "\\VarFileInfo\\Translation")
        lang, cp = info[0]
        return win32api.GetFileVersionInfo(path, f"\\StringFileInfo\\{lang:04x}{cp:04x}\\CompanyName") or None
    except Exception:
        return None


def classify_modules(images, roots):
    win = os.environ.get("SystemRoot", r"C:\Windows").lower().rstrip("\\") + "\\"
    app_dirs = {ntpath.dirname(r["image"]).lower() + "\\" for r in roots if r.get("image")}
    root_imgs = {r["image"].lower() for r in roots if r.get("image")}
    out = []
    for im in images:
        p = im["path"]
        pl = p.lower()
        name = ntpath.basename(p)
        if pl in root_imgs:
            kind = "App's own"
        elif pl.startswith(win):
            kind = "Windows"
        elif any(pl.startswith(d) for d in app_dirs):
            kind = "App's own"
        elif "\\windowsapps\\microsoft." in pl:
            kind = "Microsoft frameworks"
        else:
            kind = "Third-party"
        vendor = KNOWN_VENDORS.get(name.lower())
        if kind == "Third-party" and not vendor:
            vendor = company_of(p)
        out.append({"name": name, "path": p, "kind": kind, "vendor": vendor, "before_trace": im.get("before_trace", False),
                    "t": im["t"]})
    return out


def reverse_dns(addrs, budget=2.5):
    names = {}
    if not addrs:
        return names
    pool = ThreadPoolExecutor(max_workers=min(8, len(addrs)))
    futs = {pool.submit(socket.gethostbyaddr, a): a for a in addrs}
    done, _ = wait(futs, timeout=budget)
    for f in done:
        try:
            names[futs[f]] = f.result()[0]
        except Exception:
            pass
    pool.shutdown(wait=False, cancel_futures=True)
    return names


def fms(v):
    if v <= 0:
        return "0 ms"
    return f"{v / 1000:.1f} s" if v >= 1000 else (f"{v:.1f} ms" if v >= 1 else f"{v * 1000:.0f} \u00b5s")


def fbytes(b):
    if b >= 1 << 30:
        return f"{b / (1 << 30):.1f} GB"
    if b >= 1 << 20:
        return f"{b / (1 << 20):.1f} MB"
    if b >= 1024:
        return f"{b / 1024:.0f} KB"
    return f"{b:.0f} B"


def short(path, n=60):
    return path if len(path) <= n else "\u2026" + path[-(n - 1):]


def summarize(d, anon, dns=True):
    dur = max(d["duration_s"], 1e-6)
    s = d["summary"]
    files = merge_files(d["files"])
    for f in files:
        f["path"] = anon(f["path"])
    regs = [dict(r, key=anon(r["key"]), hive=hive_of(r["key"])) for r in d["registry"]]
    for r in regs:
        r["value"] = anon(r.get("value"))
        r["label"] = r["key"] + (f" \u2192 {r['value']}" if r.get("value") else "")
    procs = [dict(p, image=anon(p["image"])) for p in d["processes"]]
    roots = [p for p in d["processes"] if p["root"]]
    modules = classify_modules(d["images"], roots)
    for m in modules:
        m["path"] = anon(m["path"])
    net = d["network"]
    names = reverse_dns([n["remote"] for n in net[:6] if n["sent"] + n["recv"] > 0]) if dns and net else {}
    for n in net:
        n["host"] = names.get(n["remote"])
        n["label"] = f"{n['host'] or n['remote']}:{n['port']}"
        n["bytes"] = n["sent"] + n["recv"]

    groups = {}
    for f in files:
        g = groups.setdefault(f["group"], {"ops": 0, "ms": 0.0, "bytes": 0, "files": 0})
        g["ops"] += f["ops"]
        g["ms"] += f["total_ms"]
        g["bytes"] += f["bytes_read"] + f["bytes_written"]
        g["files"] += 1
    groups = {k: {**v, "ms": round(v["ms"], 3)} for k, v in sorted(groups.items(), key=lambda kv: FILE_GROUPS.index(kv[0]))}

    reg_total = s["registry_ops"]
    reg_nf = sum(r["not_found"] for r in regs)
    reg_fail = s["registry_failures"]
    reg_other_fail = max(reg_fail - reg_nf, 0)
    file_nf = sum(f["not_found"] for f in files)
    hives = {}
    for r in regs:
        h = hives.setdefault(r["hive"], {"ops": 0, "not_found": 0})
        h["ops"] += r["count"]
        h["not_found"] += r["not_found"]

    tl = d["timeline"]
    busiest = max(tl, key=lambda t: t["file_ops"] + t["reg_ops"], default=None)
    total_ops = s["file_ops"] + s["registry_ops"]
    net_bytes = s["net_sent"] + s["net_recv"]
    retrans = sum(n["retransmits"] for n in net)
    third = [m for m in modules if m["kind"] == "Third-party"]
    slow_ops = [dict(o, path=anon(o["path"])) for o in d["slowest_file_ops"]]

    findings = []

    def add(kind, title, sev, subject, location, metric, text):
        findings.append({"kind": kind, "title": title, "severity": sev, "function": subject, "location": location,
                         "metric": metric, "text": text})

    if slow_ops and slow_ops[0]["ms"] >= 50:
        o = slow_ops[0]
        sev = "high" if o["ms"] >= 250 else "medium"
        add("slow_file", "Slow file operation", sev, ntpath.basename(o["path"].rstrip("\\")) or o["path"], o["path"],
            f"{fms(o['ms'])} once",
            f"A single {o['op']} on {short(o['path'])} took {fms(o['ms'])} at {o['t']:.1f} s. While Windows was "
            f"waiting on the disk the thread that asked for it was blocked; if that was the UI thread, the app froze "
            f"for that long.")

    wait_share = s["file_ms"] / (dur * 1000) * 100
    if s["file_ms"] >= 100 and wait_share >= 5:
        top = files[0] if files else None
        sev = "high" if wait_share >= 25 else "medium"
        add("disk_wait", "Waiting on the disk", sev, ntpath.basename(top["path"].rstrip("\\")) if top else "",
            "File I/O", f"{wait_share:.0f}% of the session",
            f"File operations added up to {fms(s['file_ms'])} of waiting over {dur:.1f} s. "
            + (f"The biggest share was {short(top['path'])} ({fms(top['total_ms'])})." if top else ""))

    if file_nf >= 20:
        miss = sorted((f for f in files if f["not_found"]), key=lambda f: -f["not_found"])[:3]
        add("missing_files", "Looking for files that don't exist", "medium" if file_nf >= 100 else "info",
            ntpath.basename(miss[0]["path"].rstrip("\\")) if miss else "", "File I/O", f"{file_nf:,} misses",
            f"The app tried to open {file_nf:,} files or folders that were not there, for example "
            + ", ".join(short(f["path"], 50) for f in miss) + ". Each miss is cheap, but a long search path or a missing "
            "config file repeated on every start adds up.")

    if reg_total >= 200 and reg_nf / reg_total >= 0.2:
        top_nf = max(regs, key=lambda r: r["not_found"], default=None)
        sev = "medium" if reg_nf >= 1000 else "info"
        add("registry_probing", "Registry probing", sev, top_nf["value"] or top_nf["key"].split("\\")[-1] if top_nf else "",
            "Registry", f"{reg_nf / reg_total * 100:.0f}% of lookups missed",
            f"{reg_nf:,} of {reg_total:,} registry lookups asked for settings that do not exist"
            + (f", most often {short(top_nf['label'], 70)} ({top_nf['not_found']}\u00d7)" if top_nf else "")
            + ". Windows and its libraries check many optional settings, so this is usually normal; it only matters if "
              "the same missing value is read over and over.")

    if reg_other_fail >= 20:
        add("registry_errors", "Registry access errors", "medium", "", "Registry", f"{reg_other_fail:,} errors",
            f"{reg_other_fail:,} registry operations failed for reasons other than 'not found' (for example access denied). "
            f"That usually means the app expects permissions it does not have.")

    hot_key = max(regs, key=lambda r: r["count"], default=None)
    if hot_key and hot_key["count"] >= 200 and hot_key["count"] / dur >= 20:
        add("registry_rereads", "Reads the same setting repeatedly", "medium", hot_key["label"].split("\\")[-1],
            hot_key["key"], f"{hot_key['count']:,} reads",
            f"{short(hot_key['label'], 80)} was accessed {hot_key['count']:,} times ({hot_key['count'] / dur:.0f} per second). "
            f"Reading it once and caching the value would remove that work.")

    small = [f for f in files if f["reads"] >= 500 and f["bytes_read"] / max(f["reads"], 1) < 4096]
    if small:
        f = max(small, key=lambda x: x["reads"])
        add("small_reads", "Many tiny reads", "medium", ntpath.basename(f["path"]), f["path"], f"{f['reads']:,} reads",
            f"{short(f['path'])} was read {f['reads']:,} times at about {f['bytes_read'] / f['reads']:.0f} bytes each. "
            f"Reading in bigger blocks would cut the number of trips to the file system.")

    big = s["read_bytes"] + s["write_bytes"]
    if big >= 50 << 20:
        add("heavy_io", "Heavy file I/O", "medium", "", "File I/O", f"{fbytes(big)} moved",
            f"The app read {fbytes(s['read_bytes'])} and wrote {fbytes(s['write_bytes'])}. Large transfers like this can "
            f"dominate how long things take even when the CPU is quiet.")

    if retrans >= 10:
        add("retransmits", "Network retransmissions", "medium", "", "Network", f"{retrans} retransmits",
            f"TCP had to resend data {retrans} times, which usually points to a weak or congested connection.")

    for p in procs:
        code = p["exit_code"]
        if p["exited"] and code not in NOT_PROBLEM_EXIT:
            crash = code >= 0xC0000000
            add("bad_exit", "Process crashed" if crash else "Process exited with an error", "high" if crash else "medium",
                p["name"], f"pid {p['pid']}", f"exit code 0x{code:08X}",
                f"{p['name']} ended with exit code 0x{code:08X}"
                + (" (an access violation \u2014 the program touched memory it should not have)." if code == 0xC0000005 else ".")
                + " This is worth checking first.")

    if third:
        names_v = ", ".join(f"{m['name']} ({m['vendor']})" if m["vendor"] else m["name"] for m in third[:4])
        add("injected", "Outside code inside the app", "info", third[0]["name"], "Loaded modules", f"{len(third)} module(s)",
            f"{len(third)} module(s) from outside Windows and the app were loaded into it: {names_v}. Antivirus and overlay "
            f"tools do this on purpose; they are worth knowing about when an app behaves oddly or slowly.")

    if net_bytes:
        top_n = net[0]
        add("network", "Network activity", "info", top_n["label"], "Network", fbytes(net_bytes),
            f"The app sent {fbytes(s['net_sent'])} and received {fbytes(s['net_recv'])} across {len(net)} address(es); "
            f"the most data went to {top_n['label']} ({fbytes(top_n['bytes'])}).")

    if total_ops < dur * 5 and not net_bytes:
        add("idle", "Mostly idle", "info", "", "", f"{total_ops / dur:.1f} operations/s",
            f"Only {total_ops:,} file and registry operations happened in {dur:.1f} s. The app was mostly waiting for input, "
            f"which is normal when nobody is using it.")

    lost = d["collection"]["events_lost"] + d["collection"]["realtime_buffers_lost"]
    if lost:
        add("lost", "Some events were dropped", "info", "", "Collection", f"{lost:,} lost",
            "Windows could not deliver every event in time, so the counts above are slightly low.")

    order = {"high": 0, "medium": 1, "info": 2}
    findings.sort(key=lambda x: order[x["severity"]])

    return {
        "tool": "ct-etw",
        "process": d["target"],
        "mode": d["mode"],
        "cmdline": anon(d.get("cmdline", "")),
        "started": d.get("started_utc"),
        "duration_s": d["duration_s"],
        "collection": d["collection"],
        "summary": s,
        "file_wait_share_pct": round(wait_share, 2),
        "file_groups": groups,
        "files": files[:400],
        "slowest_file_ops": slow_ops[:15],
        "file_ops": d["file_ops"],
        "registry": sorted(regs, key=lambda r: -r["count"])[:300],
        "registry_ops": d["registry_ops"],
        "registry_not_found": reg_nf,
        "registry_other_failures": reg_other_fail,
        "hives": hives,
        "network": net[:50],
        "retransmits": retrans,
        "processes": procs,
        "modules": modules,
        "module_counts": {k: sum(1 for m in modules if m["kind"] == k)
                          for k in ("App's own", "Windows", "Microsoft frameworks", "Third-party")},
        "busiest_second": busiest,
        "timeline": tl,
        "findings": findings,
    }


def main():
    parser = argparse.ArgumentParser(description="DiagnostIQ Trace (ETW mode): turn a ct-etw JSON into findings")
    parser.add_argument("trace", nargs="?", help="etw_*.json (default: latest in out/)")
    parser.add_argument("--out", help="output analysis JSON path")
    parser.add_argument("--keep-paths", action="store_true", help="do not hide your Windows user name in paths")
    parser.add_argument("--no-dns", action="store_true", help="skip reverse DNS lookups of network addresses")
    args = parser.parse_args()

    if args.trace:
        trace_path = Path(args.trace)
    else:
        files = sorted((f for f in OUT_DIR.glob("etw_*.json") if not f.stem.endswith("_analysis")),
                       key=lambda p: p.stat().st_mtime)
        trace_path = files[-1] if files else None
    if not trace_path or not trace_path.exists():
        sys.exit("No etw_*.json found. Run ct-etw.exe first.")

    a = summarize(load(trace_path), anonymizer(not args.keep_paths), dns=not args.no_dns)
    out = Path(args.out) if args.out else trace_path.with_name(trace_path.stem + "_analysis.json")
    out.write_text(json.dumps(a, indent=2), encoding="utf-8")

    s = a["summary"]
    print(f"{a['process']} ({a['mode']}): {a['duration_s']:.1f} s, {len(a['processes'])} process(es)")
    print(f"  files     {s['file_ops']:,} ops, {fms(s['file_ms'])} waiting ({a['file_wait_share_pct']:.1f}% of the session)")
    for k, v in a["file_groups"].items():
        print(f"            {k:24} {v['ops']:6,} ops  {fms(v['ms']):>9}  {v['files']} files")
    print(f"  registry  {s['registry_ops']:,} ops, {a['registry_not_found']:,} not found, {a['registry_other_failures']:,} other errors")
    print(f"  network   {fbytes(s['net_sent'])} sent, {fbytes(s['net_recv'])} received, {len(a['network'])} endpoints")
    print(f"  modules   " + ", ".join(f"{v} {k.lower()}" for k, v in a["module_counts"].items()))
    print(f"Findings: {len(a['findings'])}")
    for f in a["findings"]:
        print(f"  [{f['severity']}] {f['title']}: {f['text']}")
    print(f"Saved {out.name}")


if __name__ == "__main__":
    main()
