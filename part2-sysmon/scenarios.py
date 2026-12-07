import argparse
import json
import multiprocessing as mp
import os
import tempfile
import time
from datetime import datetime
from pathlib import Path

SESSIONS_DIR = Path(__file__).resolve().parent / "sessions"
DOWNLOAD_URLS = [
    "https://speed.cloudflare.com/__down?bytes=200000000",
    "https://proof.ovh.net/files/100Mb.dat",
    "http://ipv4.download.thinkbroadband.com/100MB.zip",
]


def now():
    return datetime.now().isoformat(timespec="milliseconds")


def burn(stop_at):
    x = 0
    while time.time() < stop_at:
        x = (x * 1103515245 + 12345) & 0xFFFFFFFF


def scenario_cpu(seconds):
    stop_at = time.time() + seconds
    workers = [mp.Process(target=burn, args=(stop_at,)) for _ in range(os.cpu_count() or 2)]
    for w in workers:
        w.start()
    for w in workers:
        w.join()
    return f"{len(workers)} cores busy for {seconds}s"


def scenario_memory(total_mb, step_mb, step_s, hold_s):
    blocks = []
    held = 0
    while held < total_mb:
        blocks.append(b"\x01" * (step_mb * 1024 * 1024))
        held += step_mb
        time.sleep(step_s)
    time.sleep(hold_s)
    blocks.clear()
    return f"grew to {held} MB in {step_mb} MB steps every {step_s}s, held {hold_s}s, then released"


def scenario_disk(total_mb):
    chunk = os.urandom(8 * 1024 * 1024)
    path = Path(tempfile.gettempdir()) / f"diagnostiq_disk_{os.getpid()}.bin"
    written = 0
    try:
        with open(path, "wb") as f:
            while written < total_mb:
                f.write(chunk)
                written += 8
                if written % 64 == 0:
                    f.flush()
                    os.fsync(f.fileno())
            f.flush()
            os.fsync(f.fileno())
    finally:
        try:
            path.unlink()
        except OSError:
            pass
    return f"wrote {written} MB to {path.parent}"


def scenario_network(max_seconds):
    import requests

    last_error = None
    for url in DOWNLOAD_URLS:
        try:
            got = 0
            started = time.time()
            with requests.get(url, stream=True, timeout=10) as r:
                r.raise_for_status()
                for part in r.iter_content(chunk_size=1024 * 1024):
                    got += len(part)
                    if time.time() - started > max_seconds:
                        break
            return f"downloaded {got // (1024 * 1024)} MB in {round(time.time() - started)}s from {url.split('/')[2]}"
        except Exception as e:
            last_error = e
    raise RuntimeError(f"all download sources failed: {last_error}")


def scenario_latency(seconds):
    print(f"    Turn Wi-Fi OFF now, keep it off for {seconds}s, then turn it back on.")
    for left in range(seconds, 0, -1):
        print(f"    {left:2d}s left", end="\r", flush=True)
        time.sleep(1)
    print("    Turn Wi-Fi back ON now.          ")
    time.sleep(5)
    return f"Wi-Fi off for about {seconds}s (manual)"


def main():
    parser = argparse.ArgumentParser(description="DiagnostIQ Monitor: generate known events so detection can be verified")
    parser.add_argument("--run", default="cpu,memory,disk,network", help="comma list from cpu,memory,disk,network,latency")
    parser.add_argument("--baseline", type=int, default=30, help="quiet seconds before the first scenario")
    parser.add_argument("--gap", type=int, default=20, help="quiet seconds between scenarios")
    parser.add_argument("--cpu-seconds", type=int, default=20)
    parser.add_argument("--mem-mb", type=int, default=800, help="total memory to allocate")
    parser.add_argument("--mem-step-mb", type=int, default=100)
    parser.add_argument("--disk-mb", type=int, default=1024)
    parser.add_argument("--net-seconds", type=int, default=20)
    parser.add_argument("--latency-seconds", type=int, default=10)
    args = parser.parse_args()

    names = [n.strip() for n in args.run.split(",") if n.strip()]
    runners = {
        "cpu": lambda: scenario_cpu(args.cpu_seconds),
        "memory": lambda: scenario_memory(args.mem_mb, args.mem_step_mb, 2, 10),
        "disk": lambda: scenario_disk(args.disk_mb),
        "network": lambda: scenario_network(args.net_seconds),
        "latency": lambda: scenario_latency(args.latency_seconds),
    }
    unknown = [n for n in names if n not in runners]
    if unknown:
        parser.error(f"unknown scenario(s): {', '.join(unknown)}")

    SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
    log_path = SESSIONS_DIR / datetime.now().strftime("scenarios_%Y%m%d_%H%M%S.json")
    log = {"created": now(), "baseline_s": args.baseline, "gap_s": args.gap, "scenarios": []}

    print("Start collector.py in another terminal first, then let this run.")
    print(f"Baseline: staying quiet for {args.baseline}s")
    time.sleep(args.baseline)

    for n, name in enumerate(names):
        print(f"[{datetime.now():%H:%M:%S}] {name} starting")
        entry = {"name": name, "start": now()}
        try:
            entry["note"] = runners[name]()
            entry["ok"] = True
        except Exception as e:
            entry["note"] = f"failed: {e}"
            entry["ok"] = False
        entry["end"] = now()
        log["scenarios"].append(entry)
        log_path.write_text(json.dumps(log, indent=2), encoding="utf-8")
        print(f"[{datetime.now():%H:%M:%S}] {name} done: {entry['note']}")
        if n < len(names) - 1:
            print(f"Quiet for {args.gap}s")
            time.sleep(args.gap)

    print(f"Finished. Stop the collector now. Scenario log: {log_path.name}")


if __name__ == "__main__":
    mp.freeze_support()
    main()
