import argparse
import csv
import json
import platform
import re
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import psutil

SESSIONS_DIR = Path(__file__).resolve().parent / "sessions"

FIELDS = [
    "timestamp", "elapsed_s",
    "cpu_pct", "mem_used_pct", "mem_avail_mb",
    "net_sent_kbps", "net_recv_kbps",
    "disk_read_kbps", "disk_write_kbps", "disk_free_pct",
    "latency_ms", "packet_loss", "tcp_retrans_per_s",
    "proc_count", "proc_cpu_pct", "proc_rss_mb",
    "proc_read_kbps", "proc_write_kbps", "proc_threads", "proc_conns",
]

IS_WINDOWS = platform.system() == "Windows"
PING_TIME = re.compile(r"time[=<]\s*([\d.]+)\s*ms", re.IGNORECASE)



def os_name():
    if platform.system() == "Windows":
        try:
            build = sys.getwindowsversion().build
            return f"Windows {'11' if build >= 22000 else platform.release()} (build {build})"
        except Exception:
            pass
    return f"{platform.system()} {platform.release()}"

class Pinger(threading.Thread):
    def __init__(self, host, stop_event):
        super().__init__(daemon=True)
        self.host = host
        self.stop_event = stop_event
        self.latency_ms = None
        self.lost = 0
        self.lock = threading.Lock()

    def ping_once(self):
        if IS_WINDOWS:
            cmd = ["ping", "-n", "1", "-w", "1000", self.host]
        else:
            cmd = ["ping", "-c", "1", "-W", "1", self.host]
        try:
            flags = subprocess.CREATE_NO_WINDOW if IS_WINDOWS else 0
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=3, creationflags=flags).stdout
        except (subprocess.TimeoutExpired, OSError):
            return None
        match = PING_TIME.search(out)
        return float(match.group(1)) if match else None

    def run(self):
        while not self.stop_event.is_set():
            started = time.monotonic()
            value = self.ping_once()
            with self.lock:
                self.latency_ms = value
                if value is None:
                    self.lost += 1
            self.stop_event.wait(max(0.0, 1.0 - (time.monotonic() - started)))

    def take(self):
        with self.lock:
            value, lost = self.latency_ms, self.lost
            self.lost = 0
        return value, lost


class RetransCounter:
    def __init__(self):
        self.ok = False
        if not IS_WINDOWS:
            return
        try:
            import win32pdh
            self.pdh = win32pdh
            self.query = win32pdh.OpenQuery()
            self.counter = win32pdh.AddEnglishCounter(self.query, r"\TCPv4\Segments Retransmitted/sec")
            win32pdh.CollectQueryData(self.query)
            self.ok = True
        except Exception:
            self.ok = False

    def read(self):
        if not self.ok:
            return None
        try:
            self.pdh.CollectQueryData(self.query)
            return round(self.pdh.GetFormattedCounterValue(self.counter, self.pdh.PDH_FMT_DOUBLE)[1], 2)
        except Exception:
            return None


class ProcessWatcher:
    def __init__(self, name=None, pid=None):
        self.name = name.lower() if name else None
        self.pid = pid
        self.procs = {}
        self.prev_io = {}
        self.cpu_count = psutil.cpu_count() or 1

    @property
    def enabled(self):
        return bool(self.name or self.pid)

    def refresh(self):
        found = []
        if self.pid:
            if psutil.pid_exists(self.pid):
                found = [self.pid]
        else:
            for p in psutil.process_iter(["name"]):
                if (p.info["name"] or "").lower() == self.name:
                    found.append(p.pid)
        for pid in found:
            if pid not in self.procs:
                try:
                    proc = psutil.Process(pid)
                    proc.cpu_percent(None)
                    self.procs[pid] = proc
                except psutil.Error:
                    pass
        for pid in list(self.procs):
            if pid not in found:
                self.procs.pop(pid, None)
                self.prev_io.pop(pid, None)

    def sample(self, dt):
        self.refresh()
        cpu = rss = read = write = threads = conns = 0.0
        alive = 0
        for pid, proc in list(self.procs.items()):
            try:
                with proc.oneshot():
                    cpu += proc.cpu_percent(None)
                    rss += proc.memory_info().rss
                    threads += proc.num_threads()
                    try:
                        io = proc.io_counters()
                        prev = self.prev_io.get(pid)
                        if prev:
                            read += max(0, io.read_bytes - prev[0])
                            write += max(0, io.write_bytes - prev[1])
                        self.prev_io[pid] = (io.read_bytes, io.write_bytes)
                    except (psutil.AccessDenied, AttributeError):
                        pass
                    try:
                        getter = getattr(proc, "net_connections", None) or proc.connections
                        conns += len(getter(kind="inet"))
                    except psutil.AccessDenied:
                        pass
                alive += 1
            except psutil.NoSuchProcess:
                self.procs.pop(pid, None)
                self.prev_io.pop(pid, None)
            except psutil.AccessDenied:
                alive += 1
        return {
            "proc_count": alive,
            "proc_cpu_pct": round(cpu / self.cpu_count, 2),
            "proc_rss_mb": round(rss / 1048576, 2),
            "proc_read_kbps": round(read / 1024 / dt, 2),
            "proc_write_kbps": round(write / 1024 / dt, 2),
            "proc_threads": int(threads),
            "proc_conns": int(conns),
        }


class Collector:
    def __init__(self, interval, ping_host, process_name=None, pid=None, disk_path=None):
        self.interval = interval
        self.stop_event = threading.Event()
        self.pinger = Pinger(ping_host, self.stop_event)
        self.retrans = RetransCounter()
        self.proc = ProcessWatcher(process_name, pid)
        self.disk_path = disk_path or ("C:\\" if IS_WINDOWS else "/")
        self.rows = 0

    def run(self, csv_path, on_row=None):
        psutil.cpu_percent(None)
        prev_net = psutil.net_io_counters()
        prev_disk = psutil.disk_io_counters()
        prev_t = time.monotonic()
        start_t = prev_t
        self.pinger.start()
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=FIELDS)
            writer.writeheader()
            while not self.stop_event.wait(self.interval):
                now = time.monotonic()
                dt = max(now - prev_t, 1e-6)
                net = psutil.net_io_counters()
                disk = psutil.disk_io_counters()
                mem = psutil.virtual_memory()
                latency, lost = self.pinger.take()
                row = {
                    "timestamp": datetime.now().isoformat(timespec="milliseconds"),
                    "elapsed_s": round(now - start_t, 3),
                    "cpu_pct": psutil.cpu_percent(None),
                    "mem_used_pct": mem.percent,
                    "mem_avail_mb": round(mem.available / 1048576, 1),
                    "net_sent_kbps": round((net.bytes_sent - prev_net.bytes_sent) / 1024 / dt, 2),
                    "net_recv_kbps": round((net.bytes_recv - prev_net.bytes_recv) / 1024 / dt, 2),
                    "disk_read_kbps": round((disk.read_bytes - prev_disk.read_bytes) / 1024 / dt, 2) if disk and prev_disk else None,
                    "disk_write_kbps": round((disk.write_bytes - prev_disk.write_bytes) / 1024 / dt, 2) if disk and prev_disk else None,
                    "disk_free_pct": round(100 - psutil.disk_usage(self.disk_path).percent, 2),
                    "latency_ms": latency,
                    "packet_loss": lost,
                    "tcp_retrans_per_s": self.retrans.read(),
                }
                if self.proc.enabled:
                    row.update(self.proc.sample(dt))
                writer.writerow(row)
                f.flush()
                self.rows += 1
                if on_row:
                    on_row(row)
                prev_net, prev_disk, prev_t = net, disk, now

    def stop(self):
        self.stop_event.set()


def main():
    parser = argparse.ArgumentParser(description="DiagnostIQ Monitor: capture live system and network metrics until stopped")
    parser.add_argument("--interval", type=float, default=1.0, help="seconds between samples")
    parser.add_argument("--process", help="process name to watch, e.g. chrome.exe")
    parser.add_argument("--pid", type=int, help="process id to watch")
    parser.add_argument("--ping-host", default="8.8.8.8", help="host used for latency and packet loss")
    parser.add_argument("--duration", type=float, help="stop automatically after this many seconds")
    parser.add_argument("--label", default="", help="short label stored with the session")
    args = parser.parse_args()

    SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
    session_id = datetime.now().strftime("session_%Y%m%d_%H%M%S")
    csv_path = SESSIONS_DIR / f"{session_id}.csv"
    meta_path = SESSIONS_DIR / f"{session_id}.json"

    collector = Collector(args.interval, args.ping_host, args.process, args.pid)
    started_at = datetime.now()
    worker = threading.Thread(target=collector.run, args=(csv_path,), daemon=True)
    worker.start()

    target = args.process or (f"pid {args.pid}" if args.pid else "whole system")
    print(f"Capturing {target} every {args.interval}s -> {csv_path}")
    print("Press Enter or Ctrl+C to stop." if not args.duration else f"Stopping after {args.duration}s.")
    try:
        if args.duration:
            worker.join(args.duration)
        else:
            sys.stdin.readline()
    except KeyboardInterrupt:
        pass
    collector.stop()
    worker.join(timeout=5)
    stopped_at = datetime.now()

    meta = {
        "session_id": session_id,
        "label": args.label,
        "host": socket.gethostname(),
        "os": os_name(),
        "cpu_count": psutil.cpu_count(),
        "total_mem_mb": round(psutil.virtual_memory().total / 1048576),
        "interval_s": args.interval,
        "target": target,
        "ping_host": args.ping_host,
        "tcp_retrans_available": collector.retrans.ok,
        "started_at": started_at.isoformat(timespec="seconds"),
        "stopped_at": stopped_at.isoformat(timespec="seconds"),
        "duration_s": round((stopped_at - started_at).total_seconds(), 1),
        "samples": collector.rows,
        "csv": csv_path.name,
    }
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"Stopped. {collector.rows} samples saved to {csv_path.name}")


if __name__ == "__main__":
    main()
