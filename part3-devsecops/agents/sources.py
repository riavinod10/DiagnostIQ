import json
import os
import re
import threading
import time
from pathlib import Path

import requests

HERE = Path(__file__).resolve().parent
CACHE = HERE.parent / ".cache"
UA = {"User-Agent": "DiagnostIQ-DevSecOps/1.0"}
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PYPI = "https://pypi.org/pypi/{}/json"

_nvd_lock = threading.Lock()
_nvd_last = [0.0]


def canonical(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def _cache_path(kind, key):
    safe = re.sub(r"[^A-Za-z0-9_.=+-]", "_", key)
    return CACHE / kind / f"{safe}.json"


def cached(kind, key, max_age_h=None):
    p = _cache_path(kind, key)
    if not p.exists():
        return None
    if max_age_h is not None and time.time() - p.stat().st_mtime > max_age_h * 3600:
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except ValueError:
        return None


def store(kind, key, data):
    p = _cache_path(kind, key)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(data), encoding="utf-8")
    return data


def _get(url, params=None, headers=None, tries=5, timeout=30):
    delay = 2.0
    for attempt in range(tries):
        try:
            r = requests.get(url, params=params, headers={**UA, **(headers or {})}, timeout=timeout)
            if r.status_code in (403, 429, 500, 502, 503, 504):
                raise requests.HTTPError(f"{r.status_code} from {url}")
            r.raise_for_status()
            return r.json()
        except (requests.RequestException, ValueError):
            if attempt == tries - 1:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 30)


def osv_batch(packages, offline=False):
    out, todo = {}, []
    for name, version in packages:
        key = f"{canonical(name)}=={version}"
        hit = cached("osv_query", key, max_age_h=24)
        if hit is not None:
            out[(name, version)] = hit
        elif offline:
            out[(name, version)] = []
        else:
            todo.append((name, version))
    if todo:
        body = {"queries": [{"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for n, v in todo]}
        r = requests.post(OSV_BATCH, json=body, headers=UA, timeout=60)
        r.raise_for_status()
        for (n, v), res in zip(todo, r.json().get("results", [])):
            ids = [x["id"] for x in res.get("vulns", [])]
            out[(n, v)] = store("osv_query", f"{canonical(n)}=={v}", ids)
    return out


def osv_vuln(vid, offline=False):
    hit = cached("osv_vuln", vid, max_age_h=24 * 7)
    if hit is not None or offline:
        return hit
    return store("osv_vuln", vid, _get(OSV_VULN.format(vid)))


def nvd_cve(cve_id, offline=False):
    hit = cached("nvd", cve_id, max_age_h=24 * 7)
    if hit is not None or offline:
        return hit
    key = os.environ.get("NVD_API_KEY", "").strip()
    gap = 0.7 if key else 6.5
    with _nvd_lock:
        wait = _nvd_last[0] + gap - time.time()
        if wait > 0:
            time.sleep(wait)
        data = _get(NVD_API, params={"cveId": cve_id}, headers={"apiKey": key} if key else None, tries=6)
        _nvd_last[0] = time.time()
    vulns = data.get("vulnerabilities", [])
    return store("nvd", cve_id, vulns[0]["cve"] if vulns else {})


def pypi_info(name, offline=False):
    hit = cached("pypi", canonical(name), max_age_h=12)
    if hit is not None or offline:
        return hit
    data = _get(PYPI.format(name))
    slim = {"latest": data["info"]["version"], "requires_python": data["info"].get("requires_python"),
            "releases": {v: any(not f.get("yanked") for f in files) for v, files in data.get("releases", {}).items() if files}}
    return store("pypi", canonical(name), slim)
