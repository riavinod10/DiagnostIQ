import json
import os
import re
import threading
import time
from pathlib import Path

import requests

HERE = Path(__file__).resolve().parent
CACHE = HERE.parent / ".cache"
SEED = HERE.parent / "seed" / "nvd_scores.json"
_seed = {}
UA = {"User-Agent": "DiagnostIQ-DevSecOps/1.0"}
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"
NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
PYPI = "https://pypi.org/pypi/{}/json"
CONAN_CONFIG = "https://raw.githubusercontent.com/conan-io/conan-center-index/master/recipes/{}/config.yml"
VCPKG_VERSIONS = "https://raw.githubusercontent.com/microsoft/vcpkg/master/versions/{}-/{}.json"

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


def _osv_key(ecosystem, name, version):
    if ecosystem == "PyPI":
        return f"{canonical(name)}=={version}"
    return f"{ecosystem}_{name.lower()}=={version}"


def osv_batch(packages, offline=False, ecosystem="PyPI"):
    out, todo = {}, []
    for name, version in packages:
        key = _osv_key(ecosystem, name, version)
        hit = cached("osv_query", key, max_age_h=24)
        if hit is not None:
            out[(name, version)] = hit
        elif offline:
            out[(name, version)] = []
        else:
            todo.append((name, version))
    if todo:
        body = {"queries": [{"package": {"name": n, "ecosystem": ecosystem}, "version": v} for n, v in todo]}
        r = requests.post(OSV_BATCH, json=body, headers=UA, timeout=60)
        r.raise_for_status()
        for (n, v), res in zip(todo, r.json().get("results", [])):
            ids = [x["id"] for x in res.get("vulns", [])]
            out[(n, v)] = store("osv_query", _osv_key(ecosystem, n, v), ids)
    return out


def osv_vuln(vid, offline=False):
    hit = cached("osv_vuln", vid, max_age_h=24 * 7)
    if hit is not None or offline:
        return hit
    return store("osv_vuln", vid, _get(OSV_VULN.format(vid)))


def _nvd_get(params):
    key = os.environ.get("NVD_API_KEY", "").strip()
    gap = 0.7 if key else 6.5
    with _nvd_lock:
        wait = _nvd_last[0] + gap - time.time()
        if wait > 0:
            time.sleep(wait)
        try:
            return _get(NVD_API, params=params, headers={"apiKey": key} if key else None, tries=6, timeout=90)
        finally:
            _nvd_last[0] = time.time()


def seed_score(cve_id):
    if not _seed and SEED.exists():
        try:
            _seed.update(json.loads(SEED.read_text(encoding="utf-8")))
        except ValueError:
            _seed["_"] = {}
    return _seed.get(cve_id)


def nvd_cve(cve_id, offline=False):
    hit = cached("nvd", cve_id, max_age_h=24 * 7)
    if hit is not None:
        return hit
    seeded = seed_score(cve_id)
    if seeded is not None or offline:
        return seeded
    data = _nvd_get({"cveId": cve_id})
    vulns = data.get("vulnerabilities", [])
    return store("nvd", cve_id, vulns[0]["cve"] if vulns else {})


def nvd_product(vendor, product, offline=False):
    from agents import cpe
    key = f"{vendor}_{product}"
    hit = cached("nvd_product", key, max_age_h=24)
    if hit is not None or offline:
        return hit
    cves, start, total = [], 0, None
    while total is None or start < total:
        data = _nvd_get({"virtualMatchString": f"cpe:2.3:a:{vendor}:{product}", "resultsPerPage": 2000, "startIndex": start})
        total = data.get("totalResults", 0)
        page = data.get("vulnerabilities", [])
        cves += [cpe.slim(v["cve"], vendor, product) for v in page]
        if not page:
            break
        start += len(page)
    return store("nvd_product", key, {"total": total, "cves": cves})


def pypi_info(name, offline=False):
    hit = cached("pypi", canonical(name), max_age_h=12)
    if hit is not None or offline:
        return hit
    data = _get(PYPI.format(name))
    slim = {"latest": data["info"]["version"], "requires_python": data["info"].get("requires_python"),
            "releases": {v: any(not f.get("yanked") for f in files) for v, files in data.get("releases", {}).items() if files}}
    return store("pypi", canonical(name), slim)


def _get_text(url, timeout=30):
    r = requests.get(url, headers=UA, timeout=timeout)
    if r.status_code == 404:
        return None
    r.raise_for_status()
    return r.text


def conan_versions(name, offline=False):
    key = f"conan_{name.lower()}"
    hit = cached("releases", key, max_age_h=24)
    if hit is not None or offline:
        return hit
    text = _get_text(CONAN_CONFIG.format(name.lower()))
    found = re.findall(r'^\s+"?([0-9][^":\s]*)"?\s*:', text or "", re.M)
    return store("releases", key, found)


def vcpkg_versions(name, offline=False):
    key = f"vcpkg_{name.lower()}"
    hit = cached("releases", key, max_age_h=24)
    if hit is not None or offline:
        return hit
    n = name.lower()
    text = _get_text(VCPKG_VERSIONS.format(n[0], n))
    found = []
    for v in (json.loads(text).get("versions", []) if text else []):
        ver = v.get("version") or v.get("version-semver") or v.get("version-string") or v.get("version-date")
        if ver and ver not in found:
            found.append(ver)
    return store("releases", key, found)


def releases(fmt, name, offline=False):
    try:
        if fmt in ("conan", "conan-py"):
            return conan_versions(name, offline=offline)
        if fmt == "vcpkg":
            return vcpkg_versions(name, offline=offline)
    except (requests.RequestException, ValueError):
        return None
    return None
