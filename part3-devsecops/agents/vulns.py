from packaging.version import InvalidVersion, Version

from agents import sources
from agents.cvss31 import base_score, severity


def _v(s):
    try:
        return Version(s)
    except (InvalidVersion, TypeError):
        return None


ORGS = {"security-advisories@github.com": "GitHub", "secalert@redhat.com": "Red Hat", "cve@mitre.org": "MITRE",
        "security@huntr.dev": "huntr", "psirt@us.ibm.com": "IBM", "secure@microsoft.com": "Microsoft"}


def org_name(source):
    if source in ORGS:
        return ORGS[source]
    if "@" in source:
        return source.split("@")[-1]
    return "the reporting organisation"


def nvd_metric(cve):
    metrics = (cve or {}).get("metrics", {})
    for key, label in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0")):
        rows = metrics.get(key) or []
        if not rows:
            continue
        primary = [r for r in rows if r.get("type") == "Primary"]
        row = (primary or rows)[0]
        d = row.get("cvssData", {})
        by_nvd = row.get("source") == "nvd@nist.gov"
        return {"score": d.get("baseScore"), "severity": d.get("baseSeverity"), "vector": d.get("vectorString"),
                "version": label, "source": "NIST NVD" if by_nvd else f"{org_name(row.get('source', ''))}, published by NIST NVD",
                "nvd_scored": by_nvd}
    rows = metrics.get("cvssMetricV2") or []
    if rows:
        d = rows[0].get("cvssData", {})
        return {"score": d.get("baseScore"), "severity": rows[0].get("baseSeverity"), "vector": d.get("vectorString"),
                "version": "2.0", "source": "NIST NVD (CVSS 2.0)", "nvd_scored": True}
    return None


def osv_vector(osv):
    for s in (osv or {}).get("severity", []) or []:
        if s.get("type") == "CVSS_V3" and s.get("score", "").startswith("CVSS:3"):
            return s["score"]
    return None


def fixed_versions(osv, key, current):
    cur = _v(current)
    fixes = []
    for aff in (osv or {}).get("affected", []):
        pkg = aff.get("package", {})
        if pkg.get("ecosystem") != "PyPI" or sources.canonical(pkg.get("name", "")) != key:
            continue
        for rng in aff.get("ranges", []):
            if rng.get("type") != "ECOSYSTEM":
                continue
            for ev in rng.get("events", []):
                f = _v(ev.get("fixed"))
                if f and (cur is None or f > cur):
                    fixes.append(f)
    return str(min(fixes)) if fixes else None


def run(inventory, offline=False, progress=None):
    pkgs = inventory["packages"]
    ids = sources.osv_batch([(p["name"], p["version"]) for p in pkgs], offline=offline)
    findings, errors = [], []
    for p in pkgs:
        groups = {}
        for vid in ids.get((p["name"], p["version"]), []):
            try:
                osv = sources.osv_vuln(vid, offline=offline)
            except Exception as e:
                errors.append(f"OSV {vid}: {e}")
                continue
            if not osv:
                continue
            cves = sorted(a for a in [osv.get("id", "")] + osv.get("aliases", []) if a.startswith("CVE-"))
            gid = cves[0] if cves else osv["id"]
            g = groups.setdefault(gid, {"id": gid, "cve": cves[0] if cves else None, "advisories": set(),
                                        "summary": "", "fixed": None, "osv_vector": None})
            g["advisories"].add(osv["id"])
            g["summary"] = g["summary"] or osv.get("summary") or (osv.get("details") or "").split("\n")[0][:240]
            fx = fixed_versions(osv, p["key"], p["version"])
            if fx and (g["fixed"] is None or _v(fx) < _v(g["fixed"])):
                g["fixed"] = fx
            g["osv_vector"] = g["osv_vector"] or osv_vector(osv)
        for g in groups.values():
            metric = None
            if g["cve"]:
                if progress and sources.cached("nvd", g["cve"], max_age_h=24 * 7) is None and not offline:
                    progress(f"NIST NVD lookup {g['cve']}")
                try:
                    metric = nvd_metric(sources.nvd_cve(g["cve"], offline=offline))
                except Exception as e:
                    errors.append(f"NVD {g['cve']}: {e}")
            if (not metric or metric.get("score") is None) and g["osv_vector"]:
                sc = base_score(g["osv_vector"])
                metric = {"score": sc, "severity": severity(sc), "vector": g["osv_vector"], "version": g["osv_vector"][5:8],
                          "source": "calculated from the advisory's CVSS vector", "nvd_scored": False}
            metric = metric or {"score": None, "severity": "UNKNOWN", "vector": None, "version": None,
                                "source": "no score published", "nvd_scored": False}
            findings.append({"package": p["name"], "key": p["key"], "version": p["version"], "id": g["id"], "cve": g["cve"],
                             "advisories": sorted(g["advisories"]), "summary": g["summary"], "fixed_in": g["fixed"],
                             "cvss": metric["score"], "severity": (metric["severity"] or severity(metric["score"])).upper(),
                             "vector": metric["vector"], "cvss_version": metric["version"], "score_source": metric["source"],
                             "nvd_url": f"https://nvd.nist.gov/vuln/detail/{g['cve']}" if g["cve"] else None})
    findings.sort(key=lambda f: (-(f["cvss"] or 0), f["package"]))
    return {"agent": "vulnerabilities", "findings": findings, "errors": errors,
            "packages_scanned": len(pkgs), "vulnerable_packages": sorted({f["package"] for f in findings})}
