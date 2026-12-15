from agents import cpe, sources, versions
from agents.cvss31 import base_score, severity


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


def _same(ecosystem, a, b):
    if ecosystem == "PyPI":
        return sources.canonical(a) == sources.canonical(b)
    return a.lower() == b.lower()


def fixed_versions(osv, key, current, ecosystem="PyPI"):
    fixes = []
    for aff in (osv or {}).get("affected", []):
        pkg = aff.get("package", {})
        if pkg.get("ecosystem") != ecosystem or not _same(ecosystem, pkg.get("name", ""), key):
            continue
        for rng in aff.get("ranges", []):
            if rng.get("type") != "ECOSYSTEM":
                continue
            for ev in rng.get("events", []):
                f = ev.get("fixed")
                if versions.valid(f, ecosystem) and (not current or versions.compare(f, current, ecosystem) > 0):
                    fixes.append(f)
    return versions.lowest(fixes, ecosystem)


def _score(cve_id, osv_vec, offline, errors, progress):
    metric = None
    if cve_id:
        if progress and sources.cached("nvd", cve_id, max_age_h=24 * 7) is None and sources.seed_score(cve_id) is None and not offline:
            progress(f"NIST NVD lookup {cve_id}")
        try:
            metric = nvd_metric(sources.nvd_cve(cve_id, offline=offline))
        except Exception as e:
            errors.append(f"NVD {cve_id}: {e}")
    if (not metric or metric.get("score") is None) and osv_vec:
        sc = base_score(osv_vec)
        metric = {"score": sc, "severity": severity(sc), "vector": osv_vec, "version": osv_vec[5:8],
                  "source": "calculated from the advisory's CVSS vector", "nvd_scored": False}
    return metric


def _finding(p, gid, cve, advisories, summary, fixed, metric, after=None):
    metric = metric or {"score": None, "severity": "UNKNOWN", "vector": None, "version": None,
                        "source": "no score published", "nvd_scored": False}
    return {"package": p["name"], "key": p["key"], "version": p["version"], "id": gid, "cve": cve,
            "advisories": sorted(advisories), "summary": summary, "fixed_in": fixed, "fixed_after": after,
            "cvss": metric["score"], "severity": (metric["severity"] or severity(metric["score"])).upper(),
            "vector": metric["vector"], "cvss_version": metric["version"], "score_source": metric["source"],
            "nvd_url": f"https://nvd.nist.gov/vuln/detail/{cve}" if cve else None}


def _osv_findings(pkgs, ecosystem, offline, progress, errors):
    ids = sources.osv_batch([(p["name"], p["version"]) for p in pkgs], offline=offline, ecosystem=ecosystem)
    findings = []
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
            g = groups.setdefault(gid, {"cve": cves[0] if cves else None, "advisories": set(), "summary": "",
                                        "fixed": None, "osv_vector": None})
            g["advisories"].add(osv["id"])
            g["summary"] = g["summary"] or osv.get("summary") or (osv.get("details") or "").split("\n")[0][:240]
            fx = fixed_versions(osv, p["name"], p["version"], ecosystem)
            if fx and (g["fixed"] is None or versions.compare(fx, g["fixed"], ecosystem) < 0):
                g["fixed"] = fx
            g["osv_vector"] = g["osv_vector"] or osv_vector(osv)
        for gid, g in groups.items():
            metric = _score(g["cve"], g["osv_vector"], offline, errors, progress)
            findings.append(_finding(p, gid, g["cve"], g["advisories"], g["summary"], g["fixed"], metric))
    return findings, []


def _nvd_findings(pkgs, offline, progress, errors):
    findings, unchecked = [], []
    for p in pkgs:
        products = cpe.products_for(p["name"])
        if not products:
            unchecked.append({"package": p["name"], "version": p["version"],
                              "reason": "not in DiagnostIQ's list of C/C++ libraries tracked at NIST"})
            continue
        found_any, by_cve = False, {}
        for vendor, product in products:
            if progress and sources.cached("nvd_product", f"{vendor}_{product}", max_age_h=24) is None and not offline:
                progress(f"NIST NVD lookup {vendor}:{product}")
            try:
                data = sources.nvd_product(vendor, product, offline=offline)
            except Exception as e:
                errors.append(f"NVD {vendor}:{product}: {e}")
                continue
            if not data:
                continue
            if data.get("total"):
                found_any = True
            for cve in data.get("cves", []):
                if cve.get("status") == "Rejected" or cve["id"] in by_cve:
                    continue
                hit = cpe.affects(cve, vendor, product, p["version"])
                if hit is not None:
                    by_cve[cve["id"]] = (cve, hit)
        if not found_any:
            unchecked.append({"package": p["name"], "version": p["version"], "reason": "NIST returned no records for this library"})
            continue
        for cid, (cve, hit) in by_cve.items():
            metric = nvd_metric(cve)
            findings.append(_finding(p, cid, cid, {cid}, cve.get("summary", ""), hit["fixed"], metric, hit.get("after")))
    return findings, unchecked


def run(inventory, offline=False, progress=None):
    pkgs = inventory["packages"]
    eco = inventory.get("ecosystem", "PyPI")
    errors = []
    if eco == "C/C++":
        findings, unchecked = _nvd_findings(pkgs, offline, progress, errors)
        source = "NIST NVD product records (CPE)"
    else:
        findings, unchecked = _osv_findings(pkgs, eco, offline, progress, errors)
        source = "OSV"
    findings.sort(key=lambda f: (-(f["cvss"] or 0), f["package"], f["id"]))
    return {"agent": "vulnerabilities", "ecosystem": eco, "source": source, "findings": findings, "errors": errors,
            "unchecked": unchecked, "packages_scanned": len(pkgs),
            "vulnerable_packages": sorted({f["package"] for f in findings})}
