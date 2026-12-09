import json
import subprocess
import tempfile
from pathlib import Path

from packaging.version import InvalidVersion, Version

from agents import pyenv, reqfile, sources


def _v(s):
    try:
        return Version(s)
    except (InvalidVersion, TypeError):
        return None


def latest_stable(info):
    vs = [v for v, ok in (info.get("releases") or {}).items() if ok and _v(v) and not _v(v).is_prerelease]
    return str(max(vs, key=_v)) if vs else info.get("latest")


def resolve(requirements_text):
    with tempfile.TemporaryDirectory() as d:
        req = Path(d) / "requirements.txt"
        req.write_text(requirements_text, encoding="utf-8")
        p = subprocess.run([*pyenv.tool_python(), "-m", "pip", "install", "--dry-run", "--ignore-installed", "--quiet",
                            "--disable-pip-version-check", "-r", str(req)], capture_output=True, text=True, timeout=300)
        msg = (p.stderr or p.stdout).strip()
        return p.returncode == 0, msg[-3000:]


def run(inventory, vuln_result, offline=False, log=print):
    by_key = {}
    for f in vuln_result["findings"]:
        by_key.setdefault(f["key"], []).append(f)
    pinned = {p["key"]: p for p in inventory["packages"]}
    plans = []
    for key, fs in by_key.items():
        p = pinned[key]
        fixes = [f["fixed_in"] for f in fs if f["fixed_in"]]
        minimal = str(max((_v(x) for x in fixes), default=None)) if fixes else None
        info = sources.pypi_info(p["name"], offline=offline) or {}
        latest = latest_stable(info) if info else minimal
        if minimal and latest and _v(latest) < _v(minimal):
            latest = minimal
        target = latest or minimal
        cur, tgt = _v(p["version"]), _v(target)
        plans.append({"package": p["name"], "key": key, "current": p["version"], "minimal": minimal, "latest": latest,
                      "target": target, "strategy": "latest stable release", "reason": "security",
                      "fixes": sorted({f["id"] for f in fs}), "worst_cvss": max((f["cvss"] or 0) for f in fs),
                      "unfixable": [f["id"] for f in fs if not f["fixed_in"]],
                      "major_jump": bool(cur and tgt and tgt.major > cur.major)})
    text = Path(inventory["manifest"]).read_text(encoding="utf-8")
    resolution = {"ok": True, "message": "", "added": []}
    if plans:
        for attempt in range(3):
            targets = {pl["key"]: pl["target"] for pl in plans if pl["target"]}
            ok, msg = resolve(reqfile.rewrite(text, targets))
            resolution.update(ok=ok, message=msg)
            if ok:
                break
            low = msg.lower()
            added = False
            for key, p in pinned.items():
                if key in targets or (key not in low and p["name"].lower() not in low):
                    continue
                info = sources.pypi_info(p["name"], offline=offline) or {}
                latest = latest_stable(info) if info else None
                if not latest or latest == p["version"]:
                    continue
                plans.append({"package": p["name"], "key": key, "current": p["version"], "minimal": latest, "latest": latest,
                              "target": latest, "strategy": "needed so the other upgrades install together",
                              "reason": "dependency", "fixes": [], "worst_cvss": 0, "unfixable": [],
                              "major_jump": bool(_v(latest) and _v(p["version"]) and _v(latest).major > _v(p["version"]).major)})
                resolution["added"].append(p["name"])
                added = True
                log(f"  advisor: {p['name']} also has to move to {latest} so the set installs together")
            if not added:
                break
    return {"agent": "advisor", "plans": plans, "resolution": resolution}
