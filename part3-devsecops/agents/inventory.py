import re
from pathlib import Path

from agents.sources import canonical

PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.\-]*)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9_.\-+!]+)\s*(?:;.*)?$")
NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.\-]*)")


def find_manifest(project):
    project = Path(project)
    for name in ("requirements.txt", "requirements-prod.txt", "requirements/base.txt"):
        if (project / name).exists():
            return project / name
    raise FileNotFoundError(f"No requirements.txt found in {project}")


def parse(text):
    packages, unpinned = [], []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        m = PIN.match(line)
        if m:
            packages.append({"name": m.group(1), "key": canonical(m.group(1)), "version": m.group(2), "line": i})
        else:
            n = NAME.match(line)
            if n:
                unpinned.append({"name": n.group(1), "key": canonical(n.group(1)), "spec": line, "line": i})
    return packages, unpinned


def run(project):
    manifest = find_manifest(project)
    packages, unpinned = parse(manifest.read_text(encoding="utf-8"))
    return {"agent": "inventory", "manifest": str(manifest), "ecosystem": "PyPI",
            "packages": packages, "unpinned": unpinned}
