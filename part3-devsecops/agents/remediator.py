import difflib
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from agents import gate, impact, inventory, pyenv, reqfile, vulns

SYSTEM = ("You fix Python application code after dependency upgrades. You change as little as possible, keep "
          "behaviour identical, never edit tests and never add comments. You reply with JSON only.")
SKIP = shutil.ignore_patterns(".venv", "venv", "__pycache__", ".pytest_cache", "*.pyc")


def venv_python(venv):
    for rel in ("Scripts/python.exe", "bin/python.exe", "bin/python"):
        if (venv / rel).exists():
            return venv / rel
    return venv / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def sh(cmd, cwd=None, timeout=900):
    p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)
    return p.returncode, (p.stdout + "\n" + p.stderr).strip()


def install(app_dir, venv, req_text, log):
    if venv.exists():
        shutil.rmtree(venv, ignore_errors=True)
    code, out = sh([*pyenv.tool_python(), "-m", "venv", str(venv)])
    if code:
        return False, out
    (app_dir / "requirements.txt").write_text(req_text, encoding="utf-8")
    if not venv_python(venv).exists():
        return False, f"The clean environment was created without a Python interpreter.\n{out}"
    py = str(venv_python(venv))
    code, out = sh([py, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "-r", "requirements.txt", "pytest"], cwd=app_dir)
    return code == 0, out[-4000:]


def run_tests(app_dir, venv):
    code, out = sh([str(venv_python(venv)), "-m", "pytest", "-q", "-p", "no:cacheprovider"], cwd=app_dir, timeout=600)
    m = re.search(r"(\d+) passed", out)
    f = re.search(r"(\d+) (failed|error)", out)
    return code == 0, out[-6000:], {"passed": int(m.group(1)) if m else 0, "failed": int(f.group(1)) if f else (0 if code == 0 else 1)}


def code_files(app_dir):
    return sorted(p for p in app_dir.rglob("*.py") if "tests" not in p.relative_to(app_dir).parts and ".venv" not in p.parts)


def parse_json(text):
    m = re.search(r"\{.*\}", text or "", re.S)
    if not m:
        return None
    try:
        return json.loads(m.group(0))
    except ValueError:
        return None


def ai_fix(app_dir, changes, test_output, ask):
    files = "\n\n".join(f"### {p.relative_to(app_dir).as_posix()}\n```python\n{p.read_text(encoding='utf-8')}\n```"
                        for p in code_files(app_dir))
    prompt = (f"These dependency versions were changed:\n{changes}\n\nThe test suite now fails:\n```\n{test_output[-3500:]}\n```\n\n"
              f"Application source files (tests are not shown and must not be changed):\n{files}\n\n"
              'Reply with JSON only: {"explanation": "one or two sentences", "changes": [{"path": "app/x.py", '
              '"content": "the complete new file"}]}. Change only files listed above, as little as possible, and add no comments.')
    data = parse_json(ask(prompt, SYSTEM))
    if not data or not isinstance(data.get("changes"), list):
        return None, "The AI did not return a usable fix."
    allowed = {p.relative_to(app_dir).as_posix(): p for p in code_files(app_dir)}
    applied = []
    for ch in data["changes"]:
        path = str(ch.get("path", "")).replace("\\", "/").lstrip("./")
        content = ch.get("content")
        if path not in allowed or not isinstance(content, str) or len(content) > 200_000:
            continue
        allowed[path].write_text(content if content.endswith("\n") else content + "\n", encoding="utf-8")
        applied.append(path)
    if not applied:
        return None, "The AI's changes were outside the files it is allowed to edit."
    return applied, data.get("explanation", "")


def udiff(old, new, name):
    return "".join(difflib.unified_diff(old.splitlines(True), new.splitlines(True), f"a/{name}", f"b/{name}"))


def run(project, inv, plan, out_dir, threshold=7.0, ask=None, apply=False, offline=False, log=print):
    project = Path(project).resolve()
    base = Path(tempfile.gettempdir()) / "diq-devsecops"
    if base.exists():
        for old in base.iterdir():
            shutil.rmtree(old, ignore_errors=True)
    work = base / time.strftime("%Y%m%d_%H%M%S")
    app_dir = work / "app"
    shutil.copytree(project, app_dir, ignore=SKIP)
    venv = work / ".venv"
    manifest_name = Path(inv["manifest"]).name
    original_req = (project / manifest_name).read_text(encoding="utf-8")
    original_code = {p.relative_to(app_dir).as_posix(): p.read_text(encoding="utf-8") for p in code_files(app_dir)}
    attempts = []
    strategies = [("latest", {p["key"]: p["target"] for p in plan["plans"] if p["target"]})]
    minimal = {p["key"]: (p["minimal"] or p["target"]) for p in plan["plans"] if p["minimal"] or p["target"]}
    if minimal != strategies[0][1]:
        strategies.append(("minimal", minimal))
    success = None
    for name, targets in strategies:
        for rel, text in original_code.items():
            (app_dir / rel).write_text(text, encoding="utf-8")
        req = reqfile.rewrite(original_req, targets)
        changes = "\n".join(f"- {p['package']} {p['current']} -> {targets.get(p['key'])}" for p in plan["plans"] if p["key"] in targets)
        log(f"  remediator: installing the {name} versions in a clean environment")
        ok, out = install(app_dir, venv, req, log)
        if not ok:
            attempts.append({"strategy": name, "step": "install", "ok": False, "detail": out[-1500:]})
            log(f"  remediator: install failed for the {name} versions")
            continue
        passed, out, counts = run_tests(app_dir, venv)
        attempts.append({"strategy": name, "step": "tests", "ok": passed, "counts": counts, "detail": out[-2500:]})
        log(f"  remediator: tests {'passed' if passed else 'failed'} ({counts['passed']} passed, {counts['failed']} failing)")
        tries = 0
        while not passed and ask and tries < 2:
            tries += 1
            log(f"  remediator: asking the AI to repair the code (attempt {tries})")
            applied, why = ai_fix(app_dir, changes, out, ask)
            attempts.append({"strategy": name, "step": f"ai fix {tries}", "ok": bool(applied), "files": applied or [], "detail": why})
            if not applied:
                log(f"  remediator: {why}")
                break
            passed, out, counts = run_tests(app_dir, venv)
            attempts.append({"strategy": name, "step": f"tests after fix {tries}", "ok": passed, "counts": counts, "detail": out[-2500:]})
            log(f"  remediator: tests {'passed' if passed else 'failed'} after the fix ({counts['passed']} passed, {counts['failed']} failing)")
        if passed:
            success = {"strategy": name, "targets": targets, "requirements": req}
            break
    result = {"agent": "remediator", "work_dir": str(work), "attempts": attempts, "success": bool(success), "verified": True,
              "strategy": success["strategy"] if success else None, "applied": False, "diff": "", "files_changed": []}
    if not success:
        return result
    log("  remediator: checking which code changes the upgrade really needed")
    new_code = {rel: (app_dir / rel).read_text(encoding="utf-8") for rel in original_code}
    try:
        effects = impact.run(app_dir, venv_python(venv), plan, original_code, new_code, lambda: run_tests(app_dir, venv))
    except Exception as e:
        effects = {"packages": [], "file_checks": [], "error": str(e)}
    for c in effects["file_checks"]:
        log(f"  remediator: without the change to {c['file']} the tests {'fail: ' + (c['errors'][0] if c['errors'] else 'see report') if c['needed'] else 'still pass'}")
    log("  remediator: re-scanning the upgraded project")
    inv_after = inventory.run(app_dir)
    vul_after = vulns.run(inv_after, offline=offline)
    gate_after = gate.evaluate(vul_after["findings"], threshold)
    diffs = [udiff(original_req, success["requirements"], manifest_name)]
    changed = [manifest_name]
    for rel, old in original_code.items():
        new = (app_dir / rel).read_text(encoding="utf-8")
        if new != old:
            diffs.append(udiff(old, new, rel))
            changed.append(rel)
    result.update(impact=effects, inventory_after=inv_after, vulns_after=vul_after, gate_after=gate_after,
                  diff="\n".join(d for d in diffs if d), files_changed=changed)
    if apply and gate_after["passed"]:
        for rel in changed:
            shutil.copyfile(app_dir / rel, project / rel)
        result["applied"] = True
        log(f"  remediator: wrote {len(changed)} file(s) back to {project.name}")
    return result
