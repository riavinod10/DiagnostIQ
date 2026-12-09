import ast
import json
import re
import subprocess

from agents.sources import canonical

PROBE = ("import importlib.metadata as m, json, re\n"
         "mods = {k: v for k, v in m.packages_distributions().items()}\n"
         "req = {}\n"
         "for d in m.distributions():\n"
         "    name = d.metadata['Name']\n"
         "    req[name] = [re.split(r'[ ;<>=!~\\[(]', r, 1)[0] for r in (d.requires or []) if 'extra ==' not in r]\n"
         "print(json.dumps({'mods': mods, 'req': req}))\n")
ERROR = re.compile(r"^E\s+(\w*(?:Error|Exception|Warning)\b.*)$", re.M)


def environment(py):
    p = subprocess.run([str(py), "-c", PROBE], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    if p.returncode:
        return {}, {}
    data = json.loads(p.stdout)
    mods = {}
    for mod, dists in data["mods"].items():
        for d in dists:
            mods.setdefault(canonical(d), set()).add(mod)
    req = {canonical(k): {canonical(x) for x in v if x} for k, v in data["req"].items()}
    return mods, req


def usage(files, modules):
    found = {}
    for rel, text in files.items():
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        aliases = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for a in node.names:
                    top = a.name.split(".")[0]
                    if top in modules:
                        aliases[a.asname or top] = top
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                top = node.module.split(".")[0]
                if top in modules:
                    for a in node.names:
                        found.setdefault(top, set()).add((f"{node.module}.{a.name}", rel, node.lineno))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in aliases:
                found.setdefault(aliases[node.value.id], set()).add((f"{aliases[node.value.id]}.{node.attr}", rel, node.lineno))
    return found


def first_errors(output, limit=2):
    seen = []
    for m in ERROR.finditer(output or ""):
        line = re.sub(r"\s+\(.*site-packages.*\)$", "", m.group(1).strip())
        if line not in seen:
            seen.append(line)
        if len(seen) == limit:
            break
    return seen


def changed_lines(old, new):
    o, n = old.splitlines(), new.splitlines()
    removed = [l.strip() for l in o if l not in n and l.strip()]
    added = [l.strip() for l in n if l not in o and l.strip()]
    return removed, added


def mentions(lines, names):
    out = set()
    for line in lines:
        for key, words in names.items():
            if any(re.search(rf"\b{re.escape(w)}\b", line) for w in words):
                out.add(key)
    return out


def run(app_dir, py, plan, original_code, new_code, test_runner):
    mods, req = environment(py)
    keys = [p["key"] for p in plan["plans"]]
    modules = {m for k in keys for m in mods.get(k, ())}
    use_before = usage(original_code, modules)
    use_after = usage(new_code, modules)
    names = {}
    for k in keys:
        words = set(mods.get(k, ()))
        for m in mods.get(k, ()):
            for full, _, _ in use_before.get(m, set()) | use_after.get(m, set()):
                words.add(full.split(".")[-1])
        names[k] = words

    checks = []
    for rel, old in original_code.items():
        new = new_code.get(rel, old)
        if new == old:
            continue
        removed, added = changed_lines(old, new)
        path = app_dir / rel
        path.write_text(old, encoding="utf-8")
        try:
            passed, out, counts = test_runner()
        finally:
            path.write_text(new, encoding="utf-8")
        touched = mentions(removed + added, names)
        errors = first_errors(out) if not passed else []
        blamed = {k for k in touched if any(re.search(rf"\b{re.escape(m)}\b", e) for e in errors for m in mods.get(k, ()))}
        checks.append({"file": rel, "removed": removed, "added": added, "packages": sorted(touched),
                       "blamed": sorted(blamed or (touched if not passed else set())),
                       "needed": not passed, "counts": counts, "errors": errors})

    dependents = {}
    for parent, children in req.items():
        for c in children:
            dependents.setdefault(c, set()).add(parent)

    out = []
    for p in plan["plans"]:
        k = p["key"]
        calls = sorted({(full, rel, line) for m in mods.get(k, ()) for full, rel, line in use_after.get(m, set()) | use_before.get(m, set())},
                       key=lambda x: (x[1], x[2], x[0]))
        mine = [c for c in checks if k in c["packages"]]
        via = [pl["package"] for pl in plan["plans"] if pl["key"] in dependents.get(k, set())]
        if any(c["needed"] and k in c["blamed"] for c in mine):
            verdict, label = "code change needed", "needed"
        elif any(c["needed"] for c in mine):
            owners = sorted({next((pl["package"] for pl in plan["plans"] if pl["key"] == b), b) for c in mine if c["needed"] for b in c["blamed"]})
            verdict, label = f"no break; now used by the {', '.join(owners)} fix", "clear"
        elif mine:
            verdict, label = "code changed, not required by the tests", "optional"
        elif calls:
            verdict, label = "no code change needed", "clear"
        else:
            verdict, label = "not imported by the app", "indirect"
        out.append({"package": p["package"], "key": k, "from": p["current"], "to": p["target"], "major_jump": p.get("major_jump"),
                    "verdict": verdict, "label": label,
                    "calls": [{"name": n, "where": f"{r}:{l}"} for n, r, l in calls][:8],
                    "via": via, "checks": mine})
    return {"packages": out, "file_checks": checks}
