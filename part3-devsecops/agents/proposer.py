import difflib
from pathlib import Path

from agents import advisor, gate, manifests, versions, vulns

TOOLS = {"maven": "a JDK and Maven", "gradle": "a JDK and Gradle", "conan": "a C/C++ compiler, CMake and Conan",
         "conan-py": "a C/C++ compiler, CMake and Conan", "vcpkg": "a C/C++ compiler, CMake and vcpkg"}


def run(project, inventory, plan, out_dir, threshold, apply=False, offline=False, log=print):
    path = Path(inventory["manifest"])
    fmt = inventory["format"]
    original = path.read_text(encoding="utf-8")
    eco = inventory["ecosystem"]
    targets = {p["key"]: p["target"] for p in plan["plans"] if p["target"]}
    by_key = {p["key"]: p for p in plan["plans"]}
    rounds = 0
    while True:
        rounds += 1
        proposed = manifests.rewrite(fmt, original, targets)
        packages, unpinned = manifests.parse(fmt, proposed)
        inv_after = {**inventory, "packages": packages, "unpinned": unpinned}
        vul_after = vulns.run(inv_after, offline=offline)
        if rounds >= 4 or not vul_after["findings"]:
            break
        bumped = False
        for p2 in advisor.run_static(inv_after, vul_after, offline=offline)["plans"]:
            key = p2["key"]
            if key in targets and p2["target"] and versions.compare(p2["target"], targets[key], eco) > 0:
                log(f"  {by_key[key]['package']} {targets[key]} still has {', '.join(p2['fixes'])}; moving to {p2['target']}")
                targets[key] = p2["target"]
                pl = by_key[key]
                pl.update(target=p2["target"], minimal=p2["target"], fixes=sorted(set(pl["fixes"]) | set(p2["fixes"])),
                          major_jump=bool(versions.major(pl["current"]) is not None and versions.major(p2["target"]) is not None
                                          and versions.major(p2["target"]) > versions.major(pl["current"])))
                bumped = True
        if bumped:
            advisor.share_property(inventory, plan["plans"])
            targets = {p["key"]: p["target"] for p in plan["plans"] if p["target"]}
        else:
            break
    name = path.name
    diff = "".join(difflib.unified_diff(original.splitlines(keepends=True), proposed.splitlines(keepends=True),
                                        fromfile=f"a/{name}", tofile=f"b/{name}"))
    gate_after = gate.evaluate(vul_after["findings"], threshold)
    out = Path(out_dir) / "proposed"
    out.mkdir(parents=True, exist_ok=True)
    (out / name).write_text(proposed, encoding="utf-8")
    changed = proposed != original
    if apply and changed:
        path.write_text(proposed, encoding="utf-8")
        log(f"  wrote the safe versions into {path}")
    no_fix = [p["package"] for p in plan["plans"] if not p["target"]]
    attempts = [{"strategy": "smallest safe", "step": f"wrote the safe versions into {name}", "ok": changed,
                 "detail": f"{len(targets)} package{'s' if len(targets) != 1 else ''} changed"
                           + (f"; no fixed release is known for {', '.join(no_fix)}" if no_fix else "")},
                {"strategy": "smallest safe", "step": "re-scanned the proposed versions", "ok": gate_after["passed"],
                 "detail": gate_after["reason"]},
                {"strategy": "smallest safe", "step": "build and tests", "ok": None, "skipped": True,
                 "detail": f"not run: building a {inventory['language']} project needs {TOOLS.get(fmt, 'its build tools')}, "
                           "so run your build and tests before merging"}]
    log(f"  proposed {len(targets)} upgrade{'s' if len(targets) != 1 else ''} in {name}; re-scan: {gate_after['reason']}")
    log("  not built or tested: run the project's build and tests before merging")
    return {"agent": "proposer", "success": changed, "verified": False, "strategy": "smallest safe",
            "files_changed": [name] if changed else [], "diff": diff, "attempts": attempts,
            "inventory_after": inv_after, "vulns_after": vul_after, "gate_after": gate_after, "impact": None,
            "applied": bool(apply and changed), "build_tools": TOOLS.get(fmt)}
