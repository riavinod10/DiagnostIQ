import argparse
import json
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import requests

from agents import advisor, gate, inventory, proposer, pyenv, remediator, vulns
from common.llm import LLMError, ask as llm_ask

OUT = HERE / "out"
REPORTS = HERE / "reports"
DEFAULT_PROJECT = HERE / "demo-app"


def make_ask(enabled, log):
    if not enabled:
        return None

    def ask(prompt, system):
        try:
            return llm_ask(prompt, system, timeout=180)
        except LLMError as e:
            log(f"  AI unavailable: {e}")
            return ""
    return ask


def scan(project, threshold, offline, log):
    log(f"Agent 1 · inventory: reading {Path(project).name}")
    inv = inventory.run(project)
    log(f"  {inv['language']} project, {Path(inv['manifest']).name}: {len(inv['packages'])} pinned packages, "
        f"{len(inv['unpinned'])} without an exact version")
    if inv["ecosystem"] == "C/C++":
        log("Agent 2 · vulnerabilities: NIST NVD product records, CVSS from NIST NVD")
    else:
        log("Agent 2 · vulnerabilities: OSV advisories, CVSS from NIST NVD")
    vul = vulns.run(inv, offline=offline, progress=lambda m: log(f"  {m}"))
    for u in vul.get("unchecked", []):
        log(f"  not checked: {u['package']} {u['version']} ({u['reason']})")
    for e in vul["errors"]:
        log(f"  warning: {e}")
    g = gate.evaluate(vul["findings"], threshold)
    return inv, vul, g


def print_findings(vul, g):
    if not vul["findings"]:
        print("  no known vulnerabilities")
    for f in vul["findings"]:
        flag = "BLOCK" if f["id"] in g["blocking"] else "     "
        score = f"{f['cvss']:.1f}" if f["cvss"] is not None else " -- "
        print(f"  {flag} {score:>4} {f['severity']:<8} {f['package']} {f['version']:<9} {f['id']:<18} fixed in {f['fixed_in'] or ('a version after ' + f['fixed_after'] if f.get('fixed_after') else 'no fix')}  [{f['score_source']}]")
    print(f"Gate (CVSS >= {g['threshold']:.1f}): {'PASS' if g['passed'] else 'FAIL'} - {g['reason']}")


def save(name, data):
    OUT.mkdir(parents=True, exist_ok=True)
    p = OUT / name
    p.write_text(json.dumps(data, indent=2, default=list), encoding="utf-8")
    return p


def tests_line(fix):
    for a in reversed(fix["attempts"]):
        if a.get("counts") and a["ok"]:
            return f"{a['counts']['passed']} tests passed on the upgraded versions"
    return "no passing test run recorded"


def impact_evidence(e):
    parts = []
    for c in e["checks"]:
        if c["needed"] and e["key"] in c["blamed"]:
            err = c["errors"][0] if c["errors"] else "tests fail"
            parts.append(f"`{c['file']}`: without the change, {err}")
        elif c["needed"]:
            parts.append(f"`{c['file']}`: its {e['package']} import replaces the one that broke")
        else:
            parts.append(f"`{c['file']}` changed; tests also pass without it")
    if not parts and e["calls"]:
        names = sorted({c["name"] for c in e["calls"]})
        parts.append("app uses " + ", ".join(f"`{n}`" for n in names[:4]) + "; tests pass")
    if not parts:
        parts.append(f"installed for {', '.join(e['via'])}" if e["via"] else "not imported by the app")
    return "; ".join(parts).replace("|", "\\|")


def pr_body(project, before, plan, fix):
    lines = ["## DiagnostIQ security upgrade", "",
             f"The dependency gate blocked **{Path(project).name}**: {before['gate']['reason']}", "",
             "| Package | From | To | Why | Fixes |", "|---|---|---|---|---|"]
    for p in plan["plans"]:
        to = fix.get("targets", {}).get(p["key"], p["target"]) or (f"newer than {p['newer_than']}" if p.get("newer_than") else "no fixed release yet")
        lines.append(f"| {p['package']} | {p['current']} | {to} | {p['strategy']} | {', '.join(p['fixes']) or '-'} |")
    code = [f for f in fix["files_changed"] if not f.endswith(".txt")] if fix.get("verified", True) else []
    if fix.get("verified", True):
        lines += ["", f"**Tests:** passed after upgrading ({fix['strategy']} versions)."]
    else:
        lines += ["", f"**Not built or tested.** These are the smallest versions that fix every listed vulnerability. "
                      f"Building the project needs {fix.get('build_tools') or 'its build tools'}, so run the build and "
                      f"tests before merging."]
    if code:
        lines.append(f"**Code changes made by the fix agent:** {', '.join(code)}.")
        for a in fix["attempts"]:
            if a["step"].startswith("ai fix") and a["ok"]:
                lines.append(f"> {a['detail']}")
    ga = fix["gate_after"]
    lines += ["", f"**Gate after the upgrade:** {'PASS' if ga['passed'] else 'FAIL'} - {ga['reason']}"]
    effects = (fix.get("impact") or {}).get("packages") or []
    if effects:
        lines += ["", "### What each upgrade means for the code",
                  "Checked, not guessed: each code change was undone on its own and the tests run again.", "",
                  "| Package | Effect on the app | Evidence |", "|---|---|---|"]
        for e in effects:
            lines.append(f"| {e['package']} {e['from']} → {e['to']} | {e['verdict']} | {impact_evidence(e)} |")
    if fix.get("verified", True):
        lines += ["", f"_Only as strong as the test suite: {tests_line(fix)}._"]
    lines += ["", "_Opened automatically by the DiagnostIQ DevSecOps agents._"]
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description="DiagnostIQ DevSecOps agents")
    ap.add_argument("command", choices=["scan", "fix"])
    ap.add_argument("--project", default=str(DEFAULT_PROJECT))
    ap.add_argument("--threshold", type=float, default=7.0)
    ap.add_argument("--apply", action="store_true", help="write the fix back into the project (fix only)")
    ap.add_argument("--no-ai", action="store_true")
    ap.add_argument("--offline", action="store_true", help="use cached lookups only")
    ap.add_argument("--no-report", action="store_true")
    args = ap.parse_args()
    log = lambda m: print(m, flush=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    ask = make_ask(not args.no_ai, log)

    try:
        inv, vul, g = scan(args.project, args.threshold, args.offline, log)
    except requests.RequestException as e:
        log(f"Could not reach the vulnerability databases (OSV and NIST NVD), so nothing was checked. "
            f"Check the internet connection and try again. ({type(e).__name__})")
        sys.exit(2)
    print_findings(vul, g)
    before = {"inventory": inv, "vulns": vul, "gate": g}
    result = {"command": args.command, "project": str(Path(args.project).resolve()), "stamp": stamp,
              "threshold": args.threshold, "before": before}

    if args.command == "fix":
        if g["passed"]:
            log("Nothing to fix: the gate already passes.")
        elif inv["ecosystem"] != "PyPI":
            log("Agent 3 · advisor: choosing safe versions")
            plan = advisor.run_static(inv, vul)
            for p in plan["plans"]:
                log(f"  {p['package']}: {p['current']} -> {p['target'] or ('a version newer than ' + p['newer_than'] if p.get('newer_than') else 'no fixed release yet')}")
            log("Agent 4 · fix: write the safe versions and re-scan (not built or tested)")
            fix = proposer.run(args.project, inv, plan, OUT, args.threshold, apply=args.apply, offline=args.offline, log=log)
            fix["targets"] = {p["key"]: p["target"] for p in plan["plans"]}
            result.update(plan=plan, fix=fix)
            print("\nAfter the proposed upgrade:")
            print_findings(fix["vulns_after"], fix["gate_after"])
            if fix["success"]:
                OUT.mkdir(parents=True, exist_ok=True)
                (OUT / "pr_body.md").write_text(pr_body(args.project, before, plan, fix), encoding="utf-8")
                (OUT / "fix.diff").write_text(fix["diff"], encoding="utf-8")
                log(f"PR description written to {OUT / 'pr_body.md'}")
        else:
            try:
                pyenv.tool_python()
            except pyenv.MissingPython as e:
                log(str(e))
                sys.exit(2)
            log("Agent 3 · advisor: choosing safe versions")
            plan = advisor.run(inv, vul, offline=args.offline, log=log)
            for p in plan["plans"]:
                log(f"  {p['package']}: {p['current']} -> {p['target']} ({p['strategy']}; smallest fix {p['minimal']})")
            if not plan["resolution"]["ok"]:
                log("  warning: the upgraded set does not install cleanly:\n  " + plan["resolution"]["message"][-600:])
            log("Agent 4 · remediator: upgrade, run tests, repair, re-scan")
            fix = remediator.run(args.project, inv, plan, OUT, args.threshold, ask=ask, apply=args.apply,
                                 offline=args.offline, log=log)
            result.update(plan=plan, fix=fix)
            if fix["success"]:
                fix["targets"] = {p["key"]: p["target"] for p in plan["plans"]}
                if fix["strategy"] == "minimal":
                    fix["targets"] = {p["key"]: (p["minimal"] or p["target"]) for p in plan["plans"]}
                print("\nAfter the upgrade:")
                print_findings(fix["vulns_after"], fix["gate_after"])
                body = pr_body(args.project, before, plan, fix)
                (OUT).mkdir(parents=True, exist_ok=True)
                (OUT / "pr_body.md").write_text(body, encoding="utf-8")
                (OUT / "fix.diff").write_text(fix["diff"], encoding="utf-8")
                log(f"PR description written to {OUT / 'pr_body.md'}")
            else:
                log("The fix agent could not make the tests pass. See the report for each attempt.")

    path = save(f"devsecops_{args.command}_{stamp}.json", result)
    log(f"Results saved to {path}")
    if not args.no_report:
        from report import build
        rep = build(result, REPORTS, ask=ask)
        log(f"Report saved to {rep}")

    if args.command == "scan":
        sys.exit(0 if g["passed"] else 1)
    fix = result.get("fix")
    ok = g["passed"] or bool(fix and fix["success"] and fix["gate_after"]["passed"])
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
