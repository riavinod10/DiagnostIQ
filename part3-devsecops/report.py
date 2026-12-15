import os
import sys
from datetime import datetime
from pathlib import Path

import markdown
from jinja2 import Environment, FileSystemLoader, select_autoescape

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from common import svgcharts as sc
from common import theme

SEV_COLOR = {"CRITICAL": "#b4232a", "HIGH": "#e5484d", "MEDIUM": "#e8a33b", "LOW": "#c8c8c4", "UNKNOWN": "#a3a3a3", "NONE": "#c8c8c4"}
SYSTEM = ("You are a DevSecOps engineer writing a short security summary for developers. Use only the facts given. "
          "Never invent CVEs, scores or versions.")


def facts(r):
    b = r["before"]
    inv = b["inventory"]
    lines = [f"Project: {Path(r['project']).name}, a {inv.get('language', 'Python')} project ({Path(inv['manifest']).name}). "
             f"Gate: fail the build when any CVSS >= {r['threshold']:.1f}.",
             f"Packages scanned: {b['vulns']['packages_scanned']}. Vulnerable packages: {', '.join(b['vulns']['vulnerable_packages']) or 'none'}.",
             f"Gate before: {'PASS' if b['gate']['passed'] else 'FAIL'} - {b['gate']['reason']}", "Vulnerabilities:"]
    shown = b["vulns"]["findings"][:40]
    for f in shown:
        lines.append(f"- {f['package']} {f['version']}: {f['id']} CVSS {f['cvss']} {f['severity']} ({f['score_source']}), fixed in {f['fixed_in']}: {f['summary'][:140]}")
    rest = b["vulns"]["findings"][40:]
    if rest:
        lines.append(f"- and {len(rest)} more with lower scores (highest {max((f['cvss'] or 0) for f in rest):.1f}) in "
                     f"{', '.join(sorted({f['package'] for f in rest}))}.")
    for u in b["vulns"].get("unchecked", []):
        lines.append(f"Not checked: {u['package']} {u['version']} ({u['reason']}).")
    fix = r.get("fix")
    if fix and not fix.get("verified", True):
        lines.append("Fix result: the smallest safe versions were written into the dependency file and re-scanned. "
                     f"The project was NOT built or tested, because that needs {fix.get('build_tools') or 'its build tools'}. "
                     "No code was changed. The exact versions written are:")
        for p in r["plan"]["plans"]:
            to = fix.get("targets", {}).get(p["key"], p["target"]) or "no fixed version available"
            lines.append(f"- {p['package']} {p['current']} -> {to}")
        if fix.get("gate_after"):
            lines.append(f"Gate after the re-scan: {'PASS' if fix['gate_after']['passed'] else 'FAIL'} - {fix['gate_after']['reason']}")
    elif fix:
        lines.append(f"Fix result: {'success' if fix['success'] else 'failed'} using the {fix['strategy']} versions.")
        for p in r["plan"]["plans"]:
            lines.append(f"- {p['package']} {p['current']} -> {fix.get('targets', {}).get(p['key'], p['target'])}")
        code = [f for f in fix["files_changed"] if not f.endswith(".txt")]
        if code:
            lines.append(f"Code files changed by the fix agent so tests pass: {', '.join(code)}.")
        for e in (fix.get("impact") or {}).get("packages", []):
            ev = [f"{c['file']}: tests fail without the change ({c['errors'][0] if c['errors'] else 'error'})" for c in e["checks"] if c["needed"] and e["key"] in c["blamed"]]
            lines.append(f"Checked effect of {e['package']} upgrade on the code: {e['verdict']}" + (f" - {'; '.join(ev)}" if ev else ""))
        if fix.get("gate_after"):
            lines.append(f"Gate after: {'PASS' if fix['gate_after']['passed'] else 'FAIL'} - {fix['gate_after']['reason']}")
    return "\n".join(lines)


def narrative(r, ask):
    if not ask:
        return None
    prompt = (f"FACTS:\n{facts(r)}\n\nWrite Markdown with exactly these sections:\n## What was found\n2-3 sentences on the "
              "riskiest issues and what an attacker could do.\n## What changed\n" +
              ("2-3 sentences on the upgrade and any code change, and whether the gate now passes. Quote versions exactly "
               "as listed in the facts, never a range or a different version. If the facts say the project was not built "
               "or tested, say so plainly.\n" if r.get("fix") else
               "Say what the fix agent would need to upgrade.\n") +
              "## What to do next\nTwo bullets. Under 200 words. Only use facts given.")
    text = ask(prompt, SYSTEM)
    return text if text and "##" in text else None


def build(r, out_dir, ask=None):
    b = r["before"]
    findings = b["vulns"]["findings"]
    rows = [(f"{f['package']} · {f['id']}"[:34], f["cvss"] or 0, SEV_COLOR.get(f["severity"], sc.OTHER)) for f in findings[:14]]
    chart = sc.hbar(rows, lambda v: f"{v:.1f}", "CVSS score per vulnerability") if rows else None
    fix = r.get("fix")
    after = fix.get("vulns_after", {}).get("findings", []) if fix else []
    text = narrative(r, ask)
    md = text or "\n".join(["## What was found", f"{len(findings)} known vulnerabilities across "
                            f"{len(b['vulns']['vulnerable_packages'])} packages. AI summary unavailable."])
    upgrades = []
    if fix:
        targets = fix.get("targets", {})
        effects = {e["key"]: e for e in (fix.get("impact") or {}).get("packages", [])}
        for p in r["plan"]["plans"]:
            upgrades.append({**p, "to": targets.get(p["key"], p["target"]), "effect": effects.get(p["key"])})
    sources = {}
    for f in findings:
        sources[f["score_source"]] = sources.get(f["score_source"], 0) + 1
    env = Environment(loader=FileSystemLoader([HERE / "templates", HERE.parent / "common" / "templates"]),
                      autoescape=select_autoescape(["html"]))
    env.globals["font_css"] = theme.font_css()
    html = env.get_template("report_devsecops.html").render(
        r=r, b=b, findings=findings, after=after, fix=fix, plan=r.get("plan"), upgrades=upgrades, chart=chart,
        narrative=markdown.markdown(md, extensions=["sane_lists"]), ai_used=text is not None, sources=sources,
        sev_color=SEV_COLOR, project=Path(r["project"]).name, inv=b["inventory"],
        manifest=Path(b["inventory"]["manifest"]).name, language=b["inventory"].get("language", "Python"),
        unchecked=b["vulns"].get("unchecked", []), verified=bool(fix.get("verified", True)) if fix else True,
        model=os.getenv("LLM_MODEL", "") if os.getenv("LLM_PROVIDER") == "api" else os.getenv("OLLAMA_MODEL", ""),
        generated=datetime.now().strftime("%d %b %Y, %H:%M"))
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / f"devsecops_{r['command']}_{r['stamp']}_report.html"
    out.write_text(html, encoding="utf-8")
    return out
