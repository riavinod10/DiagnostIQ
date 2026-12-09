import re

from agents.sources import canonical

LINE = re.compile(r"^(\s*)([A-Za-z0-9][A-Za-z0-9_.\-]*)(\s*(?:\[[^\]]*\])?\s*)==(\s*)([A-Za-z0-9_.\-+!]+)(.*)$")


def rewrite(text, targets):
    out = []
    for raw in text.splitlines():
        m = LINE.match(raw)
        if m and canonical(m.group(2)) in targets:
            raw = f"{m.group(1)}{m.group(2)}{m.group(3)}=={m.group(4)}{targets[canonical(m.group(2))]}{m.group(6)}"
        out.append(raw)
    return "\n".join(out) + ("\n" if text.endswith("\n") else "")
