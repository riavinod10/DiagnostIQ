import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from agents import reqfile
from agents.sources import canonical

FORMATS = [
    ("requirements.txt", "requirements", "PyPI", "Python"),
    ("requirements-prod.txt", "requirements", "PyPI", "Python"),
    ("requirements/base.txt", "requirements", "PyPI", "Python"),
    ("pom.xml", "maven", "Maven", "Java"),
    ("build.gradle", "gradle", "Maven", "Java"),
    ("build.gradle.kts", "gradle", "Maven", "Java"),
    ("conanfile.txt", "conan", "C/C++", "C/C++"),
    ("conanfile.py", "conan-py", "C/C++", "C/C++"),
    ("vcpkg.json", "vcpkg", "C/C++", "C/C++"),
]
NAMES = [f[0] for f in FORMATS]


def find(project):
    project = Path(project)
    for name, fmt, eco, lang in FORMATS:
        if (project / name).is_file():
            return {"path": project / name, "format": fmt, "ecosystem": eco, "language": lang}
    raise FileNotFoundError(f"No dependency file found in {project}. Looked for: {', '.join(NAMES)}")


def has_manifest(project):
    return any((Path(project) / n).is_file() for n in NAMES)


PY_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.\-]*)\s*(?:\[[^\]]*\])?\s*==\s*([A-Za-z0-9_.\-+!]+)\s*(?:;.*)?$")
PY_NAME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9_.\-]*)")


def parse_requirements(text):
    packages, unpinned = [], []
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            continue
        m = PY_PIN.match(line)
        if m:
            packages.append({"name": m.group(1), "key": canonical(m.group(1)), "version": m.group(2), "line": i})
        else:
            n = PY_NAME.match(line)
            if n:
                unpinned.append({"name": n.group(1), "key": canonical(n.group(1)), "spec": line, "line": i})
    return packages, unpinned


def _line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def _pin(name, version, line, **extra):
    return {"name": name, "key": name.lower(), "version": version, "line": line, **extra}


def _loose(name, spec, line):
    return {"name": name, "key": name.lower(), "spec": spec, "line": line}


def _local(tag):
    return tag.rsplit("}", 1)[-1]


def _child(el, name):
    for c in el:
        if _local(c.tag) == name:
            return c
    return None


DEP_BLOCK = re.compile(r"<dependency>(.*?)</dependency>", re.S)
TAG = "<{0}>\\s*([^<]*?)\\s*</{0}>"
PROP_REF = re.compile(r"^\$\{([^}]+)\}$")


def parse_maven(text):
    root = ET.fromstring(text)
    props = {}
    p = _child(root, "properties")
    if p is not None:
        for c in p:
            props[_local(c.tag)] = (c.text or "").strip()
    own_version = _child(root, "version")
    if own_version is not None:
        props.setdefault("project.version", (own_version.text or "").strip())
    packages, unpinned, seen = [], [], set()
    for m in DEP_BLOCK.finditer(text):
        block = m.group(1)
        g = re.search(TAG.format("groupId"), block)
        a = re.search(TAG.format("artifactId"), block)
        if not g or not a:
            continue
        name = f"{g.group(1)}:{a.group(1)}"
        scope = re.search(TAG.format("scope"), block)
        v = re.search(TAG.format("version"), block)
        line = _line_of(text, m.start())
        if not v:
            if name.lower() not in seen:
                unpinned.append(_loose(name, "version set by a parent or BOM", line))
            continue
        raw, prop = v.group(1), None
        ref = PROP_REF.match(raw)
        if ref:
            prop = ref.group(1)
            raw = props.get(prop, "")
        if not raw or raw.startswith("$") or raw[:1] in "[(":
            unpinned.append(_loose(name, v.group(1), line))
            continue
        if name.lower() in seen:
            continue
        seen.add(name.lower())
        packages.append(_pin(name, raw, line, prop=prop, scope=scope.group(1) if scope else "compile"))
    return packages, unpinned


def rewrite_maven(text, targets):
    def dep(m):
        block = m.group(1)
        g = re.search(TAG.format("groupId"), block)
        a = re.search(TAG.format("artifactId"), block)
        if not g or not a:
            return m.group(0)
        key = f"{g.group(1)}:{a.group(1)}".lower()
        if key not in targets:
            return m.group(0)
        v = re.search(TAG.format("version"), block)
        if not v or PROP_REF.match(v.group(1)):
            return m.group(0)
        new = block[:v.start(1)] + targets[key] + block[v.end(1):]
        return "<dependency>" + new + "</dependency>"

    out = DEP_BLOCK.sub(dep, text)
    packages, _ = parse_maven(text)
    for p in packages:
        if p["key"] in targets and p.get("prop"):
            out = re.sub(r"(<%s>)\s*[^<]*?\s*(</%s>)" % (re.escape(p["prop"]), re.escape(p["prop"])),
                         lambda m: m.group(1) + targets[p["key"]] + m.group(2), out, count=1)
    return out


GRADLE_STR = re.compile(r"""(['"])([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+):([^'"\s:@]+)(?:@[A-Za-z]+)?\1""")
GRADLE_MAP = re.compile(r"""group\s*[:=]\s*['"]([^'"]+)['"]\s*,\s*name\s*[:=]\s*['"]([^'"]+)['"]\s*,\s*version\s*[:=]\s*['"]([^'"]+)['"]""")
GRADLE_CONF = re.compile(r"\b(implementation|api|compile|compileOnly|runtimeOnly|runtime|testImplementation|testCompile|"
                         r"testRuntimeOnly|annotationProcessor|kapt|classpath)\b")


def _gradle_lines(text):
    for i, line in enumerate(text.splitlines(), 1):
        if GRADLE_CONF.search(line) and not line.strip().startswith("//"):
            yield i, line


def parse_gradle(text):
    packages, unpinned, seen = [], [], set()
    for i, line in _gradle_lines(text):
        hits = [(m.group(2), m.group(3), m.group(4)) for m in GRADLE_STR.finditer(line)]
        hits += [(m.group(1), m.group(2), m.group(3)) for m in GRADLE_MAP.finditer(line)]
        for g, a, v in hits:
            name = f"{g}:{a}"
            if "$" in v or v[:1] in "[(" or "+" in v or not v[:1].isdigit():
                unpinned.append(_loose(name, v, i))
            elif name.lower() not in seen:
                seen.add(name.lower())
                packages.append(_pin(name, v, i))
    return packages, unpinned


def rewrite_gradle(text, targets):
    out = []
    for line in text.splitlines(keepends=True):
        if GRADLE_CONF.search(line):
            line = GRADLE_STR.sub(lambda m: m.group(0).replace(f":{m.group(4)}", f":{targets[f'{m.group(2)}:{m.group(3)}'.lower()]}", 1)
                                  if f"{m.group(2)}:{m.group(3)}".lower() in targets else m.group(0), line)
            line = GRADLE_MAP.sub(lambda m: m.group(0)[:m.start(3) - m.start(0)] + targets[f"{m.group(1)}:{m.group(2)}".lower()]
                                  + m.group(0)[m.end(3) - m.start(0):]
                                  if f"{m.group(1)}:{m.group(2)}".lower() in targets else m.group(0), line)
        out.append(line)
    return "".join(out)


CONAN_REF = re.compile(r"^([a-z0-9_][a-z0-9_.+\-]*)/([^@#\s]+)(@[^#\s]*)?(#\S+)?$", re.I)


def parse_conan(text):
    packages, unpinned, section = [], [], None
    for i, raw in enumerate(text.splitlines(), 1):
        line = raw.split("#", 1)[0].strip() if not raw.strip().startswith("#") else ""
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if section != "requires":
            continue
        m = CONAN_REF.match(raw.strip().split()[0])
        if not m:
            continue
        name, ver = m.group(1), m.group(2)
        if ver.startswith("[") or not ver[:1].isdigit():
            unpinned.append(_loose(name, ver, i))
        else:
            packages.append(_pin(name, ver, i))
    return packages, unpinned


def rewrite_conan(text, targets):
    out, section = [], None
    for raw in text.splitlines(keepends=True):
        s = raw.strip()
        if s.startswith("[") and s.endswith("]"):
            section = s[1:-1].strip().lower()
        elif section == "requires" and s and not s.startswith("#"):
            m = CONAN_REF.match(s.split()[0])
            if m and m.group(1).lower() in targets:
                raw = raw.replace(f"{m.group(1)}/{m.group(2)}", f"{m.group(1)}/{targets[m.group(1).lower()]}", 1)
        out.append(raw)
    return "".join(out)


CONAN_PY = re.compile(r"""(['"])([a-z0-9_][a-z0-9_.+\-]*)/([^'"@#\s]+)(@[^'"#\s]*)?(#[^'"\s]*)?\1""", re.I)
CONAN_PY_CTX = re.compile(r"\b(requires|self\.requires)\b")


def parse_conan_py(text):
    packages, unpinned, seen = [], [], set()
    depth, active = 0, False
    for i, line in enumerate(text.splitlines(), 1):
        code = line.split("#", 1)[0]
        if not active and CONAN_PY_CTX.search(code) and not re.search(r"\b(tool|build|test)_requires\b", code):
            active, depth = True, 0
        if not active:
            continue
        for m in CONAN_PY.finditer(code):
            name, ver = m.group(2), m.group(3)
            if ver.startswith("[") or not ver[:1].isdigit():
                unpinned.append(_loose(name, ver, i))
            elif name.lower() not in seen:
                seen.add(name.lower())
                packages.append(_pin(name, ver, i))
        depth += code.count("(") + code.count("[") - code.count(")") - code.count("]")
        if depth <= 0:
            active = False
    return packages, unpinned


def rewrite_conan_py(text, targets):
    return CONAN_PY.sub(lambda m: m.group(0).replace(f"/{m.group(3)}", f"/{targets[m.group(2).lower()]}", 1)
                        if m.group(2).lower() in targets else m.group(0), text)


VCPKG_VERSION_KEYS = ("version", "version-semver", "version-string", "version-date")


def parse_vcpkg(text):
    data = json.loads(text)
    overrides = {}
    for o in data.get("overrides", []) or []:
        for k in VCPKG_VERSION_KEYS:
            if o.get(k):
                overrides[o["name"].lower()] = o[k]
                break
    packages, unpinned = [], []
    lines = text.splitlines()

    def line_of(name):
        for i, l in enumerate(lines, 1):
            if f'"{name}"' in l:
                return i
        return 0

    for d in data.get("dependencies", []) or []:
        name = d if isinstance(d, str) else d.get("name", "")
        if not name:
            continue
        base = name.split("[", 1)[0]
        if base.lower() in overrides:
            packages.append(_pin(base, overrides[base.lower()], line_of(base), via="override"))
        elif isinstance(d, dict) and d.get("version>="):
            packages.append(_pin(base, d["version>="].split("#", 1)[0], line_of(base), via="minimum"))
        else:
            unpinned.append(_loose(base, "version comes from the vcpkg baseline", line_of(base)))
    return packages, unpinned


def rewrite_vcpkg(text, targets):
    data = json.loads(text)
    done = set()
    for o in data.get("overrides", []) or []:
        key = o.get("name", "").lower()
        if key in targets:
            for k in VCPKG_VERSION_KEYS:
                if k in o:
                    o[k] = targets[key]
                    done.add(key)
                    break
    for d in data.get("dependencies", []) or []:
        if isinstance(d, dict) and d.get("name", "").lower() in targets and d["name"].lower() not in done and d.get("version>="):
            d["version>="] = targets[d["name"].lower()]
    indent = 4 if re.search(r'\n {4}"', text) else 2
    return json.dumps(data, indent=indent) + ("\n" if text.endswith("\n") else "")


PARSERS = {"requirements": parse_requirements, "maven": parse_maven, "gradle": parse_gradle, "conan": parse_conan,
           "conan-py": parse_conan_py, "vcpkg": parse_vcpkg}
WRITERS = {"requirements": reqfile.rewrite, "maven": rewrite_maven, "gradle": rewrite_gradle, "conan": rewrite_conan,
           "conan-py": rewrite_conan_py, "vcpkg": rewrite_vcpkg}


def parse(fmt, text):
    return PARSERS[fmt](text)


def rewrite(fmt, text, targets):
    return WRITERS[fmt](text, targets)
