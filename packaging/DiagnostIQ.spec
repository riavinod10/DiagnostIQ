import ast
import os
import shutil
import time
import zipfile
from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent
NAME = "DiagnostIQ"
FOLDERS = ["dashboard", "common", "part1-calltrace", "part2-sysmon", "part3-devsecops"]
SKIP_DIRS = {"__pycache__", ".venv", "venv", ".pytest_cache", "out", "reports", "sessions", ".cache"}
SKIP_PART1 = {"spike", "demo", "apitrace", "lib"}
SKIP_EXT = {".pyc", ".c", ".h", ".obj", ".o", ".bat", ".pdb", ".ilk", ".lib", ".exp", ".pdf"}
TOOLS = [ROOT / "part1-calltrace" / "etwtrace" / "ct-etw.exe",
         ROOT / "part1-calltrace" / "demo" / "demo_app.exe",
         ROOT / "part1-calltrace" / "demo" / "demo_app.pdb"]


def project_files():
    for folder in FOLDERS:
        for dirpath, dirnames, filenames in os.walk(ROOT / folder):
            rel = Path(dirpath).relative_to(ROOT)
            dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not (rel.parts == ("part1-calltrace",) and d in SKIP_PART1)]
            for f in filenames:
                p = Path(dirpath) / f
                if p.suffix.lower() not in SKIP_EXT and p.suffix.lower() != ".exe":
                    yield p


def third_party_imports(files):
    local = {p.stem for p in files if p.suffix == ".py"} | {"common", "agents", "app"}
    found = set()
    for p in files:
        if p.suffix != ".py" or "demo-app" in p.parts:
            continue
        try:
            tree = ast.parse(p.read_text(encoding="utf-8"))
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for n in names:
                if n.split(".")[0] not in local:
                    found.add(n)
    return sorted(found)


FILES = list(project_files())
missing = [t for t in TOOLS if not t.exists()]
if missing:
    raise SystemExit("Build the tracer (part1-calltrace\\etwtrace\\build.bat) and the demo app (part1-calltrace\\demo\\build.bat) first. Missing: " + ", ".join(map(str, missing)))

a = Analysis([str(ROOT / "packaging" / "launcher.py")], pathex=[], binaries=[], datas=[],
             hiddenimports=third_party_imports(FILES), hookspath=[], runtime_hooks=[],
             excludes=["tkinter", "matplotlib", "IPython", "pytest"], noarchive=False)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name=NAME, console=True, uac_admin=True,
          icon=str(ROOT / "packaging" / "diagnostiq.ico"), upx=False)
coll = COLLECT(exe, a.binaries, a.datas, name=NAME, upx=False)

dist = Path(DISTPATH) / NAME
for p in FILES + TOOLS:
    dest = dist / p.relative_to(ROOT)
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(p, dest)
shutil.copy2(ROOT / "packaging" / "README.txt", dist / "README.txt")


archive = Path(DISTPATH) / f"{NAME}-windows.zip"
for attempt in range(6):
    try:
        archive.unlink(missing_ok=True)
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as z:
            for f in sorted(dist.rglob("*")):
                if f.is_file():
                    z.write(f, Path(NAME) / f.relative_to(dist))
        break
    except PermissionError as e:
        if attempt == 5:
            raise SystemExit(f"Could not zip the build because a file is in use: {e.filename}. Close DiagnostIQ.exe and run the build again.")
        time.sleep(5)
