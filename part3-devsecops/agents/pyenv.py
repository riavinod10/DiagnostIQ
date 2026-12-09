import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

WINDOWS = os.name == "nt"
CHECK = ("import sys, sysconfig, venv, ensurepip, pip; "
         "print(sys.version_info >= (3, 9)" + (" and sysconfig.get_platform().startswith('win'))" if WINDOWS else ")"))
_found = None


class MissingPython(RuntimeError):
    pass


def candidates():
    found = []
    launcher = shutil.which("py")
    if launcher:
        found.append([launcher, "-3"])
    if WINDOWS:
        roots = [Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / "Python",
                 Path(os.environ.get("ProgramFiles", "")), Path(os.environ.get("ProgramFiles(x86)", ""))]
        dirs = []
        for root in roots:
            if root.is_dir():
                dirs += [d for d in root.glob("Python3*") if (d / "python.exe").exists()]
        dirs.sort(key=lambda d: int(re.sub(r"\D", "", d.name) or 0), reverse=True)
        found += [[str(d / "python.exe")] for d in dirs]
    for name in ("python", "python3"):
        exe = shutil.which(name)
        if exe and "WindowsApps" not in exe:
            found.append([exe])
    return found


def works(cmd):
    try:
        p = subprocess.run([*cmd, "-c", CHECK], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return p.returncode == 0 and "True" in p.stdout


def tool_python():
    global _found
    if not getattr(sys, "frozen", False):
        return [sys.executable]
    if _found:
        return _found
    for cmd in candidates():
        if works(cmd):
            _found = cmd
            return _found
    raise MissingPython("Scan and fix needs Python 3.9 or newer from python.org on this PC to test the upgrades "
                        "in a clean environment. Scanning works without it.")
