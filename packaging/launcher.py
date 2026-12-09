import multiprocessing
import os
import runpy
import sys
from pathlib import Path

FROZEN = getattr(sys, "frozen", False)
BASE = Path(sys.executable).resolve().parent if FROZEN else Path(__file__).resolve().parent.parent


def run_script(path, args):
    path = Path(path)
    if not path.is_absolute():
        path = BASE / path
    sys.argv = [str(path), *args]
    sys.path.insert(0, str(path.parent))
    runpy.run_path(str(path), run_name="__main__")
    sys.exit(0)


def main():
    multiprocessing.freeze_support()
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
        except (AttributeError, ValueError):
            pass
    os.chdir(BASE)
    args = sys.argv[1:]
    if len(args) >= 2 and args[0] == "--run":
        run_script(args[1], args[2:])
    if len(args) >= 2 and args[0] == "--exec":
        sys.argv = ["-c", *args[2:]]
        exec(compile(args[1], "<exec>", "exec"), {"__name__": "__main__"})
        sys.exit(0)
    run_script(BASE / "dashboard" / "server.py", args)


if __name__ == "__main__":
    main()
