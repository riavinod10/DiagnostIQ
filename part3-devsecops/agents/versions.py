import functools
import re

from packaging.version import InvalidVersion, Version

QUALIFIERS = {"alpha": -5, "a": -5, "beta": -4, "b": -4, "milestone": -3, "m": -3, "rc": -2, "cr": -2,
              "snapshot": -1, "": 0, "ga": 0, "final": 0, "release": 0, "sp": 1}
TOKEN = re.compile(r"\d+|[a-z]+")


def _tokens(v):
    return TOKEN.findall(str(v).lower())


def _rank(t):
    if t is None:
        return 0
    if t.isdigit():
        return 10
    return QUALIFIERS.get(t, 5)


def _cmp_generic(a, b):
    ta, tb = _tokens(a), _tokens(b)
    for i in range(max(len(ta), len(tb))):
        x = ta[i] if i < len(ta) else None
        y = tb[i] if i < len(tb) else None
        if x == y:
            continue
        if x is not None and y is not None and x.isdigit() and y.isdigit():
            return -1 if int(x) < int(y) else 1
        rx, ry = _rank(x), _rank(y)
        if rx != ry:
            return -1 if rx < ry else 1
        if x is not None and y is not None:
            return -1 if x < y else 1
    return 0


def _pypi(v):
    try:
        return Version(str(v))
    except (InvalidVersion, TypeError):
        return None


def compare(a, b, ecosystem="PyPI"):
    if ecosystem == "PyPI":
        va, vb = _pypi(a), _pypi(b)
        if va is not None and vb is not None:
            return (va > vb) - (va < vb)
    return _cmp_generic(a, b)


def sort_key(ecosystem="PyPI"):
    return functools.cmp_to_key(lambda a, b: compare(a, b, ecosystem))


def lowest(versions, ecosystem="PyPI"):
    vs = [v for v in versions if v]
    return min(vs, key=sort_key(ecosystem)) if vs else None


def highest(versions, ecosystem="PyPI"):
    vs = [v for v in versions if v]
    return max(vs, key=sort_key(ecosystem)) if vs else None


def major(v):
    m = re.match(r"\D*(\d+)", str(v or ""))
    return int(m.group(1)) if m else None


def valid(v, ecosystem="PyPI"):
    if not v:
        return False
    if ecosystem == "PyPI":
        return _pypi(v) is not None
    return bool(re.match(r"^\d", str(v)))
