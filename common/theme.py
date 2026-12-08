import base64
from functools import lru_cache
from pathlib import Path

FONTS = Path(__file__).resolve().parent.parent / "dashboard" / "static" / "fonts"


@lru_cache(maxsize=1)
def font_css():
    out = []
    for w in (400, 500, 600):
        f = FONTS / f"geist-sans-latin-{w}-normal.woff2"
        if f.exists():
            data = base64.b64encode(f.read_bytes()).decode()
            out.append('@font-face{font-family:"Geist";src:url(data:font/woff2;base64,%s) format("woff2");'
                       'font-weight:%d;font-display:swap}' % (data, w))
    return "".join(out)
