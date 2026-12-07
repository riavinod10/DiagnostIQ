import math
from html import escape

SERIES = ["#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2"]
OTHER = "#9c9c9c"
INK = "#191919"
INK_2 = "#666666"
GRID = "#e7e7e7"
AXIS = "#c2c2c2"
CRITICAL = "#dc3c3d"
FONT = "Segoe UI, Inter, system-ui, -apple-system, sans-serif"


def _e(s):
    return escape(str(s), quote=True)


def _hatch_defs(colors):
    out = []
    for c in sorted(set(colors)):
        pid = "h" + c.lstrip("#")
        out.append(f'<pattern id="{pid}" width="6" height="6" patternUnits="userSpaceOnUse" patternTransform="rotate(45)">'
                   f'<rect width="6" height="6" fill="{c}" fill-opacity="0.18"/>'
                   f'<line x1="0" y1="0" x2="0" y2="6" stroke="{c}" stroke-width="2.4"/></pattern>')
    return "<defs>" + "".join(out) + "</defs>" if out else ""


def _hatch(c):
    return f"url(#h{c.lstrip('#')})"


def _svg(w, h, body, label, hatch_colors=()):
    return (f'<svg viewBox="0 0 {w} {h}" width="100%" role="img" aria-label="{_e(label)}" '
            f'xmlns="http://www.w3.org/2000/svg" font-family="{FONT}" style="display:block;overflow:visible">'
            f'{_hatch_defs(hatch_colors)}{body}</svg>')


def text_on(c):
    r, g, b = (int(c[i:i + 2], 16) / 255 for i in (1, 3, 5))
    lin = [v / 12.92 if v <= 0.04045 else ((v + 0.055) / 1.055) ** 2.4 for v in (r, g, b)]
    lum = 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]
    return "#0b0b0b" if lum > 0.4 else "#ffffff"


def _tip(text):
    return f' class="tip" data-tip="{_e(text)}"'


def _trunc(text, max_px, px_per_char=6.6):
    n = int(max_px / px_per_char)
    return text if len(text) <= n else text[:max(1, n - 1)] + "…"


def share_bar(segments, fmt, label="Share of total"):
    total = sum(v for _, v, _ in segments) or 1e-12
    W, x0, x1, y, h = 900, 0, 900, 4, 46
    body, x = [], x0
    span = x1 - x0
    for name, v, c in segments:
        w = v / total * span
        if w <= 0:
            continue
        pct = v / total * 100
        tip = f"{name}: {fmt(v)} ({pct:.0f}%)"
        body.append(f'<rect x="{x:.1f}" y="{y}" width="{max(w - 2, 0.5):.1f}" height="{h}" rx="5" fill="{c}"{_tip(tip)}><title>{_e(tip)}</title></rect>')
        if w > 80:
            tc = text_on(c)
            body.append(f'<text x="{x + 10:.1f}" y="{y + 20}" font-size="12.5" font-weight="600" fill="{tc}" pointer-events="none">{_e(_trunc(name, w - 18, 7.2))}</text>')
            body.append(f'<text x="{x + 10:.1f}" y="{y + 37}" font-size="12" fill="{tc}" fill-opacity="0.92" pointer-events="none">{pct:.0f}%</text>')
        x += w
    cols, row_h, ly = 3, 26, y + h + 22
    for i, (name, v, c) in enumerate(segments):
        cx = (i % cols) * (W / cols)
        cy = ly + (i // cols) * row_h
        pct = v / total * 100
        body.append(f'<rect x="{cx:.0f}" y="{cy - 10}" width="12" height="12" rx="3" fill="{c}"/>')
        body.append(f'<text x="{cx + 20:.0f}" y="{cy}" font-size="13" fill="{INK}">{_e(_trunc(name, 150))}</text>')
        body.append(f'<text x="{cx + 280:.0f}" y="{cy}" font-size="13" fill="{INK_2}" text-anchor="end" '
                    f'style="font-variant-numeric:tabular-nums">{_e(fmt(v))} · {pct:.0f}%</text>')
    height = ly + math.ceil(len(segments) / cols) * row_h
    return _svg(W, height, "".join(body), label)


def mode_bars(rows, fmt, label="Computing vs waiting"):
    if not rows:
        return None
    W, lab_w, bx0, bx1, rh = 900, 170, 180, 590, 34
    top = 34
    mx = max(c + w for _, c, w, _ in rows) or 1e-12
    body = [
        f'<rect x="{bx0}" y="4" width="14" height="14" rx="3" fill="{INK_2}"/>'
        f'<text x="{bx0 + 21}" y="15" font-size="12.5" fill="{INK_2}">on CPU (computing)</text>',
        f'<rect x="{bx0 + 170}" y="4" width="14" height="14" rx="3" fill="{_hatch(INK_2)}" stroke="{INK_2}" stroke-width="1"/>'
        f'<text x="{bx0 + 191}" y="15" font-size="12.5" fill="{INK_2}">waiting (sleep, I/O, locks)</text>',
    ]
    colors = [INK_2]
    for i, (name, cpu, wait, c) in enumerate(rows):
        colors.append(c)
        y = top + i * rh
        tot = cpu + wait
        pct = cpu / tot * 100 if tot else 0
        body.append(f'<text x="{lab_w}" y="{y + 18}" font-size="13" fill="{INK}" text-anchor="end">{_e(_trunc(name, lab_w - 8))}</text>')
        wc = cpu / mx * (bx1 - bx0)
        ww = wait / mx * (bx1 - bx0)
        tip = f"{name}: {fmt(tot)} total — {fmt(cpu)} on CPU, {fmt(wait)} waiting"
        if wc > 0.5:
            body.append(f'<rect x="{bx0}" y="{y + 5}" width="{max(wc - (1 if ww > 0.5 else 0), 0.5):.1f}" height="20" rx="4" fill="{c}"{_tip(tip)}><title>{_e(tip)}</title></rect>')
        if ww > 0.5:
            body.append(f'<rect x="{bx0 + wc + (1 if wc > 0.5 else 0):.1f}" y="{y + 5}" width="{max(ww - 1, 0.5):.1f}" height="20" rx="4" '
                        f'fill="{_hatch(c)}" stroke="{c}" stroke-width="1"{_tip(tip)}><title>{_e(tip)}</title></rect>')
        verdict = "mostly waiting" if pct < 30 else ("mixed" if pct < 70 else "computing")
        body.append(f'<text x="{bx0 + wc + ww + 10:.1f}" y="{y + 19}" font-size="12.5" fill="{INK_2}" '
                    f'style="font-variant-numeric:tabular-nums">{_e(fmt(tot))} · {pct:.0f}% CPU · {verdict}</text>')
    return _svg(W, top + len(rows) * rh + 4, "".join(body), label, colors)


def _log_ticks(lo, hi):
    a, b = math.floor(math.log10(lo)), math.ceil(math.log10(hi))
    return [10 ** k for k in range(a, b + 1)], 10 ** a, 10 ** b


def bubble(points, x_label, y_label, x_fmt, y_fmt, size_fmt, guides=None, quadrants=None, label="Bubble chart"):
    if not points:
        return None
    W, H = 900, 400
    px0, px1, py0, py1 = 78, 860, 46, 338
    xs = [max(p[1], 1) for p in points]
    ys = [max(p[2], 1e-3) for p in points]
    xt, xlo, xhi = _log_ticks(max(min(xs) / 1.5, 0.5), max(xs) * 1.5)
    if xlo < 1:
        xlo = 0.5
        xt = [t for t in xt if t >= 1]
    yt, ylo, yhi = _log_ticks(min(ys) / 2, max(ys) * 2)

    def X(v):
        return px0 + (math.log10(max(v, xlo)) - math.log10(xlo)) / (math.log10(xhi) - math.log10(xlo)) * (px1 - px0)

    def Y(v):
        return py1 - (math.log10(max(v, ylo)) - math.log10(ylo)) / (math.log10(yhi) - math.log10(ylo)) * (py1 - py0)

    body = []
    for t in xt:
        x = X(t)
        body.append(f'<line x1="{x:.1f}" y1="{py0}" x2="{x:.1f}" y2="{py1}" stroke="{GRID}" stroke-width="1"/>')
        body.append(f'<text x="{x:.1f}" y="{py1 + 18}" font-size="11.5" fill="{INK_2}" text-anchor="middle">{_e(x_fmt(t))}</text>')
    for t in yt:
        y = Y(t)
        body.append(f'<line x1="{px0}" y1="{y:.1f}" x2="{px1}" y2="{y:.1f}" stroke="{GRID}" stroke-width="1"/>')
        body.append(f'<text x="{px0 - 8}" y="{y + 4:.1f}" font-size="11.5" fill="{INK_2}" text-anchor="end">{_e(y_fmt(t))}</text>')
    body.append(f'<line x1="{px0}" y1="{py1}" x2="{px1}" y2="{py1}" stroke="{AXIS}" stroke-width="1"/>')
    if guides:
        gx, gy = guides
        if xlo < gx < xhi:
            body.append(f'<line x1="{X(gx):.1f}" y1="{py0}" x2="{X(gx):.1f}" y2="{py1}" stroke="{AXIS}" stroke-width="1.2" stroke-dasharray="4 4"/>')
        if ylo < gy < yhi:
            body.append(f'<line x1="{px0}" y1="{Y(gy):.1f}" x2="{px1}" y2="{Y(gy):.1f}" stroke="{AXIS}" stroke-width="1.2" stroke-dasharray="4 4"/>')
    if quadrants:
        tl, br = quadrants
        body.append(f'<text x="{px0}" y="{py0 - 18}" font-size="12.5" font-weight="600" fill="{INK_2}">\u2196 {_e(tl)}</text>')
        body.append(f'<text x="{px1}" y="{py0 - 18}" font-size="12.5" font-weight="600" fill="{INK_2}" text-anchor="end">{_e(br)} \u2198</text>')
    smax = max(p[3] for p in points) or 1e-12
    for name, xv, yv, sv, c in sorted(points, key=lambda p: -p[3]):
        r = 6 + 22 * math.sqrt(max(sv, 0) / smax)
        cx, cy = X(max(xv, 1)), Y(max(yv, 1e-3))
        tip = f"{name}: {x_fmt(xv)} calls, {y_fmt(yv)} per call, {size_fmt(sv)} total"
        body.append(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r:.1f}" fill="{c}" fill-opacity="0.85" stroke="#ffffff" stroke-width="2"{_tip(tip)}><title>{_e(tip)}</title></circle>')
        anchor, tx = ("end", cx - r - 6) if cx > px1 - 150 else ("start", cx + r + 6)
        body.append(f'<text x="{tx:.1f}" y="{cy + 4:.1f}" font-size="12.5" fill="{INK}" text-anchor="{anchor}" pointer-events="none">{_e(name)}</text>')
    body.append(f'<text x="{(px0 + px1) / 2:.0f}" y="{H - 8}" font-size="12" fill="{INK_2}" text-anchor="middle">{_e(x_label)}</text>')
    body.append(f'<text x="16" y="{(py0 + py1) / 2:.0f}" font-size="12" fill="{INK_2}" text-anchor="middle" '
                f'transform="rotate(-90 16 {(py0 + py1) / 2:.0f})">{_e(y_label)}</text>')
    return _svg(W, H, "".join(body), label)


def alloc_bars(rows, fmt_bytes, label="Memory allocated vs freed"):
    if not rows:
        return None
    W, lab_w, bx0, bx1, rh, top = 900, 170, 180, 640, 40, 30
    mx = max(a for _, a, _, _ in rows) or 1
    body = [
        f'<rect x="{bx0}" y="4" width="14" height="14" rx="3" fill="{INK_2}"/>'
        f'<text x="{bx0 + 21}" y="15" font-size="12.5" fill="{INK_2}">freed again</text>',
        f'<rect x="{bx0 + 120}" y="4" width="14" height="14" rx="3" fill="{_hatch(CRITICAL)}" stroke="{CRITICAL}" stroke-width="1"/>'
        f'<text x="{bx0 + 141}" y="15" font-size="12.5" fill="{INK_2}">never freed (possible leak)</text>',
    ]
    colors = [CRITICAL]
    for i, (name, alloc, freed, c) in enumerate(rows):
        y = top + i * rh
        freed = min(freed, alloc)
        leak = alloc - freed
        wf = freed / mx * (bx1 - bx0)
        wl = leak / mx * (bx1 - bx0)
        tip = f"{name}: {fmt_bytes(alloc)} allocated, {fmt_bytes(freed)} freed, {fmt_bytes(leak)} never freed"
        body.append(f'<text x="{lab_w}" y="{y + 20}" font-size="13" fill="{INK}" text-anchor="end">{_e(_trunc(name, lab_w - 8))}</text>')
        if wf > 0.5:
            body.append(f'<rect x="{bx0}" y="{y + 6}" width="{max(wf - (1 if wl > 0.5 else 0), 0.5):.1f}" height="22" rx="4" fill="{c}"{_tip(tip)}><title>{_e(tip)}</title></rect>')
        if wl > 0.5:
            body.append(f'<rect x="{bx0 + wf + (1 if wf > 0.5 else 0):.1f}" y="{y + 6}" width="{max(wl - 1, 0.5):.1f}" height="22" rx="4" '
                        f'fill="{_hatch(CRITICAL)}" stroke="{CRITICAL}" stroke-width="1"{_tip(tip)}><title>{_e(tip)}</title></rect>')
        txt = f"{fmt_bytes(alloc)} allocated" + (f" · {fmt_bytes(leak)} never freed" if leak > 0 else " · all freed")
        body.append(f'<text x="{bx0 + wf + wl + 10:.1f}" y="{y + 21}" font-size="12.5" fill="{CRITICAL if leak > 0 else INK_2}" '
                    f'font-weight="{600 if leak > 0 else 400}">{_e(txt)}</text>')
    return _svg(W, top + len(rows) * rh, "".join(body), label, colors)


def hbar(rows, fmt, label="Bar chart", log=False):
    if not rows:
        return None
    W, lab_w, bx0, bx1, rh = 900, 170, 180, 760, 30
    vals = [max(v, 0) for _, v, _ in rows]
    if log:
        lo = 1.0
        mx = math.log10(max(vals + [10])) + 0.1

        def L(v):
            return (math.log10(max(v, lo)) / mx) * (bx1 - bx0)
    else:
        mx = max(vals) or 1e-12

        def L(v):
            return v / mx * (bx1 - bx0)
    body = []
    for i, (name, v, c) in enumerate(rows):
        y = i * rh
        w = L(v)
        tip = f"{name}: {fmt(v)}"
        body.append(f'<text x="{lab_w}" y="{y + 18}" font-size="13" fill="{INK}" text-anchor="end">{_e(_trunc(name, lab_w - 8))}</text>')
        body.append(f'<rect x="{bx0}" y="{y + 5}" width="{max(w, 1.5):.1f}" height="18" rx="4" fill="{c}"{_tip(tip)}><title>{_e(tip)}</title></rect>')
        body.append(f'<text x="{bx0 + max(w, 1.5) + 8:.1f}" y="{y + 18}" font-size="12.5" fill="{INK_2}" '
                    f'style="font-variant-numeric:tabular-nums">{_e(fmt(v))}</text>')
    return _svg(W, len(rows) * rh + 4, "".join(body), label)


def icicle(roots, color_of, fmt, label="Call tree"):
    total = sum(n["incl"] for n in roots.values())
    if total <= 0:
        return None
    W, ROW = 900, 30
    rects, depth_max = [], [0]

    def walk(nodes, x0, depth, parent_path):
        x = x0
        for name in sorted(nodes, key=lambda k: -nodes[k]["incl"]):
            n = nodes[name]
            w = n["incl"] / total * W
            if w < 0.8:
                x += w
                continue
            depth_max[0] = max(depth_max[0], depth)
            rects.append((x, depth, w, name, n))
            walk(n["children"], x, depth + 1, parent_path + [name])
            x += w

    walk(roots, 0, 0, [])
    body = []
    for x, d, w, name, n in rects:
        c = color_of(name)
        y = d * ROW
        rec = n.get("rec", 1)
        nice = f"{name} ×{rec} (recursive)" if rec > 1 else name
        tip = f"{nice}: {fmt(n['incl'])} including what it calls, {fmt(n['self'])} in its own code"
        body.append(f'<rect x="{x:.1f}" y="{y}" width="{max(w - 2, 0.6):.1f}" height="{ROW - 3}" rx="5" fill="{c}"{_tip(tip)}><title>{_e(tip)}</title></rect>')
        if w > 54:
            txt = f"{nice}  {fmt(n['incl'])}"
            body.append(f'<text x="{x + 9:.1f}" y="{y + 18}" font-size="12.5" font-weight="600" fill="{text_on(c)}" pointer-events="none">{_e(_trunc(txt, w - 16, 7))}</text>')
    return _svg(W, (depth_max[0] + 1) * ROW, "".join(body), label)
