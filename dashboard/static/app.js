const C = {
  dim: "#4d4d4d", ring: "#9a9a9a", dot: "#dcdcdc", flag: "#f5c451",
  get accent() { return getComputedStyle(document.body).getPropertyValue("--accent").trim() || "#ececec"; },
};
const KEEP = 180, ROWS = 17, CELL = 15, PAD_L = 52, PAD_B = 30;
const METRICS = {
  cpu: { label: "CPU", unit: "%", max: () => 100, fmt: v => `${Math.round(v)}%` },
  mem: { label: "Memory", unit: "%", max: () => 100, fmt: v => `${Math.round(v)}%` },
  disk: { label: "Disk", unit: "MB/s", max: s => niceMax(Math.max(...s, 4)), fmt: v => `${v.toFixed(1)} MB/s` },
  net: { label: "Network", unit: "MB/s", max: s => niceMax(Math.max(...s, 1)), fmt: v => `${v.toFixed(2)} MB/s` },
};
const BUSY = ["running", "analyzing", "writing", "pdf"];
const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
const $ = id => document.getElementById(id);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

const state = {
  connected: false, status: null, view: "live", metric: "cpu", paused: false, seq: 0, elapsed: 0, t0: Date.now(), tick: 0,
  series: { cpu: [], mem: [], disk: [], net: [] }, flags: { cpu: [], mem: [], disk: [], net: [] }, times: [], noticed: [],
  procs: [], sel: null, src: "running", showBg: false,
  reports: [], kind: "all", trace: { state: "idle" }, traceHidden: false, settings: null,
  sec: { state: "idle" }, secHidden: false, secSrc: "demo", secDemo: "demo",
  prof: { state: "idle" }, profHidden: false, profSrc: "demo",
};

function niceMax(v) {
  const m = Math.pow(10, Math.floor(Math.log10(Math.max(v, 1e-9))));
  for (const k of [1, 2, 2.5, 5, 10]) if (k * m >= v) return k * m;
  return 10 * m;
}

function fmtBytes(b) {
  if (b >= 1073741824) return `${(b / 1073741824).toFixed(1)} GB`;
  if (b >= 1048576) return `${(b / 1048576).toFixed(1)} MB`;
  if (b >= 1024) return `${Math.round(b / 1024)} KB`;
  return `${Math.round(b)} B`;
}

function fmtWhen(iso) {
  const d = new Date(iso), now = new Date();
  const hm = d.toTimeString().slice(0, 5);
  const day = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  const diff = Math.round((day - new Date(d.getFullYear(), d.getMonth(), d.getDate())) / 86400000);
  if (diff === 0) return `Today ${hm}`;
  if (diff === 1) return `Yesterday ${hm}`;
  return `${d.getDate()} ${d.toLocaleString("en", { month: "short" })} ${hm}`;
}

async function api(path, opts = {}) {
  const r = await fetch(path, { headers: { "Content-Type": "application/json" }, ...opts });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(d.error || d.step || `Request failed (${r.status})`), { data: d });
  return d;
}

let toastTimer;
function toast(title, text = "", kind = "", sticky = false) {
  const t = $("toast");
  t.innerHTML = `<span class="pip ${kind}" aria-hidden="true"></span><div><b>${title}</b>${text}</div>`;
  t.hidden = false;
  clearTimeout(toastTimer);
  if (!sticky) toastTimer = setTimeout(() => { t.hidden = true; }, 6000);
}

function needServer() {
  toast("Not connected", "Start DiagnostIQ from the project folder with <code>python dashboard\\server.py</code>.", "bad");
}

async function download(url, fallbackName) {
  const r = await fetch(url);
  if (!r.ok) {
    const d = await r.json().catch(() => ({}));
    throw new Error(d.error || "The download failed.");
  }
  const blob = await r.blob();
  const cd = r.headers.get("Content-Disposition") || "";
  const name = (cd.match(/filename="([^"]+)"/) || [])[1] || fallbackName;
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 2000);
}

function pushRow(r) {
  for (const k of Object.keys(METRICS)) {
    state.series[k].push(r[k]);
    state.flags[k].push(!!(r.flags && r.flags[k]));
    if (state.series[k].length > KEEP) { state.series[k].shift(); state.flags[k].shift(); }
  }
  state.times.push(r.time);
  if (state.times.length > KEEP) state.times.shift();
}

function dotsSvg(svg, cfg) {
  const avail = svg.parentElement.clientWidth;
  const padL = cfg.padL ?? PAD_L, rows = cfg.rows ?? ROWS;
  const cols = Math.max(20, Math.min(cfg.keep ?? KEEP, Math.floor((avail - padL - 4) / CELL / 5) * 5));
  const skip = Math.max(0, cfg.values.length - cols);
  const s = cfg.values.slice(skip), f = (cfg.flags || []).slice(skip), labels = (cfg.labels || []).slice(skip);
  const max = cfg.max(s);
  const W = padL + cols * CELL, H = rows * CELL + PAD_B;
  svg.setAttribute("viewBox", `0 0 ${W} ${H}`);
  svg.setAttribute("width", W);
  svg.setAttribute("height", H);
  const off = cols - s.length;
  let out = "";
  for (let c = 0; c < cols; c++) {
    const i = c - off;
    const v = i >= 0 ? s[i] : null;
    const level = v == null ? 0 : Math.min(v / max, 1) * rows;
    const full = Math.floor(level), frac = level - full;
    const x = padL + c * CELL + CELL / 2;
    const isNow = cfg.live && i === s.length - 1;
    for (let r = 0; r < rows; r++) {
      const y = (rows - r - 0.5) * CELL;
      if (r < full) {
        const top = r === full - 1;
        const col = top && f[i] ? C.flag : top && isNow ? C.accent : C.dot;
        out += `<circle cx="${x}" cy="${y}" r="5.4" fill="${col}"/>`;
      } else if (r === full && frac >= 0.5) {
        out += `<circle cx="${x}" cy="${y}" r="4.4" fill="none" stroke="${f[i] ? C.flag : isNow ? C.accent : C.ring}" stroke-width="1.7"/>`;
      } else if (r === full && frac >= 0.15) {
        out += `<circle cx="${x}" cy="${y}" r="2.3" fill="${isNow ? C.accent : C.ring}"/>`;
      } else {
        out += `<circle cx="${x}" cy="${y}" r="1.35" fill="${C.dim}"/>`;
      }
    }
    if (v != null) {
      const tip = cfg.tip(v, labels[i], f[i]);
      out += `<rect x="${x - CELL / 2}" y="0" width="${CELL}" height="${rows * CELL}" fill="transparent" data-tip="${esc(tip)}"/>`;
    }
  }
  for (const fr of [0, 0.5, 1]) {
    const y = rows * CELL - fr * rows * CELL + (fr === 0 ? -3 : fr === 1 ? 9 : 4);
    out += `<text x="${padL - 10}" y="${y}" text-anchor="end">${fr === 0 ? "0" : esc(cfg.fmtAxis(max * fr))}</text>`;
  }
  out += `<text x="${padL + CELL / 2 - 5}" y="${H - 7}">${cols} s ago</text>`;
  out += `<text x="${padL + cols * CELL / 2}" y="${H - 7}" text-anchor="middle">${Math.round(cols / 2)} s ago</text>`;
  out += `<text x="${W - 2}" y="${H - 7}" text-anchor="end" style="fill:${cfg.live ? C.accent : C.ring}">now</text>`;
  svg.innerHTML = out;
  return cols;
}

function renderField() {
  const k = state.metric, m = METRICS[k];
  const cols = dotsSvg($("field"), {
    values: state.series[k], flags: state.flags[k], labels: state.times, live: !state.paused,
    max: m.max, fmtAxis: v => m.fmt(v).replace(".00", "").replace(".0", ""),
    tip: (v, t, fl) => `<b>${m.fmt(v)}</b> at ${t || ""}${fl ? " · unusual" : ""}`,
  });
  $("field-title").textContent = `Last ${cols} seconds`;
}

function meter(frac, n = 20, color = C.dot) {
  const filled = Math.max(0, Math.min(frac, 1)) * n;
  let out = `<svg class="meter" width="${n * 11}" height="10" viewBox="0 0 ${n * 11} 10" aria-hidden="true">`;
  for (let i = 0; i < n; i++) {
    const x = i * 11 + 5;
    if (i < Math.floor(filled)) out += `<circle cx="${x}" cy="5" r="4" fill="${color}"/>`;
    else if (i === Math.floor(filled) && filled - i >= 0.5) out += `<circle cx="${x}" cy="5" r="3.3" fill="none" stroke="${C.ring}" stroke-width="1.4"/>`;
    else out += `<circle cx="${x}" cy="5" r="1.2" fill="${C.dim}"/>`;
  }
  return out + "</svg>";
}

function renderTiles() {
  $("tiles").innerHTML = Object.entries(METRICS).map(([k, m]) => {
    const s = state.series[k];
    const v = s.length ? s[s.length - 1] : 0;
    const last = s.slice(-60);
    const peak = last.length ? Math.max(...last) : 0;
    const num = m.unit === "%" ? Math.round(v) : (v >= 10 ? v.toFixed(0) : v.toFixed(1));
    return `<button class="panel tile" data-metric="${k}" aria-pressed="${k === state.metric}">
      <div class="k">${m.label}</div>
      <div class="v">${num}<small>${m.unit}</small></div>
      ${meter(v / m.max(s))}
      <div class="s">peak ${m.fmt(peak)} in the last minute</div></button>`;
  }).join("");
}

function renderNoticed() {
  $("noticed").innerHTML = state.noticed.map(n => `<li><span class="pip" aria-hidden="true"></span><div><b>${esc(n.text)}</b><time>${n.usual ? esc(n.usual) + " · " : ""}${esc(n.time)}</time></div></li>`).join("");
  $("noticed-empty").hidden = state.noticed.length > 0;
  $("noticed-count").textContent = state.noticed.length ? `${state.noticed.length} in this session` : "nothing yet";
}

function renderClock() {
  const s = state.elapsed;
  const h = Math.floor(s / 3600), mm = Math.floor((s % 3600) / 60), ss = s % 60;
  $("elapsed").textContent = (h ? `${h}:` : "") + `${String(mm).padStart(2, "0")}:${String(ss).padStart(2, "0")}`;
}

function renderLive() {
  if (state.paused) return;
  renderField(); renderTiles(); renderNoticed(); renderClock();
}

async function pollLive() {
  if (state.connected) {
    try {
      const d = await api(`/api/live?since=${state.seq}`);
      for (const r of d.rows) pushRow(r);
      if (d.rows.length) state.seq = d.rows[d.rows.length - 1].seq;
      state.noticed = d.noticed;
      state.elapsed = d.elapsed;
    } catch (e) { }
  } else {
    pushRow(sample(state.tick++));
    state.elapsed = Math.floor((Date.now() - state.t0) / 1000);
  }
  if (state.view === "live") renderLive();
  if (state.view === "home") renderHomeLive();
}

const DIGITS = {
  1: ["..#..", ".##..", "..#..", "..#..", "..#..", "..#..", ".###."],
  2: [".###.", "#...#", "....#", "...#.", "..#..", ".#...", "#####"],
  3: ["####.", "....#", "....#", ".###.", "....#", "....#", "####."],
};

function dotDigit(n, card) {
  const rows = DIGITS[n], g = 11, r = 3.6;
  let out = "";
  rows.forEach((row, y) => [...row].forEach((c, x) => {
    const cx = 6 + x * g, cy = 6 + y * g;
    out += c === "#"
      ? `<circle class="on" cx="${cx}" cy="${cy}" r="${r}" style="--d:${card * 260 + y * 55 + x * 18}ms"/>`
      : `<circle class="off" cx="${cx}" cy="${cy}" r="1.6"/>`;
  }));
  return `<svg viewBox="0 0 56 78" width="56" height="78" aria-hidden="true">${out}</svg>`;
}

function liveSpark() {
  const v = state.series.cpu.slice(-24), rows = 6, g = 8;
  if (!v.length) return "";
  let out = "";
  for (let i = 0; i < 24; i++) {
    const val = v[i - (24 - v.length)];
    const lit = val == null ? 0 : Math.max(val > 0.5 ? 1 : 0, Math.round(val / 100 * rows));
    for (let y = 0; y < rows; y++) {
      const on = rows - y <= lit, x = 4 + i * g, cy = 4 + y * g;
      const now = i === 23 && rows - y === lit;
      out += on ? `<circle cx="${x}" cy="${cy}" r="2.7" fill="${now ? "var(--accent)" : "#d8d8d8"}"/>` : `<circle cx="${x}" cy="${cy}" r="1.3" fill="#444"/>`;
    }
  }
  return `<svg class="spark" viewBox="0 0 192 48" aria-hidden="true">${out}</svg>`;
}

const REDUCED = matchMedia("(prefers-reduced-motion: reduce)");
const motion = { on: true };
try { motion.on = localStorage.getItem("diq-motion") !== "off"; } catch (e) { }

function hash2(x, y) {
  const v = Math.sin(x * 12.9898 + y * 78.233) * 43758.5453;
  return v - Math.floor(v);
}

const pointer = { x: -9999, y: -9999, gx: 0, sx: 0, gy: 0, sy: 0, s: 0, moved: 0 };
window.addEventListener("pointermove", e => {
  pointer.x = e.clientX; pointer.y = e.clientY;
  pointer.gx = e.clientX / innerWidth - 0.5; pointer.gy = e.clientY / innerHeight - 0.5;
  pointer.moved = performance.now();
}, { passive: true });
document.addEventListener("pointerleave", () => { pointer.x = pointer.y = -9999; });

function drawField(cv, t) {
  const box = cv.getBoundingClientRect();
  if (!box.width || !box.height) return;
  const dpr = window.devicePixelRatio || 1;
  const W = Math.round(box.width * dpr), H = Math.round(box.height * dpr);
  if (cv.width !== W || cv.height !== H) { cv.width = W; cv.height = H; }
  const ctx = cv.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.clearRect(0, 0, box.width, box.height);
  const css = getComputedStyle(document.documentElement);
  const accents = cv.dataset.accents.split(",").map(k => css.getPropertyValue(`--${k}`).trim());
  const g = 14, cols = Math.ceil(box.width / g), rows = Math.ceil(box.height / g);
  const inside = pointer.x >= box.left && pointer.x <= box.right && pointer.y >= box.top - 40 && pointer.y <= box.bottom + 40;
  pointer.s += ((inside ? 1 : 0) - pointer.s) * 0.12;
  pointer.sx += (pointer.gx - pointer.sx) * 0.06;
  pointer.sy += (pointer.gy - pointer.sy) * 0.06;
  const mx = pointer.x - box.left, my = pointer.y - box.top, R = 150, ripple = !REDUCED.matches;
  const drift = pointer.sx * 2.2, lift = pointer.sy * 1.2;
  for (let y = 0; y < rows; y++) {
    for (let x = 0; x < cols; x++) {
      const px = x * g + g / 2, py = y * g + g / 2, h = hash2(x, y);
      let v = 0.5 + 0.5 * Math.sin(x * 0.16 + t * 0.62 + drift + Math.sin(y * 0.35 - t * 0.38 + lift) * 1.5) * Math.cos(y * 0.22 - t * 0.27 + x * 0.03)
        + 0.16 * Math.sin(x * 0.07 - t * 1.1 + y * 0.12);
      let near = 0;
      if (pointer.s > 0.01) {
        const d = Math.hypot(px - mx, py - my);
        if (d < R) {
          near = (1 - d / R) ** 2 * pointer.s;
          v += near * 0.75 + (ripple ? Math.sin(d * 0.09 - t * 7) * near * 0.22 : 0);
        }
      }
      ctx.beginPath();
      if ((v > 0.9 && h < 0.09) || (near > 0.38 && h < 0.34)) {
        ctx.fillStyle = accents[Math.floor(h * 1000) % accents.length];
        ctx.arc(px, py, 3.3 + near * 1.2, 0, 6.2832); ctx.fill();
      } else if (v > 0.7) {
        ctx.fillStyle = `rgba(214, 214, 214, ${0.85 + near * 0.15})`;
        ctx.arc(px, py, 2.8 + near * 1.1, 0, 6.2832); ctx.fill();
      } else if (v > 0.47) {
        ctx.strokeStyle = "rgba(140, 140, 140, 0.75)"; ctx.lineWidth = 1.1;
        ctx.arc(px, py, 2.5, 0, 6.2832); ctx.stroke();
      } else {
        ctx.fillStyle = "#3a3a3a";
        ctx.arc(px, py, 1.05, 0, 6.2832); ctx.fill();
      }
    }
  }
}

let fieldClock = 0, fieldLast = 0;
function fieldLoop(now) {
  requestAnimationFrame(fieldLoop);
  if (document.hidden || now - fieldLast < 42) return;
  const dt = fieldLast ? Math.min(now - fieldLast, 100) : 0;
  fieldLast = now;
  if (motion.on) fieldClock += dt / 1000 * (REDUCED.matches ? 0.65 : 1.05);
  const view = document.querySelector(`.view[data-view="${state.view}"]`);
  const cv = view && view.querySelector("canvas.field");
  const hovering = now - pointer.moved < 1500 || pointer.s > 0.01;
  if (cv && (motion.on || hovering || cv.dataset.drawn !== String(cv.clientWidth))) {
    drawField(cv, fieldClock + 4);
    cv.dataset.drawn = String(cv.clientWidth);
  }
}

function playIntro() {
  const order = [[5, 5], [13, 5], [21, 5], [29, 13], [29, 21], [21, 29], [13, 29], [5, 29], [5, 21], [5, 13]];
  document.querySelectorAll(".mark g circle").forEach(c => {
    const i = order.findIndex(([x, y]) => +c.getAttribute("cx") === x && +c.getAttribute("cy") === y);
    c.style.setProperty("--i", i);
  });
  document.querySelectorAll(".part-n").forEach((el, i) => { el.innerHTML = dotDigit(+el.dataset.n, i); });
  document.body.classList.add("intro");
  setTimeout(() => document.body.classList.add("settled"), 2400);
}

function renderHomeLive() {
  const el = $("home-live");
  if (!el) return;
  const last = k => { const v = state.series[k]; return v.length ? v[v.length - 1] : null; };
  const cpu = last("cpu"), mem = last("mem");
  const mm = String(Math.floor(state.elapsed / 60)).padStart(2, "0"), ss = String(state.elapsed % 60).padStart(2, "0");
  const n = state.noticed.length;
  el.textContent = cpu == null ? "Starting…" :
    `Watching for ${mm}:${ss} · CPU ${Math.round(cpu)}% · memory ${Math.round(mem)}% · ${n ? `${n} unusual moment${n === 1 ? "" : "s"}` : "nothing unusual yet"}`;
  const sp = $("home-spark");
  if (sp) sp.innerHTML = liveSpark();
}

function sample(i) {
  const last = k => state.series[k].length ? state.series[k][state.series[k].length - 1] : null;
  const rnd = (a, b) => a + Math.random() * (b - a);
  let cpu = Math.max(4, Math.min(96, (last("cpu") ?? 28) + rnd(-5, 5) + (30 - (last("cpu") ?? 28)) * 0.12));
  const mem = Math.max(20, Math.min(92, (last("mem") ?? 61) + rnd(-0.6, 0.7)));
  const disk = Math.random() < 0.1 ? rnd(6, 20) : rnd(0.1, 2.2);
  let net = Math.max(0, (last("net") ?? 0.4) * 0.6 + rnd(0, 0.5));
  const flags = {};
  if (i > 10 && i % 41 === 0) { cpu = rnd(88, 97); flags.cpu = true; }
  if (i > 10 && i % 67 === 0) { net = rnd(5.5, 8.5); flags.net = true; }
  const time = new Date(Date.now() - (KEEP - i) * 1000 * (i < KEEP ? 1 : 0)).toTimeString().slice(0, 8);
  if (flags.cpu) state.noticed.unshift({ text: `CPU jumped to ${Math.round(cpu)}%`, usual: "usually 24–33%", time });
  if (flags.net) state.noticed.unshift({ text: `Network jumped to ${net.toFixed(1)} MB/s`, usual: "usually 0.5–0.8 MB/s", time });
  return { cpu, mem, disk, net, flags, time };
}

async function saveReport() {
  if (!state.connected) return needServer();
  const btn = $("save");
  btn.disabled = true;
  try {
    await api("/api/save", { method: "POST" });
  } catch (e) {
    if (!(e.data && BUSY.includes(e.data.state))) { toast("Couldn't save the report", esc(e.message), "bad"); btn.disabled = false; return; }
  }
  const t0 = Date.now();
  const tick = async () => {
    const s = await api("/api/save").catch(() => ({ state: "error", step: "Lost the connection to DiagnostIQ." }));
    const secs = Math.round((Date.now() - t0) / 1000);
    if (BUSY.includes(s.state)) {
      btn.textContent = "Saving report…";
      toast("Saving your report", `${esc(s.step)}… ${secs} s`, "", true);
      return setTimeout(tick, 1000);
    }
    btn.disabled = false;
    btn.textContent = "Save PDF report";
    if (s.state === "done") {
      try {
        await download(`/download?path=${encodeURIComponent(s.report)}&as=pdf`, "diagnostiq-report.pdf");
        toast("Report saved", ` The PDF is downloading. <a href="/report/${s.report}" target="_blank" rel="noopener">Open it in the browser</a>`, "ok");
      } catch (e) { toast("Report saved, but the PDF failed", esc(e.message), "bad"); }
      loadReports();
    } else {
      toast("Couldn't save the report", esc(s.step || "Something went wrong."), "bad");
    }
  };
  tick();
}

const SAMPLE_PROCS = [
  { name: "CalculatorApp.exe", title: "Calculator", count: 1, kind: "Microsoft Store app", window: true },
  { name: "charmap.exe", title: "Character Map", count: 1, kind: "Desktop app", window: true },
  { name: "Code.exe", title: "Visual Studio Code", count: 9, kind: "Desktop app", window: true },
  { name: "chrome.exe", title: "Google Chrome", count: 21, kind: "Browser", window: true },
  { name: "Spotify.exe", title: "Spotify", count: 6, kind: "Desktop app", window: true },
  { name: "SearchHost.exe", title: "SearchHost", count: 1, kind: "Background process", window: false },
];

async function loadProcs() {
  if (!state.connected) { state.procs = SAMPLE_PROCS; }
  else { try { state.procs = await api("/api/processes"); } catch (e) { } }
  renderProcs();
}

function procRow(p, name, selected) {
  const meta = [p.name, p.kind].filter(Boolean).join(" · ");
  return `<li><label>
    <input type="radio" name="${name}" value="${esc(p.name)}" ${selected === p.name ? "checked" : ""}>
    <span><span class="name">${esc(p.title)}</span><span class="meta">${esc(meta)}</span></span>
    <span class="count">${p.count > 1 ? `${p.count} processes` : ""}</span></label></li>`;
}

function renderProcs() {
  const q = $("q").value.trim().toLowerCase();
  const list = state.procs.filter(p => (state.showBg || p.window) && (!q || p.name.toLowerCase().includes(q) || p.title.toLowerCase().includes(q)));
  $("procs").innerHTML = list.map(p => procRow(p, "proc", state.sel)).join("") ||
    `<li class="empty-row">${q ? `No app matches "${esc(q)}".` : "No apps with a window are open."} ${state.showBg ? "" : "Tick “Show background processes” to see the rest."}</li>`;
  const windowed = state.procs.filter(p => p.window).length;
  $("proc-count").textContent = `${windowed} apps open`;
  updateStart();
}

function traceBusy() { return BUSY.includes(state.trace.state); }

function updateStart() {
  const ok = state.src === "running" ? !!state.sel : $("launch-path").value.trim().length > 3;
  const admin = !state.connected || (state.status && state.status.admin);
  $("start").disabled = !ok || traceBusy() || !admin;
  $("admin-banner").hidden = !state.connected || !state.status || state.status.admin;
  if (state.status && state.status.frozen) {
    $("admin-msg").innerHTML = "App tracing needs administrator rights. Close DiagnostIQ and open it again, and choose <b>Yes</b> when Windows asks for permission.";
  }
}

async function startTrace(body) {
  if (!state.connected) return needServer();
  try {
    state.trace = await api("/api/trace", { method: "POST", body: JSON.stringify(body) });
    state.traceHidden = false;
    location.hash = "#trace";
    renderRun();
    pollTrace();
  } catch (e) {
    toast("Couldn't start tracing", esc(e.message), "bad");
  }
}

let traceTimer;
async function pollTrace() {
  clearTimeout(traceTimer);
  if (!state.connected) return;
  try { state.trace = await api("/api/trace"); } catch (e) { }
  renderRun(); updateStart();
  if (traceBusy()) traceTimer = setTimeout(pollTrace, 1000);
  else if (state.trace.state === "done") loadReports();
}

function progressDots(frac, n = 40) {
  const filled = Math.max(0, Math.min(frac, 1)) * n;
  let out = `<svg class="progress" viewBox="0 0 ${n * 14} 12" aria-hidden="true">`;
  for (let i = 0; i < n; i++) {
    const x = i * 14 + 6;
    if (i < Math.floor(filled)) out += `<circle cx="${x}" cy="6" r="5" fill="${C.accent}"/>`;
    else if (i === Math.floor(filled)) out += `<circle cx="${x}" cy="6" r="4.2" fill="none" stroke="${C.accent}" stroke-width="1.6"/>`;
    else out += `<circle cx="${x}" cy="6" r="1.4" fill="${C.dim}"/>`;
  }
  return out + "</svg>";
}

function renderRun() {
  const t = state.trace, body = $("run-body");
  const st = state.traceHidden ? "idle" : (t.state || "idle");
  $("run-step").textContent = st === "running" ? "recording" : BUSY.includes(st) ? "working" : st === "done" ? "finished" : "";
  if (st === "idle") {
    $("run-h").textContent = "What a trace records";
    body.innerHTML = recGrid(TRACE_RECS, "Pick an app on the left, or start a program, then press <b>Start tracing</b>. While it records, use the app normally so there is something to capture.");
    return;
  }
  $("run-h").textContent = "Trace";
  if (st === "running") {
    const secs = Math.round(t.t || 0);
    const of = t.seconds ? `of ${t.seconds} s` : "until you stop it or the app closes";
    body.innerHTML = `<p class="run-title">Tracing ${esc(t.label)}</p>
      <p class="run-sub">Use the app normally: click around, open a file, do the thing that feels slow.</p>
      <div class="run-clock"><b>${secs} s</b><span>${of}</span></div>
      ${t.seconds ? progressDots(secs / t.seconds) : ""}
      <div class="counters">
        <div class="counter"><div class="k">File operations</div><div class="v">${(t.file_ops || 0).toLocaleString()}</div></div>
        <div class="counter"><div class="k">Registry operations</div><div class="v">${(t.reg_ops || 0).toLocaleString()}</div></div>
        <div class="counter"><div class="k">Network</div><div class="v">${fmtBytes(t.net || 0)}</div></div>
      </div>
      <div><svg class="activity" id="activity" role="img" aria-label="Operations per second while tracing"></svg></div>
      <div class="actions"><button class="btn danger" id="stop">Stop and write the report</button></div>`;
    const hist = (t.history || []).map(h => h.file_ops + h.reg_ops);
    dotsSvg($("activity"), {
      values: hist, rows: 8, keep: 300, live: true, max: s => niceMax(Math.max(...s, 10)),
      fmtAxis: v => `${Math.round(v)}`, tip: v => `<b>${v.toLocaleString()}</b> file and registry operations`,
    });
    $("stop").onclick = () => api("/api/trace/stop", { method: "POST" }).then(() => { $("stop").disabled = true; $("stop").textContent = "Stopping…"; });
    return;
  }
  if (BUSY.includes(st)) {
    const order = ["running", "analyzing", "writing"];
    const at = order.indexOf(st);
    const names = ["Recorded what the app did", "Analysing the recording", "Writing the report"];
    body.innerHTML = `<p class="run-title">${esc(t.label)}</p><p class="run-sub">${esc(t.step)}. This usually takes under a minute.</p>
      <ol class="steps">${names.map((n, i) => `<li class="${i < at ? "done" : i === at ? "now" : ""}"><span class="pip" aria-hidden="true"></span>${n}</li>`).join("")}</ol>`;
    return;
  }
  if (st === "done") {
    body.innerHTML = `<p class="run-title">${esc(t.label)} traced</p>
      <div class="result"><span class="pip ${t.found ? "found" : ""}" aria-hidden="true"></span><div><b>${esc(t.verdict)}</b><span>${t.found ? "DiagnostIQ found something worth a look." : "Nothing stood out in this trace."}</span></div></div>
      <div class="actions">
        <a class="btn go" href="/report/${t.report}" target="_blank" rel="noopener">Open report</a>
        <button class="btn" id="run-pdf">Download PDF</button>
        <button class="btn" id="run-again">Trace another app</button>
      </div>`;
    $("run-pdf").onclick = () => pdfButton($("run-pdf"), t.report);
    $("run-again").onclick = () => { state.traceHidden = true; renderRun(); updateStart(); };
    return;
  }
  body.innerHTML = `<p class="run-title">The trace didn't finish</p><p class="err">${esc(t.step)}</p>
    <div class="actions"><button class="btn" id="run-again">Try again</button></div>`;
  $("run-again").onclick = () => { state.traceHidden = true; renderRun(); updateStart(); };
}

const GLYPHS = {
  files: [[2, 2], [8, 2], [14, 2], [2, 8], [2, 14], [8, 14], [14, 14], [14, 8]],
  registry: [[2, 2], [2, 8], [2, 14], [8, 8], [14, 8], [20, 8], [14, 2], [14, 14]],
  network: [[2, 8], [8, 2], [8, 14], [14, 8], [20, 2], [20, 14]],
  programs: [[2, 2], [8, 2], [2, 8], [8, 8], [14, 14], [20, 14], [14, 8], [20, 8]],
  calls: [[2, 2], [8, 2], [14, 2], [20, 2], [2, 8], [8, 8], [2, 14]],
  time: [[2, 14], [8, 14], [8, 8], [14, 14], [14, 8], [14, 2], [20, 14]],
  memory: [[2, 2], [8, 2], [14, 2], [2, 8], [8, 8], [14, 8], [2, 14], [8, 14]],
  stacks: [[2, 2], [8, 8], [14, 8], [8, 14], [14, 14], [20, 14]],
};

function glyph(name) {
  const pts = GLYPHS[name] || [];
  return `<svg class="glyph" width="22" height="16" viewBox="0 0 22 16" aria-hidden="true">${pts.map(([x, y], i) =>
    `<circle cx="${x}" cy="${y}" r="2" fill="${i === pts.length - 1 ? "var(--accent)" : "currentColor"}"/>`).join("")}</svg>`;
}

function recGrid(items, hint) {
  return `<div class="recs">${items.map(([g, t, d]) => `<div class="rec">${glyph(g)}<b>${t}</b><span>${d}</span></div>`).join("")}</div>
    <p class="hint rec-hint">${hint}</p>`;
}

const TRACE_RECS = [
  ["files", "Files", "Every file it opens, reads and writes, how long each took, and files it looks for that don't exist."],
  ["registry", "Registry", "Settings it reads and changes, and lookups that fail or repeat."],
  ["network", "Network", "Every connection, who it talks to and how much data moves."],
  ["programs", "Programs and DLLs", "Programs it starts and the DLLs it loads, with who made them."],
];
const PROFILE_RECS = [
  ["calls", "Calls", "Every function entry and exit, so you see how often each one ran."],
  ["time", "Time", "Time in the function itself and in what it calls, split into computing and waiting."],
  ["memory", "Memory", "Bytes each function allocated and freed, so leaks stand out."],
  ["stacks", "Call stacks", "Which calls led to which, drawn as a call tree in the report."],
];
const DEMO_NOTES = {
  "demo": "A small Python app pinned to old package versions, with tests, so Scan and fix can upgrade, re-test and repair it.",
  "demo-java": "A small Maven project pinned to old versions of Log4j, Jackson, Commons Text and Guava.",
  "demo-cpp": "A small C++ project whose conanfile.txt pins old versions of OpenSSL, zlib, libcurl and SQLite.",
};
const AGENTS = [
  ["Inventory", "Reads the exact version of every package: requirements.txt, pom.xml, build.gradle, conanfile or vcpkg.json.", "scan"],
  ["Vulnerabilities", "Checks each version against OSV (Python, Java) or NIST's product records (C/C++), with the CVSS score from NIST NVD.", "scan"],
  ["Advisor", "Picks the safe versions to move to.", "fix"],
  ["Fix and re-test", "Python: upgrades in a clean environment, runs the tests, repairs the code if they break. Java and C/C++: writes the safe versions and scans again, for your build to test.", "fix"],
];

function cvssGate(limit) {
  const n = 40, step = 10 / n, gap = 13, w = n * gap;
  let dots = "";
  for (let i = 0; i < n; i++) {
    const v = (i + 1) * step, x = 6 + i * gap;
    dots += v > limit - 1e-9 ? `<circle cx="${x}" cy="14" r="4.6" fill="var(--accent)"/>` : `<circle cx="${x}" cy="14" r="2.4" fill="#6a6a6a"/>`;
  }
  const lx = 6 + (limit / step - 1) * gap - gap / 2;
  const ticks = [0, 4, 7, 9, 10].map(t => `<text x="${t === 0 ? 2 : 6 + (t / step - 1) * gap}" y="44" text-anchor="${t === 0 ? "start" : t === 10 ? "end" : "middle"}">${t}</text>`).join("");
  return `<svg class="gate" viewBox="0 0 ${w + 8} 50" role="img" aria-label="Builds are blocked at CVSS ${limit.toFixed(1)} and above">
    ${dots}<line x1="${lx}" x2="${lx}" y1="0" y2="28" stroke="var(--ink)" stroke-width="1.5"/>${ticks}</svg>
    <div class="bands"><span>Low</span><span>Medium</span><span>High</span><span>Critical</span></div>`;
}

function profBusy() { return BUSY.includes(state.prof.state); }

function updateProfButton() {
  const ok = state.profSrc === "demo" ? (!state.status || state.status.profiler !== false) : $("prof-path").value.trim().length > 4;
  $("prof-start").disabled = !ok || profBusy();
}

async function startProfile() {
  if (!state.connected) return needServer();
  const own = state.profSrc === "own";
  const body = { program: own ? $("prof-path").value.trim().replace(/^"|"$/g, "") : "demo", args: own ? $("prof-args").value.trim() : "" };
  try {
    state.prof = await api("/api/profile", { method: "POST", body: JSON.stringify(body) });
    state.profHidden = false;
    renderProfile();
    pollProfile();
  } catch (e) {
    toast("Couldn't start the profile", esc(e.message), "bad");
  }
}

let profTimer;
async function pollProfile() {
  clearTimeout(profTimer);
  if (!state.connected) return;
  try { state.prof = await api("/api/profile"); } catch (e) { }
  if (state.view === "profile") renderProfile();
  updateProfButton();
  if (profBusy()) profTimer = setTimeout(pollProfile, 700);
  else if (state.prof.state === "done") { loadReports(); api("/api/profile/last").then(d => { state.profLast = d; }).catch(() => { }); }
}

function fmtMs(v) {
  if (v >= 1000) return `${(v / 1000).toFixed(2)} s`;
  if (v >= 10) return `${v.toFixed(0)} ms`;
  if (v >= 0.1) return `${v.toFixed(1)} ms`;
  return `${(v * 1000).toFixed(0)} µs`;
}

function profileResultHTML(r, report, title, againId, againLabel) {
    const flagged = new Set((r.findings || []).filter(f => f.severity === "high" || f.severity === "medium").map(f => f.function));
    const top = r.top || [], max = Math.max(...top.map(f => f.self_ms), 0.001);
    const calls = Math.round((r.events || 0) / 2);
    return `<p class="run-title">${title}</p>
      <div class="result"><span class="pip ${r.found ? "found" : ""}" aria-hidden="true"></span><div><b>${esc(r.verdict)}</b><span>${r.found ? `${(r.findings || []).length} problem${(r.findings || []).length === 1 ? "" : "s"} found. The report explains each one and what to change.` : "Nothing stood out in this run."}</span></div></div>
      <div class="counters">
        <div class="counter" data-tip="Time spent in the program's own functions, with the cost of measuring subtracted"><div class="k">Time in traced code</div><div class="v">${fmtMs(r.self_ms || 0)}</div></div>
        <div class="counter"><div class="k">Calls recorded</div><div class="v">${calls.toLocaleString()}</div></div>
        <div class="counter"><div class="k">On CPU</div><div class="v">${fmtMs(r.cpu_ms || 0)}</div></div>
        <div class="counter"><div class="k">Waiting</div><div class="v">${fmtMs(r.wait_ms || 0)}</div></div>
      </div>
      <p class="sub-h">Where the time went</p>
      <ul class="fn-list">${top.map(f => `<li data-tip="<b>${esc(f.name)}</b><br>${fmtMs(f.self_ms)} in the function itself, ${fmtMs(f.cpu_ms)} of it on the CPU">
        <span class="n">${flagged.has(f.name) ? `<i class="flag" aria-label="has a problem"></i>` : ""}${esc(f.name)}<small>${esc(f.where)}</small></span>
        ${meter(f.self_ms / max, 16, flagged.has(f.name) ? C.flag : C.dot)}
        <span class="m"><b>${fmtMs(f.self_ms)}</b> · ${f.count.toLocaleString()} call${f.count === 1 ? "" : "s"}</span></li>`).join("")}</ul>
      ${(r.findings || []).length ? `<p class="sub-h">Problems found</p><ul class="flist">${r.findings.map(f => `<li><span class="pip ${f.severity}" aria-hidden="true"></span><span><b>${esc(f.title)}</b> in ${esc(f.function)} · ${esc(f.metric)}</span></li>`).join("")}</ul>` : ""}
      <div class="actions">
        <a class="btn go" href="/report/${report}" target="_blank" rel="noopener">Open report with AI analysis</a>
        <button class="btn" id="prof-pdf">Download PDF</button>
        <button class="btn" id="${againId}">${againLabel}</button>
      </div>`;
}

function wireProfileResult(report, again) {
  $("prof-pdf").onclick = () => pdfButton($("prof-pdf"), report);
  const a = $("prof-again") || $("prof-new");
  if (a) a.onclick = again;
}

function renderProfile() {
  const t = state.prof, body = $("prof-body");
  const recs = $("prof-recs");
  if (!recs.dataset.ready) { recs.innerHTML = recGrid(PROFILE_RECS, "Function names and line numbers come from the program's debug symbols."); recs.dataset.ready = "1"; }
  const st = state.profHidden ? "idle" : (t.state || "idle");
  $("prof-step").textContent = BUSY.includes(st) ? "working" : st === "done" ? "finished" : "";
  if (st === "idle") {
    const missing = state.status && state.status.profiler === false;
    const last = state.profLast;
    if (last && last.result) {
      $("prof-run-h").textContent = "Last profile";
      body.innerHTML = profileResultHTML(last.result, last.report, `${esc(last.result.program)} · ${esc(fmtWhen(last.when * 1000))}`, "prof-new", "Run a new profile");
      wireProfileResult(last.report, startProfile);
      return;
    }
    $("prof-run-h").textContent = "Result";
    body.innerHTML = `<div class="run-empty">${progressDots(0, 24)}<p>${missing ? "The demo app has not been built on this PC yet. Run <code>part1-calltrace\\demo\\build.bat</code>, or profile your own program." :
      "No profile yet. Press <b>Run and profile</b>: the program runs with the library inside it, then this panel shows where the time and memory went and what to fix."}</p></div>`;
    return;
  }
  $("prof-run-h").textContent = "Result";
  if (BUSY.includes(st)) {
    const steps = t.steps || [];
    const at = st === "pdf" ? steps.length : (t.at || 0);
    const secs = Math.round(Date.now() / 1000 - (t.started || Date.now() / 1000));
    body.innerHTML = `<p class="run-title">Profiling ${esc(t.label)}</p>
      <p class="run-sub">${esc(st === "pdf" ? "Making the PDF" : t.step)} · ${secs} s</p>
      <ol class="steps">${steps.map((n, i) => `<li class="${i < at ? "done" : i === at ? "now" : ""}"><span class="pip" aria-hidden="true"></span>${esc(n)}</li>`).join("")}</ol>
      ${(t.log || []).length ? `<pre class="log">${t.log.slice(-12).map(esc).join("\n")}</pre>` : ""}
      ${st === "running" ? `<div class="actions"><button class="btn danger" id="prof-stop">Stop</button></div>` : ""}`;
    if ($("prof-stop")) $("prof-stop").onclick = () => api("/api/profile/stop", { method: "POST" }).then(() => { $("prof-stop").disabled = true; $("prof-stop").textContent = "Stopping…"; });
    return;
  }
  if (st === "done") {
    body.innerHTML = profileResultHTML(t.result || {}, t.report, `${esc((t.result || {}).program || t.label)} profiled`, "prof-again", "Profile again");
    wireProfileResult(t.report, () => { state.profHidden = true; renderProfile(); updateProfButton(); });
    return;
  }
  body.innerHTML = `<p class="run-title">The profile didn't finish</p><p class="err">${esc(t.step)}</p>
    ${(t.log || []).length ? `<pre class="log">${t.log.slice(-12).map(esc).join("\n")}</pre>` : ""}
    <div class="actions"><button class="btn" id="prof-again">Try again</button></div>`;
  $("prof-again").onclick = () => { state.profHidden = true; renderProfile(); updateProfButton(); };
}

function secBusy() { return BUSY.includes(state.sec.state); }

function updateSecButtons() {
  const ok = state.secSrc !== "folder" || $("sec-path").value.trim().length > 2;
  $("sec-scan").disabled = $("sec-fix").disabled = !ok || secBusy();
}

async function startSecurity(mode) {
  if (!state.connected) return needServer();
  const body = { mode, threshold: Number($("sec-limit").value), apply: $("sec-apply").checked,
    project: state.secSrc === "folder" ? $("sec-path").value.trim().replace(/^"|"$/g, "") : state.secDemo };
  try {
    state.sec = await api("/api/security", { method: "POST", body: JSON.stringify(body) });
    state.secHidden = false;
    renderSecurity();
    pollSecurity();
  } catch (e) {
    toast("Couldn't start the check", esc(e.message), "bad");
  }
}

let secTimer;
async function pollSecurity() {
  clearTimeout(secTimer);
  if (!state.connected) return;
  try { state.sec = await api("/api/security"); } catch (e) { }
  if (state.view === "security") renderSecurity();
  updateSecButtons();
  if (secBusy()) secTimer = setTimeout(pollSecurity, 1000);
  else if (state.sec.state === "done") loadReports();
}

function logLine(l) {
  const cls = /^\s*BLOCK|FAIL|warning|failed/.test(l) ? "b" : /PASS|passed|no known/.test(l) ? "ok" : /^Agent \d/.test(l) ? "a" : "";
  return `<span class="${cls}">${esc(l)}</span>`;
}

function cvss(v) { return v == null ? "–" : Number(v).toFixed(1); }

function renderSecurity() {
  const t = state.sec, body = $("sec-body");
  const st = state.secHidden ? "idle" : (t.state || "idle");
  $("sec-step").textContent = BUSY.includes(st) ? "working" : st === "done" ? "finished" : "";
  if (st === "idle") {
    $("sec-run-h").textContent = "How the check works";
    const limit = Number($("sec-limit").value);
    body.innerHTML = `<ol class="pipe">${AGENTS.map(([n, d, m], i) => `<li><span class="node">${i + 1}</span><div><b>${n}</b><span>${d}</span></div><em class="${m}">${m === "scan" ? "Scan" : "Scan and fix"}</em></li>`).join("")}</ol>
      <p class="sub-h">The gate: builds are blocked at CVSS ${limit.toFixed(1)} and above</p>
      ${cvssGate(limit)}
      <p class="hint rec-hint">Vulnerabilities with no published score also block, because an unknown risk shouldn't pass silently. <b>Scan</b> runs steps 1 and 2; <b>Scan and fix</b> runs all four.</p>`;
    return;
  }
  $("sec-run-h").textContent = "Result";
  if (BUSY.includes(st)) {
    const steps = t.steps || [];
    const at = st === "pdf" ? steps.length : (t.at || 0);
    const secs = Math.round(Date.now() / 1000 - (t.started || Date.now() / 1000));
    const log = (t.log || []).slice(-40);
    body.innerHTML = `<p class="run-title">${t.mode === "fix" ? "Scanning and fixing" : "Scanning"} ${esc(t.label)}</p>
      <p class="run-sub">${esc(st === "pdf" ? "Making the PDF" : t.step)}${t.lookups ? ` · ${t.lookups} NIST lookup${t.lookups === 1 ? "" : "s"}` : ""} · ${secs} s</p>
      <ol class="steps">${steps.map((n, i) => `<li class="${i < at ? "done" : i === at ? "now" : ""}"><span class="pip" aria-hidden="true"></span>${esc(n)}</li>`).join("")}</ol>
      <pre class="log" id="sec-log">${log.map(logLine).join("\n") || "Starting…"}</pre>
      <div class="actions"><button class="btn danger" id="sec-stop">Stop</button></div>`;
    const lg = $("sec-log"); lg.scrollTop = lg.scrollHeight;
    $("sec-stop").onclick = () => api("/api/security/stop", { method: "POST" }).then(() => { $("sec-stop").disabled = true; $("sec-stop").textContent = "Stopping…"; });
    return;
  }
  if (st === "done") {
    const r = t.result || {};
    let pip = "", head, sub;
    if (t.mode === "fix" && r.fix_ok && r.verified === false) {
      pip = r.fixed ? "fixed" : "found";
      head = r.fixed ? "Fix proposed: the re-scan passes the gate" : `Fix proposed: ${r.still_open} still at or above CVSS ${cvss(t.threshold)}`;
      sub = `${r.upgrades} package${r.upgrades === 1 ? "" : "s"} moved to the smallest safe version in ${r.manifest}. Not built or tested here, because that needs ${r.build_tools}: run your build and tests before merging. ${r.applied ? `The new ${r.manifest} was written into the project.` : "Nothing in the project was changed; the report shows the proposed changes."}`;
    } else if (t.mode === "fix" && r.fixed) {
      pip = "fixed";
      head = `Fixed: the gate now passes`;
      sub = `${r.upgrades} package${r.upgrades === 1 ? "" : "s"} upgraded${r.files && r.files.length ? `, ${r.files.join(", ")} repaired` : ""}, tests pass. ${r.applied ? "The changes were written into the project." : "Nothing in the project was changed; the report shows the proposed changes."}`;
    } else if (r.passed) {
      head = `Passes: nothing at or above CVSS ${cvss(t.threshold)}`;
      sub = r.total ? `${r.total} lower-severity issue${r.total === 1 ? "" : "s"} in the report.` : "No known vulnerabilities.";
    } else {
      pip = "found";
      head = `Build blocked: ${r.blocking} vulnerabilit${r.blocking === 1 ? "y" : "ies"} at or above CVSS ${cvss(t.threshold)}`;
      const noAi = (t.log || []).some(l => l.includes("AI unavailable"));
      sub = t.mode !== "fix" ? r.reason : noAi ? "The upgrades break the app's code, and the AI that repairs it isn't available. Check the AI connection in Settings, then try again." :
        "The fix agent could not make the tests pass. The report shows each attempt.";
    }
    const after = t.mode === "fix" ? `<div class="counter"><div class="k">Highest after</div><div class="v">${r.fix_ok ? (r.worst_after == null ? "0" : cvss(r.worst_after)) : "–"}</div></div>` :
      `<div class="counter"><div class="k">CVSS limit</div><div class="v">${cvss(t.threshold)}</div></div>`;
    body.innerHTML = `<p class="run-title">${esc(t.label)}</p>
      <div class="result"><span class="pip ${pip}" aria-hidden="true"></span><div><b>${esc(head)}</b><span>${esc(sub)}</span></div></div>
      <div class="counters">
        <div class="counter"><div class="k">Vulnerabilities</div><div class="v">${r.total ?? "–"}</div></div>
        <div class="counter"><div class="k">Blocking</div><div class="v">${r.blocking ?? "–"}</div></div>
        <div class="counter"><div class="k">Highest CVSS</div><div class="v">${cvss(r.worst)}</div></div>
        ${after}
      </div>
      <div class="actions">
        ${t.report ? `<a class="btn go" href="/report/${t.report}" target="_blank" rel="noopener">Open report</a><button class="btn" id="sec-pdf">Download PDF</button>` : ""}
        ${t.mode !== "fix" && !r.passed ? `<button class="btn" id="sec-tofix">Scan and fix</button>` : `<button class="btn" id="sec-again">Check again</button>`}
      </div>`;
    if (t.report) $("sec-pdf").onclick = () => pdfButton($("sec-pdf"), t.report);
    if ($("sec-tofix")) $("sec-tofix").onclick = () => startSecurity("fix");
    if ($("sec-again")) $("sec-again").onclick = () => { state.secHidden = true; renderSecurity(); updateSecButtons(); };
    return;
  }
  body.innerHTML = `<p class="run-title">The check didn't finish</p><p class="err">${esc(t.step)}</p>
    ${(t.log || []).length ? `<pre class="log">${t.log.slice(-12).map(logLine).join("\n")}</pre>` : ""}
    <div class="actions"><button class="btn" id="sec-again">Try again</button></div>`;
  $("sec-again").onclick = () => { state.secHidden = true; renderSecurity(); updateSecButtons(); };
}

async function pdfButton(btn, path) {
  const label = btn.textContent;
  btn.disabled = true;
  btn.textContent = "Making the PDF…";
  try { await download(`/download?path=${encodeURIComponent(path)}&as=pdf`, "diagnostiq-report.pdf"); }
  catch (e) { toast("Couldn't make the PDF", esc(e.message), "bad"); }
  btn.disabled = false;
  btn.textContent = label;
}

const SAMPLE_REPORTS = [
  { path: "", title: "curl.exe traced", label: "Part 1 · app trace", kind: "trace", when: new Date().toISOString(), found: false, verdict: "No significant problems found." },
  { path: "", title: "Calculator traced", label: "Part 1 · app trace", kind: "trace", when: new Date().toISOString(), found: true, verdict: "Registry probing: 23% of lookups missed." },
  { path: "", title: "This PC, 5 min", label: "Part 2 · system monitor", kind: "monitor", when: new Date(Date.now() - 86400000).toISOString(), found: true, verdict: "CPU spike during a test event." },
];

async function loadReports() {
  if (!state.connected) state.reports = SAMPLE_REPORTS;
  else { try { state.reports = await api("/api/reports"); } catch (e) { } }
  renderReports();
}

function reportRow(r, full) {
  const m = /^Part (\d) · (.+)$/.exec(r.label || "");
  const sub = m ? `<b class="pn p${m[1]}">Part ${m[1]}</b> · ${esc(m[2])} · ${esc(fmtWhen(r.when))}` : `${esc(fmtWhen(r.when))} · ${esc(r.label)}`;
  return `<li>
    <span class="pip ${r.found ? "found" : ""}" title="${r.found ? "something was flagged" : "nothing flagged"}"></span>
    <span><span class="t">${esc(r.title)}</span><span class="d">${sub}</span>${full && r.verdict ? `<span class="v">${esc(r.verdict)}</span>` : ""}</span>
    <span class="acts">
      <a href="/report/${r.path}" target="_blank" rel="noopener" data-open="${esc(r.path)}">Open</a>
      <a href="#" data-pdf="${esc(r.path)}">PDF</a>
      ${full ? `<a href="/download?path=${encodeURIComponent(r.path)}&as=html" data-html="${esc(r.path)}">Web page</a>` : ""}
    </span></li>`;
}

function renderReports() {
  const listOf = (kind, n, empty) => state.reports.filter(r => r.kind === kind).slice(0, n).map(r => reportRow(r, false)).join("") || `<li class="empty-row">${empty}</li>`;
  $("trace-recent").innerHTML = listOf("trace", 4, "No traces yet. Pick an app and press Start tracing.");
  $("sec-recent").innerHTML = listOf("security", 4, "No checks yet. Press Scan to check the demo app.");
  const profiles = state.reports.filter(r => r.kind === "profile").slice(0, 4);
  $("prof-recent").innerHTML = profiles.map(r => reportRow(r, false)).join("") || `<li class="empty-row">No profiles yet. Press Run and profile.</li>`;
  const system = state.reports.filter(r => r.kind === "monitor").slice(0, 5);
  $("recent").innerHTML = system.map(r => reportRow(r, false)).join("") || `<li class="empty-row">No system reports yet. Press Save PDF report to keep this session.</li>`;
  $("home-recent").innerHTML = state.reports.slice(0, 5).map(r => reportRow(r, false)).join("") || `<li class="empty-row">No reports yet. Pick a part above to make the first one.</li>`;
  const list = state.reports.filter(r => state.kind === "all" || r.kind === state.kind);
  $("all-reports").innerHTML = list.map(r => reportRow(r, true)).join("") ||
    `<li class="empty-row">${state.reports.length ? "No reports of this kind yet." : "No reports yet. Save one from the Live page, or trace an app."}</li>`;
}

async function onReportClick(e) {
  const a = e.target.closest("a[data-pdf], a[data-open], a[data-html]");
  if (!a) return;
  if (!state.connected) { e.preventDefault(); return needServer(); }
  if (a.dataset.pdf !== undefined) {
    e.preventDefault();
    a.classList.add("pending");
    a.textContent = "Making PDF…";
    try { await download(`/download?path=${encodeURIComponent(a.dataset.pdf)}&as=pdf`, "diagnostiq-report.pdf"); }
    catch (err) { toast("Couldn't make the PDF", esc(err.message), "bad"); }
    a.classList.remove("pending");
    a.textContent = "PDF";
  }
}

async function loadSettings() {
  if (!state.connected) {
    state.settings = { ai_mode: "builtin", api_base: "https://api.groq.com/openai/v1", api_key: "", api_model: "openai/gpt-oss-120b", ollama_model: "llama3.2", hide_username: true };
  } else {
    try { [state.settings, state.status] = await Promise.all([api("/api/settings"), api("/api/status")]); } catch (e) { }
  }
  const s = state.settings, f = $("ai-form");
  for (const r of f.querySelectorAll("input[name=ai_mode]")) r.checked = r.value === s.ai_mode;
  for (const k of ["api_base", "api_key", "api_model", "ollama_model"]) $(k).value = s[k] || "";
  $("api_key").placeholder = s.api_key ? "" : "paste your key";
  $("hide_username").checked = !!s.hide_username;
  syncAiFields();
  renderFacts();
}

function syncAiFields() {
  const mode = ($("ai-form").querySelector("input[name=ai_mode]:checked") || {}).value;
  $("own-fields").hidden = mode !== "own";
  $("ollama-fields").hidden = mode !== "ollama";
  $("ai-result").textContent = "";
  $("ai-result").className = "aside";
  if (state.status && !state.status.builtin_ai) $("builtin-note").textContent = "Not set up on this PC yet. Choose another option until it is.";
}

function formData() {
  const f = $("ai-form");
  return {
    ai_mode: (f.querySelector("input[name=ai_mode]:checked") || {}).value || "builtin",
    api_base: $("api_base").value.trim(), api_key: $("api_key").value.trim(),
    api_model: $("api_model").value.trim(), ollama_model: $("ollama_model").value.trim(),
  };
}

function renderFacts() {
  const s = state.status;
  if (!s) { $("facts").innerHTML = `<dt>Status</dt><dd>Not connected</dd>`; return; }
  const yes = (ok, a, b) => `<dd class="${ok ? "yes" : "no"}">${ok ? a : b}</dd>`;
  $("facts").innerHTML = `
    <dt>Computer</dt><dd>${esc(s.host)}</dd>
    <dt>Administrator</dt>${yes(s.admin, "Yes, app tracing works", "No, app tracing needs administrator")}
    <dt>App tracer</dt>${yes(s.tracer, "Ready", "Not built yet")}
    <dt>Function profiler</dt>${yes(s.profiler, "Demo app ready", "Demo app not built yet")}
    <dt>PDF reports</dt>${yes(!!s.pdf_engine, esc((s.pdf_engine || "").split("\\").pop() === "msedge.exe" ? "Microsoft Edge" : "Google Chrome"), "Needs Microsoft Edge or Chrome")}
    <dt>Built-in AI</dt>${yes(s.builtin_ai, s.builtin_source === "env" ? "Available, using this PC's .env" : "Available, through the DiagnostIQ relay", "Not set up")}
    ${Object.entries(s.folders).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join("")}`;
}

function show(view) {
  if (!["home", "live", "profile", "trace", "security", "reports", "settings"].includes(view)) view = "home";
  state.view = view;
  document.body.dataset.part = { profile: "1", trace: "1", live: "2", security: "3" }[view] || "0";
  document.querySelectorAll(".view").forEach(v => { v.hidden = v.dataset.view !== view; });
  document.querySelectorAll(".rail a").forEach(a => {
    if (a.dataset.nav === view) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
  if (view === "live") renderLive();
  if (view === "home") { renderHomeLive(); loadReports(); }
  if (view === "trace") { loadProcs(); pollTrace(); renderRun(); loadReports(); }
  if (view === "profile") {
    renderProfile(); updateProfButton(); pollProfile(); loadReports();
    if (state.connected) api("/api/profile/last").then(d => { state.profLast = d; if (state.view === "profile") renderProfile(); }).catch(() => { });
  }
  if (view === "security") { renderSecurity(); updateSecButtons(); pollSecurity(); loadReports(); }
  if (view === "reports") loadReports();
  if (view === "settings") loadSettings();
  window.scrollTo(0, 0);
}

function wire() {
  window.addEventListener("hashchange", () => show(location.hash.slice(1)));
  $("metric-seg").addEventListener("click", e => {
    const k = e.target.dataset.metric;
    if (!k) return;
    state.metric = k;
    document.querySelectorAll("#metric-seg button").forEach(b => b.setAttribute("aria-pressed", b.dataset.metric === k));
    renderField(); renderTiles();
  });
  $("tiles").addEventListener("click", e => {
    const t = e.target.closest(".tile");
    if (t) { state.metric = t.dataset.metric; document.querySelectorAll("#metric-seg button").forEach(b => b.setAttribute("aria-pressed", b.dataset.metric === state.metric)); renderField(); renderTiles(); }
  });
  $("pause").addEventListener("click", () => {
    state.paused = !state.paused;
    $("pause").textContent = state.paused ? "Resume" : "Pause";
    $("pause").setAttribute("aria-pressed", state.paused);
    if (!state.paused) renderLive(); else renderField();
  });
  $("save").addEventListener("click", saveReport);

  $("q").addEventListener("input", renderProcs);
  $("show-bg").addEventListener("change", e => { state.showBg = e.target.checked; renderProcs(); });
  $("procs").addEventListener("change", e => { state.sel = e.target.value; updateStart(); });
  $("src-seg").addEventListener("click", e => {
    const s = e.target.dataset.src;
    if (!s) return;
    state.src = s;
    document.querySelectorAll("#src-seg button").forEach(b => b.setAttribute("aria-pressed", b.dataset.src === s));
    $("src-running").hidden = s !== "running";
    $("src-launch").hidden = s !== "launch";
    updateStart();
  });
  $("launch-path").addEventListener("input", updateStart);
  $("start").addEventListener("click", () => {
    const seconds = Number($("dur").value);
    if (state.src === "launch") {
      const path = $("launch-path").value.trim().replace(/^"|"$/g, "");
      startTrace({ launch: path, args: $("launch-args").value.trim(), seconds });
    } else {
      const p = state.procs.find(x => x.name === state.sel);
      startTrace({ name: state.sel, title: p ? p.title : state.sel, seconds });
    }
  });

  $("motion_on").checked = motion.on;
  $("motion_on").addEventListener("change", e => {
    motion.on = e.target.checked;
    try { localStorage.setItem("diq-motion", motion.on ? "on" : "off"); } catch (err) { }
  });

  $("prof-src").addEventListener("click", e => {
    const s = e.target.dataset.src;
    if (!s) return;
    state.profSrc = s;
    document.querySelectorAll("#prof-src button").forEach(b => b.setAttribute("aria-pressed", b.dataset.src === s));
    $("prof-own").hidden = s !== "own";
    $("prof-demo-note").hidden = s !== "demo";
    updateProfButton();
  });
  $("prof-path").addEventListener("input", updateProfButton);
  $("prof-start").addEventListener("click", startProfile);
  $("prof-all").addEventListener("click", () => { state.kind = "profile"; document.querySelectorAll("#report-seg button").forEach(b => b.setAttribute("aria-pressed", b.dataset.kind === "profile")); });
  $("prof-recent").addEventListener("click", onReportClick);
  $("trace-recent").addEventListener("click", onReportClick);
  $("sec-recent").addEventListener("click", onReportClick);
  const filterTo = kind => () => { state.kind = kind; document.querySelectorAll("#report-seg button").forEach(b => b.setAttribute("aria-pressed", b.dataset.kind === kind)); };
  $("trace-all").addEventListener("click", filterTo("trace"));
  $("sec-all").addEventListener("click", filterTo("security"));
  $("sec-limit").addEventListener("change", () => { if (!secBusy() && (state.secHidden || state.sec.state === "idle" || !state.sec.state)) renderSecurity(); });

  $("sec-src").addEventListener("click", e => {
    const s = e.target.dataset.src;
    if (!s) return;
    state.secSrc = s;
    document.querySelectorAll("#sec-src button").forEach(b => b.setAttribute("aria-pressed", b.dataset.src === s));
    $("sec-folder").hidden = s !== "folder";
    $("sec-demo").hidden = s !== "demo";
    updateSecButtons();
  });
  $("sec-demo-lang").addEventListener("click", e => {
    const d = e.target.dataset.demo;
    if (!d) return;
    state.secDemo = d;
    document.querySelectorAll("#sec-demo-lang button").forEach(b => b.setAttribute("aria-pressed", b.dataset.demo === d));
    $("sec-demo-note").textContent = DEMO_NOTES[d];
  });
  $("sec-path").addEventListener("input", updateSecButtons);
  $("sec-scan").addEventListener("click", () => startSecurity("scan"));
  $("sec-fix").addEventListener("click", () => startSecurity("fix"));

  $("report-seg").addEventListener("click", e => {
    const k = e.target.dataset.kind;
    if (!k) return;
    state.kind = k;
    document.querySelectorAll("#report-seg button").forEach(b => b.setAttribute("aria-pressed", b.dataset.kind === k));
    renderReports();
  });
  $("recent").addEventListener("click", onReportClick);
  $("home-recent").addEventListener("click", onReportClick);
  $("live-all").addEventListener("click", () => { state.kind = "monitor"; document.querySelectorAll("#report-seg button").forEach(b => b.setAttribute("aria-pressed", b.dataset.kind === "monitor")); });
  $("all-reports").addEventListener("click", onReportClick);

  $("ai-form").addEventListener("change", e => { if (e.target.name === "ai_mode") syncAiFields(); });
  $("ai-form").addEventListener("submit", async e => {
    e.preventDefault();
    if (!state.connected) return needServer();
    try {
      state.settings = await api("/api/settings", { method: "POST", body: JSON.stringify(formData()) });
      $("ai-result").textContent = "Saved.";
      $("ai-result").className = "aside ok";
      $("api_key").value = state.settings.api_key || "";
    } catch (err) { $("ai-result").textContent = err.message; $("ai-result").className = "aside bad"; }
  });
  $("ai-test").addEventListener("click", async () => {
    if (!state.connected) return needServer();
    $("ai-result").textContent = "Testing…";
    $("ai-result").className = "aside";
    $("ai-test").disabled = true;
    try {
      const r = await api("/api/ai-test", { method: "POST", body: JSON.stringify(formData()) });
      $("ai-result").textContent = r.message;
      $("ai-result").className = `aside ${r.ok ? "ok" : "bad"}`;
    } catch (err) { $("ai-result").textContent = err.message; $("ai-result").className = "aside bad"; }
    $("ai-test").disabled = false;
  });
  $("hide_username").addEventListener("change", async e => {
    if (!state.connected) return needServer();
    await api("/api/settings", { method: "POST", body: JSON.stringify({ hide_username: e.target.checked }) });
    toast("Saved", e.target.checked ? " New reports hide your user name." : " New reports show full paths.", "ok");
  });

  const tip = $("tip");
  document.addEventListener("mousemove", e => {
    const el = e.target.closest("[data-tip]");
    if (!el) { tip.style.opacity = 0; return; }
    tip.innerHTML = el.getAttribute("data-tip");
    const w = tip.offsetWidth;
    tip.style.left = Math.min(e.clientX + 14, window.innerWidth - w - 8) + "px";
    tip.style.top = (e.clientY - 40) + "px";
    tip.style.opacity = 1;
  });
  let rz;
  window.addEventListener("resize", () => { clearTimeout(rz); rz = setTimeout(() => { if (state.view === "live") renderField(); if (state.view === "trace") renderRun(); }, 120); });
}

async function boot() {
  wire();
  try {
    state.status = await api("/api/status");
    state.connected = true;
  } catch (e) {
    state.connected = false;
    $("offline").hidden = false;
    for (let i = 0; i < KEEP - 5; i++) pushRow(sample(state.tick++));
    state.noticed = state.noticed.slice(0, 3);
  }
  if (state.connected) {
    try { state.trace = await api("/api/trace"); } catch (e) { }
    if (traceBusy()) pollTrace();
    try { state.sec = await api("/api/security"); } catch (e) { }
    if (secBusy()) pollSecurity();
    try { state.prof = await api("/api/profile"); } catch (e) { }
    if (profBusy()) pollProfile();
  }
  playIntro();
  show(location.hash.slice(1) || "home");
  requestAnimationFrame(fieldLoop);
  loadReports();
  loadProcs();
  await pollLive();
  setInterval(pollLive, reduce ? 2000 : 1000);
}

boot();
