// The repX workspace. All analysis happens in Rust behind one `call`; this
// file only shows results. Text from the binary is always set as text, never
// as markup.
import { Graph } from "./graph.js";
import { Band } from "./map.js";
import { Debugger, shade } from "./debug.js";
import { fluid } from "./fluid.js";
import { enter, flowTabs, icon, menu, move, openDialog, peek, pointerLight, Runner, stagger, tips, toast } from "./liquid.js";
import { keys, markingMenu, menuBar } from "./menubar.js";
import { play, setSound, setTyping, soundButton, soundOn, startSound, typingClicks } from "./sound.js";
import { setEffects, setMotion, setTheme, startThemes } from "./theme.js";
import { DEFAULT, THEMES } from "./themes.js";
import { dialog, Work } from "./work.js";
import { Dock } from "./dock.js";
import { AREAS, COMMANDS as CATALOG, FEATURES, KEYMAPS, TARGETS, TOOLBARS } from "./catalog.js";
import { Prefs } from "./prefs.js";
import { ProjectHome } from "./project.js";
import { Structure } from "./structure.js"; // formats

const $ = (id) => document.getElementById(id);
const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null)); return e; };
const clean = (s) => s.replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "·");

// ---- backend: `repx gui` on this machine, or WebAssembly in this page ----

const token = location.hash.slice(1);
class Server {
  server = true;
  headers = { "X-Repx-Token": token };
  async call(request) {
    const r = await fetch("api/workbench", { method: "POST", headers: { ...this.headers, "Content-Type": "application/json" }, body: JSON.stringify(request) });
    return r.json();
  }
  async open(file) {
    const r = await fetch("api/open?name=" + encodeURIComponent(file.name), { method: "POST", headers: { ...this.headers, "Content-Type": "application/octet-stream" }, body: file });
    return r.json();
  }
  async exported() { return (await fetch("api/export", { headers: this.headers })).blob(); }
  async settings() { return (await fetch("api/gui", { headers: this.headers })).json(); }
  async projects() { return (await fetch("api/projects", { headers: this.headers })).json(); }
  async project(request) {
    const r = await fetch("api/project", { method: "POST", headers: { ...this.headers, "Content-Type": "application/json" }, body: JSON.stringify(request) });
    return r.json();
  }
  keep(settings) { return fetch("api/settings", { method: "POST", headers: { ...this.headers, "Content-Type": "application/json" }, body: JSON.stringify(settings) }); }
  async quit() { return (await fetch("api/quit", { method: "POST", headers: { ...this.headers, "Content-Type": "application/json" }, body: "{}" })).json(); }
}
class InPage {
  constructor(wasm) { this.wasm = wasm; }
  async call(request) {
    if (!this.w) return { error: "no file is open" };
    const reply = JSON.parse(this.w.call(JSON.stringify(request)));
    if (reply.edited) try { localStorage.setItem("repx:" + this.hash, this.w.project()); } catch { /* storage is off */ }
    return reply;
  }
  async open(file) {
    let w;
    try { w = new this.wasm.Workbench(file.name, new Uint8Array(await file.arrayBuffer())); } catch (e) { return { error: String(e.message || e) }; }
    this.w?.free();
    this.w = w;
    this.hash = JSON.parse(w.call('{"do":"info"}')).hash;
    try { const saved = localStorage.getItem("repx:" + this.hash); if (saved) w.attach(saved); } catch { /* storage is off */ }
    return this.call({ do: "info" });
  }
  async exported() { return new Blob([this.w.exported()]); }
  settings() { try { return JSON.parse(localStorage.getItem("repx-look")) || {}; } catch { return {}; } }
  keep(settings) { try { localStorage.setItem("repx-look", JSON.stringify(settings)); } catch { /* storage is off */ } }
}
async function connect() {
  try { if ((await fetch("api/gui", { headers: { "X-Repx-Token": token } })).ok) return new Server(); } catch { /* not served by repx */ }
  const wasm = await import("./pkg/repx_wasm.js");
  await wasm.default();
  return new InPage(wasm);
}

// ---- a list that only renders what is visible ----

class VList {
  constructor(root, render, pick) {
    [this.root, this.render, this.rows, this.sel, this.at_] = [root, render, [], -1, -1];
    this.inner = el("div");
    this.body = el("div", "rows");
    root.append(this.inner);
    this.marks = { sel: new Runner(this.inner, "sel"), pc: new Runner(this.inner, "pc") };
    this.inner.append(this.body);
    root.addEventListener("scroll", () => this.paint(), { passive: true });
    new ResizeObserver(() => this.paint()).observe(root);
    root.addEventListener("click", (e) => { const i = this.at(e); if (i >= 0) pick(i, e.target.closest(".more") ? "more" : e.target.closest(".link") ? "link" : e.target.closest(".g") ? "gutter" : "click", e.target.closest(".link"), e); });
    root.addEventListener("dblclick", (e) => { const i = this.at(e); if (i >= 0) pick(i, "follow"); });
    root.addEventListener("keydown", (e) => {
      const page = Math.max(1, Math.floor(root.clientHeight / 20) - 2);
      const to = { ArrowDown: this.sel + 1, ArrowUp: this.sel - 1, PageDown: this.sel + page, PageUp: this.sel - page, Home: 0, End: this.rows.length - 1 }[e.key];
      if (to !== undefined && !e.metaKey && !e.ctrlKey) { e.preventDefault(); pick(Math.max(0, Math.min(this.rows.length - 1, to)), "key"); }
      else if (e.key === "Enter" && this.sel >= 0) { e.preventDefault(); pick(this.sel, "follow"); }
    });
  }
  at(e) { const r = e.target.closest(".row"); return r ? Number(r.dataset.i) : -1; }
  set(rows) { this.rows = rows; this.sel = -1; this.twin = -1; this.marks.sel.to(null); this.marks.pc.to(null); this.inner.style.height = rows.length * 20 + "px"; this.root.scrollTop = 0; this.paint(); }
  select(i, show = true) {
    this.sel = i;
    if (show && i >= 0) {
      const y = i * 20, h = this.root.clientHeight;
      if (y < this.root.scrollTop || y + 20 > this.root.scrollTop + h) this.root.scrollTop = Math.max(0, y - h / 3);
    }
    this.paint();
  }
  paint() {
    const from = Math.max(0, Math.floor(this.root.scrollTop / 20) - 4), to = Math.min(this.rows.length, from + Math.ceil(this.root.clientHeight / 20) + 8);
    const out = [];
    for (let i = from; i < to; i++) {
      const r = this.render(this.rows[i], i);
      r.classList.add("row");
      if (i === this.sel) { r.classList.add("sel"); r.setAttribute("aria-selected", "true"); }
      if (i === this.twin) r.classList.add("twin");
      if (i === this.at_) r.classList.add("pc");
      r.setAttribute("role", "option");
      r.dataset.i = i;
      r.style.top = i * 20 + "px";
      out.push(r);
    }
    this.body.replaceChildren(...out);
    this.marks.sel.to(this.sel >= 0 && this.sel !== this.at_ ? this.sel * 20 : null);
    this.marks.pc.to(this.at_ >= 0 ? this.at_ * 20 : null);
  }
  /** Mark row `i` as where the program is. */
  here(i) { this.at_ = i; this.paint(); }
}

// ---- state ----

/** What the page keeps between visits: theme choices, and `ui` for layouts. */
let kept = {}, keeping = 0, quitting = false;
function ui(patch) {
  if (quitting) return;
  kept = { ...kept, ui: { ...(kept.ui || {}), ...patch } };
  clearTimeout(keeping);
  keeping = setTimeout(() => Promise.resolve(api?.keep(kept)).catch(() => {}), 300);
}
/** Opened by `repx app`: its window owns Escape and full screen. */
const DESKTOP = new URLSearchParams(location.search).has("desktop"), SHELL = window.webkit?.messageHandlers?.repx;
let shellFull = false;
let api, info = null, fn = null, sel = null, pc = null, outside = null, view = "read", which = "functions", trail = [], ahead = [], hexAt = null, selVar = null;
const status = (s) => { $("status").textContent = s; };
async function ask(request, quietly) {
  const r = await api.call(request);
  if (r.error) { if (!quietly) { status(r.error); toast(r.error, { icon: "warn", kind: "bad" }); } throw new Error(r.error); }
  return r;
}
const quiet = (p) => p.catch(() => {});
const big = (a) => BigInt(a);

// ---- left: lists ----

const PICS = { strings: "string", imports: "import", exports: "external", sections: "sections", symbols: "note", bookmarks: "bookmark", comments: "comment", project: "file", data: "data" };
const KIND_PICS = { function: "function", import: "import", data: "data", code: "code" };
const list = new VList($("list"), (r) => {
  const label = which === "strings" ? JSON.stringify(r.name) : r.name;
  const pic = r.thunk ? "import" : which === "names" ? KIND_PICS[r.kind] || "tag" : PICS[which] || "function";
  const side = r.refs ? "×" + r.refs : r.size != null ? r.size.toLocaleString() : r.where ? r.where : r.type ? r.type : r.kind ? r.kind : r.active ? "open" : "";
  const more = el("button", "more", icon("more"));
  more.type = "button"; more.tabIndex = -1; more.title = "What to do with it [right-click]";
  const e = el("div", r.active ? "on" : "", icon(pic, which === "strings" ? "s" : which === "imports" || r.thunk ? "i" : r.named === false ? "u" : "c"), el("span", "a", which === "project" ? "" : r.addr.slice(2)), el("span", "n" + (which === "strings" ? " str" : r.named === false ? " dim" : ""), clean(label)), el("span", "dim", clean(side)), more);
  e.title = clean(r.name) + (r.where ? ` · ${r.where}` : "") + (r.perms ? ` · ${r.perms} · ${r.kind}` : "") + (r.value ? ` = ${r.value}` : "");
  return e;
}, (i, how, _link, e) => {
  list.select(i);
  if (how === "key") return;
  const r = list.rows[i];
  if (how === "more") return quiet(itemMenu(e.target.closest(".more").getBoundingClientRect(), r));
  if (r.project) quiet(work.switchTo(r.addr).catch((e) => toast(e.message, { icon: "warn", kind: "bad" })));
  else quiet(openItem(r, how));
});

let asked = 0, fresh = false;
async function fill() {
  const mine = ++asked;
  if (which === "project") {
    const q = $("filter").value.toLowerCase(), rows = work.projectRows().filter((r) => r.name.toLowerCase().includes(q));
    list.set(rows);
    $("count").textContent = rows.length.toLocaleString();
    return;
  }
  const r = await ask({ do: "list", what: which, filter: $("filter").value });
  if (mine !== asked) return; // a newer filter won
  list.set(r.rows);
  if (fresh) { stagger(list.body.children, 14, { x: -18, y: 0 }); fresh = false; }
  $("count").textContent = r.total.toLocaleString();
  mark();
}
const mark = () => { if (which === "functions" && fn) list.select(list.rows.findIndex((r) => r.addr === fn.addr)); };

// ---- center: code ----

const spans = (parts) => parts.map(([t, cls, go]) => { const s = el("span", cls || "", t); if (go) { s.classList.add("link"); s.dataset.go = go; } return s; });

/** The instruction as [text, class, target] pieces, after its address. */
function pieces(i) {
  const out = [[i.m.padEnd(8) + " ", "m " + (i.f || "next")]];
  const inside = i.t && fn && fn.labels.has(i.t);
  if (i.t && (i.f === "jump" || i.f === "branch") && inside) out.push([i.o.replace(i.t, "loc_" + i.t.slice(2)), "label", i.t]);
  else if (i.f === "call" && i.c) out.push([clean(i.c), "call", i.t]);
  else out.push([i.o, "", i.t && !i.c ? i.t : null]);
  if (i.c && i.f !== "call") out.push(["  ; ", "dim"], [clean(i.c), i.c.startsWith('"') ? "str" : "label", i.t]);
  if (i.n) out.push(["  ; " + clean(i.n), "note"]);
  return out;
}

/** Draw jumps down the margin: where each starts, runs and lands. Loops, plain
    jumps and conditions differ in colour. Short jumps sit nearest the code. */
const LANES = 6;
function lanes(rows) {
  const line = new Map(rows.map((r, i) => [r.a, i]));
  const jumps = rows.flatMap((r, i) => ((r.f === "jump" || r.f === "branch") && line.has(r.t) ? [{ from: i, to: line.get(r.t), kind: line.get(r.t) <= i ? "l" : r.f === "jump" ? "j" : "c" }] : []));
  // Blocks begin with a label row; land on the instruction after it.
  const used = Array.from({ length: LANES }, () => []), cell = rows.map(() => Array(LANES + 1).fill(null));
  const span = (j) => [Math.min(j.from, j.to), Math.max(j.from, j.to)];
  jumps.sort((a, b) => Math.abs(a.from - a.to) - Math.abs(b.from - b.to));
  for (const j of jumps) {
    const [lo, hi] = span(j), lane = used.findIndex((u) => u.every(([l, h]) => hi < l || lo > h));
    if (lane < 0) continue; // too many at once; the operand still names the target
    used[lane].push([lo, hi]);
    const x = LANES - 1 - lane;
    for (let r = lo; r <= hi; r++) if (!cell[r][x]) cell[r][x] = ["v", j];
    for (const r of [lo, hi]) {
      for (let k = x + 1; k < LANES; k++) cell[r][k] = cell[r][k] && cell[r][k][0] === "v" ? ["x", cell[r][k][1]] : cell[r][k] || ["h", j];
      cell[r][LANES] = [r === j.to ? "to" : "h", j];
    }
    cell[lo][x] = ["top", j]; cell[hi][x] = ["end", j];
  }
  return cell;
}

const listing = new VList($("listing"), (r, i) => {
  const at = listing.sel, drawn = (listing.lanes?.[i] || []).map((c) => el("span", c ? `lane ${c[0]} ${c[1].kind}${c[1].from === at || c[1].to === at ? " lit" : ""}` : "lane"));
  if (r.label) return el("div", "label", el("span", "g"), " ".repeat(10), ...drawn, " " + r.label);
  const margin = el("span", "g" + (dbg.stops.has(r.a) ? " on" : ""));
  margin.title = "Breakpoint (F2)";
  const e = el("div", "", margin, el("span", "a", r.a.slice(2).padStart(9) + " "));
  e.append(...drawn, " ", ...spans(pieces(r)));
  if (r.a === pc) { const h = dbg.hint(r.o); if (h) e.append(el("span", "hint", clean(h))); }
  const mark = fn?.marks?.[r.a];
  if (mark) { e.classList.add("marked"); e.append(el("span", "mark", icon("bookmark"), clean(mark))); }
  return e;
}, (i, how, link) => {
  const r = listing.rows[i];
  if (how === "gutter") return quiet(dbg.toggle(r.a));
  choose(r.a, "listing");
  if (how === "link") quiet(go(link.dataset.go)); else if (how === "follow" && r.t) quiet(go(r.t));
});

const WORDS = new Set("if else while do return switch case break continue goto void noreturn char i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 v128".split(" "));
function paintC(line, names = fn?.names || {}) {
  const out = [["  ".repeat(line.i), ""]];
  for (const [t] of line.t.matchAll(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\/.*|[A-Za-z_][\w:.$]*|\d\w*|\s+|./gu)) {
    const c = t[0];
    if (c === '"' || c === "'") out.push([clean(t), "str"]);
    else if (t.startsWith("//")) out.push([clean(t), "dim"]);
    else if (c >= "0" && c <= "9") out.push([t, "num"]);
    else if (WORDS.has(t)) out.push([t, "kw"]);
    else if (Object.hasOwn(names, t)) out.push([t, "call", names[t]]);
    else if (fn?.vars?.some((v) => v.name === t)) out.push([t, "var" + (t === selVar ? " hot" : "")]);
    else out.push([clean(t), ""]);
  }
  return out;
}
$("pseudo").addEventListener("click", (e) => {
  const v = e.target.closest(".var");
  selVar = v ? v.textContent : null;
  pseudo.paint();
});
const varAt = () => fn?.vars?.find((v) => v.name === selVar);
const pseudo = new VList($("pseudo"), (r) => el("div", r.note ? "note" : "", ...(r.note ? [r.note] : spans(paintC(r)))),
  (i, how, link) => {
    const r = pseudo.rows[i];
    pseudo.select(i);
    if (r.a) choose(r.a, "pseudo");
    if (how === "link") quiet(go(link.dataset.go)); else if (how === "follow" && r.g) quiet(go(r.g));
  });

const graph = new Graph($("graph"), (a, follow) => {
  choose(a, "graph");
  const i = follow && listing.rows.find((r) => r.a === a);
  if (i && i.t) quiet(go(i.t));
});

/** Typed data in the bytes shown: where each item starts and ends. */
let hexItems = [];
const typedAt = (a) => hexItems.find((t) => a >= t.from && a < t.to);
const hex = new VList($("hex"), (r) => {
  const base = BigInt("0x" + r.a), picked = sel ? BigInt(sel) : -1n;
  const byte = (x, k, text) => {
    const a = base + BigInt(k), t = typedAt(a);
    const e = el("span", shade(x) + (t ? " typed" + (a === t.from ? " first" : "") + (a === t.to - 1n ? " last" : "") : "") + (a === picked ? " picked" : ""), text);
    e.dataset.k = k;
    if (t) e.title = t.decl;
    return e;
  };
  return el("div", "", el("span", "a", r.a.padStart(9) + "  "), ...r.b.map((x, k) => [byte(x, k, x), k === 7 ? "  " : " "]).flat(), "   ".repeat(16 - r.b.length) + " ", ...r.b.map((x, k) => { const c = parseInt(x, 16); return byte(x, k, c >= 32 && c < 127 ? String.fromCharCode(c) : "."); }));
}, (i, _how, _link, e) => {
  // A byte picks its own address; the row's start otherwise.
  const k = Number(e?.target?.closest?.("[data-k]")?.dataset.k || 0);
  sel = "0x" + (BigInt("0x" + hex.rows[i].a) + BigInt(k)).toString(16);
  hex.select(i);
  details();
});

async function showHex(addr) {
  const r = await ask({ do: "hex", addr, len: 65536 });
  const base = big(r.addr), rows = [];
  for (let i = 0; i < r.bytes.length; i += 32) {
    rows.push({ a: (base + BigInt(i / 2)).toString(16), b: r.bytes.slice(i, i + 32).match(/../g) });
  }
  hexAt = addr;
  hexItems = (r.items || []).map((t) => ({ from: BigInt(t.addr), to: BigInt(t.addr) + BigInt(t.size), decl: t.decl }));
  hex.set(rows);
  hex.select(0);
  if (view === "hex") { $("name").textContent = r.region; $("facts").textContent = `${r.start} to ${r.end}${r.writable ? ", writable" : ""}`; }
}

/** The pseudo-C line an instruction belongs to. A statement carries the address
    of the instruction that completes it, so look ahead within the block first. */
function lineFor(addr) {
  const block = fn?.blocks.find((b) => b.insns.some((i) => i.a === addr)), at = big(addr), end = block ? big(block.insns.at(-1).a) : at;
  let next = -1, last = -1;
  pseudo.rows.forEach((r, k) => {
    if (!r.a) return;
    const a = big(r.a);
    if (a >= at && a <= end && (next < 0 || a < big(pseudo.rows[next].a))) next = k;
    if (a <= at && (last < 0 || a > big(pseudo.rows[last].a))) last = k;
  });
  return next >= 0 ? next : last;
}

/** Select an address and keep the views in step. */
function choose(addr, from) {
  sel = addr;
  const i = listing.rows.findIndex((r) => r.a === addr);
  if (from !== "listing" || listing.sel !== i) listing.select(i, from !== "listing"); else listing.select(i, true);
  const best = lineFor(addr);
  pseudo.twin = best;
  if (from !== "pseudo") { pseudo.sel = -1; if (best >= 0) { const s = pseudo.root, y = best * 20; if (y < s.scrollTop || y + 20 > s.scrollTop + s.clientHeight) s.scrollTop = Math.max(0, y - s.clientHeight / 3); } }
  pseudo.paint();
  if (from !== "graph") graph.reveal(addr); else { graph.sel = addr; graph.draw(); }
  band.mark("here", addr);
  where(addr);
  quiet(details());
}

async function load(addr, at) {
  fn = await ask({ do: "function", addr });
  fn.labels = new Set(fn.blocks.map((b) => b.a));
  const targets = new Set(fn.blocks.flatMap((b) => b.succ.filter(([, k]) => k === "true" || k === "jump").map(([t]) => t)));
  outside = null;
  listing.lanes = null;
  listing.set(fn.blocks.flatMap((b) => [...(targets.has(b.a) ? [{ label: "loc_" + b.a.slice(2) + ":", a: null }] : []), ...b.insns]));
  listing.lanes = lanes(listing.rows);
  listing.at_ = listing.rows.findIndex((r) => r.a && r.a === pc);
  pseudo.set([...fn.notes.map((n) => ({ note: "// note: " + n, i: 0, t: "" })), ...fn.pseudo]);
  pseudo.at_ = listing.at_ >= 0 ? lineFor(pc) : -1;
  graph.set(fn.blocks, (b) => [Object.assign([["loc_" + b.a.slice(2) + ":", "label"]], {}), ...b.insns.map((i) => Object.assign([[i.a.slice(2) + "  ", "a"], ...pieces(i)], { addr: i.a }))]);
  heading();
  about();
  mark();
  dbg.describe();
  if (dock.visible("calls")) quiet(work.showCalls());
  choose(listing.rows.some((r) => r.a === at) ? at : fn.addr, "load");
}
function heading() {
  $("name").textContent = fn.name;
  const n = fn.blocks.reduce((s, b) => s + b.insns.length, 0);
  $("facts").textContent = `${fn.addr} · ${n.toLocaleString()} instructions · ${fn.blocks.length} blocks · complexity ${fn.complexity} · ${fn.refs} reference${fn.refs === 1 ? "" : "s"}`;
}

/**
 * Go to an address or name. `how` says where: code opens in the listing, or in
 * "pseudo" or "graph"; data and imports open as "bytes", or at their first
 * "uses", or only "refs" (list who uses them and stay put). Links and Go to
 * show data's bytes; a list item does what the analyst chose.
 */
async function go(q, how) {
  const w = await ask({ do: "locate", q });
  if (w.kind !== "code" && !how) how = w.kind === "import" ? "refs" : "bytes";
  if (how === "refs") { sel = w.addr; await references(w.addr); dock.show("details"); return; }
  if (w.kind !== "code" && how === "uses") {
    const r = await references(w.addr);
    const first = r.rows.find((x) => x.kind !== "data") || r.rows[0];
    if (!first) { toast(`Nothing refers to ${w.name}`, { icon: "xref" }); return; }
    status(`${w.name} is used ${r.rows.length} time${r.rows.length === 1 ? "" : "s"}; this is the first`);
    return go(first.from, "listing");
  }
  if (fn) trail.push({ f: fn.addr, at: sel, view });
  ahead = [];
  if (w.kind !== "code" || how === "bytes") { dock.show("hex"); await showHex(w.addr); sel = w.addr; details(); await references(w.addr); return; }
  const panel = { pseudo: "pseudo", graph: "graph" }[how] || "listing";
  if (how || (dock.visible("hex") && !dock.visible("listing"))) dock.show(panel);
  await load(w.addr, w.addr);
  await references(fn.addr);
  status("");
}
async function back() {
  const t = trail.pop();
  if (!t) return status("No earlier location");
  if (fn) ahead.push({ f: fn.addr, at: sel, view });
  if (t.view !== view) setView(t.view);
  await load(t.f, t.at);
}
async function forward() {
  const t = ahead.pop();
  if (!t) return status("No later location");
  if (fn) trail.push({ f: fn.addr, at: sel, view });
  if (t.view !== view) setView(t.view);
  await load(t.f, t.at);
}
// Each view is a desktop of docked panels the analyst can rearrange; switching
// views swaps desktops, and each is kept as it was left.
const DESKTOPS = {
  read: { root: { s: "row", w: [0.19, 0.31, 0.28, 0.22], k: [{ t: ["lists"], a: "lists" }, { t: ["listing", "graph", "hex"], a: "listing" }, { t: ["pseudo"], a: "pseudo" }, { t: ["details", "types", "calls", "results", "findings"], a: "details" }] }, floats: [] },
  graph: { root: { s: "row", w: [0.18, 0.56, 0.26], k: [{ t: ["lists"], a: "lists" }, { t: ["graph", "listing"], a: "graph" }, { s: "col", w: [0.6, 0.4], k: [{ t: ["pseudo"], a: "pseudo" }, { t: ["details", "calls", "types"], a: "details" }] }] }, floats: [] },
  hex: { root: { s: "row", w: [0.2, 0.55, 0.25], k: [{ t: ["lists"], a: "lists" }, { t: ["hex", "listing"], a: "hex" }, { t: ["details", "types", "results"], a: "details" }] }, floats: [] },
  debug: { root: { s: "row", w: [0.74, 0.26], k: [{ s: "col", w: [0.66, 0.34], k: [{ s: "row", w: [0.55, 0.45], k: [{ t: ["listing", "graph"], a: "listing" }, { t: ["pseudo"], a: "pseudo" }] }, { s: "row", w: [0.45, 0.3, 0.25], k: [{ t: ["memory"], a: "memory" }, { t: ["stack"], a: "stack" }, { t: ["output", "lists"], a: "output" }] }] }, { s: "col", w: [0.5, 0.5], k: [{ t: ["registers", "debugger"], a: "debugger" }, { t: ["callstack", "details"], a: "callstack" }] }] }, floats: [] },
};
let desks = {};
const saveDesks = () => { desks[view] = dock.layout(); ui({ desks, view }); };
function setView(v) {
  const from = view;
  if (dock.ready) desks[from] = dock.layout();
  view = v;
  for (const b of $("views").querySelectorAll("button")) b.setAttribute("aria-pressed", String(b.dataset.view === v));
  document.body.dataset.view = v;
  $("run").hidden = !dbg.active;
  if (v !== from || !dock.ready) { dock.ready = true; dock.load(desks[v] || DESKTOPS[v]); enter($("dockhost"), { x: ["read", "graph", "hex", "debug"].indexOf(v) > ["read", "graph", "hex", "debug"].indexOf(from) ? 30 : -30, y: 0 }); }
  if (v === "debug") dbg.describe();
  if (fn && v !== "hex") heading();
  ui({ desks, view });
}
/** Reset this view's desktop to how repX lays it out. */
function resetLayout() { delete desks[view]; dock.load(DESKTOPS[view]); saveDesks(); }

// ---- right: details ----

/** A heading whose name keeps its case: labels may be shown in capitals. */
const title = (pic, text, name) => el("h2", "rx-label", icon(pic), text, el("span", "exact", clean(name)));
const button = (label, act, pic) => { const b = el("button", "rx-key", pic ? icon(pic) : null, label); b.addEventListener("click", act); return b; };
const jump = (addr, text, cls = "") => { const s = el("button", "go " + cls, clean(text)); s.dataset.go = addr; s.addEventListener("click", () => quiet(go(addr))); return s; };

function about() {
  const box = $("about"), fact = (pic, label, value) => el("p", "claim", icon(pic), el("b", "", label), el("span", "", value));
  const calls = new Set(fn.pseudo.filter((l) => l.g).map((l) => l.g)).size;
  box.replaceChildren(el("h2", "rx-label", icon("function"), "Function"),
    fact("bytes", "Size", `${fn.size.toLocaleString()} bytes`),
    fact("graph", "Blocks", `${fn.blocks.length}, complexity ${fn.complexity}`),
    fact("xref", "Referenced", `${fn.refs} time${fn.refs === 1 ? "" : "s"}`),
    fact("calls", "Calls", `${calls} function${calls === 1 ? "" : "s"}`));
  if (fn.noreturn) box.append(fact("stop", "Never returns", ""));
  const acts = el("div", "actions");
  acts.append(button("Rename", () => promptRename(fn.addr), "rename"), button("Comment", () => promptComment(sel || fn.addr), "comment"), button("References", () => quiet(references(fn.addr)), "xref"));
  box.append(acts);
}

let shownRefs = null;
async function references(addr) {
  const r = await ask({ do: "xrefs", addr });
  if (r.rows.length > 1) r.rows.sort((x, y) => (x.kind === "data") - (y.kind === "data"));
  shownRefs = addr;
  const box = $("refs");
  box.replaceChildren(title("xref", `${r.rows.length} reference${r.rows.length === 1 ? "" : "s"} to `, r.name));
  box.append(el("ul", "", ...r.rows.slice(0, 200).map((x) => el("li", "", jump(x.from, `${x.name}+0x${x.offset.toString(16)}`), el("span", "dim", " " + x.kind)))));
  if (r.rows.length > 200) box.append(el("p", "dim", `${r.rows.length - 200} more not shown`));
  return r;
}

async function details() {
  const box = $("patches"), here = sel, i = listing.rows.find((r) => r.a === here);
  const p = await ask({ do: "patches" }).catch(() => null);
  if (!p || here !== sel) return; // the selection moved on meanwhile
  box.replaceChildren(title("patch", here ? "At " : "Patches", here || ""));
  if (i && i.m) {
    box.append(el("div", "mono", clean(`${i.m} ${i.o}`)), el("div", "mono dim", i.b.match(/../g).join(" ")));
    const acts = el("div", "actions", button("Comment", () => promptComment(sel), "comment"), button("Edit bytes", () => promptBytes(sel, i.b), "patch"), button("Remove (nop)", () => quiet(patch({ addr: sel, nop: true })), "nop"));
    if (i.f === "branch") acts.append(button("Invert jump", () => quiet(patch({ addr: sel, invert: true })), "invert"));
    box.append(acts);
  }
  if (p.rows.length) {
    box.append(el("h2", "rx-label", `${p.rows.length} patch${p.rows.length === 1 ? "" : "es"}`), el("ul", "", ...p.rows.map((x) => el("li", "", jump(x.addr, x.addr.slice(2)), el("span", "mono", ` ${x.old} → ${x.new}`)))), el("div", "actions", button("Undo last", () => quiet(patch(null)), "undo")));
    for (const n of p.notes) box.append(el("p", "note", n));
  }
  $("save").hidden = !p.rows.length;
}
async function patch(change) {
  const at = sel;
  await ask(change ? { do: "patch", ...change } : { do: "undo" });
  if (change) work.note(null, "patch");
  await load(fn.addr, at).catch(() => load(info.start, info.start));
  quiet(fill());
  status(change ? `Patched ${change.addr}. Your original file is unchanged.` : "Undone");
  play(change ? "patch" : "undo");
  if (change) toast(`Patched ${change.addr}. Your original file is unchanged.`, { icon: "patch", kind: "good", action: { name: "Undo", act: () => quiet(patch(null)) } });
}
async function rename(addr, name) {
  const r = await ask({ do: "rename", addr, name });
  work.note(r);
  await Promise.all([fill(), fn ? load(fn.addr, sel) : null]);
  status(`${addr} is now ${r.name}`);
  toast(`Now called ${clean(r.name)}`, { icon: "rename", kind: "good" });
}

// ---- the right-hand panels ----

// More panels beside Details, each filled when shown.
const PANES = [["types", "Types", "type", () => work.showTypes()], ["calls", "Calls", "tree", () => work.showCalls()], ["results", "Found", "search", () => work.showResults()], ["findings", "Findings", "shield", () => work.showFindings()], ["history", "Undo history", "clock", () => work.showHistory()], ["project", "Project", "project", () => home.render($("pane-project"))], ["threads", "Threads", "thread", () => work.showThreads()], ["modules", "Modules", "module", () => work.showModules()], ["structs", "Structures", "struct", () => work.showRecords(false)], ["enums", "Enums", "enum", () => work.showRecords(true)]];
// formats: the File structure panel (structure.js).
const structure = new Structure((r, q) => ask(r, q));
PANES.push(["structure", "File structure", "segments", () => structure.show($("pane-structure"))]);
for (const [id] of PANES) {
  const p = el("div", "pane");
  p.id = "pane-" + id;
  $("stash").append(p);
}
// Every view, as a panel to dock.
const PANELS = [
  ["lists", "Lists", "function", "side"], ["listing", "Listing", "read", "listing"], ["pseudo", "Pseudo-C", "source", "pseudo"], ["graph", "Graph", "graph", "graph"], ["hex", "Bytes", "bytes", "hex"],
  ["details", "Details", "info", "pane-details"], ["types", "Types", "type", "pane-types"], ["calls", "Calls", "tree", "pane-calls"], ["results", "Found", "search", "pane-results"], ["findings", "Findings", "shield", "pane-findings"],
  ["debugger", "Debugger", "debug", "pane-debugger"], ["registers", "Registers", "registers", "pane-registers"], ["callstack", "Call stack", "calls", "pane-callstack"], ["memory", "Memory", "memory", "panel-memory"], ["stack", "Stack", "stack", "panel-stack"], ["output", "Output", "output", "panel-output"],
  ["history", "Undo history", "clock", "pane-history"], ["project", "Project", "project", "pane-project"], ["threads", "Threads", "thread", "pane-threads"], ["modules", "Modules", "module", "pane-modules"],
  ["structs", "Structures", "struct", "pane-structs"], ["enums", "Enums", "enum", "pane-enums"],
];
const HOMES = { pseudo: "listing", graph: "listing", hex: "listing", types: "details", calls: "details", results: "details", findings: "details", history: "details", project: "lists", registers: "debugger", callstack: "debugger", stack: "memory", output: "memory", threads: "debugger", modules: "debugger", structs: "details", enums: "details" };
// formats: the File structure panel docks beside Details.
PANELS.push(["structure", "File structure", "segments", "pane-structure"]);
HOMES.structure = "details";
const dock = new Dock($("dockhost"), {
  onChange: () => saveDesks(),
  onShow: (id) => {
    PANES.find((x) => x[0] === id)?.[3]();
    if (id === "graph" && fn) { graph.home(); if (sel) graph.reveal(sel); }
    if (id === "hex" && info) quiet(showHex(sel || hexAt || fn?.addr || info.regions[0]?.addr));
  },
});
dock.menu = menu;
for (const [id, title, pic, elId] of PANELS) dock.add(id, { title, pic, el: $(elId), home: HOMES[id] });
/** Bring a panel forward; it returns the panel's box. */
function pane(name) {
  dock.show(name);
  return $(PANELS.find((p) => p[0] === name)?.[3] || "pane-" + name);
}
// ---- prompts and keys ----

/** The selected row on screen, to open things from. */
const row_ = () => $("listing").querySelector(".row.sel, .row.pc");

function prompt(label, value, act) {
  const d = $("prompt"), input = $("prompt-input");
  $("prompt-label").textContent = label;
  $("prompt-error").textContent = "";
  input.value = value;
  openDialog(d, document.activeElement !== document.body ? document.activeElement : row_());
  input.select();
  d.querySelector("form").onsubmit = async (e) => {
    if (e.submitter?.value === "cancel") return;
    e.preventDefault();
    try { await act(input.value); d.close(); } catch (x) { $("prompt-error").textContent = x.message; }
  };
}
const promptRename = (a) => prompt(`Name for ${a} (empty restores the original)`, a === fn.addr && fn.named ? fn.name : "", (v) => rename(a, v));
const promptComment = (a) => prompt(`Comment at ${a}`, listing.rows.find((r) => r.a === a)?.n || "", async (v) => { work.note(await ask({ do: "comment", addr: a, text: v })); if (fn) await load(fn.addr, listing.rows.some((r) => r.a === a) ? a : sel); if (which === "comments") fill(); toast(v ? "Comment kept" : "Comment removed", { icon: "comment", kind: "good", ms: 1600 }); });
const promptBytes = (a, b) => prompt(`Bytes at ${a}, in hex`, b.match(/../g).join(" "), (v) => patch({ addr: a, bytes: v }));

// ---- the debugger ----

const band = new Band($("map"), $("map-tip"), (a) => quiet(go("0x" + a.addr.toString(16))));
const dbg = new Debugger({
  el, jump, clean, VList, prompt, ask,
  get server() { return !!api?.server; },
  open: () => ({ info, fn }),
  /** The program moved, or a breakpoint changed: bring the views along. */
  async changed(s) {
    graph.stops = dbg.stops;
    if (s?.status === "running") pc = null;
    else if (s?.registers) {
      const before = pc;
      pc = s.inside ? s.pc : null;
      if (s.inside && (outside || !listing.rows.some((r) => r.a === pc))) await load(pc, pc).catch(() => {});
      if (s.inside) { pseudo.at_ = lineFor(pc); if (pc !== before) choose(pc, "debugger"); }
      else if (s.code) {
        // Somewhere else in the process, such as a system library.
        outside = true;
        listing.lanes = null;
        pc = s.code[0]?.a;
        listing.set(s.code.map((c) => { const [m, ...o] = c.t.split(" "); return { a: c.a, m, o: o.join(" ") }; }));
        pseudo.at_ = -1;
        pseudo.set([{ note: "// outside this file; use Out to come back", i: 0, t: "" }]);
        $("name").textContent = s.frames[0]?.name || s.pc;
        $("facts").textContent = "outside this file";
      }
    } else if (!s) { pc = null; pseudo.at_ = -1; if (outside && fn) await load(fn.addr, fn.addr).catch(() => {}); }
    graph.pc = pc;
    listing.at_ = pc ? listing.rows.findIndex((r) => r.a === pc) : -1;
    band.mark("pc", s?.inside ? pc : null);
    listing.paint(); pseudo.paint(); graph.draw();
  },
});
function where(addr) {
  const r = addr && info.regions.findLast((r) => big(r.addr) <= big(addr) && big(addr) < big(r.addr) + BigInt(r.size));
  $("where").textContent = r ? `${r.name}  ${addr}` : addr || "";
}

// ---- finder: functions, addresses and commands in one box ----

const debugging = (act) => () => { setView("debug"); return dbg.act(act); };
const root = document.documentElement;
const MORE = [["names", "Names", "tag"], ["data", "Defined data", "data"], ["exports", "Exports", "external"], ["sections", "Sections", "sections"], ["symbols", "Symbols", "note"], ["bookmarks", "Bookmarks", "bookmark"], ["comments", "Comments", "comment"], ["project", "Project files", "project"]];
const moreTab = el("button", "", icon("more"), el("span", "", "More"));
moreTab.setAttribute("role", "tab");
moreTab.setAttribute("aria-selected", "false");
moreTab.setAttribute("aria-haspopup", "menu");
document.querySelector("#side .tabs").append(moreTab);
moreTab.addEventListener("click", () => {
  const r = moreTab.getBoundingClientRect();
  menu({ x: r.left, y: r.bottom }, MORE.map(([k, label, pic]) => ({ icon: pic, name: label, off: k === "project" && !work.project, act: () => showList(k) })), "Lists");
});
function showList(k) {
  const b = document.querySelector(`[data-list="${k}"]`);
  if (b) return b.click();
  which = k;
  fresh = true;
  for (const o of document.querySelectorAll("[data-list]")) o.setAttribute("aria-selected", "false");
  moreTab.setAttribute("aria-selected", "true");
  moreTab.querySelector("span").textContent = MORE.find((m) => m[0] === k)?.[1] || "More";
  quiet(fill());
}
let order = null, version = "";
/** The next or previous function, by address. */
async function neighbour(d) {
  order ||= (await ask({ do: "list", what: "functions" })).rows.filter((r) => !r.thunk).map((r) => r.addr);
  const i = order.indexOf(fn?.addr), t = order[Math.min(order.length - 1, Math.max(0, i + d))];
  if (t && t !== fn?.addr) await go(t);
}
const noFile = () => !info, noFn = () => !fn, noSel = () => !sel, idle = () => !dbg.active;
const moving = () => root.dataset.motion === "on" || (root.dataset.motion !== "off" && !matchMedia("(prefers-reduced-motion: reduce)").matches);

const work = new Work({
  ask, go, status, jump, prompt, button,
  api: () => api,
  fn: () => fn,
  sel: () => sel,
  pane: (name) => $("pane-" + name),
  show: (name) => pane(name),
  showFile: (i) => show(i),
  welcome: () => toWelcome(),
  undoPatch: () => patch(null),
  projectChanged: (p) => { projectHeader(p); quiet(refreshRecent()); if (which === "project") quiet(fill()); if (dock.isOpen("project")) home.render($("pane-project")); if (!$("welcome").hidden) toWelcome(); },
  async reload() {
    if (fn) await load(fn.addr, sel).catch(() => load(info.start, info.start));
    await fill();
    for (const [id, , , show_] of PANES) if (dock.visible(id)) show_();
  },
});
async function refreshRecent() {
  const r = await work.recent();
  recentMenu.length = 0;
  recentMenu.push(...(r.length ? r.map((w) => ({ name: w.name, icon: "project", act: () => quiet(work.act({ act: "open", dir: w.dir }).catch((e) => toast(e.message, { icon: "warn", kind: "bad" }))) })) : [{ name: "None yet", off: () => true }]));
}
function projectHeader(p) {
  document.body.classList.toggle("in-project", !!p);
  const box = $("project-name");
  if (!box) return; // made with the file's heading
  if (p) { box.replaceChildren(icon("project"), clean(p.name)); box.title = clean(p.dir); } else box.replaceChildren();
}
const home = new ProjectHome({
  project: () => work.project,
  add: () => pickFiles(true),
  open: (h) => quiet(work.switchTo(h).catch((e) => toast(e.message, { icon: "warn", kind: "bad" }))),
  remove: (h, t) => work.removeFile(h, t),
  rename: () => work.renameProject(),
  close: () => quiet(work.closeProject()),
});
const projectBox = el("section", "card wide");
projectBox.id = "project-home";
projectBox.hidden = true;
$("welcome").append(projectBox);
/** The opening screen: a project's home while it has nothing open, else the
    card for opening a program. */
function toWelcome() {
  info = null; fn = null; sel = null; selVar = null;
  for (const v of [listing, pseudo, list]) v.set([]);
  $("desk").hidden = $("band").hidden = true;
  $("welcome").hidden = false;
  $("file").replaceChildren();
  document.title = work.project ? `${clean(work.project.name)} · repX` : "repX";
  const card = $("welcome").querySelector(".card:not(#project-home)");
  card.hidden = !!work.project;
  projectBox.hidden = !work.project;
  if (work.project) home.render(projectBox); else quiet(work.welcome(card));
}

// Every command's behaviour, by its id in design/features/commands.json. The
// catalog gives names, menus, icons, toolbars and keys; this gives `act`,
// `off` (unavailable now), `on` (ticked) and, where it changes, a `label`.
const panelCmd = (id) => ({ on: () => dock.isOpen(id), off: noFile, act: () => (dock.visible(id) ? dock.close(id) : dock.show(id)) });
const textOf = (rows) => rows.map((r) => "    ".repeat(r.i || 0) + r.t).join("\n");
const C = {
  about: { act: () => sheet("About repX", el("p", "", `repX ${version}: a disassembler, decompiler and debugger that steps both ways, for programs, libraries and object files.`), el("p", "", `${readyCount().toLocaleString()} features are ready, each proven by a test; ${plannedCount().toLocaleString()} more are planned so far. Help ▸ What repX can do lists them.`), el("p", "dim", "MIT-licensed. Analyse only what you own or may examine.")) },
  preferences: { act: () => prefs.open() },
  appearance: { act: () => prefs.open("appearance") },
  sound: { on: soundOn, act: () => setSound(!soundOn()) },
  typing: { on: typingClicks, act: () => setTyping(!typingClicks()) },
  motion: { on: moving, act: () => setMotion(!moving()) },
  effects: { on: () => root.dataset.effects === "on", act: () => setEffects(root.dataset.effects !== "on") },
  shortcuts: { act: () => shortcuts() },
  quit: { off: () => !api?.server, act: () => quit() },
  newProject: { off: () => !work.canProject, act: () => work.newProject() },
  openProject: { off: () => !work.canProject, act: () => quiet(work.openProject()) },
  projectHome: { off: () => !work.project, act: () => pane("project") },
  renameProject: { off: () => !work.project, act: () => work.renameProject() },
  closeProject: { off: () => !work.project, act: () => quiet(work.closeProject()) },
  addFiles: { off: () => !work.project, act: () => pickFiles(true) },
  open: { label: () => (work.project ? "Add a file to the project…" : "Open a file…"), act: () => pickFiles(!!work.project) },
  save: { off: () => $("save").hidden, act: () => $("save").click() },
  fileInfo: { off: noFile, act: () => quiet(work.fileInfo()) },
  exportC: { off: noFile, act: () => quiet(work.export("c")) },
  exportAsm: { off: noFile, act: () => quiet(work.export("asm")) },
  exportMap: { off: noFile, act: () => quiet(work.export("map")) },
  exportNames: { off: noFile, act: () => quiet(work.export("names")) },
  exportCallDot: { off: noFile, act: () => quiet(work.export("calls-dot")) },
  exportCallGraphml: { off: noFile, act: () => quiet(work.export("calls-graphml")) },
  exportCfgDot: { off: noFn, act: () => quiet(work.export("cfg-dot", { addr: fn.addr })) },
  importNames: { off: noFile, act: () => work.importNames() },
  hash: { off: noFile, act: () => copy(info.hash) },
  editUndo: { off: noFile, act: () => quiet(work.undo()) },
  editRedo: { off: noFile, act: () => quiet(work.redo()) },
  history: { off: noFile, act: () => pane("history") },
  rename: { label: () => (varAt() ? `Rename ${selVar}…` : "Rename…"), off: noFn, act: () => (varAt() ? work.variable(varAt(), "name") : promptRename(fn.addr)) },
  renameVar: { off: () => !varAt(), act: () => work.variable(varAt(), "name") },
  setType: { label: () => (varAt() ? `Set type of ${selVar}…` : "Set type…"), off: noFn, act: () => (varAt() ? work.variable(varAt(), "type") : work.signature()) },
  signature: { off: noFn, act: () => work.signature() },
  comment: { off: noSel, act: () => promptComment(sel) },
  bookmark: { off: noSel, act: () => work.bookmark(sel) },
  makeFunc: { off: () => !sel || fn?.addr === sel, act: () => quiet(work.makeFunction(sel)) },
  typeGlobal: { off: noSel, act: () => quiet(work.typeGlobal(sel)) },
  declare: { off: noFile, act: () => work.declareTypes() },
  bytes: { off: () => !row(), act: () => promptBytes(sel, row().b) },
  invert: { off: () => row()?.f !== "branch", act: () => quiet(patch({ addr: sel, invert: true })) },
  nop: { off: () => !row(), act: () => quiet(patch({ addr: sel, nop: true })) },
  undo: { off: () => $("save").hidden, act: () => quiet(patch(null)) },
  copyAddr: { off: noSel, act: () => copy(sel) },
  copyInsn: { off: () => !row(), act: () => copy(`${row().m} ${row().o}`.trim()) },
  copyBytes: { off: () => !row(), act: () => copy(row().b.match(/../g).join(" ")) },
  copyName: { off: noFn, act: () => copy(fn.name) },
  copyLine: { off: () => pseudo.sel < 0 && pseudo.twin < 0, act: () => copy(textOf([pseudo.rows[pseudo.sel >= 0 ? pseudo.sel : pseudo.twin]]).trim()) },
  copyFunction: { off: noFn, act: () => copy(textOf(fn.pseudo)) },
  copyListing: { off: noFn, act: () => copy(listing.rows.map((r) => (r.label ? r.label : `${r.a}  ${r.m} ${r.o}`)).join("\n")) },
  goto: { off: noFile, act: openFinder },
  back: { off: () => !trail.length, act: () => quiet(back()) },
  forward: { off: () => !ahead.length, act: () => quiet(forward()) },
  navHistory: { off: () => !trail.length && !ahead.length, act: () => places() },
  entry: { off: () => !info?.entry, act: () => quiet(go(info.entry)) },
  main: { off: noFile, act: () => quiet(go("main")) },
  next: { off: noFn, act: () => quiet(neighbour(1)) },
  prev: { off: noFn, act: () => quiet(neighbour(-1)) },
  nextMark: { off: noFile, act: () => quiet(work.nextMark(1)) },
  prevMark: { off: noFile, act: () => quiet(work.nextMark(-1)) },
  refs: { off: noFn, act: () => { dock.show("details"); return quiet(references(row()?.t || sel || fn.addr)); } },
  xrefsFrom: { off: noSel, act: () => quiet(work.refsFrom(sel)) },
  callTree: { off: noFn, act: () => pane("calls") },
  find: { act: openFinder },
  palette: { act: openFinder },
  filter: { off: noFile, act: () => { dock.show("lists"); $("filter").focus(); } },
  searchBytes: { off: noFile, act: () => work.search("bytes") },
  searchText: { off: noFile, act: () => work.search("text") },
  searchValue: { off: noFile, act: () => work.search("value") },
  searchInsn: { off: noFile, act: () => work.search("insn") },
  searchPseudo: { off: noFile, act: () => work.search("pseudo") },
  nextResult: { off: () => !work.results?.rows.length, act: () => quiet(work.step(1)) },
  prevResult: { off: () => !work.results?.rows.length, act: () => quiet(work.step(-1)) },
  read: { on: () => view === "read", off: noFile, act: () => setView("read") },
  graph: { on: () => view === "graph", off: noFile, act: () => setView("graph") },
  hex: { on: () => view === "hex", off: noFile, act: () => setView("hex") },
  debug: { on: () => view === "debug", off: noFile, act: () => setView("debug") },
  funcs: { off: noFile, act: () => showList("functions") },
  strs: { off: noFile, act: () => showList("strings") },
  imps: { off: noFile, act: () => showList("imports") },
  exps: { off: noFile, act: () => showList("exports") },
  secs: { off: noFile, act: () => showList("sections") },
  syms: { off: noFile, act: () => showList("symbols") },
  names: { off: noFile, act: () => showList("names") },
  dataList: { off: noFile, act: () => showList("data") },
  opHex: { off: () => !insnAt(), act: () => quiet(operandAs("hex")) },
  opDec: { off: () => !insnAt(), act: () => quiet(operandAs("dec")) },
  opSigned: { off: () => !insnAt(), act: () => quiet(operandAs("signed")) },
  opOct: { off: () => !insnAt(), act: () => quiet(operandAs("oct")) },
  opBin: { off: () => !insnAt(), act: () => quiet(operandAs("bin")) },
  opChar: { off: () => !insnAt(), act: () => quiet(operandAs("char")) },
  opEnum: { off: () => !insnAt(), act: () => quiet(pickType("enum", (n) => operandAs("enum:" + n))) },
  opOffset: { off: () => !insnAt(), act: () => quiet(pickType("struct", (n) => operandAs("offset:" + n))) },
  opReset: { off: () => !insnAt()?.k, act: () => quiet(operandAs("")) },
  dataCycle: { off: () => !dataAddr(), act: () => quiet(cycleData()) },
  dataByte: { off: () => !dataAddr(), act: () => quiet(defineData("unsigned char")) },
  dataWord: { off: () => !dataAddr(), act: () => quiet(defineData("unsigned short")) },
  dataDword: { off: () => !dataAddr(), act: () => quiet(defineData("unsigned int")) },
  dataQword: { off: () => !dataAddr(), act: () => quiet(defineData("unsigned long long")) },
  dataFloat: { off: () => !dataAddr(), act: () => quiet(defineData("float")) },
  dataDouble: { off: () => !dataAddr(), act: () => quiet(defineData("double")) },
  dataPointer: { off: () => !dataAddr(), act: () => quiet(defineData("void *")) },
  makeString: { off: () => !dataAddr(), act: () => quiet(makeString(false)) },
  makeWide: { off: () => !dataAddr(), act: () => quiet(makeString(true)) },
  makeArray: { off: () => !dataAddr(), act: () => quiet(makeArray()) },
  undefine: { off: () => !dataAddr(), act: () => quiet(defineData("")) },
  marks: { off: noFile, act: () => showList("bookmarks") },
  notes: { off: noFile, act: () => showList("comments") },
  files: { off: () => !work.project, act: () => showList("project") },
  resetLayout: { off: noFile, act: () => resetLayout() },
  maximize: { off: noFile, act: () => { const g = document.activeElement?.closest(".dock-group") || $("dockhost").querySelector(".dock-group"); if (g) (g.classList.contains("max") ? dock.unmax() : dock.max(g)); } },
  zoomIn: { act: () => zoom(1) },
  zoomOut: { act: () => zoom(-1) },
  zoomReset: { act: () => zoom(0) },
  fullScreen: { on: () => (SHELL ? shellFull : !!document.fullscreenElement), act: () => fullScreen() },
  startDebug: { off: noFile, act: () => { setView("debug"); dock.show("debugger"); } },
  emulate: { off: noFn, act: () => { setView("debug"); return dbg.start("emulate"); } },
  go: { off: idle, act: debugging("go") },
  pause: { off: idle, act: debugging("pause") },
  step: { off: idle, act: debugging("step") },
  over: { off: idle, act: debugging("over") },
  out: { off: idle, act: debugging("out") },
  stepBack: { off: idle, act: debugging("back") },
  rewind: { off: idle, act: debugging("rewind") },
  runTo: { off: () => idle() || !sel, act: () => dbg.act("to", { addr: sel }) },
  breakpoint: { off: noSel, act: () => dbg.toggle(sel) },
  clearBreaks: { off: () => !dbg.stops.size, act: async () => { for (const a of [...dbg.stops]) await dbg.toggle(a); } },
  fork: { off: idle, act: debugging("fork") },
  rejoin: { off: idle, act: debugging("rejoin") },
  end: { off: idle, act: () => dbg.act("stop") },
  catalog: { act: () => work.catalog() },
  shortcutsHelp: { act: () => shortcuts() },
  aboutHelp: { act: () => C.about.act() },
  themes: {}, keymap: {}, recent: {}, toolbars: {}, sections: {},
};
for (const [id] of PANELS) C["p." + id] = panelCmd(id);
// Catalog entries gain their behaviour; the menus, toolbars and keys below
// come from the catalog, so a command reads the same everywhere.
for (const e of CATALOG) {
  const own = C[e.id];
  if (!own) { console.error(`no behaviour for the command ${e.id}`); continue; }
  const fixed = e.name, { act, on, off } = own;
  // The catalog describes; the behaviour here decides.
  Object.assign(own, e);
  Object.assign(own, { act, on, off });
  if (own.label) Object.defineProperty(own, "name", { get: () => own.label() || fixed, configurable: true });
}
for (const id of Object.keys(C)) if (!CATALOG.some((e) => e.id === id)) delete C[id];
const COMMAND_LIST = CATALOG.map((e) => C[e.id]);
window.repxCommand = (id) => { const c = C[id]; if (!c) throw new Error("no command " + id); if (c.off?.()) throw new Error(`${id} isn't available now`); return Promise.resolve(c.act()); };
window.repxProject = (r) => work.act(r);
// For tools/gui_check.mjs and scripts: what each command is, and the rest.
window.repxCommandList = () => Object.fromEntries(COMMAND_LIST.filter((c) => !c.sub).map((c) => [c.id, !!c.off?.()]));
window.repxCommandKeys = (id) => C[id]?.keys || "";
window.repxKeymap = (k) => setKeymap(k);
window.repxAsk = (r) => ask(r);
window.repxToolbar = (id, on) => showToolbar(id, on);

// ---- keys, by the keymap the analyst chose ----

let keymap = "repx", customKeys = {};
/** A command's keys: the analyst's own, else the chosen keymap's, else repX's
    where that keymap has none. */
function keysOf(c) {
  if (customKeys[c.id] !== undefined && customKeys[c.id] !== null) return customKeys[c.id];
  // In a browser, Escape leaves full screen, so repX's own keys move off it there.
  const own = (!DESKTOP && c.web) || c.k || "";
  if (keymap === "repx") return own;
  if (c[keymap] !== undefined) return c[keymap];
  const k = own;
  // repX's key, unless this keymap gives it to another command.
  return k && !CATALOG.some((o) => o.id !== c.id && o[keymap] === k) ? k : "";
}
function setKeymap(k) {
  keymap = KEYMAPS.some(([id]) => id === k) ? k : "repx";
  for (const c of COMMAND_LIST) c.keys = keysOf(c);
  for (const b of toolButtons) b.title = tip(b.cmd);
  hints();
  ui({ keymap });
}
/** The keys along the bottom, in the keymap in use. */
function hints() {
  const k = (id) => C[id]?.keys;
  const say = [["Enter", "follow"], [k("back"), "back"], [k("refs"), "xrefs"], [k("rename"), "rename"], [k("comment"), "comment"], [k("breakpoint"), "breakpoint"]].filter(([key]) => key);
  $("foot").querySelector(".keys").replaceChildren(...say.flatMap(([key, what]) => [el("kbd", "", keys(key)), ` ${what} `]));
}
function customKey(id, k) {
  if (k === null) return;
  customKeys = { ...customKeys, [id]: k };
  ui({ keys: customKeys });
  setKeymap(keymap);
}
const readyCount = () => FEATURES.filter((f) => f.test).length;
const plannedCount = () => FEATURES.filter((f) => !f.test).length;
const prefs = new Prefs({
  KEYMAPS, keymap: () => keymap, setKeymap, customKey,
  commands: () => COMMAND_LIST,
  codeSize: () => codeSize, zoom: (d) => zoom(d),
  toolbars: TOOLBARS, toolbarShown: (id) => toolbarShown(id), showToolbar: (id, on) => showToolbar(id, on),
  resetLayout: () => resetLayout(),
  server: () => !!api?.server,
  quietQuit: () => !!kept.ui?.quietQuit,
  setQuietQuit: (on) => keepNow({ quietQuit: on }),
  click: (kind) => (kind === "code" ? clickCode() : clickData()),
  setClick: (kind, v) => ui(kind === "code" ? { clickCode: v } : { clickData: v }),
  counts: () => [readyCount(), plannedCount(), Object.values(TARGETS).reduce((a, b) => a + b, 0)],
});
const keymapMenu = KEYMAPS.map(([id, label]) => ({ name: label, on: () => keymap === id, act: () => { setKeymap(id); toast(`Keys now as in ${label}`, { icon: "keyboard", kind: "good", ms: 2200 }); } }));

// ---- menus ----

const themeMenu = [{ name: "Follow the system", icon: "system", act: () => setTheme(null) }, ...THEMES.flatMap((t) => [null, ...t.palettes.map((p) => ({ name: `${t.label}: ${p.label}`, on: () => root.dataset.palette === p.id, act: () => setTheme(p.id) }))])];
const recentMenu = [{ name: "None yet", off: () => true }];
const sectionsMenu = [];
const toolbarMenu = TOOLBARS.map(([id, label]) => ({ name: label, on: () => toolbarShown(id), act: () => showToolbar(id, !toolbarShown(id)) }));
const SUBS = { themes: themeMenu, recent: recentMenu, keymaps: keymapMenu, toolbars: toolbarMenu, sections: sectionsMenu };
const TOP = ["repX", "File", "Edit", "Jump", "Search", "View", "Debug", "Help"];
function buildMenus() {
  const menus = TOP.map((name) => ({ name, items: [], ...(name === "repX" ? { app: true } : {}), ...(name === "Help" ? { search: true } : {}) }));
  const ICONS_ = { File: "file", Edit: "rename", Jump: "go", Search: "search", View: "window", Debug: "debug", Help: "info" };
  for (const m of menus) m.icon = ICONS_[m.name];
  const subOf = (items, name, pic) => { let s = items.find((x) => x?.name === name && x.sub && !x.id); if (!s) { s = { name, icon: pic, sub: [] }; items.push(s); } return s.sub; };
  for (const c of COMMAND_LIST) {
    const [top, ...path] = c.menu.split("/");
    let items = menus.find((m) => m.name === top)?.items;
    if (!items) continue;
    for (const p of path) items = subOf(items, p, c.icon);
    if (c.sep && items.length) items.push(null);
    items.push(c.sub ? { ...c, name: c.name, sub: SUBS[c.sub] || [] } : c);
  }
  return menus;
}
const MENUS = buildMenus();

/** A sheet with a title, its content and a Close button. */
function sheet(title, ...kids) {
  const d = el("dialog", "sheet"), x = el("button", "rx-key", "Close");
  x.type = "button";
  x.addEventListener("click", () => d.close());
  d.append(el("h2", "rx-label", title), ...kids, el("div", "actions", x));
  d.addEventListener("close", () => setTimeout(() => d.remove(), 400));
  document.body.append(d);
  openDialog(d, null);
}
function shortcuts() {
  const every = (items) => items.flatMap((x) => (x?.sub && !x.id ? every(x.sub) : [x]));
  const rows = MENUS.flatMap((m) => every(m.items).filter((i) => i?.keys).map((i, k) => el("tr", k ? "" : "first", el("td", "dim", k ? "" : m.name), el("td", "", i.name.replace("…", "")), el("td", "", el("kbd", "", keys(i.keys))))));
  sheet(`Keyboard shortcuts · ${KEYMAPS.find(([id]) => id === keymap)[1]} keys`, el("div", "keys-scroll", el("table", "keys-table", ...rows)), el("p", "dim", "repX ▸ Keyboard map switches to IDA's, Ghidra's or x64dbg's keys. F10 or Alt with a menu's letter opens the menus; Ctrl K finds anything."));
}

/** Where I've been: back and forward, to pick from. */
function places() {
  const item = (t, d) => { const b = el("button", "go", clean(`${t.f}${t.at && t.at !== t.f ? "  at " + t.at : ""}`)); b.addEventListener("click", () => { d.close(); quiet(go(t.at || t.f)); }); return el("li", "", b); };
  const d = el("dialog", "sheet"), list = el("ul", "picks-plain");
  list.append(...[...trail].reverse().map((t) => item(t, d)), ...(ahead.length ? [el("li", "dim", "Ahead:"), ...[...ahead].reverse().map((t) => item(t, d))] : []));
  const x = el("button", "rx-key", "Close");
  x.addEventListener("click", () => d.close());
  d.append(el("h2", "rx-label", icon("clock"), "Where I've been"), list, el("div", "actions", x));
  d.addEventListener("close", () => setTimeout(() => d.remove(), 400));
  document.body.append(d);
  openDialog(d, null);
}

// ---- data and operands, as IDA and Ghidra define them ----

/** The instruction picked in the listing. */
const insnAt = () => { const r = row(); return r?.m ? r : null; };
/** Where data commands act: an address picked in the bytes, or data gone to. */
const dataAddr = () => (info && sel && !listing.rows.some((r) => r.a === sel) ? sel : null);
const DATA_CYCLE = ["unsigned char", "unsigned short", "unsigned int", "unsigned long long"];
async function operandAs(how) {
  const r = insnAt();
  if (!r) return;
  const x = await ask({ do: "operand", addr: r.a, as: how });
  work.note(x);
  await load(fn.addr, r.a);
  status(`${r.a}: ${r.m} ${x.ops}`);
}
/** Choose a declared enum, or a structure or union, then `act` on its name. */
async function pickType(kind, act) {
  const t = await ask({ do: "types" });
  const names = t.declared.filter((d) => (kind === "enum" ? d.kind === "enum" : d.kind === "struct" || d.kind === "union")).map((d) => `${d.kind} ${d.name}`);
  if (!names.length) return toast(kind === "enum" ? "No enums yet: View ▸ Panels ▸ Enums makes one" : "No structures yet: View ▸ Panels ▸ Structures makes one", { icon: "warn" });
  const at = listing.root.querySelector(".row.sel")?.getBoundingClientRect() || { x: innerWidth / 2, y: innerHeight / 3 };
  menu(at, names.map((n) => ({ icon: kind, name: n, act: () => quiet(act(n)) })), kind === "enum" ? "Enums" : "Structures");
}
async function defineData(type, a = dataAddr()) {
  if (!a) return;
  const r = await ask({ do: "data", addr: a, type });
  work.note(r);
  await dataChanged(a, type ? `${a} is now ${r.decl || type}` : `${a} is undefined again`);
  return r;
}
async function dataChanged(a, said) {
  status(said);
  toast(said, { icon: "data", kind: "good", ms: 2000 });
  if (dock.visible("hex")) { await showHex(hexAt || a); const i = hex.rows.findIndex((r) => BigInt("0x" + r.a) <= BigInt(a) && BigInt(a) < BigInt("0x" + r.a) + 16n); if (i >= 0) hex.select(i); }
  sel = a;
  if (which === "data" || which === "names") quiet(fill());
  quiet(details());
}
async function cycleData() {
  const a = dataAddr();
  const d = await ask({ do: "data", addr: a });
  await defineData(DATA_CYCLE[(DATA_CYCLE.indexOf(d.type) + 1) % DATA_CYCLE.length], a);
}
async function makeString(wide) {
  const a = dataAddr();
  const r = await ask({ do: "make-string", addr: a, wide });
  work.note(r);
  await dataChanged(a, `${a} is now ${r.decl}`);
}
async function makeArray() {
  const a = dataAddr(), d = await ask({ do: "data", addr: a });
  const elem = (d.type || "unsigned char").replace(/\s*\[\d*\]$/, "");
  prompt(`An array of ${elem} at ${a}: how many?`, "16", async (n) => {
    if (!/^\d+$/.test(n.trim()) || +n === 0) throw new Error("give a count, like 16");
    await defineData(`${elem}[${n.trim()}]`, a);
  });
}

// ---- full screen, and the mouse's back and forward buttons ----

function fullScreen() {
  // The desktop window goes full screen itself, and Escape stays repX's.
  if (SHELL) return SHELL.postMessage(JSON.stringify({ do: "fullscreen" }));
  if (document.fullscreenElement) return document.exitFullscreen().catch(() => {});
  // Chrome and Edge let the page keep Escape: holding it leaves full screen.
  return document.documentElement.requestFullscreen?.({ navigationUI: "hide" })
    .then(() => navigator.keyboard?.lock?.(["Escape"]))
    .then(() => toast(navigator.keyboard?.lock ? "Full screen: hold Esc to leave" : `Full screen: Esc leaves; ${keys(C.back.keys)} goes back`, { icon: "maximize", ms: 2600 }))
    .catch(() => {});
}
document.addEventListener("fullscreenchange", () => { if (!document.fullscreenElement) navigator.keyboard?.unlock?.(); refreshTools(); });
window.repxShellState = (s) => { shellFull = !!s.full; refreshTools(); };
window.repxShellSaid = (m) => toast(m, { icon: m.startsWith("Saved") ? "save" : "warn", kind: m.startsWith("Saved") ? "good" : "bad" });
addEventListener("mouseup", (e) => {
  if ((e.button !== 3 && e.button !== 4) || !info) return;
  e.preventDefault();
  quiet(e.button === 3 ? back() : forward());
});

// ---- quitting ----

/** Quit `repx gui`: asked twice, unless the analyst said not to ask again. */
function quit() {
  if (kept.ui?.quietQuit) return stop();
  const patched = !$("save").hidden;
  dialog("Quit repX?", [
    el("p", "", "This stops repx gui on this computer and closes the workspace. Names, comments, types, bookmarks and layouts are already saved."),
    patched ? el("p", "warn", icon("warn"), " Your patches haven't been saved to a file. Use File ▸ Save patched copy first, or they are lost.") : null,
    dbg.active ? el("p", "warn", icon("warn"), " The debugging session ends too.") : null,
  ], [["Cancel"], ["Quit…", () => { setTimeout(again, 220); }, true]]);
  function again() {
    const tick = el("input");
    tick.type = "checkbox";
    tick.id = "quiet-quit";
    dialog("Really quit?", [
      el("p", "", "repX stops now. Run repx gui again to come back to where you were."),
      el("label", "pv-check", tick, "Don't ask me again before quitting"),
      el("p", "dim", "Preferences ▸ Workspace turns the questions back on."),
    ], [["Cancel"], ["Quit repX", async () => {
      if (tick.checked) await keepNow({ quietQuit: true });
      await stop();
    }, true]]);
  }
}
/** Save the page's choices now, not after the usual pause. */
async function keepNow(patch) {
  kept = { ...kept, ui: { ...(kept.ui || {}), ...patch } };
  clearTimeout(keeping);
  await Promise.resolve(api.keep(kept)).catch(() => {});
}
async function stop() {
  clearTimeout(keeping);
  quitting = true;
  await api.quit().catch(() => {});
  play("exit");
  for (const d of document.querySelectorAll("dialog[open]")) d.close();
  const end = el("section", "quit-screen", el("div", "card", icon("power"), el("h1", "", "repX has quit"), el("p", "", "You can close this tab. Run repx gui to start again; your work is where you left it.")));
  document.body.replaceChildren(end);
  document.title = "repX has quit";
}

/** Code a size larger, smaller, or back to normal. */
let codeSize = 12;
function zoom(d) {
  codeSize = d === 0 ? 12 : Math.max(9, Math.min(22, codeSize + d));
  root.style.setProperty("--code-size", codeSize + "px");
  root.style.setProperty("--row", Math.round(codeSize * 1.65) + "px");
  for (const v of [list, listing, pseudo, hex]) v.paint();
  ui({ codeSize });
}

function pickFiles(many) {
  const p = $("picker");
  p.multiple = many;
  p.click();
}

// ---- toolbars ----

const toolButtons = [];
let hiddenBars = new Set();
const toolbarShown = (id) => !hiddenBars.has(id);
const tip = (c) => `${c.name.replace("…", "")}${c.keys ? ` [${keys(c.keys)}]` : ""}`;
function showToolbar(id, on) {
  if (on) hiddenBars.delete(id); else hiddenBars.add(id);
  for (const g of $("toolbar").querySelectorAll(".group")) g.hidden = hiddenBars.has(g.dataset.bar);
  ui({ toolbars: [...hiddenBars] });
  fitToolbar();
}
const bar = el("div", "", ...TOOLBARS.map(([id, label]) => {
  const g = el("div", "group");
  g.dataset.bar = id;
  g.setAttribute("role", "group");
  g.setAttribute("aria-label", label);
  for (const c of COMMAND_LIST.filter((c) => c.tb === id)) {
    const b = el("button", "rx-key tool", icon(c.icon));
    b.type = "button";
    b.title = tip(c);
    b.setAttribute("aria-label", c.name.replace("…", ""));
    b.addEventListener("click", () => quiet(Promise.resolve(c.act())));
    b.cmd = c;
    toolButtons.push(b);
    g.append(b);
  }
  return g;
}));
bar.id = "toolbar";
bar.setAttribute("role", "toolbar");
bar.setAttribute("aria-label", "Tools");
const more = el("button", "rx-key tool more", icon("more"));
more.title = "More tools";
more.addEventListener("click", () => {
  const r = more.getBoundingClientRect();
  menu({ x: r.left, y: r.bottom }, toolButtons.filter((b) => b.classList.contains("over") && !b.parentElement.hidden).map((b) => ({ icon: b.cmd.icon, name: b.cmd.name, keys: b.cmd.keys, off: b.cmd.off?.(), act: () => b.cmd.act() })), "Tools");
});
bar.append(more);
$("bar").after(bar);
/** Tools that don't fit go into the » menu. */
function fitToolbar() {
  for (const b of toolButtons) b.classList.remove("over");
  more.hidden = true;
  const right = bar.getBoundingClientRect().right - 40;
  let over = false;
  for (const b of toolButtons) if (!b.parentElement.hidden && b.getBoundingClientRect().right > right) { b.classList.add("over"); over = true; }
  more.hidden = !over;
}
new ResizeObserver(fitToolbar).observe(bar);
const refreshTools = () => { for (const b of toolButtons) { b.disabled = !!b.cmd.off?.(); b.classList.toggle("on", !!b.cmd.on?.()); } };
for (const e of ["pointerup", "keyup"]) addEventListener(e, () => requestAnimationFrame(refreshTools));

// ---- the finder: functions, addresses and commands in one box ----

const row = () => listing.rows.find((r) => r.a === sel);
let found = [], pick = 0, search = 0;
async function look() {
  const mine = ++search, q = $("goto-input").value.trim(), low = q.toLowerCase();
  const commands = COMMAND_LIST.filter((c) => !c.sub && (!q || c.name.toLowerCase().includes(low) || c.menu.toLowerCase().includes(low)) && !c.off?.()).map((c) => ({ name: c.name.replace("…", ""), side: keys(c.keys) || c.menu.replace("/", " ▸ "), act: c.act, pic: c.icon }));
  const functions = q && info ? (await ask({ do: "list", what: "functions", filter: q, limit: 40 }, true).catch(() => ({ rows: [] }))).rows.sort((a, b) => (b.name.toLowerCase() === low) - (a.name.toLowerCase() === low) || a.name.length - b.name.length).map((f) => ({ name: f.name, side: f.addr, pic: f.thunk ? "import" : "function", act: () => go(f.addr) })) : [];
  if (mine !== search) return;
  const address = /^(0x)?[0-9a-f]{3,16}$/i.test(q) && !functions.some((f) => f.name === q) ? [{ name: `Go to address ${q}`, side: "", pic: "right", act: () => go(q) }] : [];
  found = [...address, ...functions, ...commands].slice(0, 80);
  pick = 0;
  paintFound();
}
function paintFound() {
  $("found").replaceChildren(...found.map((f, i) => { const li = el("li", "", icon(f.pic || "right"), el("span", "", clean(f.name)), el("span", "mono", f.side)); li.setAttribute("role", "option"); li.setAttribute("aria-selected", String(i === pick)); li.addEventListener("click", () => choice(i)); return li; }));
  $("found").children[pick]?.scrollIntoView({ block: "nearest" });
}
function choice(i) { const f = found[i]; $("finder").close(); if (f) quiet(Promise.resolve(f.act())); }
function openFinder() { $("goto-input").value = ""; openDialog($("finder"), $("find").offsetWidth ? $("find") : null); look(); }
$("find").addEventListener("click", openFinder);
$("goto-input").addEventListener("input", look);
$("goto-input").addEventListener("keydown", (e) => { const d = { ArrowDown: 1, ArrowUp: -1 }[e.key]; if (d && found.length) { e.preventDefault(); pick = (pick + d + found.length) % found.length; paintFound(); } });
$("goto").addEventListener("submit", async (e) => { e.preventDefault(); await look(); choice(pick); });

/** Whether a key event is `keys`, as commands write them: "Ctrl Shift Z". */
function pressed(e, k) {
  const parts = k.split(" "), key = parts.pop();
  const symbol = key.length === 1 && !/[A-Za-z0-9]/.test(key);
  if ((e.ctrlKey || e.metaKey) !== parts.includes("Ctrl") || e.altKey !== parts.includes("Alt")) return false;
  // Shift makes some symbols ("?"), so it only counts where it is named.
  if (!symbol && e.shiftKey !== parts.includes("Shift")) return false;
  // Letters and digits by position: Alt changes what they type on a Mac.
  if (/^[A-Z]$/.test(key)) return e.code === "Key" + key;
  if (/^[0-9]$/.test(key)) return e.code === "Digit" + key;
  if (key === "=") return e.key === "=" || e.key === "+";
  return e.key === key;
}

addEventListener("keydown", (e) => {
  if ($("finder").open || $("prompt").open || document.querySelector("dialog[open]") || document.querySelector(".rx-pop:popover-open:not(.rx-peek)")) return;
  const typing = e.target.matches?.("input, textarea, select");
  const c = COMMAND_LIST.find((c) => c.keys && pressed(e, c.keys));
  if (!c) {
    // Back and forward as a browser has them, in every keymap.
    const step = typing || !info ? null : e.key === "Backspace" || (e.altKey && e.key === "ArrowLeft") || e.key === "BrowserBack" ? back : (e.altKey && e.key === "ArrowRight") || e.key === "BrowserForward" ? forward : null;
    if (step) { e.preventDefault(); quiet(step()); }
    return;
  }
  // In a field, only keys with Ctrl or Alt reach commands.
  if (typing && !e.ctrlKey && !e.metaKey && !e.altKey) return;
  e.preventDefault();
  if (!c.off?.()) quiet(Promise.resolve(c.act()));
});

// ---- right-click menus and hover cards ----

const copy = (text) => navigator.clipboard?.writeText(text).then(() => toast("Copied", { icon: "copy", kind: "good", ms: 1600 }), () => {});
function codeMenu(at, where = "listing") {
  const r = row();
  if (!r?.m && where === "listing") return;
  // Follow first, then every command for this view, grouped by its menu.
  const items = where === "hex" ? [] : [{ icon: "right", name: r?.f === "call" ? `Go to ${clean(r.c || r.t || "")}` : "Follow", keys: "Enter", off: !r?.t, act: () => quiet(go(r.t)) }];
  let group = null;
  for (const c of COMMAND_LIST.filter((c) => c.ctx?.includes(where) && !c.off?.())) {
    const top = c.menu.split("/")[0];
    if (top !== group) { items.push(null); group = top; }
    items.push({ icon: c.icon, name: c.name.replace("…", ""), keys: c.keys, act: c.act });
  }
  menu(at, items, where === "pseudo" ? "Pseudo-C" : where === "hex" ? "Bytes" : "Instruction");
}
hex.root.addEventListener("contextmenu", (e) => {
  const i = hex.at(e);
  if (i < 0) return;
  e.preventDefault();
  const k = Number(e.target.closest?.("[data-k]")?.dataset.k || 0);
  sel = "0x" + (BigInt("0x" + hex.rows[i].a) + BigInt(k)).toString(16);
  hex.select(i);
  codeMenu({ x: e.clientX, y: e.clientY }, "hex");
});
/** The radial menu on code: the eight things done most to an instruction. */
function marking(at) {
  const r = row();
  if (!r?.m) return codeMenu(at);
  markingMenu(at, [
    { icon: "rename", name: "Rename", off: !fn, act: () => promptRename(fn.addr) },
    { icon: "comment", name: "Comment", act: () => promptComment(sel) },
    { icon: "right", name: r.t ? "Follow" : "Go to", act: () => (r.t ? quiet(go(r.t)) : openFinder()) },
    { icon: "xref", name: "References", act: () => quiet(references(r.t || sel)) },
    { icon: "more", name: "More…", act: () => codeMenu(at) },
    { icon: "breakpoint", name: dbg.stops.has(sel) ? "Clear breakpoint" : "Breakpoint", act: () => dbg.toggle(sel) },
    { icon: "back", name: "Back", off: !trail.length, act: () => quiet(back()) },
    { icon: "copy", name: "Copy address", act: () => copy(sel) },
  ]);
}
// ---- what to do with an item in a list ----

/** What clicking an item does: code opens; data and imports do what the analyst chose. */
const clickCode = () => kept.ui?.clickCode || "open", clickData = () => kept.ui?.clickData || "menu";
async function openItem(r) {
  const w = await ask({ do: "locate", q: r.addr });
  const pick = w.kind === "code" ? clickCode() : clickData();
  if (pick === "menu") {
    const row = list.root.querySelector(".row.sel");
    return itemMenu(row ? row.getBoundingClientRect() : { x: innerWidth / 3, y: innerHeight / 3 }, r, w);
  }
  return go(r.addr, w.kind === "code" ? undefined : pick);
}
/** Everything that can be done with one item: the ⋯ button and right-click. */
async function itemMenu(at, r, w) {
  if (r.project) return menu(at, [
    { icon: "open", name: "Open", keys: "Enter", off: r.active, act: () => quiet(work.switchTo(r.addr)) },
    { icon: "info", name: "Properties", off: !r.active, act: () => C.fileInfo.act() },
    null,
    { icon: "minus", name: "Remove from the project…", act: () => quiet(work.removeFile(r.addr, r.name)) },
  ], "File");
  w ||= await ask({ do: "locate", q: r.addr }, true).catch(() => ({ kind: "data", addr: r.addr, name: r.name }));
  const a = w.addr, code = w.kind === "code", isText = which === "strings";
  const items = code ? [
    { icon: "read", name: "Open in the listing", keys: "Enter", act: () => quiet(go(a, "listing")) },
    { icon: "source", name: "Open in pseudo-C", act: () => quiet(go(a, "pseudo")) },
    { icon: "graph", name: "Open in the graph", act: () => quiet(go(a, "graph")) },
    { icon: "bytes", name: "Show its bytes", act: () => quiet(go(a, "bytes")) },
  ] : [
    { icon: "right", name: "Go to where it's used", act: () => quiet(go(a, "uses")) },
    { icon: "bytes", name: "Show its bytes", act: () => quiet(go(a, "bytes")) },
    { icon: "type", name: "Show its value", off: w.kind === "import", act: () => quiet(ask({ do: "data", addr: a }).then((d) => (d.value ? work.showValue(d) : work.typeGlobal(a)))) },
  ];
  items.push(
    { icon: "xref", name: "References to it", act: () => quiet(go(a, "refs")) },
    null,
    { icon: "rename", name: "Rename…", act: () => prompt(`Name for ${a} (empty restores the original)`, w.name === r.name && r.named !== false ? r.name : "", (v) => rename(a, v)) },
    { icon: "comment", name: "Comment…", act: () => promptComment(a) },
    { icon: "bookmark", name: "Bookmark…", act: () => work.bookmark(a) },
    { icon: "type", name: "Set its type…", off: code || w.kind === "import", act: () => quiet(work.typeGlobal(a)) },
    { icon: "string", name: "Make it a string", off: code || w.kind === "import", act: () => { sel = a; quiet(makeString(false)); } },
    { icon: "undefined", name: "Undefine", off: which !== "data", act: () => quiet(defineData("", a)) },
    null,
    { icon: "copy", name: isText ? "Copy the text" : "Copy the name", act: () => copy(r.name) },
    { icon: "copy", name: "Copy the address", act: () => copy(a) },
    null,
    { icon: "options", name: "When I click an item…", act: () => prefs.open("workspace") },
  );
  menu(at, items, isText ? "String" : code ? "Function" : w.kind === "import" ? "Import" : "Item");
}
for (const [v, open_] of [[listing, codeMenu], [pseudo, codeMenu], [list, null]]) v.root.addEventListener("contextmenu", (e) => {
  const i = v.at(e), r = v.rows[i >= 0 ? i : v.sel];
  if (!r) return;
  e.preventDefault();
  // The menu key has no pointer position; open beside the row instead.
  const at = e.clientX || e.clientY ? { x: e.clientX, y: e.clientY } : v.root.querySelector(".row.sel, .row.pc")?.getBoundingClientRect();
  // With a pointer, code gets the ring of actions; the menu key gets the list.
  if (open_) { if (i >= 0 && r.a) choose(r.a, v === listing ? "listing" : "pseudo"); (e.clientX || e.clientY ? marking : (p) => open_(p, v === listing ? "listing" : "pseudo"))(at); } else { v.select(i >= 0 ? i : v.sel, false); quiet(itemMenu(at, r)); }
});
peek("[data-go]", async (t) => {
  const p = await ask({ do: "peek", addr: t.dataset.go }, true), pic = { function: "function", import: "import", string: "string", code: "read", data: "bytes" }[p.kind];
  const head = el("div", "peek-head rx-rise", icon(pic), el("b", "", clean(p.name)), el("span", "dim", p.kind === "function" ? `${p.size} bytes · ${p.refs} reference${p.refs === 1 ? "" : "s"}` : p.kind === "import" ? "from another library" : p.region || p.kind));
  const out = el("div", "", head);
  if (p.lines) { const pre = el("div", "peek-code rx-rise"); for (const [i, l] of p.lines) pre.append(el("div", "", ...spans(paintC({ i, t: l }, {})))); if (p.total > p.lines.length) pre.append(el("div", "dim", `${p.total - p.lines.length} more lines`)); out.append(pre); }
  if (p.text) out.append(el("div", "rx-rise " + (p.kind === "string" ? "str" : ""), p.kind === "string" ? JSON.stringify(p.text) : clean(p.text)));
  if (p.bytes) out.append(el("div", "rx-rise", ...p.bytes.match(/../g).map((x) => el("span", shade(x), x + " "))));
  return out;
});

for (const b of $("views").querySelectorAll("button")) b.addEventListener("click", () => setView(b.dataset.view));
for (const b of document.querySelectorAll("[data-list]")) b.addEventListener("click", () => {
  which = b.dataset.list;
  fresh = true;
  for (const o of document.querySelectorAll("[data-list]")) o.setAttribute("aria-selected", String(o === b));
  moreTab.setAttribute("aria-selected", "false");
  moreTab.querySelector("span").textContent = "More";
  quiet(fill());
});
$("filter").addEventListener("input", () => quiet(fill()));
for (const i of document.querySelectorAll("input")) i.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("prompt").open && !$("finder").open) i.blur(); });

// ---- opening and saving ----

async function show(i) {
  info = i;
  order = null;
  trail = []; ahead = []; fn = null; sel = null; pc = null; selVar = null;
  dbg.reset();
  $("welcome").hidden = true;
  const first = $("desk").hidden;
  $("desk").hidden = $("band").hidden = false;
  if (first) { enter($("band"), { y: -20 }); stagger([$("where-bar"), $("dockhost")], 90, { y: 50, delay: 60 }); }
  if (!dock.ready) setView(view);
  $("file").replaceChildren(el("span", "", ), el("b", "", clean(i.title)), el("span", "", `${i.format} · ${i.arch} · ${i.size.toLocaleString()} bytes`));
  $("file").firstChild.id = "project-name";
  projectHeader(work.project);
  sectionsMenu.length = 0;
  sectionsMenu.push(...i.regions.map((r) => ({ name: `${r.name}  ${r.addr}`, icon: r.code ? "code" : "data", act: () => quiet(go(r.addr)) })));
  band.set(await ask({ do: "map", bins: 1400 }));
  document.title = `${clean(i.title)} · repX`;
  $("filter").value = "";
  pane("details");
  await fill();
  if (i.start) { await load(i.start, i.start); await references(i.start); }
  if (which === "project") quiet(fill());
  status(`${i.functions.toLocaleString()} functions, ${i.imports} imports`);
  // The first file powers the workspace on; later ones just load.
  play(first ? "boot" : "open");
}
async function open(file) {
  if (!file) return;
  const t0 = performance.now(), tick = setInterval(() => status(`Analyzing ${file.name}… ${Math.round((performance.now() - t0) / 1000)} s`), 1000);
  status(`Reading ${file.name}…`);
  try { await opening(file); } finally { clearInterval(tick); }
}
async function opening(file) {
  $("why").textContent = "";
  const r = await api.open(file).catch((e) => ({ error: e.message }));
  if (r.error) { status(r.error); $("why").textContent = r.error; return; }
  if (work.project) await work.refreshProject();
  await quiet(show(r));
}
for (const id of ["open", "open-2"]) $(id).addEventListener("click", () => $("picker").click());
/** Several files go into the project one after another; the last stays open. */
async function openAll(files) {
  for (const f of files) await open(f);
}
$("picker").addEventListener("change", (e) => { quiet(openAll([...e.target.files])); e.target.value = ""; });
$("save").dataset.sound = "save";
$("save").addEventListener("click", async () => {
  const a = el("a"), url = URL.createObjectURL(await api.exported());
  a.href = url;
  a.download = info.title.replace(/(\.[^.]*)?$/, ".patched$1");
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
});
addEventListener("dragover", (e) => { e.preventDefault(); document.body.classList.add("drop"); });
addEventListener("dragleave", (e) => { if (!e.relatedTarget) document.body.classList.remove("drop"); });
addEventListener("drop", (e) => { e.preventDefault(); document.body.classList.remove("drop"); const all = [...e.dataTransfer.files]; quiet(openAll(work.project ? all : all.slice(0, 1))); });

try {
  api = await connect();
  const look = await api.settings();
  // The theme's own choices, and those that belong to this page.
  kept = look;
  desks = look.ui?.desks || {};
  view = DESKTOPS[look.ui?.view] ? look.ui.view : "read";
  const keep = () => api.keep(kept);
  // Theme and sound choices are kept together, each without losing the other.
  const remember = (s) => { kept = { ...kept, ...s }; keep(); };
  startThemes({ theme: look.theme, effects: look.effects, motion: look.motion, save: remember }, api.server ? null : DEFAULT.site);
  startSound({ sound: look.sound, volume: look.volume, typing: look.typing, save: remember });
  version = look.version || "";
  menuBar(document.body, MENUS, { extras: [soundButton(icon)] });
  $("find").querySelector("kbd").textContent = keys("Ctrl K");
  // What the page kept: keymap, toolbars, code size.
  if (look.ui?.keymap) setKeymap(look.ui.keymap); else setKeymap("repx");
  hiddenBars = new Set(look.ui?.toolbars || []);
  for (const g of $("toolbar").querySelectorAll(".group")) g.hidden = hiddenBars.has(g.dataset.bar);
  if (look.ui?.codeSize) zoom(look.ui.codeSize - codeSize);
  customKeys = look.ui?.keys || {};
  setKeymap(keymap);
  refreshTools();
  fitToolbar();
  $("themes").addEventListener("click", () => prefs.open("appearance"));
  for (const box of [$("views"), document.querySelector("#side .tabs")]) flowTabs(box);
  tips();
  pointerLight();
  await work.refreshProject();
  quiet(refreshRecent());
  const i = await api.call({ do: "info" });
  if (!i.error) await quiet(show(i));
  else {
    fluid($("welcome-fluid"));
    stagger(document.querySelectorAll("#welcome .card > *"), 70, { y: 26 });
    quiet(work.welcome($("welcome").querySelector(".card")));
  }
  // The desktop window waits for this before closing asks the page.
  SHELL?.postMessage(JSON.stringify({ do: "ready", commands: COMMAND_LIST.length }));
} catch (e) {
  $("why").textContent = "The analysis engine could not start: " + e.message;
}
