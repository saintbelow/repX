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
import { attachPicker, setEffects, setMotion, setTheme, startThemes } from "./theme.js";
import { DEFAULT, THEMES } from "./themes.js";
import { Work } from "./work.js";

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
  keep(settings) { fetch("api/settings", { method: "POST", headers: { ...this.headers, "Content-Type": "application/json" }, body: JSON.stringify(settings) }); }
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
    root.addEventListener("click", (e) => { const i = this.at(e); if (i >= 0) pick(i, e.target.closest(".link") ? "link" : e.target.closest(".g") ? "gutter" : "click", e.target.closest(".link")); });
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

const PICS = { strings: "string", imports: "import", exports: "external", sections: "sections", symbols: "note", bookmarks: "bookmark", comments: "comment", project: "file" };
const list = new VList($("list"), (r) => {
  const label = which === "strings" ? JSON.stringify(r.name) : r.name;
  const pic = r.thunk ? "import" : PICS[which] || "function";
  const side = r.refs ? "×" + r.refs : r.size != null ? r.size.toLocaleString() : r.where ? r.where : r.active ? "open" : "";
  const e = el("div", r.active ? "on" : "", icon(pic, which === "strings" ? "s" : which === "imports" || r.thunk ? "i" : r.named === false ? "u" : "c"), el("span", "a", which === "project" ? "" : r.addr.slice(2)), el("span", "n" + (which === "strings" ? " str" : r.named === false ? " dim" : ""), clean(label)), el("span", "dim", clean(side)));
  e.title = clean(r.name) + (r.where ? ` · ${r.where}` : "") + (r.perms ? ` · ${r.perms} · ${r.kind}` : "");
  return e;
}, (i, how) => {
  list.select(i);
  if (how === "key") return;
  const r = list.rows[i];
  if (r.project) quiet(work.switchTo(r.addr).catch((e) => toast(e.message, { icon: "warn", kind: "bad" })));
  else quiet(go(r.addr));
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

const hex = new VList($("hex"), (r) => el("div", "", el("span", "a", r.a.padStart(9) + "  "), ...r.b.map((x, k) => el("span", shade(x), x + (k === 7 ? "  " : " "))), "   ".repeat(16 - r.b.length) + " ", ...r.b.map((x) => { const c = parseInt(x, 16); return el("span", shade(x), c >= 32 && c < 127 ? String.fromCharCode(c) : "."); })), (i) => { hex.select(i); sel = "0x" + hex.rows[i].a; details(); });

async function showHex(addr) {
  const r = await ask({ do: "hex", addr, len: 65536 });
  const base = big(r.addr), rows = [];
  for (let i = 0; i < r.bytes.length; i += 32) {
    rows.push({ a: (base + BigInt(i / 2)).toString(16), b: r.bytes.slice(i, i + 32).match(/../g) });
  }
  hexAt = addr;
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
  if (shownPane === "calls") quiet(work.showCalls());
  choose(listing.rows.some((r) => r.a === at) ? at : fn.addr, "load");
}
function heading() {
  $("name").textContent = fn.name;
  const n = fn.blocks.reduce((s, b) => s + b.insns.length, 0);
  $("facts").textContent = `${fn.addr} · ${n.toLocaleString()} instructions · ${fn.blocks.length} blocks · complexity ${fn.complexity} · ${fn.refs} reference${fn.refs === 1 ? "" : "s"}`;
}

async function go(q) {
  const w = await ask({ do: "locate", q });
  if (fn) trail.push({ f: fn.addr, at: sel, view });
  ahead = [];
  if (w.kind === "import") { trail.pop(); sel = w.addr; await references(w.addr); return; }
  if (w.kind === "data") { setView("hex"); await showHex(w.addr); sel = w.addr; details(); await references(w.addr); return; }
  if (view === "hex") setView("read");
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
function setView(v) {
  const from = view;
  view = v;
  for (const b of $("views").querySelectorAll("button")) b.setAttribute("aria-pressed", String(b.dataset.view === v));
  document.body.dataset.view = v;
  const split = v === "read" || v === "debug";
  $("listing").hidden = $("pseudo").hidden = document.querySelector("[data-resize=listing]").hidden = !split;
  $("graph").hidden = v !== "graph";
  $("hex").hidden = v !== "hex";
  if (v === "graph" && fn) { graph.born = performance.now(); graph.home(); if (sel) graph.reveal(sel); }
  $("run").hidden = !dbg.active;
  $("dock").hidden = !(dbg.active && v === "debug");
  if (v === "debug") dbg.describe();
  if (v !== from) {
    // The new view arrives from the side its tab is on.
    const order = ["read", "graph", "hex", "debug"], x = order.indexOf(v) > order.indexOf(from) ? 44 : -44;
    for (const id of ["listing", "pseudo", "graph", "hex"]) if (!$(id).hidden && !(from === "debug" && v === "read") && !(from === "read" && v === "debug")) enter($(id), { x, y: 0 });
    if (v === "debug" || from === "debug") { stagger([...$("pane-details").children].filter((e) => e.offsetHeight), 55, { x: 30, y: 0 }); if (!$("dock").hidden) enter($("dock"), { y: 60 }); }
  }
  if (v === "hex") quiet(showHex(sel || hexAt || fn?.addr || info.regions[0]?.addr)); else if (fn) heading();
}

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
  shownRefs = addr;
  const box = $("refs");
  box.replaceChildren(title("xref", `${r.rows.length} reference${r.rows.length === 1 ? "" : "s"} to `, r.name));
  box.append(el("ul", "", ...r.rows.slice(0, 200).map((x) => el("li", "", jump(x.from, `${x.name}+0x${x.offset.toString(16)}`), el("span", "dim", " " + x.kind)))));
  if (r.rows.length > 200) box.append(el("p", "dim", `${r.rows.length - 200} more not shown`));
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
  await Promise.all([fill(), load(fn.addr, sel)]);
  status(`${addr} is now ${r.name}`);
  toast(`Now called ${clean(r.name)}`, { icon: "rename", kind: "good" });
}

// ---- the right-hand panels ----

// More panels beside Details, each filled when shown.
const PANES = [["types", "Types", "type", () => work.showTypes()], ["calls", "Calls", "tree", () => work.showCalls()], ["results", "Found", "search", () => work.showResults()], ["findings", "Findings", "shield", () => work.showFindings()]];
for (const [id, label, pic] of PANES) {
  const b = el("button", "", icon(pic), label);
  b.setAttribute("role", "tab");
  b.dataset.pane = id;
  b.setAttribute("aria-selected", "false");
  b.setAttribute("aria-controls", "pane-" + id);
  $("info-tabs").append(b);
  const p = el("div", "pane");
  p.id = "pane-" + id;
  p.setAttribute("role", "tabpanel");
  p.hidden = true;
  $("info").append(p);
}
let shownPane = "details";
function pane(name) {
  shownPane = name;
  for (const b of $("info-tabs").querySelectorAll("button")) b.setAttribute("aria-selected", String(b.dataset.pane === name));
  for (const p of ["details", ...PANES.map((x) => x[0])]) { const e = $("pane-" + p), was = e.hidden; e.hidden = p !== name; if (was && !e.hidden) enter(e, { y: 14 }); }
  PANES.find((x) => x[0] === name)?.[3]();
  return $("pane-" + name);
}
for (const b of $("info-tabs").querySelectorAll("button")) b.addEventListener("click", () => pane(b.dataset.pane));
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
const promptComment = (a) => prompt(`Comment at ${a}`, listing.rows.find((r) => r.a === a)?.n || "", async (v) => { work.note(await ask({ do: "comment", addr: a, text: v })); await load(fn.addr, a); });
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
const MORE = [["exports", "Exports", "external"], ["sections", "Sections", "sections"], ["symbols", "Symbols", "note"], ["bookmarks", "Bookmarks", "bookmark"], ["comments", "Comments", "comment"], ["project", "Project files", "project"]];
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
  projectChanged: (p) => { projectHeader(p); quiet(refreshRecent()); if (which === "project") quiet(fill()); },
  async reload() {
    if (fn) await load(fn.addr, sel).catch(() => load(info.start, info.start));
    await fill();
    if (shownPane !== "details") pane(shownPane);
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
function toWelcome() {
  info = null; fn = null; sel = null; selVar = null;
  for (const v of [listing, pseudo, list]) v.set([]);
  $("desk").hidden = $("band").hidden = true;
  $("welcome").hidden = false;
  $("file").replaceChildren();
  document.title = "repX";
  quiet(work.welcome($("welcome").querySelector(".card")));
}

// Every command, written once. The menu bar, the toolbar and the finder are
// all made from these, so a command shows the same name and keys everywhere.
const C = {
  newProject: { name: "New project…", icon: "project", off: () => !work.canProject, act: () => work.newProject() },
  openProject: { name: "Open project…", keys: "Ctrl Shift O", icon: "project", off: () => !work.canProject, act: () => quiet(work.openProject()) },
  renameProject: { name: "Rename project…", icon: "rename", off: () => !work.project, act: () => work.renameProject() },
  closeProject: { name: "Close project", icon: "close", off: () => !work.project, act: () => quiet(work.closeProject()) },
  open: { get name() { return work?.project ? "Add a file to the project…" : "Open a file…"; }, keys: "Ctrl O", icon: "open", act: () => $("picker").click() },
  exportC: { name: "Pseudo-C (.c)", icon: "export", off: noFile, act: () => quiet(work.export("c")) },
  exportAsm: { name: "Listing (.asm)", icon: "export", off: noFile, act: () => quiet(work.export("asm")) },
  exportMap: { name: "Address map (.map)", icon: "export", off: noFile, act: () => quiet(work.export("map")) },
  exportNames: { name: "Names, comments and types (.json)", icon: "export", off: noFile, act: () => quiet(work.export("names")) },
  importNames: { name: "Take names and types from a file…", icon: "open", off: noFile, act: () => work.importNames() },
  editUndo: { name: "Undo", keys: "Ctrl Z", icon: "undo", off: noFile, act: () => quiet(work.undo()) },
  editRedo: { name: "Redo", keys: "Ctrl Shift Z", icon: "redo", off: noFile, act: () => quiet(work.redo()) },
  setType: { get name() { return varAt() ? `Set type of ${selVar}…` : "Edit function signature…"; }, keys: "Y", icon: "type", off: noFn, act: () => (varAt() ? work.variable(varAt(), "type") : work.signature()) },
  signature: { name: "Edit function signature…", icon: "function", off: noFn, act: () => work.signature() },
  renameVar: { name: "Rename variable…", icon: "rename", off: () => !varAt(), act: () => work.variable(varAt(), "name") },
  declare: { name: "Declare types…", keys: "Shift F1", icon: "type", off: noFile, act: () => work.declareTypes() },
  typeGlobal: { name: "Set the type of data here…", icon: "bytes", off: noSel, act: () => quiet(work.typeGlobal(sel)) },
  bookmark: { name: "Bookmark…", keys: "Alt M", icon: "bookmark", off: noSel, act: () => work.bookmark(sel) },
  nextMark: { name: "Next bookmark", keys: "Ctrl M", icon: "down", off: noFile, act: () => quiet(work.nextMark(1)) },
  prevMark: { name: "Previous bookmark", keys: "Ctrl Shift M", icon: "left", off: noFile, act: () => quiet(work.nextMark(-1)) },
  makeFunc: { name: "Make a function here", keys: "Shift P", icon: "function", off: () => !sel || fn?.addr === sel, act: () => quiet(work.makeFunction(sel)) },
  forward: { name: "Forward", keys: "Ctrl Enter", icon: "right", off: () => !ahead.length, act: () => quiet(forward()) },
  callTree: { name: "Callers and callees", icon: "tree", off: noFn, act: () => pane("calls") },
  searchBytes: { name: "Bytes…", keys: "Alt B", icon: "bytes", off: noFile, act: () => work.search("bytes") },
  searchText: { name: "Text…", keys: "Alt T", icon: "string", off: noFile, act: () => work.search("text") },
  searchValue: { name: "Number…", keys: "Alt I", icon: "search", off: noFile, act: () => work.search("value") },
  searchInsn: { name: "Instruction text…", keys: "Alt S", icon: "read", off: noFile, act: () => work.search("insn") },
  nextResult: { name: "Next result", keys: "F3", icon: "down", off: () => !work.results?.rows.length, act: () => quiet(work.step(1)) },
  prevResult: { name: "Previous result", keys: "Shift F3", icon: "left", off: () => !work.results?.rows.length, act: () => quiet(work.step(-1)) },
  exps: { name: "Exports", icon: "external", off: noFile, act: () => showList("exports") },
  secs: { name: "Sections", icon: "sections", off: noFile, act: () => showList("sections") },
  syms: { name: "Symbols", icon: "note", off: noFile, act: () => showList("symbols") },
  marks: { name: "Bookmarks", icon: "bookmark", off: noFile, act: () => showList("bookmarks") },
  notes: { name: "Comments", icon: "comment", off: noFile, act: () => showList("comments") },
  files: { name: "Files in the project", icon: "project", off: () => !work.project, act: () => showList("project") },
  detailsPane: { name: "Details", icon: "info", off: noFile, act: () => pane("details") },
  typesPane: { name: "Types", icon: "type", off: noFile, act: () => pane("types") },
  resultsPane: { name: "Search results", icon: "search", off: noFile, act: () => pane("results") },
  findingsPane: { name: "Findings", icon: "shield", off: noFile, act: () => pane("findings") },
  save: { name: "Save patched copy…", keys: "Ctrl S", icon: "save", off: () => $("save").hidden, act: () => $("save").click() },
  hash: { name: "Copy file hash", icon: "copy", off: noFile, act: () => copy(info.hash) },
  rename: { get name() { return varAt() ? `Rename ${selVar}…` : "Rename…"; }, keys: "N", icon: "rename", off: noFn, act: () => (varAt() ? work.variable(varAt(), "name") : promptRename(fn.addr)) },
  comment: { name: "Comment…", keys: ";", icon: "comment", off: noSel, act: () => promptComment(sel) },
  bytes: { name: "Edit bytes…", icon: "patch", off: () => !row(), act: () => promptBytes(sel, row().b) },
  invert: { name: "Invert jump", icon: "invert", off: () => row()?.f !== "branch", act: () => quiet(patch({ addr: sel, invert: true })) },
  nop: { name: "Remove instruction", icon: "nop", off: () => !row(), act: () => quiet(patch({ addr: sel, nop: true })) },
  undo: { name: "Undo last patch", icon: "undo", off: () => $("save").hidden, act: () => quiet(patch(null)) },
  copyAddr: { name: "Copy address", icon: "copy", off: noSel, act: () => copy(sel) },
  copyInsn: { name: "Copy instruction", icon: "copy", off: () => !row(), act: () => copy(`${row().m} ${row().o}`.trim()) },
  copyName: { name: "Copy function name", icon: "copy", off: noFn, act: () => copy(fn.name) },
  goto: { name: "Go to…", keys: "G", icon: "right", off: noFile, act: openFinder },
  back: { name: "Back", keys: "Esc", icon: "back", off: () => !trail.length, act: () => quiet(back()) },
  entry: { name: "Entry point", icon: "go", off: () => !info?.entry, act: () => quiet(go(info.entry)) },
  main: { name: "main", icon: "function", off: noFile, act: () => quiet(go("main")) },
  next: { name: "Next function", keys: "]", icon: "down", off: noFn, act: () => quiet(neighbour(1)) },
  prev: { name: "Previous function", keys: "[", icon: "left", off: noFn, act: () => quiet(neighbour(-1)) },
  refs: { name: "References to this", keys: "X", icon: "xref", off: noFn, act: () => quiet(references(row()?.t || sel || fn.addr)) },
  find: { name: "Find anything…", keys: "Ctrl K", icon: "search", act: openFinder },
  filter: { name: "Filter the list", keys: "/", icon: "filter", off: noFile, act: () => $("filter").focus() },
  funcs: { name: "Functions", icon: "function", off: noFile, act: () => showList("functions") },
  strs: { name: "Strings", icon: "string", off: noFile, act: () => showList("strings") },
  imps: { name: "Imports", icon: "import", off: noFile, act: () => showList("imports") },
  read: { name: "Read", keys: "1", icon: "read", on: () => view === "read", off: noFile, act: () => setView("read") },
  graph: { name: "Graph", keys: "2", icon: "graph", on: () => view === "graph", off: noFile, act: () => setView("graph") },
  hex: { name: "Bytes", keys: "3", icon: "bytes", on: () => view === "hex", off: noFile, act: () => setView("hex") },
  debug: { name: "Debug", keys: "4", icon: "debug", on: () => view === "debug", off: noFile, act: () => setView("debug") },
  emulate: { name: "Emulate this function", icon: "emulate", off: noFn, act: () => { setView("debug"); return dbg.start("emulate"); } },
  go: { name: "Continue", keys: "F9", icon: "go", off: idle, act: debugging("go") },
  pause: { name: "Pause", keys: "P", icon: "pause", off: idle, act: debugging("pause") },
  step: { name: "Step into", keys: "F7", icon: "into", off: idle, act: debugging("step") },
  over: { name: "Step over", keys: "F8", icon: "over", off: idle, act: debugging("over") },
  out: { name: "Step out", keys: "Ctrl F9", icon: "out", off: idle, act: debugging("out") },
  stepBack: { name: "Step back", keys: "Shift F7", icon: "back", off: idle, act: debugging("back") },
  rewind: { name: "Rewind", keys: "Shift F9", icon: "rewind", off: idle, act: debugging("rewind") },
  breakpoint: { name: "Toggle breakpoint", keys: "F2", icon: "breakpoint", off: noSel, act: () => dbg.toggle(sel) },
  runTo: { name: "Run to here", keys: "F4", icon: "go", off: () => idle() || !sel, act: () => dbg.act("to", { addr: sel }) },
  end: { name: "End the session", icon: "stop", off: idle, act: () => dbg.act("stop") },
  sound: { name: "Sound", icon: "sound", on: soundOn, act: () => setSound(!soundOn()) },
  typing: { name: "Typing clicks", icon: "keyboard", on: typingClicks, act: () => setTyping(!typingClicks()) },
  motion: { name: "Liquid motion", icon: "liquid", on: moving, act: () => setMotion(!moving()) },
  effects: { name: "Scanlines and glow", icon: "effects", on: () => root.dataset.effects === "on", act: () => setEffects(root.dataset.effects !== "on") },
  system: { name: "Follow the system", icon: "system", act: () => setTheme(null) },
  appearance: { name: "Appearance…", icon: "theme", act: () => $("themes").click() },
  shortcuts: { name: "Keyboard shortcuts", keys: "?", icon: "keyboard", act: () => shortcuts() },
  about: { name: "About repX", icon: "info", act: () => sheet("About repX", el("p", "", `repX ${version}: a disassembler, decompiler and debugger that steps both ways, for programs, libraries and object files.`), el("p", "dim", "MIT-licensed. Analyse only what you own or may examine.")) },
};
const themeMenu = [C.system, ...THEMES.flatMap((t) => [null, ...t.palettes.map((p) => ({ name: `${t.label}: ${p.label}`, on: () => root.dataset.palette === p.id, act: () => setTheme(p.id) }))])];
const recentMenu = [{ name: "None yet", off: () => true }];
const MENUS = [
  { name: "repX", app: true, items: [C.about, null, C.appearance, { name: "Theme", icon: "theme", sub: themeMenu }, null, C.sound, C.typing, C.motion, C.effects, null, C.shortcuts] },
  { name: "File", icon: "file", items: [C.newProject, C.openProject, { name: "Recent projects", icon: "project", sub: recentMenu }, C.renameProject, C.closeProject, null, C.open, C.save, null, { name: "Export", icon: "export", sub: [C.exportC, C.exportAsm, C.exportMap, C.exportNames] }, C.importNames, null, C.hash] },
  { name: "Edit", icon: "rename", items: [C.editUndo, C.editRedo, null, C.rename, C.renameVar, C.setType, C.signature, C.comment, C.bookmark, null, C.makeFunc, C.typeGlobal, C.declare, null, C.bytes, C.invert, C.nop, C.undo, null, C.copyAddr, C.copyInsn, C.copyName] },
  { name: "Jump", icon: "go", items: [C.goto, C.back, C.forward, null, C.entry, C.main, C.next, C.prev, null, C.nextMark, C.prevMark, null, C.refs, C.callTree] },
  { name: "Search", icon: "search", items: [C.find, C.filter, null, C.searchBytes, C.searchText, C.searchValue, C.searchInsn, null, C.nextResult, C.prevResult] },
  { name: "View", icon: "window", items: [C.read, C.graph, C.hex, C.debug, null, { name: "Lists", icon: "function", sub: [C.funcs, C.strs, C.imps, C.exps, C.secs, C.syms, C.marks, C.notes, C.files] }, { name: "Panels", icon: "window", sub: [C.detailsPane, C.typesPane, C.callTree, C.resultsPane, C.findingsPane] }] },
  { name: "Debug", icon: "debug", items: [C.emulate, null, C.go, C.pause, C.step, C.over, C.out, C.stepBack, C.rewind, null, C.breakpoint, C.runTo, null, C.end] },
  { name: "Help", icon: "info", search: true, items: [C.shortcuts, C.about] },
];
const COMMANDS = Object.values(C);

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
  const rows = MENUS.flatMap((m) => m.items.filter((i) => i?.keys).map((i, k) => el("tr", k ? "" : "first", el("td", "dim", k ? "" : m.name), el("td", "", i.name.replace("…", "")), el("td", "", el("kbd", "", keys(i.keys))))));
  sheet("Keyboard shortcuts", el("table", "keys-table", ...rows), el("p", "dim", "F10 or Alt with a menu's letter opens the menus; Ctrl K finds anything."));
}

// The toolbar: the commands used most, in groups.
const TOOLS = [[C.back], [C.rename, C.comment, C.refs], [C.bytes, C.undo], [C.breakpoint, C.emulate]];
const toolButtons = [];
const tools = el("div", "", ...TOOLS.map((g) => el("div", "group", ...g.map((c) => {
  const b = el("button", "rx-key tool", icon(c.icon));
  b.type = "button";
  b.title = `${c.name.replace("…", "")}${c.keys ? ` [${keys(c.keys)}]` : ""}`;
  b.setAttribute("aria-label", c.name.replace("…", ""));
  b.addEventListener("click", () => c.act());
  b.cmd = c;
  toolButtons.push(b);
  return b;
}))));
tools.id = "tools";
$("views").after(tools);
const refreshTools = () => { for (const b of toolButtons) b.disabled = !!b.cmd.off?.(); };
for (const e of ["pointerup", "keyup"]) addEventListener(e, () => requestAnimationFrame(refreshTools));
const row = () => listing.rows.find((r) => r.a === sel);
let found = [], pick = 0, search = 0;
async function look() {
  const mine = ++search, q = $("goto-input").value.trim(), low = q.toLowerCase();
  const commands = COMMANDS.filter((c) => (!q || c.name.toLowerCase().includes(low)) && !c.off?.()).map((c) => ({ name: c.name.replace("…", ""), side: keys(c.keys), act: c.act, pic: c.icon }));
  const functions = q && info ? (await ask({ do: "list", what: "functions", filter: q, limit: 40 }, true).catch(() => ({ rows: [] }))).rows.sort((a, b) => (b.name.toLowerCase() === low) - (a.name.toLowerCase() === low) || a.name.length - b.name.length).map((f) => ({ name: f.name, side: f.addr, pic: f.thunk ? "import" : "function", act: () => go(f.addr) })) : [];
  if (mine !== search) return;
  const address = /^(0x)?[0-9a-f]{3,16}$/i.test(q) && !functions.some((f) => f.name === q) ? [{ name: `Go to address ${q}`, side: "", pic: "right", act: () => go(q) }] : [];
  found = [...address, ...functions, ...commands].slice(0, 60);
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
  if ((e.ctrlKey || e.metaKey) !== parts.includes("Ctrl") || e.shiftKey !== parts.includes("Shift") || e.altKey !== parts.includes("Alt")) return false;
  // Letters by position: Alt changes what the key types on a Mac.
  if (/^[A-Z]$/.test(key)) return e.code === "Key" + key;
  return e.key === key;
}
// Keys that need more than one finger, or that are new: the rest are below.
const BOUND = [C.open, C.save, C.openProject, C.editUndo, C.editRedo, C.setType, C.declare, C.bookmark, C.nextMark, C.prevMark, C.makeFunc, C.forward, C.searchBytes, C.searchText, C.searchValue, C.searchInsn, C.nextResult, C.prevResult];

addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); if (!$("finder").open) openFinder(); return; }
  // Commands with their own keys, before the browser takes them.
  const typing = e.target.matches?.("input, textarea") || document.querySelector("dialog[open]");
  const own = !typing && BOUND.find((c) => pressed(e, c.keys));
  if (own) { e.preventDefault(); if (!own.off?.()) quiet(Promise.resolve(own.act())); return; }
  if (!info || $("prompt").open || $("finder").open || document.querySelector(".rx-pop:popover-open:not(.rx-peek)")) return;
  const f = { F2: () => dbg.toggle(sel), F4: () => dbg.act("to", { addr: sel }), F7: () => dbg.act(e.shiftKey ? "back" : "step"), F8: () => dbg.act("over"), F9: () => dbg.act(e.shiftKey ? "rewind" : e.ctrlKey ? "out" : "go") }[e.key];
  if (f && (e.key === "F2" || dbg.active)) { e.preventDefault(); return quiet(Promise.resolve(f())); }
  if (e.target.matches("input") || e.metaKey || e.ctrlKey || e.altKey) return;
  const act = {
    g: openFinder, "/": () => $("filter").focus(),
    Escape: () => quiet(back()), Backspace: () => quiet(back()),
    x: () => quiet(references(row()?.t || sel || fn.addr)), n: () => C.rename.act(), ";": () => sel && promptComment(sel),
    p: () => dbg.active && dbg.act("pause"),
    "]": () => quiet(neighbour(1)), "[": () => quiet(neighbour(-1)), "?": shortcuts,
    1: () => setView("read"), 2: () => setView("graph"), 3: () => setView("hex"), 4: () => setView("debug"),
  }[e.key];
  if (act) { e.preventDefault(); act(); }
});

// ---- right-click menus and hover cards ----

const copy = (text) => navigator.clipboard?.writeText(text).then(() => toast("Copied", { icon: "copy", kind: "good", ms: 1600 }), () => {});
function codeMenu(at) {
  const r = row();
  if (!r?.m) return;
  menu(at, [
    { icon: "right", name: r.f === "call" ? `Go to ${clean(r.c || r.t || "")}` : "Follow", keys: "Enter", off: !r.t, act: () => quiet(go(r.t)) },
    { icon: "xref", name: "References", keys: "x", act: () => quiet(references(r.t || sel)) },
    { icon: "bytes", name: "Show as bytes", act: () => { setView("hex"); } },
    null,
    { icon: "breakpoint", name: dbg.stops.has(sel) ? "Remove breakpoint" : "Set breakpoint", keys: "F2", act: () => dbg.toggle(sel) },
    { icon: "go", name: "Run to here", keys: "F4", off: dbg.s?.status !== "stopped", act: () => dbg.act("to", { addr: sel }) },
    { icon: "emulate", name: "Emulate this function", off: dbg.active, act: () => { setView("debug"); quiet(Promise.resolve(dbg.start("emulate"))); } },
    null,
    { icon: "comment", name: "Comment", keys: ";", act: () => promptComment(sel) },
    { icon: "bookmark", name: "Bookmark", keys: "Alt M", act: () => work.bookmark(sel) },
    ...(varAt() ? [{ icon: "rename", name: `Rename ${clean(selVar)}`, keys: "N", act: () => work.variable(varAt(), "name") }, { icon: "type", name: `Set type of ${clean(selVar)}`, keys: "Y", act: () => work.variable(varAt(), "type") }] : []),
    { icon: "function", name: "Edit function signature", act: () => work.signature() },
    { icon: "function", name: "Make a function here", off: fn?.addr === sel, act: () => quiet(work.makeFunction(sel)) },
    null,
    { icon: "patch", name: "Edit bytes", act: () => promptBytes(sel, r.b) },
    { icon: "invert", name: "Invert jump", off: r.f !== "branch", act: () => quiet(patch({ addr: sel, invert: true })) },
    { icon: "nop", name: "Remove instruction", act: () => quiet(patch({ addr: sel, nop: true })) },
    null,
    { icon: "copy", name: "Copy address", act: () => copy(sel) },
    { icon: "copy", name: "Copy instruction", act: () => copy(`${r.m} ${r.o}`.trim()) },
  ], "Instruction");
}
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
const nameMenu = (at, addr, name) => menu(at, [
  { icon: "right", name: "Open", keys: "Enter", act: () => quiet(go(addr)) },
  { icon: "xref", name: "References", act: () => quiet(references(addr)) },
  { icon: "rename", name: "Rename", off: which !== "functions", act: () => prompt(`Name for ${addr} (empty restores the original)`, name, (v) => rename(addr, v)) },
  null,
  { icon: "copy", name: "Copy name", act: () => copy(name) },
  { icon: "copy", name: "Copy address", act: () => copy(addr) },
], "Item");
for (const [v, open_] of [[listing, codeMenu], [pseudo, codeMenu], [list, null]]) v.root.addEventListener("contextmenu", (e) => {
  const i = v.at(e), r = v.rows[i >= 0 ? i : v.sel];
  if (!r) return;
  e.preventDefault();
  // The menu key has no pointer position; open beside the row instead.
  const at = e.clientX || e.clientY ? { x: e.clientX, y: e.clientY } : v.root.querySelector(".row.sel, .row.pc")?.getBoundingClientRect();
  // With a pointer, code gets the ring of actions; the menu key gets the list.
  if (open_) { if (i >= 0 && r.a) choose(r.a, v === listing ? "listing" : "pseudo"); (e.clientX || e.clientY ? marking : open_)(at); } else { v.select(i >= 0 ? i : v.sel, false); nameMenu(at, r.addr, r.name); }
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

for (const g of document.querySelectorAll(".grip")) g.addEventListener("pointerdown", (e) => {
  g.setPointerCapture(e.pointerId);
  const id = g.dataset.resize, box = $(id), start = box.getBoundingClientRect().width, x = e.clientX, sign = id === "info" ? -1 : 1;
  const move = (m) => document.documentElement.style.setProperty("--" + id, Math.max(140, Math.min(innerWidth * 0.7, start + sign * (m.clientX - x))) + "px");
  g.addEventListener("pointermove", move);
  g.addEventListener("pointerup", () => g.removeEventListener("pointermove", move), { once: true });
});

// ---- opening and saving ----

async function show(i) {
  info = i;
  order = null;
  trail = []; ahead = []; fn = null; sel = null; pc = null; selVar = null;
  dbg.reset();
  $("welcome").hidden = true;
  const first = $("desk").hidden;
  $("desk").hidden = $("band").hidden = false;
  if (first) { enter($("band"), { y: -20 }); stagger([$("side"), $("center"), $("info")], 90, { y: 50, delay: 60 }); }
  $("file").replaceChildren(el("span", "", ), el("b", "", clean(i.title)), el("span", "", `${i.format} · ${i.arch} · ${i.size.toLocaleString()} bytes`));
  $("file").firstChild.id = "project-name";
  projectHeader(work.project);
  band.set(await ask({ do: "map", bins: 1400 }));
  document.title = `${clean(i.title)} · repX`;
  $("filter").value = "";
  if (view === "hex") setView("read");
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
  status(`Reading ${file.name}…`);
  $("why").textContent = "";
  const r = await api.open(file).catch((e) => ({ error: e.message }));
  if (r.error) { status(r.error); $("why").textContent = r.error; return; }
  if (work.project) await work.refreshProject();
  await quiet(show(r));
}
for (const id of ["open", "open-2"]) $(id).addEventListener("click", () => $("picker").click());
$("picker").addEventListener("change", (e) => { open(e.target.files[0]); e.target.value = ""; });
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
addEventListener("drop", (e) => { e.preventDefault(); document.body.classList.remove("drop"); open(e.dataTransfer.files[0]); });

try {
  api = await connect();
  const look = await api.settings();
  // The theme's own choices, and those that belong to this page.
  let kept = look;
  const keep = () => api.keep(kept);
  // Theme and sound choices are kept together, each without losing the other.
  const remember = (s) => { kept = { ...kept, ...s }; keep(); };
  startThemes({ theme: look.theme, effects: look.effects, motion: look.motion, save: remember }, api.server ? null : DEFAULT.site);
  startSound({ sound: look.sound, volume: look.volume, typing: look.typing, save: remember });
  version = look.version || "";
  menuBar(document.body, MENUS, { extras: [soundButton(icon)] });
  $("find").querySelector("kbd").textContent = keys("Ctrl K");
  refreshTools();
  attachPicker($("themes"), { motionBox: true });
  for (const box of [$("views"), document.querySelector("#side .tabs"), $("info-tabs")]) flowTabs(box);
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
} catch (e) {
  $("why").textContent = "The analysis engine could not start: " + e.message;
}
