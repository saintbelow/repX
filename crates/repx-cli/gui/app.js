// The repX workspace. All analysis happens in Rust behind one `call`; this
// file only shows results. Text from the binary is always set as text, never
// as markup.
import { Graph } from "./graph.js";
import { Band } from "./map.js";
import { Debugger, shade } from "./debug.js";
import { debugWindows } from "./debugwin.js";
import { fluid } from "./fluid.js";
import { ICON_SETS, currentIcons, enter, flowTabs, icon, menu, move, openDialog, peek, pointerLight, Runner, setIcons, stagger, tips, toast } from "./liquid.js";
import { keys, menuBar } from "./menubar.js";
import { radialMenu } from "./radial.js";
import { play, setSound, setTyping, soundButton, soundOn, startSound, typingClicks } from "./sound.js";
import { onTheme, setEffects, setMotion, setTheme, startThemes } from "./theme.js";
import { DEFAULT, THEMES } from "./themes.js";
import { dialog, Work } from "./work.js";
import { DESKTOP, hostCopy, hosted, hostMenus, look as hostLook, menusSoon, picked as hostPicked, post, serveHost } from "./native.js"; // the desktop window
import { Dock } from "./dock.js";
import { AREAS, COMMANDS as CATALOG, FEATURES, KEYMAPS, TARGETS, TOOLBARS } from "./catalog.js";
import { Prefs } from "./prefs.js";
import { ProjectHome } from "./project.js";
import { Views } from "./views.js";
import { Structure } from "./structure.js"; // formats
import { Analyzers } from "./analyzers.js"; // phase 4
import { Tools } from "./tools.js"; // phase 5
import { Ops } from "./ops.js"; // design: the console around the code
import { ProgramView, Ranges } from "./program.js"; // the whole program as one listing
import { Here } from "./here.js"; // one place in full
import { gallery, TABLES, Tables } from "./tables.js"; // the table windows
import { PARTS } from "./parts.js"; // parts in files of their own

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
    const r = await fetch("api/open?" + (file.grant ? "grant=" : "name=") + encodeURIComponent(file.grant || file.name), { method: "POST", headers: { ...this.headers, "Content-Type": "application/octet-stream" }, body: file.grant ? null : file });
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
let shellFull = false;
let api, info = null, fn = null, sel = null, pc = null, outside = null, view = "program", which = "functions", trail = [], ahead = [], hexAt = null, selVar = null;
const status = (s) => { $("status").textContent = s; };
/** The whole program's listing, once the page has made it. */
let program = null;
/** The table windows, likewise (tables.js). */
let tables = null;
/** The tools follow what is shown and picked, once the page has settled. */
let toolsDue = 0;
async function ask(request, quietly) {
  const r = await api.call(request);
  if (r.error) { if (!quietly) { status(r.error); toast(r.error, { icon: "warn", kind: "bad" }); } throw new Error(r.error); }
  // The engine says when an answer changed what the whole program shows.
  if (r.redraw) { program?.stale(); tables?.stale(); tell("changed", request); }
  return r;
}
const quiet = (p) => p.catch(() => {});
const big = (a) => BigInt(a);
/** Tell the parts (parts.js) that something happened: `file` (another is open,
    or none), `function` (another is shown), `place` (the caret moved),
    `selection` (ranges were selected) or `changed` (an edit was made, or the
    program was analysed again). */
const heard = {};
function tell(what, x) { for (const f of heard[what] || []) try { f(x); } catch (e) { console.error(e); } }

// ---- left: lists ----

const PICS = { strings: "string", imports: "import", exports: "external", sections: "sections", symbols: "note", bookmarks: "bookmark", comments: "comment", project: "file", data: "data", strrefs: "string", intercalls: "import" };
const KIND_PICS = { function: "function", import: "import", data: "data", code: "code" };
/** Columns each list can show beside its icon, address and name, and those
    shown until the analyst chooses: IDA's lists have their own. */
const COLS = {
  functions: [["size", "Size"], ["blocks", "Blocks"], ["refs", "References"], ["locals", "Locals"], ["args", "Arguments"], ["flags", "Flags"], ["tags", "Tags"]],
  strings: [["refs", "References"], ["kind", "Kind"]], imports: [["refs", "References"]], exports: [["refs", "References"]],
  sections: [["size", "Size"], ["kind", "Kind"], ["perms", "Permissions"]], names: [["kind", "Kind"]], data: [["type", "Type"], ["value", "Value"]],
  bookmarks: [["where", "Where"]], comments: [["where", "Where"]], strrefs: [["where", "Where"]], intercalls: [["where", "Where"]],
};
let listCols = {}, listSort = {};
const colsOf = (w) => listCols[w] || null;
function cell(r, k) {
  const v = r[k];
  if (v == null) return "";
  if (k === "refs") return "×" + v;
  if (typeof v === "number") return v.toLocaleString();
  return String(v);
}
const list = new VList($("list"), (r) => {
  const label = which === "strings" ? JSON.stringify(r.name) : r.name;
  const pic = r.thunk ? "import" : which === "names" ? KIND_PICS[r.kind] || "tag" : PICS[which] || "function";
  const chosen = colsOf(which);
  const side = r.refs ? "×" + r.refs : r.size != null ? r.size.toLocaleString() : r.where ? r.where : r.type ? r.type : r.kind ? r.kind : r.active ? "open" : "";
  const more = el("button", "more", icon("more"));
  more.type = "button"; more.tabIndex = -1; more.title = "What to do with it [right-click]";
  more.setAttribute("aria-label", "What to do with it");
  const extra = chosen ? chosen.map((k) => el("span", "dim col col-" + k, clean(cell(r, k)))) : [el("span", "dim", clean(side))];
  const e = el("div", r.active ? "on" : "", icon(pic, which === "strings" ? "s" : which === "imports" || r.thunk ? "i" : r.named === false ? "u" : "c"), el("span", "a", which === "project" ? "" : r.addr.slice(2)), el("span", "n" + (which === "strings" ? " str" : r.named === false ? " dim" : ""), clean(label)), ...extra, more);
  if (r.color) e.style.boxShadow = `inset 3px 0 0 ${r.color}`;
  e.title = clean(r.name) + (r.where ? ` · ${r.where}` : "") + (r.perms ? ` · ${r.perms} · ${r.kind}` : "") + (r.value ? ` = ${r.value}` : "") + (r.tags ? ` · ${r.tags}` : "");
  return e;
}, (i, how, _link, e) => {
  // Measure the ⋯ before selecting: selecting draws the rows again.
  const where = how === "more" ? e.target.closest(".more").getBoundingClientRect() : null;
  list.select(i);
  if (how === "key") return;
  const r = list.rows[i];
  if (how === "more") return quiet(itemMenu(where, r));
  if (r.project) quiet(work.switchTo(r.addr).catch((e) => toast(e.message, { icon: "warn", kind: "bad" })));
  else quiet(openItem(r, how));
});
/** The list's header: its columns, each sorting the list when clicked. */
const listHead = el("div", "list-head");
listHead.setAttribute("role", "toolbar");
listHead.setAttribute("aria-label", "Sort the list");
$("list").before(listHead);
function paintHead() {
  const cols = [["addr", "Address"], ["name", "Name"], ...(colsOf(which) || []).map((k) => [k, (COLS[which] || []).find((c) => c[0] === k)?.[1] || k])];
  const s = listSort[which];
  listHead.replaceChildren(...cols.map(([k, label]) => {
    const b = el("button", "sort" + (s?.key === k ? " on" : ""), label + (s?.key === k ? (s.down ? " ▾" : " ▴") : ""));
    b.type = "button";
    b.dataset.key = k;
    b.setAttribute("aria-label", `Sort by ${label}`);
    b.addEventListener("click", () => sortList(k));
    return b;
  }), (() => { const b = el("button", "sort cols", icon("options")); b.type = "button"; b.title = "Columns"; b.setAttribute("aria-label", "Choose columns"); b.addEventListener("click", () => chooseColumns(b.getBoundingClientRect())); return b; })());
}
const addrNum = (a) => { try { return BigInt(a); } catch { return 0n; } };
function sorted(rows) {
  const s = listSort[which];
  if (!s) return rows;
  const key = (r) => r[s.key];
  const cmp = (a, b) => {
    const x = key(a), y = key(b);
    if (s.key === "addr") return addrNum(x) < addrNum(y) ? -1 : addrNum(x) > addrNum(y) ? 1 : 0;
    if (typeof x === "number" || typeof y === "number") return (x ?? -1) - (y ?? -1);
    return String(x ?? "").localeCompare(String(y ?? ""));
  };
  return [...rows].sort((a, b) => (s.down ? -cmp(a, b) : cmp(a, b)));
}
function sortList(k) {
  const s = listSort[which];
  listSort = { ...listSort, [which]: { key: k, down: s?.key === k ? !s.down : k !== "name" && k !== "addr" } };
  ui({ listSort });
  list.set(sorted(list.rows));
  paintHead();
}
function chooseColumns(at) {
  const all = COLS[which] || [];
  if (!all.length) return toast("This list has no other columns", { icon: "info" });
  const now = colsOf(which) || [];
  menu(at, [...all.map(([k, label]) => ({ icon: now.includes(k) ? "check" : "minus", name: label, act: () => setColumns(now.includes(k) ? now.filter((x) => x !== k) : [...now, k]) })), null, { icon: "undo", name: "As repX shows it", act: () => setColumns(null) }], "Columns");
}
function setColumns(cols) {
  listCols = { ...listCols, [which]: cols };
  if (!cols) delete listCols[which];
  ui({ listCols });
  quiet(fill());
}
/** IDA's Strings window setup: the shortest string listed, UTF-16 too, and
    every string in data rather than only those code refers to. */
let stringSetup = null;

let asked = 0, fresh = false;
async function fill() {
  const mine = ++asked;
  if (which === "project") {
    const q = $("filter").value.toLowerCase(), rows = work.projectRows().filter((r) => r.name.toLowerCase().includes(q));
    list.set(rows);
    $("count").textContent = rows.length.toLocaleString();
    return;
  }
  const extra = which === "functions" && colsOf(which) ? { columns: colsOf(which) } : which === "strings" && stringSetup ? stringSetup : {};
  const r = await ask({ do: "list", what: which, filter: $("filter").value, ...extra });
  if (mine !== asked) return; // a newer filter won
  list.set(sorted(r.rows));
  paintHead();
  if (fresh) { stagger(list.body.children, 14, { x: -18, y: 0 }); fresh = false; }
  $("count").textContent = r.total.toLocaleString();
  mark();
}
const mark = () => { if (which === "functions" && fn) list.select(list.rows.findIndex((r) => r.addr === fn.addr)); };

// ---- center: code ----

const spans = (parts) => parts.map(([t, cls, go]) => { const s = el("span", cls || "", t); if (go) { s.classList.add("link"); s.dataset.go = go; } return s; });

/** The instruction as [text, class, target] pieces, after its address.
    `anywhere` is for the program listing, where every place jumped to has a
    label, not only those in the open function. */
function pieces(i, anywhere = false) {
  const m = opts.upper ? i.m.toUpperCase() : i.m;
  const out = [[m.padEnd(8) + " ", "m " + (i.f || "next")]];
  const inside = i.t && (anywhere ? !i.c : fn && fn.labels.has(i.t));
  if (i.t && (i.f === "jump" || i.f === "branch") && inside) out.push([i.o.replace(i.t, "loc_" + i.t.slice(2)), "label", i.t]);
  else if (i.f === "call" && i.c) out.push([clean(i.c), "call", i.t]);
  // Each word on its own, so a register picked can be lit wherever it is.
  else for (const w of i.o.split(/([A-Za-z_]\w*)/)) if (w) out.push([w, "", i.t && !i.c ? i.t : null]);
  if (i.c && i.f !== "call") out.push(["  ; ", "dim"], [clean(i.c), i.c.startsWith('"') ? "str" : "label", i.t]);
  if (i.n) out.push(["  ; " + clean(i.n), "note"]);
  if (i.r) out.push(["  ; " + clean(i.r), "note rep"]);
  if (i.ac && opts.auto) out.push(["  ; " + i.ac, "dim auto"]);
  // Where a source statement starts, from the file's debug information.
  if (i.src && opts.source !== false) out.push(["  // " + clean(i.src), "src"]);
  return out;
}

/** What the listing shows besides the code, as the analyst chose: opcode
    bytes, line prefixes, the stack pointer, automatic comments, AT&T syntax,
    capitals, highlighting, synchronised views, and the bytes view's rows. */
const OPTS = { bytes: false, prefix: false, sp: false, auto: false, att: false, upper: false, highlight: true, sync: true, hexWidth: 16, hexData: "bytes", hexText: "ascii", pcode: false, offset: false };
let opts = { ...OPTS };
function setOpt(k, v) {
  opts = { ...opts, [k]: v };
  ui({ opts });
  if (["att", "auto", "pcode"].includes(k) && fn) { program.stale(); return quiet(load(fn.addr, sel)); }
  if (k.startsWith("hex")) return hexAt && quiet(showHex(hexAt));
  listing.paint(); listing2.paint(); program.redraw();
}
/** The region an address is in, for line prefixes. */
const regionOf = (a) => info?.regions.findLast((r) => big(r.addr) <= big(a) && big(a) < big(r.addr) + BigInt(r.size));
/** A register or name picked in the listing, lit wherever it appears. */
let lit = null;
/** What is selected, and what is highlighted beside it: any number of ranges
    of the program, shown in every view. Alt L anchors one end of a range. */
const picked = new Ranges(), high = new Ranges();
/** The selection before this one, for Select ▸ What was selected before. */
let anchor = null, before = [];
const inRange = (a) => picked.size > 0 && !!a && picked.has(big(a));
const hexOf = (n) => "0x" + n.toString(16);
/** The address after the instruction, or the byte, at `a`. */
function endOf(a) {
  const r = listing.rows.find((r) => r.a === a && r.m);
  return big(a) + (r ? BigInt(r.b.length / 2) : 1n);
}
/** Show the selection everywhere, and say what it is. */
function selected(said) {
  listing.paint(); hex.paint(); program.selection(); tables.selection();
  tell("selection", picked);
  toolsSoon();
  if (said !== undefined) { if (said) status(said); return; }
  const [a, b] = picked.list[0] || [];
  if (picked.size === 1) status(`Selected ${hexOf(a)} to ${hexOf(b - 1n)}, ${(b - a).toLocaleString()} byte${b - a === 1n ? "" : "s"}`);
  else if (picked.size) status(`Selected ${picked.size.toLocaleString()} ranges, ${picked.bytes.toLocaleString()} bytes`);
}
/** Select these ranges, `[from, to)` each. */
function selectRanges(list, said) {
  if (picked.size) before = picked.wire();
  picked.set(list);
  selected(said);
}
/** Select from one address to another, both included; nothing clears it. */
function selectRange(from, to) {
  if (!from || !to) return selectRanges([], "");
  const [a, b] = big(from) <= big(to) ? [from, to] : [to, from];
  selectRanges([[big(a), endOf(b)]]);
}
/** The selection's first range, end exclusive, for what works on one. */
function rangeSpan() {
  if (!picked.size) return null;
  const [a, b] = picked.list[0];
  return { addr: hexOf(a), end: hexOf(b), len: Number(b - a) };
}

/** One row of code, shared by both listings. */
function codeRow(r, i, v) {
  const at = v.sel, drawn = (v.lanes?.[i] || []).map((c) => el("span", c ? `lane ${c[0]} ${c[1].kind}${c[1].from === at || c[1].to === at ? " lit" : ""}` : "lane"));
  if (r.label) return el("div", "label", el("span", "g"), " ".repeat(10), ...drawn, " " + r.label);
  if (r.extra) {
    const e = el("div", "extra " + r.extra, el("span", "g"), " ".repeat(10), ...drawn, " ", el("span", r.extra === "hidden" ? "label" : "note", clean(r.text)));
    if (r.extra === "hidden") e.title = "Hidden: Alt Shift H shows it again";
    return e;
  }
  const margin = el("span", "g" + (dbg.stops.has(r.a) ? " on" : ""));
  margin.title = "Breakpoint (F2)";
  const g = opts.prefix ? regionOf(r.a) : null;
  const e = el("div", "", margin, el("span", "a", (g ? clean(g.name) + ":" : "") + r.a.slice(2).padStart(g ? 8 : 9) + " "));
  if (opts.sp && r.sp != null) e.append(el("span", "sp dim", (r.sp < 0 ? "-" : " ") + Math.abs(r.sp).toString(16).padStart(4, "0") + " "));
  if (opts.bytes) e.append(el("span", "ob dim", (r.b.match(/../g) || []).slice(0, 8).join(" ").padEnd(24) + " "));
  e.append(...drawn, " ", ...spans(pieces(r)));
  if (r.col) e.style.background = `color-mix(in srgb, ${r.col} 32%, transparent)`;
  if (inRange(r.a)) e.classList.add("ranged");
  if (lit && opts.highlight) for (const s of e.querySelectorAll("span")) if (s.childElementCount === 0 && new RegExp(`\\b${lit.replace(/[^\w]/g, "")}\\b`).test(s.textContent)) s.classList.add("lit-word");
  return e;
}
/** The rows of a function's listing: labels, plate, pre and post comments,
    the function's comment, and hidden ranges folded into one line each. */
function codeRows(f) {
  const targets = new Set(f.blocks.flatMap((b) => b.succ.filter(([, k]) => k === "true" || k === "jump").map(([t]) => t)));
  const hidden = (f.hidden || []).map((h) => ({ ...h, from: big(h.addr), to: big(h.end), shown: false, n: 0 }));
  const out = [];
  if (f.comment) for (const t of f.comment.split("\n")) out.push({ extra: "fcomment", text: "; " + t, a: null, at: f.addr });
  for (const b of f.blocks) {
    if (targets.has(b.a)) out.push({ label: "loc_" + b.a.slice(2) + ":", a: null });
    for (const i of b.insns) {
      const h = hidden.find((h) => big(i.a) >= h.from && big(i.a) < h.to);
      if (h) { h.n++; if (!h.shown) { h.shown = true; h.row = { extra: "hidden", text: "", a: null, at: h.addr }; out.push(h.row); } continue; }
      if (i.plate) out.push({ extra: "plate", text: "; " + "=".repeat(Math.min(60, i.plate.length + 4)), a: null, at: i.a }, ...i.plate.split("\n").map((t) => ({ extra: "plate", text: ";   " + t, a: null, at: i.a })), { extra: "plate", text: "; " + "=".repeat(Math.min(60, i.plate.length + 4)), a: null, at: i.a });
      if (i.pre) out.push(...i.pre.split("\n").map((t) => ({ extra: "pre", text: "; " + t, a: null, at: i.a })));
      out.push(i);
      // Phase 6: the instruction's p-code under it, as Ghidra's Display PCode.
      const pc = f.pcode?.get(i.a);
      if (opts.pcode && pc) out.push(...pc.map((t) => ({ extra: "pcode", text: t, a: null, at: i.a })));
      if (i.post) out.push(...i.post.split("\n").map((t) => ({ extra: "post", text: "; " + t, a: null, at: i.a })));
    }
  }
  for (const h of hidden) if (h.row) h.row.text = `▸ ${h.n} instruction${h.n === 1 ? "" : "s"} hidden, ${h.addr} to ${h.end}`;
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
  const e = codeRow(r, i, listing);
  if (!r.a) return e;
  if (r.a === pc) { const h = dbg.hint(r.o); if (h) e.append(el("span", "hint", clean(h))); }
  const mark = fn?.marks?.[r.a];
  if (mark) { e.classList.add("marked"); e.append(el("span", "mark", icon("bookmark"), clean(mark))); }
  return e;
}, (i, how, link, ev) => {
  const r = listing.rows[i];
  if (how === "gutter" && r.a) return quiet(dbg.toggle(r.a));
  const a = r.a || r.at;
  if (!a) return;
  // A word picked lights up everywhere it appears, as IDA highlights.
  const word = ev?.target?.closest?.("span")?.textContent?.trim().match(/^[A-Za-z_][\w]*$/)?.[0];
  if (how === "click" && opts.highlight) lit = word || null;
  if (anchor && how === "click") selectRange(anchor, a);
  choose(a, "listing");
  if (how === "link") quiet(go(link.dataset.go)); else if (how === "follow" && r.t) quiet(go(r.t));
});
/** A second listing, for another function or a snapshot of this one. */
let fn2 = null;
const listing2 = new VList($("listing2"), (r, i) => codeRow(r, i, listing2), (i, how, link) => {
  const r = listing2.rows[i];
  listing2.select(i);
  if (how === "link") quiet(go(link.dataset.go)); else if (how === "follow" && r.t) quiet(go(r.t));
});
async function second(addr) {
  fn2 = await ask({ do: "function", addr, syntax: opts.att ? "att" : "", auto: opts.auto });
  fn2.labels = new Set(fn2.blocks.map((b) => b.a));
  listing2.lanes = null;
  listing2.set(codeRows(fn2));
  listing2.lanes = lanes(listing2.rows);
  $("listing2").dataset.name = fn2.name;
  dock.show("listing2");
  const k = listing2.rows.findIndex((r) => r.a === addr);
  listing2.select(k >= 0 ? k : 0);
  status(`${fn2.name} in the second listing`);
}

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
/** A number picked in the pseudo-C: its line's address and its text. */
let selNum = null;
$("pseudo").addEventListener("click", (e) => {
  const v = e.target.closest(".var");
  selVar = v ? v.textContent : null;
  const n = e.target.closest(".num"), row = e.target.closest(".row");
  const r = row && pseudo.rows[Number(row.dataset.i)];
  selNum = n && r?.a ? { addr: r.a, text: n.textContent } : null;
  pseudo.paint();
});
const varAt = () => fn?.vars?.find((v) => v.name === selVar);
const pseudo = new VList($("pseudo"), (r) => {
  if (r.note) return el("div", "note", r.note);
  const e = el("div", r.folded ? "folded" : "", ...spans(paintC(r)));
  if (r.fold != null) { const f = el("span", "fold", r.folded ? " ▸" : ""); f.title = r.folded ? "Expand" : "Collapse"; e.prepend(f); }
  return e;
}, (i, how, link) => {
  const r = pseudo.rows[i];
  pseudo.select(i);
  if (r.folded && how === "click") return foldAt(r.src, false);
  if (r.a) choose(r.a, "pseudo");
  if (how === "link") quiet(go(link.dataset.go)); else if (how === "follow" && r.g) quiet(go(r.g));
});
/** Blocks of pseudo-C folded away, by their opening line, as IDA's
    Collapse item does. */
let folded = new Set();
const opens = (r) => !r.note && /\{\s*$/.test(r.t || "");
/** The line closing the block that line `k` of `all` opens. */
function closer(all, k) {
  let j = k + 1;
  while (j < all.length && !(all[j].i === all[k].i && /^\s*\}/.test(all[j].t))) j++;
  return j;
}
function showPseudo() {
  const all = [...fn.notes.map((n) => ({ note: "// note: " + n, i: 0, t: "" })), ...fn.pseudo];
  const rows = [];
  for (let k = 0; k < all.length; k++) {
    const r = all[k];
    if (folded.has(k) && opens(r)) {
      const j = closer(all, k);
      rows.push({ ...r, t: r.t.replace(/\{\s*$/, "{ … ") + (all[j]?.t.trim() || "}"), src: k, fold: k, folded: true });
      k = j;
      continue;
    }
    rows.push({ ...r, src: k, fold: opens(r) ? k : null });
  }
  const top = pseudo.root.scrollTop;
  pseudo.set(rows);
  pseudo.root.scrollTop = top;
}
function foldAt(k, on) {
  if (k == null) return;
  if (on) folded.add(k); else folded.delete(k);
  showPseudo();
  const i = pseudo.rows.findIndex((r) => r.src === k);
  if (i >= 0) pseudo.select(i);
}
/** The block around the selected line of pseudo-C: its opening line. */
function blockAt() {
  const r = pseudo.rows[pseudo.sel];
  if (!r) return null;
  if (r.fold != null) return r.fold;
  const all = [...fn.notes.map(() => ({ note: true })), ...fn.pseudo];
  for (let k = r.src - 1; k >= 0; k--) if (opens(all[k]) && closer(all, k) > r.src) return k;
  return null;
}
/** The matching brace, as IDA's % in pseudocode. */
function matchBrace() {
  const r = pseudo.rows[pseudo.sel];
  if (!r) return;
  let to = -1;
  if (r.fold != null && !r.folded) { const all = [...fn.notes.map(() => ({ note: true })), ...fn.pseudo], j = closer(all, r.fold); to = pseudo.rows.findIndex((x) => x.src === j); }
  else if (/^\s*\}/.test(r.t || "")) { for (let k = pseudo.sel - 1; k >= 0; k--) if (pseudo.rows[k].fold != null && pseudo.rows[k].i === r.i) { to = k; break; } }
  if (to < 0) return status("No brace to match on this line");
  pseudo.select(to);
  if (pseudo.rows[to].a) choose(pseudo.rows[to].a, "pseudo");
}

const graph = new Graph($("graph"), (a, follow) => {
  choose(a, "graph");
  const i = follow && listing.rows.find((r) => r.a === a);
  if (i && i.t) quiet(go(i.t));
});

/** Typed data in the bytes shown: where each item starts and ends. */
let hexItems = [];
const typedAt = (a) => hexItems.find((t) => a >= t.from && a < t.to);
/** EBCDIC (code page 037) to text, for the bytes view's text column. */
const EBCDIC = (() => {
  const m = new Map([[0x40, " "], [0x4b, "."], [0x4c, "<"], [0x4d, "("], [0x4e, "+"], [0x4f, "|"], [0x50, "&"], [0x5a, "!"], [0x5b, "$"], [0x5c, "*"], [0x5d, ")"], [0x5e, ";"], [0x60, "-"], [0x61, "/"], [0x6b, ","], [0x6c, "%"], [0x6d, "_"], [0x6e, ">"], [0x6f, "?"], [0x7a, ":"], [0x7b, "#"], [0x7c, "@"], [0x7d, "'"], [0x7e, "="], [0x7f, '"']]);
  const run = (from, chars) => [...chars].forEach((c, k) => m.set(from + k, c));
  run(0x81, "abcdefghi"); run(0x91, "jklmnopqr"); run(0xa2, "stuvwxyz"); run(0xc1, "ABCDEFGHI"); run(0xd1, "JKLMNOPQR"); run(0xe2, "STUVWXYZ"); run(0xf0, "0123456789");
  return m;
})();
/** The bytes as text in the chosen encoding, one cell per byte. */
function hexText(b) {
  const n = b.map((x) => parseInt(x, 16));
  switch (opts.hexText) {
    case "latin1": return n.map((c) => (c >= 32 && c < 127) || c >= 0xa0 ? String.fromCharCode(c) : ".");
    case "ebcdic": return n.map((c) => EBCDIC.get(c) || ".");
    case "utf16": return n.map((c, k) => { if (k % 2) return ""; const u = c | ((n[k + 1] ?? 0) << 8); return u >= 32 && u < 0xd800 && u !== 0x7f ? String.fromCharCode(u) : "."; });
    default: return n.map((c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : "."));
  }
}
/** The bytes as values: words, dwords, qwords or floats, little-endian. */
function hexUnits(b) {
  const size = { words: 2, dwords: 4, qwords: 8, floats: 4 }[opts.hexData];
  if (!size) return null;
  const out = [];
  for (let k = 0; k + size <= b.length; k += size) {
    const le = b.slice(k, k + size).reverse().join("");
    if (opts.hexData === "floats") { const v = new DataView(new Uint8Array(b.slice(k, k + 4).map((x) => parseInt(x, 16))).buffer).getFloat32(0, true); out.push([k, Number.isFinite(v) ? v.toPrecision(6) : String(v)]); }
    else out.push([k, le]);
  }
  return out;
}
const hex = new VList($("hex"), (r) => {
  const base = BigInt("0x" + r.a), picked = sel ? BigInt(sel) : -1n, w = opts.hexWidth;
  const byte = (x, k, text) => {
    const a = base + BigInt(k), t = typedAt(a);
    const e = el("span", shade(x) + (t ? " typed" + (a === t.from ? " first" : "") + (a === t.to - 1n ? " last" : "") : "") + (a === picked ? " picked" : "") + (inRange("0x" + a.toString(16)) ? " ranged" : ""), text);
    e.dataset.k = k;
    if (t) e.title = t.decl;
    return e;
  };
  const units = hexUnits(r.b);
  const cells = units
    ? units.flatMap(([k, v]) => [byte(r.b[k], k, v), " "])
    : r.b.map((x, k) => [byte(x, k, x), k % 8 === 7 ? "  " : " "]).flat();
  const pad = units ? "" : "   ".repeat(w - r.b.length) + " ";
  return el("div", "", el("span", "a", r.a.padStart(9) + "  "), ...cells, pad, ...hexText(r.b).map((c, k) => (c === "" ? null : byte(r.b[k], k, c))));
}, (i, _how, _link, e) => {
  // A byte picks its own address; the row's start otherwise.
  const k = Number(e?.target?.closest?.("[data-k]")?.dataset.k || 0);
  sel = "0x" + (BigInt("0x" + hex.rows[i].a) + BigInt(k)).toString(16);
  if (anchor) selectRange(anchor, sel);
  editNibble = null;
  hex.select(i);
  details();
});
/** Typing hex digits over a byte in the bytes view patches it, as IDA's F2. */
let hexEditing = false, editNibble = null;
$("hex").addEventListener("keydown", (e) => {
  if (!hexEditing || !sel || !/^[0-9a-f]$/i.test(e.key) || e.ctrlKey || e.metaKey || e.altKey) return;
  e.preventDefault();
  e.stopPropagation();
  if (editNibble === null) { editNibble = e.key; status(`${sel}: ${e.key}_`); return; }
  const at = sel, v = editNibble + e.key;
  editNibble = null;
  quiet(patch({ addr: at, bytes: v }).then(async () => {
    await showHex(hexAt || at);
    sel = "0x" + (big(at) + 1n).toString(16);
    const i = hex.rows.findIndex((r) => big("0x" + r.a) <= big(sel) && big(sel) < big("0x" + r.a) + BigInt(r.b.length));
    if (i >= 0) hex.select(i);
  }));
}, true);

async function showHex(addr) {
  const r = await ask({ do: "hex", addr, len: 65536 });
  const base = big(r.addr), rows = [], w = opts.hexWidth * 2;
  for (let i = 0; i < r.bytes.length; i += w) {
    rows.push({ a: (base + BigInt(i / 2)).toString(16), b: r.bytes.slice(i, i + w).match(/../g) });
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
  // With views not synchronised, only the view picked in follows.
  const sync = opts.sync || !["listing", "pseudo", "graph"].includes(from);
  let i = listing.rows.findIndex((r) => r.a === addr);
  if (i < 0) i = listing.rows.findIndex((r) => r.at === addr);
  if (from === "listing" || sync) { if (from !== "listing" || listing.sel !== i) listing.select(i, from !== "listing"); else listing.select(i, true); }
  const best = lineFor(addr);
  if (sync || from === "pseudo") {
    pseudo.twin = best;
    if (from !== "pseudo") { pseudo.sel = -1; if (best >= 0) { const s = pseudo.root, y = best * 20; if (y < s.scrollTop || y + 20 > s.scrollTop + s.clientHeight) s.scrollTop = Math.max(0, y - s.clientHeight / 3); } }
    pseudo.paint();
  }
  if (from !== "graph") { if (sync) graph.reveal(addr); } else { graph.sel = addr; graph.draw(); }
  if (from !== "program" && (sync || from === "load")) quiet(program.show(addr)); else program.redraw();
  band.mark("here", addr);
  where(addr);
  toolsSoon();
  details();
}

async function load(addr, at) {
  const was = fn?.addr;
  fn = await ask({ do: "function", addr, syntax: opts.att ? "att" : "", auto: opts.auto });
  fn.labels = new Set(fn.blocks.map((b) => b.a));
  if (opts.pcode) fn.pcode = await pcodeOf(fn);
  outside = null;
  listing.lanes = null;
  listing.set(codeRows(fn));
  listing.lanes = lanes(listing.rows);
  listing.at_ = listing.rows.findIndex((r) => r.a && r.a === pc);
  if (was !== fn.addr) folded = new Set();
  showPseudo();
  pseudo.at_ = listing.at_ >= 0 ? lineFor(pc) : -1;
  drawGraph();
  heading();
  about();
  mark();
  dbg.describe();
  if (dock.visible("calls")) quiet(work.showCalls());
  quiet(showPatches());
  choose(listing.rows.some((r) => r.a === at || r.at === at) || hiddenAt(at) ? at : fn.addr, "load");
  tell("function", fn);
}
/** Phase 6: each instruction's p-code, with registers named, by address. */
async function pcodeOf(f) {
  const m = new Map();
  for (const b of f.blocks) {
    const r = await ask({ do: "pcode", addr: b.a, count: b.insns.length }, true).catch(() => null);
    for (const i of r?.insns || []) m.set(i.addr, i.fail ? [`  ; no p-code: ${i.fail}`] : i.named.map((t) => "  " + t));
  }
  return m;
}
/** The function's flow graph, laid out afresh. */
function drawGraph() {
  graph.set(fn.blocks, (b) => [Object.assign([["loc_" + b.a.slice(2) + ":", "label"]], {}), ...b.insns.map((i) => Object.assign([[i.a.slice(2) + "  ", "a"], ...pieces(i)], { addr: i.a }))]);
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
  // The whole program's listing shows anything at its own address.
  const whole = dock.visible("program") && (!how || (how === "listing" && !dock.visible("listing")));
  if (whole && how) how = undefined;
  if (whole && w.kind !== "code") {
    const was = here();
    if (await onData(w.addr, { flash: true })) {
      if (was) trail.push(was);
      ahead = [];
      await references(w.addr);
      return status("");
    }
  }
  if (w.kind !== "code" && !how) how = w.kind === "import" ? "refs" : "bytes";
  if (how === "refs") { sel = w.addr; await references(w.addr); dock.show("details"); return; }
  if (w.kind !== "code" && how === "uses") {
    const r = await references(w.addr);
    const first = r.rows.find((x) => x.kind !== "data") || r.rows[0];
    if (!first) { toast(`Nothing refers to ${w.name}`, { icon: "xref" }); return; }
    status(`${w.name} is used ${r.rows.length} time${r.rows.length === 1 ? "" : "s"}; this is the first`);
    return go(first.from, "listing");
  }
  if (fn) trail.push(here());
  ahead = [];
  if (w.kind !== "code" || how === "bytes") { dock.show("hex"); await showHex(w.addr); sel = w.addr; details(); await references(w.addr); return; }
  const panel = { pseudo: "pseudo", graph: "graph" }[how] || "listing";
  if (how || (!whole && dock.visible("hex") && !dock.visible("listing"))) dock.show(panel);
  await load(w.addr, w.addr);
  await references(fn.addr);
  status("");
}
/** Where the analyst is, to come back to: a function, or data shown in the
    whole program's listing. */
const here = () => (fn ? { f: fn.addr, at: sel, view, data: !!sel && dock.visible("program") && !listing.rows.some((r) => r.a === sel || r.at === sel) } : null);
async function revisit(t) {
  if (t.view !== view) setView(t.view);
  if (fn?.addr !== t.f || !t.data) await load(t.f, t.at);
  if (t.data) await onData(t.at);
}
async function back() {
  const t = trail.pop();
  if (!t) return status("No earlier location");
  if (fn) ahead.push(here());
  await revisit(t);
}
async function forward() {
  const t = ahead.pop();
  if (!t) return status("No later location");
  if (fn) trail.push(here());
  await revisit(t);
}
// Each view is a desktop of docked panels the analyst can rearrange; switching
// views swaps desktops, and each is kept as it was left.
const DESKTOPS = {
// As Ghidra's code browser: trees at the left, the listing beside the
  // pseudo-C, and tables along the bottom.
  program: { root: { s: "row", w: [0.17, 0.83], k: [{ s: "col", w: [0.24, 0.46, 0.3], k: [{ t: ["tree"], a: "tree" }, { t: ["symbols", "lists"], a: "symbols" }, { t: ["types", "structs", "enums"], a: "types" }] }, { s: "col", w: [0.74, 0.26], k: [{ s: "row", w: [0.57, 0.43], k: [{ t: ["program", "graph", "hex", "overview"], a: "program" }, { t: ["pseudo", "details"], a: "pseudo" }] }, { t: ["t-functions", "t-strings", "t-imports", "t-refs", "t-bookmarks", "results", "script"], a: "t-functions" }] }] }, floats: [] },
  read: { root: { s: "row", w: [0.19, 0.31, 0.28, 0.22], k: [{ t: ["lists"], a: "lists" }, { t: ["listing", "graph", "hex"], a: "listing" }, { t: ["pseudo"], a: "pseudo" }, { t: ["details", "types", "calls", "results", "findings"], a: "details" }] }, floats: [] },
  graph: { root: { s: "row", w: [0.18, 0.56, 0.26], k: [{ t: ["lists"], a: "lists" }, { t: ["graph", "listing"], a: "graph" }, { s: "col", w: [0.6, 0.4], k: [{ t: ["pseudo"], a: "pseudo" }, { t: ["details", "calls", "types"], a: "details" }] }] }, floats: [] },
  hex: { root: { s: "row", w: [0.2, 0.55, 0.25], k: [{ t: ["lists"], a: "lists" }, { t: ["hex", "listing"], a: "hex" }, { t: ["details", "types", "results"], a: "details" }] }, floats: [] },
  debug: { root: { s: "row", w: [0.74, 0.26], k: [{ s: "col", w: [0.66, 0.34], k: [{ s: "row", w: [0.55, 0.45], k: [{ t: ["listing", "graph"], a: "listing" }, { t: ["pseudo"], a: "pseudo" }] }, { s: "row", w: [0.45, 0.3, 0.25], k: [{ t: ["memory"], a: "memory" }, { t: ["stack"], a: "stack" }, { t: ["output", "lists"], a: "output" }] }] }, { s: "col", w: [0.5, 0.5], k: [{ t: ["registers", "debugger"], a: "debugger" }, { t: ["callstack", "details"], a: "callstack" }] }] }, floats: [] },
};
/** Whole arrangements like other tools', in the Layouts menu: each a desk and
    its windows. */
const PRESETS = [
  ["Like Ghidra", { view: "program", layout: DESKTOPS.program }],
  ["Like IDA", { view: "program", layout: { root: { s: "col", w: [0.8, 0.2], k: [{ s: "row", w: [0.2, 0.8], k: [{ t: ["t-functions"], a: "t-functions" }, { t: ["program", "pseudo", "graph", "hex", "structs", "enums", "t-imports", "t-exports", "t-strings"], a: "program" }] }, { t: ["script", "results", "t-refs"], a: "script" }] }, floats: [] } }],
  ["Like x64dbg", { view: "debug", layout: { root: { s: "row", w: [0.72, 0.28], k: [{ s: "col", w: [0.66, 0.34], k: [{ t: ["listing", "graph", "callstack", "threads", "modules", "t-strings", "t-refs"], a: "listing" }, { t: ["memory", "output"], a: "memory" }] }, { s: "col", w: [0.66, 0.34], k: [{ t: ["registers", "debugger"], a: "registers" }, { t: ["stack"], a: "stack" }] }] }, floats: [] } }],
];
/** Counts up when the desks change so much that kept ones are out of date. */
const DESKS = 2;
let desks = {};
const saveDesks = () => { desks[view] = dock.layout(); ui({ desks, view, desksOf: DESKS }); };
/** The panel each view is about. */
const MAIN = { program: "program", read: "listing", graph: "graph", hex: "hex", debug: "listing" };
function setView(v) {
  const from = view;
  // Asked for again, the view brings its own panel out from behind the others.
  if (v === from && dock.ready && !dock.visible(MAIN[v])) dock.show(MAIN[v]);
  if (dock.ready) desks[from] = dock.layout();
  view = v;
  for (const b of $("views").querySelectorAll("button")) b.setAttribute("aria-pressed", String(b.dataset.view === v));
  document.body.dataset.view = v;
  $("run").hidden = !dbg.active;
  if (v !== from || !dock.ready) { const chosen = dock.ready; dock.ready = true; dock.load(desks[v] || DESKTOPS[v]); if (chosen && dock.where(MAIN[v]) && !dock.visible(MAIN[v])) dock.show(MAIN[v]); const order = Object.keys(DESKTOPS); enter($("dockhost"), { x: order.indexOf(v) > order.indexOf(from) ? 30 : -30, y: 0 }); if (dock.visible("program")) quiet(program.wake()); }
  if (v === "debug") dbg.describe();
  if (fn && v !== "hex") heading();
  ui({ desks, view, desksOf: DESKS });
  toolsSoon();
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
  if (fn.conv) box.append(fact("calls", "Convention", fn.conv.split(":")[0]));
  if (fn.source) box.append(fact("file", "Source", fn.source));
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

/** Put the caret on data, which only the program listing can show. */
async function onData(a, how) {
  if (!(await program.show(a, how))) return false;
  sel = a;
  where(sel);
  band.mark("here", sel);
  details();
  return true;
}
/** The place at the caret, in Details. The catalog's commands act on it, each
    named and drawn as in the menus. */
const place = new Here($("here"), { ask, jump: (a, name) => jump(a, name), act: (id) => command(id) });
/** A command as a button with its name, or nothing while it can't be used. */
function command(id) { const c = C[id]; return c && !c.off?.() ? button(c.label?.() || c.name, () => quiet(Promise.resolve(c.act())), c.icon) : null; }
let detailsDue = 0;
/** Moving the caret describes where it lands, once it rests there. */
function details() { clearTimeout(detailsDue); if (info && dock.visible("details")) detailsDue = setTimeout(() => quiet(place.show(sel)), 60); }
/** What was patched: the Save button, and the list in Details. */
async function showPatches() {
  const p = await ask({ do: "patches" }, true), box = $("patches"), n = p.rows.length;
  $("save").hidden = box.hidden = !n;
  box.replaceChildren(...(n ? [title("patch", `${n} patch${n === 1 ? "" : "es"}`), el("ul", "", ...p.rows.map((x) => el("li", "", jump(x.addr, x.addr.slice(2)), el("span", "mono", ` ${x.old} → ${x.new}`)))), el("div", "actions", button("Undo the last one", () => quiet(patch(null)), "undo")), ...p.notes.map((t) => el("p", "note", t))] : []));
  toolsSoon();
}
async function patch(change) {
  const at = sel;
  await ask(change ? { do: change.fill ? "fill" : "patch", ...change } : { do: "undo" });
  if (change) work.note(null, "patch"); else work.forget("patch");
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
const PANES = [["types", "Types", "type", () => work.showTypes()], ["calls", "Calls", "tree", () => work.showCalls()], ["results", "Found", "search", () => work.showResults()], ["findings", "Findings", "shield", () => work.showFindings()], ["history", "Undo history", "clock", () => work.showHistory()], ["project", "Project", "project", () => home.render($("pane-project"))], ["threads", "Threads", "thread", () => work.showThreads()], ["modules", "Modules", "module", () => work.showModules()], ["structs", "Structures", "struct", () => work.showRecords(false)], ["enums", "Enums", "enum", () => work.showRecords(true)],
  // Phase 1's windows.
  ["frame", "Stack frame", "stack", () => views.frame()],
  ["tree", "Program tree", "segments", () => views.tree()], ["symbols", "Symbol tree", "tree", () => views.symbols()],
  ["typelibs", "Type libraries", "library", () => views.typeLibraries()], ["notepad", "Notepad", "note", () => views.notepad()],
  ["proximity", "Proximity", "graph", () => views.graph("proximity", "proximity")], ["callgraph", "Call graph", "graph", () => views.graph("callgraph", "calls")],
  ["xrefsto", "References to", "xref", () => views.graph("xrefsto", "xrefs-to")], ["xrefsfrom", "References from", "xref", () => views.graph("xrefsfrom", "xrefs-from")]];
// formats: the File structure panel (structure.js).
const structure = new Structure((r, q) => ask(r, q));
PANES.push(["structure", "File structure", "segments", () => structure.show($("pane-structure"))]);
// Phase 4: what the analyzers found.
const analyzers = new Analyzers({
  ask: (r, q) => ask(r, q), pane: (n) => $("pane-" + n), jump: (a, t) => jump(a, t), show: (n) => pane(n),
  go: (a) => quiet(go(a)), edit: (r) => work.edit(r), prompt: (q, v, then) => prompt(q, v, then),
  kept: () => kept.ui, keep: (patch) => ui(patch),
});
PANES.push(["classes", "Classes", "struct", () => analyzers.classes()], ["exceptions", "Exceptions", "exception", () => analyzers.exceptions()], ["panics", "Panic locations", "file", () => analyzers.panics()], ["hidden", "Hidden strings and APIs", "eye", () => analyzers.hidden()], ["script", "Script", "terminal", () => analyzers.script()]);
// Phase 5: the tools.
const tools = new Tools({
  ask: (r, q) => ask(r, q), edit: (r, said) => work.edit(r, said), pane: (n) => $("pane-" + n), show: (n) => pane(n), jump: (a, t) => jump(a, t),
  sel: () => sel, fn: () => fn, go: (a) => quiet(go(a)), status: (t) => status(t),
  project: (r) => api.project(r),
  openAt: async (hash, at) => { await work.switchTo?.(hash); quiet(go(at)); },
});
PANES.push(["calc", "Calculator", "hash", () => tools.calc()], ["checksums", "Checksums", "hash", () => tools.checksums()], ["entropy", "Entropy", "graph", () => tools.entropy()],
  ["snapshots", "Snapshots", "clock", () => tools.snapshots()], ["compare", "Compare", "compare", () => tools.showCompare()], ["projsearch", "Search the project", "search", () => tools.searchAll()],
  ["sigs", "Signatures", "library", () => tools.signatures()], ["convert", "Converter", "hash", () => tools.converter()], ["xorsearch", "XOR search", "key", () => tools.xorSearch()]);
// design: the overview board, which the Ops console fills (board.js).
let ops = null;
PANES.push(["overview", "Overview", "map", () => ops?.board.show()]);
for (const [id] of PANES) {
  const p = el("div", "pane");
  p.id = "pane-" + id;
  $("stash").append(p);
}
// Every view, as a panel to dock.
const PANELS = [
  ["program", "Program", "program", "program"],
  ["lists", "Lists", "function", "side"], ["listing", "Listing", "read", "listing"], ["pseudo", "Pseudo-C", "source", "pseudo"], ["graph", "Graph", "graph", "graph"], ["hex", "Bytes", "bytes", "hex"],
  ["details", "Details", "info", "pane-details"], ["types", "Types", "type", "pane-types"], ["calls", "Calls", "tree", "pane-calls"], ["results", "Found", "search", "pane-results"], ["findings", "Findings", "shield", "pane-findings"],
  ["debugger", "Debugger", "debug", "pane-debugger"], ["registers", "Registers", "registers", "pane-registers"], ["callstack", "Call stack", "calls", "pane-callstack"], ["memory", "Memory", "memory", "panel-memory"], ["stack", "Stack", "stack", "panel-stack"], ["output", "Output", "output", "panel-output"],
  ["history", "Undo history", "clock", "pane-history"], ["project", "Project", "project", "pane-project"], ["threads", "Threads", "thread", "pane-threads"], ["modules", "Modules", "module", "pane-modules"],
  ["structs", "Structures", "struct", "pane-structs"], ["enums", "Enums", "enum", "pane-enums"],
  ["frame", "Stack frame", "stack", "pane-frame"],
  ["tree", "Program tree", "segments", "pane-tree"], ["symbols", "Symbol tree", "tree", "pane-symbols"],
  ["typelibs", "Type libraries", "library", "pane-typelibs"], ["notepad", "Notepad", "note", "pane-notepad"], ["proximity", "Proximity", "graph", "pane-proximity"],
  ["callgraph", "Call graph", "graph", "pane-callgraph"], ["xrefsto", "References to", "xref", "pane-xrefsto"], ["xrefsfrom", "References from", "xref", "pane-xrefsfrom"],
  ["listing2", "Second listing", "read", "listing2"],
];
const HOMES = { program: "listing", listing: "program", pseudo: "listing", graph: "listing", hex: "listing", types: "details", calls: "details", results: "details", findings: "details", history: "details", project: "lists", registers: "debugger", callstack: "debugger", stack: "memory", output: "memory", threads: "debugger", modules: "debugger", structs: "details", enums: "details", frame: "details", patches: "details", problems: "details", tree: "lists", symbols: "lists", equates: "details", typelibs: "details", notepad: "details", relocs: "details", proximity: "pseudo", callgraph: "listing", xrefsto: "pseudo", xrefsfrom: "pseudo", listing2: "pseudo" };
// formats: the File structure panel docks beside Details.
PANELS.push(["structure", "File structure", "segments", "pane-structure"]);
HOMES.structure = "details";
PANELS.push(["classes", "Classes", "struct", "pane-classes"], ["exceptions", "Exceptions", "exception", "pane-exceptions"], ["panics", "Panic locations", "file", "pane-panics"], ["hidden", "Hidden strings and APIs", "eye", "pane-hidden"], ["script", "Script", "terminal", "pane-script"]);
PANELS.push(["calc", "Calculator", "hash", "pane-calc"], ["checksums", "Checksums", "hash", "pane-checksums"], ["entropy", "Entropy", "graph", "pane-entropy"],
  ["snapshots", "Snapshots", "clock", "pane-snapshots"], ["compare", "Compare", "compare", "pane-compare"], ["projsearch", "Search the project", "search", "pane-projsearch"],
  ["sigs", "Signatures", "library", "pane-sigs"], ["convert", "Converter", "hash", "pane-convert"], ["xorsearch", "XOR search", "key", "pane-xorsearch"]);
// Beside Details, so pseudo-C and the listing stay in view.
HOMES.calc = HOMES.checksums = HOMES.snapshots = HOMES.entropy = HOMES.compare = HOMES.projsearch = HOMES.sigs = HOMES.convert = HOMES.xorsearch = "details";
HOMES.classes = HOMES.exceptions = HOMES.panics = HOMES.hidden = "details";
HOMES.script = "pseudo";
// design: the overview board opens over the listing.
PANELS.push(["overview", "Overview", "map", "pane-overview"]);
HOMES.overview = "listing";
// Ghidra's table windows, one component for them all.
tables = new Tables({
  ask, copy: (t) => copy(t), prompt, tool: (id) => toolButton(C[id]), key: (id) => command(id),
  edit: async (r, said, patches = 0) => {
    if (!patches) return work.edit(r, said);
    const x = await ask(r);
    for (let k = 0; k < patches; k++) work.forget("patch");
    await work.ui.reload();
    toast(patches === 1 ? "The bytes are as they were" : `${patches} patches taken back`, { icon: "undo", kind: "good" });
    return x;
  },
  open: () => !!info, visible: (p) => dock.visible(p) && $("desk")?.hidden === false, show: (p) => openTable(p),
  here: () => sel, fn: () => fn, isCode: (a) => !!fnAt(a) || fn?.addr === a,
  // What an address is part of: the open function, or the data that is there.
  thing: (a) => fnAt(a)?.addr || a,
  span: () => new Ranges(fn.blocks.map((b) => { const l = b.insns.at(-1); return [b.a, big(l.a) + BigInt(l.b.length / 2)]; })).wire(),
  visit, go: (a, how) => quiet(go(a, how)), refs: (a) => { tables.open("refs", { of: a }); },
  picked: () => picked,
  select: (list, said) => { selectRanges(list, said); if (picked.size && dock.visible("program") && !program.shows(picked)) quiet(program.show(hexOf(picked.list[0][0]))); },
  colours: () => COLORS, taken: (k) => COMMAND_LIST.some((c) => c.keys === k), type: (name) => quiet(work.openType(name)),
  kept: (id) => kept.ui?.tables?.[id], keep: (id, v) => ui({ tables: { ...(kept.ui?.tables || {}), [id]: v } }),
});
for (const t of TABLES) {
  $("stash").append(tables.box(t));
  PANELS.push([t.panel, t.name, t.pic, `tb-${t.id}`]);
}
// ---- parts in files of their own (parts.js) ----

/** What parts add: commands by id, and lines for the context menus. */
const partCommands = {}, partMenus = [];
/** The windows' own buttons and menus, by panel. */
const HEADS = {};
const told = (x) => (typeof x === "function" ? x() : x);
/** A command as a button for a window's header. */
const toolOf = (id) => { const c = C[id]; return c && { icon: c.icon, name: c.name.replace("…", ""), keys: c.keys, act: () => c.act(), on: c.on, off: c.off }; };
let dock = null;
/** What the workspace lends its parts. */
const app = {
  // What is open, shown and picked. `sel` is the caret's address.
  info: () => info, fn: () => fn, sel: () => sel, picked: () => picked, server: () => !!api?.server, row: () => (dock.visible("program") && program.row(program.caret)) || row(),
  // Asking the engine, and changing the project: `edit` can be undone, says
  // `said`, and brings every view up to date.
  ask: (r, quietly) => ask(r, quietly), edit: (r, said) => work.edit(r, said), reload: () => work.ui.reload(),
  // Going somewhere, and links and buttons that do.
  go: (a, how) => go(a, how), jump: (a, text) => jump(a, text), refs: (a) => tables.open("refs", { of: a }), select: (ranges, said) => selectRanges(ranges, said),
  // Talking to the analyst.
  status: (t) => status(t), toast, menu, prompt: (q, v, then) => prompt(q, v, then), dialog, button, copy: (t) => copy(t),
  // Making elements. Text from the file goes through `clean` and is set as text.
  el, icon, clean, quiet, VList,
  // What the page keeps between visits, by a name of the part's own.
  kept: (k) => kept.ui?.[k], keep: (k, v) => ui({ [k]: v }),
  /** Hear of what happens: see `tell`. */
  on: (what, f) => { (heard[what] ||= []).push(f); },
  /** Add a window: its panel's id, title and icon, `shown`, called each time it
      comes into view, and `home`, the panel it opens beside; `tools` and `menu`
      as `dress` has them. Gives its box. */
  window(id, title, pic, { shown = () => {}, home = "details", tools = null, menu = null } = {}) {
    const box = el("div", "pane");
    box.id = "pane-" + id;
    $("stash").append(box);
    PANES.push([id, title, pic, () => shown(box)]);
    PANELS.push([id, title, pic, box.id]);
    HOMES[id] = home;
    if (tools || menu) app.dress(id, { tools, menu });
    return box;
  },
  /** A window's header, one of repX's own too: `tools` are its buttons, each
      { icon, name, keys, act, on, off }, a command's id, or null for a gap;
      `menu` gives lines for its ▾ menu. Either may be a function. `retool`
      asks again which are on and off. */
  dress(id, { tools = null, menu = null }) {
    const list = tools && (() => told(tools).map((t) => (typeof t === "string" ? toolOf(t) : t)).filter((t) => t !== undefined));
    HEADS[id] = { tools: list, menu };
    dock?.dress(id, HEADS[id]);
  },
  retool: (id) => dock?.retool(id),
  /** Open a window, or bring it forward; whether it is in view; close it. */
  open: (id) => pane(id), visible: (id) => dock.visible(id), close: (id) => dock.close(id),
  table: (id, how) => tables.open(id, how),
  /** What commands do, by id: { act, off, on, label }. */
  commands: (more) => { Object.assign(partCommands, more); },
  run: (id) => window.repxCommand(id),
  /** Lines for context menus: a function given where it opens (listing,
      program, pseudo, hex or item) and its row, that gives items or nothing. */
  menus: (f) => { partMenus.push(f); },
};
for (const part of PARTS) part(app);
dock = new Dock($("dockhost"), {
  onChange: () => saveDesks(),
  onShow: (id) => {
    PANES.find((x) => x[0] === id)?.[3]();
    tables.shown(id);
    if (id === "graph" && fn) { graph.home(); if (sel) graph.reveal(sel); }
    if (id === "hex" && info) quiet(showHex(sel || hexAt || fn?.addr || info.regions[0]?.addr));
    if (id === "program" && info) requestAnimationFrame(() => quiet(program.wake()));
    if (id === "details") details();
  },
});
dock.menu = menu;
for (const [id, title, pic, elId] of PANELS) dock.add(id, { title, pic, el: $(elId), home: HOMES[id] });
for (const [id, head] of Object.entries(HEADS)) dock.dress(id, head);
/** Open a table: beside the others there are, else under the listing or along
    the bottom, where there is width for its columns. */
function openTable(panel) {
  if (!dock.isOpen(panel)) {
    const mate = TABLES.find((t) => t.panel !== panel && dock.where(t.panel)), found = dock.where("results"), split = found && dock.parentOf(found);
    if (mate) dock.place(panel, dock.where(mate.panel));
    else if (split?.s === "col") {
      const i = split.k.indexOf(found), sum = split.w.reduce((a, b) => a + b, 0), more = 0.4 * sum - split.w[i];
      if (more > 0) split.w = split.w.map((w, k) => (k === i ? w + more : w * (1 - more / (sum - split.w[i]))));
      dock.place(panel, found);
    } else dock.edge(panel, "bottom", 0.36);
  }
  dock.show(panel);
}
/** Bring a panel forward; it returns the panel's box. */
function pane(name) {
  if (tables.has(name)) openTable(name); else dock.show(name);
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
    program.redraw();
    program.strip.remark();
  },
});
function where(addr) {
  tables.here(addr);
  tell("place", addr);
  const r = addr && info.regions.findLast((r) => big(r.addr) <= big(addr) && big(addr) < big(r.addr) + BigInt(r.size));
  $("where").textContent = r ? `${r.name}  ${addr}` : addr || "";
}

// ---- the whole program as one listing (program.js) ----

/** The open function follows a row picked in the program listing: at once
    for the mouse, and once the keys rest. */
let following = 0;
function picks({ row: r, addr, fn: f, how, link, event, grown }) {
  if (how === "gutter") return quiet(dbg.toggle(addr));
  if (how === "click") {
    const word = event?.target?.closest?.("span")?.textContent?.trim().match(/^[A-Za-z_][\w]*$/)?.[0];
    if (opts.highlight) lit = word || null;
    if (anchor) selectRange(anchor, addr);
    else if (picked.size && !grown && !event?.shiftKey && !event?.ctrlKey && !event?.metaKey) selectRanges([], "");
  }
  sel = addr;
  clearTimeout(following);
  if (f && fn?.addr === f && listing.rows.some((x) => x.a === addr)) choose(addr, "program");
  else {
    where(addr);
    band.mark("here", addr);
    details();
    if (f && opts.sync) following = setTimeout(() => quiet(load(f, addr)), how === "key" ? 180 : 0);
  }
  const to = how === "link" ? link.dataset.go : how === "follow" ? r.t || r.to : null;
  if (to) { clearTimeout(following); quiet(go(to)); }
}
/** The open function, if an address is one of its instructions. */
const fnAt = (a) => (fn && !!a && listing.rows.some((r) => r.a === a || r.at === a) ? fn : null);
/** The views that show follow a row picked in a table, and none opens. Back
    returns to where going through the table began. */
let visited = null, visiting = 0;
function visit(a, how) {
  clearTimeout(visiting);
  visiting = setTimeout(() => quiet(visitNow(a)), how === "key" ? 150 : 0);
}
async function visitNow(a) {
  const was = here(), w = await ask({ do: "locate", q: a }, true);
  if (was && sel !== visited) { trail.push(was); ahead = []; }
  if (fnAt(a)) choose(a, "table");
  else if (w.kind === "code") await load(w.addr, w.addr);
  else {
    await onData(a);
    if (dock.visible("hex")) await showHex(a);
  }
  visited = sel;
}
/** Selecting in the program listing: a range, a row more or less, or a drag. */
let dragging = false;
function selects({ set, toggle, live, done }) {
  if (done) { dragging = false; return selected(); }
  if (live) { if (!dragging && picked.size) before = picked.wire(); dragging = true; picked.set(set); return selected(""); }
  if (set) return selectRanges(set);
  const [[a, b]] = toggle;
  if (picked.size) before = picked.wire();
  if (picked.covers(a, b)) picked.cut(toggle); else picked.add(toggle);
  selected();
}
/** Open or fold what a row heads: a function, a structure or a hidden range. */
async function foldRow(r) {
  if (r.w === "hidden") return work.edit({ do: "unhide", addr: r.a }, "Shown again");
  await ask({ do: "fold", addr: r.w === "folded" ? r.fn : r.a });
  await program.refresh();
}
program = new ProgramView($("program"), {
  ask, pieces, spans, paintC, picked, high,
  opts: () => opts, lit: () => (opts.highlight ? lit : null), stops: () => dbg.stops, pc: () => pc, info: () => info,
  visible: () => dock.visible("program") && $("desk")?.hidden === false,
  pick: picks, select: selects, fold: (r) => quiet(foldRow(r)),
  go: (a) => quiet(go(a)), refs: (a) => quiet(references(a).then(() => dock.show("details"))),
  menu: (at, r, e) => (r ? (r.w === "insn" && (e.clientX || e.clientY) && !e.shiftKey ? marking(at) : codeMenu(at, r.w === "insn" ? "listing" : "program", r)) : null),
  markers: () => ({ hit: (work.results?.rows || []).map((x) => x.addr), stop: [...dbg.stops] }),
});

// ---- finder: functions, addresses and commands in one box ----

const debugging = (act) => () => { setView("debug"); return dbg.act(act); };
const root = document.documentElement;
const MORE = [["names", "Names", "tag"], ["data", "Defined data", "data"], ["exports", "Exports", "external"], ["sections", "Sections", "sections"], ["symbols", "Symbols", "note"], ["bookmarks", "Bookmarks", "bookmark"], ["comments", "Comments", "comment"], ["strrefs", "String references", "string"], ["intercalls", "Calls into other modules", "import"], ["project", "Project files", "project"]];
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
  detailed: () => dock.visible("details"),
  projectChanged: (p) => { projectHeader(p); quiet(refreshRecent()); if (which === "project") quiet(fill()); if (dock.isOpen("project")) home.render($("pane-project")); if (!$("welcome").hidden) toWelcome(); },
  async reload() {
    const at = dataAddr();
    if (fn) await load(fn.addr, sel).catch(() => load(info.start, info.start));
    // The caret stays on data, which the function's own views don't have.
    if (at) await onData(at);
    await fill();
    for (const [id, , , show_] of PANES) if (dock.visible(id)) show_();
  },
});

// ---- phase 1: windows, comments, functions, operands, data and patches ----

const views = new Views({
  ask, status, jump, prompt, button,
  go: (a) => quiet(go(a)),
  pane: (n) => $("pane-" + n),
  show: (n) => pane(n),
  fn: () => fn,
  sel: () => sel,
  edit: (r, said) => work.edit(r, said),
  reload: () => work.ui.reload(),
});
/** Searches keep to the selection while Search ▸ Within the selection is on. */
let withinSel = false;
work.ui.within = () => (withinSel && picked.size ? { ranges: picked.wire() } : {});
const NOTE_NAMES = { repeatable: "Repeatable comment", pre: "Comment before", post: "Comment after", plate: "Plate comment", function: "Function comment", pseudo: "Block comment" };
/** The line of pseudo-C picked, or the one the listing's pick is part of. */
const pseudoRow = () => pseudo.rows[pseudo.sel >= 0 ? pseudo.sel : pseudo.twin];
function promptNote(kind) {
  const a = kind === "function" ? fn.addr : kind === "pseudo" ? pseudoRow()?.a : sel;
  if (!a) return status("Pick a statement first");
  const r = listing.rows.find((x) => x.a === a), now = kind === "function" ? fn.comment : { repeatable: r?.r, pre: r?.pre, post: r?.post, plate: r?.plate }[kind];
  prompt(`${NOTE_NAMES[kind]} at ${a} (empty removes it)`, now || "", (v) => work.edit({ do: "note", kind, addr: a, text: v }, v.trim() ? `${NOTE_NAMES[kind]} kept` : `${NOTE_NAMES[kind]} removed`));
}
const COLORS = [["Red", "#d0453c"], ["Orange", "#d9822b"], ["Yellow", "#c9b02c"], ["Green", "#3a9a52"], ["Teal", "#2b9a9a"], ["Blue", "#3b6fd0"], ["Purple", "#8a52c9"], ["Grey", "#7a7f88"]];
function pickColor(whole) {
  const a = whole ? fn.addr : sel, at = row_()?.getBoundingClientRect() || { x: innerWidth / 2, y: innerHeight / 3 };
  menu(at, [...COLORS.map(([n, c]) => ({ icon: "color", name: n, act: () => quiet(work.edit({ do: "color", addr: a, color: c, function: whole }, `${whole ? fn.name : a} is ${n.toLowerCase()}`)) })), null, { icon: "close", name: "No colour", act: () => quiet(work.edit({ do: "color", addr: a, color: "", function: whole }, "Colour removed")) }], whole ? "Function colour" : "Colour");
}
/** The hidden range around the pick, if any. */
const hiddenAt = (a) => (fn?.hidden || []).find((h) => a && big(h.addr) <= big(a) && big(a) < big(h.end));
async function hideHere() {
  const s = rangeSpan();
  if (s) { await work.edit({ do: "hide", addr: s.addr, end: s.end }, `Hidden ${s.addr} to ${s.end}`); return selectRanges([], ""); }
  const b = fn.blocks.find((b) => b.insns.some((i) => i.a === sel)), last = b?.insns.at(-1);
  if (!b) return;
  await work.edit({ do: "hide", addr: sel, end: "0x" + (big(last.a) + BigInt(last.b.length / 2)).toString(16) }, "Hidden to the end of the block");
}
function promptBounds() {
  const end = fn.blocks.reduce((m, b) => { const l = b.insns.at(-1); const e = big(l.a) + BigInt(l.b.length / 2); return e > m ? e : m; }, 0n);
  prompt(`Where ${fn.name} ends (the address after its last byte)`, "0x" + end.toString(16), (v) => work.edit({ do: "function-bounds", addr: fn.addr, end: v.trim() }, `${fn.name} now ends at ${v.trim()}`));
}
function promptTail() {
  const s = rangeSpan();
  prompt(`A tail for ${fn.name}: its start and end, like 0x401200 0x401230`, s ? `${s.addr} ${s.end}` : "", (v) => {
    const [start, end] = v.trim().split(/[\s,]+/);
    if (!start || !end) throw new Error("give the start and the end");
    return work.edit({ do: "function-tail", addr: fn.addr, start, end }, `${start} to ${end} is part of ${fn.name}`);
  });
}
function promptSp() {
  const i = listing.rows.findIndex((r) => r.a === sel), r = listing.rows[i], next = listing.rows.slice(i + 1).find((x) => x.m);
  const now = r?.sp != null && next?.sp != null ? next.sp - r.sp : 0;
  prompt(`How far ${r.m} at ${sel} moves the stack pointer, like -8 or 0x20 (empty leaves it to analysis)`, String(now), (v) => work.edit({ do: "sp-delta", addr: sel, delta: v.trim() === "" ? null : v.trim() }, "Stack pointer change kept"));
}
function promptRegister() {
  const reg = lit && /^[a-z][a-z0-9]*$/.test(lit) ? lit : "";
  prompt(`Rename a register in ${fn.name}: the register, then its name, like rbx count (no name restores it)`, reg ? reg + " " : "", (v) => {
    const [r, n = ""] = v.trim().split(/\s+/);
    return work.edit({ do: "rename-register", addr: fn.addr, reg: r, name: n }, n ? `${r} is ${n} here` : `${r} as it is`);
  });
}
async function makeCodeHere() {
  const a = dataAddr() || sel;
  const r = await work.edit({ do: "make-code", addr: a }, null);
  toast(`${r.insns} instruction${r.insns === 1 ? "" : "s"} made at ${a}`, { icon: "code", kind: "good" });
  dock.show("listing");
  await load(a, a);
}
function importDif() {
  const f = el("input");
  f.type = "file";
  f.accept = ".dif,.txt";
  f.addEventListener("change", async () => {
    if (!f.files[0]) return;
    const r = await ask({ do: "import-dif", text: await f.files[0].text() });
    for (let k = 0; k < r.applied; k++) work.note(null, "patch");
    await work.ui.reload();
    toast(`${r.applied} patch${r.applied === 1 ? "" : "es"} applied`, { icon: "patch", kind: "good" });
  });
  f.click();
}
function promptFill() {
  const s = rangeSpan();
  prompt(s ? `Fill ${s.len} bytes from ${s.addr} with the byte, in hex` : `Fill from ${sel}: how many bytes, then the byte in hex, like 16 90`, s ? "90" : "16 90", (v) => {
    const p = v.trim().split(/\s+/);
    const [len, byte] = s ? [s.len, p[0]] : [Number(p[0]), p[1]];
    return patch({ addr: s ? s.addr : sel, fill: true, len, byte });
  });
}
/** A chooser of functions or names, as IDA's Ctrl P and Ctrl L. */
async function chooser(what, title) {
  const q = el("input", "rx-field"), ul = el("ul", "picks-plain chooser");
  q.placeholder = "Filter";
  q.setAttribute("aria-label", "Filter");
  let d;
  const paint = async () => {
    const r = await ask({ do: "list", what, filter: q.value, limit: 400 }, true).catch(() => ({ rows: [] }));
    ul.replaceChildren(...r.rows.map((x) => { const b = el("button", "go", el("span", "mono dim", x.addr.slice(2).padStart(9) + "  "), clean(x.name)); b.addEventListener("click", () => { d.close(); quiet(go(x.addr)); }); return el("li", "", b); }));
  };
  q.addEventListener("input", () => quiet(paint()));
  q.addEventListener("keydown", (e) => { if (e.key === "Enter") ul.querySelector("button")?.click(); });
  d = dialog(title, [q, ul], [["Close", null, true]]);
  await paint();
  setTimeout(() => q.focus(), 50);
}
async function nextOf(what, value) {
  const at = sel || fn?.addr || info.start;
  const r = await ask({ do: "next", what, addr: at, value });
  status(`${what === "imm" ? "Next use of " + value : "Next " + what}: ${r.where}`);
  const code = (await ask({ do: "locate", q: r.addr })).kind === "code";
  await go(r.addr, code ? "listing" : "bytes");
  if (code) choose(r.addr, "load");
}
/** Formats for a number picked in the pseudo-C. */
function pseudoNumber() {
  const n = selNum, at = row_()?.getBoundingClientRect() || { x: innerWidth / 2, y: innerHeight / 3 };
  if (!n) return status("Pick a number in the pseudo-C first");
  const as = (how) => quiet(work.edit({ do: "pnum", addr: n.addr, number: n.text, as: how }, how ? `${n.text} shown as ${how}` : `${n.text} as found`));
  menu(at, [["hex", "Hexadecimal"], ["dec", "Decimal"], ["signed", "Signed"], ["oct", "Octal"], ["bin", "Binary"], ["char", "Character"], ["neg", "Negated"], ["not", "Bitwise not"]].map(([h, label]) => ({ icon: "hash", name: label, act: () => as(h) })).concat([null, { icon: "hash.x", name: "As found", act: () => as("") }]), n.text);
}
async function fieldRefs() {
  // The field named where the pick is: `->name` or `.name` in the line.
  const r = pseudoRow(), word = selVar || "";
  const t = await ask({ do: "types" });
  const records = t.declared.filter((d) => d.kind === "struct" || d.kind === "union");
  const line = r?.t || "", fieldName = [...line.matchAll(/(?:->|\.)([A-Za-z_]\w*)/g)].map((m) => m[1]);
  const want = fieldName.includes(word) ? word : fieldName[0];
  if (!want) return status("Pick a line that uses a field of a structure");
  const owners = [];
  for (const d of records) { const i = await ask({ do: "type-info", name: `${d.kind} ${d.name}` }, true).catch(() => null); if (i?.fields?.some((f) => f.name === want)) owners.push(`${d.kind} ${d.name}`); }
  const run = (ty) => quiet(ask({ do: "field-refs", type: ty, field: want }).then((x) => { work.results = { what: "fields", q: `${ty}.${want}`, ...x, at: 0 }; pane("results"); status(`${x.rows.length} use${x.rows.length === 1 ? "" : "s"} of ${want}`); }));
  if (owners.length === 1) return run(owners[0]);
  if (!owners.length) return status(`No declared structure has a field ${want}`);
  menu(row_()?.getBoundingClientRect() || { x: innerWidth / 2, y: innerHeight / 3 }, owners.map((o) => ({ icon: "struct", name: o, act: () => run(o) })), want);
}
/** Layouts kept by name: each view's panels, as IDA's desktops. */
let layouts = {};
const layoutMenu = [];
function paintLayouts() {
  layoutMenu.length = 0;
  const names = Object.keys(layouts);
  layoutMenu.push(...PRESETS.map(([n, l]) => ({ name: n, icon: "layout", act: () => arrange(n, l) })), null);
  layoutMenu.push(...(names.length ? names.map((n) => ({ name: n, icon: "layout", act: () => useLayout(n) })) : [{ name: "None saved yet", off: () => true }]));
}
function saveLayoutAs() {
  prompt("Name for this layout", "", (v) => {
    const n = v.trim();
    if (!n) throw new Error("give it a name");
    layouts = { ...layouts, [n]: { view, layout: dock.layout() } };
    ui({ layouts });
    paintLayouts();
    toast(`Layout ${clean(n)} saved`, { icon: "layout", kind: "good", ms: 1800 });
  });
}
const useLayout = (n) => layouts[n] && arrange(n, layouts[n]);
function arrange(n, l) {
  if (l.view !== view) setView(l.view);
  dock.load(l.layout);
  saveDesks();
  status(`Layout: ${n}`);
}
function deleteLayout() {
  const names = Object.keys(layouts);
  if (!names.length) return status("No layouts saved");
  menu({ x: innerWidth / 2, y: innerHeight / 3 }, names.map((n) => ({ icon: "minus", name: n, act: () => { const { [n]: _, ...rest } = layouts; layouts = rest; ui({ layouts }); paintLayouts(); } })), "Delete a layout");
}
/** A font for code, as Preferences ▸ Code and size chooses it. */
const FONTS = [["", "As the theme has it"], ["ui-monospace, 'SF Mono', Menlo, monospace", "System monospace"], ["Menlo, monospace", "Menlo"], ["'SF Mono', monospace", "SF Mono"], ["'JetBrains Mono', monospace", "JetBrains Mono"], ["'Fira Code', monospace", "Fira Code"], ["'Cascadia Code', monospace", "Cascadia Code"], ["Consolas, monospace", "Consolas"], ["'IBM Plex Mono', monospace", "IBM Plex Mono"], ["'Source Code Pro', monospace", "Source Code Pro"], ["'Courier New', monospace", "Courier New"]];
let codeFont = "";
function setFont(f) {
  codeFont = FONTS.some((x) => x[0] === f) ? f : "";
  if (codeFont) root.style.setProperty("--mono", codeFont); else root.style.removeProperty("--mono");
  for (const v of [list, listing, listing2, pseudo, hex]) v.paint();
  graph.draw();
  program.scroll(program.top);
  ui({ font: codeFont });
}
function stringsSetup() {
  const min = el("input", "rx-field"), wide = el("input"), all = el("input");
  min.type = "number"; min.min = "1"; min.value = String(stringSetup?.min ?? 3); min.setAttribute("aria-label", "Shortest string");
  wide.type = "checkbox"; wide.checked = !!stringSetup?.wide;
  all.type = "checkbox"; all.checked = !!stringSetup?.all;
  dialog("Strings", [el("p", "dim", "Which strings the Strings list shows, as IDA's Strings ▸ Setup."), el("label", "", "Shortest, in characters", min), el("label", "pv-check", wide, "UTF-16 strings too"), el("label", "pv-check", all, "Every string in data, not only those the code uses")],
    [["Cancel"], ["As repX shows them", () => { stringSetup = null; ui({ strings: null }); showList("strings"); }], ["Show", () => { stringSetup = { min: Math.max(1, Number(min.value) || 3), wide: wide.checked, all: all.checked }; ui({ strings: stringSetup }); showList("strings"); }, true]]);
}
async function reanalyze(one) {
  const r = await ask(one ? { do: "reanalyze", addr: fn.addr } : { do: "reanalyze" });
  await work.ui.reload();
  toast(one ? `${fn.name} analysed again: ${r.changed ? "it changed" : "nothing changed"}` : `Analysed again: ${r.functions.toLocaleString()} functions (${r.before.toLocaleString()} before)`, { icon: "zap", kind: "good" });
}
async function promptTags() {
  const now = fn.tags || [];
  prompt(`Tags of ${fn.name}, separated by commas`, now.join(", "), async (v) => {
    const want = v.split(",").map((t) => t.trim()).filter(Boolean);
    for (const t of now.filter((t) => !want.includes(t))) await ask({ do: "tag", addr: fn.addr, tag: t, on: false });
    for (const t of want.filter((t) => !now.includes(t))) await ask({ do: "tag", addr: fn.addr, tag: t, on: true });
    work.note({ edited: true });
    await work.ui.reload();
    toast(want.length ? `Tagged ${want.join(", ")}` : "Tags removed", { icon: "tag", kind: "good", ms: 1800 });
  });
}
async function structFromVar() {
  const v = varAt();
  prompt(`A structure for what ${v.name} points to: its name`, "", (n) => work.edit({ do: "struct-from-var", func: fn.addr, var: v.key, name: n.trim() }, `struct ${n.trim()} made from ${v.name}`));
}
function mapVar() {
  const v = varAt(), at = row_()?.getBoundingClientRect() || { x: innerWidth / 2, y: innerHeight / 3 };
  const others = fn.vars.filter((x) => x.key !== v.key && x.name !== v.name);
  menu(at, [...others.map((x) => ({ icon: "split", name: `${x.name} (${x.type})`, act: () => quiet(work.edit({ do: "map-var", func: fn.addr, var: v.key, to: x.key }, `${v.name} is ${x.name}`)) })), null, { icon: "undo", name: "Its own variable again", act: () => quiet(work.edit({ do: "map-var", func: fn.addr, var: v.key, to: "" }, `${v.name} is its own again`)) }], `Map ${v.name} to`);
}
function graphOverview() {
  graph.overview = !graph.overview;
  graph.draw();
  ui({ overview: graph.overview });
}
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
  picked.set([]); high.set([]);
  program.reset(); tables.reset(); tell("file", null);
  ops?.closed(); // design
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

// ---- phase 6: Ghidra's Select menu, its highlight, and its arrows ----

/** What each Select command asks the engine for. Those marked `here` start
    from the selection, or from where the caret is when nothing is selected. */
const PICKS = {
  selComplement: { what: "complement", here: true }, selCode: { what: "instructions" }, selData: { what: "data" }, selStrings: { what: "strings" },
  selPointers: { what: "pointers" }, selUndefined: { what: "undefined" }, selBlock: { what: "block", here: true }, selLoop: { what: "loop", here: true },
  selectFunc: { what: "function", here: true }, selDead: { what: "dead" },
  selFlowFrom: { what: "flow-from", here: true, calls: true }, selFlowTo: { what: "flow-to", here: true, calls: true },
  selNearFrom: { what: "flow-from", here: true }, selNearTo: { what: "flow-to", here: true },
  selScopeFrom: { what: "scope-from", here: true }, selScopeTo: { what: "scope-to", here: true },
  selRefsFrom: { what: "refs-from", here: true }, selRefsTo: { what: "refs-to", here: true },
  selCallers: { what: "callers", here: true }, selCallees: { what: "callees", here: true },
  selPatched: { what: "patched" }, selEdited: { what: "edited" }, selMarks: { what: "bookmarks" }, selNotes: { what: "comments" },
};
const from_ = () => (picked.size ? { ranges: picked.wire() } : { addr: sel });
/** Select what the engine finds; with Select ▸ Add to what is selected, it
    joins what is selected already. */
let adding = false;
async function pickOut({ here: near, ...request }) {
  const r = await ask({ do: "select", ...request, ...(near ? from_() : {}) });
  if (!r.count) return status("Nothing like that to select");
  selectRanges(adding ? [...picked.list, ...r.ranges] : r.ranges, r.more ? `Selected the first ${r.ranges.length.toLocaleString()} of ${r.count.toLocaleString()} ranges` : undefined);
  // Bring the first of it into view, unless some of it is.
  if (dock.visible("program") && !program.shows(picked)) await program.show(hexOf(picked.list[0][0]));
}
function promptPickBytes() {
  prompt(`Select bytes from ${sel}: how many (negative for those before), or the address to stop at, as 0x…`, "0x10", async (v) => {
    const t = v.trim(), n = Number(t);
    if (!t || !Number.isInteger(n) || n === 0) throw new Error("give a count, like 16, or an address");
    if (/^0x/i.test(t) && regionOf(t)) return selectRanges([big(t) < big(sel) ? [big(t), endOf(sel)] : [big(sel), big(t) + 1n]]);
    await pickOut({ what: "bytes", addr: sel, count: Math.abs(n), back: n < 0 });
  });
}
const atPick = () => program.els?.get(program.caret)?.getBoundingClientRect() || row_()?.getBoundingClientRect() || { x: innerWidth / 2, y: innerHeight / 3 };
async function pickTag() {
  const r = await ask({ do: "list", what: "functions", columns: ["tags"] });
  const tags = [...new Set(r.rows.flatMap((x) => (x.tags ? x.tags.split(/,\s*/) : [])))].sort();
  if (!tags.length) return toast("No function has a tag yet: Edit ▸ Functions ▸ Tags adds some", { icon: "tag" });
  menu(atPick(), tags.map((t) => ({ icon: "tag", name: t, act: () => quiet(pickOut({ what: "tag", tag: t })) })), "Select functions tagged");
}
const pickColour = () => menu(atPick(), [{ icon: "color", name: "Any colour", act: () => quiet(pickOut({ what: "color" })) }, null, ...COLORS.map(([n, c]) => ({ icon: "color", name: n, act: () => quiet(pickOut({ what: "color", color: c })) }))], "Select what is coloured");
/** Step through the pieces of a selection or a highlight. */
async function stepRange(ranges, back, what) {
  const a = ranges.step(big(sel ?? 0), back);
  if (a == null) return status(`No ${back ? "earlier" : "later"} ${what}`);
  await go(hexOf(a));
}
/** What can be done to a highlight: it stays while selections come and go. */
function highlight(act) {
  if (act === "set") high.set(picked.wire());
  else if (act === "add") high.add(picked.wire());
  else if (act === "cut") high.cut(picked.wire());
  else if (act === "clear") high.set([]);
  program.selection();
  listing.paint();
  status(high.size ? `Highlighted ${high.size.toLocaleString()} range${high.size === 1 ? "" : "s"}` : "Nothing highlighted");
}
/** Which way the arrows look, and whether for what isn't that. */
let seekBack = false, seekNot = false;
const SEEKS = { seekInsn: ["insn", "instructions"], seekData: ["data", "data"], seekUndef: ["undefined", "undefined bytes"], seekLabel: ["label", "label"], seekFunc: ["function", "function"], seekNonFunc: ["nonfunction", "code or data outside functions"], seekByte: ["byte", "different byte"], seekMark: ["bookmark", "bookmark"], seekString: ["string", "string"], seekPointer: ["pointer", "pointer"], seekNote: ["comment", "comment"], seekColour: ["color", "colour"], seekSection: ["section", "section"] };
async function seek(what) {
  const r = await ask({ do: "seek", what, addr: sel || info.start || info.regions[0]?.addr, back: seekBack, not: seekNot });
  await go(r.addr);
  status(`${seekBack ? "Previous" : "Next"} ${seekNot ? "place that isn't " : ""}${what}: ${r.where}`);
}
/** Fold every function to its header, as Ghidra's outline, or open them. */
async function foldAll(what) {
  if (what === "functions") { program.outline = !program.outline; await ask({ do: "fold", all: what, on: program.outline }); }
  else { program.opened = !program.opened; await ask({ do: "fold", all: what, on: !program.opened }); }
  await program.refresh();
  if (sel) await program.show(sel);
}
/** What the caret is on that folds: its function, or opened data. */
const foldsAt = () => { const r = program.row(program.caret), f = r && program.owner(program.caret); return r?.parts || ["folded", "fn", "hidden"].includes(r?.w) ? r : f ? { w: "fn", a: f } : null; };

// Every command's behaviour, by its id in design/features/commands.json. The
// catalog gives names, menus, icons, toolbars and keys; this gives `act`,
// `off` (unavailable now), `on` (ticked) and, where it changes, a `label`.
const panelCmd = (id) => ({ on: () => dock.isOpen(id), off: noFile, act: () => (dock.visible(id) ? dock.close(id) : pane(id)) });
const textOf = (rows) => rows.map((r) => "    ".repeat(r.i || 0) + r.t).join("\n");
const C = {
  about: { act: () => prefs.open("about") },
  windows: { act: () => gallery(COMMAND_LIST.filter((c) => c.menu.startsWith("Window/")).map((c) => ({ name: c.name.replace("…", ""), icon: c.icon, group: c.menu.split("/")[1], like: c.m || "", on: !!c.on?.(), off: !!c.off?.(), act: () => (c.id.startsWith("p.") ? pane(c.id.slice(2)) : c.act()) }))) },
  iconSettings: { act: () => prefs.open("icons") },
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
  exportIdc: { off: noFile, act: () => quiet(work.export("idc")) },
  exportGhidra: { off: noFile, act: () => quiet(work.export("ghidra")) },
  exportX64dbg: { off: noFile, act: () => quiet(work.export("x64dbg")) },
  exportR2: { off: noFile, act: () => quiet(work.export("r2")) },
  exportCsv: { off: noFile, act: () => quiet(work.export("csv")) },
  exportHtml: { off: noFile, act: () => quiet(work.export("html")) },
  exportSarif: { off: noFile, act: () => quiet(work.export("sarif")) },
  importScript: { off: noFile, act: () => work.importScript() },
  loadPdb: { off: () => !info?.format?.startsWith("PE"), act: () => work.loadPdb() },
  calculator: { off: noFile, act: () => { pane("calc"); tools.calc(); } },
  converter: { off: noFile, act: () => { pane("convert"); tools.converter(); } },
  xorSearch: { off: noFile, act: () => { pane("xorsearch"); tools.xorSearch(); } },
  checksums: { off: noFile, act: () => { pane("checksums"); quiet(tools.checksums()); } },
  entropyGraph: { off: noFile, act: () => { pane("entropy"); quiet(tools.entropy()); } },
  takeSnapshot: { off: noFile, act: () => prompt("A name for this snapshot", new Date().toLocaleString(), (n) => n.trim() && work.edit({ do: "snapshot", act: "take", name: n.trim() }, "Snapshot taken")) },
  snapshotManager: { off: noFile, act: () => { pane("snapshots"); quiet(tools.snapshots()); } },
  compareFile: { off: noFile, act: () => tools.compare() },
  takeMatchedNames: { off: () => noFile() || !tools.other, act: () => { pane("compare"); quiet(tools.showCompare()); } },
  searchProject: { off: () => !work.project, act: () => { pane("projsearch"); quiet(tools.searchAll()); } },
  loadSigs: { off: noFile, act: () => tools.loadSigs() },
  scriptCommand: { off: noFile, act: () => { pane("script"); analyzers.script(); setTimeout(() => $("pane-script").querySelector(".sc-code")?.focus(), 50); } },
  scriptFile: { off: noFile, act: () => analyzers.scriptFile() },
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
  fullScreen: { on: () => (hosted ? shellFull : !!document.fullscreenElement), act: () => fullScreen() },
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

  // ---- phase 1 ----
  commentRepeat: { off: noSel, act: () => promptNote("repeatable") },
  commentPre: { off: noSel, act: () => promptNote("pre") },
  commentPost: { off: noSel, act: () => promptNote("post") },
  commentPlate: { off: noSel, act: () => promptNote("plate") },
  commentFunc: { off: noFn, act: () => promptNote("function") },
  commentPseudo: { off: () => !pseudoRow()?.a, act: () => promptNote("pseudo") },
  makeCode: { off: () => !sel || (fn && listing.rows.some((r) => r.a === sel) && !fn.loose), act: () => quiet(makeCodeHere()) },
  deleteFunc: { off: () => !fn || fn.loose, act: () => dialog(`Delete ${clean(fn.name)}?`, [el("p", "", "Its code stays; it is no longer a function, and calls to it reach an address. Undo brings it back.")], [["Cancel"], ["Delete", () => work.edit({ do: "delete-function", addr: fn.addr }, `${fn.name} deleted`), true]]) },
  funcBounds: { off: () => !fn || fn.loose, act: () => promptBounds() },
  funcTail: { off: () => !fn || fn.loose, act: () => promptTail() },
  funcNoReturn: { on: () => !!fn?.noreturn, off: () => !fn || fn.loose, act: () => quiet(work.edit({ do: "noreturn", addr: fn.addr, on: !fn.noreturn }, fn.noreturn ? `${fn.name} returns` : `${fn.name} never returns`)) },
  spDelta: { off: () => !insnAt(), act: () => promptSp() },
  frame: { off: () => !fn || fn.loose, act: () => pane("frame") },
  renameReg: { off: () => !fn || fn.loose, act: () => promptRegister() },
  insnColor: { off: noSel, act: () => pickColor(false) },
  funcColor: { off: () => !fn || fn.loose, act: () => pickColor(true) },
  funcTags: { off: () => !fn || fn.loose, act: () => promptTags() },
  hide: { off: () => !insnAt() && picked.size !== 1, act: () => quiet(hideHere()) },
  unhide: { off: () => !hiddenAt(sel), act: () => quiet(work.edit({ do: "unhide", addr: sel }, "Shown again")) },
  align: { off: () => !dataAddr(), act: () => prompt(`Align from ${dataAddr()} to the next multiple of`, "16", (v) => work.edit({ do: "align", addr: dataAddr(), align: Number(v) }, `Aligned to ${v}`)) },
  makePascal: { off: () => !dataAddr(), act: () => quiet(ask({ do: "make-string", addr: dataAddr(), kind: "pascal" }).then((r) => { work.note(r); return dataChanged(sel, `${sel} is now a Pascal string`); })) },
  opPtr: { off: () => !insnAt(), act: () => quiet(operandAs("ptr")) },
  opStack: { off: () => !insnAt(), act: () => quiet(operandAs("stack")) },
  opNeg: { off: () => !insnAt(), act: () => quiet(operandAs("neg")) },
  opNot: { off: () => !insnAt(), act: () => quiet(operandAs("not")) },
  opManual: { off: () => !insnAt(), act: () => prompt(`Operands of ${insnAt().m} at ${sel}, as you want them read (empty shows them as decoded)`, insnAt().k === "manual" ? insnAt().o : "", (v) => work.edit({ do: "manual-operand", addr: sel, text: v }, v ? "Operands written by hand" : "Operands as decoded")) },
  equate: { off: () => !insnAt(), act: () => prompt(`A name for the constant at ${sel}`, "", (v) => work.edit({ do: "equate", addr: sel, name: v.trim() }, `${v.trim()} set`)) },
  structFromSel: { off: () => picked.size !== 1, act: () => { const s = rangeSpan(); prompt(`A structure of the ${s.len} bytes from ${s.addr}: its name`, "", async (n) => { const r = await work.edit({ do: "struct-from", addr: s.addr, len: s.len, name: n.trim() }, `struct ${n.trim()} made and applied`); selectRange(null); return r; }); } },
  applyStruct: { off: () => !dataAddr(), act: () => quiet(pickType("struct", (n) => defineData(n))) },
  bitfieldEnum: { off: noFile, act: () => quiet(pickType("enum", (n) => work.edit({ do: "type-edit", name: n, op: "flags", on: true }, `${n} is a bit field`))) },
  fill: { off: noSel, act: () => promptFill() },
  exportDif: { off: () => $("save").hidden, act: () => quiet(work.export("dif")) },
  importDif: { off: noFile, act: () => importDif() },
  revertPatch: { off: () => $("save").hidden, act: () => pane("patches") },
  selectAll: { off: noFn, act: () => { if (view === "hex" && hex.rows.length) { const l = hex.rows.at(-1); selectRange("0x" + hex.rows[0].a, "0x" + (BigInt("0x" + l.a) + BigInt(l.b.length - 1)).toString(16)); } else { const a = listing.rows.filter((r) => r.a); selectRange(a[0]?.a, a.at(-1)?.a); } } },
  selectRange: { on: () => !!anchor, off: noSel, act: () => { if (anchor) { anchor = null; status("Selection anchored no longer"); } else { anchor = sel; selectRange(sel, sel); status(`Anchored at ${sel}: pick where the selection ends`); } } },
  selectNone: { off: () => !picked.size && !anchor, act: () => { anchor = null; selectRanges([], "Nothing selected; Select ▸ What was selected before brings it back"); } },
  splitVar: { off: () => !pseudoRow()?.a, act: () => quiet(work.edit({ do: "split", func: fn.addr, addr: pseudoRow().a }, "Split into a variable of its own")) },
  mapVar: { off: () => !varAt(), act: () => mapVar() },
  resetPtr: { off: () => !varAt(), act: () => quiet(work.edit({ do: "local", func: fn.addr, var: varAt().key, type: "" }, `${selVar} has the type the decompiler found`)) },
  toStructPtr: { off: () => !varAt(), act: () => { const v = varAt(); quiet(pickType("struct", (n) => work.edit({ do: "local", func: fn.addr, var: v.key, type: `${n} *` }, `${v.name} is a ${n} *`))); } },
  newStructVar: { off: () => !varAt(), act: () => structFromVar() },
  fieldRefs: { off: () => !pseudoRow(), act: () => quiet(fieldRefs()) },
  collapse: { off: () => blockAt() == null, act: () => foldAt(blockAt(), true) },
  expandAll: { off: () => !folded.size, act: () => { folded = new Set(); showPseudo(); } },
  braceMatch: { off: () => pseudo.sel < 0, act: () => matchBrace() },
  pseudoNumber: { off: () => !selNum, act: () => pseudoNumber() },
  jumpFunc: { off: noFile, act: () => quiet(chooser("functions", "Jump to a function")) },
  jumpName: { off: noFile, act: () => quiet(chooser("names", "Jump to a name")) },
  jumpOffset: { off: noFile, act: () => prompt("A file offset, in hex", "0x", (v) => ask({ do: "file-offset", offset: v.trim() }).then((r) => go(r.addr))) },
  jumpProblem: { off: noFile, act: () => quiet(nextOf("problem")) },
  nextCode: { off: noFile, act: () => quiet(nextOf("code")) },
  nextData: { off: noFile, act: () => quiet(nextOf("data")) },
  nextUnexplored: { off: noFile, act: () => quiet(nextOf("unexplored")) },
  nextExplored: { off: noFile, act: () => quiet(nextOf("explored")) },
  nextVoid: { off: noFile, act: () => quiet(nextOf("void")) },
  nextImm: { off: noFile, act: () => prompt("The next instruction using the value, in hex (0x…) or decimal", work.last?.value || "", (v) => nextOf("imm", v.trim())) },
  jumpOperand: { off: () => !row()?.t, act: () => quiet(go(row().t)) },
  jumpNewWindow: { off: () => !row()?.t, act: () => quiet(second(row().t)) },
  secondListing: { off: noFn, act: () => quiet(second(sel || fn.addr)) },
  searchRegex: { off: noFile, act: () => menu({ x: innerWidth / 2, y: innerHeight / 4 }, [["strings", "In strings", "string"], ["insn", "In the listing", "read"], ["pseudo", "In the pseudo-C", "source"], ["names", "In names", "tag"]].map(([k, n, pic]) => ({ icon: pic, name: n, act: () => work.search("regex", { in: k }) })), "Regular expression") },
  searchWithin: { on: () => withinSel, off: () => !picked.size && !withinSel, act: () => { withinSel = !withinSel; status(withinSel ? "Searches keep to the selection" : "Searches cover the file"); } },
  searchNotFunc: { off: noFile, act: () => quiet(work.find("notfunc")) },
  searchSuspicious: { off: noFile, act: () => quiet(work.find("suspicious")) },
  searchErrors: { off: noFile, act: () => quiet(work.find("errors")) },
  searchAll: { off: noFile, act: () => work.search("all") },
  searchScalars: { off: noFile, act: () => prompt("Scalars from and to, in hex or decimal, like 0x100 0x1ff", "", (v) => { const [min, max] = v.trim().split(/[\s,]+/); return work.find("scalars", { min, max: max || min }, v); }) },
  searchTables: { off: noFile, act: () => quiet(work.find("tables")) },
  searchDirect: { off: noFile, act: () => work.search("direct") },
  searchEncoded: { off: noFile, act: () => quiet(work.find("encoded")) },
  searchLike: { off: () => !insnAt(), act: () => quiet(work.find("like", { addr: sel }, `${insnAt().m} ${insnAt().o}`)) },
  strrefs: { off: noFile, act: () => showList("strrefs") },
  intercalls: { off: noFile, act: () => showList("intercalls") },
  funcColumns: { off: noFile, act: () => { showList("functions"); setTimeout(() => chooseColumns(listHead.getBoundingClientRect()), 50); } },
  stringsSetup: { off: noFile, act: () => stringsSetup() },
  optBytes: { on: () => opts.bytes, act: () => setOpt("bytes", !opts.bytes) },
  optPrefix: { on: () => opts.prefix, act: () => setOpt("prefix", !opts.prefix) },
  optSp: { on: () => opts.sp, act: () => setOpt("sp", !opts.sp) },
  optAuto: { on: () => opts.auto, act: () => setOpt("auto", !opts.auto) },
  optAtt: { on: () => opts.att, act: () => setOpt("att", !opts.att) },
  optUpper: { on: () => opts.upper, act: () => setOpt("upper", !opts.upper) },
  optHighlight: { on: () => opts.highlight, act: () => { lit = null; setOpt("highlight", !opts.highlight); } },
  optPcode: { on: () => opts.pcode, off: noFile, act: () => setOpt("pcode", !opts.pcode) },
  syncViews: { on: () => opts.sync, act: () => setOpt("sync", !opts.sync) },
  hexW8: { on: () => opts.hexWidth === 8, act: () => setOpt("hexWidth", 8) },
  hexW16: { on: () => opts.hexWidth === 16, act: () => setOpt("hexWidth", 16) },
  hexW32: { on: () => opts.hexWidth === 32, act: () => setOpt("hexWidth", 32) },
  hexW64: { on: () => opts.hexWidth === 64, act: () => setOpt("hexWidth", 64) },
  hexBytes: { on: () => opts.hexData === "bytes", act: () => setOpt("hexData", "bytes") },
  hexWords: { on: () => opts.hexData === "words", act: () => setOpt("hexData", "words") },
  hexDwords: { on: () => opts.hexData === "dwords", act: () => setOpt("hexData", "dwords") },
  hexQwords: { on: () => opts.hexData === "qwords", act: () => setOpt("hexData", "qwords") },
  hexFloats: { on: () => opts.hexData === "floats", act: () => setOpt("hexData", "floats") },
  hexAscii: { on: () => opts.hexText === "ascii", act: () => setOpt("hexText", "ascii") },
  hexLatin1: { on: () => opts.hexText === "latin1", act: () => setOpt("hexText", "latin1") },
  hexUtf16: { on: () => opts.hexText === "utf16", act: () => setOpt("hexText", "utf16") },
  hexEbcdic: { on: () => opts.hexText === "ebcdic", act: () => setOpt("hexText", "ebcdic") },
  hexEdit: { on: () => hexEditing, off: noFile, act: () => { hexEditing = !hexEditing; editNibble = null; if (hexEditing) { dock.show("hex"); $("hex").focus(); } status(hexEditing ? "Type hex digits over a byte to change it; your file is untouched" : "Bytes read only"); } },
  relayout: { off: noFn, act: () => { drawGraph(); dock.show("graph"); } },
  fitGraph: { off: noFn, act: () => { dock.show("graph"); graph.fit(); } },
  graphOverview: { on: () => !!graph.overview, off: noFn, act: () => graphOverview() },
  graphImage: { off: noFn, act: () => { dock.show("graph"); requestAnimationFrame(() => views.saveImage($("graph"), `${fn.name}.graph.png`)); } },
  saveLayout: { off: noFile, act: () => saveLayoutAs() },
  deleteLayout: { off: () => !Object.keys(layouts).length, act: () => deleteLayout() },
  reanalyze: { off: noFile, act: () => quiet(reanalyze(false)) },
  reanalyzeFunc: { off: () => !fn || fn.loose, act: () => quiet(reanalyze(true)) },
  layouts: {},
  themes: {}, iconSet: {}, keymap: {}, recent: {}, toolbars: {}, sections: {},

  // ---- phase 6: the whole program as one listing ----
  program: { on: () => view === "program", off: noFile, act: () => setView("program") },
  optOffset: { on: () => opts.offset, act: () => setOpt("offset", !opts.offset) },
  outline: { on: () => !!program.outline, off: noFile, act: () => { dock.show("program"); return foldAll("functions"); } },
  foldHere: { off: () => !dock.visible("program") || !foldsAt(), act: () => quiet(foldRow(foldsAt())) },
  openData: { on: () => !!program.opened, off: noFile, act: () => { dock.show("program"); return foldAll("data"); } },
  selAdd: { on: () => adding, off: noFile, act: () => { adding = !adding; status(adding ? "The Select menu adds to what is selected" : "The Select menu starts afresh"); } },
  selRestore: { off: () => !before.length, act: () => selectRanges(before) },
  selBytes: { off: noSel, act: () => promptPickBytes() },
  selColour: { off: noFile, act: () => pickColour() },
  selTag: { off: noFile, act: () => quiet(pickTag()) },
  selTable: { off: () => !picked.size, act: () => { tables.open("ranges"); } },
  selNext: { off: () => !picked.size, act: () => quiet(stepRange(picked, false, "selected range")) },
  selPrev: { off: () => !picked.size, act: () => quiet(stepRange(picked, true, "selected range")) },
  highSet: { off: () => !picked.size, act: () => highlight("set") },
  highAdd: { off: () => !picked.size, act: () => highlight("add") },
  highCut: { off: () => !picked.size || !high.size, act: () => highlight("cut") },
  highClear: { off: () => !high.size, act: () => highlight("clear") },
  highPick: { off: () => !high.size, act: () => selectRanges(high.wire()) },
  highNext: { off: () => !high.size, act: () => quiet(stepRange(high, false, "highlighted range")) },
  highPrev: { off: () => !high.size, act: () => quiet(stepRange(high, true, "highlighted range")) },
  seekBack: { on: () => seekBack, off: noFile, act: () => { seekBack = !seekBack; status(seekBack ? "The arrows look backwards" : "The arrows look forwards"); } },
  seekNot: { on: () => seekNot, off: noFile, act: () => { seekNot = !seekNot; status(seekNot ? "The arrows look for what isn't of the kind" : "The arrows look for the kind"); } },
  forgetPlaces: { off: () => !trail.length && !ahead.length, act: () => { trail = []; ahead = []; status("Forgotten where you've been"); } },
  ...Object.fromEntries(Object.entries(PICKS).map(([id, p]) => [id, { off: p.here ? noSel : noFile, act: () => quiet(pickOut(p)) }])),
  ...Object.fromEntries(Object.entries(SEEKS).map(([id, [what]]) => [id, { off: noFile, act: () => quiet(seek(what)) }])),
};
// debugger: x64dbg's windows and commands (debugwin.js)
Object.assign(C, debugWindows({ ask, dbg, dock, PANES, el, clean, jump, prompt, listing, graph, go: (a) => quiet(go(a)), view: (v) => setView(v), sel: () => sel, fn: () => fn, info: () => info, server: () => !!api?.server }));
// design: the overview board, a window like any other.
C.overview = { off: noFile, on: () => dock.visible("overview"), act: () => dock.show("overview") };
for (const [id] of PANELS) C["p." + id] = panelCmd(id);
Object.assign(C, partCommands);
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
window.repxCommand = (id) => { const c = C[id]; if (!c) throw new Error("no command " + id); if (c.off?.()) throw new Error(`${id} isn't available now`); return Promise.resolve(c.act()).finally(toolsSoon); };
window.repxProject = (r) => work.act(r);
// For tools/gui_check.mjs and scripts: what each command is, and the rest.
window.repxCommandList = () => Object.fromEntries(COMMAND_LIST.filter((c) => !c.sub).map((c) => [c.id, !!c.off?.()]));
window.repxCommandKeys = (id) => C[id]?.keys || "";
window.repxKeymap = (k) => setKeymap(k);
window.repxCounts = () => [readyCount(), plannedCount()];
window.repxAsk = (r) => ask(r);
window.repxToolbar = (id, on) => showToolbar(id, on);
// Phase 1's hooks: go somewhere as a link would, and the saved layouts.
window.repxGo = (q, how) => go(q, how);
window.repxLayouts = () => Object.keys(layouts);
window.repxLayout = (n) => { const l = layoutMenu.find((x) => x?.name === n); if (!l) throw new Error(`no layout ${n}`); l.act(); };
window.repxToolbar = (id, on) => showToolbar(id, on);
window.repxShow = (id) => void pane(id);
window.repxTable = (id, how) => tables.open(id, how);
window.repxTheme = (id) => setTheme(id, true);
window.repxGraph = (z) => { if (z) graph.zoom(z); return { z: graph.z, nodes: graph.g.nodes.length, overview: !!graph.overview }; };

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
  for (const b of [...toolButtons, ...otherTools]) b.title = tip(b.cmd);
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
  fonts: FONTS, font: () => codeFont, setFont: (f) => setFont(f),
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
  icons: () => ({ set: currentIcons(), follow: !!kept.ui?.iconsFollow }),
  names: () => kept.ui?.names || "short",
  setNames: (v) => quiet(setNames(v)),
  setIcons: (id, follow) => chooseIcons(id, follow),
  version: () => version,
  settings: () => kept,
  replaceSettings: async (j) => { kept = j; clearTimeout(keeping); await Promise.resolve(api.keep(kept)).catch(() => {}); },
  catalog: () => C.catalog.act(),
});
/** How mangled names show, kept, and shown at once in the open file. */
async function setNames(style) {
  ui({ names: style });
  if (!info) return;
  await ask({ do: "names", style });
  await fill();
  if (fn) await load(fn.addr, sel || fn.addr);
  toast(style === "off" ? "Names as the file spells them" : `${style === "full" ? "Full" : "Short"} names`, { icon: "function", kind: "good", ms: 1600 });
}
// Icon sets: one chosen, or the one that suits each theme.
const THEME_ICONS = { modern: "outline", crt: "pixel", analog: "duotone" };
function chooseIcons(id, follow) {
  ui({ icons: follow ? null : id || currentIcons(), iconsFollow: !!follow });
  setIcons(follow ? THEME_ICONS[root.dataset.theme] || "outline" : id || currentIcons());
}
const iconMenu = ICON_SETS.map(([id, label]) => ({ name: label, on: () => !kept.ui?.iconsFollow && currentIcons() === id, act: () => { chooseIcons(id, false); toast(`Icons: ${label}`, { icon: "guide", kind: "good", ms: 1800 }); } }))
  .concat([null, { name: "Follow the theme", on: () => !!kept.ui?.iconsFollow, act: () => chooseIcons(null, true) }]);
const keymapMenu = KEYMAPS.map(([id, label]) => ({ name: label, on: () => keymap === id, act: () => { setKeymap(id); toast(`Keys now as in ${label}`, { icon: "keyboard", kind: "good", ms: 2200 }); } }));

// ---- menus ----

const themeMenu = [{ name: "Follow the system", icon: "system", act: () => setTheme(null) }, ...THEMES.flatMap((t) => [null, ...t.palettes.map((p) => ({ name: `${t.label}: ${p.label}`, on: () => root.dataset.palette === p.id, act: () => setTheme(p.id) }))])];
const recentMenu = [{ name: "None yet", off: () => true }];
const sectionsMenu = [];
const toolbarMenu = TOOLBARS.map(([id, label]) => ({ name: label, on: () => toolbarShown(id), act: () => showToolbar(id, !toolbarShown(id)) }));
const SUBS = { themes: themeMenu, icons: iconMenu, recent: recentMenu, keymaps: keymapMenu, toolbars: toolbarMenu, sections: sectionsMenu, layouts: layoutMenu };
const TOP = ["repX", "File", "Edit", "Select", "Jump", "Search", "View", "Analysis", "Debug", "Tools", "Window", "Help"];
function buildMenus() {
  const menus = TOP.map((name) => ({ name, items: [], ...(name === "repX" ? { app: true } : {}), ...(name === "Help" ? { search: true } : {}) }));
  const ICONS_ = { File: "file", Edit: "rename", Select: "select", Jump: "goto", Search: "search", View: "window", Analysis: "zap", Debug: "debug", Tools: "toolbox", Window: "dock", Help: "info" };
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
  if (!names.length) return toast(kind === "enum" ? "No enums yet: Window ▸ Data ▸ Enums makes one" : "No structures yet: Window ▸ Data ▸ Structures makes one", { icon: "warn" });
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
  details();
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
  if (hosted) return post("fullscreen");
  if (document.fullscreenElement) return document.exitFullscreen().catch(() => {});
  // Chrome and Edge let the page keep Escape: holding it leaves full screen.
  return document.documentElement.requestFullscreen?.({ navigationUI: "hide" })
    .then(() => navigator.keyboard?.lock?.(["Escape"]))
    .then(() => toast(navigator.keyboard?.lock ? "Full screen: hold Esc to leave" : `Full screen: Esc leaves; ${keys(C.back.keys)} goes back`, { icon: "maximize", ms: 2600 }))
    .catch(() => {});
}
document.addEventListener("fullscreenchange", () => { if (!document.fullscreenElement) navigator.keyboard?.unlock?.(); refreshTools(); });
/** What the desktop window's program asks of the page. */
const forHost = {
  run: (id) => hostPicked(id, window.repxCommand),
  open: (files) => openAll(work.project ? files : files.slice(0, 1)),
  full: (on) => { if (shellFull !== on) { shellFull = on; refreshTools(); } },
  title: () => (info ? clean(info.title) : ""),
  said: (m) => toast(m, { icon: m.startsWith("Saved") ? "save" : "warn", kind: m.startsWith("Saved") ? "good" : "bad" }),
  leave: (all, windows, then) => leave(all, windows, then),
  unsaved: () => !$("save").hidden || dbg.active,
};
addEventListener("mouseup", (e) => {
  if ((e.button !== 3 && e.button !== 4) || !info) return;
  e.preventDefault();
  quiet(e.button === 3 ? back() : forward());
});

// ---- quitting ----

/** Close the desktop window, or every window and repX, asking as `quit` does. */
async function leave(all, windows, then) {
  const go = async () => { await keepNow({}); then(); };
  if (kept.ui?.quietQuit) return go();
  if (document.querySelector("dialog[open]")) return;
  const last = all || windows < 2, name = last ? "Quit repX?" : "Close this window?", tick = el("input");
  tick.type = "checkbox";
  tick.id = "quiet-quit";
  dialog(name, [
    el("p", "", "Names, comments, types, bookmarks and layouts are already saved."),
    $("save").hidden ? null : el("p", "warn", icon("warn"), " Your patches haven't been saved to a file. Use File ▸ Save patched copy first, or they are lost."),
    all && windows > 1 ? el("p", "", `All ${windows} windows close.`) : null,
    dbg.active ? el("p", "warn", icon("warn"), " The debugging session ends too.") : null,
    el("label", "pv-check", tick, "Don't ask me again"),
  ], [["Cancel"], [last ? "Quit repX" : "Close window", async () => { if (tick.checked) await keepNow({ quietQuit: true }); await go(); }, true]]);
}
/** Quit `repx gui`: asked twice, unless the analyst said not to ask again. */
function quit() {
  if (hosted) return leave(true, 1, () => post("quit"));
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
  program.scroll(program.top);
  program.redraw();
  tables.sized();
  ui({ codeSize });
}

function pickFiles(many) {
  const p = $("picker");
  p.multiple = many;
  p.click();
}

// ---- toolbars ----

const toolButtons = [], otherTools = [];
let hiddenBars = new Set();
const toolbarShown = (id) => !hiddenBars.has(id);
const tip = (c) => `${c.name.replace("…", "")}${c.keys ? ` [${keys(c.keys)}]` : ""}`;
/** A command as a button with its icon, name and keys. */
function toolButton(c, list = otherTools) {
  const b = el("button", "rx-key tool", icon(c.icon));
  b.type = "button";
  b.title = tip(c);
  b.setAttribute("aria-label", c.name.replace("…", ""));
  b.addEventListener("click", () => quiet(Promise.resolve(c.act())));
  b.cmd = c;
  list.push(b);
  return b;
}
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
  g.append(...COMMAND_LIST.filter((c) => c.tb === id).map((c) => toolButton(c, toolButtons)));
  return g;
}));
bar.id = "toolbar";
bar.setAttribute("role", "toolbar");
bar.setAttribute("aria-label", "Tools");
const more = el("button", "rx-key tool more", icon("more"));
more.title = "More tools";
more.setAttribute("aria-label", "More tools");
more.addEventListener("click", () => {
  const r = more.getBoundingClientRect();
  menu({ x: r.left, y: r.bottom }, toolButtons.filter((b) => b.classList.contains("over") && !b.parentElement.hidden).map((b) => ({ icon: b.cmd.icon, name: b.cmd.name, keys: b.cmd.keys, off: b.cmd.off?.(), act: () => b.cmd.act() })), "Tools");
});
bar.append(more);
$("bar").after(bar);
// Right-click the toolbar to choose its groups, as in IDA.
bar.addEventListener("contextmenu", (e) => { e.preventDefault(); menu({ x: e.clientX, y: e.clientY }, TOOLBARS.map(([id, label]) => ({ name: label, icon: COMMAND_LIST.find((c) => c.tb === id)?.icon || "options", on: toolbarShown(id), act: () => showToolbar(id, !toolbarShown(id)) })), "Toolbars"); });
/** Tools that don't fit go into the » menu. */
function fitToolbar() {
  for (const b of toolButtons) b.classList.remove("over");
  more.hidden = true;
  const right = bar.getBoundingClientRect().right - 40;
  let over = false;
  for (const b of toolButtons) if (!b.parentElement.hidden && b.getBoundingClientRect().right > right) { b.classList.add("over"); over = true; }
  // A group with room for none of its tools leaves its name out too.
  for (const g of bar.querySelectorAll(".group")) g.classList.toggle("over", [...g.querySelectorAll(".tool")].every((b) => b.classList.contains("over")));
  more.hidden = !over;
}
new ResizeObserver(fitToolbar).observe(bar);
/** What each tool can do now, and which are on. Once repX has quit, the page has none. */
function refreshTools() { menusSoon(); dock?.retool(); if (bar.isConnected) for (const b of [...toolButtons, ...otherTools]) { b.disabled = !!b.cmd.off?.(); b.classList.toggle("on", !!b.cmd.on?.()); } }
function toolsSoon() { toolsDue ||= requestAnimationFrame(() => { toolsDue = 0; if (bar.isConnected) { refreshTools(); ops?.context(); } }); }
program.dress((id) => toolButton(C[id]));
for (const e of ["pointerup", "keyup"]) addEventListener(e, toolsSoon);

// design: the status band, telemetry, toolbars in context, idle panes and the
// overview board (ops.js, board.js).
ops = new Ops({
  ask: (r, q) => ask(r, q), go: (a, how) => quiet(go(a, how)), pane: (n) => pane(n), paneEl: (n) => $("pane-" + n),
  dock: () => dock, info: () => info, fn: () => fn, view: () => view, showList: (k) => showList(k),
  fit: () => fitToolbar(), server: () => !!api?.server, onCode: () => !!insnAt(),
  command: (id) => { const c = C[id]; if (c && !c.off?.()) quiet(Promise.resolve(c.act()).finally(toolsSoon)); },
  available: (id) => !!C[id] && !C[id].off?.(), keysOf: (id) => C[id]?.keys || "",
});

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
function codeMenu(at, where = "listing", r = row()) {
  if (!r?.m && where === "listing") return;
  // Follow first, then every command for this view, grouped by its menu.
  const items = where === "program" ? programItems(r) : where === "hex" ? [] : [{ icon: "right", name: r?.f === "call" ? `Go to ${clean(r.c || r.t || "")}` : "Follow", keys: "Enter", off: !r?.t, act: () => quiet(go(r.t)) }];
  let group = null;
  for (const c of COMMAND_LIST.filter((c) => c.ctx?.includes(where) && !c.off?.())) {
    const top = c.menu.split("/")[0];
    if (top !== group) { items.push(null); group = top; }
    items.push({ icon: c.icon, name: c.name.replace("…", ""), keys: c.keys, act: c.act });
  }
  menu(at, withParts(items, where, r), { pseudo: "Pseudo-C", hex: "Bytes", program: PROGRAM_KINDS[r?.w] || "Place" }[where] || "Instruction");
}
/** A context menu's items, with what the parts add for this place. */
function withParts(items, where, r) {
  for (const f of partMenus) { const more = f(where, r)?.filter((x) => x !== undefined); if (more?.length) items.push(null, ...more); }
  return items;
}
const PROGRAM_KINDS = { sec: "Section", fn: "Function", fnx: "Function", label: "Label", note: "Comment", folded: "Function", data: "Data", field: "Field", str: "String", ptr: "Pointer", bytes: "Bytes", fill: "Bytes", align: "Padding", bss: "Bytes", hidden: "Hidden" };
/** What a row that isn't an instruction can do, before the commands. */
function programItems(r) {
  const to = r.to, f = r.w === "fn" || r.w === "fnx" ? r.a : r.fn;
  return [
    ...(to ? [{ icon: "right", name: `Go to ${clean(r.v || to)}`, keys: "Enter", act: () => quiet(go(to)) }] : []),
    { icon: "xref", name: "References to it", act: () => quiet(references(r.a).then(() => dock.show("details"))) },
    ...(r.parts || ["fn", "fnx", "folded", "hidden"].includes(r.w) ? [{ icon: "enum", name: r.w === "hidden" ? "Show it again" : r.folded || r.w === "folded" || (r.parts && !r.open) ? "Open it" : "Fold it away", act: () => quiet(foldRow(r.w === "fnx" ? { ...r, w: "fn" } : r)) }] : []),
    { icon: "rename", name: "Rename…", act: () => (f ? promptRename(f) : prompt(`Name for ${r.a} (empty restores the original)`, r.w === "label" && r.named ? r.name : "", (v) => rename(r.a, v))) },
    { icon: "type", name: "Set its type…", off: !!f || r.w === "sec", act: () => quiet(work.typeGlobal(r.a)) },
  ];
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
/**
 * The radial menu on code: what is done most, one flick away, and the rest of
 * its kind in a second ring behind it. The directions never change: up names,
 * right goes on and left goes back, down opens the whole menu.
 */
function marking(at, where = "listing") {
  const r = row(), code = where === "listing";
  if (!r?.m && code) return codeMenu(at);
  // A command as a segment: its short name is on the ring, the whole in the hub.
  const of = (id, short) => { const c = C[id]; return c ? { icon: c.icon, name: c.name.replace("…", ""), short, keys: keys(c.keys), off: c.off, act: () => c.act() } : null; };
  const seg = (id, short, ...more) => ({ ...of(id, short), sub: more.length ? () => more.map(([i, s]) => of(i, s)) : null });
  const follow = { ...of("jumpOperand", "Follow"), icon: "right", name: r?.t ? `Go to ${clean(r.c || r.t)}` : "Go to", keys: "Enter", off: false, act: () => (r?.t ? quiet(go(r.t)) : openFinder()), sub: () => [["jumpOperand", "Operand"], ["jumpNewWindow", "2nd listing"], ["goto", "Go to…"], ["jumpFunc", "Function…"], ["jumpName", "Name…"]].map(([i, s]) => of(i, s)) };
  const all = { icon: "more", name: "Everything else", short: "More", keys: "", act: () => codeMenu(at, where) };
  const back_ = seg("back", "Back", ["back", "Back"], ["forward", "Forward"], ["navHistory", "Places"]);
  const comments = ["comment", "Comment", ["comment", "Line end"], ["commentRepeat", "Repeats"], ["commentPre", "Before"], ["commentPost", "After"], ["commentPlate", "Plate"], ["commentFunc", "Function"]];
  radialMenu(at, code ? [
    seg("rename", "Rename", ["rename", "Function"], ["renameReg", "Register"], ["equate", "Equate"], ["opManual", "Operand"]),
    seg(...comments),
    follow,
    seg("refs", "Refs", ["refs", "To this"], ["xrefsFrom", "From this"], ["callTree", "Calls"], ["searchLike", "Alike"]),
    all,
    seg("breakpoint", "Break", ["breakpoint", "Toggle"], ["bpCondition", "Condition"], ["bpLog", "Log"], ["bpHardware", "Hardware"], ["runTo", "Run here"], ["emulate", "Emulate"]),
    back_,
    seg("copyAddr", "Copy", ["copyAddr", "Address"], ["copyBytes", "Bytes"], ["copyInsn", "Line"], ["copyName", "Name"], ["copyListing", "Function"]),
  ] : [
    seg("renameVar", "Rename", ["renameVar", "Variable"], ["rename", "Function"], ["mapVar", "Same as…"], ["splitVar", "Split"]),
    seg("comment", "Comment", ["comment", "Line end"], ["commentPseudo", "Block"], ["commentFunc", "Function"]),
    follow,
    seg("refs", "Refs", ["refs", "To this"], ["fieldRefs", "To field"], ["callTree", "Calls"]),
    all,
    seg("setType", "Type", ["setType", "Set type"], ["signature", "Signature"], ["toStructPtr", "Structure"], ["newStructVar", "New struct"], ["pseudoNumber", "Number"]),
    back_,
    seg("copyLine", "Copy", ["copyLine", "Line"], ["copyFunction", "Function"], ["copyAddr", "Address"]),
  ], code ? { title: clean(r.m), note: sel.slice(2) } : { title: fn ? clean(fn.name) : "", note: "" });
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
  menu(at, withParts(items, "item", { ...r, a, code }), isText ? "String" : code ? "Function" : w.kind === "import" ? "Import" : "Item");
}
for (const [v, open_] of [[listing, codeMenu], [pseudo, codeMenu], [list, null]]) v.root.addEventListener("contextmenu", (e) => {
  const i = v.at(e), r = v.rows[i >= 0 ? i : v.sel];
  if (!r) return;
  e.preventDefault();
  // The menu key has no pointer position; open beside the row instead.
  const at = e.clientX || e.clientY ? { x: e.clientX, y: e.clientY } : v.root.querySelector(".row.sel, .row.pc")?.getBoundingClientRect();
  // With a pointer, code gets the ring of actions; the menu key gets the list.
  if (open_) { if (i >= 0 && r.a) choose(r.a, v === listing ? "listing" : "pseudo"); const view_ = v === listing ? "listing" : "pseudo"; if ((e.clientX || e.clientY) && !e.shiftKey) marking(at, view_); else open_(at, view_); } else { v.select(i >= 0 ? i : v.sel, false); quiet(itemMenu(at, r)); }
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
  work.done = []; // what was done to another file isn't undone here
  picked.set([]); high.set([]); before = []; anchor = null;
  program.reset();
  program.selection();
  tables.reset();
  tell("file", i);
  dbg.reset();
  $("welcome").hidden = true;
  const first = $("desk").hidden;
  $("desk").hidden = $("band").hidden = false;
  if (first) { enter($("band"), { y: -20 }); stagger([$("where-bar"), $("dockhost")], 90, { y: 50, delay: 60 }); }
  if (!dock.ready) setView(view);
  $("file").replaceChildren(el("span", "", ), el("b", "", clean(i.title)), el("span", "", `${i.format} · ${i.arch} · ${i.size.toLocaleString()} bytes`));
  $("file").firstChild.id = "project-name";
  projectHeader(work.project);
  ops.opening(i); // design
  sectionsMenu.length = 0;
  sectionsMenu.push(...i.regions.map((r) => ({ name: `${r.name}  ${r.addr}`, icon: r.code ? "code" : "data", act: () => quiet(go(r.addr)) })));
  // Names as the analyst chose to read them.
  if (kept.ui?.names && kept.ui.names !== "short") await ask({ do: "names", style: kept.ui.names }).catch(() => {});
  band.set(await ask({ do: "map", bins: 1400 }));
  document.title = `${clean(i.title)} · repX`;
  $("filter").value = "";
  // On the program's desk Details is behind the pseudo-C, and stays there.
  if (view !== "program") pane("details");
  await fill();
  if (i.start) { await load(i.start, i.start); await references(i.start); }
  if (which === "project") quiet(fill());
  status(`${i.functions.toLocaleString()} functions, ${i.imports} imports`);
  // The first file powers the workspace on; later ones just load.
  play(first ? "boot" : "open");
  quiet(ops.loaded(i)); // design: survey it for the board and the bands
}
async function open(file) {
  if (!file) return;
  const t0 = performance.now(), tick = setInterval(() => status(`Analyzing ${file.name}… ${Math.round((performance.now() - t0) / 1000)} s`), 1000);
  status(`Reading ${file.name}…`);
  ops.busy(file.name); // design
  try { await opening(file); } finally { clearInterval(tick); ops.done(); }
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
  const same = look.ui?.desksOf === DESKS;
  desks = (same && look.ui.desks) || {};
  view = same && DESKTOPS[look.ui.view] ? look.ui.view : "program";
  const keep = () => api.keep(kept);
  // Theme and sound choices are kept together, each without losing the other.
  const remember = (s) => { kept = { ...kept, ...s }; keep(); };
  startThemes({ theme: look.theme, effects: look.effects, motion: look.motion, save: remember }, api.server ? null : DEFAULT.site);
  onTheme(() => { hostLook(); setTimeout(hostLook, 900); });
  startSound({ sound: look.sound, volume: look.volume, typing: look.typing, save: remember });
  version = look.version || "";
  if (!hostMenus(MENUS, clean)) menuBar(document.body, MENUS, { extras: [soundButton(icon)] });
  hostCopy({ off: () => C.copyInsn.off?.() && !String(getSelection()), act: () => (String(getSelection()) ? copy(String(getSelection())) : C[document.activeElement?.closest?.("#pseudo") ? "copyLine" : "copyInsn"].act()) });
  $("find").querySelector("kbd").textContent = keys("Ctrl K");
  // What the page kept: keymap, toolbars, code size.
  if (look.ui?.keymap) setKeymap(look.ui.keymap); else setKeymap("repx");
  hiddenBars = new Set(look.ui?.toolbars || []);
  for (const g of $("toolbar").querySelectorAll(".group")) g.hidden = hiddenBars.has(g.dataset.bar);
  if (look.ui?.codeSize) zoom(look.ui.codeSize - codeSize);
  customKeys = look.ui?.keys || {};
  // Phase 1's choices: listing and bytes options, columns, sorting, layouts,
  // the code font and the strings list's setup.
  opts = { ...OPTS, ...(look.ui?.opts || {}) };
  listCols = look.ui?.listCols || {};
  listSort = look.ui?.listSort || {};
  layouts = look.ui?.layouts || {};
  paintLayouts();
  stringSetup = look.ui?.strings || null;
  graph.overview = !!look.ui?.overview;
  if (look.ui?.font) setFont(look.ui.font);
  if (look.ui?.iconsFollow) setIcons(THEME_ICONS[root.dataset.theme] || "outline"); else if (look.ui?.icons) setIcons(look.ui.icons);
  new MutationObserver(() => { if (kept.ui?.iconsFollow && currentIcons() !== (THEME_ICONS[root.dataset.theme] || "outline")) setIcons(THEME_ICONS[root.dataset.theme] || "outline"); }).observe(root, { attributeFilter: ["data-theme"] });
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
  serveHost(forHost, COMMAND_LIST.length);
} catch (e) {
  $("why").textContent = "The analysis engine could not start: " + e.message;
}
