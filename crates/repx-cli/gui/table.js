// One table for every window that lists something: functions, symbols, strings,
// references, bookmarks and some thirty more (tables.js says which). Ghidra has
// a window for each, with a filter each; here they all sort, filter, count,
// colour and write themselves out alike. The engine keeps the rows and sends
// the ones on screen, so a table of a million rows scrolls as lightly as one of
// ten.
import { icon, Runner, menu, popup, toast } from "./liquid.js";
import { Ranges } from "./program.js";
import { download } from "./work.js";

/** Rows asked for at once, and pages kept. */
const PAGE = 128, KEEP = 48;
/** Browsers stop at some height: past this, the scroll bar stands for rows. */
const TALL = 6_000_000;
/** The narrowest a column can be, and how wide one starts at most. */
const LEAST = 36, MOST = 420;

const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null && k !== false)); return e; };
const clean = (s) => String(s ?? "").replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "·");
const n = (x) => x.toLocaleString();
const quiet = (p) => p.catch(() => {});
/** A small button with only an icon. */
function tool(pic, title, act, cls = "") {
  const b = el("button", `tb-tool ${cls}`, icon(pic));
  b.type = "button";
  b.title = title;
  b.setAttribute("aria-label", title.replace(/ \[.*\]$/, ""));
  b.addEventListener("click", () => act(b));
  return b;
}

// ---- filters, read as the engine reads them (table.rs) ----

/** Where what begins at `i` ends: `"a phrase"`, `/an expression/` and
    `(this|that)` are whole, and anything else is one letter. */
function whole(q, i) {
  const last = (k) => k + 1 >= q.length || /\s/.test(q[k + 1]);
  if (q[i] === '"') {
    const marks = [];
    for (let k = i + 1; k < q.length; k++) if (q[k] === '"') marks.push(k);
    return Math.min(q.length, (marks.find((k) => q[k - 1] !== "\\") ?? marks[0] ?? q.length) + 1);
  }
  if (q[i] === "/") for (let k = i + 2; k < q.length; k++) if (q[k] === "/" && q[k - 1] !== "\\" && last(k)) return k + 1;
  if (q[i] === "(") {
    let quoted = false, bars = 0;
    for (let k = i + 1; k < q.length; k++) {
      if (q[k] === '"' && (!quoted || q[k - 1] !== "\\")) quoted = !quoted;
      else if (quoted) continue;
      else if (q[k] === "|") bars++;
      else if (q[k] === ")") return bars && last(k) ? k + 1 : i + 1;
    }
  }
  return i + 1;
}
/** The values a term compares with: one, or those of `(this|"that one")`. */
function valuesOf(v) {
  const list = v.length > 2 && v[0] === "(" && v.at(-1) === ")" && v.includes("|");
  const out = [];
  let now = "", quoted = false;
  for (const c of list ? v.slice(1, -1) : v) {
    if (c === '"' && now.endsWith("\\")) now = now.slice(0, -1) + c;
    else if (c === '"') quoted = !quoted;
    else if (c === "|" && list && !quoted) { out.push(now); now = ""; } else now += c;
  }
  return [...out, now];
}
/** The column a filter names, by its id, its name, or enough of either. */
function named(columns, q) {
  const spell = (s) => s.toLowerCase().replace(/\s+/g, ""), w = spell(q);
  const is = columns.find((c) => spell(c.id) === w || spell(c.name) === w);
  if (is) return is;
  const some = w.length > 2 ? columns.filter((c) => spell(c.id).startsWith(w) || spell(c.name).startsWith(w)) : [];
  return some.length === 1 ? some[0] : null;
}
/** The terms of a filter: where each is, the column it names, how it compares
    and with what. */
export function terms(q, columns = []) {
  const out = [];
  for (let i = 0; i < q.length;) {
    if (/\s/.test(q[i])) { i++; continue; }
    const from = i;
    for (let now = ""; i < q.length && !/\s/.test(q[i]);) {
      const to = !now || /[:=~<>!-]$/.test(now) ? whole(q, i) : i + 1;
      now += q.slice(i, to);
      i = to;
    }
    const raw = q.slice(from, i);
    if (raw === "|" || raw === "OR") { out.push({ from, to: i, or: true }); continue; }
    const not = /^[-!]./.test(raw), rest = not ? raw.slice(1) : raw;
    const m = /^([^\s:=~<>!"/(]+)(!=|<=|>=|==|:(?!:)|=|~|<|>)([^]+)$/.exec(rest), c = m && named(columns, m[1]);
    out.push({ from, to: i, not: not !== (c != null && m[2] === "!="), column: c?.id ?? null, op: c ? m[2].replace("==", "=").replace("!=", "=") : null, values: valuesOf(c ? m[3] : rest), raw: c ? m[3] : rest });
  }
  return out;
}
/** A value as a filter takes it: in quotes where it needs them. */
const written = (v) => (/^[^\s"'()|/*!:=~<>-][^\s"()|]*$/.test(v) ? v : `"${v.replace(/"/g, '\\"')}"`);

// ---- cells ----

/** The icon of each kind of row. */
const KINDS = {
  function: "function", thunk: "thunk", import: "import", label: "label", string: "string", wide: "wide", pointer: "pointer", data: "data", bytes: "undefined",
  struct: "struct", union: "struct", class: "struct", array: "array", enum: "enum", typedef: "type", variable: "variable",
  call: "calls", "tail call": "follow", jump: "arrowright", read: "eye", write: "rename", address: "pointer",
  library: "library", entry: "flag", code: "code", block: "block", relocation: "link", immediate: "hash", offset: "offset", constant: "key", table: "table",
  switch: "split", exception: "exception", panic: "warn", file: "cfile", line: "source", bookmark: "bookmark", equate: "equals", tag: "tag", patch: "patch", range: "select",
};
const WORDS = new Set("void char short int long float double signed unsigned bool _Bool struct union enum class const volatile static extern inline typedef return if else while for do switch case byte word dword qword xmmword ymmword ptr __cdecl __stdcall __fastcall __thiscall __vectorcall wchar_t char16_t char32_t size_t ssize_t intptr_t uintptr_t int8_t int16_t int32_t int64_t uint8_t uint16_t uint32_t uint64_t __int64 __int128 noreturn".split(" "));
/** Code as the listing and the pseudo-C colour it. */
function code(e, text) {
  for (const [t] of text.matchAll(/"(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])*'?|0x[\da-fA-F]+|\d[\w.]*|[A-Za-z_$][\w$]*|\s+|./gsu)) {
    const c = t[0], cls = c === '"' || c === "'" ? "str" : c >= "0" && c <= "9" ? "num" : WORDS.has(t) ? "kw" : "";
    e.append(cls ? el("span", cls, clean(t)) : clean(t));
  }
}
/** An instruction, or what a piece of data shows; `f` is its flow. */
function unit(e, text, f) {
  const [, word = "", rest = "", note = ""] = /^(\S+)([^]*?)(\s+;\s[^]*)?$/.exec(text) || [];
  if (!f && /^["'{(]|^L"/.test(text)) return e.append(el("span", "str", clean(text)));
  e.append(el("span", `m ${f || "next"}`, clean(word)), el("span", f === "call" ? "call" : f === "jump" || f === "branch" ? "label" : "", clean(rest)));
  if (note) e.append(el("span", note.includes('"') ? "str" : "dim", clean(note)));
}
/** A path with its folders quiet, and the end kept in sight. */
function path(e, v) {
  const parts = clean(v).split(/([/\\])/), name = parts.pop(), dir = parts.join("");
  const short = dir.length > 34 ? "…" + dir.slice(-32).replace(/^[^/\\]*/, "") : dir;
  e.append(el("span", "dim", short), name);
}
/** How full a bar behind a number is: each doubling adds as much. */
const share = (v, most) => Math.max(0, Math.min(100, (Math.log2(Math.abs(v) + 1) / most) * 100));

/** How cells are drawn, by what a column holds or, first, by its name. */
const CELLS = {
  $address: (e, v) => e.append(v.slice(2)),
  $count: (e, v, r, id) => { if (!v) e.classList.add("nil"); e.append(["line", "column", "value"].includes(id) ? String(v) : n(v)); },
  $real: (e, v) => e.append(v),
  $text: (e, v) => e.append(clean(v)),
  $code: (e, v) => e.append(clean(v)),
  $flag: (e, v) => { if (v) e.append(icon("check")); e.setAttribute("aria-label", v ? "yes" : "no"); },
  at: (e, v) => { e.dataset.go = v; e.append(v.slice(2)); },
  name: (e, v, r) => { if (r.a) e.dataset.go = r.a; e.append(clean(v)); },
  label: (e, v, r) => { if (r.a) e.dataset.go = r.a; e.append(clean(v)); },
  to: (e, v, r) => { e.classList.add("tb-link"); e.dataset.go = r.t; e.append(v.slice(2)); },
  toname: (e, v, r) => { e.classList.add("tb-link"); e.dataset.go = r.t; e.append(clean(v)); },
  handler: (e, v) => { e.classList.add("tb-link"); e.dataset.go = v; e.append(v.slice(2)); },
  vtable: (e, v) => { e.classList.add("tb-link"); e.dataset.go = v; e.append(v.slice(2)); },
  unit: (e, v, r) => unit(e, v, r.f),
  signature: (e, v) => code(e, v),
  type: (e, v, r, id, holds) => (holds === "code" ? code(e, v) : e.append(clean(v))),
  datatype: (e, v) => code(e, v),
  value: (e, v, r, id, holds) => (holds === "code" ? code(e, v) : e.append(String(v))),
  text: (e, v, r, id, holds) => { if (r.k === "string" || r.k === "wide") e.append(el("span", "str", clean(v))); else if (holds === "code") code(e, v); else e.append(clean(v)); },
  chars: (e, v, r, id, holds) => e.append(holds === "count" ? n(v) : el("span", "str", clean(v))),
  hex: (e, v) => e.append(el("span", "num", clean(v))),
  bytes: (e, v) => e.append(el("span", "dim", clean(v.replace(/(..)(?=.)/g, "$1 ")))),
  old: (e, v) => e.append(el("span", "tb-old", clean(v.replace(/(..)(?=.)/g, "$1 ")))),
  new: (e, v) => e.append(el("span", "tb-new", clean(v.replace(/(..)(?=.)/g, "$1 ")))),
  comment: (e, v) => e.append(el("span", "note", clean(v))),
  library: (e, v) => path(e, v), file: (e, v) => path(e, v), path: (e, v) => path(e, v), src: (e, v) => path(e, v),
  source: (e, v) => e.append(el("span", v === "you" ? "tb-you" : "dim", clean(v))),
  perms: (e, v) => { for (const [i, c] of [..."rwx"].entries()) e.append(el("i", `tb-perm ${v[i] === c ? c : ""}`, v[i] === c ? c : "–")); },
  tags: (e, v) => { for (const t of v.split(", ")) e.append(el("span", "tb-tag", clean(t))); },
  bookmark: (e, v) => e.append(el("span", "label", clean(v))),
  colour: (e, v) => { const s = el("i", "tb-swatch"); s.style.background = v; e.append(s, v); },
  entropy: (e, v) => { const x = Number(v); e.append(v); e.dataset.level = x > 7.2 ? "high" : x > 6 ? "some" : ""; e.style.setProperty("--fill", `${(x / 8) * 100}%`); e.classList.add("tb-bar"); },
  size: (e, v) => { if (!v) e.classList.add("nil"); e.append(n(v)); e.style.setProperty("--fill", `${share(v, 22)}%`); e.classList.add("tb-bar"); },
  refs: (e, v) => { if (!v) e.classList.add("nil"); e.append(n(v)); },
};
CELLS.fsize = CELLS.stored = (e, v, ...more) => (typeof v === "number" ? CELLS.size(e, v, ...more) : CELLS.bytes(e, v));

/** What F2 changes in a cell, by the column: the request for a new text. */
const NOTE_KINDS = { "repeated where it is used": "repeatable", "above the line": "pre", "below the line": "post", "in a box above": "plate", "on the function": "function", "in the pseudo-C": "pseudo" };
const EDITS = {
  name: (r, v) => ({ do: "rename", addr: r.a, name: v }),
  label: (r, v) => ({ do: "rename", addr: r.a, name: v }),
  comment: (r, v) => ({ do: "comment", addr: r.a, text: v }),
  bookmark: (r, v) => ({ do: "bookmark", addr: r.a, text: v }),
};
/** Tables whose names aren't names of places. */
const FIXED = new Set(["memory", "sections", "segments", "classes", "types", "libraries", "files", "tags", "equates", "equate-uses"]);

// ---- the table ----

export class Table {
  /**
   * `t` is its entry in TABLES and `root` the panel's box. `ui` is the
   * workspace: ask, edit, tables (what the engine has), open (whether a program
   * is), visible, here and fn (the caret and its function), span (that
   * function's memory), thing (what an address is part of), visit (move the
   * caret), go, refs, picked and select (the selection), prompt, copy, colours,
   * tool and key (a command as a small or a named button), taken (whether a key
   * is a command's), drill (open the table a row leads to), and `kept` and
   * `keep`, what the analyst chose for each table.
   */
  constructor(t, root, ui) {
    const was = ui.kept(t.id) || {};
    Object.assign(this, { t, root, ui, columns: [], cols: was.cols || null, widths: was.widths || {}, sort: was.sort || [], flags: was.flags || {}, follow: was.follow ?? true, scope: was.scope || t.scope || "all", recent: was.recent || [] });
    Object.assign(this, { filter: "", got: [], total: 0, all: 0, top: 0, origin: 0, caret: -1, key: null, version: 0, old: true, busy: false, rowH: 20, natural: {}, of: null, begun: false, missed: true });
    this.pages = new Map();
    this.els = new Map();
    this.sel = new Ranges();
    this.build();
    this.listen();
  }

  build() {
    const t = this.t;
    this.q = el("input", "tb-q");
    Object.assign(this.q, { type: "text", placeholder: `Filter ${t.name.toLowerCase()}`, spellcheck: false, autocomplete: "off" });
    this.q.setAttribute("aria-label", this.q.placeholder);
    this.funnel = tool("filter", "Ways to filter", (b) => this.helpFilter(b));
    this.wipe = tool("close", "Clear the filter [Esc]", () => { this.setFilter(""); this.q.focus(); }, "tb-wipe");
    this.wipe.hidden = true;
    this.find = el("div", "tb-find", this.funnel, this.q, this.wipe);
    this.scoper = el("button", "tb-scope");
    this.scoper.type = "button";
    this.scoper.addEventListener("click", () => this.scopes());
    this.chips = el("span", "tb-chips", ...(t.flags || []).map(([id, name, about]) => {
      const b = el("button", "tb-chip", name);
      b.type = "button";
      b.title = about;
      b.dataset.flag = id;
      b.addEventListener("click", () => this.flag(id));
      return b;
    }));
    this.count = el("span", "tb-count");
    this.count.setAttribute("role", "status");
    this.follower = tool("follow", t.of ? "Follow the caret: show what is there. Off, the table stays with what it shows" : "Follow the caret: its row is marked and comes into view", () => { this.follow = !this.follow; this.own = null; this.keep(); this.marks(); if (this.follow) this.here(this.ui.here(), true); });
    this.tools = el("span", "tb-tools", ...(t.extra || []).map((id) => this.ui.tool(id)).filter(Boolean),
      t.placed === false ? null : this.follower,
      t.placed === false ? null : tool("select", "Select these in the listing", () => quiet(this.toListing())),
      tool("columns", "Columns", (b) => this.chooseColumns(b)),
      tool("save", "Copy or save the table", (b) => this.saveMenu(b)));
    this.head = el("div", "tb-head", this.find, t.placed === false || t.scope === null ? null : this.scoper, this.chips, this.count, this.tools);
    this.wrong = el("p", "tb-wrong");
    this.wrong.setAttribute("role", "alert");
    this.wrong.hidden = true;
    this.heads = el("div", "tb-cols");
    this.heads.setAttribute("role", "row");
    this.under = el("div", "tb-under");
    this.runner = new Runner(this.under, "sel");
    this.under.setAttribute("aria-hidden", "true");
    this.body = el("div", "tb-rows");
    this.body.setAttribute("role", "rowgroup");
    this.space = el("div", "tb-space", this.under, this.body);
    this.space.setAttribute("role", "presentation");
    this.view = el("div", "tb-view", this.heads, this.space);
    this.view.tabIndex = 0;
    this.view.setAttribute("role", "grid");
    this.view.setAttribute("aria-label", t.name);
    this.view.setAttribute("aria-multiselectable", "true");
    this.empty = el("div", "tb-empty");
    this.empty.hidden = true;
    this.waits = el("div", "tb-waits", el("i"));
    this.waits.hidden = true;
    this.bar = el("div", "tb-foot");
    this.bar.hidden = true;
    this.bar.setAttribute("role", "toolbar");
    this.bar.setAttribute("aria-label", "The rows chosen");
    this.root.append(this.head, this.wrong, el("div", "tb-main", this.view, this.waits, this.empty), this.bar);
    new ResizeObserver(() => { if (this.live) { this.arrange(); this.later(); } }).observe(this.view);
    this.marks();
  }

  /** What the page kept of this table, and will. */
  keep() { this.ui.keep(this.t.id, { cols: this.cols, widths: this.widths, sort: this.sort, flags: this.flags, recent: this.recent, ...(this.t.id === "refs" ? {} : { follow: this.follow }), ...(this.scope === "sel" ? {} : { scope: this.scope }) }); }
  get live() { return this.ui.visible(this.t.panel) && this.view.clientHeight > 0; }
  meta(id) { return this.columns.find((c) => c.id === id) || { id, name: id, holds: "text", about: "" }; }
  row(i) { return this.pages.get(Math.floor(i / PAGE))?.[i % PAGE]; }
  /** The columns shown, in order. */
  get shown() { return this.cols || this.begins || []; }

  // ---- asking the engine ----

  /** The request this table stands for: every part of it keeps to this. */
  request(more = {}) {
    const r = { what: this.t.id, filter: this.filter, sort: this.sort, columns: this.shown, ...this.flags };
    if (this.t.id === "ranges" || this.scope === "sel") r.ranges = this.ui.picked().wire();
    else if (this.t.id === "refs") Object.assign(r, { of: this.of, inside: !this.ui.isCode(this.of) });
    else if (this.scope === "fn") Object.assign(r, this.t.of ? { of: this.of } : { ranges: this.within?.span || [] });
    return { ...r, ...more };
  }
  /** Whether there is nothing to ask about yet. */
  get idle() { return !this.ui.open() || (this.t.id === "refs" && !this.of) || (this.scope === "fn" && !this.within && !this.of) || ((this.t.id === "ranges" || this.scope === "sel") && !this.ui.picked().size); }

  /** The panel shows: catch up with what happened while it didn't. */
  async shown_() {
    this.view.scrollTop = this.put ?? 0;
    if (!this.columns.length) await this.learn();
    if (!this.of && !this.within) this.aim();
    if (this.old || !this.begun) await this.refresh();
    this.measure();
    this.arrange();
    this.later();
    if (this.missed) { this.missed = false; this.here(this.ui.here()); }
  }
  async learn() {
    const all = await this.ui.tables(), mine = all.find((x) => x.id === this.t.id);
    if (!mine) return;
    this.columns = mine.columns;
    this.begins = mine.begins;
    this.about = mine.about;
    this.one = mine.one;
    if (this.cols) this.cols = this.cols.filter((c) => mine.columns.some((m) => m.id === c));
    this.funnel.title = `${mine.about}. Ways to filter`;
  }
  /** Something changed what the rows say: read them again, soon and once. */
  stale() {
    this.old = true;
    clearTimeout(this.soon);
    if (this.live) this.soon = setTimeout(() => quiet(this.refresh()), 50);
  }
  /** Another file, or none. */
  reset() {
    this.version++;
    this.pages.clear();
    this.clear();
    Object.assign(this, { total: 0, all: 0, top: 0, put: 0, caret: -1, key: null, old: true, begun: false, of: null, within: null, about_: null, natural: {}, own: null, missed: true });
    if (this.t.id === "refs") this.follow = true;
    this.sel.set([]);
    this.filter = this.q.value = "";
    this.wipe.hidden = true;
    this.wrong.hidden = true;
    if (this.scope === "sel") this.scope = this.t.scope || "all";
    this.marks();
    this.foot();
    this.tell();
  }

  /** Read the rows afresh. The old ones stay until the new are here, and the
      caret stays with its row unless `top` asks for the first. */
  async refresh({ top = false } = {}) {
    if (!this.columns.length) return;
    const mine = ++this.version;
    if (this.idle) { this.pages.clear(); this.clear(); this.total = this.all = 0; this.old = false; this.begun = true; this.arrange(); return this.tell(); }
    const at = top ? 0 : Math.max(0, Math.floor(this.top)), first = Math.floor(at / PAGE), placed = this.t.placed !== false;
    let r;
    try { r = await this.ui.ask({ do: "table", ...this.request({ from: first * PAGE, count: PAGE * 2, ...(placed && this.key && !top ? { find: this.key } : {}) }) }, true); } catch (e) {
      if (mine === this.version) { this.old = false; this.begun = true; this.total = this.all = 0; this.pages.clear(); this.clear(); this.arrange(); this.tell(e.message); }
      return;
    }
    if (mine !== this.version) return;
    const fewer = r.total !== this.total;
    this.pages.clear();
    this.clear();
    for (let k = 0; k * PAGE < r.rows.length; k++) this.pages.set(first + k, r.rows.slice(k * PAGE, (k + 1) * PAGE));
    Object.assign(this, { got: r.columns, total: r.total, all: r.all, more: !!r.more, old: false, begun: true, about_: r.of || null });
    if (fewer || top) { this.sel.set([]); this.anchor = null; }
    this.caret = top ? -1 : placed ? r.at ?? -1 : Math.min(this.caret, r.total - 1);
    this.wrong.hidden = !r.problem;
    this.wrong.textContent = r.problem ? `That filter can't be read: ${r.problem}` : "";
    this.q.setAttribute("aria-invalid", String(!!r.problem));
    this.waiting(r.waits);
    this.measure();
    this.arrange();
    this.goTop(top ? 0 : this.top);
    this.marks();
    this.foot();
    this.tell();
    this.paint();
  }
  /** Fetch what is on screen and missing, one request at a time, for what
      shows by then. */
  async pump() {
    if (this.busy || !this.total || !this.live) return;
    this.busy = true;
    try {
      for (;;) {
        const mine = this.version, last = Math.floor((this.total - 1) / PAGE);
        const a = Math.floor(this.top / PAGE), b = Math.floor((this.top + this.fit + 1) / PAGE);
        const want = [];
        for (let k = a; k <= b; k++) want.push(k);
        want.push(b + 1, a - 1);
        const k = want.find((k) => k >= 0 && k <= last && !this.pages.has(k));
        if (k === undefined) break;
        const r = await this.ui.ask({ do: "table", ...this.request({ from: k * PAGE, count: PAGE }) }, true);
        if (mine !== this.version) continue;
        if (r.total !== this.total) { this.busy = false; return void quiet(this.refresh()); }
        this.pages.set(k, r.rows);
        if (this.pages.size > KEEP) this.forget(a, b);
        if (r.waits) this.waiting(r.waits);
        this.redraw((i, e) => e.dataset.wait === undefined);
      }
    } catch { /* the file closed meanwhile */ } finally { this.busy = false; }
  }
  /** Drop the pages furthest from what shows. */
  forget(a, b) {
    const far = (k) => (k < a ? a - k : k > b ? k - b : 0);
    for (const k of [...this.pages.keys()].sort((x, y) => far(y) - far(x)).slice(0, this.pages.size - KEEP)) this.pages.delete(k);
  }
  /** Prototypes take decompiling: say how far that is, and ask again. */
  waiting(w) {
    clearTimeout(this.again);
    this.waits.hidden = !w;
    if (!w) return;
    this.waits.firstChild.style.width = `${Math.round((1 - w.left / w.of) * 100)}%`;
    this.waits.title = `${n(w.left)} prototypes still to work out`;
    this.again = setTimeout(() => { if (this.live) quiet(this.refresh()); else this.old = true; }, 300);
  }

  // ---- what shows ----

  /** The count, and what an empty table says. */
  tell(why = "") {
    const one = this.one || "row", many = (k) => `${n(k)}${this.more ? "+" : ""}`;
    this.count.textContent = !this.begun || this.idle ? "" : this.total === this.all ? many(this.all) : `${n(this.total)} of ${many(this.all)}`;
    this.count.title = this.count.textContent && `${this.count.textContent} ${this.all === 1 ? one : this.t.name.toLowerCase()}`;
    const none = this.begun && !this.total;
    this.empty.hidden = !none;
    if (!none) return;
    const says = [], act = (text, pic, go) => { const b = el("button", "rx-key", icon(pic), text); b.type = "button"; b.addEventListener("click", go); return b; };
    if (why) says.push(el("p", "", why));
    else if (!this.ui.open()) says.push(el("p", "", "Open a program first."));
    else if (this.t.id === "ranges" || this.scope === "sel") says.push(el("p", "", this.ui.picked().size ? "Nothing like that in the selection." : "Nothing is selected. Drag over the listing, or use the Select menu."));
    else if (this.filter) says.push(el("p", "", `None of ${n(this.all)} pass this filter.`), act("Clear the filter", "close", () => this.setFilter("")));
    else if (this.scope === "fn") says.push(el("p", "", `None in ${clean(this.about_?.name || this.within?.name || "this function")}.`), act("Look in the whole program", "program", () => this.setScope("all")));
    else says.push(el("p", "", this.t.none || `This program has none: ${(this.about || "").replace(/^./, (c) => c.toLowerCase())}.`));
    const cmd = !why && !this.filter && this.ui.open() && this.t.make;
    if (cmd) says.push(el("div", "tb-make", ...cmd.map((id) => this.ui.key(id)).filter(Boolean)));
    this.empty.replaceChildren(icon(this.t.pic), ...says);
  }
  /** How the head shows what is on. */
  marks() {
    for (const b of this.chips.children) b.setAttribute("aria-pressed", String(!!this.flags[b.dataset.flag]));
    this.follower.setAttribute("aria-pressed", String(this.follow));
    this.wipe.hidden = !this.filter;
    this.funnel.classList.toggle("on", !!this.filter);
    const about = this.about_ ? clean(this.about_.name) : null;
    const [pic, text, title] = this.t.id === "refs" ? ["xref", about ? `to ${about}` : "to the caret", "What these refer to: whatever the caret is on"]
      : this.scope === "fn" ? ["function", about || clean(this.within?.name || "This function"), "Only in the function at the caret"] : this.scope === "sel" ? ["select", "Selection", "Only in what is selected"] : ["program", "Program", "In the whole program"];
    this.scoper.replaceChildren(icon(pic), el("span", "", text), this.t.id === "refs" ? "" : el("i", "tb-down"));
    this.scoper.title = title;
    this.scoper.classList.toggle("on", this.scope !== "all" && this.t.id !== "refs");
  }
  /** What can be done to the rows chosen, once there are several. */
  foot() {
    const many = Number(this.sel.bytes), was = !this.bar.hidden;
    this.bar.hidden = many < 2;
    if (many < 2) { if (was) this.later(); return; }
    if (!this.footed) {
      const placed = this.t.placed !== false;
      this.footed = el("span", "tb-many");
      this.bar.append(this.footed, ...[
        placed && tool("select", "Select them in the listing", () => quiet(this.toListing(true))),
        tool("copy", "Copy them [Ctrl C]", () => quiet(this.copy())),
        placed && el("i", "tb-split"),
        placed && tool("bookmark", "Bookmark them…", () => this.change("bookmark")),
        placed && tool("comment", "Comment on them…", () => this.change("comment")),
        placed && tool("color", "Colour them…", (b) => this.paintMenu(b.getBoundingClientRect())),
        placed && tool("tag", "Tag their functions…", () => this.change("tag")),
        placed && this.t.types && tool("type", "Set their type…", () => this.change("type")),
        this.t.removes && tool("minus", `${this.t.removes} [Delete]`, () => this.remove()),
        el("i", "tb-split"),
        tool("deselect", "Choose none [Esc]", () => this.choose(null)),
      ].filter(Boolean));
    }
    this.footed.textContent = `${n(many)} chosen`;
    if (!was) this.later();
  }

  // ---- columns ----

  /** How wide each column would like to be, from the rows at hand. */
  measure() {
    const rows = [...this.pages.values()].flat().slice(0, 200);
    // Out of sight, everything is 0 wide: shown_ measures then.
    if (!rows.length || !this.live) return;
    // The browser lays a column's text out in a box of its own, line by line,
    // and the box is as wide as the longest.
    const box = (this.probe ||= this.view.appendChild(el("div", "tb-probe")));
    const wide = (cls, text) => { box.className = `tb-probe ${cls}`; box.textContent = text; return box.offsetWidth; };
    for (const id of this.shown) {
      if (this.natural[id]) continue;
      const k = this.got.indexOf(id), m = this.meta(id);
      if (k < 0) continue;
      const text = (v) => (v == null || v === true || v === false ? "" : m.holds === "address" ? v.slice(2) : typeof v === "number" ? n(v) : ["bytes", "old", "new", "stored"].includes(id) ? v.replace(/(..)(?=.)/g, "$1 ") : ["library", "file", "path", "src"].includes(id) ? v.slice(-46) : clean(v.slice(0, 200)));
      const more = { tags: 22, colour: 24, unit: 8, perms: 18 }[id] || 0;
      this.natural[id] = Math.min(MOST, Math.max(LEAST, wide("head", m.name) + 32, wide(`h-${m.holds}`, rows.map((r) => text(r.c[k])).join("\n")) + 20 + more));
    }
    box.textContent = "";
  }
  /** The letters changed their size or shape. */
  resized() {
    this.natural = {};
    if (!this.live) return;
    this.measure();
    this.arrange();
    this.goTop(this.top);
    this.redraw();
  }
  /** Give the columns the room there is: what the analyst set stays, long text
      gives way first, and the widest takes what is left. */
  arrange() {
    const ids = this.shown;
    if (!ids.length) return;
    const room = this.view.clientWidth - 26, w = ids.map((id) => this.widths[id] || this.natural[id] || 90);
    const soft = ids.map((id, i) => (!this.widths[id] && ["text", "code"].includes(this.meta(id).holds) && w[i] > 120 ? i : -1)).filter((i) => i >= 0);
    let over = w.reduce((a, b) => a + b, 0) - room;
    for (let turn = 0; over > 0.5 && turn < 6; turn++) {
      const slack = soft.reduce((s, i) => s + Math.max(0, w[i] - 120), 0);
      if (slack <= 0) break;
      const cut = Math.min(over, slack);
      for (const i of soft) w[i] -= (Math.max(0, w[i] - 120) / slack) * cut;
      over -= cut;
    }
    const free = ids.map((id, i) => (this.widths[id] ? -1 : i)).filter((i) => i >= 0 && ["text", "code"].includes(this.meta(ids[i]).holds));
    const wide = free.sort((a, b) => (this.natural[ids[b]] || 0) - (this.natural[ids[a]] || 0))[0] ?? ids.length - 1;
    this.fits = w.map(Math.round);
    const sum = this.fits.reduce((a, b) => a + b, 0);
    this.view.style.setProperty("--cols", `26px ${this.fits.map((x, i) => (i === wide ? `minmax(${x}px, 1fr)` : `${x}px`)).join(" ")}`);
    this.view.style.setProperty("--wide", `${sum + 26}px`);
    this.space.style.height = `${this.tall}px`;
    this.drawHeads();
  }
  drawHeads() {
    const key = JSON.stringify([this.shown, this.sort, this.filter && terms(this.filter, this.columns).map((t) => t.column)]);
    if (key === this.headed) return;
    this.headed = key;
    const used = new Set(terms(this.filter, this.columns).map((t) => t.column));
    this.heads.replaceChildren(el("span", "tb-g"), ...this.shown.map((id) => {
      const c = this.meta(id), k = this.sort.findIndex((s) => s[0] === id), s = this.sort[k];
      const h = el("div", `tb-h h-${c.holds}`, el("span", "tb-name", c.name), s ? el("i", `tb-dir ${s[1] ? "down" : "up"}`, this.sort.length > 1 ? String(k + 1) : "") : null, used.has(id) ? icon("filter", "tb-used") : null);
      const more = el("button", "tb-more", el("i", "tb-down"));
      more.type = "button";
      more.tabIndex = -1;
      more.title = `What ${c.name} holds: sort, filter, count`;
      more.setAttribute("aria-label", more.title);
      const edge = el("i", "tb-edge");
      edge.title = "Drag to size it; double-click to fit";
      h.append(more, edge);
      h.dataset.c = id;
      h.title = `${c.about}. Click to sort, Shift-click to sort by it too, drag to move it.`;
      h.setAttribute("role", "columnheader");
      h.setAttribute("aria-sort", s ? (s[1] ? "descending" : "ascending") : "none");
      return h;
    }));
  }
  /** Change which columns show. Ones not asked for before need asking. */
  setCols(cols) {
    this.cols = cols && cols.length ? cols : null;
    this.keep();
    this.clear();
    if (this.shown.every((id) => this.got.includes(id))) { this.arrange(); this.paint(); } else quiet(this.refresh());
  }
  /** Sort by a column: numbers from the most, text from A; then the other way;
      then as the table comes. `more` keeps what it is sorted by already. */
  sortBy(id, { more = false, down } = {}) {
    const first = ["count", "real", "flag"].includes(this.meta(id).holds), k = this.sort.findIndex((s) => s[0] === id), now = this.sort[k]?.[1];
    const next = down !== undefined ? [id, down] : k < 0 ? [id, first] : now === first ? [id, !first] : null;
    if (!more) this.sort = next ? [next] : [];
    else if (k < 0) this.sort = [...this.sort, next];
    else this.sort = this.sort.map((s, i) => (i === k ? next : s)).filter(Boolean);
    this.keep();
    quiet(this.refresh({ top: true }));
  }
  /** Which columns show, with what each says. */
  chooseColumns(at) {
    const q = el("input", "rx-field tb-search"), list = el("div", "tb-picks");
    q.placeholder = "Find a column";
    q.setAttribute("aria-label", "Find a column");
    const own = this.columns.filter((c) => !c.place), place = this.columns.filter((c) => c.place);
    const paint = () => {
      const w = q.value.trim().toLowerCase(), hit = (c) => !w || `${c.name} ${c.about}`.toLowerCase().includes(w);
      const pick = (c) => {
        const on = this.shown.includes(c.id), b = el("button", "tb-pick", el("i", `tb-box${on ? " on" : ""}`), el("b", "", c.name), el("span", "dim", c.about));
        b.type = "button";
        b.setAttribute("role", "menuitemcheckbox");
        b.setAttribute("aria-checked", String(on));
        b.addEventListener("click", () => { if (on && this.shown.length === 1) return; this.setCols(on ? this.shown.filter((x) => x !== c.id) : [...this.shown, c.id]); paint(); });
        return b;
      };
      const part = (name, all) => { const some = all.filter(hit); return some.length ? [el("p", "tb-part", name), ...some.map(pick)] : []; };
      list.replaceChildren(...part(this.t.name, own), ...part("The place", place));
    };
    q.addEventListener("input", paint);
    paint();
    const back = el("button", "rx-key", icon("undo"), "As it comes");
    back.type = "button";
    back.addEventListener("click", () => { this.widths = {}; this.setCols(null); paint(); });
    popup(at.getBoundingClientRect(), el("div", "tb-pop", q, list, el("div", "tb-foots", el("span", "dim", "Drag a heading to move it"), back)), "tb-popup");
    // The list keeps its height while a search thins it out.
    list.style.minHeight = `${list.offsetHeight}px`;
    q.focus();
  }

  /** What a column holds, over a menu to sort and filter by it. */
  async holds(id, at) {
    const c = this.meta(id), box = el("div", "tb-pop"), body = el("div", "tb-hold", el("i", "tb-ghost"));
    const go = (pic, text, act, on = false) => { const b = el("button", "tb-do", icon(pic), el("span", "", text)); b.type = "button"; b.setAttribute("aria-pressed", String(on)); b.addEventListener("click", act); return b; };
    const s = this.sort.find((x) => x[0] === id), num = !["text", "code"].includes(c.holds), pop = () => box.closest(".rx-pop")?.hidePopover();
    box.append(el("div", "tb-title", el("b", "", c.name), el("span", "dim", c.about)),
      el("div", "tb-dos", go("up", num ? "Least first" : "A to Z", () => { pop(); this.sortBy(id, { down: false }); }, s && !s[1]), go("down", num ? "Most first" : "Z to A", () => { pop(); this.sortBy(id, { down: true }); }, s && s[1]), go("close", "Hide", () => { pop(); this.setCols(this.shown.filter((x) => x !== id)); })),
      body);
    const show = () => popup(at.getBoundingClientRect(), box, "tb-popup");
    if (c.holds === "address") { body.replaceChildren(el("p", "dim", `Filter with ${id}>=0x1000 or ${id}:4f0`)); return void show(); }
    // What the others let through, so that several values can be chosen.
    const rest = terms(this.filter, this.columns).filter((t) => t.column !== id || t.or).map((t) => this.filter.slice(t.from, t.to)).join(" ");
    const got = this.ui.ask({ do: "table-values", ...this.request({ filter: rest }), column: id }, true).then((r) => ({ r }), (e) => ({ e }));
    // Most answers come at once: the popover then opens whole.
    const soon = await Promise.race([got, new Promise((done) => setTimeout(done, 160))]);
    if (!soon) show();
    const { r, e } = soon || (await got);
    if (e) { body.replaceChildren(el("p", "dim", e.message)); return soon && void show(); }
    const draw = () => {
      const mine = terms(this.filter, this.columns).filter((t) => t.column === id);
      const parts = [];
      if (r.powers) parts.push(this.chart(id, r, mine));
      const most = r.values[0]?.[1] || 1;
      if (most > 1 || r.different <= 12) {
        const low = (v) => String(v).toLowerCase(), said = (v) => (v === true ? "yes" : v === false ? "no" : v);
        const has = (v, not) => mine.some((t) => (v == null ? t.op === ":" && t.raw === "*" && t.not !== not : t.op === "=" && t.not === not && t.values.some((x) => low(x) === low(said(v)))));
        const list = r.values.slice(0, 60).map(([v, k]) => {
          const b = el("button", "tb-val", el("i", `tb-box${has(v, false) ? " on" : has(v, true) ? " off" : ""}`), el("span", v == null ? "dim" : "", v == null ? "nothing" : typeof v === "number" ? n(v) : clean(said(v))), el("span", "tb-n", n(k)));
          b.type = "button";
          b.style.setProperty("--fill", `${(k / most) * 100}%`);
          b.title = "Click for only these; Alt-click for all but these";
          b.addEventListener("click", (e) => { this.only(id, v == null ? null : said(v), e.altKey); draw(); });
          return b;
        });
        parts.push(el("div", "tb-vals", ...list));
        if (r.different > list.length) parts.push(el("p", "dim", `and ${n(r.different - list.length)} more`));
      } else parts.push(el("p", "dim", `${n(r.different)}, all different`));
      body.replaceChildren(...parts);
    };
    draw();
    if (soon) show();
  }
  /** How often each size of number is there: a bar for each doubling. Click a
      bar, or drag over some, for only those. */
  chart(id, r, mine) {
    const top = Math.max(...r.powers), low = (k) => (k ? 2 ** (k - 1) : 0), bars = el("div", "tb-chart");
    const from = mine.find((t) => t.op === ">=" && !t.not)?.raw, to = mine.find((t) => t.op === "<" && !t.not)?.raw;
    const inside = (k) => from != null && low(k) >= Number(from) && (to == null || low(k) < Number(to));
    r.powers.forEach((v, k) => {
      const b = el("button", inside(k) ? "on" : "", el("i"));
      b.type = "button";
      b.firstChild.style.height = v ? `${Math.max(4, (v / top) * 100)}%` : "0";
      b.title = `${k < 2 ? n(low(k)) : `${n(low(k))} to ${n(low(k + 1) - 1)}`}: ${n(v)}`;
      b.setAttribute("aria-label", b.title);
      b.dataset.p = k;
      bars.append(b);
    });
    const pick = (a, b) => {
      const [x, y] = a < b ? [a, b] : [b, a], q = terms(this.filter, this.columns).filter((t) => t.or || t.column !== id || ![">=", "<", "<=", ">"].includes(t.op)).map((t) => this.filter.slice(t.from, t.to));
      const same = inside(x) && inside(y) && !inside(x - 1) && !inside(y + 1);
      this.setFilter([...q, ...(same ? [] : [`${id}>=${low(x)}`, `${id}<${low(y + 1)}`])].join(" "));
      const now = terms(this.filter, this.columns).filter((t) => t.column === id);
      bars.parentElement.replaceWith(this.chart(id, r, now));
    };
    const at = (e) => { const b = document.elementFromPoint(e.clientX, bars.getBoundingClientRect().bottom - 3)?.closest?.(".tb-chart button"); return b ? Number(b.dataset.p) : null; };
    let begun = null;
    bars.addEventListener("pointerdown", (e) => { begun = at(e); if (begun != null) { bars.setPointerCapture(e.pointerId); e.preventDefault(); } });
    bars.addEventListener("pointermove", (e) => { const k = begun == null ? null : at(e); if (k != null) for (const b of bars.children) b.classList.toggle("on", Number(b.dataset.p) >= Math.min(begun, k) && Number(b.dataset.p) <= Math.max(begun, k)); });
    bars.addEventListener("pointerup", (e) => { if (begun == null) return; const k = at(e) ?? begun; pick(begun, k); begun = null; });
    bars.addEventListener("keydown", (e) => { const b = e.target.closest("button"); if (b && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); pick(Number(b.dataset.p), Number(b.dataset.p)); } });
    return el("div", "tb-powers", bars, el("p", "dim", r.min === r.max ? `All ${n(r.min)}` : `${n(r.min)} to ${n(r.max)}${id === "line" || id === "column" || id === "value" ? "" : `, ${n(r.sum)} in all`}`));
  }

  // ---- filtering ----

  /** Filter the rows by a text, as typed or as a menu makes it. */
  setFilter(text, typed = false) {
    this.filter = text.trim();
    if (!typed) this.q.value = this.filter;
    this.marks();
    clearTimeout(this.typing);
    if (typed) this.typing = setTimeout(() => quiet(this.refresh({ top: true })), 90); else quiet(this.refresh({ top: true }));
  }
  /** Only the rows with a value in a column, or all but those; again undoes
      it. Several values of a column may be chosen, for rows with any. */
  only(id, value, not = false) {
    const q = this.filter, all = terms(q, this.columns), put = (t, text) => (t ? q.slice(0, t.from) + text + q.slice(t.to) : `${q} ${text}`).replace(/\s+/g, (s) => (s.length > 1 ? " " : s)).trim();
    if (value == null) {
      const mine = all.find((t) => t.column === id && t.op === ":" && t.raw === "*");
      return this.setFilter(put(mine, mine && mine.not !== not ? "" : `${not ? "" : "-"}${id}:*`));
    }
    const mine = all.find((t) => t.column === id && t.op === "=" && t.not === not), low = (v) => String(v).toLowerCase(), have = mine ? mine.values : [];
    const next = have.some((v) => low(v) === low(value)) ? have.filter((v) => low(v) !== low(value)) : [...have, String(value)];
    this.setFilter(put(mine, next.length ? `${not ? "-" : ""}${id}=${next.length > 1 ? `(${next.map(written).join("|")})` : written(next[0])}` : ""));
  }
  /** A filter worth coming back to. */
  remember() {
    if (this.filter.length < 2 || this.recent[0] === this.filter) return;
    this.recent = [this.filter, ...this.recent.filter((x) => x !== this.filter)].slice(0, 6);
    this.keep();
  }
  /** Filters ready to use, the last ones, and how to write more. */
  helpFilter(at) {
    const box = el("div", "tb-pop tb-help"), pop = () => box.closest(".rx-pop")?.hidePopover();
    const row = (text, q, pic = "filter") => { const b = el("button", "tb-pick", icon(pic), el("b", "", text), text === q ? null : el("code", "dim", q)); b.type = "button"; b.addEventListener("click", () => { pop(); this.setFilter(q); }); return b; };
    const first = this.meta(this.shown.find((id) => ["text", "code"].includes(this.meta(id).holds)) || "at").id, num = this.columns.find((c) => c.holds === "count")?.id || "refs";
    const how = [["two words", "both, anywhere in the row"], ["-word", "without it"], ['"a phrase"', "just as written"], ["this | that", "either"], ["/ex.*sion/", "a regular expression"], [`${first}:part`, "in one column"], [`${first}=whole`, "all of it"], [`${first}~^start`, "an expression in one column"], [`${num}>4k`, "a number: < <= = != too"], ["comment:*", "anything there; -comment:* nothing"]];
    if (this.t.quick) box.append(el("p", "tb-part", this.t.name), ...this.t.quick.map(([text, q]) => row(text, q)));
    if (this.recent.length) box.append(el("p", "tb-part", "Lately"), ...this.recent.map((q) => row(q, q, "history")));
    box.append(el("p", "tb-part", "How to write one"), el("dl", "tb-how", ...how.flatMap(([q, about]) => [el("dt", "", q), el("dd", "", about)])));
    popup(at.getBoundingClientRect(), box, "tb-popup");
  }
  flag(id) {
    this.flags = { ...this.flags, [id]: !this.flags[id] };
    if (!this.flags[id]) delete this.flags[id];
    this.keep();
    this.marks();
    quiet(this.refresh({ top: true }));
  }
  setScope(s) {
    this.scope = s;
    if (s !== "sel") this.keep();
    if (s === "fn") { this.of = this.within = null; this.aim(); }
    this.marks();
    quiet(this.refresh({ top: true }));
  }
  scopes() {
    if (this.t.id === "refs") return void (this.of && this.ui.go(this.of));
    const f = this.ui.fn(), p = this.ui.picked();
    const item = (s, pic, name, off = false) => ({ icon: this.scope === s ? "check" : pic, name, off, act: () => this.setScope(s) });
    menu(this.scoper.getBoundingClientRect(), [item("all", "program", "The whole program"), item("fn", "function", f ? `The function at the caret: ${clean(f.name)}` : "The function at the caret", !f), item("sel", "select", p.size ? `What is selected: ${n(p.size)} range${p.size === 1 ? "" : "s"}` : "What is selected", !p.size)], "Look in");
  }
  /** The selection in the listing changed. */
  selection() { if (this.t.id === "ranges" || this.scope === "sel") this.stale(); }

  // ---- the caret ----

  /** Some tables are about what the caret is on: what refers there, or what
      is in its function. `true` when that is something else now. */
  aim() {
    if (this.t.id !== "refs" && this.scope !== "fn") return false;
    const a = this.ui.here(), f = this.ui.fn();
    if (this.t.of) {
      const of = this.t.id === "refs" ? a && this.ui.thing(a) : f?.addr;
      if (!of || of === this.of) return false;
      this.of = of;
    } else {
      if (!f || f.addr === this.within?.addr) return false;
      this.within = { addr: f.addr, name: f.name, span: this.ui.span() };
    }
    return true;
  }
  /** Show what refers to a place, and stay with it. */
  point(a) {
    Object.assign(this, { of: a, follow: false, key: null });
    this.marks();
    this.stale();
  }
  /** The caret went somewhere: mark its row and bring it into view. A move
      this table made itself changes nothing. */
  here(a, now = false) {
    if (!a || a === this.own) return;
    this.own = null;
    if (!this.live) { this.missed = true; return; }
    clearTimeout(this.due_);
    this.due_ = setTimeout(async () => {
      if (!this.follow || this.t.placed === false) return;
      if (this.aim()) await this.refresh({ top: true });
      if (this.idle || !this.total) return;
      const mine = this.version, r = await this.ui.ask({ do: "table", ...this.request({ count: 0, find: a }) }, true).catch(() => null);
      if (mine !== this.version || r?.at == null) return;
      this.key = a;
      if (this.sel.bytes < 2n) this.sel.set([]);
      this.caret = r.at;
      this.reveal(r.at, true);
      this.redress();
      this.paint();
    }, now ? 0 : 120);
  }
  /** Go to row `i`: choose it, and move the caret to its place. `grow` takes
      the rows between along, and `toggle` adds or drops the one. */
  move(i, { how = "click", grow = false, toggle = false } = {}) {
    if (!this.total) return;
    i = Math.max(0, Math.min(this.total - 1, i));
    const one = [[BigInt(i), BigInt(i) + 1n]];
    if (grow) { const a = this.anchor ?? (this.caret < 0 ? i : this.caret); this.anchor = a; this.sel.set([[BigInt(Math.min(a, i)), BigInt(Math.max(a, i)) + 1n]]); } else if (toggle) {
      // The first row chosen joins what is toggled.
      if (!this.sel.size && this.caret >= 0) this.sel.set([[BigInt(this.caret), BigInt(this.caret) + 1n]]);
      if (this.sel.has(BigInt(i))) this.sel.cut(one); else this.sel.add(one);
      this.anchor = i;
    } else { this.sel.set(one); this.anchor = i; }
    this.caret = i;
    this.reveal(i);
    this.redress();
    this.foot();
    this.paint();
    if (!grow && !toggle && how !== "link" && how !== "menu") quiet(this.follows(i, how));
  }
  /** The views that show go where a row is. */
  async follows(i, how) {
    const r = this.row(i) || (await this.until(i));
    if (!r?.a || this.caret !== i) return;
    this.key = r.a;
    this.own = r.a;
    this.ui.visit(r.a, how);
  }
  async until(i) { for (let k = 0; k < 100 && !this.row(i); k++) { quiet(this.pump()); await new Promise((r) => setTimeout(r, 20)); } return this.row(i); }
  /** Choose every row, or none. */
  choose(all) {
    this.sel.set(all ? [[0n, BigInt(this.total)]] : []);
    this.redress();
    this.foot();
    this.paint();
  }
  /** The rows chosen, as the engine takes them; none chosen is the caret's. */
  get chosen() {
    if (this.sel.size) return this.sel.list.map(([a, b]) => [Number(a), Number(b)]);
    return this.caret >= 0 ? [[this.caret, this.caret + 1]] : [];
  }
  get many() { return this.sel.size ? Number(this.sel.bytes) : this.caret >= 0 ? 1 : 0; }

  // ---- doing something with rows ----

  /** Open the place of a row in the view for it. */
  open(i) {
    const r = this.row(i);
    if (r?.a) { this.own = r.a; this.ui.go(r.a); } else if (r) this.ui.drill(this.t.id, String(r.c[this.got.indexOf("name")] ?? r.n));
  }
  /** Select the memory of the rows chosen, or of all of them. */
  async toListing(chosen = this.many > 1) {
    if (!this.total) return;
    const r = await this.ui.ask({ do: "table-ranges", ...this.request(chosen ? { rows: this.chosen } : {}) });
    this.ui.select(r.ranges, r.more ? `Selected the first ${n(r.ranges.length)} of ${n(r.count)} ranges` : undefined);
  }
  async copy(as = "tsv", chosen = true) {
    const r = await this.ui.ask({ do: "table-text", as, ...this.request(chosen && this.many ? { rows: this.chosen } : {}) });
    this.ui.copy(r.text);
  }
  async save(as) {
    const r = await this.ui.ask({ do: "table-text", as, ...this.request(this.many > 1 ? { rows: this.chosen } : {}) });
    download(r.name, r.text, { csv: "text/csv", tsv: "text/tab-separated-values", json: "application/json", md: "text/markdown", text: "text/plain" }[as]);
    toast(`${n(r.rows)} row${r.rows === 1 ? "" : "s"} saved as ${r.name}`, { icon: "save", kind: "good" });
  }
  saveMenu(at) {
    const what = this.many > 1 ? `${n(this.many)} rows` : this.filter ? `${n(this.total)} rows` : "the table";
    const some = (as, pic, name) => ({ icon: pic, name, off: !this.total, act: () => quiet(this.save(as)) });
    menu(at.getBoundingClientRect(), [
      { icon: "copy", name: `Copy ${what}, to paste in a sheet`, off: !this.total, act: () => quiet(this.copy("tsv", this.many > 1)) },
      { icon: "copy", name: `Copy ${what} as Markdown`, off: !this.total, act: () => quiet(this.copy("md", this.many > 1)) },
      null, some("csv", "tablefile", "Save as CSV"), some("tsv", "tablefile", "Save as TSV"), some("json", "code", "Save as JSON"), some("md", "file", "Save as Markdown"), some("text", "print", "Save as plain text"),
    ], "Copy or save");
  }
  /** The same change to every row chosen: one step to undo. */
  change(edit, value) {
    const k = this.many, rows = this.chosen, of = k === 1 ? "this row" : `these ${n(k)} rows`;
    if (!k) return;
    const places = k === 1 ? "one place" : `${n(k)} places`, done = { bookmark: ["Bookmarked", "Bookmark taken from"], comment: ["Commented on", "Comment taken from"], color: ["Coloured", "Colour taken from"], tag: ["Tagged the functions of"], type: ["Typed", "Type taken from"] }[edit];
    const send = async (v) => { await this.ui.edit({ do: "table-edit", ...this.request({ rows }), edit, value: v }, `${done[v.trim() ? 0 : 1] || done[0]} ${places}`); };
    if (value !== undefined) return quiet(send(value));
    const ask = { bookmark: [`Bookmark ${of} with (empty removes it)`, ""], comment: [`Comment on ${of} (empty removes it)`, ""], tag: [`Tag the functions of ${of} with`, ""], type: [`The type of ${of}, as in C (empty takes it away)`, "int"] }[edit];
    this.ui.prompt(ask[0], ask[1], send);
  }
  paintMenu(at) {
    menu(at, [...this.ui.colours().map(([name, c]) => ({ icon: "color", name, act: () => this.change("color", c) })), null, { icon: "close", name: "No colour", act: () => this.change("color", "") }], "Colour");
  }
  /** Take away what the rows chosen are: bookmarks, comments, patches. */
  remove() {
    if (!this.t.removes || !this.many) return;
    const k = this.many, patch = this.t.id === "patches";
    quiet(this.ui.edit({ do: "table-edit", ...this.request({ rows: this.chosen }), edit: "remove" }, `${n(k)} removed`, patch ? k : 0).then(() => { this.sel.set([]); this.foot(); }));
  }
  /** Change a cell where it is. */
  editCell(i = this.caret, id = null) {
    const r = this.row(i), can = (c) => this.edits(r, c), c = r && (id && can(id) ? id : this.shown.find(can));
    if (!c) return;
    this.reveal(i);
    this.paint();
    const cell = this.els.get(i)?.children[this.shown.indexOf(c) + 1];
    if (!cell) return;
    const was = String(r.c[this.got.indexOf(c)] ?? ""), box = el("input", "tb-edit");
    box.value = was;
    box.setAttribute("aria-label", this.meta(c).name);
    const done = (keep) => {
      if (box.done) return;
      box.done = true;
      box.remove();
      cell.classList.remove("editing");
      this.view.focus({ preventScroll: true });
      if (keep && box.value !== was) quiet(this.ui.edit(can(c)(box.value.trim()), `${this.meta(c).name} changed`));
    };
    box.addEventListener("keydown", (e) => { e.stopPropagation(); if (e.key === "Enter") done(true); else if (e.key === "Escape") { e.preventDefault(); done(false); } });
    box.addEventListener("blur", () => done(true));
    cell.classList.add("editing");
    cell.append(box);
    box.focus();
    box.select();
  }
  /** How a cell of a row is changed, if it can be. */
  edits(r, id) {
    if (!r?.a) return null;
    if (id === "text" && this.t.id === "bookmarks") return (v) => EDITS.bookmark(r, v);
    if (id === "text" && this.t.id === "comments") return NOTE_KINDS[r.k] ? (v) => ({ do: "note", kind: NOTE_KINDS[r.k], addr: r.a, text: v }) : (v) => EDITS.comment(r, v);
    if (id === "name" && FIXED.has(this.t.id)) return null;
    return EDITS[id] ? (v) => EDITS[id](r, v) : null;
  }
  /** What a row can do, and what to make of the cell pointed at. */
  rowMenu(at, i, id) {
    const r = this.row(i);
    if (!r) return;
    const k = this.many, c = id && this.meta(id), v = c && r.c[this.got.indexOf(id)], few = k < 2;
    const word = v == null ? "" : v === true ? "yes" : v === false ? "no" : String(v), short = clean(word), said = short.length > 34 ? `${short.slice(0, 32)}…` : short;
    const edit = few && (id && this.edits(r, id) ? id : this.shown.find((x) => this.edits(r, x)));
    menu(at, [
      ...(r.a && few ? [{ icon: "right", name: "Go to it", keys: "Enter", act: () => this.open(i) }] : []),
      ...(r.t && few ? [{ icon: "follow", name: "Go to what it refers to", act: () => this.ui.go(r.t) }] : []),
      ...(r.a && few ? [{ icon: "source", name: "Open in pseudo-C", act: () => this.ui.go(r.a, "pseudo") }, { icon: "bytes", name: "Show its bytes", act: () => this.ui.go(r.a, "bytes") }, { icon: "xref", name: "What refers to it", act: () => this.ui.refs(r.a) }, null] : []),
      ...(edit ? [{ icon: "rename", name: `Change ${this.meta(edit).name.toLowerCase()}`, keys: "F2", act: () => this.editCell(i, edit) }] : []),
      ...(r.a ? [{ icon: "bookmark", name: "Bookmark…", act: () => this.change("bookmark") }, { icon: "comment", name: "Comment…", act: () => this.change("comment") }, { icon: "color", name: "Colour…", act: () => this.paintMenu(at) }, { icon: "tag", name: few ? "Tag its function…" : "Tag their functions…", act: () => this.change("tag") }] : []),
      ...(r.a && this.t.types ? [{ icon: "type", name: "Set the type…", act: () => this.change("type") }] : []),
      ...(this.t.removes ? [{ icon: "minus", name: this.t.removes, keys: "Delete", act: () => this.remove() }] : []),
      null,
      ...(c && c.holds !== "address" ? [{ icon: "filter", name: v == null ? `Only those without ${c.name.toLowerCase()}` : `Only ${c.name.toLowerCase()} ${said}`, act: () => this.only(id, v == null ? null : word) }, { icon: "minus", name: v == null ? `Only those with ${c.name.toLowerCase()}` : `Without ${c.name.toLowerCase()} ${said}`, act: () => this.only(id, v == null ? null : word, true) }, null] : []),
      ...(v != null && few ? [{ icon: "copy", name: `Copy ${said}`, act: () => this.ui.copy(String(v)) }] : []),
      { icon: "copy", name: few ? "Copy the row" : `Copy ${n(k)} rows`, keys: "Ctrl C", act: () => quiet(this.copy()) },
      ...(r.a ? [{ icon: "select", name: "Select in the listing", act: () => quiet(this.toListing(true)) }] : []),
    ], few ? this.one?.replace(/^./, (x) => x.toUpperCase()) || "Row" : `${n(k)} rows`);
  }

  // ---- scrolling ----

  get h() { return (this.rowH = parseFloat(getComputedStyle(this.view).lineHeight) || 20); }
  /** What of the rows shows, below the headings. */
  get room() { return Math.max(0, this.view.clientHeight - this.heads.offsetHeight); }
  get fit() { return Math.max(1, Math.floor(this.room / this.rowH)); }
  get tall() { return Math.min(TALL, this.total * this.h); }
  /** Rows that a pixel of the scroll bar stands for. */
  get per() { const t = this.tall, r = this.room; return t <= r ? 1 / this.rowH : (this.total - r / this.rowH) / (t - r); }
  /** Put row `top`, or a part of one, first. */
  goTop(top) {
    this.top = Math.max(0, Math.min(Math.max(0, this.total - this.room / this.rowH), top));
    this.view.scrollTop = this.put = this.top / this.per;
    this.put = this.view.scrollTop;
    this.later();
  }
  /** Bring row `i` into view, moving no more than needed. */
  reveal(i, soft = false) {
    const f = this.room / this.rowH, pad = soft ? Math.min(3, f / 4) : 0;
    if (i < this.top + pad) this.goTop(soft ? i - f / 3 : i); else if (i + 1 > this.top + f - pad) this.goTop(soft ? i - f / 3 : i + 1 - f);
  }
  later() { if (!this.due) this.due = requestAnimationFrame(() => { this.due = 0; this.paint(); }); }

  // ---- drawing ----

  clear() { this.els.clear(); this.body.replaceChildren(); }
  /** Draw every row again, but those `keep` says still look right. */
  redraw(keep = null) {
    for (const [i, e] of this.els) if (!keep || !keep(i, e)) { e.remove(); this.els.delete(i); }
    this.paint();
  }
  paint() {
    if (!this.live || !this.begun) return;
    const h = this.h, room = this.room / h;
    const from = Math.max(0, Math.floor(this.top) - 6), to = Math.min(this.total, Math.ceil(this.top + room) + 6);
    if (Math.abs(from - this.origin) > 40_000) { this.origin = from; this.clear(); this.runner.to(null); }
    for (const [i, e] of this.els) if (i < from || i >= to) { e.remove(); this.els.delete(i); }
    let next = this.body.firstChild;
    for (let i = from; i < to; i++) {
      const old = this.els.get(i);
      if (old) { next = old.nextSibling; continue; }
      const e = this.draw(i);
      this.els.set(i, e);
      this.body.insertBefore(e, next);
    }
    // Rows are placed from `origin`: while a pixel is a pixel this never moves,
    // and the browser scrolls them by itself.
    const y = `translateY(${this.view.scrollTop - (this.top - this.origin) * h}px)`;
    if (y !== this.moved) this.body.style.transform = this.under.style.transform = this.moved = y;
    this.runner.to(this.caret >= from - 200 && this.caret < to + 200 ? (this.caret - this.origin) * h : null, h);
    this.view.setAttribute("aria-rowcount", this.total + 1);
    const e = this.els.get(this.caret);
    if (e) { e.id = `${this.root.id}-row`; this.view.setAttribute("aria-activedescendant", e.id); } else this.view.removeAttribute("aria-activedescendant");
    quiet(this.pump());
  }
  draw(i) {
    const r = this.row(i), e = el("div", "tb-row");
    e.dataset.i = i;
    e.style.top = `${(i - this.origin) * this.rowH}px`;
    e.setAttribute("role", "row");
    e.setAttribute("aria-rowindex", i + 2);
    if (i % 2) e.classList.add("odd");
    if (!r) { e.dataset.wait = ""; e.append(el("i", "tb-ghost")); return e; }
    e.dataset.k = r.k;
    const pic = el("span", "tb-g", icon(this.t.rows || KINDS[r.k] || this.t.pic));
    pic.title = r.k;
    e.append(pic, ...this.shown.map((id) => this.cell(r, id)));
    this.light(e);
    this.dress(e, i);
    return e;
  }
  cell(r, id) {
    const m = this.meta(id), e = el("span", `tb-c c-${id} h-${m.holds}`), v = r.c[this.got.indexOf(id)];
    e.dataset.c = id;
    e.setAttribute("role", "gridcell");
    if (v != null) (CELLS[id] || CELLS["$" + m.holds] || CELLS.$text)(e, v, r, id, m.holds);
    return e;
  }
  /** Light up the words the filter looked for. */
  light(e) {
    if (this.lit?.of !== this.filter) {
      const looks = [];
      for (const t of this.filter ? terms(this.filter, this.columns) : []) {
        if (t.or || t.not || [">", "<", ">=", "<="].includes(t.op) || t.raw === "*") continue;
        const rx = t.op === "~" ? t.raw.replace(/^\/([^]*)\/$|^"([^]*)"$/, "$1$2") : /^\/[^]+\/$/.test(t.raw) ? t.raw.slice(1, -1) : null;
        const src = rx ?? t.values.filter(Boolean).map((v) => v.replace(/^0x(?=[\da-f]+$)/i, "").replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|");
        try { if (src) looks.push([t.column, new RegExp(src, "gi")]); } catch { /* the engine says what is wrong */ }
      }
      this.lit = { of: this.filter, looks };
    }
    if (!this.lit.looks.length) return;
    for (const c of e.querySelectorAll(".tb-c")) for (const [id, re] of this.lit.looks) {
      if (id && id !== c.dataset.c) continue;
      const walk = document.createTreeWalker(c, NodeFilter.SHOW_TEXT), nodes = [];
      while (walk.nextNode()) nodes.push(walk.currentNode);
      for (const t of nodes) {
        if (t.parentElement.tagName === "MARK") continue;
        const all = [...t.data.matchAll(re)].filter((m) => m[0]);
        if (!all.length) continue;
        const out = [];
        let at = 0;
        for (const m of all) { out.push(t.data.slice(at, m.index), el("mark", "", m[0])); at = m.index + m[0].length; }
        t.replaceWith(...out.filter((x) => x !== ""), t.data.slice(at));
      }
    }
  }
  /** What a row's looks say of it: at the caret, or chosen. */
  dress(e, i) {
    const on = this.sel.size > 0 && this.sel.has(BigInt(i)), many = this.sel.bytes > 1n;
    e.classList.toggle("at", i === this.caret);
    e.classList.toggle("on", on && many);
    e.setAttribute("aria-selected", String(on || i === this.caret));
    if (i !== this.caret && e.id) e.removeAttribute("id");
  }
  redress() { for (const [i, e] of this.els) if (e.dataset.wait === undefined) this.dress(e, i); }

  // ---- the mouse and the keyboard ----

  listen() {
    const v = this.view, iOf = (e) => { const r = e.target.closest?.(".tb-row"); return r ? Number(r.dataset.i) : -1; }, cOf = (e) => e.target.closest?.(".tb-c")?.dataset.c || null;
    this.q.addEventListener("input", () => this.setFilter(this.q.value, true));
    this.q.addEventListener("blur", () => this.remember());
    this.q.addEventListener("keydown", (e) => {
      if (e.key === "Escape" && this.q.value) { e.stopPropagation(); this.setFilter(""); } else if (e.key === "ArrowDown" || e.key === "Enter") { e.preventDefault(); this.remember(); v.focus(); if (this.total) this.move(this.caret < 0 ? 0 : this.caret, { how: "key" }); }
    });
    v.addEventListener("scroll", () => {
      if (!this.live || !this.begun || Math.abs(v.scrollTop - this.put) < 0.5) return;
      this.put = v.scrollTop;
      this.top = Math.max(0, v.scrollTop * this.per);
      this.later();
    }, { passive: true });
    v.addEventListener("wheel", (e) => {
      // Where the bar stands for rows, a turn of the wheel still moves by them.
      if (e.ctrlKey || this.tall < TALL || Math.abs(e.deltaX) > Math.abs(e.deltaY)) return;
      e.preventDefault();
      this.goTop(this.top + (e.deltaMode === 1 ? e.deltaY : e.deltaMode === 2 ? e.deltaY * this.fit : e.deltaY / this.rowH));
    }, { passive: false });
    v.addEventListener("click", (e) => {
      if (this.dragged) { this.dragged = false; return; }
      const i = iOf(e);
      if (i < 0 || e.target.closest(".tb-edit")) return;
      const link = e.target.closest(".tb-link"), plain = !e.shiftKey && !e.ctrlKey && !e.metaKey;
      this.move(i, { how: link && plain ? "link" : "click", grow: e.shiftKey, toggle: e.ctrlKey || e.metaKey });
      if (link && plain) { this.own = link.dataset.go; this.ui.go(link.dataset.go); }
    });
    v.addEventListener("dblclick", (e) => { const i = iOf(e); if (i >= 0 && !e.target.closest(".tb-edit, .tb-link")) this.open(i); });
    v.addEventListener("contextmenu", (e) => {
      if (e.target.closest(".tb-edit")) return;
      e.preventDefault();
      const h = e.target.closest(".tb-h");
      if (h) return void quiet(this.holds(h.dataset.c, h));
      const i = iOf(e);
      if (i >= 0 && !this.sel.has(BigInt(i))) this.move(i, { how: "menu" });
      const at = e.clientX || e.clientY ? { x: e.clientX, y: e.clientY } : this.els.get(this.caret)?.getBoundingClientRect();
      if (at && this.caret >= 0) this.rowMenu(at, i >= 0 ? i : this.caret, cOf(e));
    });
    v.addEventListener("keydown", (e) => { if (this.keyed(e)) { e.preventDefault(); e.stopPropagation(); } });
    // Dragging down the rows chooses them; past the edge, the table scrolls.
    v.addEventListener("pointerdown", (e) => {
      const i = iOf(e);
      if (e.button || i < 0 || e.pointerType === "touch" || e.shiftKey || e.ctrlKey || e.metaKey || e.target.closest(".tb-edit")) return;
      this.drag = { i, y: e.clientY, id: e.pointerId, on: false };
    });
    const over = (y) => {
      const box = v.getBoundingClientRect(), top = box.top + this.heads.offsetHeight;
      this.anchor = this.drag.i;
      this.move(Math.floor(this.top + (Math.max(top, Math.min(box.bottom - 2, y)) - top) / this.rowH), { grow: true });
    };
    v.addEventListener("pointermove", (e) => {
      const d = this.drag;
      if (!d || !(e.buttons & 1)) { this.drag = null; return; }
      if (!d.on && Math.abs(e.clientY - d.y) < 6) return;
      if (!d.on) { d.on = true; v.setPointerCapture(d.id); }
      over(e.clientY);
      const box = v.getBoundingClientRect(), top = box.top + this.heads.offsetHeight;
      d.at = e.clientY;
      d.past = e.clientY < top + 4 ? e.clientY - top - 4 : e.clientY > box.bottom - 6 ? e.clientY - box.bottom + 6 : 0;
      if (d.past && !d.rolling) { const roll = () => { if (this.drag !== d || !d.past) { d.rolling = false; return; } d.rolling = true; this.goTop(this.top + d.past / 24); over(d.at); requestAnimationFrame(roll); }; roll(); }
    });
    const end = () => { if (this.drag?.on) { this.dragged = true; setTimeout(() => { this.dragged = false; }, 0); } this.drag = null; };
    v.addEventListener("pointerup", end);
    v.addEventListener("pointercancel", end);
    this.headings();
  }
  /** What a key does here; `true` when it did something. */
  keyed(e) {
    if (e.target !== this.view) return false;
    const cmd = e.ctrlKey || e.metaKey, c = this.caret < 0 ? Math.floor(this.top) - 1 : this.caret, page = Math.max(1, this.fit - 1);
    const to = { ArrowDown: c + 1, ArrowUp: c - 1, PageDown: c + page, PageUp: c - page, Home: 0, End: this.total - 1 }[e.key];
    if (to !== undefined && !e.altKey) { this.move(cmd && e.key === "ArrowDown" ? this.total - 1 : cmd && e.key === "ArrowUp" ? 0 : to, { how: "key", grow: e.shiftKey }); return true; }
    if ((e.key === "ArrowLeft" || e.key === "ArrowRight") && !e.altKey && !cmd) { this.view.scrollLeft += e.key === "ArrowLeft" ? -60 : 60; return true; }
    if (cmd && !e.shiftKey && !e.altKey) {
      if (e.code === "KeyA") { this.choose(true); return true; }
      if (e.code === "KeyC" && this.many) { quiet(this.copy()); return true; }
      if (e.code === "KeyF") { this.q.focus(); this.q.select(); return true; }
      return false;
    }
    if (cmd || e.altKey) return false;
    if (e.key === "Enter" && this.caret >= 0) this.open(this.caret);
    else if (e.key === " " && this.caret >= 0) this.move(this.caret, { toggle: true });
    else if (e.key === "F2" && this.caret >= 0) this.editCell();
    else if ((e.key === "Delete" || e.key === "Backspace") && this.t.removes && this.many) this.remove();
    else if (e.key === "Escape" && this.sel.bytes > 1n) this.choose(false);
    else if (e.key === "Escape" && this.filter) this.setFilter("");
    else if (e.key === "/" && !this.ui.taken("/")) { this.q.focus(); this.q.select(); } else return false;
    return true;
  }
  /** Headings sort, open their menu, change size and move. */
  headings() {
    const h = this.heads;
    h.addEventListener("click", (e) => {
      const c = e.target.closest(".tb-h");
      if (!c || e.target.closest(".tb-edge")) return;
      if (e.target.closest(".tb-more")) return void quiet(this.holds(c.dataset.c, c));
      if (!this.shifted) this.sortBy(c.dataset.c, { more: e.shiftKey });
    });
    h.addEventListener("dblclick", (e) => {
      const c = e.target.closest(".tb-edge") && e.target.closest(".tb-h").dataset.c;
      if (!c) return;
      delete this.widths[c];
      delete this.natural[c];
      this.measure();
      this.widths = { ...this.widths, [c]: this.natural[c] };
      this.keep();
      this.arrange();
    });
    h.addEventListener("pointerdown", (e) => {
      const c = e.target.closest(".tb-h");
      if (e.button || !c || e.target.closest(".tb-more")) return;
      const id = c.dataset.c, x0 = e.clientX, k = this.shown.indexOf(id);
      if (e.target.closest(".tb-edge")) {
        e.preventDefault();
        const w0 = c.getBoundingClientRect().width;
        const size = (m) => { this.widths = { ...this.widths, [id]: Math.max(LEAST, Math.round(w0 + m.clientX - x0)) }; this.arrange(); };
        const up = () => { removeEventListener("pointermove", size, true); this.keep(); };
        addEventListener("pointermove", size, true);
        addEventListener("pointerup", up, { capture: true, once: true });
        return;
      }
      let to = null;
      const line = el("i", "tb-drop");
      const move = (m) => {
        if (to == null && Math.abs(m.clientX - x0) < 6) return;
        const all = [...h.querySelectorAll(".tb-h")], j = all.findIndex((x) => { const r = x.getBoundingClientRect(); return m.clientX < r.left + r.width / 2; });
        to = j < 0 ? all.length : j;
        c.classList.add("moving");
        const r = (all[to] || all.at(-1)).getBoundingClientRect();
        line.style.left = `${(to < all.length ? r.left : r.right) - h.getBoundingClientRect().left - 1}px`;
        h.append(line);
      };
      const up = () => {
        removeEventListener("pointermove", move, true);
        line.remove();
        c.classList.remove("moving");
        if (to == null) return;
        this.shifted = true;
        setTimeout(() => { this.shifted = false; }, 0);
        if (to === k || to === k + 1) return;
        const cols = this.shown.filter((x) => x !== id);
        cols.splice(to > k ? to - 1 : to, 0, id);
        this.setCols(cols);
      };
      addEventListener("pointermove", move, true);
      addEventListener("pointerup", up, { capture: true, once: true });
    });
  }
}
