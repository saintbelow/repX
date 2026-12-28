// The whole program as one listing, as Ghidra's Listing window shows it: every
// section in address order with its functions, strings, pointers and bytes.
// The engine counts the rows and sends the ones on screen, so a program of
// millions of rows scrolls as lightly as a small one. The strip at the right
// is the whole program at once, and scrolls it. Selections here are any number
// of ranges, made with the mouse, the keyboard or the Select menu.
import { icon, Runner } from "./liquid.js";
import { onTheme } from "./theme.js";
import { shade } from "./debug.js";

const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null && k !== false)); return e; };
const clean = (s) => String(s ?? "").replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "·");
const hex = (n) => "0x" + n.toString(16);
const count = (n, what) => `${n.toLocaleString()} ${what}${n === 1 ? "" : "s"}`;

/** Runs of addresses, `[from, to)`, kept in order and joined where they touch. */
export class Ranges {
  constructor(list = []) { this.set(list); }
  /** Take a list of pairs, as BigInts or as the engine writes addresses. */
  set(list) {
    const v = list.map(([a, b]) => [BigInt(a), BigInt(b)]).filter(([a, b]) => a < b);
    v.sort((x, y) => (x[0] < y[0] ? -1 : x[0] > y[0] ? 1 : 0));
    this.list = [];
    for (const r of v) {
      const last = this.list.at(-1);
      if (last && r[0] <= last[1]) { if (r[1] > last[1]) last[1] = r[1]; } else this.list.push(r);
    }
    return this;
  }
  get size() { return this.list.length; }
  get bytes() { return this.list.reduce((n, [a, b]) => n + (b - a), 0n); }
  /** The first range that ends after `a`: the only one `a` can be in. */
  near(a) {
    let lo = 0, hi = this.list.length;
    while (lo < hi) { const m = (lo + hi) >> 1; if (this.list[m][1] <= a) lo = m + 1; else hi = m; }
    return lo;
  }
  has(a) { const r = this.list[this.near(a)]; return !!r && r[0] <= a; }
  /** Whether any of `[from, to)` is in a range; an empty span asks about `from`. */
  touches(from, to) { const r = this.list[this.near(from)]; return !!r && r[0] < (to > from ? to : from + 1n); }
  covers(from, to) { const r = this.list[this.near(from)]; return !!r && r[0] <= from && r[1] >= to; }
  add(list) { return this.set([...this.list, ...list]); }
  cut(list) {
    const less = new Ranges(list), out = [];
    for (const [a, b] of this.list) {
      let at = a;
      for (let k = less.near(a); k < less.list.length && less.list[k][0] < b; k++) {
        const [x, y] = less.list[k];
        if (x > at) out.push([at, x]);
        if (y > at) at = y;
      }
      if (at < b) out.push([at, b]);
    }
    return this.set(out);
  }
  /** The start of the next range after `a`, or of the one before it. */
  step(a, back) {
    if (!back) return this.list.find((r) => r[0] > a)?.[0] ?? null;
    for (let k = this.list.length - 1; k >= 0; k--) if (this.list[k][0] < a) return this.list[k][0];
    return null;
  }
  wire() { return this.list.map(([a, b]) => [hex(a), hex(b)]); }
}

/** Rows the engine sends at once, and how many such pages are kept. */
const PAGE = 200, KEEP = 60;
/** Lanes for jumps beside the code: six, and the cell the arrow lands in. */
const LANES = 6;
/** What the strip's letters mean, and the colours they take. */
const PARTS = { f: ["call", "functions"], i: ["kw", "import stubs"], c: ["jump", "code outside functions"], s: ["str", "text"], p: ["second", "pointers"], d: ["num", "data"], u: ["dim", "undefined bytes"], z: ["line", "zeros"] };
/** Rows that only head what follows; the address belongs to that. */
const HEADS = new Set(["sec", "fn", "fnx", "label", "note"]);

/** What a row covers in memory. */
export function span(r) {
  const a = BigInt(r.a);
  if (HEADS.has(r.w)) return [a, a];
  if (r.end) return [a, BigInt(r.end)];
  return [a, a + BigInt(Math.max(1, r.size ?? (r.b || "").length / 2))];
}

export class ProgramView {
  /**
   * `ui` is the workspace: ask, pieces and spans (how an instruction reads)
   * and paintC, opts, lit (the word picked), picked and high (the selection
   * and the highlight), stops, pc, info, visible, markers (search results and
   * breakpoints), and what happens on `pick`, `select`, `go`, `refs`, `fold`
   * and `menu`.
   */
  constructor(root, ui) {
    Object.assign(this, { root, ui, total: 0, top: 0, at: null, caret: -1, origin: 0, epoch: 0, busy: false, old: true, after: null, rowH: 20, flash: -1 });
    this.pages = new Map();
    this.els = new Map();
    this.jumps = new Map();
    this.names = {};
    this.sections = [];
    this.where = el("span", "pg-where");
    this.tools = el("span", "pg-tools");
    this.head = el("div", "pg-head", this.where, this.tools);
    this.under = el("div", "pg-under");
    this.marks = { sel: new Runner(this.under, "sel"), pc: new Runner(this.under, "pc") };
    this.body = el("div", "pg-rows");
    this.view = el("div", "pg-view code", this.under, this.body);
    Object.assign(this.view, { tabIndex: 0 });
    this.view.setAttribute("role", "listbox");
    this.view.setAttribute("aria-label", "Program listing");
    this.view.setAttribute("aria-multiselectable", "true");
    this.strip = new Strip(this);
    this.bar = el("div", "pg-bar");
    this.bar.hidden = true;
    this.bar.setAttribute("role", "toolbar");
    this.bar.setAttribute("aria-label", "The selection");
    root.append(this.head, el("div", "pg-main", this.view, this.strip.box), this.bar);
    new ResizeObserver(() => { this.scroll(this.top); this.strip.load(); }).observe(this.view);
    onTheme(() => this.strip.draw());
    this.listen();
  }

  /** Put the commands' buttons on the listing: `tool` makes one by its id. */
  dress(tool) {
    this.tools.replaceChildren(...["outline", "openData", null, "optBytes", "optOffset", "optSp", null, "seekBack", "seekNot"].map((id) => (id ? tool(id) : el("i", "pg-split"))));
    this.count = el("span", "pg-count");
    this.bar.replaceChildren(this.count, ...["selPrev", "selNext", null, "selAdd", "selComplement", null, "highSet", "insnColor", "selTable", "searchWithin", null, "selectNone"].map((id) => (id ? tool(id) : el("i", "pg-split"))));
  }

  // ---- size and scrolling ----

  get h() { return parseFloat(getComputedStyle(this.view).lineHeight) || 20; }
  /** Whole rows that fit. */
  get fit() { return Math.max(0, Math.floor(this.view.clientHeight / this.rowH)); }
  scroll(top) {
    this.rowH = this.h;
    this.top = Math.max(0, Math.min(Math.max(0, this.total - this.fit + 1), top));
    this.later();
  }
  later() { if (!this.due) this.due = requestAnimationFrame(() => { this.due = 0; this.paint(); }); }

  // ---- rows, a page at a time ----

  row(i) { return this.pages.get(Math.floor(i / PAGE))?.[i % PAGE]; }
  async page(k) {
    const o = this.ui.opts(), mine = this.epoch;
    const r = await this.ui.ask({ do: "rows", from: k * PAGE, count: PAGE, syntax: o.att ? "att" : "", auto: o.auto }, true);
    return mine === this.epoch ? r : null;
  }
  keep(k, r) {
    this.pages.set(k, r.rows);
    Object.assign(this.names, r.fns);
    for (const [from, to, lane, kind] of r.jumps) this.jumps.set(`${from}:${to}`, { from, to, lane, kind, lo: Math.min(from, to), hi: Math.max(from, to) });
  }
  /** Fetch what is on screen and missing, nearest the middle first, then the
      pages on either side. One request at a time, for what shows by then. */
  async pump() {
    if (this.busy || !this.total || !this.ui.visible()) return;
    this.busy = true;
    try {
      for (;;) {
        const first = Math.floor(this.top / PAGE), last = Math.floor(Math.min(this.total - 1, this.top + this.fit + 1) / PAGE), end = Math.floor((this.total - 1) / PAGE);
        const want = [];
        for (let k = first; k <= last; k++) want.push(k);
        want.push(last + 1, first - 1);
        const k = want.find((k) => k >= 0 && k <= end && !this.pages.has(k));
        if (k === undefined) break;
        const r = await this.page(k);
        if (!r) continue;
        if (r.total !== this.total) { this.busy = false; return this.refresh(); }
        this.keep(k, r);
        if (this.pages.size > KEEP) this.forget(first, last);
        this.redraw((i, e) => e.dataset.wait === undefined);
      }
    } catch { /* the file closed meanwhile */ } finally { this.busy = false; }
  }
  /** Drop the pages furthest from what shows. */
  forget(first, last) {
    const far = (k) => (k < first ? first - k : k > last ? k - last : 0);
    for (const k of [...this.pages.keys()].sort((a, b) => far(b) - far(a)).slice(0, this.pages.size - KEEP)) this.pages.delete(k);
    const lo = Math.min(...this.pages.keys()) * PAGE, hi = (Math.max(...this.pages.keys()) + 1) * PAGE;
    for (const [k, j] of this.jumps) if (j.hi < lo || j.lo >= hi) this.jumps.delete(k);
  }

  /** Another file, or none. */
  reset() {
    this.epoch++;
    this.pages.clear(); this.jumps.clear(); this.names = {}; this.sections = [];
    this.total = 0; this.top = 0; this.at = null; this.caret = -1; this.old = true; this.after = null;
    this.els.clear(); this.body.replaceChildren(); this.marks.sel.to(null); this.marks.pc.to(null);
    this.strip.reset();
    this.where.replaceChildren();
  }
  /** Something changed what the rows say: read them again, soon and once. */
  stale() {
    this.old = true;
    clearTimeout(this.soon);
    if (this.ui.visible()) this.soon = setTimeout(() => this.refresh(), 40);
  }
  /** The panel shows: catch up with what happened while it didn't. */
  async wake() {
    if (this.old) await this.refresh();
    const a = this.after;
    this.after = null;
    if (a) await this.show(a);
    this.scroll(this.top);
    this.strip.load();
  }
  /** Read the rows afresh, with the same address at the top of the view. */
  async refresh() {
    if (!this.ui.info()) return;
    const mine = ++this.epoch;
    // Rows that head an address move with it: count them from its own row.
    const own = (i) => { const r = this.row(i); if (!r) return null; let k = 0; while (k < 12 && HEADS.has(this.row(i + k)?.w)) k++; return { a: this.row(i + k)?.a ?? r.a, up: k }; };
    const top = Math.floor(this.top), frac = this.top - top, held = own(top), here = this.caret >= 0 ? own(this.caret) : null;
    let r;
    try { r = await this.ui.ask({ do: "rows-of", addrs: [held?.a ?? null, here?.a ?? null] }, true); } catch { return; }
    if (mine !== this.epoch) return;
    this.total = r.total;
    if (held && r.rows[0] != null) this.top = Math.max(0, r.rows[0] - held.up) + frac;
    if (here) this.caret = r.rows[1] != null ? Math.max(0, r.rows[1] - here.up) : -1;
    // New rows are ready before the old ones go, so nothing flickers.
    this.top = Math.max(0, Math.min(Math.max(0, this.total - this.fit + 1), this.top));
    const first = Math.floor(this.top / PAGE), last = Math.floor(Math.min(Math.max(0, this.total - 1), this.top + this.fit + 1) / PAGE);
    const got = [];
    try { for (let k = first; k <= last && this.total; k++) got.push([k, await this.page(k)]); } catch { return; }
    if (mine !== this.epoch || got.some(([, r]) => !r)) return;
    this.pages.clear(); this.jumps.clear(); this.names = {};
    for (const [k, r] of got) this.keep(k, r);
    this.old = false;
    this.redraw();
    await this.strip.load();
    this.strip.remark();
  }

  // ---- going places ----

  /** Bring an address into view with the caret on it; `false` where nothing
      is mapped. A function comes with its header. */
  async show(addr, { flash = false, quiet = false } = {}) {
    if (!this.ui.visible()) { this.after = addr; return true; }
    if (this.old) await this.refresh();
    const n = this.fit, r = this.at === addr && this.row(this.caret) ? { row: this.caret, head: this.caret } : await this.ui.ask({ do: "row-at", addr }, true).catch(() => null);
    if (!r) return false;
    this.at = addr;
    this.caret = r.row;
    if (r.row < this.top + 1 || r.row > this.top + n - 3) this.scroll(r.row - r.head < n / 2 && r.head < r.row ? r.head - 2 : r.row - Math.floor(n / 3));
    if (!quiet) this.redraw();
    if (flash) this.flash = r.row;
    this.strip.draw();
    return true;
  }
  /** Move the caret to row `i`, as the arrow keys and clicks do. */
  async move(i, how, { link, event, spot } = {}) {
    i = Math.max(0, Math.min(this.total - 1, i));
    if (!this.row(i)) { this.scroll(i - Math.floor(this.fit / 2)); await this.until(i); }
    const r = this.row(i);
    if (!r) return;
    const was = this.caret, from = this.at;
    this.caret = i;
    this.at = spot ? hex(spot[0]) : r.a;
    if (i < this.top) this.scroll(i); else if (i > this.top + this.fit - 1) this.scroll(i - this.fit + 1);
    const grow = event?.shiftKey && (how === "click" || how === "key");
    if (grow) this.extend(was, from, i, spot);
    else if (how === "click" && (event?.ctrlKey || event?.metaKey)) this.ui.select({ toggle: [spot || this.piece(i)] });
    else if (how === "click" || how === "key") { this.held = null; }
    this.redraw();
    this.strip.draw();
    this.ui.pick({ row: r, addr: this.at, fn: this.owner(i), how, link, event, grown: grow });
  }
  /** Rows being fetched: wait for row `i`, for as long as that is sensible. */
  async until(i) { for (let k = 0; k < 100 && !this.row(i); k++) { this.pump(); await new Promise((r) => setTimeout(r, 20)); } }
  /** The memory a row stands for: a header stands for what it heads. */
  piece(i) {
    for (let k = i; k < i + 40; k++) { const r = this.row(k); if (!r) break; if (!HEADS.has(r.w)) return span(r); }
    const r = this.row(i);
    return r ? [BigInt(r.a), BigInt(r.a) + 1n] : [0n, 0n];
  }
  /** Select from where the selection was begun to row `i`. */
  extend(was, from, i, spot) {
    this.held ||= was >= 0 && this.row(was)?.w !== "bytes" ? this.piece(was) : [BigInt(from ?? 0), BigInt(from ?? 0) + 1n];
    const to = spot || this.piece(i), lo = to[0] < this.held[0] ? to[0] : this.held[0], hi = to[1] > this.held[1] ? to[1] : this.held[1];
    this.ui.select({ set: [[lo, hi]] });
  }
  /** The function a row belongs to. */
  owner(i) {
    for (let k = i; k < i + 40; k++) {
      const r = this.row(k);
      if (!r) return null;
      if (r.w === "fn" || r.w === "fnx") return r.a;
      if (r.fn) return r.fn;
      if (r.w === "insn") return r.a; // made by hand, outside any function
      if (!HEADS.has(r.w)) return null;
    }
    return null;
  }

  // ---- the mouse and the keyboard ----

  listen() {
    const v = this.view;
    v.addEventListener("wheel", (e) => {
      if (e.ctrlKey || Math.abs(e.deltaX) > Math.abs(e.deltaY)) return;
      e.preventDefault();
      if (e.shiftKey) { v.scrollLeft += e.deltaY; return; }
      const step = e.deltaMode === 1 ? e.deltaY : e.deltaMode === 2 ? e.deltaY * this.fit : e.deltaY / this.rowH;
      this.scroll(this.top + step);
    }, { passive: false });
    // Finding text or focusing something can still move the box itself.
    v.addEventListener("scroll", () => { if (v.scrollTop) v.scrollTop = 0; });
    const iOf = (e) => { const r = e.target.closest?.(".row"); return r ? Number(r.dataset.i) : -1; };
    /** The very byte under the pointer, where a row shows many. */
    const spotOf = (e) => { const b = e.target.closest?.("[data-k]"), i = iOf(e), r = i >= 0 && this.row(i); if (!b || !r) return null; const a = BigInt(r.a) + BigInt(b.dataset.k); return [a, a + 1n]; };
    v.addEventListener("click", (e) => {
      if (this.dragged) { this.dragged = false; return; }
      const i = iOf(e), r = i >= 0 && this.row(i);
      if (!r) return;
      if (e.target.closest(".pg-fold")) return this.ui.fold(r);
      if (e.target.closest(".pg-refs")) return this.ui.refs(r.a);
      const link = e.target.closest(".link");
      this.move(i, link ? "link" : e.target.closest(".g") && r.w === "insn" ? "gutter" : "click", { link, event: e, spot: spotOf(e) });
    });
    v.addEventListener("dblclick", (e) => { const i = iOf(e), r = i >= 0 && this.row(i); if (r && !e.target.closest(".pg-fold, .g")) this.ui.pick({ row: r, addr: this.at, fn: this.owner(i), how: "follow", event: e }); });
    v.addEventListener("contextmenu", (e) => {
      const i = iOf(e), r = i >= 0 && this.row(i);
      e.preventDefault();
      // The menu key has no pointer: open beside the caret's row.
      const at = e.clientX || e.clientY ? { x: e.clientX, y: e.clientY } : this.els.get(this.caret)?.getBoundingClientRect();
      if (r && i !== this.caret) this.move(i, "menu", { event: e, spot: spotOf(e) }); 
      this.ui.menu(at, this.row(this.caret), e);
    });
    v.addEventListener("keydown", (e) => {
      const page = Math.max(1, this.fit - 2), c = this.caret < 0 ? Math.floor(this.top) : this.caret;
      const to = { ArrowDown: c + 1, ArrowUp: c - 1, PageDown: c + page, PageUp: c - page, Home: 0, End: this.total - 1 }[e.key];
      if (to !== undefined && !e.metaKey && !e.ctrlKey && !e.altKey) {
        e.preventDefault();
        if (e.key === "PageDown" || e.key === "PageUp") this.scroll(this.top + to - c);
        this.move(to, "key", { event: e });
      } else if (e.key === "Enter" && this.row(this.caret)) {
        e.preventDefault();
        this.ui.pick({ row: this.row(this.caret), addr: this.at, fn: this.owner(this.caret), how: "follow", event: e });
      }
    });
    // Dragging over rows selects them; past the edge, the listing scrolls.
    v.addEventListener("pointerdown", (e) => {
      if (e.button || e.shiftKey || e.ctrlKey || e.metaKey || e.target.closest(".g, .pg-fold, .pg-refs, button")) return;
      const i = iOf(e);
      if (i < 0 || !this.row(i)) return;
      this.drag = { x: e.clientX, y: e.clientY, from: spotOf(e) || this.piece(i), id: e.pointerId, on: false };
    });
    const over = (e) => {
      const d = this.drag, box = v.getBoundingClientRect(), y = Math.max(box.top + 1, Math.min(box.bottom - 2, e.clientY));
      const byte = document.elementFromPoint(e.clientX, y)?.closest?.("[data-k]"), i = Math.max(0, Math.min(this.total - 1, Math.floor(this.top + (y - box.top) / this.rowH))), r = this.row(i);
      if (!r) return;
      const to = byte && Number(byte.closest(".row")?.dataset.i) === i ? (() => { const a = BigInt(r.a) + BigInt(byte.dataset.k); return [a, a + 1n]; })() : this.piece(i);
      this.caret = i;
      this.at = r.a;
      this.held = d.from;
      this.ui.select({ set: [[to[0] < d.from[0] ? to[0] : d.from[0], to[1] > d.from[1] ? to[1] : d.from[1]]], live: true });
      this.redraw();
    };
    v.addEventListener("pointermove", (e) => {
      const d = this.drag;
      if (!d || !(e.buttons & 1)) { this.drag = null; return; }
      if (!d.on && Math.hypot(e.clientX - d.x, e.clientY - d.y) < 5) return;
      if (!d.on) { d.on = true; v.setPointerCapture(d.id); }
      d.last = e;
      over(e);
      const box = v.getBoundingClientRect(), past = e.clientY < box.top + 6 ? e.clientY - box.top - 6 : e.clientY > box.bottom - 6 ? e.clientY - box.bottom + 6 : 0;
      d.past = past;
      if (past && !d.rolling) {
        const roll = () => { if (this.drag !== d || !d.past) { d.rolling = false; return; } d.rolling = true; this.scroll(this.top + d.past / 24); over(d.last); requestAnimationFrame(roll); };
        roll();
      }
    });
    const end = () => { if (this.drag?.on) { this.dragged = true; setTimeout(() => { this.dragged = false; }, 0); this.ui.select({ done: true }); this.ui.pick({ row: this.row(this.caret), addr: this.at, fn: this.owner(this.caret), how: "drag" }); } this.drag = null; };
    v.addEventListener("pointerup", end);
    v.addEventListener("pointercancel", end);
    // With a finger, the listing moves under it.
    let touch = null;
    v.addEventListener("touchstart", (e) => { if (e.touches.length === 1) touch = { y: e.touches[0].clientY, top: this.top }; }, { passive: true });
    v.addEventListener("touchmove", (e) => { if (!touch) return; this.drag = null; e.preventDefault(); this.scroll(touch.top + (touch.y - e.touches[0].clientY) / this.rowH); }, { passive: false });
    v.addEventListener("touchend", () => { touch = null; });
  }

  // ---- drawing ----

  /** Draw every row again, but those `keep` says still look right. */
  redraw(keep = null) {
    for (const [i, e] of this.els) if (!keep || !keep(i, e)) { e.remove(); this.els.delete(i); }
    this.paint();
  }
  paint() {
    if (!this.ui.visible()) return;
    this.rowH = this.h;
    const n = this.fit, h = this.rowH;
    const from = Math.max(0, Math.floor(this.top) - 4), to = Math.min(this.total, Math.ceil(this.top + n) + 5);
    if (Math.abs(from - this.origin) > 40_000) {
      this.origin = from;
      this.els.clear();
      this.body.replaceChildren();
      this.marks.sel.to(null); this.marks.pc.to(null);
    }
    for (const [i, e] of this.els) if (i < from || i >= to) { e.remove(); this.els.delete(i); }
    let next = this.body.firstChild;
    for (let i = from; i < to; i++) {
      const old = this.els.get(i);
      if (old) { next = old.nextSibling; continue; }
      const e = this.draw(i);
      this.els.set(i, e);
      this.body.insertBefore(e, next);
    }
    this.body.style.transform = this.under.style.transform = `translateY(${(this.origin - this.top) * h}px)`;
    const y = (i) => (i >= 0 && Math.abs(i - this.origin) < 90_000 ? (i - this.origin) * h : null), pc = this.pcRow();
    this.marks.sel.to(this.caret === pc ? null : y(this.caret), h);
    this.marks.pc.to(pc >= 0 ? y(pc) : null, h);
    this.crumbs();
    this.strip.frame();
    this.pump();
  }
  /** Where the debugged program is, if that row is on screen. */
  pcRow() {
    const pc = this.ui.pc();
    if (!pc) return -1;
    for (const i of this.els.keys()) { const r = this.row(i); if (r?.w === "insn" && r.a === pc) return i; }
    return -1;
  }
  /** The section and the function around the caret; around the top of the view
      once the caret is out of sight. */
  crumbs() {
    const seen = this.caret >= this.top - 1 && this.caret < this.top + this.fit;
    const at = seen ? this.caret : Math.floor(this.top) + 1, sec = this.sections.findLast((s) => s.row <= at), f = this.row(at) ? this.owner(at) : null;
    const key = `${sec?.name}|${f}|${this.names[f]}`;
    if (key === this.crumb) return;
    this.crumb = key;
    const go = (text, a, pic) => { const b = el("button", "pg-crumb", icon(pic), el("span", "", clean(text))); b.type = "button"; b.addEventListener("click", () => this.ui.go(a)); return b; };
    this.where.replaceChildren(...(sec ? [go(sec.name, sec.addr, "sections")] : []), ...(f ? [el("i", "pg-sep", "›"), go(this.names[f] || f, f, "function")] : []));
  }

  /** One row, by what it holds. */
  draw(i) {
    const r = this.row(i), e = el("div", "row");
    e.dataset.i = i;
    e.style.top = `${(i - this.origin) * this.rowH}px`;
    e.setAttribute("role", "option");
    if (!r) { e.dataset.wait = ""; e.append(el("i", "pg-wait")); return e; }
    e.dataset.w = r.w;
    const o = this.ui.opts(), [from, to] = span(r);
    e.append(...(this[`_${r.w}`] || this._other).call(this, r, i, o));
    if (r.col) { e.style.background = `color-mix(in srgb, ${r.col} ${r.w === "fn" ? 40 : 28}%, transparent)`; }
    if (i === this.caret) { e.classList.add("sel"); e.setAttribute("aria-selected", "true"); }
    if (this.ui.high.size && this.ui.high.touches(from, to)) e.classList.add("high");
    if (this.ui.picked.size && r.w !== "bytes" && this.ui.picked.touches(from, to)) { e.classList.add("ranged"); e.setAttribute("aria-selected", "true"); }
    if (r.w === "insn" && r.a === this.ui.pc()) e.classList.add("pc");
    if (r.mark) { e.classList.add("marked"); e.append(el("span", "mark", icon("bookmark"), clean(r.mark))); }
    if (i === this.flash) { this.flash = -1; e.classList.add("pg-flash"); }
    const lit = this.ui.lit();
    if (lit) { const re = new RegExp(`\\b${lit.replace(/[^\w]/g, "")}\\b`); for (const s of e.querySelectorAll("span")) if (!s.childElementCount && re.test(s.textContent)) s.classList.add("lit-word"); }
    return e;
  }
  /** The columns every row starts with: the margin, the address, and those
      the analyst turned on. */
  lead(r, o, { blank = false, fold = null } = {}) {
    const g = el("span", "g" + (!blank && r.w === "insn" && this.ui.stops()?.has(r.a) ? " on" : ""));
    if (r.w === "insn") g.title = "Breakpoint (F2)";
    if (fold != null) { const b = el("span", "pg-fold", fold ? "▸" : "▾"); b.title = fold ? "Open" : "Fold away"; g.append(b); }
    const w = this.digits, out = [g, el("span", "a", blank ? " ".repeat(w + 1) : (o.prefix ? this.sectionOf(r.a) + ":" : "") + r.a.slice(2).padStart(w) + " ")];
    if (o.offset) out.push(el("span", "dim ob", (blank ? "" : this.offsetOf(r.a)).padStart(8) + " "));
    if (o.sp) out.push(el("span", "sp dim", blank || r.sp == null ? "      " : (r.sp < 0 ? "-" : " ") + Math.abs(r.sp).toString(16).padStart(4, "0") + " "));
    if (o.bytes) out.push(el("span", "ob dim", (blank ? "" : ((r.b || "").match(/../g) || []).slice(0, 8).join(" ")).padEnd(24) + " "));
    return out;
  }
  /** Digits an address takes in this program. */
  get digits() {
    const i = this.ui.info();
    if (this.wide?.of !== i) this.wide = { of: i, n: Math.max(8, ...(i?.regions || []).map((r) => (BigInt(r.addr) + BigInt(r.size)).toString(16).length)) };
    return this.wide.n;
  }
  regionOf(a) { const at = BigInt(a); return this.ui.info()?.regions.findLast((r) => BigInt(r.addr) <= at && at < BigInt(r.addr) + BigInt(r.size)); }
  sectionOf(a) { return clean(this.regionOf(a)?.name || "?"); }
  /** Where the file holds an address, or nothing where it doesn't. */
  offsetOf(a) {
    const s = this.offsets?.findLast((s) => s.from <= BigInt(a));
    return s && BigInt(a) < s.to ? (s.off + (BigInt(a) - s.from)).toString(16) : "";
  }
  /** The jumps that pass, leave or land on row `i`, one cell a lane. */
  lanes(i) {
    const cell = Array(LANES + 1).fill(null);
    for (const j of this.jumps.values()) {
      if (i < j.lo || i > j.hi) continue;
      const x = LANES - 1 - j.lane;
      if (i !== j.lo && i !== j.hi) { cell[x] = cell[x]?.[0] === "h" ? ["x", j] : ["v", j]; continue; }
      cell[x] = [i === j.lo && j.lo !== j.hi ? "top" : "end", j];
      for (let k = x + 1; k < LANES; k++) cell[k] = cell[k]?.[0] === "v" ? ["x", cell[k][1]] : cell[k] || ["h", j];
      if (cell[LANES]?.[0] !== "to") cell[LANES] = [i === j.to ? "to" : "h", j];
    }
    const lit = this.caret;
    return cell.map((c) => el("span", c ? `lane ${c[0]} ${c[1].kind}${c[1].from === lit || c[1].to === lit ? " lit" : ""}` : "lane"));
  }
  gap() { return Array.from({ length: LANES + 1 }, () => el("span", "lane")); }
  notes(r) { return [...(r.n ? [el("span", "note", "  ; " + clean(r.n))] : []), ...(r.r ? [el("span", "note rep", "  ; " + clean(r.r))] : [])]; }
  link(text, a, cls) { const s = el("span", `${cls} link`, clean(text)); s.dataset.go = a; return s; }
  /** Who refers here: how many, then the first few, each a place to go. */
  refs(r) {
    if (!r.refs) return [];
    const all = el("span", "pg-refs", icon("xref"), String(r.refs));
    all.title = "Everything that refers here";
    const out = [el("span", "pg-xrefs", all, ...r.from.slice(0, 4).map((x) => this.link(x.where || x.a, x.a, "pg-ref " + x.kind)), ...(r.refs > 4 ? [el("span", "dim", "…")] : []))];
    return out;
  }

  _sec(r, _i, o) {
    const size = Number(r.size);
    return [...this.lead(r, o), icon(r.code ? "code" : "data"), el("b", "pg-name", clean(r.name)), el("span", "pg-chip", r.perms), el("span", "dim", `  ${size.toLocaleString()} bytes   to ${hex(BigInt(r.a) + BigInt(r.size))}${r.len ? `   file ${r.off}` : "   nothing in the file"}`)];
  }
  _fn(r, _i, o) {
    const proto = clean(r.proto), at = proto.indexOf(r.name), name = el("b", "pg-name", clean(r.name));
    const sign = at < 0 ? [name] : [...this.paintC(proto.slice(0, at)), name, ...this.paintC(proto.slice(at + r.name.length))];
    return [...this.lead(r, o, { fold: r.folded }), icon(r.thunk ? "import" : "function"), el("span", "pg-proto", ...sign), ...(r.thunk ? [el("span", "pg-chip", "import stub")] : []), ...(r.tags || []).map((t) => el("span", "pg-chip tag", clean(t)))];
  }
  _fnx(r, _i, o) {
    const facts = [`${r.size.toLocaleString()} bytes`, count(r.insns, "instruction"), count(r.blocks, "block"), ...(r.noreturn ? ["never returns"] : [])];
    return [...this.lead(r, o, { blank: true }), el("span", "dim pg-facts", facts.join(" · ")), ...this.refs(r)];
  }
  _label(r, i, o) { return [...this.lead(r, o, { blank: true }), ...this.lanes(i), " ", el("span", r.named ? "label pg-named" : "label", clean(r.name) + ":"), ...this.refs(r)]; }
  _note(r, i, o) { return [...this.lead(r, o, { blank: true }), ...this.lanes(i), " ", el("span", "note" + (r.kind === "plate" ? " pg-plate" : ""), "; " + clean(r.text))]; }
  _insn(r, i, o) { return [...this.lead(r, o), ...this.lanes(i), " ", ...this.ui.spans(this.ui.pieces(r, true))]; }
  _folded(r, i, o) { return [...this.lead(r, o, { fold: true }), ...this.gap(), " ", el("span", "pg-fold note", `${Number(r.size).toLocaleString()} bytes of ${clean(this.names[r.fn] || r.fn)}, folded`)]; }
  type(t) { return el("span", "kw pg-type", clean(t).padEnd(15) + " "); }
  value(r) {
    if (r.to) return this.link(r.v, r.to, r.v.startsWith('"') ? "str" : "label");
    return el("span", /^["'L]/.test(r.v) ? "str" : "num", clean(r.v));
  }
  _data(r, i, o) {
    const open = r.parts ? { fold: !r.open } : {};
    return [...this.lead(r, o, open), ...this.gap(), " ", this.type(r.ty), r.open ? el("span", "dim", count(r.parts, "part")) : this.value(r), ...this.notes(r)];
  }
  _field(r, i, o) { return [...this.lead(r, o), ...this.gap(), "   ", el("span", "var", clean(r.name).padEnd(14) + " "), this.type(r.ty), this.value(r), ...this.notes(r)]; }
  _str(r, i, o) { return [...this.lead(r, o), ...this.gap(), " ", this.type(r.ty), el("span", "str", clean(r.v)), ...this.notes(r)]; }
  _ptr(r, i, o) { return [...this.lead(r, o), ...this.gap(), " ", this.type(r.ty), el("span", "dim", "→ "), this.value(r), ...this.notes(r)]; }
  _bytes(r, i, o) {
    const b = r.b.match(/../g) || [], a = BigInt(r.a), skip = Number(a % 16n), at = this.at ? BigInt(this.at) : -1n;
    const cell = (x, k, text) => {
      const s = el("span", shade(x) + (a + BigInt(k) === at ? " picked" : "") + (this.ui.picked.has(a + BigInt(k)) ? " ranged" : ""), text);
      s.dataset.k = k;
      return s;
    };
    const cells = b.flatMap((x, k) => [cell(x, k, x), (k + skip) % 16 === 7 ? "  " : " "]);
    const before = " ".repeat(skip * 3 + (skip > 7 ? 1 : 0)), last = skip + b.length, rest = " ".repeat((16 - last) * 3 + (last <= 7 ? 1 : 0));
    const text = b.map((x, k) => { const c = parseInt(x, 16); return cell(x, k, c >= 32 && c < 127 ? String.fromCharCode(c) : "."); });
    return [...this.lead(r, { ...o, bytes: false }), ...(o.bytes ? [el("span", "ob", " ".repeat(25))] : []), ...this.gap(), " ", before, ...cells, rest, " ", " ".repeat(skip), ...text, ...this.notes(r)];
  }
  _align(r, i, o) { return [...this.lead(r, o), ...this.gap(), " ", el("span", "dim", `align           ${count(Number(r.size), "byte")}`)]; }
  _fill(r, i, o) { return [...this.lead(r, o), ...this.gap(), " ", el("span", "dim", `${r.v} × ${Number(r.size).toLocaleString().padEnd(10)} to ${r.end}`), ...this.notes(r)]; }
  _bss(r, i, o) { return [...this.lead(r, o), ...this.gap(), " ", el("span", "dim", `${count(Number(r.size), "byte")} not in the file, zero once loaded, to ${r.end}`), ...this.notes(r)]; }
  _hidden(r, i, o) { const s = el("span", "pg-fold note", `hidden, to ${r.end}`); s.title = "Show it again"; return [...this.lead(r, o, { fold: true }), ...this.gap(), " ", s]; }
  _other(r, i, o) { return [...this.lead(r, o), el("span", "dim", clean(r.w))]; }
  /** A piece of a prototype, coloured as the pseudo-C is. */
  paintC(t) { return this.ui.spans(this.ui.paintC({ i: 0, t }, {}).filter(([x]) => x)); }

  /** Whether any of these ranges is on screen. */
  shows(ranges) {
    for (let i = Math.ceil(this.top); i < this.top + this.fit; i++) { const r = this.row(i); if (r && !HEADS.has(r.w) && ranges.touches(...span(r))) return true; }
    return false;
  }

  // ---- the selection ----

  /** What is selected, and what can be done with it, at the foot. */
  selection() {
    const { picked } = this.ui, n = picked.size;
    this.bar.hidden = !n;
    if (n) {
      this.count.replaceChildren(el("b", "", n === 1 ? "1 range" : `${n.toLocaleString()} ranges`), ` ${count(Number(picked.bytes), "byte")}`);
    }
    this.redraw();
    clearTimeout(this.marking);
    this.marking = setTimeout(() => this.strip.remark(), 120);
  }
}

/** The whole program down the side: what each part holds, where the marks
    are, and what shows now. Press and drag on it to go anywhere. */
class Strip {
  constructor(view) {
    this.v = view;
    this.c = el("canvas", "pg-map");
    this.tip = el("output", "pg-tip");
    this.tip.hidden = true;
    this.box = el("div", "pg-strip", this.c, this.tip);
    this.box.setAttribute("role", "scrollbar");
    this.box.setAttribute("aria-label", "Whole program");
    this.box.setAttribute("aria-orientation", "vertical");
    this.reset();
    const at = (e) => Math.max(0, Math.min(1, (e.clientY - this.c.getBoundingClientRect().top) / this.c.clientHeight));
    const to = (e) => { const f = at(e); view.scroll(f * view.total - view.fit / 2); };
    this.box.addEventListener("pointerdown", (e) => { if (e.button) return; e.preventDefault(); this.box.setPointerCapture(e.pointerId); this.held = true; to(e); });
    this.box.addEventListener("pointermove", (e) => { if (this.held) to(e); this.say(e, at(e)); });
    this.box.addEventListener("pointerup", () => { this.held = false; });
    this.box.addEventListener("pointerleave", () => { this.tip.hidden = true; this.over = -1; });
    this.box.addEventListener("wheel", (e) => { e.preventDefault(); view.scroll(view.top + (e.deltaY / view.rowH) * 4); }, { passive: false });
  }
  reset() { this.cells = ""; this.lines = { sel: [], high: [], book: [], hit: [], stop: [] }; this.over = -1; this.seen = ""; this.draw(); }
  /** What each part of the program holds, one letter a pixel or two. */
  async load() {
    const v = this.v, bins = Math.max(64, Math.min(2000, Math.floor(this.c.clientHeight / 2)));
    if (!v.total || !v.ui.visible() || !this.c.clientHeight) return;
    const key = `${v.epoch}:${bins}`;
    if (key === this.seen) return this.draw();
    const r = await v.ui.ask({ do: "overview", bins }, true).catch(() => null);
    if (!r) return;
    this.seen = key;
    this.cells = r.cells;
    this.lines.book = r.bookmarks.map((x) => [x, x]);
    v.sections = r.sections;
    v.offsets = r.sections.filter((s) => s.len).map((s) => ({ from: BigInt(s.addr), to: BigInt(s.addr) + BigInt(s.len), off: BigInt(s.off) }));
    v.crumb = "";
    v.crumbs();
    this.draw();
  }
  /** Where the selection, the highlight, the results and breakpoints are. */
  async remark() {
    const v = this.v, m = v.ui.markers();
    if (!v.total || !v.ui.visible()) return;
    const thin = (list) => { const s = Math.ceil(list.length / 3000); return s > 1 ? list.filter((_, k) => k % s === 0) : list; };
    const sel = thin(v.ui.picked.list), high = thin(v.ui.high.list), hit = thin(m.hit), stop = thin(m.stop);
    const addrs = [...sel, ...high].flatMap(([a, b]) => [hex(a), hex(b - 1n)]).concat(hit, stop);
    const r = addrs.length ? await v.ui.ask({ do: "rows-of", addrs }, true).catch(() => null) : { rows: [] };
    if (!r) return;
    let k = 0;
    const pairs = (n) => Array.from({ length: n }, () => [r.rows[k++], r.rows[k++]]).filter(([a, b]) => a != null && b != null);
    const some = (n) => Array.from({ length: n }, () => r.rows[k++]).filter((x) => x != null).map((x) => [x, x]);
    this.lines = { book: this.lines.book, sel: pairs(sel.length), high: pairs(high.length), hit: some(hit.length), stop: some(stop.length) };
    this.draw();
  }
  frame() {
    const v = this.v, max = Math.max(1, v.total - v.fit + 1), now = `${Math.round(v.top)}/${max}`;
    if (now === this.was) return;
    this.was = now;
    this.box.setAttribute("aria-valuemin", "0");
    this.box.setAttribute("aria-valuemax", String(max));
    this.box.setAttribute("aria-valuenow", String(Math.round(v.top)));
    this.draw();
  }
  draw() {
    const { c, v } = this, w = c.clientWidth, h = c.clientHeight, dpr = devicePixelRatio || 1;
    if (!w || !h) return;
    c.width = Math.round(w * dpr); c.height = Math.round(h * dpr);
    const css = getComputedStyle(c), color = (n) => css.getPropertyValue("--" + n).trim(), k = c.getContext("2d");
    k.scale(dpr, dpr);
    k.clearRect(0, 0, w, h);
    if (!v.total || !this.cells) return;
    const n = this.cells.length, step = h / n, mid = Math.round(w * 0.52);
    for (let i = 0; i < n;) {
      let j = i;
      while (j < n && this.cells[j] === this.cells[i]) j++;
      const p = this.cells[i];
      k.globalAlpha = p === "z" ? 0.45 : p === "u" ? 0.5 : 0.85;
      k.fillStyle = color(PARTS[p]?.[0] || "line");
      k.fillRect(3, i * step, mid - 4, (j - i) * step + 0.3);
      i = j;
    }
    k.globalAlpha = 1;
    const y = (row) => (row / v.total) * h;
    k.fillStyle = color("bg");
    for (const s of v.sections.slice(1)) k.fillRect(3, Math.round(y(s.row)) - 0.5, mid - 4, 1);
    for (const [name, tone, x, wide, tall] of [["high", "caution", mid + 1, w - mid - 3, 2], ["sel", "selected", mid + 1, w - mid - 3, 2], ["hit", "accent", mid + 1, w - mid - 3, 2], ["book", "second", mid + 1, w - mid - 3, 3], ["stop", "alert", mid + 1, w - mid - 3, 3]]) {
      k.fillStyle = color(tone) || color("accent");
      for (const [a, b] of this.lines[name]) k.fillRect(x, y(a), wide, Math.max(tall, y(b + 1) - y(a)));
    }
    // What shows now, never thinner than can be seen.
    const seen = Math.max(8, (v.fit / v.total) * h), from = Math.min(h - seen, (v.top / Math.max(1, v.total - v.fit + 1)) * (h - seen));
    k.fillStyle = color("text");
    k.globalAlpha = 0.16; k.fillRect(1, from, w - 2, seen);
    k.globalAlpha = 0.9; k.strokeStyle = color("text"); k.lineWidth = 1; k.strokeRect(1.5, Math.round(from) + 0.5, w - 3, Math.round(seen) - 1);
    if (v.caret >= 0) { k.globalAlpha = 1; k.fillStyle = color("accent"); const at = y(v.caret); k.beginPath(); k.moveTo(w, at - 4); k.lineTo(w, at + 4); k.lineTo(w - 5, at); k.fill(); }
    k.globalAlpha = 1;
  }
  /** What is where the pointer is. */
  async say(e, f) {
    const v = this.v, row = Math.min(v.total - 1, Math.floor(f * v.total));
    if (row < 0 || !v.total) return;
    this.tip.style.top = `${Math.max(0, Math.min(this.c.clientHeight - 24, f * this.c.clientHeight - 12))}px`;
    this.over = row;
    if (this.asking) return;
    this.asking = true;
    try {
      while (this.over >= 0) {
        const want = this.over, r = v.row(want) ? { rows: [v.row(want)], fns: v.names } : await v.ui.ask({ do: "rows", from: want, count: 1 }, true);
        const x = r.rows[0], sec = v.sections.findLast((s) => s.row <= want), kind = PARTS[this.cells[Math.min(this.cells.length - 1, Math.floor((want / v.total) * this.cells.length))]]?.[1];
        if (this.over < 0) break;
        this.tip.textContent = clean([x?.a, sec?.name, x?.fn ? r.fns[x.fn] : x?.w === "fn" ? x.name : kind].filter(Boolean).join("   "));
        this.tip.hidden = false;
        if (this.over === want) break;
      }
    } catch { /* the file closed */ } finally { this.asking = false; }
  }
}
