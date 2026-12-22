// The debugger's windows and commands, as x64dbg has them: Breakpoints,
// Memory map, Dumps 2 to 5, All registers, Threads, Modules, Handles, Watch,
// Locals, Signals and a Log with a command line; and the commands for
// breakpoints of every kind, tracing, memory, events and snapshots.
//
// app.js merges what debugWindows() returns into its command table; the
// catalog (design/features/commands.json) gives each its menu, icon and keys.
// Text from the program is always set as text, never as markup.

import { icon, menu, toast } from "./liquid.js";
import { dialog } from "./work.js";

const $ = (id) => document.getElementById(id);
const hx = (n) => "0x" + BigInt.asUintN(64, BigInt(n)).toString(16);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** The panels added: id, title, icon, and the panel to open beside. */
const PANELS = [
  ["bps", "Breakpoints", "breakpoint", "debugger"],
  ["memmap", "Memory map", "map", "memory"],
  ["dump2", "Dump 2", "memory", "memory"], ["dump3", "Dump 3", "memory", "memory"], ["dump4", "Dump 4", "memory", "memory"], ["dump5", "Dump 5", "memory", "memory"],
  ["cpu", "All registers", "registers", "registers"],
  ["handles", "Handles", "handle", "debugger"],
  ["watch", "Watch", "watch", "callstack"],
  ["locals", "Locals", "data", "callstack"],
  ["signals", "Signals", "exception", "debugger"],
  ["log", "Log", "terminal", "output"],
];

/** How a dump can show memory. */
const FORMATS = [["bytes", "Bytes and text"], ["words", "Words (2 bytes)"], ["dwords", "Dwords (4 bytes)"], ["qwords", "Qwords (8 bytes)"], ["addresses", "Addresses, with symbols"], ["floats", "Floats"], ["doubles", "Doubles"], ["code", "Disassembly"]];

export function debugWindows(ui) {
  return new DebugWindows(ui).commands();
}

class DebugWindows {
  /** `ui`: ask, dbg, dock, PANES, el, clean, jump, prompt, listing, graph,
      go(addr), view(name), sel(), fn() and info(), from app.js. */
  constructor(ui) {
    Object.assign(this, { ui, dbg: ui.dbg, watches: [], lines: [], history: [], back: 0, covered: new Set(), cover: false, coverAt: -1, events: { entry: true, library: false, thread: false }, dumps: {}, animating: false, slide: 0n, was: null, dumpSel: null, copied: "" });
    const link = document.createElement("link");
    link.rel = "stylesheet";
    link.href = "debugwin.css";
    document.head.append(link);
    for (const [id, title, pic, home] of PANELS) {
      const box = ui.el("div", "pane dw");
      box.id = "pane-" + id;
      ui.dock.add(id, { title, pic, el: box, home });
      ui.PANES.push([id, title, pic, () => this.show(id)]);
    }
    // The richer Threads and Modules windows replace the plain lists.
    for (const p of ui.PANES) {
      if (p[0] === "threads") p[3] = () => this.threads();
      if (p[0] === "modules") p[3] = () => this.modules();
    }
    for (const id of ["dump2", "dump3", "dump4", "dump5"]) this.dumps[id] = { at: null, fmt: id === "dump5" ? "code" : id === "dump4" ? "addresses" : "bytes" };
    this.dbg.listeners.push((s) => this.changed(s));
    this.dbg.options = () => ({ env: $("start-env")?.value || "", entry: this.events.entry });
    this.dbg.regMenu = (r, at) => this.registerMenu(r.name, r.value, at);
    // What ran is tinted in the listing, and in the graph.
    const render = ui.listing.render;
    ui.listing.render = (r, i) => { const e = render(r, i); if (this.cover && r.a && this.covered.has(r.a)) e.classList.add("covered"); return e; };
    this.startFields();
    window.repxDebugWindows = this; // for tools/gui_check.mjs
  }

  get live() { return this.dbg.s?.mode === "live"; }
  get on() { return !!this.dbg.s; }
  stopped() { return this.dbg.s?.status === "stopped"; }

  /** A request to the session; errors show, then reject. */
  ask(r, quietly) { return this.ui.ask({ do: "debug", ...r }, quietly); }
  /** A request whose reply is a state, shown as one. */
  act(act, more = {}) { return this.dbg.act(act, more); }

  // ---- starting ----

  /** Environment and where to stop, under the start form. */
  startFields() {
    const { el } = this.ui, form = $("start"), go = $("start-go");
    if (!form || !go || $("start-env")) return;
    const env = el("input", "rx-field");
    env.id = "start-env";
    env.placeholder = "NAME=value NAME2=value";
    env.setAttribute("autocomplete", "off");
    env.spellcheck = false;
    const label = el("label", "dw-env", "Environment variables, added to repX's own");
    label.htmlFor = "start-env";
    const entry = el("input");
    entry.type = "checkbox";
    entry.id = "start-entry";
    entry.checked = true;
    entry.addEventListener("change", () => { this.events.entry = entry.checked; });
    const stop = el("label", "dw-check", entry, " Stop at the program's entry point, not where the system first stops it");
    const box = el("div", "dw-launch", label, env, stop);
    box.id = "start-launch";
    go.before(box);
    const shown = () => { box.hidden = this.dbg.how() !== "launch"; };
    for (const r of form.querySelectorAll("[name=how]")) r.addEventListener("change", shown);
    shown();
  }

  /** The process picker: everything this user can see, the open program's first. */
  async attach() {
    const { el, clean } = this.ui;
    const r = await this.ask({ act: "processes" });
    const filter = el("input", "rx-field");
    filter.placeholder = "Filter by name, path or id";
    filter.setAttribute("aria-label", "Filter processes");
    const list = el("div", "dw-procs");
    let pick = null;
    const paint = () => {
      const q = filter.value.trim().toLowerCase();
      const rows = r.rows.filter((p) => !q || p.name.toLowerCase().includes(q) || p.path.toLowerCase().includes(q) || String(p.pid) === q).slice(0, 300);
      list.replaceChildren(...rows.map((p) => {
        const b = el("button", "dw-proc" + (p.same ? " same" : "") + (p.mine ? "" : " dim"), el("span", "mono", String(p.pid)), el("b", "", clean(p.name || "?")), el("span", "dim", clean(p.path)));
        b.type = "button";
        b.dataset.pid = p.pid;
        b.addEventListener("click", () => { pick = p.pid; for (const x of list.children) x.classList.toggle("on", x === b); });
        b.addEventListener("dblclick", () => { pick = p.pid; d.querySelector(".actions .primary").click(); });
        return b;
      }));
      if (!rows.length) list.append(el("p", "dim", "No process matches."));
    };
    filter.addEventListener("input", paint);
    const d = dialog("Attach to a process", [el("p", "dim", "The open program's copies come first. macOS allows attaching only to programs signed to allow it; Linux may allow only your own children (see ptrace_scope)."), filter, list], [["Cancel"], ["Attach", async () => {
      if (!pick) throw new Error("Pick a process");
      this.ui.view("debug");
      await this.act("attach", { pid: pick });
      if (!this.on) throw new Error($("start-error")?.textContent || "could not attach");
    }, true]]);
    d.classList.add("dw-attach");
    paint();
    filter.focus();
  }

  // ---- breakpoints ----

  /** Records shown in the Breakpoints window: the session's, else those made
      before starting, with F2's plain ones. */
  rows() {
    if (this.on) return this.dbg.s.points || [];
    const extra = [...this.dbg.stops].filter((a) => !this.dbg.pending.some((p) => p.addr === a)).map((a) => ({ kind: "software", addr: a, size: 0, enabled: true, condition: "", log: "", command: "", hits: 0, after: 0, once: false, name: "" }));
    return [...this.dbg.pending, ...extra];
  }

  /** Add a breakpoint: to the session, or kept for when it starts. */
  async point(rec) {
    if (this.on) { await this.act("point", rec); return; }
    const p = { kind: "software", size: 0, enabled: true, condition: "", log: "", command: "", hits: 0, after: 0, once: false, name: "", ...rec };
    const same = this.dbg.pending.find((x) => x.addr === p.addr && x.kind === p.kind && p.kind !== "library");
    if (same) Object.assign(same, rec); else this.dbg.pending.push(p);
    if (p.kind === "software" || p.kind === "hardware") this.dbg.stops.add(p.addr);
    this.dbg.breakpoints();
    this.ui.listing.paint();
    this.show("bps");
  }

  /** Change fields of breakpoint `i` in the window's list. */
  async edit(i, fields) {
    if (this.on) { await this.act("point-edit", { index: i, ...fields }); return; }
    const rows = this.rows(), r = rows[i];
    if (!r) return;
    if (!this.dbg.pending.includes(r)) this.dbg.pending.push(r);
    Object.assign(r, fields);
    this.show("bps");
  }

  async remove(i) {
    if (this.on) { await this.act("point-remove", { index: i }); return; }
    const r = this.rows()[i];
    if (!r) return;
    this.dbg.pending = this.dbg.pending.filter((p) => p !== r);
    if (!this.dbg.pending.some((p) => p.addr === r.addr)) this.dbg.stops.delete(r.addr);
    this.dbg.breakpoints();
    this.ui.listing.paint();
    this.show("bps");
  }

  async enableAll(on) {
    if (this.on) { await this.act("points-enable", { on }); return; }
    this.rows().forEach((r, i) => this.edit(i, { enabled: on }));
  }

  /** The breakpoint at the selected code address, made if missing. */
  async here(kind = "software") {
    const a = this.ui.sel();
    if (!a) throw new Error("Pick an instruction first");
    let i = this.rows().findIndex((r) => r.addr === a && (r.kind === "software" || r.kind === "hardware"));
    if (i < 0) { await this.point({ kind, addr: a }); i = this.rows().findIndex((r) => r.addr === a && (r.kind === "software" || r.kind === "hardware")); }
    return i;
  }

  /** Edit a breakpoint: its condition, log text, command, first hit, one-shot. */
  async editor(i, focus = "condition") {
    const { el } = this.ui, r = this.rows()[i];
    if (!r) return;
    const field = (k, label, hint) => { const f = el("input", "rx-field"); f.value = r[k] ?? ""; f.placeholder = hint; f.dataset.k = k; f.spellcheck = false; return el("label", "", label, f); };
    const once = el("input");
    once.type = "checkbox";
    once.checked = !!r.once;
    const fields = [field("condition", "Pause when (empty: always)", "rax == 5 && byte [rsp+8] != 0"), field("log", "Log text on every hit, with {expressions}", "rdi={rdi} count={d:$hits}"), field("command", "Commands when it pauses, separated by ;", "rax = 0; run"), field("after", "Pause from hit number", "1")];
    const where = r.kind === "library" ? `when ${r.name} loads` : `${r.kind} at ${r.addr}${r.name ? " · " + r.name : ""}`;
    const d = dialog(`Breakpoint ${where}`, [...fields, el("label", "dw-check", once, " One-shot: remove it once it has paused")], [["Cancel"], ["Save", async () => {
      const out = { once: once.checked };
      for (const f of d.querySelectorAll("input[data-k]")) out[f.dataset.k] = f.dataset.k === "after" ? (f.value.trim() || "0") : f.value;
      await this.edit(i, out);
    }, true]]);
    d.classList.add("dw-editor");
    d.querySelector(`input[data-k=${focus}]`)?.focus();
  }

  breakpoints() {
    const { el, clean } = this.ui, box = $("pane-bps"), rows = this.rows(), hit = this.dbg.s?.hit;
    const head = el("div", "dw-bar",
      el("h2", "rx-label", icon("breakpoint"), `Breakpoints · ${rows.length}`),
      this.button("Add", "plus", (e) => this.addMenu(e)),
      this.button("Enable all", "check", () => this.enableAll(true)),
      this.button("Disable all", "minus", () => this.enableAll(false)),
      this.button("Remove all", "close", () => (this.on ? this.act("points-clear") : (this.dbg.pending = [], this.dbg.stops.clear(), this.dbg.breakpoints(), this.ui.listing.paint(), this.show("bps")))));
    if (!rows.length) return box.replaceChildren(head, el("p", "dim pad", "None. F2 sets one at an instruction; Add makes hardware, memory and library breakpoints."));
    const text = (i, k, r, hint) => {
      const f = el("input", "rx-field dw-cell");
      f.value = r[k] ?? "";
      f.placeholder = hint;
      f.spellcheck = false;
      f.setAttribute("aria-label", `${k} of breakpoint ${i}`);
      f.dataset.k = k;
      f.addEventListener("change", () => this.edit(i, { [k]: k === "after" ? f.value.trim() || "0" : f.value }).catch(() => {}));
      return el("td", "", f);
    };
    const check = (i, k, r) => { const c = el("input"); c.type = "checkbox"; c.checked = !!r[k]; c.dataset.k = k; c.setAttribute("aria-label", `${k} ${i}`); c.addEventListener("change", () => this.edit(i, { [k]: c.checked }).catch(() => {})); return el("td", "", c); };
    const table = el("table", "info-table dw-table dw-bps",
      el("thead", "", el("tr", "", ...["On", "Kind", "Where", "Pause when", "Log", "Command", "Hits", "From hit", "Once", ""].map((t) => el("th", "", t)))),
      el("tbody", "", ...rows.map((r, i) => {
        const where = r.kind === "library" ? el("span", "", clean(r.name)) : r.kind === "software" || r.kind === "hardware" ? this.ui.jump(r.addr, r.addr + (r.name ? " " + r.name : "")) : el("span", "mono", `${r.addr} · ${r.size} byte${r.size === 1 ? "" : "s"}`);
        const more = el("button", "more", icon("more"));
        more.setAttribute("aria-label", "Breakpoint actions");
        more.addEventListener("click", (e) => this.pointMenu(i, r, e));
        const tr = el("tr", (r.enabled ? "" : "off") + (i === hit ? " hit" : ""), check(i, "enabled", r), el("td", "dim", r.kind), el("td", "", where), text(i, "condition", r, "always"), text(i, "log", r, ""), text(i, "command", r, ""), el("td", "mono", String(r.hits)), text(i, "after", r, "1"), check(i, "once", r), el("td", "", more));
        tr.addEventListener("contextmenu", (e) => { e.preventDefault(); this.pointMenu(i, r, e); });
        return tr;
      })));
    box.replaceChildren(head, el("div", "dw-scroll", table));
  }

  pointMenu(i, r, e) {
    const code = r.kind === "software" || r.kind === "hardware";
    menu({ x: e.clientX, y: e.clientY }, [
      { icon: "go", name: "Go to it", off: !code, act: () => this.ui.go(r.addr) },
      { icon: "memory", name: "Follow in dump", off: code || r.kind === "library", act: () => this.followDump(r.addr) },
      { icon: "rename", name: "Edit…", act: () => this.editor(i) },
      { icon: r.enabled ? "minus" : "check", name: r.enabled ? "Disable" : "Enable", act: () => this.edit(i, { enabled: !r.enabled }) },
      { icon: "clock", name: "Reset the hit count", act: () => this.edit(i, { hits: 0 }) },
      null,
      { icon: "close", name: "Remove", act: () => this.remove(i) },
    ], "Breakpoint");
  }

  addMenu(e) {
    const r = e.currentTarget?.getBoundingClientRect?.() || { x: e.clientX, y: e.clientY };
    menu(r.width ? { x: r.left, y: r.bottom } : r, [
      { icon: "breakpoint", name: "Here, in the listing", off: !this.ui.sel(), act: () => this.here() },
      { icon: "breakpoint.bolt", name: "Hardware, here", off: !this.ui.sel(), act: () => this.here("hardware") },
      { icon: "watch", name: "Memory written…", act: () => this.dataPoint("write") },
      { icon: "watch", name: "Memory read…", act: () => this.dataPoint("read") },
      { icon: "watch", name: "Memory read or written…", act: () => this.dataPoint("access") },
      { icon: "library", name: "When a library loads…", act: () => this.libraryPoint() },
      { icon: "import", name: "On a library function…", act: () => this.importPoint() },
    ], "Add a breakpoint");
  }

  /** A data breakpoint: an address or expression, and how many bytes. */
  dataPoint(kind, at = this.dumpSel?.addr) {
    const word = { write: "written", read: "read", access: "read or written" }[kind];
    // Prompts return at once; the work happens when it is answered.
    this.ui.prompt(`Stop when memory is ${word}: an address or expression, then a size (1 to 32 bytes; ranges use the CPU's watch registers, about 4)`, at ? `${at}, 8` : "", async (v) => {
      const [e, size = "8"] = v.split(",").map((x) => x.trim());
      if (!e) throw new Error("Give an address");
      await this.point(this.on ? { kind, expr: e, size } : { kind, addr: e, expr: e, size: Number(size) || 1 });
    });
  }

  libraryPoint() {
    this.ui.prompt("Stop when a library whose path contains this loads", "", async (v) => {
      if (!v.trim()) throw new Error("Name the library");
      await this.point({ kind: "library", name: v.trim(), addr: "0x0" });
    });
  }

  importPoint() {
    const row = this.ui.listing.rows[this.ui.listing.sel];
    const guess = row?.f === "call" && row.c ? row.c.replace(/^_+/, "") : "";
    this.ui.prompt("Stop in a library function, by name (in the library when its symbols are loaded, else at this program's stub for it)", guess, async (v) => {
      if (!v.trim()) throw new Error("Name the function");
      if (!this.on) throw new Error("Start debugging first: the name is looked up in the process");
      await this.ask({ act: "point-import", name: v.trim() });
      await this.act("state");
    });
  }

  // ---- what changed ----

  changed(s) {
    if (!s) { this.was = null; this.stopAnimating(); this.refresh(); return; }
    if (!this.was) {
      // A new session: tell it the events chosen before it started.
      this.slide = 0n;
      if (this.events.library || this.events.thread) queueMicrotask(() => this.act("events", { library: this.events.library, thread: this.events.thread }).catch(() => {}));
      this.ask({ act: "eval", expr: "$slide" }, true).then((r) => { this.slide = BigInt(r.value); }).catch(() => {});
    }
    this.was = s;
    if (s.events) Object.assign(this.events, s.events);
    if (s.log?.length) this.log(s.log);
    if (this.cover && s.covered !== this.coverAt && s.status !== "running") this.coverage();
    if (s.status !== "running") this.refresh();
  }

  /** Bring every open window up to date. */
  refresh() {
    for (const [id] of PANELS) if (this.ui.dock.visible(id) && id !== "log") this.show(id);
    for (const id of ["threads", "modules"]) if (this.ui.dock.visible(id)) this.show(id);
  }

  show(id) {
    const f = { bps: () => this.breakpoints(), memmap: () => this.memmap(), cpu: () => this.cpu(), handles: () => this.handles(), watch: () => this.watch(), locals: () => this.locals(), signals: () => this.signals(), log: () => this.paintLog(), threads: () => this.threads(), modules: () => this.modules() }[id] || (this.dumps[id] ? () => this.dump(id) : null);
    return f ? Promise.resolve(f()).catch(() => {}) : null;
  }

  /** A message for a window that needs a session. */
  idle(box, pic, title, what) {
    const { el } = this.ui;
    box.replaceChildren(el("h2", "rx-label dw-title", icon(pic), title), el("p", "dim pad", what));
  }

  button(label, pic, act) {
    const b = this.ui.el("button", "rx-key dw-small", icon(pic), label);
    b.type = "button";
    b.addEventListener("click", (e) => Promise.resolve(act(e)).catch((x) => toast(x.message, { icon: "warn", kind: "bad" })));
    return b;
  }

  // ---- memory ----

  async memmap() {
    const box = $("pane-memmap"), { el, clean } = this.ui;
    if (!this.on) return this.idle(box, "map", "Memory map", "Start debugging to see what the process has mapped.");
    if (!this.stopped()) return;
    const r = await this.ask({ act: "memmap" }, true);
    const table = el("table", "info-table dw-table dw-map",
      el("thead", "", el("tr", "", ...["Address", "Size", "Rights", "What", "Module or section"].map((t) => el("th", "", t)))),
      el("tbody", "", ...r.rows.map((m) => {
        const tr = el("tr", m.perms.includes("x") ? "code" : m.perms.includes("w") ? "data" : "", el("td", "mono", m.addr), el("td", "mono", size(m.size)), el("td", "mono", m.perms), el("td", "", clean(m.name)), el("td", "dim", clean(m.file || m.module || "")));
        tr.dataset.addr = m.addr;
        tr.dataset.size = m.size;
        tr.addEventListener("dblclick", () => this.followDump(m.addr));
        tr.addEventListener("contextmenu", (e) => { e.preventDefault(); this.regionMenu(m, e); });
        tr.addEventListener("click", () => { for (const x of tr.parentElement.children) x.classList.toggle("on", x === tr); this.region = m; });
        return tr;
      })));
    box.replaceChildren(el("div", "dw-bar", el("h2", "rx-label", icon("map"), `Memory map · ${r.rows.length} regions`), this.button("Allocate", "plus", () => this.allocate()), this.button("Search", "search", () => this.search(false))), el("div", "dw-scroll", table));
  }

  regionMenu(m, e) {
    menu({ x: e.clientX, y: e.clientY }, [
      { icon: "memory", name: "Follow in dump", act: () => this.followDump(m.addr) },
      { icon: "read", name: "Follow in disassembly", act: () => this.followCode(m.addr) },
      { icon: "save", name: "Save to a file", act: () => this.saveRange(m.addr, m.size) },
      { icon: "search", name: "Search here…", act: () => this.search(false, m) },
      { icon: "patch", name: "Fill…", act: () => this.fill(m.addr) },
      { icon: "close", name: "Free", off: !this.live, act: () => this.free(m.addr) },
      { icon: "copy", name: "Copy the address", act: () => this.copy(m.addr) },
    ], "Region");
  }

  /** Show memory in Dump 1, the Memory panel. */
  followDump(at) {
    this.ui.dock.show("memory");
    return this.dbg.dump(at);
  }

  /** Show code: in the listing if it is the program's, else in Dump 5 as disassembly. */
  async followCode(at) {
    const file = hx(BigInt(at) - this.slide);
    try { const w = await this.ui.ask({ do: "locate", q: file }, true); if (w.kind === "code") return this.ui.go(file); } catch { /* outside the file */ }
    this.dumps.dump5.fmt = "code";
    this.dumps.dump5.at = at;
    this.ui.dock.show("dump5");
    return this.dump("dump5");
  }

  followStack(at) {
    this.ui.dock.show("stack");
    return this.dbg.followStack(at);
  }

  async dump(id) {
    const box = $("pane-" + id), { el, clean } = this.ui, d = this.dumps[id];
    const form = el("form", "dw-bar dw-dump-head");
    const at = el("input", "rx-field mono");
    at.value = d.at || "";
    at.placeholder = "address or expression: rsp+8, [rbx], main";
    at.setAttribute("aria-label", `${id} address`);
    at.name = "at";
    const fmt = el("select", "rx-field");
    fmt.setAttribute("aria-label", `${id} format`);
    fmt.name = "fmt";
    for (const [v, t] of FORMATS) { const o = el("option", "", t); o.value = v; o.selected = v === d.fmt; fmt.append(o); }
    form.append(el("h2", "rx-label", icon("memory"), PANELS.find((p) => p[0] === id)[1]), at, fmt);
    form.addEventListener("submit", (e) => { e.preventDefault(); this.goDump(id, at.value); });
    fmt.addEventListener("change", () => { d.fmt = fmt.value; this.dump(id); });
    const body = el("div", "dw-dump vlist-like mono");
    box.replaceChildren(form, body);
    if (!this.on) return body.append(el("p", "dim pad", "Start debugging, then give an address or expression."));
    if (!d.at) { d.at = this.dbg.s?.stack?.[0]?.addr || null; at.value = d.at || ""; }
    if (!d.at || !this.stopped()) return;
    const row = (a, kids, len = 16) => { const r = el("div", "dw-row", el("span", "a", a.slice(2).padStart(12) + "  "), ...kids); r.dataset.addr = a; r.dataset.len = len; r.addEventListener("click", (e) => this.pickDump(id, r, e)); r.addEventListener("contextmenu", (e) => { e.preventDefault(); this.pickDump(id, r, e, true); this.dumpMenu(id, e); }); return r; };
    if (d.fmt === "code") {
      const r = await this.ask({ act: "disasm", addr: d.at, count: 48 }, true);
      body.replaceChildren(...r.rows.map((i) => row(i.a, [el("span", "dim", i.b.padEnd(16) + " "), el("span", "", clean(i.t)), i.note ? el("span", "label", "  ; " + clean(i.note)) : null, i.at && !i.at.includes("+") ? el("span", "call", "  <" + clean(i.at) + ">") : null], i.b.length / 2)));
      return;
    }
    if (d.fmt === "addresses") {
      const r = await this.ask({ act: "pointers", addr: d.at, count: 64 }, true);
      body.replaceChildren(...r.rows.map((p) => row(p.addr, p.value ? [el("span", "", p.value.slice(2).padStart(16) + "  "), el("span", p.note?.startsWith('"') ? "str" : "label", clean(p.note || ""))] : [el("span", "dim", "not mapped")], 8)));
      return;
    }
    const r = await this.ask({ act: "read", addr: d.at, len: 512 }, true);
    const bytes = r.bytes.match(/../g).map((x) => parseInt(x, 16)), base = BigInt(r.addr);
    const lines = [];
    for (let k = 0; k < bytes.length; k += 16) {
      const b = bytes.slice(k, k + 16), a = hx(base + BigInt(k)), dv = new DataView(new Uint8Array(b).buffer);
      const show = { bytes: () => [el("span", "", b.map((x, i) => x.toString(16).padStart(2, "0") + (i === 7 ? "  " : " ")).join("")), el("span", "str", " " + b.map((c) => (c >= 32 && c < 127 ? String.fromCharCode(c) : ".")).join(""))],
        words: () => [el("span", "", [0, 2, 4, 6, 8, 10, 12, 14].map((i) => dv.getUint16(i, true).toString(16).padStart(4, "0")).join(" "))],
        dwords: () => [el("span", "", [0, 4, 8, 12].map((i) => dv.getUint32(i, true).toString(16).padStart(8, "0")).join(" "))],
        qwords: () => [el("span", "", [0, 8].map((i) => dv.getBigUint64(i, true).toString(16).padStart(16, "0")).join(" "))],
        floats: () => [el("span", "num", [0, 4, 8, 12].map((i) => String(Number(dv.getFloat32(i, true).toPrecision(7))).padStart(14)).join(" "))],
        doubles: () => [el("span", "num", [0, 8].map((i) => String(dv.getFloat64(i, true)).padStart(24)).join(" "))] }[d.fmt];
      lines.push(row(a, show()));
    }
    body.replaceChildren(...lines);
    if (r.missing) body.append(el("p", "dim", `${r.missing} bytes here couldn't be read; they show as zero.`));
  }

  async goDump(id, text) {
    const v = await this.ask({ act: "eval", expr: text.trim() });
    this.dumps[id].at = v.value;
    this.ui.dock.show(id);
    return this.dump(id);
  }

  /** Pick rows of a dump; Shift extends the pick, for copying and editing. */
  pickDump(id, r, e, keep) {
    const rows = [...r.parentElement.children].filter((x) => x.dataset.addr);
    if (!(keep && r.classList.contains("on"))) {
      if (e.shiftKey && this.dumpSel?.id === id) {
        const a = rows.findIndex((x) => x.dataset.addr === this.dumpSel.addr), b = rows.indexOf(r), [lo, hi] = [Math.min(a, b), Math.max(a, b)];
        rows.forEach((x, k) => x.classList.toggle("on", k >= lo && k <= hi));
      } else rows.forEach((x) => x.classList.toggle("on", x === r));
    }
    const on = rows.filter((x) => x.classList.contains("on"));
    if (on.length) this.dumpSel = { id, addr: on[0].dataset.addr, len: on.reduce((n, x) => n + Number(x.dataset.len), 0) };
  }

  dumpMenu(id, e) {
    const s = this.dumpSel;
    menu({ x: e.clientX, y: e.clientY }, [
      { icon: "read", name: "Follow in disassembly", act: () => this.followCode(s.addr) },
      { icon: "stack", name: "Follow in stack", act: () => this.followStack(s.addr) },
      { icon: "memory", name: "Follow the value in dump", off: this.dumps[id].fmt !== "addresses", act: async () => { const v = await this.ask({ act: "eval", expr: `[${s.addr}]` }); this.followDump(v.value); } },
      { icon: "copy", name: "Copy as C bytes", act: () => this.copyC() },
      { icon: "rename", name: "Edit as text…", act: () => this.editText() },
      { icon: "watch", name: "Stop when written…", act: () => this.dataPoint("write", s.addr) },
      { icon: "watch", name: "Stop when read or written…", act: () => this.dataPoint("access", s.addr) },
    ], "Memory");
  }

  /** The dump's picked bytes as a C array. */
  async copyC() {
    const s = this.dumpSel;
    if (!s) throw new Error("Pick rows of a dump first");
    const r = await this.ask({ act: "read", addr: s.addr, len: Math.min(s.len, 1 << 16) });
    const b = r.bytes.match(/../g) || [];
    const rows = [];
    for (let k = 0; k < b.length; k += 12) rows.push("  " + b.slice(k, k + 12).map((x) => "0x" + x).join(", "));
    return this.copy(`// ${b.length} bytes at ${s.addr}\nunsigned char data[${b.length}] = {\n${rows.join(",\n")}\n};`);
  }

  editText() {
    const at = this.dumpSel?.addr;
    if (!at) throw new Error("Pick a row of a dump first");
    this.ui.prompt(`Text to write at ${at}, as UTF-8 (\\0 adds a NUL)`, "", async (v) => {
      const b = [...new TextEncoder().encode(v.replaceAll("\\0", "\0"))];
      if (!b.length) throw new Error("Nothing to write");
      await this.ask({ act: "write", addr: at, bytes: b.map((x) => x.toString(16).padStart(2, "0")).join("") });
      await this.act("state");
    });
  }

  copy(text) {
    this.copied = text;
    navigator.clipboard?.writeText(text).catch(() => {});
    toast("Copied", { icon: "copy", kind: "good", ms: 1500 });
  }

  /** Download bytes as a file. */
  save(name, hex) {
    const b = new Uint8Array((hex.match(/../g) || []).map((x) => parseInt(x, 16)));
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([b]));
    a.download = name;
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 4000);
    this.saved = { name, size: b.length };
    toast(`Saved ${name}, ${b.length.toLocaleString()} bytes`, { icon: "save", kind: "good" });
  }

  async saveRange(at, len) {
    const r = await this.ask({ act: "read", addr: at, len: Math.min(Number(len), 16 << 20) });
    this.save(`memory-${r.addr}.bin`, r.bytes);
  }

  /** Ask, and act on the answer; errors show in the prompt. Returns at once. */
  askThen(label, value, then) {
    this.ui.prompt(label, value, (v) => then(v.trim()));
  }

  saveMemory() {
    this.askThen("Save memory to a file: an address or expression, then a length", this.dumpSel ? `${this.dumpSel.addr}, ${this.dumpSel.len}` : "", async (v) => {
      const [e, n = "256"] = v.split(",").map((x) => x.trim());
      const at = (await this.ask({ act: "eval", expr: e })).value, len = (await this.ask({ act: "eval", expr: n })).value;
      await this.saveRange(at, len);
    });
  }

  /** Write a file's bytes into memory. */
  loadFile(file, at) {
    return new Promise((done, fail) => {
      const go = async (f) => {
        try {
          const b = new Uint8Array(await f.arrayBuffer());
          if (b.length > 16 << 20) throw new Error("At most 16 MB");
          await this.act("write", { addr: at, bytes: [...b].map((x) => x.toString(16).padStart(2, "0")).join("") });
          toast(`Wrote ${b.length.toLocaleString()} bytes at ${at}`, { icon: "patch", kind: "good" });
          this.refresh();
          done();
        } catch (e) { fail(e); }
      };
      if (file) return go(file);
      const input = document.createElement("input");
      input.type = "file";
      input.addEventListener("change", () => input.files[0] && go(input.files[0]));
      input.click();
    });
  }

  loadMemory() {
    this.askThen("Load a file into memory at: an address or expression", this.dumpSel?.addr || "", async (v) => {
      const at = (await this.ask({ act: "eval", expr: v })).value;
      const file = this.nextFile || null;
      this.nextFile = null;
      // Choosing the file comes after the prompt has closed.
      setTimeout(() => this.loadFile(file, at).catch((e) => toast(e.message, { icon: "warn", kind: "bad" })));
    });
  }

  fill(at = this.dumpSel?.addr || "") {
    this.askThen("Fill memory: address, length, then the bytes to repeat", at ? `${at}, 16, 90` : "", async (v) => {
      const [e, n, ...b] = v.split(",").map((x) => x.trim());
      if (!e || !n || !b.length) throw new Error("Give an address, a length and bytes");
      const a = (await this.ask({ act: "eval", expr: e })).value, len = (await this.ask({ act: "eval", expr: n })).value;
      await this.ask({ act: "fill", addr: a, len, with: b.join(" ") });
      await this.act("state");
    });
  }

  /** Search memory for bytes with ?? for any, or "text". */
  search(modules, region) {
    const where = region ? `${region.addr} (${size(region.size)})` : modules ? "the program and its libraries" : "all readable memory";
    this.askThen(`Search ${where} for bytes (48 8b ?? 05) or "text"`, "", async (v) => {
      const r = await this.ask({ act: "find", pattern: v, ...(region ? { addr: region.addr, len: region.size } : {}), ...(modules ? { in: "modules" } : {}), limit: 1000 });
      setTimeout(() => this.showFound(r));
    });
  }

  showFound(r) {
    this.found = r.rows;
    const { el, clean } = this.ui;
    const list = el("ul", "dw-found", ...r.rows.slice(0, 500).map((x) => { const b = el("button", "go mono", x.addr); b.addEventListener("click", () => this.followDump(x.addr)); return el("li", "", b, el("span", "dim", " " + clean(x.at || ""))); }));
    dialog(`${r.rows.length} found`, [el("p", "dim", clean(r.note)), list], [["Close"]]);
  }

  allocate() {
    this.askThen("Allocate memory in the process: size in bytes, then rights (rw or rwx)", "4096, rw", async (v) => {
      const [n, perms = "rw"] = v.split(",").map((x) => x.trim());
      const r = await this.ask({ act: "alloc", size: (await this.ask({ act: "eval", expr: n || "4096" })).value, perms });
      toast(`Allocated ${r.addr}`, { icon: "memory", kind: "good" });
      this.allocated = r.addr;
      setTimeout(() => { this.followDump(r.addr); this.refresh(); });
    });
  }

  free(at) {
    if (at) return this.act("free", { addr: at });
    this.askThen("Free the memory allocated at", this.allocated || "", async (v) => {
      await this.ask({ act: "free", addr: (await this.ask({ act: "eval", expr: v })).value });
    });
  }

  // ---- registers, threads, the rest ----

  async cpu() {
    const box = $("pane-cpu"), { el } = this.ui;
    if (!this.on) return this.idle(box, "registers", "All registers", "Start debugging to see every register: general, flags, x87, SSE, AVX, NEON.");
    if (!this.stopped()) return;
    const r = await this.ask({ act: "registers" }, true);
    const groups = new Map();
    for (const x of r.rows) groups.set(x.group, [...(groups.get(x.group) || []), x]);
    const flags = r.rows.find((x) => x.group === "flags");
    const kids = [el("h2", "rx-label dw-title", icon("registers"), `Registers · ${r.rows.length}`)];
    if (flags) {
      const v = BigInt(flags.value), arm = flags.name === "cpsr";
      const bits = arm ? [["nf", 31], ["zf", 30], ["cf", 29], ["vf", 28]] : [["cf", 0], ["pf", 2], ["af", 4], ["zf", 6], ["sf", 7], ["tf", 8], ["if", 9], ["df", 10], ["of", 11]];
      kids.push(el("div", "dw-flags", ...bits.map(([n, b]) => { const on = (v >> BigInt(b)) & 1n; const x = el("button", "flag" + (on ? " on" : ""), n.toUpperCase()); x.title = `${n} is ${on}; click to flip it`; x.dataset.flag = n; x.addEventListener("click", () => this.act("flag", { name: n })); return x; })));
    }
    for (const [g, rows] of groups) {
      kids.push(el("details", "rec dw-group", el("summary", "", el("b", "", g), el("span", "dim", ` ${rows.length}`)), el("table", "info-table dw-table", el("tbody", "", ...rows.map((x) => {
        const tr = el("tr", this.dbg.regSel === x.name ? "on" : "", el("td", "mono", x.name), el("td", "mono", x.value));
        tr.dataset.reg = x.name;
        tr.addEventListener("click", () => { this.dbg.regSel = x.name; for (const t of box.querySelectorAll("tr")) t.classList.toggle("on", t === tr); });
        tr.addEventListener("dblclick", () => this.ui.prompt(`New value for ${x.name}, in hex`, x.value, async (v) => { await this.act("set-wide", { register: x.name, value: v }); }));
        tr.addEventListener("contextmenu", (e) => { e.preventDefault(); this.dbg.regSel = x.name; this.registerMenu(x.name, x.value, { x: e.clientX, y: e.clientY }); });
        return tr;
      })))));
      if (g === "general" || g === "flags") kids.at(-1).open = true;
    }
    box.replaceChildren(...kids);
  }

  registerMenu(name, value, at) {
    menu(at, [
      { icon: "plus", name: "Increment", act: () => this.bump(name, 1n) },
      { icon: "minus", name: "Decrement", act: () => this.bump(name, -1n) },
      { icon: "close", name: "Zero", act: () => this.act("set", { register: name, value: "0" }) },
      { icon: "rename", name: "Change…", act: () => this.ui.prompt(`New value for ${name}`, value, (v) => this.act("set-wide", { register: name, value: v })) },
      null,
      { icon: "memory", name: "Follow in dump", act: () => this.followDump(value) },
      { icon: "read", name: "Follow in disassembly", act: () => this.followCode(value) },
      { icon: "stack", name: "Follow in stack", act: () => this.followStack(value) },
      { icon: "copy", name: "Copy the value", act: () => this.copy(value) },
    ], name);
  }

  async bump(name = this.dbg.regSel, by) {
    if (!name) throw new Error("Pick a register first");
    const v = await this.ask({ act: "eval", expr: name });
    return this.act("set", { register: name, value: hx(BigInt(v.value) + by) });
  }

  /** Every register's name and value, as text. */
  async copyRegisters() {
    const r = await this.ask({ act: "registers" });
    return this.copy(r.rows.map((x) => `${x.name.padEnd(8)} ${x.value}`).join("\n"));
  }

  copyStack() {
    const f = this.dbg.s?.frames || [];
    return this.copy(f.map((x, i) => `${i}  ${x.addr}  ${x.name || ""}`).join("\n"));
  }

  async threads() {
    const box = $("pane-threads"), { el, clean } = this.ui;
    if (!box) return;
    if (!this.on) return this.idle(box, "thread", "Threads", "Start debugging a live process to see its threads.");
    const r = await this.ask({ act: "threads" }, true).catch(() => null);
    if (!r?.live) return this.idle(box, "thread", "Threads", "Emulation runs one thread; a live process lists its threads here.");
    box.replaceChildren(el("h2", "rx-label dw-title", icon("thread"), `Threads · ${r.rows.length}`), el("table", "info-table dw-table", el("thead", "", el("tr", "", ...["", "Id", "Name", "Where", ""].map((t) => el("th", "", t)))), el("tbody", "", ...r.rows.map((t) => {
      const more = el("button", "more", icon("more"));
      more.addEventListener("click", (e) => this.threadMenu(t, e));
      const tr = el("tr", (t.current ? "on" : "") + (t.suspended ? " off" : ""), el("td", "", t.current ? "▶" : ""), el("td", "mono", String(t.id)), el("td", "", clean(t.name || "")), el("td", "mono", `${t.pc} ${clean(t.at || "")}`), el("td", "", t.suspended ? el("span", "dim", "suspended ") : null, more));
      tr.dataset.id = t.id;
      tr.addEventListener("click", () => { this.threadSel = t; for (const x of tr.parentElement.children) x.classList.toggle("on", x === tr); });
      tr.addEventListener("dblclick", () => this.act("thread", { id: t.id }));
      tr.addEventListener("contextmenu", (e) => { e.preventDefault(); this.threadMenu(t, e); });
      return tr;
    }))));
  }

  threadMenu(t, e) {
    menu({ x: e.clientX, y: e.clientY }, [
      { icon: "go", name: "Switch to it", off: t.current, act: () => this.act("thread", { id: t.id }) },
      { icon: "pause", name: "Suspend: keep it stopped while others run", off: t.suspended, act: async () => { await this.ask({ act: "suspend", id: t.id }); this.threads(); } },
      { icon: "go", name: "Resume", off: !t.suspended, act: async () => { await this.ask({ act: "resume", id: t.id }); this.threads(); } },
      { icon: "read", name: "Follow where it is", act: () => this.followCode(t.pc) },
    ], `Thread ${t.id}`);
  }

  async modules() {
    const box = $("pane-modules"), { el, clean } = this.ui;
    if (!box) return;
    if (!this.on) return this.idle(box, "module", "Modules", "Start debugging a live process to see what it has loaded.");
    const r = await this.ask({ act: "modules" }, true).catch(() => null);
    if (!r?.rows.length) return this.idle(box, "module", "Modules", "Emulation loads only this file.");
    box.replaceChildren(el("h2", "rx-label dw-title", icon("module"), `Modules · ${r.rows.length}`), el("table", "info-table dw-table", el("tbody", "", ...r.rows.map((m) => {
      const tr = el("tr", "", el("td", "mono", m.base), el("td", "", clean(m.path.split("/").pop())), el("td", "dim", size(m.size)), el("td", "dim", m.symbols ? "symbols" : ""));
      tr.title = m.path;
      tr.addEventListener("click", () => { this.moduleSel = m; for (const x of tr.parentElement.children) x.classList.toggle("on", x === tr); });
      tr.addEventListener("contextmenu", (e) => { e.preventDefault(); this.moduleMenu(m, e); });
      tr.addEventListener("dblclick", () => this.followDump(m.base));
      return tr;
    }))));
  }

  moduleMenu(m, e) {
    menu({ x: e.clientX, y: e.clientY }, [
      { icon: "tag", name: "Load its symbols, from its file", off: m.symbols, act: async () => { await this.act("symbols", { module: m.path }); this.modules(); } },
      { icon: "memory", name: "Follow in dump", act: () => this.followDump(m.base) },
      { icon: "search", name: "Search it…", act: () => this.search(false, { addr: m.base, size: m.size }) },
      { icon: "copy", name: "Copy the path", act: () => this.copy(m.path) },
    ], "Module");
  }

  async handles() {
    const box = $("pane-handles"), { el, clean } = this.ui;
    if (!this.live) return this.idle(box, "handle", "Handles", "A live process on this computer lists its open files, sockets and pipes here.");
    if (!this.stopped()) return;
    const r = await this.ask({ act: "handles" }, true).catch((e) => ({ error: e.message }));
    if (r.error) return this.idle(box, "handle", "Handles", r.error);
    box.replaceChildren(el("h2", "rx-label dw-title", icon("handle"), `Handles of process ${r.pid} · ${r.rows.length}`), el("table", "info-table dw-table", el("tbody", "", ...r.rows.map((h) => el("tr", "", el("td", "mono", String(h.fd)), el("td", "dim", h.kind), el("td", "", clean(h.name)))))));
  }

  async watch() {
    const box = $("pane-watch"), { el, clean } = this.ui;
    const add = el("form", "dw-bar");
    const input = el("input", "rx-field mono");
    input.placeholder = "an expression: rax, [rsp+8], dword [counter]";
    input.setAttribute("aria-label", "Watch an expression");
    add.append(el("h2", "rx-label", icon("watch"), "Watch"), input);
    add.addEventListener("submit", (e) => { e.preventDefault(); if (input.value.trim()) { this.watches.push(input.value.trim()); this.watch(); } });
    const rows = await Promise.all(this.watches.map(async (w, i) => {
      let v = "", note = "";
      if (this.on && this.stopped()) { try { const r = await this.ask({ act: "eval", expr: w }, true); v = r.value; note = r.decimal + (r.note ? "  " + r.note : ""); } catch (e) { note = e.message; } }
      const x = el("button", "more", icon("close"));
      x.setAttribute("aria-label", `Stop watching ${w}`);
      x.addEventListener("click", () => { this.watches.splice(i, 1); this.watch(); });
      return el("tr", "", el("td", "mono", clean(w)), el("td", "mono", v), el("td", "dim", clean(note)), el("td", "", x));
    }));
    box.replaceChildren(add, rows.length ? el("table", "info-table dw-table dw-watch", el("tbody", "", ...rows)) : el("p", "dim pad", "Expressions here are worked out each time the program stops."));
  }

  async locals() {
    const box = $("pane-locals"), { el, clean } = this.ui;
    if (!this.on) return this.idle(box, "data", "Locals", "Start debugging to see the variables of the function at hand.");
    if (!this.stopped()) return;
    const r = await this.ask({ act: "locals" }, true).catch((e) => ({ error: e.message }));
    if (r.error) return this.idle(box, "data", "Locals", r.error);
    box.replaceChildren(el("h2", "rx-label dw-title", icon("data"), `Locals of ${clean(r.function)}`, el("span", "dim", r.frame ? `  frame entered with sp ${r.frame}` : "  frame unknown here")),
      el("table", "info-table dw-table", el("thead", "", el("tr", "", ...["Name", "Type", "Where", "Value"].map((t) => el("th", "", t)))), el("tbody", "", ...r.rows.map((v) => el("tr", "", el("td", v.param ? "call" : "", clean(v.name)), el("td", "dim", clean(v.type)), el("td", "mono dim", clean(v.where)), el("td", "mono", v.value || ""))))));
  }

  async signals() {
    const box = $("pane-signals"), { el } = this.ui;
    if (!this.on) return this.idle(box, "exception", "Signals", "Start debugging to choose which signals stop the program and which reach it.");
    const r = await this.ask({ act: "signals" }, true);
    const box2 = (s, k) => { const c = el("input"); c.type = "checkbox"; c.checked = s[k]; c.setAttribute("aria-label", `${s.name} ${k}`); c.dataset.signal = s.signal; c.dataset.k = k; c.addEventListener("change", () => this.ask({ act: "signals", signal: s.signal, [k]: c.checked }).catch(() => {})); return el("td", "", c); };
    box.replaceChildren(el("h2", "rx-label dw-title", icon("exception"), "Signals"), el("p", "dim pad", "Stop: pause the program when it gets one. Pass: hand it to the program when it goes on (else it is swallowed). Numbers are GDB's, the same on every system."),
      el("table", "info-table dw-table", el("thead", "", el("tr", "", ...["", "Signal", "Stop", "Pass"].map((t) => el("th", "", t)))), el("tbody", "", ...r.rows.map((s) => el("tr", "", el("td", "mono dim", String(s.signal)), el("td", "", s.name), box2(s, "stop"), box2(s, "pass"))))));
  }

  // ---- the log and command line ----

  log(lines) {
    this.lines.push(...lines);
    if (this.lines.length > 5000) this.lines.splice(0, this.lines.length - 5000);
    const pre = $("dw-log");
    if (pre) { pre.append(lines.map((l) => this.ui.clean(l)).join("\n") + "\n"); pre.scrollTop = 1e9; }
  }

  paintLog() {
    const box = $("pane-log"), { el } = this.ui;
    if ($("dw-log")) return;
    const pre = el("pre", "dw-log mono", this.lines.map((l) => this.ui.clean(l)).join("\n") + (this.lines.length ? "\n" : ""));
    pre.id = "dw-log";
    pre.tabIndex = 0;
    const form = el("form", "dw-command");
    const input = el("input", "rx-field mono");
    input.id = "dw-command";
    input.placeholder = "a debugger command: bp main, rax=1, ? [rsp], tracein rax==0, help";
    input.setAttribute("aria-label", "Debugger command");
    input.spellcheck = false;
    form.append(el("span", "accent", "›"), input);
    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      const line = input.value.trim();
      if (!line) return;
      this.history.push(line);
      this.back = this.history.length;
      input.value = "";
      if (!this.on) { this.log([`> ${line}`, "start debugging first"]); return; }
      await this.act("command", { line });
    });
    input.addEventListener("keydown", (e) => {
      if (e.key !== "ArrowUp" && e.key !== "ArrowDown") return;
      e.preventDefault();
      this.back = Math.max(0, Math.min(this.history.length, this.back + (e.key === "ArrowUp" ? -1 : 1)));
      input.value = this.history[this.back] || "";
    });
    box.replaceChildren(el("div", "dw-bar", el("h2", "rx-label", icon("terminal"), "Log"), this.button("Clear", "close", () => { this.lines = []; pre.textContent = ""; })), pre, form);
    pre.scrollTop = 1e9;
  }

  focusCommand() {
    this.ui.dock.show("log");
    this.paintLog();
    $("dw-command")?.focus();
  }

  // ---- running ----

  async traceDialog(over) {
    const { el } = this.ui;
    const field = (k, label, value, hint) => { const f = el("input", "rx-field mono"); f.value = value; f.placeholder = hint; f.dataset.k = k; f.spellcheck = false; return el("label", "", label, f); };
    const d = dialog(over ? "Trace over" : "Trace into", [el("p", "dim", over ? "Step over calls, one at a time, until the condition holds, a breakpoint is reached, or the step limit." : "Step one instruction at a time, into calls, until the condition holds, a breakpoint is reached, or the step limit."),
      field("until", "Stop when (empty: only at a breakpoint or the limit)", "", "rax == 0"), field("log", "Log each step, with {expressions}", "", "{a:pc} rax={rax}"), field("max", "At most this many steps", "50000", "50000")], [["Cancel"], [over ? "Trace over" : "Trace into", async () => {
      const v = (k) => d.querySelector(`input[data-k=${k}]`).value;
      this.ui.view("debug");
      this.act("trace", { over, until: v("until"), log: v("log"), max: v("max") || "50000" });
    }, true]]);
    d.querySelector("input[data-k=until]").focus();
  }

  /** Step again and again, showing each, until stopped. */
  async animate(over) {
    if (this.animating) return this.stopAnimating();
    this.animating = true;
    this.ui.view("debug");
    while (this.animating && this.stopped()) {
      await this.act(over ? "over" : "step");
      if (this.dbg.s?.reason === "breakpoint" || this.dbg.s?.status !== "stopped") break;
      await sleep(140);
    }
    this.animating = false;
  }

  stopAnimating() { this.animating = false; }

  async coverage() {
    try {
      const r = await this.ask({ act: "coverage" }, true);
      this.covered = new Set(r.rows);
      this.coverAt = this.dbg.s?.covered ?? -1;
    } catch { this.covered = new Set(); }
    this.ui.graph.covered = this.cover ? this.covered : null;
    this.ui.listing.paint();
    this.ui.graph.draw();
  }

  async snapshotDiff() {
    const { el } = this.ui;
    const r = await this.ask({ act: "snapshot-diff" });
    const regs = r.registers.map((x) => el("tr", "", el("td", "mono", x.name), el("td", "mono dim", x.was), el("td", "mono", x.now)));
    const mem = r.memory.slice(0, 300).map((m) => { const b = el("button", "go mono", m.addr); b.addEventListener("click", () => this.followDump(m.addr)); return el("tr", "", el("td", "", b), el("td", "dim", `${m.size} byte${m.size === 1 ? "" : "s"}`), el("td", "mono dim", m.was), el("td", "mono", m.now)); });
    this.diffShown = { registers: r.registers.length, memory: r.memory.length };
    dialog("Changed since the snapshot", [
      el("h3", "rx-label", `Registers · ${regs.length}`), regs.length ? el("table", "info-table dw-table", el("tbody", "", ...regs)) : el("p", "dim", "None changed."),
      el("h3", "rx-label", `Memory · ${r.memory.length} ranges`), mem.length ? el("table", "info-table dw-table", el("tbody", "", ...mem)) : el("p", "dim", "None changed."),
    ], [["Close"]]);
  }

  async saveSnapshot() {
    const r = await this.ask({ act: "snapshot-bytes" });
    this.save("repx-snapshot.bin", r.bytes);
  }

  async event(k) {
    const v = !this.events[k];
    if (this.on && k !== "entry") await this.act("events", { [k]: v });
    else this.events[k] = v;
    if (k === "entry" && $("start-entry")) $("start-entry").checked = this.events.entry;
    toast(`${{ entry: "Pause at the entry point", library: "Pause when a library loads", thread: "Pause when a thread starts" }[k]}: ${this.events[k] ? "on" : "off"}`, { icon: "debug", ms: 1800 });
  }

  // ---- commands, by their ids in commands.json ----

  commands() {
    const idle = () => !this.on, stopped = () => !this.stopped(), live = () => !this.live || !this.stopped(), noSel = () => !this.ui.sel(), noFile = () => !this.ui.info();
    const step = (act, more) => () => { this.ui.view("debug"); return this.act(act, more); };
    const ask = (label, value, then) => () => this.askThen(label, value, then);
    const onSel = (fields, focus) => async () => { const i = await this.here(); if (fields) await this.edit(i, fields); if (focus) await this.editor(i, focus); };
    const panel = (id) => ({ on: () => this.ui.dock.isOpen(id), off: noFile, act: () => (this.ui.dock.visible(id) ? this.ui.dock.close(id) : (this.ui.dock.show(id), this.show(id))) });
    const C = {
      attach: { off: () => !this.ui.info() || !this.ui.server(), act: () => this.attach() },
      detach: { off: live, act: () => this.act("detach") },
      restart: { off: () => !this.dbg.s?.restartable || this.dbg.s?.status === "running", act: () => this.act("restart") },
      runOptions: { off: noFile, act: () => { this.ui.view("debug"); this.ui.dock.show("debugger"); const l = document.querySelector("#start [value=launch]"); if (l && !l.disabled) { l.checked = true; l.dispatchEvent(new Event("change")); } $("start-env")?.focus(); } },
      runToUser: { off: stopped, act: step("user") },
      stepN: { off: stopped, act: ask("Step into how many instructions?", "10", (v) => { this.ui.view("debug"); return this.act("step-n", { count: v || "1" }); }) },
      skip: { off: stopped, act: step("skip") },
      setIp: { off: () => stopped() || noSel(), act: () => this.act("origin", { addr: this.ui.sel() }) },
      runUntil: { off: stopped, act: ask("Run until this is true (each instruction is checked: slower than a breakpoint)", "", (v) => { this.ui.view("debug"); return this.act("until", { expr: v }); }) },
      traceInto: { off: stopped, act: () => this.traceDialog(false) },
      traceOver: { off: stopped, act: () => this.traceDialog(true) },
      traceRecord: { on: () => !!this.dbg.s?.recording, off: idle, act: () => this.act("record", { on: !this.dbg.s?.recording }) },
      animateInto: { on: () => this.animating, off: () => stopped() && !this.animating, act: () => { this.animate(false); } },
      animateOver: { on: () => this.animating, off: () => stopped() && !this.animating, act: () => { this.animate(true); } },
      stopTrace: { off: () => !this.animating && this.dbg.s?.status !== "running", act: () => { this.stopAnimating(); if (this.dbg.s?.status === "running") return this.act("pause"); } },
      coverage: { on: () => this.cover, off: noFile, act: async () => { this.cover = !this.cover; if (this.cover && this.on) await this.coverage(); else { this.ui.graph.covered = null; this.ui.listing.paint(); this.ui.graph.draw(); } } },
      clearCoverage: { off: idle, act: async () => { await this.ask({ act: "coverage", clear: true }); await this.coverage(); } },
      snapshot: { off: stopped, act: () => this.act("snapshot") },
      compareSnapshot: { off: () => stopped() || !this.dbg.s?.snapshots, act: () => this.snapshotDiff() },
      saveSnapshot: { off: () => idle() || !this.dbg.s?.snapshots, act: () => this.saveSnapshot() },
      bpCondition: { off: noSel, act: onSel(null, "condition") },
      bpLog: { off: noSel, act: onSel(null, "log") },
      bpHits: { off: noSel, act: onSel(null, "after") },
      bpCommand: { off: noSel, act: onSel(null, "command") },
      bpOnce: { off: noSel, act: async () => { const i = await this.here(); await this.edit(i, { once: !this.rows()[i].once }); } },
      bpHardware: { off: noSel, act: () => this.here("hardware") },
      bpWrite: { off: noFile, act: () => this.dataPoint("write") },
      bpRead: { off: noFile, act: () => this.dataPoint("read") },
      bpAccess: { off: noFile, act: () => this.dataPoint("access") },
      bpLibrary: { off: noFile, act: () => this.libraryPoint() },
      bpImport: { off: idle, act: () => this.importPoint() },
      bpToggle: { off: noSel, act: async () => { const i = this.rows().findIndex((r) => r.addr === this.ui.sel() && (r.kind === "software" || r.kind === "hardware")); if (i < 0) return this.here(); await this.edit(i, { enabled: !this.rows()[i].enabled }); } },
      bpEnableAll: { off: () => !this.rows().length, act: () => this.enableAll(true) },
      bpDisableAll: { off: () => !this.rows().length, act: () => this.enableAll(false) },
      followDump: { off: () => stopped() || (!this.ui.sel() && !this.dbg.regSel), act: async () => this.followDump(this.dbg.regSel ? (await this.ask({ act: "eval", expr: this.dbg.regSel })).value : hx(BigInt(this.ui.sel()) + this.slide)) },
      followCode: { off: () => stopped() || !this.dbg.regSel, act: async () => this.followCode((await this.ask({ act: "eval", expr: this.dbg.regSel })).value) },
      followStack: { off: () => stopped() || !this.dbg.regSel, act: async () => this.followStack((await this.ask({ act: "eval", expr: this.dbg.regSel })).value) },
      gotoDump: { off: stopped, act: ask("Show memory at: an address or expression", "rsp", (v) => this.goDump("dump2", v)) },
      saveMemory: { off: stopped, act: () => this.saveMemory() },
      loadMemory: { off: stopped, act: () => this.loadMemory() },
      fillMemory: { off: stopped, act: () => this.fill() },
      findMemory: { off: stopped, act: () => this.search(false) },
      findModules: { off: stopped, act: () => this.search(true) },
      allocMemory: { off: stopped, act: () => this.allocate() },
      freeMemory: { off: live, act: () => this.free() },
      copyC: { off: () => !this.dumpSel, act: () => this.copyC() },
      editText: { off: () => !this.dumpSel || stopped(), act: () => this.editText() },
      regIncrement: { off: () => stopped() || !this.dbg.regSel, act: () => this.bump(this.dbg.regSel, 1n) },
      regDecrement: { off: () => stopped() || !this.dbg.regSel, act: () => this.bump(this.dbg.regSel, -1n) },
      regZero: { off: () => stopped() || !this.dbg.regSel, act: () => this.act("set", { register: this.dbg.regSel, value: "0" }) },
      copyRegisters: { off: stopped, act: () => this.copyRegisters() },
      stackFollowSp: { off: stopped, act: () => { this.ui.dock.show("stack"); return this.dbg.followStack(null); } },
      stackFollowFp: { off: stopped, act: async () => this.followStack((await this.ask({ act: "eval", expr: this.dbg.s.registers.some((r) => r.name === "x29") ? "x29" : this.dbg.s.registers.some((r) => r.name === "rbp") ? "rbp" : "ebp" })).value) },
      stackLock: { on: () => !!this.dbg.stackAt, off: stopped, act: () => this.dbg.followStack(this.dbg.stackAt ? null : this.dbg.s?.stack?.[0]?.addr) },
      copyCallStack: { off: stopped, act: () => this.copyStack() },
      eventEntry: { on: () => this.events.entry, act: () => this.event("entry") },
      eventLibrary: { on: () => this.events.library, act: () => this.event("library") },
      eventThread: { on: () => this.events.thread, act: () => this.event("thread") },
      threadSwitch: { off: () => live() || !this.threadSel, act: () => this.act("thread", { id: this.threadSel.id }) },
      threadSuspend: { off: () => live() || !this.threadSel, act: async () => { await this.ask({ act: "suspend", id: this.threadSel.id }); this.threads(); } },
      threadResume: { off: () => live() || !this.threadSel, act: async () => { await this.ask({ act: "resume", id: this.threadSel.id }); this.threads(); } },
      loadSymbols: { off: live, act: ask("Load symbols from a library's file: its name or path", "", async (v) => { await this.act("symbols", { module: v || this.moduleSel?.path || "" }); this.modules(); }) },
      commandLine: { off: noFile, act: () => this.focusCommand() },
      watchAdd: { off: noFile, act: ask("Watch an expression, worked out each time the program stops", "rax", (v) => { if (v) this.watches.push(v); this.ui.dock.show("watch"); return this.watch(); }) },
    };
    for (const [id] of PANELS) C["p." + id] = panel(id);
    return C;
  }
}

function size(n) {
  n = Number(n);
  return n >= 1 << 20 ? `${(n / (1 << 20)).toFixed(n % (1 << 20) ? 1 : 0)} MB` : n >= 1024 ? `${(n / 1024).toFixed(n % 1024 ? 1 : 0)} KB` : `${n} B`;
}
