// Around the desk: the status bar along the bottom, a toolbar that shows what
// applies to the desk in front of the analyst, and a card in any window with
// nothing to show yet. The overview board is board.js. Every reading comes from
// the open file or the session; nothing here moves unless something happens.
import { calm, icon } from "./liquid.js";
import { keys } from "./menubar.js";
import { Board } from "./board.js";

const $ = (id) => document.getElementById(id);
const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null && k !== false)); return e; };
const clean = (s) => String(s ?? "").replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "·");
export const size = (n) => (n >= 1 << 30 ? `${(n / 2 ** 30).toFixed(1)} GB` : n >= 1 << 20 ? `${(n / 2 ** 20).toFixed(1)} MB` : n >= 1 << 10 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);

/**
 * Show the number `to` in `b`, counting from what it showed before, so a
 * reading that changes is seen to change. With motion held, it just appears.
 */
export function tick(b, to, fmt = (n) => n.toLocaleString()) {
  cancelAnimationFrame(b.frame);
  if (to == null || !Number.isFinite(Number(to))) { b.textContent = to ?? "—"; delete b.dataset.n; return; }
  to = Number(to);
  const from = b.dataset.n === undefined ? 0 : Number(b.dataset.n);
  b.dataset.n = String(to);
  if (calm() || from === to) { b.textContent = fmt(to); return; }
  const t0 = performance.now(), ms = 360;
  const step = (t) => {
    const k = Math.min(1, (t - t0) / ms), e = 1 - (1 - k) ** 3;
    b.textContent = fmt(Math.round(from + (to - from) * e));
    if (k < 1) b.frame = requestAnimationFrame(step);
  };
  b.frame = requestAnimationFrame(step);
  b.classList.remove("ticked");
  void b.offsetWidth;
  b.classList.add("ticked");
}

/** A label and its reading, as the bands draw them. */
const cell = (k, label, ...kids) => { const c = el("span", "os-cell", el("em", "", label), ...kids); c.dataset.k = k; return c; };

// Which groups of tools apply to each view. The debugger's tools also show
// wherever a session is running.
const CONTEXT = {
  none: ["file", "layout"],
  program: ["file", "nav", "seek", "edit", "search", "view", "types", "data", "operand", "layout"],
  read: ["file", "nav", "edit", "search", "view", "types", "operand", "layout"],
  graph: ["file", "nav", "edit", "search", "view", "types", "layout"],
  hex: ["file", "nav", "edit", "search", "view", "data", "layout"],
  debug: ["file", "nav", "edit", "debug", "view", "layout"],
};

// Why a tool can't be used now: by command, then by its toolbar.
const WHY = {
  back: "nothing to go back to yet", forward: "nothing ahead: go back first", next: "open a function first",
  save: "nothing is patched yet", undo: "nothing is patched yet", nextResult: "search for something first",
  newProject: "projects need repx gui on this computer", openProject: "projects need repx gui on this computer", addFiles: "open or make a project first",
  comment: "select an address first", bookmark: "select an address first", commentRepeat: "select an address first",
  stepBack: "only the emulator runs backwards: Debug ▸ Emulate", rewind: "only the emulator runs backwards: Debug ▸ Emulate",
  makeCode: "select bytes that aren't code yet", applyStruct: "select data in the Bytes view first",
};
const BY_BAR = {
  operand: "select an instruction with an operand in the listing",
  data: "select data in the Bytes view first",
  debug: "start a session first: Debug ▸ Emulate, or Start debugging",
  types: "open a function first", edit: "open a function first",
};

// What each pane shows once there is something to show, and how to fill it.
const DEBUG_FILL = [["emulate", "Emulate this function"], ["startDebug", "Start debugging"]];
const IDLE = {
  memory: ["Process memory as hex and text, sixteen bytes a row, at any address or register you type.", DEBUG_FILL],
  stack: ["The stack around the stack pointer, each slot resolved to code, a string or data.", DEBUG_FILL],
  output: ["What the program writes to its output and error streams while it runs under repX.", DEBUG_FILL],
  registers: ["General registers and flags; each one a step changes lights up.", DEBUG_FILL],
  callstack: ["Return addresses walked up from the current frame, each named by its function.", DEBUG_FILL],
  threads: ["The threads of a live process, and which one stopped.", [["startDebug", "Start debugging"], ["attach", "Attach to a process"]]],
  modules: ["Every library a live process has loaded, with its base and size.", [["startDebug", "Start debugging"], ["attach", "Attach to a process"]]],
  results: ["Every match of the last search, in address order; Enter on one goes there.", [["find", "Find text"], ["searchBytes", "Find bytes"], ["searchRegex", "Find by pattern"]]],
  calls: ["Who calls the function in front of you, and what it calls, as a tree.", [["funcs", "Functions"], ["goto", "Go to"]]],
  listing2: ["A second listing, kept on its own address while the first one moves.", [["secondListing", "Open a second listing"]]],
};
const DEBUG_PANES = new Set(["memory", "stack", "output", "registers", "callstack", "threads", "modules"]);

export class Ops {
  /**
   * `ui` is the workspace: ask, go, pane, dock, info, fn, view, setView,
   * showList, fit (the toolbar), server and command.
   */
  constructor(ui) {
    this.ui = ui;
    this.mode = "standby";
    this.recent = [];
    this.waitFor = null;
    this.board = new Board({ ...ui, ops: this });
    this.telemetry();
    this.band();
    setInterval(() => this.clock(), 1000);
    this.clock();
    // The name in the heading changes when a function opens: keep it as a
    // recent place, and leave the board for the code once the analyst moves.
    new MutationObserver(() => this.moved()).observe($("name"), { childList: true, characterData: true, subtree: true });
    // The debugger's state, and the view, as they change.
    new MutationObserver(() => { this.debugState(); this.context(); this.idle(); }).observe(document.body, { attributes: true, attributeFilter: ["data-session", "data-view"] });
    new MutationObserver(() => this.debugState()).observe($("run"), { attributes: true, childList: true, subtree: true, characterData: true });
    // Panes come and go as the dock is drawn; their contents change.
    let soon = 0;
    new MutationObserver(() => { if (!soon) soon = requestAnimationFrame(() => { soon = 0; this.idle(); }); }).observe($("dockhost"), { childList: true, subtree: true });
    for (const e of ["pointerup", "keyup"]) addEventListener(e, () => requestAnimationFrame(() => requestAnimationFrame(() => this.reasons())));
    this.context();
    this.debugState();
  }

  // ---- the status bar ----

  /** At the left of the status bar: where the file is read, how far the
      analysis is, and what kind of program it is. */
  band() {
    const lamp = el("i", "os-lamp");
    this.s = { lamp, word: el("b", "os-word", "Ready"), bar: el("span", "os-bar", el("i")), format: el("b", "", ""), arch: el("b", "", "") };
    const state = el("span", "os-cell os-state", lamp, this.s.word, this.s.bar);
    state.setAttribute("role", "status");
    state.setAttribute("aria-live", "polite");
    const session = el("span", "os-cell os-session", el("b", "", "Local"));
    session.title = "repX reads the file on this computer and sends nothing anywhere.";
    this.s.where = session.firstChild;
    const kind = el("span", "os-cell os-kind", this.s.format, this.s.arch);
    kind.title = "The file's format, and the processor it is for";
    const box = el("div", "", state, session, kind);
    box.id = "ops-status";
    box.setAttribute("role", "group");
    box.setAttribute("aria-label", "Session status");
    $("foot").prepend(box);
    this.setState("standby");
  }

  clock() {
    // Served by repx gui on this computer, or running inside the page.
    const where = this.ui.server() || !this.ui.info() ? "Local" : "In the browser";
    if (this.s.where.textContent !== where) this.s.where.textContent = where;
    if (this.mode === "analyzing") this.s.word.textContent = `Analyzing, ${Math.floor((Date.now() - this.since) / 1000)} s`;
  }

  /** standby, analyzing, survey (with k of n), complete or degraded. */
  setState(mode, k = 0, n = 0) {
    this.mode = mode;
    const sig = { standby: "idle", analyzing: "live", survey: "live", complete: "nominal", degraded: "caution" }[mode];
    this.s.lamp.dataset.s = sig;
    this.s.bar.parentElement.dataset.s = mode;
    this.s.word.textContent = { standby: "Ready", analyzing: "Analyzing", survey: `Survey ${k}/${n}`, complete: "Analyzed", degraded: "Analyzed in part" }[mode];
    this.s.bar.firstChild.style.width = mode === "survey" ? `${Math.round((k / Math.max(1, n)) * 100)}%` : mode === "complete" || mode === "degraded" ? "100%" : "0%";
    this.s.bar.parentElement.title = {
      standby: "No file is open.", analyzing: "repX is reading the file and finding its functions.",
      survey: "Gathering the overview: sections, entropy, findings and what the analyzers found.",
      complete: "The file is analyzed and the overview is current.", degraded: "The file is analyzed; some readings aren't available for this file.",
    }[mode];
  }

  /** A file is being read. */
  busy() {
    this.since = Date.now();
    this.setState("analyzing");
    this.clock();
  }

  /** The file couldn't be opened, or opening is over. */
  done() {
    if (this.mode !== "analyzing") return;
    // Still analyzing when opening is over: the file wasn't opened.
    this.setState(this.info ? "complete" : "standby");
  }

  /** Back to the opening screen: nothing is open. */
  closed() {
    this.info = null;
    this.board.reset();
    this.setState("standby");
    for (const k of ["format", "arch"]) this.s[k].textContent = "";
    if ($("where")) $("where").textContent = "";
    this.tele(null);
    this.context();
  }

  /** A file has opened and its first function is about to load. */
  opening(i) {
    // Recent places are addresses in one file.
    if (this.info?.hash !== i.hash) this.recent = [];
    this.info = i;
    this.s.format.textContent = clean(i.format);
    this.s.arch.textContent = clean(i.arch);
    this.tele(i);
    this.context();
    this.waitFor = i.start || null;
  }

  /** The file and its first function are open: survey it. */
  async loaded(i) {
    this.waitFor = null;
    await this.board.survey(i);
  }

  /** The survey's progress, from board.js. */
  progress(k, n, failed) {
    if (k < n) this.setState("survey", k, n);
    else this.setState(failed ? "degraded" : "complete");
  }

  moved() {
    const f = this.ui.fn();
    if (!f) return;
    if (!this.recent.length || this.recent[0].addr !== f.addr) this.recent = [{ addr: f.addr, name: f.name }, ...this.recent.filter((r) => r.addr !== f.addr)].slice(0, 6);
    // The first function of a new file loads behind the board; any other
    // brings the code forward.
    if (this.waitFor) { if (f.addr === this.waitFor) this.waitFor = null; return; }
    const dock = this.ui.dock(), beside = dock.visible("overview") && dock.where("overview")?.t;
    const code = beside && ["program", "listing"].find((p) => beside.includes(p));
    if (code) dock.show(code);
  }

  // ---- telemetry ----

  telemetry() {
    const g = () => el("i", "ot-gauge", el("i"));
    this.t = {
      funcs: el("b", "", "—"), named: el("small", "", ""), xrefs: el("b", "", "—"), cov: el("b", "", "—"), gauge: g(),
      warn: el("b", "", "—"), notes: el("small", "", ""), dbg: el("b", "", "Idle"), dlamp: el("i", "os-lamp"),
    };
    const t = this.t;
    const box = el("div", "",
      cell("funcs", "Functions", t.funcs, t.named), cell("xrefs", "References", t.xrefs), cell("cov", "Coverage", t.cov, t.gauge),
      cell("warn", "Warnings", t.warn, t.notes), cell("dbg", "Debugger", t.dlamp, t.dbg));
    box.id = "ops-tele";
    box.setAttribute("role", "group");
    box.setAttribute("aria-label", "Telemetry");
    box.querySelector('[data-k="funcs"]').title = "Functions found, and how many have names";
    box.querySelector('[data-k="xrefs"]').title = "Cross-references found: calls, jumps and data uses";
    box.querySelector('[data-k="cov"]').title = "How much of the code lies inside a function";
    box.querySelector('[data-k="warn"]').title = "Findings marked as warnings, and notices";
    box.querySelector('[data-k="dbg"]').title = "The debugger's state";
    for (const k of ["warn", "cov"]) box.querySelector(`[data-k="${k}"]`).addEventListener("click", () => this.ui.dock().show(k === "warn" ? "findings" : "overview"));
    $("foot").prepend(box);
    this.tele(null);
  }

  /** The readings that come with the file. */
  tele(i) {
    const t = this.t;
    tick(t.funcs, i ? i.functions : null);
    t.named.textContent = i ? `${(i.named ?? 0).toLocaleString()} named` : "";
    tick(t.xrefs, i ? i.xrefs ?? null : null);
    if (!i) {
      tick(t.cov, null); tick(t.warn, null);
      t.notes.textContent = "";
      t.gauge.style.setProperty("--v", 0);
      delete t.cov.parentElement.dataset.s;
      delete t.warn.parentElement.dataset.s;
    }
    for (const c of document.querySelectorAll("#ops-tele .os-cell")) c.classList.toggle("off", !i && c.dataset.k !== "dbg");
  }

  /** Coverage and warnings, once the survey has them. */
  readings({ coverage, warn, notice }) {
    const t = this.t;
    if (coverage != null) {
      tick(t.cov, Math.round(coverage * 100), (n) => `${n}%`);
      t.gauge.style.setProperty("--v", coverage);
      t.cov.parentElement.dataset.s = coverage >= 0.8 ? "nominal" : coverage >= 0.5 ? "caution" : "alert";
    }
    if (warn != null) {
      tick(t.warn, warn);
      t.notes.textContent = notice ? `+${notice} notice${notice === 1 ? "" : "s"}` : "";
      t.warn.parentElement.dataset.s = warn ? "caution" : "nominal";
    }
  }

  debugState() {
    const mode = document.body.dataset.session, on = $("lamp")?.dataset.on;
    const word = !mode ? "Idle" : `${mode[0].toUpperCase()}${mode.slice(1)}, ${{ go: "running", stop: "paused", end: "ended" }[on] || "ready"}`;
    if (this.t.dbg.textContent !== word) this.t.dbg.textContent = word;
    this.t.dlamp.dataset.s = !mode ? "idle" : on === "go" ? "live" : on === "end" ? "alert" : "caution";
  }

  // ---- toolbars ----

  /** Show the groups of tools that apply here, and say why the rest wait. */
  context() {
    const v = this.info || this.ui.info() ? this.ui.view() : "none";
    const want = new Set(CONTEXT[v] || CONTEXT.read);
    // Beside the whole program, the tools for data or for an operand.
    if (v === "program") want.delete(this.ui.onCode() ? "data" : "operand");
    if (document.body.dataset.session) want.add("debug");
    let changed = false;
    for (const g of document.querySelectorAll("#toolbar .group")) {
      const off = !want.has(g.dataset.bar);
      if (g.classList.contains("ctx-off") !== off) { g.classList.toggle("ctx-off", off); changed = true; }
    }
    const bar = $("toolbar");
    if (bar) bar.dataset.ctx = v;
    if (changed) this.ui.fit();
    this.reasons();
  }

  reasons() {
    for (const b of document.querySelectorAll("#toolbar .tool")) {
      const c = b.cmd;
      if (!c) continue;
      const key = c.keys ? ` (${keys(c.keys)})` : "";
      const name = c.name.replace("…", "");
      const why = b.disabled ? this.why(c, b.closest(".group")?.dataset.bar) : "";
      const text = why ? `${name}: ${why}${key}` : `${name}${key}`;
      if (b.opsTip === text) continue;
      b.opsTip = text;
      b.title = text;
      b.dataset.tip = text;
      if (why) b.setAttribute("aria-description", `Unavailable: ${why}`); else b.removeAttribute("aria-description");
    }
  }

  why(c, bar) {
    if (!this.ui.info() && !["newProject", "openProject", "open"].includes(c.id)) return "open a file first";
    if (WHY[c.id]) return WHY[c.id];
    if (bar === "debug" && !document.body.dataset.session) return BY_BAR.debug;
    if (BY_BAR[bar]) return BY_BAR[bar];
    if (!this.ui.fn()) return "open a function first";
    return "not available for what is selected";
  }

  // ---- panes ----

  /** Put an idle card over each pane that has nothing to show. */
  idle() {
    if (!this.ui.info()) return;
    const dock = this.ui.dock();
    for (const g of document.querySelectorAll("#dockhost .dock-group, #dockhost .dock-float")) {
      const tab = g.querySelector('.dock-tab[aria-selected="true"]') || (g.classList.contains("dock-float") ? g.querySelector(".dock-tab") : null);
      const body = g.querySelector(".dock-body");
      const id = g.classList.contains("dock-float") ? [...dock.panels.values()].find((p) => body?.contains(p.el))?.id : tab?.dataset.panel;
      if (!body || !id) continue;
      const panel = dock.panels.get(id)?.el;
      const empty = panel && this.isIdle(id, panel);
      const card = body.querySelector(":scope > .ops-idle");
      if (!empty) { if (card) card.remove(); continue; }
      if (card?.dataset.panel === id && card.dataset.recent === this.recentKey()) continue;
      card?.remove();
      body.append(this.idleCard(id, panel));
    }
  }

  recentKey() { return this.recent.map((r) => r.addr).join(","); }

  isIdle(id, panel) {
    if (DEBUG_PANES.has(id)) return !document.body.dataset.session;
    if (id === "listing2") return !panel.querySelector(".row");
    if (id === "overview" || panel.tagName === "CANVAS") return false;
    // A pane holding only its one-line note of what it would show.
    const kids = [...panel.children].filter((k) => !k.classList.contains("ops-idle"));
    if (!kids.length) return !panel.textContent.trim();
    return IDLE[id] && kids.length === 1 && kids[0].matches("p.dim");
  }

  idleCard(id, panel) {
    const p = this.ui.dock().panels.get(id);
    const [what, fill] = IDLE[id] || [panel.querySelector("p.dim")?.textContent || "This pane fills in when there is something to show.", []];
    const acts = fill.filter(([c]) => this.ui.available(c)).map(([c, label]) => {
      const b = el("button", "rx-key", label, this.ui.keysOf(c) ? el("kbd", "", keys(this.ui.keysOf(c))) : null);
      b.type = "button";
      b.addEventListener("click", () => this.ui.command(c));
      return b;
    });
    const places = this.recent.slice(0, 5).map((r) => {
      const b = el("button", "go", clean(r.name));
      b.type = "button";
      b.title = r.addr;
      b.addEventListener("click", () => this.ui.go(r.addr));
      return b;
    });
    const card = el("div", "ops-idle",
      el("div", "oi-head", icon(p.pic || "info"), el("b", "", p.title), el("span", "oi-state", DEBUG_PANES.has(id) ? "No session" : "Empty")),
      el("p", "oi-what", what),
      acts.length ? el("div", "oi-row", el("em", "", "To fill it"), ...acts, el("span", "oi-or", "or ", el("kbd", "", keys("Ctrl K")), " and a command's name")) : null,
      places.length ? el("div", "oi-row", el("em", "", "Recent"), ...places) : null);
    card.dataset.panel = id;
    card.dataset.recent = this.recentKey();
    card.setAttribute("role", "note");
    return card;
  }
}
