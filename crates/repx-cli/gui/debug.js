// The debugger panel: live processes and emulation behind one set of controls.
// Every command goes to the engine and comes back as a complete state.

import { enter, stagger, toast } from "./liquid.js";
import { play } from "./sound.js";

/** What each command sounds like as it starts; the result may add a breakpoint or an exit. */
const SOUND = { go: "run", out: "run", to: "run", step: "step", over: "step", back: "back", rewind: "back", pause: "pause", seek: "dial" };

const $ = (id) => document.getElementById(id);
const hex = (n) => "0x" + BigInt(n).toString(16);

export class Debugger {
  /** `ui` is what the workspace offers: ask, go, el, jump, clean, VList, show, changed, prompt. */
  constructor(ui) {
    Object.assign(this, { ui, s: null, stops: new Set(), dumpAt: null, dumpOld: new Map(), running: false, next: null });
    // For the debugger's other windows (debugwin.js): told of every state;
    // breakpoints made before starting; how to start; a register's menu.
    Object.assign(this, { listeners: [], pending: [], options: () => ({}), regMenu: null, regSel: null, stackAt: null });
    const { el, clean, VList } = ui;
    this.stack = new VList($("stack"), (r) => el("div", "", el("span", "a", r.addr.slice(2) + "  "), el("span", "", r.value.slice(2).padStart(16) + "  "), el("span", r.note.startsWith('"') ? "str" : "label", clean(r.note))), (i, how) => { this.stack.select(i); if (how === "follow") this.dump(this.stack.rows[i].value); });
    this.mem = new VList($("dump"), (r) => el("div", "", el("span", "a", r.a + "  "), ...(r.b ? r.b : [el("span", "dim", "not mapped")]), r.text ? el("span", "", "  ") : null, ...(r.text || [])), (i) => this.mem.select(i));
    // These play their own sound, so the button's click stays quiet.
    for (const b of document.querySelectorAll("#run [data-act]")) { b.dataset.sound = ""; b.addEventListener("click", () => this.act(b.dataset.act)); }
    for (const r of document.querySelectorAll("#start [name=how]")) r.addEventListener("change", () => this.describe());
    $("start").addEventListener("submit", (e) => { e.preventDefault(); this.start(); });
    $("answer").addEventListener("submit", (e) => { e.preventDefault(); this.act("answer", { value: $("answer-value").value.trim() || "0" }); });
    $("dump-go").addEventListener("submit", (e) => { e.preventDefault(); const v = $("dump-at").value.trim(); const r = this.s?.registers?.find((r) => r.name === v); this.dump(r ? r.value : v); });
    // Dragging asks for the latest position only.
    let want = null, seeking = false;
    $("time").addEventListener("input", async () => {
      want = $("time").value;
      if (seeking) return;
      seeking = true;
      while (want !== null) { const count = want; want = null; await this.act("seek", { count }); }
      seeking = false;
    });
  }

  get active() { return !!this.s; }
  how() { return document.querySelector("#start [name=how]:checked").value; }

  /** Set the start form up for the open file and function. */
  describe() {
    const { info, fn } = this.ui.open(), launch = document.querySelector("#start [value=launch]"), connect = document.querySelector("#start [value=connect]");
    launch.disabled = !info.launchable;
    connect.disabled = !this.ui.server;
    $("launch-note").textContent = info.launchable ? `Starts ${info.title} on this computer, stopped at its entry point. Only run programs you trust here.` : !this.ui.server ? "Needs the installed repX; a web page can't start programs." : "Open it by path, with repx gui FILE, and only for programs made for this system.";
    if (document.querySelector("#start [name=how]:checked").disabled) document.querySelector("#start [value=emulate]").checked = true;
    const how = this.how();
    $("start-label").textContent = how === "emulate" ? `Arguments for ${fn?.name || "the function"}` : how === "launch" ? "Command-line arguments" : "Server address";
    $("start-input").placeholder = how === "emulate" ? "numbers, such as 0x10 5" : how === "launch" ? "none" : "127.0.0.1:1234";
    $("start-go").lastElementChild.textContent = how === "emulate" ? `Emulate ${fn?.name || ""}` : how === "launch" ? `Run ${info.title}` : "Connect";
    this.breakpoints();
  }

  async start(how = this.how()) {
    const line = $("start-input").value.trim(), { fn } = this.ui.open();
    const ask = { emulate: { addr: fn?.addr, args: line.split(/[\s,]+/).filter(Boolean) }, launch: { line }, connect: { to: line } }[how];
    $("start-error").textContent = "";
    $("output").textContent = "";
    this.dumpAt = null;
    this.stackAt = null;
    const points = this.pending, plain = [...this.stops].filter((a) => !points.some((p) => p.addr === a));
    await this.act(how, { ...ask, ...this.options(), breakpoints: plain, points });
  }

  /** Carry out commands in the order given. While the program runs, only
      pausing and ending make sense. */
  act(act, more = {}) {
    if (this.running) { if (act === "pause" || act === "stop") this.next = act; return this.line; }
    return (this.line = (this.line || Promise.resolve()).then(() => this.run(act, more)));
  }

  async run(act, more) {
    try {
      if (SOUND[act]) play(SOUND[act]);
      let s = await this.ui.ask({ do: "debug", act, ...more });
      this.render(s);
      while ((this.running = s.status === "running")) {
        await new Promise((r) => setTimeout(r));
        const next = this.next || "poll";
        this.next = null;
        s = await this.ui.ask({ do: "debug", act: next });
        if (s.status !== "running" || s.output) this.render(s);
      }
      if (s.status === "ended") play("exit");
      else if (s.status === "stopped" && /breakpoint/i.test(s.reason || "") && !SOUND[act]?.match(/step|back|dial/)) play("break");
    } catch (e) {
      if (!this.s) $("start-error").textContent = e.message;
      else toast(e.message, { icon: "warn", kind: "bad" });
    } finally { this.running = false; this.next = null; }
  }

  async toggle(addr) {
    if (!addr) return;
    if (this.s && this.s.status !== "ended") await this.act("break", { addr });
    else { if (!this.stops.delete(addr)) this.stops.add(addr); this.breakpoints(); this.ui.changed(); }
  }

  breakpoints() {
    const { el, jump } = this.ui, rows = [...this.stops].sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : 1));
    $("stop-rows").replaceChildren(...rows.map((a) => { const x = el("button", "go", "remove"); x.addEventListener("click", () => this.toggle(a)); x.style.float = "right"; return el("li", "", x, jump(a, a)); }));
    if (!rows.length) $("stop-rows").append(el("li", "dim", "None. Click the margin beside an instruction, or press F2."));
  }

  reset() { this.s = null; this.stops.clear(); delete document.body.dataset.session; $("run").hidden = $("dock").hidden = true; }

  render(s) {
    const { el, clean, jump } = this.ui;
    if (!s.mode) { this.s = null; delete document.body.dataset.session; $("run").hidden = $("dock").hidden = true; this.describe(); this.ui.changed(); for (const f of this.listeners) f(null); return; }
    const was = this.s, docked = $("dock").hidden;
    this.s = { ...(s.status === "running" ? was : {}), ...s };
    document.body.dataset.session = s.mode;
    $("run").hidden = false;
    $("lamp").dataset.on = { running: "go", stopped: "stop", ended: "end" }[s.status];
    $("mode").textContent = s.mode;
    $("reason").textContent = $("reason").title = s.status === "running" ? "running" : s.reason;
    $("took").textContent = s.status === "running" || !s.took_us ? "" : s.took_us < 1000 ? `${s.took_us} µs` : `${(s.took_us / 1000).toFixed(1)} ms`;
    const emulated = s.mode !== "live", on = (a, v) => { const b = document.querySelector(`#run [data-act=${a}]`); b.disabled = !v; };
    for (const a of ["go", "step", "over", "out"]) on(a, s.status === "stopped");
    on("pause", s.status === "running"); on("back", emulated && s.count > 0); on("rewind", emulated && s.count > 0);
    on("fork", s.status === "stopped");
    document.querySelector("#run [data-act=fork]").hidden = s.mode !== "live";
    document.querySelector("#run [data-act=rejoin]").hidden = s.mode !== "forked";
    $("time-keys").hidden = $("timeline").hidden = !emulated;
    if (emulated) { const t = $("time"); t.max = s.furthest; if (document.activeElement !== t || t.value > s.furthest) t.value = s.count; $("step-now").textContent = s.count.toLocaleString(); $("step-end").textContent = s.furthest.toLocaleString(); }
    $("answer").hidden = !s.import;
    if (s.import) $("answer-label").textContent = `${s.import} is in another library. It should return`;
    if (s.output) { $("output").append(clean(s.output).replaceAll("·\n", "\n")); $("output").scrollTop = 1e9; }
    this.stops = new Set(s.breakpoints);
    this.breakpoints();
    if (s.registers) {
      // A flag flips when clicked.
      const FLAG = { sign: "sf", zero: "zf", carry: "cf", overflow: "of", n: "nf", z: "zf", c: "cf", v: "vf" };
      $("flags").replaceChildren(...Object.entries(s.flags || {}).map(([n, v]) => { const b = el("button", "flag" + (v ? " on" : ""), n); b.title = `Click to set ${n} to ${v ? 0 : 1}`; b.addEventListener("click", () => this.act("flag", { name: FLAG[n] || n })); return b; }));
      $("reg-rows").replaceChildren(...s.registers.map((r) => {
        const row = el("tr", r.changed ? "changed" : "", el("td", "", r.name), el("td", "", r.value), el("td", "", clean(r.note)));
        row.title = `${r.name} = ${r.value}${r.note ? "  " + clean(r.note) : ""}\nClick to see memory there; double-click to change it`;
        row.addEventListener("click", () => { this.regSel = r.name; this.dump(r.value); });
        row.addEventListener("contextmenu", (e) => { if (!this.regMenu) return; e.preventDefault(); this.regSel = r.name; this.regMenu(r, { x: e.clientX, y: e.clientY }); });
        row.addEventListener("dblclick", () => this.ui.prompt(`New value for ${r.name}`, r.value, async (v) => { const x = await this.ui.ask({ do: "debug", act: "set", register: r.name, value: v }); this.render(x); }));
        return row;
      }));
      $("frames").replaceChildren(...s.frames.map((f) => el("li", "", f.here ? jump(f.addr, f.name || f.addr) : el("span", "dim", clean(f.name || f.addr)))));
      if (this.stackAt) this.followStack(this.stackAt, true); else this.stack.set(s.stack);
      this.dump(this.dumpAt || s.stack[0]?.addr, true);
    }
    $("dock").hidden = !s.registers && !was;
    for (const f of this.listeners) f(this.s);
    if (!was) { enter($("run"), { y: -22 }); if (docked && !$("dock").hidden) enter($("dock"), { y: 90 }); stagger([$("regs"), $("chain"), $("stops")], 70, { x: 40, y: 0 }); }
    this.ui.changed(s);
  }

  /** Show the stack from an address, and keep it there (locked) until
      `null` brings back following the stack pointer. */
  async followStack(at, quiet) {
    this.stackAt = at;
    if (!at) { if (this.s?.stack) this.stack.set(this.s.stack); return; }
    let r;
    try { r = await this.ui.ask({ do: "debug", act: "pointers", addr: at, count: 64 }, quiet); } catch { return; }
    this.stack.set(r.rows.filter((x) => x.value).map((x) => ({ addr: x.addr, value: x.value, note: x.note || "" })));
  }

  /** Show memory; bytes that changed since the last look at it stand out. */
  async dump(at, quiet) {
    if (!at) return;
    const { el } = this.ui;
    let r;
    try { r = await this.ui.ask({ do: "debug", act: "memory", addr: at, len: 512 }, quiet); } catch { return; }
    if (this.dumpAt !== at) this.dumpOld.clear();
    this.dumpAt = at;
    if (document.activeElement !== $("dump-at")) $("dump-at").value = at;
    const old = this.dumpOld, now = new Map(), base = BigInt(r.addr);
    const top = this.mem.root.scrollTop;
    this.mem.set(r.rows.map((row, k) => {
      const a = (base + BigInt(k * 16)).toString(16);
      if (!row) return { a };
      now.set(a, row);
      const b = row.match(/../g), was = old.get(a);
      const fresh = (i) => was && was.slice(i * 2, i * 2 + 2) !== b[i];
      return { a, b: b.map((x, i) => el("span", fresh(i) ? "fresh" : shade(x), x + (i === 7 ? "  " : " "))), text: b.map((x, i) => { const c = parseInt(x, 16); return el("span", fresh(i) ? "fresh" : shade(x), c >= 32 && c < 127 ? String.fromCharCode(c) : "."); }) };
    }));
    this.mem.root.scrollTop = quiet ? top : 0;
    this.dumpOld = now;
  }

  /** Live values of the registers an instruction names. */
  hint(ops) {
    if (!this.s?.registers) return "";
    const values = new Map(this.s.registers.map((r) => [r.name, r]));
    const names = new Set([...ops.matchAll(/\b(?:[xw]\d+|sp|[re][a-ds][xip]|[re][sd]i|r\d+)\b/g)].map((m) => m[0].replace(/^w/, "x")).map((n) => (values.has(n) ? n : n.replace(/^e/, "r"))));
    return [...names].filter((n) => values.has(n)).slice(0, 3).map((n) => { const r = values.get(n); return `${n}=${r.value}${r.note.startsWith('"') ? " " + r.note.slice(0, 22) : ""}`; }).join("  ");
  }
}

/** A colour class for a byte: zero, printable, control, high, all ones. */
export const shade = (x) => { const c = parseInt(x, 16); return c === 0 ? "b0" : c === 255 ? "b4" : c >= 32 && c < 127 ? "b1" : c < 32 || c === 127 ? "b2" : "b3"; };
export { hex };
