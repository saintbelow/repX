// Phase 4's windows: what the analyzers found. Classes from RTTI first, as
// IDA's ClassInformer and Ghidra's class view show them.
import { icon } from "./liquid.js";

const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null)); return e; };
const clean = (s) => String(s).replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "·");

export class Analyzers {
  /** `ui` gives ask(request, quiet), pane(id), jump(addr, text), show(id). */
  constructor(ui) { this.ui = ui; this.classFilter = ""; }

  head(pic, text, ...more) { return el("h2", "rx-label", icon(pic), text, ...more); }

  /** A filter box that keeps its focus while the window redraws. */
  filter(cls, placeholder, value, redo) {
    const input = el("input", cls);
    input.type = "search";
    input.placeholder = placeholder;
    input.setAttribute("aria-label", placeholder);
    input.value = value;
    input.addEventListener("input", () => {
      clearTimeout(this.timer);
      this.timer = setTimeout(async () => {
        await redo(input.value);
        const i = document.querySelector("." + cls);
        i?.focus();
        i?.setSelectionRange(i.value.length, i.value.length);
      }, 180);
    });
    return input;
  }

  // ---- classes, from RTTI ----

  async classes() {
    const box = this.ui.pane("classes");
    const r = await this.ui.ask({ do: "classes", filter: this.classFilter }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Open a file first."));
    const input = this.filter("cls-filter", "Filter: a class or a base", this.classFilter, async (v) => { this.classFilter = v; await this.classes(); });
    const by = new Map(r.rows.map((c) => [c.typeinfo, c]));
    const card = (c) => {
      const bases = c.bases.map((b) => {
        const known = by.get(b.typeinfo);
        const name = el("button", "go cls-base", clean(b.name));
        name.title = known ? "Show this class" : "Not in the list now";
        name.addEventListener("click", () => { this.classFilter = b.name; this.classes(); });
        return el("span", "cls-basewrap", b.virtual ? el("i", "dim", "virtual ") : null, b.public ? null : el("i", "dim", "private "), name, el("span", "dim", ` at ${b.offset}`));
      });
      const tables = c.vtables.map((v) => {
        const what = v.within ? `construction vtable in ${clean(v.within)}` : v.offset === "0" ? "vtable" : `vtable at ${v.offset}`;
        const slots = v.functions.map((f, k) => el("li", "", el("span", "dim mono", `[${k}] `), f.addr === "0x0" ? el("span", "dim", "pure virtual") : this.ui.jump(f.addr, clean(f.name))));
        const sum = el("summary", "", icon("tag"), " ", what, " ", this.ui.jump(v.start, v.addr.slice(2)), el("span", "dim", ` · ${v.functions.length} slot${v.functions.length === 1 ? "" : "s"}`));
        return el("details", "cls-vt", sum, el("ul", "cls-slots", ...slots));
      });
      return el("li", "cls-card",
        el("div", "cls-name", icon("struct"), el("b", "mono", clean(c.name)), el("span", "cls-kind", c.kind), this.ui.jump(c.typeinfo, "typeinfo")),
        bases.length ? el("div", "cls-bases", el("span", "dim", "derives from "), ...bases.flatMap((b, i) => (i ? [", ", b] : [b]))) : el("div", "dim cls-bases", "no bases"),
        ...tables);
    };
    const none = r.total ? "Nothing matches." : "No C++ classes: the file has no RTTI. It may be C, or C++ built without RTTI.";
    const count = `${r.rows.length.toLocaleString()}${this.classFilter ? ` of ${r.total.toLocaleString()}` : ""}`;
    box.replaceChildren(this.head("struct", `Classes · ${count}`), el("div", "actions", input), r.rows.length ? el("ul", "cls-list", ...r.rows.slice(0, 2000).map(card)) : el("p", "dim", none));
  }

  // ---- exceptions: try blocks and what they catch ----

  async exceptions() {
    const box = this.ui.pane("exceptions");
    const r = await this.ui.ask({ do: "exceptions", filter: this.ehFilter || "" }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Open a file first."));
    const input = this.filter("eh-filter", "Filter: a function or a type caught", this.ehFilter || "", async (v) => { this.ehFilter = v; await this.exceptions(); });
    const card = (t) => el("li", "cls-card eh-card",
      el("div", "cls-name", icon("exception"), this.ui.jump(t.function, clean(t.name)), el("span", "dim", `${t.ranges.length} range${t.ranges.length === 1 ? "" : "s"}`)),
      el("div", "cls-bases", el("span", "dim", "try "), ...t.ranges.flatMap(([a, b], i) => [i ? ", " : null, this.ui.jump(a, a.slice(2)), el("span", "dim", `–${b.slice(2)}`)])),
      t.landing !== "0x0" && !t.seh ? el("div", "cls-bases", el("span", "dim", "landing pad "), this.ui.jump(t.landing, t.landing.slice(2))) : null,
      t.cleanup && !t.seh ? el("div", "cls-bases dim", "cleanup only: destructors run, nothing is caught") : null,
      t.seh ? this.seh(t.seh) : null,
      el("ul", "cls-slots", ...t.catches.map((c) => el("li", "", el("span", "dim", "catch "), el("b", "", clean(c.type ?? "...")), c.handler !== "0x0" ? el("span", "", " → ", this.ui.jump(c.handler, c.handler.slice(2))) : null))));
    const none = r.total ? "Nothing matches." : "No exception data: nothing in this file is inside a try.";
    box.replaceChildren(this.head("exception", `Exceptions · ${r.rows.length}`), el("div", "actions", input), r.rows.length ? el("ul", "cls-list", ...r.rows.map(card)) : el("p", "dim", none));
  }

  // ---- what code hides: stack strings and functions found by hash, as
  // FLARE's FLOSS and shellcode_hashes ----
  async hidden() {
    const box = this.ui.pane("hidden");
    const r = await this.ui.ask({ do: "hidden" }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Open a file first."));
    const str = (x) => el("li", "cls-card hid-card",
      el("div", "cls-name", icon("string"), el("code", "mono hid-text", JSON.stringify(x.text)), x.wide ? el("span", "dim", "UTF-16") : null),
      el("div", "cls-bases", el("span", "dim", "built at "), this.ui.jump(x.addr, x.addr.slice(2)), el("span", "dim", " in "), this.ui.jump(x.function, clean(x.name))));
    const hash = (h) => el("li", "cls-card hid-card",
      el("div", "cls-name", icon("function"), el("b", "", clean(h.api)), el("span", "dim", ` · ${h.algorithm}`)),
      el("div", "cls-bases", el("code", "mono", h.value), el("span", "dim", " at "), this.ui.jump(h.addr, h.addr.slice(2)),
        h.name ? el("span", "", el("span", "dim", " in "), this.ui.jump(h.function, clean(h.name))) : null));
    box.replaceChildren(this.head("eye", `Hidden · ${r.strings.length + r.hashes.length}`),
      el("p", "dim", "Strings code builds on its stack a piece at a time, which a strings search can't see, and functions it finds by a hash of their name rather than importing them."),
      el("h3", "rx-label", `Stack strings · ${r.strings.length}`),
      r.strings.length ? el("ul", "cls-list", ...r.strings.map(str)) : el("p", "dim", "None."),
      el("h3", "rx-label", `Functions found by hash · ${r.hashes.length}`),
      r.hashes.length ? el("ul", "cls-list", ...r.hashes.map(hash)) : el("p", "dim", "None."));
  }

  // ---- Rust panic locations: where each function is in the source ----
  async panics() {
    const box = this.ui.pane("panics");
    const r = await this.ui.ask({ do: "panics", filter: this.panicFilter || "" }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Open a file first."));
    const input = this.filter("panic-filter", "Filter: a file or a function", this.panicFilter || "", async (v) => { this.panicFilter = v; await this.panics(); });
    const file = (f) => el("details", "cls-vt panic-file", el("summary", "", icon("file"), " ", el("b", "", clean(f.file)), el("span", "dim", ` · ${f.count}`)),
      el("ul", "cls-slots", ...f.locations.map((l) => el("li", "", this.ui.jump(l.addr, `${l.line}:${l.col}`),
        ...l.uses.flatMap((u, i) => [el("span", "dim", i ? ", " : " · "), this.ui.jump(u.at, clean(u.name))])))));
    const none = r.total ? "Nothing matches." : "No Rust panic locations.";
    box.replaceChildren(this.head("file", `Panic locations · ${r.total}`),
      el("p", "dim", "Rust keeps the file, line and column of every place code can panic, so even a stripped program says where each function is in the source."),
      el("div", "actions", input), r.rows.length ? el("div", "", ...r.rows.map(file)) : el("p", "dim", none));
    const only = box.querySelector(".panic-file");
    if (r.rows.length === 1 && only) only.open = true;
  }

  // A Windows __try: its __except filter and block, or its __finally.
  seh(s) {
    if (s.kind === "finally") return el("div", "cls-bases seh", el("b", "", "__finally "), this.ui.jump(s.handler, clean(s.handlerName)));
    const said = { 1: "1: always handled", 0: "0: passed on", "-1": "-1: retried" };
    const filter = s.constant != null ? el("span", "dim", said[s.constant] ?? s.constant) : this.ui.jump(s.filter, clean(s.filterName));
    return el("div", "cls-bases seh", el("b", "", "__except "), "(", filter, ") ", el("span", "dim", "block "), this.ui.jump(s.block, s.block.slice(2)));
  }

  // ---- constants: hashes, checksums, ciphers and random numbers, as
  // IDA's FindCrypt ----
  async constants() {
    const box = this.ui.pane("consts");
    const r = await this.ui.ask({ do: "constants" }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Open a file first."));
    const use = (u) => el("li", "cls-card const-card",
      el("div", "cls-name", icon("key"), el("b", "", clean(u.what))),
      el("div", "cls-bases", el("code", "mono", u.value), el("span", "dim", " at "), this.ui.jump(u.addr, u.addr.slice(2)),
        u.name ? el("span", "", el("span", "dim", " in "), this.ui.jump(u.function, clean(u.name))) : null));
    const table = (t) => el("li", "cls-card const-card",
      el("div", "cls-name", icon("hash"), el("b", "", clean(t.what))),
      el("div", "cls-bases", el("span", "dim", "at "), this.ui.jump(t.addr, t.addr.slice(2)),
        ...(t.readers.length ? [el("span", "dim", " · read by "), ...t.readers.flatMap((f, i) => [i ? ", " : null, this.ui.jump(f.addr, clean(f.name))])] : [])));
    const n = r.uses.length + r.tables.length;
    box.replaceChildren(this.head("key", `Constants · ${n}`),
      el("p", "dim", "The magic numbers of hashes, checksums, ciphers and random number generators where code uses them, and their tables in data."),
      n ? el("ul", "cls-list", ...r.tables.map(table), ...r.uses.map(use)) : el("p", "dim", "No known constants."));
  }

  // ---- the script console: JavaScript with a repx object, as IDA's
  // Script command and Ghidra's console ----

  script() {
    const box = this.ui.pane("script");
    if (box.querySelector(".sc-code")) return;
    const code = el("textarea", "sc-code mono");
    code.spellcheck = false;
    code.setAttribute("aria-label", "Script");
    code.value = this.ui.kept()?.scriptDraft ?? `// repx.ask(request) sends any workbench request; print() writes below.
const fs = await repx.functions();
print(\`\${fs.length} functions; the biggest:\`);
for (const f of fs.sort((a, b) => b.size - a.size).slice(0, 5)) print(f.addr, f.name, f.size);`;
    const out = el("pre", "sc-out mono");
    out.setAttribute("aria-label", "Script output");
    const run = el("button", "rx-key primary", icon("go"), "Run");
    run.title = "Ctrl Enter";
    const saved = el("div", "sc-saved");
    const paintSaved = () => {
      const all = this.ui.kept()?.scripts || {};
      saved.replaceChildren(...Object.keys(all).sort().map((n) => {
        const b = el("button", "go", n);
        b.addEventListener("click", () => { code.value = all[n]; });
        return b;
      }));
    };
    const save = el("button", "rx-key", icon("save"), "Keep as…");
    save.addEventListener("click", () => this.ui.prompt("A name for this script", "", (n) => {
      if (!n.trim()) return;
      this.ui.keep({ scripts: { ...(this.ui.kept()?.scripts || {}), [n.trim()]: code.value } });
      paintSaved();
    }));
    const clear = el("button", "rx-key", icon("close"), "Clear");
    clear.addEventListener("click", () => out.replaceChildren());
    run.addEventListener("click", () => this.run(code.value, out));
    code.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); this.run(code.value, out); } });
    code.addEventListener("input", () => { clearTimeout(this.draftTimer); this.draftTimer = setTimeout(() => this.ui.keep({ scriptDraft: code.value }), 500); });
    paintSaved();
    box.replaceChildren(this.head("terminal", "Script"), code, el("div", "actions", run, save, clear), saved, out);
  }

  /** The sandbox scripts run in: script.html in an iframe of its own origin. */
  sandbox() {
    if (this.frame?.isConnected) return this.ready;
    const f = el("iframe", "sc-frame");
    f.setAttribute("sandbox", "allow-scripts");
    f.title = "Script sandbox";
    f.hidden = true;
    f.src = "script.html";
    this.frame = f;
    this.runs = new Map();
    this.ready = new Promise((ok) => { this.ok = ok; });
    if (!this.listening) {
      this.listening = true;
      addEventListener("message", (e) => this.heard(e));
    }
    document.body.append(f);
    return this.ready;
  }

  /** What the sandbox says: it's ready, a line to print, a call to repX, or
      that a script ended. Only messages from the sandbox count. */
  async heard(e) {
    if (!this.frame || e.source !== this.frame.contentWindow) return;
    const m = e.data || {};
    if (m.kind === "ready") return this.ok();
    const r = this.runs.get(m.id);
    if (m.kind === "print" && r) return r.line("", m.line);
    if (m.kind === "done" && r) {
      if (m.error) r.line("sc-error", m.error);
      else if (m.result !== undefined) r.line("sc-result", m.result);
      this.runs.delete(m.id);
      return r.done();
    }
    if (m.kind !== "call") return;
    const answer = (value, error) => this.frame.contentWindow.postMessage({ kind: "answer", n: m.n, value, error }, "*");
    try { answer(await this.call(m.what, m.args || [])); } catch (err) { answer(undefined, String(err?.message || err)); }
  }

  /** The calls a script can make: any workbench request, and shortcuts. */
  async call(what, args) {
    const ask = async (r) => { const v = await this.ui.ask(r, true); if (v?.error) throw new Error(v.error); return v; };
    switch (what) {
      case "ask": if (!args[0] || typeof args[0] !== "object") throw new Error("ask takes a request, like { do: 'info' }"); return ask(args[0]);
      case "info": return ask({ do: "info" });
      case "functions": return (await ask({ do: "list", what: "functions", filter: args[0] || "" })).rows;
      case "strings": return (await ask({ do: "list", what: "strings", filter: args[0] || "" })).rows;
      case "imports": return (await ask({ do: "list", what: "imports", filter: args[0] || "" })).rows;
      case "locate": return (await ask({ do: "locate", q: String(args[0]) })).addr;
      case "decompile": return (await ask({ do: "function", addr: String(args[0]) })).pseudo.map((l) => l.t).join("\n");
      case "rename": return this.ui.edit({ do: "rename", addr: String(args[0]), name: String(args[1]) });
      case "comment": return this.ui.edit({ do: "comment", addr: String(args[0]), text: String(args[1]) });
      case "go": return this.ui.go(String(args[0]));
      default: throw new Error(`repx.${what} isn't something scripts can do: ask, info, functions, strings, imports, locate, decompile, rename, comment, go`);
    }
  }

  /** Run a script in the sandbox; what it returns is printed too. */
  async run(source, out = this.ui.pane("script").querySelector(".sc-out")) {
    const line = (cls, text) => { out.append(el("div", cls, text)); out.scrollTop = out.scrollHeight; };
    await this.sandbox();
    const id = ++this.count || (this.count = 1);
    return new Promise((done) => {
      this.runs.set(id, { line, done });
      this.frame.contentWindow.postMessage({ kind: "run", id, code: source }, "*");
    });
  }

  /** File ▸ Script file: pick a .js file and run it. */
  scriptFile() {
    const f = el("input");
    f.type = "file";
    f.accept = ".js,.txt";
    f.hidden = true;
    document.body.append(f);
    f.addEventListener("change", async () => {
      f.remove();
      if (!f.files[0]) return;
      this.ui.show("script");
      this.script();
      const out = this.ui.pane("script").querySelector(".sc-out");
      out.append(el("div", "sc-file", `▸ ${f.files[0].name}`));
      await this.run(await f.files[0].text(), out);
    });
    f.click();
  }
}
