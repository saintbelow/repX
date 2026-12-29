// Projects, types, search, bookmarks, the call tree, findings and export, for
// the workspace in app.js. Like the rest of the page, this only shows what the
// workbench in Rust works out; text from the binary is always set as text.
import { enter, icon, menu, openDialog, toast } from "./liquid.js";
import { AREAS, FEATURES, TARGETS } from "./catalog.js";

const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null)); return e; };
const clean = (s) => String(s).replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "·");
const when = (secs) => (secs ? new Date(secs * 1000).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" }) : "");

/** Save text as a file the browser downloads. */
export function download(name, text, type = "text/plain") {
  // In the desktop window, the window asks where to save it.
  const shell = window.webkit?.messageHandlers?.repx;
  if (shell) {
    const r = new FileReader();
    r.onload = () => shell.postMessage(JSON.stringify({ do: "save", name, data: String(r.result).split(",")[1] || "" }));
    r.readAsDataURL(new Blob([text], { type }));
    return;
  }
  const a = el("a"), url = URL.createObjectURL(new Blob([text], { type }));
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/** A dialog with a title, content and buttons: [label, act, primary]. */
export function dialog(title, kids, buttons) {
  const d = el("dialog", "sheet wide"), foot = el("div", "actions"), err = el("p", "error");
  err.setAttribute("role", "alert");
  for (const [label, act, primary] of buttons) {
    const b = el("button", "rx-key" + (primary ? " primary" : ""), label);
    b.type = "button";
    b.addEventListener("click", async () => {
      if (!act) return d.close();
      try { if ((await act()) !== false) d.close(); } catch (e) { err.textContent = e.message; }
    });
    foot.append(b);
  }
  d.append(el("h2", "rx-label", title), ...kids, err, foot);
  d.addEventListener("close", () => setTimeout(() => d.remove(), 400));
  document.body.append(d);
  openDialog(d, null);
  return d;
}

export class Work {
  /**
   * `ui` gives what app.js knows: ask, api(), go, fn(), sel(), reload(),
   * status, jump, button, prompt, pane(name) for a panel's box, show(name)
   * to bring one forward, showFile(info), welcome(), projectChanged(p) and
   * undoPatch().
   */
  constructor(ui) {
    this.ui = ui;
    this.project = null;
    this.results = null;
    this.done = []; // what Ctrl Z undoes: "edit" or "patch", newest last
  }

  // ---- projects ----

  get canProject() { return !!this.ui.api()?.server; }

  async projects() { return this.ui.api().projects(); }

  async refreshProject() {
    if (!this.canProject) return;
    const p = await this.projects().catch(() => null);
    this.project = p?.current || null;
    this.ui.projectChanged(this.project);
  }

  async act(request) {
    const r = await this.ui.api().project(request);
    if (r.error) throw new Error(r.error);
    this.project = r.current;
    this.ui.projectChanged(this.project);
    if (r.info) await this.ui.showFile(r.info); else if (request.act !== "rename") this.ui.welcome();
    return r;
  }

  newProject() {
    const name = el("input", "rx-field");
    name.placeholder = "Firmware 2.1, Malware case 17…";
    name.setAttribute("aria-label", "Project name");
    const d = dialog("New project", [
      el("p", "dim", "A project keeps several files, and everything you work out about them, in one folder you can copy or share."),
      el("label", "", "Name", name),
    ], [["Cancel"], ["Create", async () => {
      await this.act({ act: "new", name: name.value });
      toast(`Project ${clean(name.value.trim())} created. Add files to it with Open.`, { icon: "project", kind: "good" });
    }, true]]);
    name.addEventListener("keydown", (e) => { if (e.key === "Enter") d.querySelector(".primary").click(); });
    setTimeout(() => name.focus(), 50);
  }

  async openProject() {
    const p = await this.projects();
    const path = el("input", "rx-field");
    path.placeholder = "or a project folder's path";
    path.setAttribute("aria-label", "Project folder");
    const list = el("ul", "picks");
    let d;
    for (const w of p.projects) {
      const b = el("button", "pick", icon("project"), el("b", "", clean(w.name)), el("span", "dim", `${w.count} file${w.count === 1 ? "" : "s"} · ${when(w.created)}`), el("span", "dim mono", clean(w.dir)));
      b.type = "button";
      b.addEventListener("click", async () => { try { await this.act({ act: "open", dir: w.dir }); d.close(); } catch (e) { d.querySelector(".error").textContent = e.message; } });
      list.append(el("li", "", b));
    }
    if (!p.projects.length) list.append(el("li", "dim", "No projects yet."));
    d = dialog("Open a project", [list, el("label", "", "Folder", path), el("p", "dim mono", `New projects are kept in ${clean(p.root)}`)],
      [["Cancel"], ["New project…", () => { this.newProject(); }], ["Open", async () => { if (!path.value.trim()) throw new Error("choose a project, or give a folder"); await this.act({ act: "open", dir: path.value }); }, true]]);
  }

  async recent() {
    if (!this.canProject) return [];
    return (await this.projects().catch(() => ({ projects: [] }))).projects.slice(0, 8);
  }

  closeProject() { return this.act({ act: "close" }); }
  switchTo(hash) { return this.act({ act: "switch", hash }); }
  renameProject() {
    this.ui.prompt("Project name", this.project?.name || "", (v) => this.act({ act: "rename", name: v }));
  }
  removeFile(hash, title) {
    dialog("Remove from the project", [el("p", "", `Remove ${clean(title)} from ${clean(this.project.name)}? Its copy in the project, and its names, comments and types, are deleted. The original file isn't touched.`)],
      [["Cancel"], ["Remove", () => this.act({ act: "remove", hash }), true]]);
  }

  // ---- edits and history ----

  /** After any reply: note an edit, so Ctrl Z can undo it. */
  note(r, kind = "edit") { if (r?.edited || kind === "patch") this.done.push(kind); }

  /** Something was undone by its own command: Ctrl Z goes on from there. */
  forget(kind) { const i = this.done.lastIndexOf(kind); if (i >= 0) this.done.splice(i, 1); }

  async undo() {
    if (this.done.at(-1) === "patch") return this.ui.undoPatch();
    await this.ui.ask({ do: "edit-undo" });
    this.forget("edit");
    await this.ui.reload();
    this.ui.status("Undone");
  }

  async redo() {
    await this.ui.ask({ do: "edit-redo" });
    this.done.push("edit");
    await this.ui.reload();
    this.ui.status("Redone");
  }

  async edit(request, message) {
    const r = await this.ui.ask(request);
    this.note(r);
    await this.ui.reload();
    if (message) { this.ui.status(message); toast(message, { icon: "check", kind: "good", ms: 2200, action: { name: "Undo", act: () => this.undo() } }); }
    return r;
  }

  bookmark(addr) {
    const old = this.ui.fn()?.marks?.[addr] || "";
    this.ui.prompt(`Bookmark at ${addr} (empty removes it)`, old || this.ui.fn()?.name || "", (v) => this.edit({ do: "bookmark", addr, text: v }, v.trim() ? "Bookmarked" : "Bookmark removed"));
  }

  async nextMark(d) {
    const rows = (await this.ui.ask({ do: "list", what: "bookmarks" })).rows;
    if (!rows.length) return this.ui.status("No bookmarks yet: Alt M marks a place");
    const at = BigInt(this.ui.sel() || this.ui.fn()?.addr || 0);
    const sorted = rows.map((r) => r.addr).sort((a, b) => (BigInt(a) < BigInt(b) ? -1 : 1));
    const t = d > 0 ? sorted.find((a) => BigInt(a) > at) || sorted[0] : [...sorted].reverse().find((a) => BigInt(a) < at) || sorted.at(-1);
    await this.ui.go(t);
  }

  makeFunction(addr) { return this.edit({ do: "make-function", addr }, `A function now starts at ${addr}`); }

  // ---- types ----

  declareTypes(start = "") {
    const box = el("textarea", "rx-field code");
    box.rows = 14;
    box.spellcheck = false;
    box.value = start;
    box.placeholder = "struct conn {\n    int fd;\n    char name[16];\n    struct conn *next;\n};\nint parse(struct conn *c, size_t n);";
    const file = el("input");
    file.type = "file";
    file.accept = ".h,.hpp,.c,.i,.txt";
    file.hidden = true;
    file.addEventListener("change", async () => { if (file.files[0]) box.value = await file.files[0].text(); });
    dialog("Declare types", [
      el("p", "dim", "Structures, unions, enums, typedefs, function prototypes and extern variables, as C. Functions and globals with a declared name take its type. For system headers, paste the output of cc -E."),
      box, file,
    ], [["Cancel"], ["From a file…", () => { file.click(); return false; }], ["Declare", async () => {
      const r = await this.ui.ask({ do: "declare", c: box.value });
      this.note(r);
      await this.ui.reload();
      this.problems = r.problems;
      this.ui.show("types");
      const n = r.added.length, bad = r.problems.length;
      toast(`${n} declared${bad ? `, ${bad} skipped` : ""}`, { icon: bad ? "warn" : "type", kind: bad ? "bad" : "good" });
    }, true]]);
  }

  signature() {
    const f = this.ui.fn();
    if (!f) return;
    const now = f.sig || f.pseudo.find((l) => l.a === f.addr)?.t || "";
    this.ui.prompt(`Prototype of ${f.name}, as C (empty removes it)`, now, (v) => this.edit({ do: "signature", addr: f.addr, text: v }, v.trim() ? "Signature set" : "Signature removed"));
  }

  variable(v, what) {
    const f = this.ui.fn();
    if (!f || !v) return;
    if (what === "type") this.ui.prompt(`Type of ${v.name}, as C (empty restores it)`, v.type, (t) => this.edit({ do: "local", func: f.addr, var: v.key, type: t }, `${v.name} is now ${t || "as found"}`));
    else this.ui.prompt(`Name for ${v.name} (empty restores ${v.key})`, v.name === v.key ? "" : v.name, (n) => this.edit({ do: "local", func: f.addr, var: v.key, name: n }, n ? `Now called ${n}` : `Back to ${v.key}`));
  }

  async typeGlobal(addr) {
    const d = await this.ui.ask({ do: "data", addr });
    this.ui.prompt(`Type of ${d.name} at ${addr}, as C (empty removes it)`, d.type || "", async (t) => {
      const r = await this.edit({ do: "data", addr, type: t });
      // Details show the value too, where they are in sight.
      if (r.value && !this.ui.detailed()) this.showValue(r);
    });
  }

  showValue(r) {
    dialog(r.decl, [el("pre", "mono value", clean(r.value)), el("p", "dim", `${r.size} bytes at ${r.addr}`)], [["Close", null, true]]);
  }

  async showTypes() {
    const box = this.ui.pane("types");
    const t = await this.ui.ask({ do: "types" }, true).catch(() => null);
    if (!t) return box.replaceChildren(el("p", "dim", "Open a file to declare types."));
    const head = el("h2", "rx-label", icon("type"), `Types · ${t.target}`);
    const acts = el("div", "actions", this.ui.button("Declare…", () => this.declareTypes(), "plus"), this.ui.button("Edit all…", () => this.declareTypes(t.c), "rename"));
    const list = el("ul", "types");
    for (const d of t.declared) {
      const name = d.kind === "typedef" || d.kind === "function" || d.kind === "variable" ? d.name : `${d.kind} ${d.name}`;
      const b = el("button", "go", el("span", "dim", d.kind + " "), clean(d.name));
      b.addEventListener("click", async () => {
        const r = await this.ui.ask({ do: "describe", name });
        dialog(name, [el("pre", "mono layout", clean(r.text))], [["Remove", () => this.edit({ do: "undeclare", name }, `${name} removed`).then(() => this.showTypes())], ["Close", null, true]]);
      });
      list.append(el("li", "", b, el("span", "dim", d.size != null ? ` ${d.size} bytes` : "")));
    }
    if (!t.declared.length) list.append(el("li", "dim", "Nothing declared yet. Declare C structures and prototypes, and the pseudo-C reads through them."));
    const out = [head, acts, list];
    if (this.problems?.length) out.push(el("h2", "rx-label", icon("warn"), "Skipped"), el("ul", "", ...this.problems.slice(0, 40).map((p) => el("li", "note", clean(p)))));
    if (t.signatures.length) out.push(el("h2", "rx-label", icon("function"), "Signatures"), el("ul", "", ...t.signatures.map((s) => el("li", "", this.ui.jump(s.addr, s.text, "mono")))));
    if (t.globals.length) out.push(el("h2", "rx-label", icon("bytes"), "Typed globals"), el("ul", "", ...t.globals.map((g) => {
      const b = el("button", "go mono", clean(`${g.type} ${g.name}`));
      b.addEventListener("click", async () => this.showValue(await this.ui.ask({ do: "data", addr: g.addr })));
      return el("li", "", b);
    })));
    box.replaceChildren(...out);
  }

  /** Open a type where it can be changed; one from a library is only shown. */
  async openType(name) {
    const t = await this.ui.ask({ do: "types" }), d = t.declared.find((x) => x.name === name), enums = d?.kind === "enum";
    if (d && ["struct", "union", "enum"].includes(d.kind)) {
      (this.opened ||= new Set()).add(`${d.kind} ${name}`);
      const box = this.ui.show(enums ? "enums" : "structs");
      await this.showRecords(enums);
      return [...box.querySelectorAll("details.rec")].find((x) => x.querySelector("summary b")?.textContent === clean(name))?.scrollIntoView({ block: "nearest" });
    }
    const r = await this.ui.ask({ do: "describe", name });
    dialog(name, [el("pre", "mono layout", clean(r.text))], [["Close", null, true]]);
  }

  // ---- structures and enums, as IDA's and Ghidra's editors have them ----

  /** The Structures panel (`enums` false) or the Enums panel. */
  async showRecords(enums) {
    const box = this.ui.pane(enums ? "enums" : "structs");
    const t = await this.ui.ask({ do: "types" }, true).catch(() => null);
    if (!t) return box.replaceChildren(el("p", "dim", "Open a file to declare types."));
    this.opened ||= new Set();
    const pic = enums ? "enum" : "struct";
    const list = t.declared.filter((d) => (enums ? d.kind === "enum" : d.kind === "struct" || d.kind === "union"));
    const out = [
      el("h2", "rx-label", icon(pic), enums ? "Enums" : "Structures", el("span", "dim", ` · ${list.length}`)),
      el("div", "actions", this.ui.button(enums ? "New enum…" : "New structure…", () => this.newRecord(enums), "plus"), this.ui.button("Declare as C…", () => this.declareTypes(), "code")),
    ];
    for (const d of list) {
      const name = `${d.kind} ${d.name}`, sec = el("details", "rec");
      const sum = el("summary", "", icon(d.kind === "union" ? "struct" : pic), el("b", "mono", clean(d.name)), el("span", "dim", d.kind === "union" ? " union" : ""), el("span", "dim grow", d.size != null ? `${d.size} bytes` : ""));
      sec.append(sum);
      const fill = async () => {
        const info = await this.ui.ask({ do: "type-info", name }, true).catch((e) => ({ error: e.message }));
        sec.replaceChildren(sum, info.error ? el("p", "note", clean(info.error)) : enums ? this.enumTable(info) : this.recordTable(info));
      };
      sec.open = this.opened.has(name);
      sec.addEventListener("toggle", () => { if (sec.open) { this.opened.add(name); fill(); } else this.opened.delete(name); });
      if (sec.open) fill();
      out.push(sec);
    }
    if (!list.length) out.push(el("p", "dim", enums ? "No enums yet. Make one here, or declare them as C; then M shows a constant as one of its members." : "No structures yet. Make one here, or declare them as C; then T shows a displacement as one of its fields, and the pseudo-C reads through them."));
    box.replaceChildren(...out);
  }

  newRecord(enums) {
    this.ui.prompt(enums ? "Name of the new enum" : "Name of the new structure", "", async (n) => {
      n = n.trim();
      const c = enums ? `enum ${n} { ${n.toUpperCase()}_0 = 0 };` : `struct ${n} { int field_0; };`;
      const r = await this.edit({ do: "declare", c }, null);
      if (r.problems?.length) throw new Error(r.problems[0].text || String(r.problems[0]));
      this.opened.add(`${enums ? "enum" : "struct"} ${n}`);
      toast(`${enums ? "enum" : "struct"} ${n} made: add to it below`, { icon: enums ? "enum" : "struct", kind: "good", ms: 2400 });
      await this.showRecords(enums);
    });
  }

  /** Change one field or member, and show the type again. */
  async retype(name, edit, said) {
    await this.edit({ do: "type-edit", name, ...edit }, said);
  }

  recordTable(t) {
    const table = el("table", "rec-table");
    table.append(el("tr", "", ...["Offset", "Size", "Type", "Name", ""].map((h) => el("th", "", h))));
    const edit = (i, f) => {
      const b = el("button", "more", icon("more"));
      b.type = "button";
      b.title = "Change this field";
      b.addEventListener("click", () => menu(b.getBoundingClientRect(), [
        { icon: "rename", name: "Rename…", act: () => this.ui.prompt(`New name for ${f.name || "this field"}`, f.name, (v) => this.retype(t.name, { op: "rename", index: i, to: v }, `Renamed to ${v}`)) },
        { icon: "type", name: "Change type…", act: () => this.ui.prompt(`Type of ${f.name || "this field"}, as C`, f.type, (v) => this.retype(t.name, { op: "retype", index: i, type: v }, `${f.name} is now ${v}`)) },
        { icon: "plus", name: "Add a field before…", act: () => this.addField(t, i) },
        null,
        { icon: "up", name: "Move up", off: i === 0, act: () => this.retype(t.name, { op: "up", index: i }) },
        { icon: "down", name: "Move down", off: i === t.fields.length - 1, act: () => this.retype(t.name, { op: "down", index: i }) },
        null,
        { icon: "minus", name: "Remove", off: t.fields.length === 1, act: () => this.retype(t.name, { op: "remove", index: i }, `${f.name || "The field"} removed`) },
      ], "Field"));
      return b;
    };
    t.fields.forEach((f, i) => table.append(el("tr", "", el("td", "mono dim", "0x" + f.offset.toString(16) + (f.bits != null ? `:${f.bit}` : "")), el("td", "mono dim", f.bits != null ? `${f.bits} bits` : String(f.size)), el("td", "mono type", clean(f.type)), el("td", "mono", clean(f.name || "")), el("td", "", edit(i, f)))));
    return el("div", "rec-body", table, el("div", "rec-foot", el("span", "dim", `${t.size} bytes, aligned to ${t.align}`), this.ui.button("Add a field…", () => this.addField(t, t.fields.length), "plus")));
  }

  addField(t, at) {
    this.ui.prompt(`A field for ${t.name}, as C: a type and a name, like "unsigned short port"`, "", (v) => {
      const m = v.trim().replace(/;$/, "").match(/^(.*?)([A-Za-z_]\w*)\s*$/);
      if (!m || !m[1].trim()) throw new Error("give a type and a name, like int count");
      return this.retype(t.name, { op: "add", type: m[1].trim(), field: m[2], index: at }, `${m[2]} added`);
    });
  }

  enumTable(t) {
    const table = el("table", "rec-table");
    table.append(el("tr", "", ...["Member", "Value", "Hex", ""].map((h) => el("th", "", h))));
    t.values.forEach((v, i) => {
      const b = el("button", "more", icon("more"));
      b.type = "button";
      b.title = "Change this member";
      b.addEventListener("click", () => menu(b.getBoundingClientRect(), [
        { icon: "rename", name: "Rename…", act: () => this.ui.prompt(`New name for ${v.name}`, v.name, (n) => this.retype(t.name, { op: "rename", index: i, to: n }, `Renamed to ${n}`)) },
        { icon: "hash", name: "Change value…", act: () => this.ui.prompt(`Value of ${v.name}, in decimal or 0x hex`, String(v.value), (n) => this.retype(t.name, { op: "value", index: i, value: n }, `${v.name} = ${n}`)) },
        null,
        { icon: "minus", name: "Remove", off: t.values.length === 1, act: () => this.retype(t.name, { op: "remove", index: i }, `${v.name} removed`) },
      ], "Member"));
      const hexv = v.value < 0 ? "-0x" + (-v.value).toString(16) : "0x" + v.value.toString(16);
      table.append(el("tr", "", el("td", "mono", clean(v.name)), el("td", "mono dim", String(v.value)), el("td", "mono dim", hexv), el("td", "", b)));
    });
    // A bit-field enum, as IDA's: a value shows as the members whose bits it has.
    const flags = el("input");
    flags.type = "checkbox";
    flags.checked = !!t.flags;
    flags.className = "enum-flags";
    flags.addEventListener("change", () => this.retype(t.name, { op: "flags", on: flags.checked }, flags.checked ? `${t.name} is a bit field` : `${t.name} is a plain enum`));
    return el("div", "rec-body", table, el("label", "pv-check", flags, "Bit field: values are members combined with |"), el("div", "rec-foot", el("span", "dim", `${t.values.length} member${t.values.length === 1 ? "" : "s"}, ${t.size} bytes`), this.ui.button("Add a member…", () => this.ui.prompt(`A member for ${t.name}: a name, and = a value if it isn't the next one`, "", (v) => {
      const [m, val] = v.split("=").map((x) => x.trim());
      return this.retype(t.name, { op: "add", member: m, value: val || "" }, `${m} added`);
    }), "plus")));
  }

  // ---- search ----

  search(what, more = {}) {
    const label = { bytes: "Bytes, in hex: ?? matches any byte, 4? any low half", text: "Text, in ASCII or UTF-16", value: "A number, in hex (0x…) or decimal: where code uses it and where data holds it", insn: "Instruction text, such as `call` or `xor eax`", pseudo: "Text in the pseudo-C of every function", regex: `A regular expression, matched in ${more.in === "insn" ? "the listing" : more.in === "pseudo" ? "the pseudo-C" : more.in === "names" ? "names" : "strings"}: . [a-z] \\d \\w \\b ^ $ ( ) | * + ? {n,m}`, all: "Text anywhere in the listing: every occurrence", direct: "An address: where it is stored as a pointer, and code that uses it" }[what];
    const old = this.last?.[what] || "";
    this.ui.prompt(label, old, async (q) => {
      this.last = { ...this.last, [what]: q };
      await this.find(what, { q, ...more }, q);
    });
  }

  /** Search without asking: the request's own `q` or other fields. */
  async find(what, request = {}, q = "") {
    const within = this.ui.within?.() || {};
    const r = await this.ui.ask({ do: "search", what, limit: 1000, ...request, ...within });
    this.results = { what, q: q || request.q || "", ...r, at: 0 };
    this.ui.show("results");
    if (r.rows.length) await this.ui.go(r.rows[0].addr).catch(() => {});
    this.ui.status(`${r.rows.length}${r.more ? "+" : ""} found${within.ranges ? " in the selection" : ""}`);
    return r;
  }

  async step(d) {
    const r = this.results;
    if (!r?.rows.length) return this.ui.status("Search first: Alt B, Alt T or Alt I");
    r.at = (r.at + d + r.rows.length) % r.rows.length;
    this.showResults();
    await this.ui.go(r.rows[r.at].addr);
  }

  showResults() {
    const box = this.ui.pane("results"), r = this.results;
    if (!r) return box.replaceChildren(el("p", "dim", "Search for bytes (Alt B), text (Alt T), a number (Alt I) or instruction text from the Search menu."));
    const kind = { bytes: "bytes", text: "text", value: "number", insn: "instruction", pseudo: "pseudo-C", from: "references from", regex: "pattern", scalars: "scalars", tables: "address tables", direct: "references to", encoded: "encoded strings", like: "instructions like", notfunc: "code outside functions", suspicious: "suspicious operands", errors: "error operands", all: "everywhere", fields: "the field", ranges: "ranges selected" }[r.what] || r.what;
    const rows = r.rows.slice(0, 1000).map((h, i) => {
      const b = this.ui.jump(h.addr, h.where, i === r.at ? "here" : "");
      b.addEventListener("click", () => { r.at = i; });
      return el("li", i === r.at ? "here" : "", b, el("span", "mono dim", " " + clean(h.text)));
    });
    box.replaceChildren(el("h2", "rx-label", icon("search"), `${r.rows.length}${r.more ? "+" : ""} for ${kind} `, el("span", "exact", clean(r.q))),
      el("div", "actions", this.ui.button("Previous", () => this.step(-1), "left"), this.ui.button("Next", () => this.step(1), "right")),
      el("ul", "results", ...rows));
  }

  // ---- calls ----

  async showCalls() {
    const box = this.ui.pane("calls"), f = this.ui.fn();
    if (!f) return box.replaceChildren(el("p", "dim", "Open a function to see who calls it and what it calls."));
    const c = await this.ui.ask({ do: "calls", addr: f.addr }, true).catch(() => null);
    if (!c) return;
    const side = (title, pic, rows, none) => [el("h2", "rx-label", icon(pic), `${title} · ${rows.length}`),
      rows.length ? el("ul", "tree", ...rows.map((x) => el("li", x.import ? "import" : "", icon(x.import ? "import" : x.leaf ? "function" : "calls"), this.ui.jump(x.addr, x.name), el("span", "dim", x.times > 1 ? ` ×${x.times}` : "")))) : el("p", "dim", none)];
    box.replaceChildren(el("h2", "rx-label", icon("tree"), "Call tree of ", el("span", "exact", clean(c.name))),
      ...side("Called by", "back", c.callers, "Nothing here calls it directly."),
      ...side("Calls", "right", c.callees, "It calls nothing."));
  }

  // ---- what stands out ----

  async showFindings() {
    const box = this.ui.pane("findings");
    box.replaceChildren(el("p", "dim", "Looking…"));
    const r = await this.ui.ask({ do: "findings" }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim", "Open a file first."));
    const sev = { warn: "bad", notice: "warn", info: "" };
    const finds = r.findings.map((f) => el("li", "finding " + (sev[f.severity] ?? ""), el("b", "", clean(f.title)), el("span", "dim", ` ${f.severity}`), el("ul", "evidence", ...f.evidence.slice(0, 8).map((e) => el("li", "mono dim", clean(e))))));
    const hits = (r.identify.hits || []).map((h) => el("li", "", el("b", "", clean(h.name)), el("span", "dim", ` ${h.kind}${h.version ? " " + h.version : ""} · ${h.confidence}`), el("ul", "evidence", ...h.evidence.slice(0, 4).map((e) => el("li", "mono dim", clean(e))))));
    box.replaceChildren(el("h2", "rx-label", icon("shield"), `Findings · ${r.findings.length}`), finds.length ? el("ul", "", ...finds) : el("p", "dim", "Nothing stands out."),
      el("h2", "rx-label", icon("identify"), `Identified · ${hits.length}`), hits.length ? el("ul", "", ...hits) : el("p", "dim", "No known compiler, packer or library."),
      el("p", "dim", `Entropy ${r.entropy} bits per byte. Each finding lists what in the file it rests on.`));
  }

  // ---- references from, the file, history, threads and modules ----

  async refsFrom(addr) {
    const r = await this.ui.ask({ do: "xrefs-from", addr, whole: addr === this.ui.fn()?.addr });
    this.results = { what: "from", q: addr, rows: r.rows.map((x) => ({ addr: x.addr, where: x.name, text: `${x.kind} from ${x.from}` })), more: false, at: 0 };
    this.ui.show("results");
  }

  async fileInfo() {
    const i = await this.ui.ask({ do: "info-file" });
    const row = (k, v, mono) => el("tr", "", el("th", "", k), el("td", mono ? "mono" : "", v == null ? "—" : String(v)));
    const copyable = (k) => { const b = el("button", "go mono", i[k]); b.title = "Copy"; b.addEventListener("click", () => navigator.clipboard?.writeText(i[k]).then(() => toast("Copied", { icon: "copy", kind: "good", ms: 1500 }))); return el("tr", "", el("th", "", k.toUpperCase()), el("td", "", b)); };
    dialog(clean(i.title), [el("table", "info-table",
      row("Format", i.format), row("Architecture", i.arch), row("Size", `${i.size.toLocaleString()} bytes`), row("Entry point", i.entry, true), row("Image base", i.base, true),
      row("Sections", i.sections), row("Symbols", i.symbols), row("Libraries", i.libraries), row("Functions", i.functions), row("Code", `${i.code.toLocaleString()} bytes`), row("Entropy", `${i.entropy} bits per byte`),
      copyable("md5"), copyable("sha1"), copyable("sha256"), copyable("crc32"))], [["Close", null, true]]);
  }

  async showHistory() {
    const box = this.ui.pane("history");
    const h = await this.ui.ask({ do: "history" }, true).catch(() => null);
    if (!h) return box.replaceChildren(el("p", "dim pad", "Open a file to see what you've changed."));
    const undo = [...h.undo].reverse(), redo = h.redo;
    box.replaceChildren(el("h2", "rx-label", icon("clock"), `Undo history · ${undo.length}`),
      el("div", "actions", this.ui.button("Undo", () => this.undo(), "undo"), this.ui.button("Redo", () => this.redo(), "redo")),
      undo.length ? el("ol", "history", ...undo.map((t, k) => el("li", k ? "" : "here", clean(t)))) : el("p", "dim", "Nothing to undo yet. Names, comments, types, bookmarks and functions you make are kept here."),
      ...(redo.length ? [el("h2", "rx-label", icon("redo"), `Undone, can be redone · ${redo.length}`), el("ol", "history dim", ...redo.map((t) => el("li", "", clean(t))))] : []));
  }

  async showThreads() {
    const box = this.ui.pane("threads");
    const r = await this.ui.ask({ do: "debug", act: "threads" }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Start debugging a live process to see its threads."));
    box.replaceChildren(el("h2", "rx-label", icon("thread"), `Threads · ${r.rows.length}`),
      r.rows.length ? el("ul", "", ...r.rows.map((t) => el("li", "mono", `thread ${t.id}`))) : el("p", "dim", "Emulation runs one thread; live processes list theirs here."));
  }

  async showModules() {
    const box = this.ui.pane("modules");
    const r = await this.ui.ask({ do: "debug", act: "modules" }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Start debugging a live process to see what it has loaded."));
    box.replaceChildren(el("h2", "rx-label", icon("module"), `Modules · ${r.rows.length}`),
      r.rows.length ? el("table", "info-table", el("tbody", "", ...r.rows.map((m) => el("tr", "", el("td", "mono", m.base), el("td", "", clean(m.path.split("/").pop())), el("td", "dim", `${m.size.toLocaleString()} bytes`))))) : el("p", "dim", "Emulation loads only this file."));
  }

  // ---- what repX can do ----

  catalog() {
    const q = el("input", "rx-field");
    q.placeholder = "Find a feature, or what it is in IDA, Ghidra or x64dbg";
    q.setAttribute("aria-label", "Find a feature");
    const which = el("select", "rx-field");
    for (const [v, t] of [["all", "Ready and planned"], ["ready", "Ready"], ["planned", "Planned"]]) { const o = el("option", "", t); o.value = v; which.append(o); }
    const ready = FEATURES.filter((f) => f.test).length, planned = FEATURES.length - ready, target = Object.values(TARGETS).reduce((a, b) => a + b, 0);
    const summary = el("table", "info-table cat-sum", el("thead", "", el("tr", "", el("th", "", "Area"), el("th", "", "Ready"), el("th", "", "Planned so far"), el("th", "", "Target"))),
      el("tbody", "", ...Object.keys(TARGETS).map((a) => el("tr", "", el("td", "", AREAS[a]), el("td", "", String(FEATURES.filter((f) => f.area === a && f.test).length)), el("td", "dim", String(FEATURES.filter((f) => f.area === a && !f.test).length)), el("td", "dim", String(TARGETS[a]))))));
    const list = el("div", "cat-list");
    const paint = () => {
      const t = q.value.trim().toLowerCase(), w = which.value;
      const rows = FEATURES.filter((f) => (w === "all" || (w === "ready") === !!f.test) && (!t || f.name.toLowerCase().includes(t) || (f.m || "").toLowerCase().includes(t) || AREAS[f.area].toLowerCase().includes(t)));
      list.replaceChildren(...rows.slice(0, 400).map((f) => el("div", "cat-row " + (f.test ? "ready" : "planned"), el("span", "cat-state", f.test ? "ready" : `phase ${f.phase}`), el("span", "", clean(f.name)), el("span", "dim", AREAS[f.area]), el("span", "dim cat-like", clean(f.m || "")))),
        ...(rows.length > 400 ? [el("p", "dim", `${rows.length - 400} more; narrow the search.`)] : []));
    };
    q.addEventListener("input", paint);
    which.addEventListener("change", paint);
    paint();
    dialog("What repX can do", [el("p", "", `${ready.toLocaleString()} ready, each proven by a test in repX's repository; ${planned.toLocaleString()} planned so far, toward ${target.toLocaleString()}. Planned areas are listed in full when their phase begins.`), summary, el("div", "cat-find", q, which), list], [["Close", null, true]]);
    setTimeout(() => q.focus(), 60);
  }

  // ---- export and import ----

  async export(what, more = {}) {
    const r = await this.ui.ask({ do: "export", what, ...more });
    download(r.name, r.text);
    this.ui.status(`Saved ${r.name}`);
  }

  /** A Windows program's PDB: its names, prototypes and types. */
  loadPdb() {
    const f = el("input");
    f.type = "file";
    f.accept = ".pdb";
    f.hidden = true;
    document.body.append(f);
    f.addEventListener("change", async () => {
      f.remove();
      if (!f.files[0]) return;
      const bytes = new Uint8Array(await f.files[0].arrayBuffer());
      let bin = "";
      for (let k = 0; k < bytes.length; k += 0x8000) bin += String.fromCharCode(...bytes.subarray(k, k + 0x8000));
      try {
        const r = await this.ui.ask({ do: "load-pdb", data: btoa(bin) });
        toast(`${f.files[0].name}: ${r.functions} functions, ${r.globals} globals, ${r.types} types`, { icon: "check", kind: "good" });
        await this.ui.reload();
      } catch { /* ask said why */ }
    });
    f.click();
  }

  /** Names and comments from IDA (IDC), x64dbg (database), radare2 or a map. */
  importScript() {
    const f = el("input");
    f.type = "file";
    f.accept = ".idc,.dd64,.dd32,.json,.r2,.map,.txt";
    f.hidden = true;
    document.body.append(f);
    f.addEventListener("change", async () => {
      f.remove();
      if (!f.files[0]) return;
      const r = await this.edit({ do: "import-script", text: await f.files[0].text() });
      toast(`Took ${r.named} names and ${r.comments} comments from ${f.files[0].name}`, { icon: "check", kind: "good" });
    });
    f.click();
  }

  importNames() {
    const f = el("input");
    f.type = "file";
    f.accept = ".json";
    f.addEventListener("change", async () => {
      if (!f.files[0]) return;
      const r = await this.edit({ do: "import-names", text: await f.files[0].text() });
      toast(`Took ${r.names} names and ${r.comments} comments`, { icon: "check", kind: "good" });
    });
    f.click();
  }

  // ---- the project list on the left ----

  projectRows() {
    return (this.project?.files || []).map((f) => ({ addr: f.hash, name: f.title, project: true, active: f.hash === this.project.active }));
  }

  /** The welcome card: recent projects and how to start. */
  async welcome(card) {
    // One block, made now: the welcome can be asked for twice at once.
    let box = card.querySelector(".recent");
    if (!box) { box = el("div", "recent"); card.append(box); }
    const mine = (this.welcomes = (this.welcomes || 0) + 1);
    box.replaceChildren();
    if (!this.canProject) return;
    const recent = await this.recent();
    if (mine !== this.welcomes) return; // a later call fills it
    const acts = el("div", "actions", this.ui.button("New project…", () => this.newProject(), "project"), this.ui.button("Open project…", () => this.openProject(), "open"));
    box.append(acts);
    if (recent.length) {
      box.append(el("h2", "rx-label", "Recent projects"), el("ul", "picks", ...recent.map((w) => {
        const b = el("button", "pick", icon("project"), el("b", "", clean(w.name)), el("span", "dim", `${w.count} file${w.count === 1 ? "" : "s"}`));
        b.type = "button";
        b.addEventListener("click", () => this.act({ act: "open", dir: w.dir }).catch((e) => toast(e.message, { icon: "warn", kind: "bad" })));
        return el("li", "", b);
      })));
    }
    enter(box, { y: 16 });
  }
}
