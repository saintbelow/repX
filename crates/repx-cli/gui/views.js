// Windows of phase 1 for the workspace in app.js: the stack frame, patched
// bytes, problems, the program and symbol trees, equates, type libraries,
// the notepad, and graphs of calls and references. Like the rest of the page
// this only shows what the workbench in Rust works out, and text from the
// binary is always set as text.
import { icon, menu, toast } from "./liquid.js";
import { Graph } from "./graph.js";

const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null)); return e; };
const clean = (s) => String(s).replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "·");
const hex = (n) => (n < 0 ? "-0x" + (-n).toString(16) : "0x" + n.toString(16));

/** Graphs drawn in their own panels, by what they show. */
const GRAPHS = { proximity: "Callers and callees around ", calls: "The call graph", "xrefs-to": "What refers to ", "xrefs-from": "What is referred to from " };

export class Views {
  /**
   * `ui` gives what app.js knows: ask, go, status, jump, button, prompt,
   * pane(name), show(name), fn(), sel(), edit(request, said) and reload().
   */
  constructor(ui) {
    this.ui = ui;
    this.graphs = {};
    this.graphOf = {};
    this.notes = null;
  }

  head(pic, text, ...more) { return el("h2", "rx-label", icon(pic), text, ...more); }

  // ---- the stack frame, as IDA's Ctrl K ----

  async frame() {
    const box = this.ui.pane("frame"), f = this.ui.fn();
    if (!f) return box.replaceChildren(el("p", "dim pad", "Open a function to see its stack frame."));
    const r = await this.ui.ask({ do: "frame", addr: f.addr }, true).catch((e) => ({ error: e.message }));
    if (r.error) return box.replaceChildren(el("p", "note", clean(r.error)));
    const table = el("table", "rec-table frame-table");
    table.append(el("tr", "", ...["Offset", "Size", "Name", "Type", "What", "Used at", ""].map((h) => el("th", "", h))));
    for (const s of r.rows) {
      const more = el("button", "more", icon("more"));
      more.type = "button";
      more.title = "Change this variable";
      more.addEventListener("click", () => menu(more.getBoundingClientRect(), [
        { icon: "rename", name: "Rename…", act: () => this.ui.prompt(`Name for ${s.name} (empty restores ${s.key})`, s.name === s.key ? "" : s.name, (v) => this.ui.edit({ do: "local", func: r.addr, var: s.key, name: v }, v ? `Now called ${v}` : `Back to ${s.key}`).then(() => this.frame())) },
        { icon: "type", name: "Set its type…", act: () => this.ui.prompt(`Type of ${s.name}, as C (a structure puts it on the stack whole)`, s.type, (v) => this.ui.edit({ do: "local", func: r.addr, var: s.key, type: v }, `${s.name} is now ${v || "as found"}`).then(() => this.frame())) },
        null,
        ...s.uses.slice(0, 8).map((a) => ({ icon: "right", name: `Go to ${a}`, act: () => this.ui.go(a) })),
      ], "Variable"));
      table.append(el("tr", s.kind === "local" ? "" : "dim", el("td", "mono", hex(s.offset)), el("td", "mono dim", String(s.size)), el("td", "mono", clean(s.name)), el("td", "mono type", clean(s.type || "")), el("td", "dim", s.kind), el("td", "", ...s.uses.slice(0, 3).map((a) => this.ui.jump(a, a.slice(2)))), el("td", "", more)));
    }
    box.replaceChildren(this.head("stack", "Stack frame of ", el("span", "exact", clean(r.name))),
      el("p", "dim", `${r.size} bytes below the stack pointer on entry. Offsets are from where it was then; names and types are shared with the pseudo-C.`),
      r.rows.length ? table : el("p", "dim", "Nothing here uses the stack frame."));
  }

  // ---- patched bytes ----

  async patches() {
    const box = this.ui.pane("patches");
    const r = await this.ui.ask({ do: "list", what: "patches" }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Open a file to patch it."));
    const rows = r.rows.map((p) => {
      const b = this.ui.button("Revert", () => this.revert(p.index), "undo");
      b.title = "Put back the bytes this patch changed";
      return el("li", "", this.ui.jump(p.addr, p.where), el("span", "mono dim", ` ${clean(p.name)} `), b);
    });
    box.replaceChildren(this.head("patch", `Patched bytes · ${r.rows.length}`),
      el("div", "actions", this.ui.button("Export as DIF…", () => this.ui.exportDif(), "export"), this.ui.button("Import DIF…", () => this.ui.importDif(), "open")),
      rows.length ? el("ul", "results patches-list", ...rows) : el("p", "dim", "No patches yet. Edit bytes, invert a jump or fill a range from Edit ▸ Patch."));
  }

  async revert(index) {
    await this.ui.ask({ do: "revert", index });
    this.ui.unpatched();
    await this.ui.reload();
    toast("Patch reverted", { icon: "undo", kind: "good", ms: 1800 });
    await this.patches();
  }

  // ---- relocations, as Ghidra's Relocation Table ----

  async relocations() {
    const box = this.ui.pane("relocs");
    const filter = this.relocFilter || "";
    const r = await this.ui.ask({ do: "relocations", filter }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Open a file first."));
    const input = el("input", "rel-filter");
    input.type = "search";
    input.placeholder = "Filter: a type, a symbol or an address";
    input.setAttribute("aria-label", "Filter relocations");
    input.value = filter;
    input.addEventListener("input", () => {
      clearTimeout(this.relocTimer);
      this.relocTimer = setTimeout(async () => {
        this.relocFilter = input.value;
        await this.relocations();
        const i = box.querySelector(".rel-filter");
        i?.focus();
        i?.setSelectionRange(i.value.length, i.value.length);
      }, 200);
    });
    const rows = r.rows.slice(0, 5000).map((x) => el("li", "", this.ui.jump(x.addr, x.addr.slice(2)), el("span", "mono", ` ${clean(x.what)}`), el("span", "dim", ` · ${clean(x.table)}`)));
    const none = r.total ? "Nothing matches." : "No relocation tables: a program linked for a fixed address, or one that uses fixups instead, as Mach-O does.";
    const count = `${r.rows.length.toLocaleString()}${filter ? ` of ${r.total.toLocaleString()}` : ""}${r.more ? "+" : ""}`;
    box.replaceChildren(this.head("link", `Relocations · ${count}`), el("div", "actions", input), rows.length ? el("ul", "results relocs", ...rows) : el("p", "dim", none));
  }

  // ---- problems ----

  async problems() {
    const box = this.ui.pane("problems");
    box.replaceChildren(el("p", "dim pad", "Looking…"));
    const r = await this.ui.ask({ do: "problems" }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Open a file first."));
    this.problemRows = r.rows;
    const kinds = { decoding: "warn", jump: "jump", call: "calls", operand: "hash", decompiler: "source" };
    box.replaceChildren(this.head("warn", `Problems · ${r.rows.length}${r.more ? "+" : ""}`),
      el("p", "dim", "What analysis couldn't do: bytes that don't decode, jumps with no known target, calls out of the file, operands shown a way that no longer applies, and the decompiler's notes."),
      r.rows.length ? el("ul", "results", ...r.rows.slice(0, 2000).map((p) => el("li", "", icon(kinds[p.kind] || "warn"), this.ui.jump(p.addr, p.where), el("span", "dim", ` ${p.kind}: `), el("span", "", clean(p.text))))) : el("p", "dim", "No problems found."));
  }

  // ---- trees ----

  async tree() {
    const box = this.ui.pane("tree");
    const r = await this.ui.ask({ do: "tree" }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Open a file first."));
    box.replaceChildren(this.head("segments", "Program tree"), ...r.rows.map((g) => {
      const d = el("details", "rec", el("summary", "", icon(g.code ? "code" : "data"), el("b", "mono", clean(g.name)), el("span", "dim", ` ${g.addr} · ${g.size.toLocaleString()} bytes · ${g.perms}`), el("span", "dim grow", ` ${g.items.length}`)));
      d.addEventListener("toggle", () => {
        if (!d.open || d.children.length > 1) return;
        d.append(el("ul", "tree", ...g.items.map((i) => el("li", "", icon(i.kind === "function" ? "function" : "data"), this.ui.jump(i.addr, i.name), el("span", "dim", i.type ? ` ${clean(i.type)}` : "")))));
      });
      return d;
    }));
  }

  async symbols() {
    const box = this.ui.pane("symbols");
    const r = await this.ui.ask({ do: "symbol-tree" }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Open a file first."));
    const pics = { Imports: "import", Exports: "external", Functions: "function", Labels: "tag", Namespaces: "package" };
    const group = (g, pic) => {
      const d = el("details", "rec", el("summary", "", icon(pic), el("b", "", clean(g.name)), el("span", "dim grow", ` ${g.rows.length}`)));
      d.addEventListener("toggle", () => {
        if (!d.open || d.children.length > 1) return;
        d.append(el("ul", "tree", ...g.rows.slice(0, 5000).map((x) => (x.rows ? el("li", "", group(x, "package")) : el("li", "", this.ui.jump(x.addr, x.name))))));
      });
      return d;
    };
    box.replaceChildren(this.head("tree", "Symbol tree"), ...r.groups.map((g) => group(g, pics[g.name] || "note")));
  }

  // ---- equates, type libraries, notepad ----

  async equates() {
    const box = this.ui.pane("equates");
    const r = await this.ui.ask({ do: "list", what: "equates" }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Open a file first."));
    const table = el("table", "rec-table");
    table.append(el("tr", "", ...["Name", "Value", "Uses", ""].map((h) => el("th", "", h))));
    for (const e of r.rows) {
      const x = this.ui.button("Remove", () => this.ui.edit({ do: "equate-remove", name: e.name }, `${e.name} removed`).then(() => this.equates()), "minus");
      table.append(el("tr", "", el("td", "mono", clean(e.name)), el("td", "mono dim", e.value), el("td", "", ...e.uses.slice(0, 6).map((a) => this.ui.jump(a, a.slice(2)))), el("td", "", x)));
    }
    box.replaceChildren(this.head("hash", `Equates · ${r.rows.length}`), r.rows.length ? table : el("p", "dim", "No equates yet. Pick an instruction with a constant and press E to name it; the name then stands for that value wherever it is set."));
  }

  async typeLibraries() {
    const box = this.ui.pane("typelibs");
    const r = await this.ui.ask({ do: "libraries" }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Open a file first."));
    const set = async (ids) => { await this.ui.edit({ do: "libraries", use: ids }, ids ? "Type libraries chosen" : "Type libraries as the file's format has them"); await this.typeLibraries(); };
    const on = r.rows.filter((l) => l.on).map((l) => l.id);
    const rows = r.rows.map((l) => {
      const tick = el("input");
      tick.type = "checkbox";
      tick.checked = l.on;
      tick.setAttribute("aria-label", `Use ${l.name}`);
      tick.addEventListener("change", () => set(tick.checked ? [...on, l.id] : on.filter((x) => x !== l.id)));
      return el("li", "typelib", el("label", "pv-check", tick, el("b", "", l.name)), el("span", "dim", ` ${l.functions} prototypes · ${l.about}`),
        l.applied.length ? el("p", "mono dim", `Given to ${l.applied.length}: ${l.applied.slice(0, 30).join(", ")}${l.applied.length > 30 ? "…" : ""}`) : null);
    });
    box.replaceChildren(this.head("library", "Type libraries"),
      el("p", "dim", "Real prototypes from the C library, POSIX and Win32, given to the functions a program calls by these names, so calls and what flows into them read typed."),
      el("ul", "picks-plain", ...rows),
      el("div", "actions", this.ui.button(r.automatic ? "As the file's format has them" : "Back to the format's own", () => set(null), "check")));
  }

  async notepad() {
    const box = this.ui.pane("notepad");
    const r = await this.ui.ask({ do: "notepad" }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Open a file to keep notes on it."));
    const t = el("textarea", "rx-field code notepad");
    t.value = r.text;
    t.spellcheck = true;
    t.setAttribute("aria-label", "Notepad");
    t.placeholder = "Notes on this file: what you've found, what to look at next. Kept with the project.";
    let wait = 0;
    const said = el("span", "dim", "");
    const save = async () => { await this.ui.ask({ do: "notepad", text: t.value }); said.textContent = "Saved"; };
    t.addEventListener("input", () => { said.textContent = ""; clearTimeout(wait); wait = setTimeout(() => save().catch(() => {}), 600); });
    this.notes = { save, t };
    box.replaceChildren(this.head("note", "Notepad", said), t);
  }

  // ---- graphs ----

  /** A graph of calls or references in panel `id`, drawn with graph.js. */
  async graph(id, what) {
    const box = this.ui.pane(id), f = this.ui.fn(), at = what === "xrefs-to" ? this.ui.sel() || f?.addr : f?.addr;
    if (what !== "calls" && !at) return box.replaceChildren(el("p", "dim pad", "Open a function first."));
    const r = await this.ui.ask({ do: "graph", what, addr: at, depth: 2 }, true).catch((e) => ({ error: e.message }));
    if (r.error) return box.replaceChildren(el("p", "note pad", clean(r.error)));
    let canvas = this.graphs[id]?.c;
    if (!canvas) {
      canvas = el("canvas", "graph-canvas");
      canvas.tabIndex = 0;
      canvas.setAttribute("aria-label", `${GRAPHS[what] || "Graph"}: the list below has the same names as text`);
      this.graphs[id] = new Graph(canvas, (a, follow) => { if (follow) this.ui.go(a); });
    }
    const g = this.graphs[id];
    const kids = new Map(r.nodes.map((n) => [n.a, []]));
    for (const [a, b] of r.edges) kids.get(a)?.push([b, "jump"]);
    const blocks = r.nodes.map((n) => ({ a: n.a, succ: kids.get(n.a) || [], node: n }));
    const name = r.root ? r.nodes.find((n) => n.a === r.root)?.name : "";
    this.graphOf[id] = { what, root: r.root, nodes: r.nodes };
    const list = el("ul", "tree graph-list", ...r.nodes.slice(0, 400).map((n) => el("li", "", icon(n.kind === "import" ? "import" : n.kind === "function" ? "function" : n.kind === "string" ? "string" : "data"), this.ui.jump(n.a, n.name))));
    const tools = el("div", "actions", this.ui.button("Lay out again", () => g.set(blocks, rows), "graph"), this.ui.button("Zoom to fit", () => g.fit(), "maximize"), this.ui.button("Save as an image", () => this.saveImage(canvas, `${what}.png`), "export"));
    box.replaceChildren(this.head("graph", GRAPHS[what] || "Graph", name ? el("span", "exact", clean(name)) : null, el("span", "dim", ` · ${r.nodes.length} · ${r.edges.length} edges`)), tools, canvas, el("details", "rec", el("summary", "", "As a list"), list));
    const rows = (b) => [Object.assign([[b.node.name, b.node.kind === "import" ? "call" : b.node.kind === "function" ? "label" : "str"]], { addr: b.a })];
    requestAnimationFrame(() => { g.set(blocks, rows); g.fit(); });
  }

  /** The canvas as a PNG, downloaded. */
  saveImage(canvas, name) {
    const a = el("a");
    a.href = canvas.toDataURL("image/png");
    a.download = name;
    a.click();
    this.ui.status(`Saved ${name}`);
  }
}
