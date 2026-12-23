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
      t.landing !== "0x0" ? el("div", "cls-bases", el("span", "dim", "landing pad "), this.ui.jump(t.landing, t.landing.slice(2))) : null,
      t.cleanup ? el("div", "cls-bases dim", "cleanup only: destructors run, nothing is caught") : null,
      el("ul", "cls-slots", ...t.catches.map((c) => el("li", "", el("span", "dim", "catch "), el("b", "", clean(c.type ?? "...")), c.handler !== "0x0" ? el("span", "", " → ", this.ui.jump(c.handler, c.handler.slice(2))) : null))));
    const none = r.total ? "Nothing matches." : "No C++ exception data: nothing in this file is inside a try.";
    box.replaceChildren(this.head("exception", `Exceptions · ${r.rows.length}`), el("div", "actions", input), r.rows.length ? el("ul", "cls-list", ...r.rows.map(card)) : el("p", "dim", none));
  }
}
