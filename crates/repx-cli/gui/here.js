// The place at the caret, in full: what an instruction does, what it uses and
// sets, and where it leads; what data is, and how its bytes read; and who
// refers to either. Ghidra spreads this over its Instruction Info and
// Location References windows, and hex editors call the numbers an inspector.
import { icon } from "./liquid.js";

const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null && k !== false)); return e; };
const clean = (s) => String(s ?? "").replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "·");
const spaced = (b) => (b.match(/../g) || []).join(" ");
const many = (n, what) => `${n.toLocaleString()} ${what}${n === 1 ? "" : "s"}`;

/** Each kind of place: its icon, its name, and the commands that fit it. */
const KINDS = {
  insn: ["insninfo", "Instruction", ["comment", "bytes", "nop", "invert", "refs"]],
  data: ["data", "Data", ["typeGlobal", "comment", "makeArray", "undefine", "refs"]],
  text: ["string", "Text", ["comment", "makeString", "undefine", "refs"]],
  pointer: ["pointer", "Pointer", ["typeGlobal", "comment", "undefine", "refs"]],
  bytes: ["bytes", "Undefined bytes", ["dataCycle", "typeGlobal", "makeString", "makeArray", "refs"]],
  fill: ["bytes", "One value, over and over", ["typeGlobal", "makeArray", "comment"]],
  bss: ["data", "Memory that starts as zeros", ["typeGlobal", "makeArray", "comment"]],
  padding: ["align", "Padding", ["comment"]],
  hidden: ["eye", "Hidden range", []],
};
const FLOWS = { jump: "Always jumps", branch: "Jumps on a condition", call: "Calls", return: "Returns to its caller", stop: "Stops the program" };
const NOTES = { comment: "Comment", repeatable: "Repeatable", pre: "Before", post: "After", plate: "Plate", function: "Function", pseudo: "Block" };

export class Here {
  /** `ui`: ask, jump (a link to an address) and act (a command's button). */
  constructor(box, ui) { Object.assign(this, { box, ui, turn: 0, at: null }); }

  async show(addr) {
    const mine = ++this.turn;
    const j = addr ? await this.ui.ask({ do: "about", addr }, true).catch(() => null) : null;
    if (mine !== this.turn) return;
    this.at = j ? addr : null;
    this.box.hidden = !j;
    this.box.replaceChildren(...(j ? this.draw(j) : []));
  }

  draw(j) {
    const [pic, what, acts] = KINDS[j.kind] || KINDS.bytes;
    const link = (a, name) => this.ui.jump(a, name || a);
    const facts = el("dl", "facts");
    const fact = (label, ...kids) => facts.append(el("dt", "", label), el("dd", "", ...kids));
    const chips = (list) => list.map((r) => el("span", "chip", r));
    const links = (rows, to) => rows.flatMap((x, i) => [i ? ", " : null, link(x[to], x.name)]);
    const out = [el("h2", "rx-label", icon(pic), el("span", "", what), el("span", "exact", j.start))];

    if (j.kind === "insn") {
      out.push(el("p", "code-line", el("b", "", j.mnemonic), " " + clean(j.text.slice(j.mnemonic.length).trim())));
      if (j.does) out.push(el("p", "does", j.does));
      if (j.flow !== "next") fact("Flow", FLOWS[j.flow], j.delay ? el("span", "dim", ` after ${many(j.delay, "delayed instruction")}`) : null);
      if (j.targets.length) fact(j.total > 1 ? `${j.total} targets` : j.flow === "call" ? "Calls" : "Goes to", ...links(j.targets.slice(0, 8), "addr"), j.total > 8 ? el("span", "dim", ` and ${j.total - 8} more`) : null);
      if (j.next && j.flow !== "next") fact(j.flow === "branch" ? "Otherwise" : "Then", link(j.next));
      if (j.uses?.length) fact("Uses", ...chips(j.uses));
      if (j.sets?.length) fact("Sets", ...chips(j.sets));
      if (j.loads || j.stores) fact("Memory", [j.loads && "reads", j.stores && "writes"].filter(Boolean).join(" and "));
      for (const u of j.uses_data || []) fact(u.kind[0].toUpperCase() + u.kind.slice(1), link(u.to, u.name));
    } else {
      if (j.decl || j.name) out.push(el("p", "code-line", clean(j.decl || j.name)));
      if (j.value) out.push(el("pre", "value", clean(j.value)));
      else if (j.text) out.push(el("pre", "value", JSON.stringify(j.text)));
      if (j.to) fact("Points to", link(j.to, j.toName)); else if (j.toName) fact("Points to", clean(j.toName));
    }
    fact("Bytes", el("span", "mono", spaced(j.bytes) || "none in the file"), j.size * 2 > j.bytes.length && j.bytes ? el("span", "dim", " …") : null);
    fact("Size", many(j.size, "byte"));
    fact("Section", clean(j.section.name), el("span", "dim", ` ${j.section.perms}`));
    if (j.offset) fact("In the file", el("span", "mono", j.offset));
    if (j.fn && j.fn.addr !== j.start) fact("Inside", link(j.fn.addr, j.place));
    if (j.refs) fact("Referenced", many(j.refs, "time"), " by ", ...links(j.from.slice(0, 5), "from"), j.refs > 5 ? el("span", "dim", ` and ${j.refs - 5} more`) : null);
    if (j.inside) fact("Inside it", el("span", "", many(j.inside, "reference")), el("span", "dim", " to its middle"));
    if (j.bookmark) fact("Bookmark", clean(j.bookmark));
    for (const n of j.notes || []) fact(NOTES[n.kind] || n.kind, el("span", "said-here", clean(n.text)));
    out.push(facts);

    if (j.reads?.length) {
      // From the caret on, whatever the item it is in begins with.
      const cell = (tag, t, cls) => el(tag, cls, t ?? "");
      const rows = j.reads.map((r) => el("tr", "", cell("th", `${r.bits} bits`), cell("td", r.hex), cell("td", r.unsigned), cell("td", r.signed ?? (r.char && `'${r.char}'`)), cell("td", r.float)));
      out.push(el("table", "reads", el("thead", "", el("tr", "", ...["", "Hex", "Unsigned", "Signed", "Real"].map((t) => cell("th", t)))), el("tbody", "", ...rows)));
      rows.length && out.at(-1).setAttribute("aria-label", `The bytes at ${j.addr}, read as numbers`);
    }
    const buttons = acts.map((id) => this.ui.act(id)).filter(Boolean);
    if (buttons.length) out.push(el("div", "actions", ...buttons));
    return out;
  }
}
