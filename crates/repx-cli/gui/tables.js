// The table windows: which there are, what each adds to the table they share
// (table.js), and the gallery that finds any window by the name it has here, in
// Ghidra, in IDA or in x64dbg.
import { icon, openDialog } from "./liquid.js";
import { onTheme } from "./theme.js";
import { Table } from "./table.js";

const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null && k !== false)); return e; };
const quiet = (p) => p.catch(() => {});

/**
 * Every table window. `id` is the engine's table (sheets.rs), `panel` its place
 * in the dock, and `pic` its icon. A table can have `quick` filters, `flags`
 * that let more rows in, `extra` commands beside its own, what it says when it
 * has `none` with commands that `make` some, a `removes` label where its rows
 * can be taken away, and `types` where a type can be given to them. One without
 * places in memory has `placed: false`; one `of` a place is about where the
 * caret is; `scope` is where it looks at first, `null` where that is no choice.
 */
export const TABLES = [
  { id: "functions", panel: "t-functions", name: "Functions", pic: "function", removes: "Take back the name you gave",
    quick: [["Nothing refers to it", "refs=0"], ["Not named yet", "name~^sub_"], ["You named it", "source=you"], ["Large", "size>4k"], ["Complicated", "complexity>20"], ["Only passes on a call", "thunk=yes"], ["Never returns", "noreturn=yes"], ["Calls through pointers", "indirect>0"], ["From a library", "library:*"]] },
  { id: "symbols", panel: "t-symbols", name: "Symbols", pic: "symboltable", types: true, removes: "Take back the name you gave",
    flags: [["all", "Made-up names", "Also the names repX made for places without one"]],
    quick: [["Functions", "type=Function"], ["Data", "type=Data"], ["Imports", "type=Import"], ["You named it", "source=you"], ["In a namespace", "namespace:*"], ["Nothing refers to it", "refs=0"]] },
  { id: "imports", panel: "t-imports", name: "Imports", pic: "import",
    quick: [["Files", "name~open|creat|read|write|unlink|file"], ["Network", "name~socket|connect|listen|accept|send|recv|inet|http|getaddrinfo"], ["Processes", "name~exec|fork|spawn|createprocess|shell|popen|system$"], ["Memory", "name~alloc|free|mmap|mprotect|virtual"], ["Loads code", "name~dlopen|dlsym|loadlibrary|getprocaddress"], ["Cryptography", "name~crypt|hash|sha1|sha256|md5|rand"], ["Registry", "name~^(reg|nt.*key)"], ["Nothing uses it", "refs=0"]] },
  { id: "libraries", panel: "t-libraries", name: "Libraries", pic: "externals", placed: false },
  { id: "exports", panel: "t-exports", name: "Exports", pic: "export", removes: "Take back the name you gave",
    quick: [["Functions", "type=Function"], ["Data", "type=Data"], ["Used inside too", "refs>0"]] },
  { id: "entries", panel: "t-entries", name: "Entry points", pic: "into", scope: null, removes: "Take back the name you gave",
    quick: [["Run before the program", "-why:exported"], ["Exported", "why:exported"]] },
  { id: "tags", panel: "t-tags", name: "Function tags", pic: "tags", placed: false, removes: "Remove the tag", none: "No function has a tag yet.", make: ["funcTags"] },
  { id: "classes", panel: "t-classes", name: "Class table", pic: "struct", scope: null,
    quick: [["Derives from others", "bases:*"], ["Has virtual functions", "methods>0"]] },

  { id: "strings", panel: "t-strings", name: "Strings", pic: "string",
    flags: [["all", "All text", "Every run of text in data, not only what something refers to"], ["wide", "UTF-16", "Text of two bytes a character too, as Windows writes it"]],
    quick: [["Web addresses", "text~(https?|ftp|wss?)://"], ["Files and folders", "text~[/\\\\][A-Za-z0-9_.-]+[/\\\\.]"], ["Mail and domains", "text~[a-z0-9_-]+@[a-z0-9-]+[.]|[a-z0-9-]+[.](com|net|org|io|info|ru|cn)"], ["Says something failed", "text~fail|error|invalid|unable|cannot|denied|not found"], ["Formats", "text~%[-+#0-9.*]*[hlzjt]*[diouxefgcsp]"], ["Long", "chars>=60"], ["Used in several places", "refs>1"], ["Nothing uses it", "refs=0"]] },
  { id: "data", panel: "t-data", name: "Defined data", pic: "data", types: true, removes: "Take back the type you gave",
    quick: [["Pointers", "type~pointer|[*]$"], ["Nothing refers to it", "refs=0"], ["Large", "size>=256"], ["You named it", "source=you"]] },
  { id: "undefined", panel: "t-undefined", name: "Undefined bytes", pic: "undefined", types: true, none: "Every byte is explained.",
    quick: [["Something refers to it", "refs>0"], ["Large", "size>=64"], ["Perhaps packed", "entropy>7"], ["In code", "perms:x"]] },
  { id: "scalars", panel: "t-scalars", name: "Numbers in code", pic: "numbersearch",
    quick: [["Could be text", "chars:*"], ["Large", "value>0xffff"], ["Negative", "value<0"], ["Values, not offsets", "kind=immediate"]] },
  { id: "constants", panel: "consts", name: "Known constants", pic: "key", none: "No numbers that known algorithms use." },
  { id: "types", panel: "t-types", name: "Data types", pic: "datatypes", placed: false, extra: ["declare"],
    quick: [["Structures", "kind=struct"], ["Unions", "kind=union"], ["Enumerations", "kind=enum"], ["Functions", "kind=function"], ["Not from a library", "-from:library"]] },
  { id: "equates", panel: "equates", name: "Equates", pic: "equals", placed: false, removes: "Forget the name", none: "No number has a name yet. Pick an instruction with a constant and name it; the name then stands for the number wherever you say.", make: ["equate"] },
  { id: "equate-uses", panel: "t-equate-uses", name: "Equate uses", pic: "equals", removes: "Show the number again", none: "No operand shows a named number yet.", make: ["equate"] },
  { id: "switches", panel: "t-switches", name: "Switches", pic: "split", quick: [["Many cases", "cases>=16"]] },

  { id: "refs", panel: "t-refs", name: "Cross references", pic: "references", of: true, none: "Nothing refers to this.",
    quick: [["Calls", "access:call"], ["Reads", "access=read"], ["Writes", "access=write"], ["Takes its address", "access=address"], ["Pointers in data", "access=pointer"]] },
  { id: "refs-from", panel: "t-refs-from", name: "Outgoing references", pic: "xref", of: true, scope: "fn",
    quick: [["Calls", "access:call"], ["Reads", "access=read"], ["Writes", "access=write"], ["Takes an address", "access=address"]] },
  { id: "calls", panel: "t-calls", name: "Call sites", pic: "calls", of: true,
    quick: [["Into other modules", "library:*"], ["Inside the program", "-library:*"], ["Tail calls", "access:tail"]] },
  { id: "string-refs", panel: "t-string-refs", name: "Uses of strings", pic: "string" },

  { id: "memory", panel: "t-memory", name: "Memory blocks", pic: "memorymap", scope: null, extra: ["entropyGraph"],
    quick: [["Can run", "run=yes"], ["Can be written and run", "write=yes run=yes"], ["Packed or encrypted", "entropy>7"], ["Zeros, not in the file", "holds=zeros"]] },
  { id: "sections", panel: "t-sections", name: "Sections", pic: "sections", scope: null },
  { id: "segments", panel: "t-segments", name: "Segments", pic: "segments", scope: null },
  { id: "relocations", panel: "relocs", name: "Relocations", pic: "link", none: "Nothing in this program is changed when it is loaded." },

  { id: "files", panel: "t-files", name: "Source files", pic: "cfile", placed: false, none: "No debug information names a source file.", make: ["loadPdb"] },
  { id: "lines", panel: "t-lines", name: "Source lines", pic: "source", none: "No debug information says which line code comes from.", make: ["loadPdb"] },
  { id: "exceptions", panel: "t-exceptions", name: "Exception table", pic: "exception" },
  { id: "panics", panel: "t-panics", name: "Panic table", pic: "file" },

  { id: "bookmarks", panel: "t-bookmarks", name: "Bookmarks", pic: "bookmarks", extra: ["bookmark"], removes: "Remove the bookmark", none: "Nothing is bookmarked yet.", make: ["bookmark"] },
  { id: "comments", panel: "t-comments", name: "Comments", pic: "comments", extra: ["comment"], removes: "Remove the comment", none: "No comments yet.", make: ["comment"] },
  { id: "patches", panel: "patches", name: "Patched bytes", pic: "patch", extra: ["exportDif", "importDif"], removes: "Put the bytes back", none: "Nothing is patched. The file you opened never changes: patches are saved as a copy.", make: ["bytes", "importDif"] },
  { id: "ranges", panel: "t-ranges", name: "Selected ranges", pic: "select", scope: null, extra: ["selPrev", "selNext", "selComplement", "selectNone"] },
  { id: "problems", panel: "problems", name: "Problems", pic: "warn", rows: "warn", extra: ["jumpProblem"], none: "No problems found.",
    flags: [["all", "Decompiler's notes", "What the decompiler wasn't sure of too, which takes decompiling"]],
    quick: [["Bytes that don't decode", "kind=decoding"], ["Jumps to nowhere known", "kind=jump"], ["Calls out of the file", "kind=call"]] },
];

/** The table a row without a place leads to, and how it is filtered. */
const LEADS = { libraries: ["imports", "library="], tags: ["functions", "tags:"], files: ["functions", "src:"], equates: ["equate-uses", "name="] };

/** The tables of the workspace, each made when it is first shown. */
export class Tables {
  constructor(ui) {
    this.ui = ui;
    this.made = new Map();
    this.boxes = new Map();
    let known = null;
    Object.assign(ui, {
      tables: () => (known ||= ui.ask({ do: "tables" }, true).then((r) => r.tables, (e) => { known = null; throw e; })),
      drill: (id, name) => {
        const to = LEADS[id];
        if (to) this.open(to[0], { filter: `${to[1]}"${name.replace(/"/g, '\\"')}"` }); else if (id === "types") ui.type(name);
      },
    });
    onTheme(() => this.sized());
  }
  /** The box of a table's panel: empty until the table is shown. */
  box(t) {
    const e = el("section", "tb");
    e.id = `tb-${t.id}`;
    this.boxes.set(t.id, e);
    return e;
  }
  /** The table of an id, made if it wasn't. */
  at(id) {
    if (!this.made.has(id)) this.made.set(id, new Table(TABLES.find((t) => t.id === id), this.boxes.get(id), this.ui));
    return this.made.get(id);
  }
  has(panel) { return TABLES.some((t) => t.panel === panel); }
  /** A panel came into view, or was moved. */
  shown(panel) {
    const t = TABLES.find((t) => t.panel === panel);
    if (t) quiet(this.at(t.id).shown_());
  }
  /** Open a table; with a filter, showing only what passes it, and with `of`,
      what refers to that place. */
  open(id, { filter = null, of = null } = {}) {
    const t = this.at(id);
    if (of) t.point(of);
    if (filter != null) { t.filter = filter; t.q.value = filter; t.old = true; t.marks(); }
    this.ui.show(t.t.panel);
    if (t.live && (of || filter != null)) quiet(t.refresh({ top: true }));
    return t;
  }
  stale() { for (const t of this.made.values()) t.stale(); }
  selection() { for (const t of this.made.values()) t.selection(); }
  here(a) { for (const t of this.made.values()) t.here(a); }
  reset() { for (const t of this.made.values()) t.reset(); }
  /** The fonts changed, or their size did. */
  sized() { for (const t of this.made.values()) t.resized(); }
}

/** Every window there is, to open one: `all` are commands with a `group`, and
    `like`, what other tools call it. */
export function gallery(all) {
  const d = el("dialog", "sheet wide gal"), q = el("input", "rx-field"), grid = el("div", "gal-grid"), x = el("button", "rx-key", "Close");
  q.type = "search";
  q.placeholder = "Find a window, by its name here, in Ghidra, IDA or x64dbg";
  q.setAttribute("aria-label", "Find a window");
  let shown = [], at = 0;
  const pick = (c) => { d.close(); quiet(Promise.resolve(c.act())); };
  const mark = () => { for (const [i, b] of [...grid.querySelectorAll(".gal-card")].entries()) b.classList.toggle("at", i === at); };
  const paint = () => {
    const words = q.value.toLowerCase().split(/\s+/).filter(Boolean), groups = new Map();
    shown = all.filter((c) => words.every((w) => `${c.name} ${c.group} ${c.like}`.toLowerCase().includes(w)));
    // As written here before as written there.
    if (words.length) shown.sort((a, b) => b.name.toLowerCase().includes(words[0]) - a.name.toLowerCase().includes(words[0]));
    for (const c of shown) { const g = words.length ? "" : c.group; groups.set(g, [...(groups.get(g) || []), c]); }
    grid.replaceChildren(...[...groups].flatMap(([g, list]) => [g ? el("h3", "gal-group", g) : null, el("div", "gal-cards", ...list.map((c) => {
      const b = el("button", `gal-card${c.on ? " open" : ""}`, icon(c.icon), el("b", "", c.name), el("span", "dim", c.like || "repX's own"));
      b.type = "button";
      b.disabled = !!c.off;
      b.title = c.on ? `${c.name} is open` : c.name;
      b.addEventListener("click", () => pick(c));
      return b;
    }))]).filter(Boolean));
    if (!shown.length) grid.append(el("p", "dim", "No window is called that."));
    shown = shown.filter((c) => c);
    at = 0;
    if (words.length) mark();
  };
  q.addEventListener("input", paint);
  q.addEventListener("keydown", (e) => {
    const step = { ArrowRight: 1, ArrowLeft: -1, ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (e.key === "Enter") { e.preventDefault(); if (shown[at] && !shown[at].off) pick(shown[at]); } else if (step && (q.value || e.key.length > 9 || e.key === "ArrowUp" || e.key === "ArrowDown")) { e.preventDefault(); at = (at + step + shown.length) % Math.max(1, shown.length); mark(); grid.querySelector(".gal-card.at")?.scrollIntoView({ block: "nearest" }); }
  });
  x.type = "button";
  x.addEventListener("click", () => d.close());
  d.append(el("h2", "rx-label", icon("toolbox"), "Every window"), q, grid, el("div", "actions", x));
  d.addEventListener("close", () => setTimeout(() => d.remove(), 400));
  document.body.append(d);
  paint();
  openDialog(d, null);
  q.focus();
}
