// formats: the File structure panel. Every header and table of the open
// file, as the workbench's {"do":"structure"} reads it: a tree with file
// offsets and sizes, pictures (icons and bitmaps) shown as images, and text
// (manifests, version strings, disassembly) as text. Like the rest of the
// page it only shows what the workbench in Rust works out; text from the
// file is always set as text, never as HTML.
import { icon } from "./liquid.js";

const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null)); return e; };
const clean = (s) => String(s ?? "").replace(/[\u0000-\u0008\u000b-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "·");


/** The panel's styles, a page file of their own (the page allows no inline styles). */
function addStyle() {
  if (document.getElementById("st-style")) return;
  const s = el("link");
  s.id = "st-style";
  s.rel = "stylesheet";
  s.href = "structure.css";
  document.head.append(s);
}

/** Every node, with its path. */
function* walk(n, path = []) {
  const here = [...path, n.name];
  yield [n, here];
  for (const c of n.children || []) yield* walk(c, here);
}

function place(n) {
  if (n.off == null) return null;
  const a = el("span", "st-at", n.size != null ? `@${n.off} +${n.size}` : `@${n.off}`);
  a.title = "File offset and size; click to copy the offset";
  a.addEventListener("click", (e) => { e.preventDefault(); e.stopPropagation(); navigator.clipboard?.writeText(n.off); });
  return a;
}

function picture(n, cls) {
  const img = el("img", cls);
  img.src = "data:image/png;base64," + n.png;
  img.alt = clean(n.value || n.name);
  img.addEventListener("load", () => { const s = Math.max(1, Math.min(4, Math.floor(64 / Math.max(img.naturalWidth, img.naturalHeight)))); img.width = img.naturalWidth * s; img.height = img.naturalHeight * s; });
  return img;
}

/** One node: a line, then (on opening) what is below it. */
function node(n, depth) {
  const line = [el("span", "st-name", clean(n.name)), n.value ? el("span", "st-val", clean(n.value)) : null, place(n)];
  const extra = [];
  if (n.png) extra.push(picture(n, "st-img"));
  if (n.text) extra.push(el("pre", "st-text", clean(n.text)));
  const kids = n.children || [];
  if (!kids.length && !extra.length) {
    const d = el("div", "st-leaf" + (n.warn ? " st-warn" : ""), ...line);
    return d;
  }
  const d = el("details", n.warn ? "st-warn" : "");
  d.append(el("summary", "", ...line));
  const fill = () => {
    if (d.dataset.filled) return;
    d.dataset.filled = "1";
    const box = el("div", "st-kids", ...extra);
    const shown = kids.slice(0, 2000);
    box.append(...shown.map((c) => node(c, depth + 1)));
    if (kids.length > shown.length) box.append(el("div", "st-leaf dim", `${kids.length - shown.length} more`));
    d.append(box);
  };
  d.addEventListener("toggle", () => { if (d.open) fill(); });
  if (depth < 1 || n.warn) { d.open = true; fill(); }
  return d;
}

export class Structure {
  /** `ask` sends a request to the workbench. */
  constructor(ask) {
    this.ask = ask;
  }

  async show(box) {
    addStyle();
    box.replaceChildren(el("p", "dim pad", "Reading the file's structure…"));
    const r = await this.ask({ do: "structure" }, true).catch((e) => ({ error: e?.message || "no answer" }));
    if (!r || r.error) return box.replaceChildren(el("p", "dim pad", clean(r?.error || "Open a file first.")));
    this.render(box, r);
  }

  render(box, root) {
    const q = el("input", "rx-field");
    q.placeholder = "Find a header, table or value";
    q.setAttribute("aria-label", "Find in the file's structure");
    const all = [...walk(root)];
    const pics = all.filter(([n]) => n.png);
    const warns = all.filter(([n]) => n.warn).length;
    const head = el("div", "st-head", q);
    const tree = el("div", "st-tree", ...(root.children || []).map((c) => node(c, 0)));
    const hits = el("div", "st-hits");
    hits.hidden = true;
    const gallery = pics.length
      ? el("div", "st-gallery", ...pics.slice(0, 64).map(([n, path]) => el("figure", "", picture(n, ""), el("figcaption", "", clean(`${path.slice(-3, -1).join(" ")} · ${n.value}`)))))
      : null;
    q.addEventListener("input", () => {
      const t = q.value.trim().toLowerCase();
      tree.hidden = !!t;
      hits.hidden = !t;
      if (!t) return;
      const found = all.filter(([n]) => `${n.name} ${n.value}`.toLowerCase().includes(t)).slice(0, 300);
      hits.replaceChildren(...found.map(([n, path]) => el("div", "", el("span", "dim", clean(path.slice(1, -1).join(" ▸ ")) + (path.length > 2 ? " ▸ " : "")), el("span", "st-name", clean(n.name)), n.value ? el("span", "st-val", clean(n.value)) : null, place(n))),
        ...(found.length ? [] : [el("p", "dim", "Nothing matches.")]));
    });
    box.replaceChildren(
      el("h2", "rx-label", icon("segments"), clean(`${root.kind || "File"} · ${root.value || ""}`)),
      el("p", "dim", `${root.nodes?.toLocaleString?.() ?? all.length} structures${warns ? `, ${warns} marked as wrong` : ""}${pics.length ? `, ${pics.length} pictures` : ""}. Offsets are into the file as opened.`),
      head, gallery, tree, hits);
  }
}
