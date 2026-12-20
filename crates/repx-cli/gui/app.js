// The repX workspace. All analysis happens in Rust behind one `call`; this
// file only shows results. Text from the binary is always set as text, never
// as markup.
import { Graph } from "./graph.js";

const $ = (id) => document.getElementById(id);
const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null)); return e; };
const clean = (s) => s.replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "·");

// ---- backend: `repx gui` on this machine, or WebAssembly in this page ----

const token = location.hash.slice(1);
class Server {
  headers = { "X-Repx-Token": token };
  async call(request) {
    const r = await fetch("api/workbench", { method: "POST", headers: { ...this.headers, "Content-Type": "application/json" }, body: JSON.stringify(request) });
    return r.json();
  }
  async open(file) {
    const r = await fetch("api/open?name=" + encodeURIComponent(file.name), { method: "POST", headers: { ...this.headers, "Content-Type": "application/octet-stream" }, body: file });
    return r.json();
  }
  async exported() { return (await fetch("api/export", { headers: this.headers })).blob(); }
}
class InPage {
  constructor(wasm) { this.wasm = wasm; }
  async call(request) {
    if (!this.w) return { error: "no file is open" };
    const reply = JSON.parse(this.w.call(JSON.stringify(request)));
    if (request.do === "rename" || request.do === "comment") try { localStorage.setItem("repx:" + this.hash, this.w.project()); } catch { /* storage is off */ }
    return reply;
  }
  async open(file) {
    let w;
    try { w = new this.wasm.Workbench(file.name, new Uint8Array(await file.arrayBuffer())); } catch (e) { return { error: String(e.message || e) }; }
    this.w?.free();
    this.w = w;
    this.hash = JSON.parse(w.call('{"do":"info"}')).hash;
    try { const saved = localStorage.getItem("repx:" + this.hash); if (saved) w.attach(saved); } catch { /* storage is off */ }
    return this.call({ do: "info" });
  }
  async exported() { return new Blob([this.w.exported()]); }
}
async function connect() {
  try { if ((await fetch("api/gui", { headers: { "X-Repx-Token": token } })).ok) return new Server(); } catch { /* not served by repx */ }
  const wasm = await import("./pkg/repx_wasm.js");
  await wasm.default();
  return new InPage(wasm);
}

// ---- a list that only renders what is visible ----

class VList {
  constructor(root, render, pick) {
    [this.root, this.render, this.rows, this.sel] = [root, render, [], -1];
    this.inner = el("div");
    root.append(this.inner);
    root.addEventListener("scroll", () => this.paint(), { passive: true });
    new ResizeObserver(() => this.paint()).observe(root);
    root.addEventListener("click", (e) => { const i = this.at(e); if (i >= 0) pick(i, e.target.closest(".link") ? "link" : "click", e.target.closest(".link")); });
    root.addEventListener("dblclick", (e) => { const i = this.at(e); if (i >= 0) pick(i, "follow"); });
    root.addEventListener("keydown", (e) => {
      const page = Math.max(1, Math.floor(root.clientHeight / 20) - 2);
      const to = { ArrowDown: this.sel + 1, ArrowUp: this.sel - 1, PageDown: this.sel + page, PageUp: this.sel - page, Home: 0, End: this.rows.length - 1 }[e.key];
      if (to !== undefined && !e.metaKey && !e.ctrlKey) { e.preventDefault(); pick(Math.max(0, Math.min(this.rows.length - 1, to)), "key"); }
      else if (e.key === "Enter" && this.sel >= 0) { e.preventDefault(); pick(this.sel, "follow"); }
    });
  }
  at(e) { const r = e.target.closest(".row"); return r ? Number(r.dataset.i) : -1; }
  set(rows) { this.rows = rows; this.sel = -1; this.twin = -1; this.inner.style.height = rows.length * 20 + "px"; this.root.scrollTop = 0; this.paint(); }
  select(i, show = true) {
    this.sel = i;
    if (show && i >= 0) {
      const y = i * 20, h = this.root.clientHeight;
      if (y < this.root.scrollTop || y + 20 > this.root.scrollTop + h) this.root.scrollTop = Math.max(0, y - h / 3);
    }
    this.paint();
  }
  paint() {
    const from = Math.max(0, Math.floor(this.root.scrollTop / 20) - 4), to = Math.min(this.rows.length, from + Math.ceil(this.root.clientHeight / 20) + 8);
    const out = [];
    for (let i = from; i < to; i++) {
      const r = this.render(this.rows[i], i);
      r.classList.add("row");
      if (i === this.sel) { r.classList.add("sel"); r.setAttribute("aria-selected", "true"); }
      if (i === this.twin) r.classList.add("twin");
      r.setAttribute("role", "option");
      r.dataset.i = i;
      r.style.top = i * 20 + "px";
      out.push(r);
    }
    this.inner.replaceChildren(...out);
  }
}

// ---- state ----

let api, info = null, fn = null, sel = null, view = "split", which = "functions", trail = [], hexAt = null;
const status = (s) => { $("status").textContent = s; };
async function ask(request) {
  const r = await api.call(request);
  if (r.error) { status(r.error); throw new Error(r.error); }
  return r;
}
const quiet = (p) => p.catch(() => {});
const big = (a) => BigInt(a);

// ---- left: lists ----

const list = new VList($("list"), (r) => {
  const label = which === "strings" ? JSON.stringify(r.name) : r.name;
  const e = el("div", "", el("span", "a", r.addr.slice(2)), el("span", "n" + (which === "strings" ? " str" : r.named === false ? " dim" : ""), clean(label)), el("span", "dim", r.refs ? "×" + r.refs : ""));
  e.title = clean(r.name);
  return e;
}, (i, how) => { list.select(i); if (how !== "key") quiet(go(list.rows[i].addr)); });

let asked = 0;
async function fill() {
  const mine = ++asked;
  const r = await ask({ do: "list", what: which, filter: $("filter").value });
  if (mine !== asked) return; // a newer filter won
  list.set(r.rows);
  $("count").textContent = r.total.toLocaleString();
  mark();
}
const mark = () => { if (which === "functions" && fn) list.select(list.rows.findIndex((r) => r.addr === fn.addr)); };

// ---- center: code ----

const spans = (parts) => parts.map(([t, cls, go]) => { const s = el("span", cls || "", t); if (go) { s.classList.add("link"); s.dataset.go = go; } return s; });

/** The instruction as [text, class, target] pieces. */
function pieces(i) {
  const out = [[i.a.slice(2).padStart(9) + "  ", "a"], [i.m.padEnd(8) + " ", i.f || ""]];
  const inside = i.t && fn && fn.labels.has(i.t);
  if (i.t && (i.f === "jump" || i.f === "branch") && inside) out.push([i.o.replace(i.t, "loc_" + i.t.slice(2)), "label", i.t]);
  else if (i.f === "call" && i.c) out.push([clean(i.c), "call", i.t]);
  else out.push([i.o, "", i.t && !i.c ? i.t : null]);
  if (i.c && i.f !== "call") out.push(["  ; ", "dim"], [clean(i.c), i.c.startsWith('"') ? "str" : "label", i.t]);
  if (i.n) out.push(["  ; " + clean(i.n), "note"]);
  return out;
}

const listing = new VList($("listing"), (r) => r.label ? el("div", "label", r.label) : el("div", "", ...spans(pieces(r))),
  (i, how, link) => { const r = listing.rows[i]; choose(r.a, "listing"); if (how === "link") quiet(go(link.dataset.go)); else if (how === "follow" && r.t) quiet(go(r.t)); });

const WORDS = new Set("if else while do return switch case break continue goto void noreturn char i8 i16 i32 i64 u8 u16 u32 u64 f32 f64 v128".split(" "));
function paintC(line) {
  const out = [["  ".repeat(line.i), ""]];
  for (const [t] of line.t.matchAll(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\/.*|[A-Za-z_][\w:.$]*|\d\w*|\s+|./gu)) {
    const c = t[0];
    if (c === '"' || c === "'") out.push([clean(t), "str"]);
    else if (t.startsWith("//")) out.push([clean(t), "dim"]);
    else if (c >= "0" && c <= "9") out.push([t, "num"]);
    else if (WORDS.has(t)) out.push([t, "kw"]);
    else if (Object.hasOwn(fn.names, t)) out.push([t, "call", fn.names[t]]);
    else out.push([clean(t), ""]);
  }
  return out;
}
const pseudo = new VList($("pseudo"), (r) => el("div", r.note ? "note" : "", ...(r.note ? [r.note] : spans(paintC(r)))),
  (i, how, link) => {
    const r = pseudo.rows[i];
    pseudo.select(i);
    if (r.a) choose(r.a, "pseudo");
    if (how === "link") quiet(go(link.dataset.go)); else if (how === "follow" && r.g) quiet(go(r.g));
  });

const graph = new Graph($("graph"), (a, follow) => {
  choose(a, "graph");
  const i = follow && listing.rows.find((r) => r.a === a);
  if (i && i.t) quiet(go(i.t));
});

const hex = new VList($("hex"), (r) => el("div", "", el("span", "a", r.a.padStart(9) + "  "), el("span", "", r.hex), el("span", "str", "  " + r.text)), (i) => { hex.select(i); sel = "0x" + hex.rows[i].a; details(); });

async function showHex(addr) {
  const r = await ask({ do: "hex", addr, len: 65536 });
  const base = big(r.addr), rows = [];
  for (let i = 0; i < r.bytes.length; i += 32) {
    const part = r.bytes.slice(i, i + 32), b = part.match(/../g);
    rows.push({ a: (base + BigInt(i / 2)).toString(16), hex: b.join(" ").padEnd(47), text: b.map((x) => { const c = parseInt(x, 16); return c >= 32 && c < 127 ? String.fromCharCode(c) : "."; }).join("") });
  }
  hexAt = addr;
  hex.set(rows);
  hex.select(0);
  if (view === "hex") { $("name").textContent = r.region; $("facts").textContent = `${r.start} to ${r.end}${r.writable ? ", writable" : ""}`; }
}

/** Select an address and keep the views in step. */
function choose(addr, from) {
  sel = addr;
  const i = listing.rows.findIndex((r) => r.a === addr);
  if (from !== "listing" || listing.sel !== i) listing.select(i, from !== "listing"); else listing.select(i, true);
  let best = -1;
  pseudo.rows.forEach((r, k) => { if (r.a && big(r.a) <= big(addr) && (best < 0 || big(r.a) > big(pseudo.rows[best].a))) best = k; });
  pseudo.twin = best;
  if (from !== "pseudo") { pseudo.sel = -1; if (best >= 0) { const s = pseudo.root, y = best * 20; if (y < s.scrollTop || y + 20 > s.scrollTop + s.clientHeight) s.scrollTop = Math.max(0, y - s.clientHeight / 3); } }
  pseudo.paint();
  if (from !== "graph") graph.reveal(addr); else { graph.sel = addr; graph.draw(); }
  details();
}

async function load(addr, at) {
  fn = await ask({ do: "function", addr });
  fn.labels = new Set(fn.blocks.map((b) => b.a));
  const targets = new Set(fn.blocks.flatMap((b) => b.succ.filter(([, k]) => k === "true" || k === "jump").map(([t]) => t)));
  listing.set(fn.blocks.flatMap((b) => [...(targets.has(b.a) ? [{ label: "loc_" + b.a.slice(2) + ":", a: null }] : []), ...b.insns]));
  pseudo.set([...fn.notes.map((n) => ({ note: "// note: " + n, i: 0, t: "" })), ...fn.pseudo]);
  graph.set(fn.blocks, (b) => [Object.assign([["loc_" + b.a.slice(2) + ":", "label"]], {}), ...b.insns.map((i) => Object.assign(pieces(i), { addr: i.a }))]);
  heading();
  about();
  mark();
  choose(listing.rows.some((r) => r.a === at) ? at : fn.addr, "load");
}
function heading() {
  $("name").textContent = fn.name;
  const n = fn.blocks.reduce((s, b) => s + b.insns.length, 0);
  $("facts").textContent = `${fn.addr} · ${n.toLocaleString()} instructions · ${fn.blocks.length} blocks · complexity ${fn.complexity} · ${fn.refs} reference${fn.refs === 1 ? "" : "s"}`;
}

async function go(q) {
  const w = await ask({ do: "locate", q });
  if (fn) trail.push({ f: fn.addr, at: sel, view });
  if (w.kind === "import") { trail.pop(); sel = w.addr; await references(w.addr); return; }
  if (w.kind === "data") { setView("hex"); await showHex(w.addr); sel = w.addr; details(); await references(w.addr); return; }
  if (view === "hex") setView("split");
  await load(w.addr, w.addr);
  await references(fn.addr);
  status("");
}
async function back() {
  const t = trail.pop();
  if (!t) return status("No earlier location");
  if (t.view !== view) setView(t.view);
  await load(t.f, t.at);
}
function setView(v) {
  view = v;
  for (const b of $("views").children) b.setAttribute("aria-pressed", String(b.dataset.view === v));
  const split = v === "split";
  $("listing").hidden = $("pseudo").hidden = document.querySelector("[data-resize=listing]").hidden = !split;
  $("graph").hidden = v !== "graph";
  $("hex").hidden = v !== "hex";
  if (v === "graph" && fn) { graph.home(); if (sel) graph.reveal(sel); }
  if (v === "hex") quiet(showHex(sel || hexAt || fn?.addr || info.regions[0]?.addr)); else if (fn) heading();
}

// ---- right: details ----

const button = (label, act) => { const b = el("button", "", label); b.addEventListener("click", act); return b; };
const jump = (addr, text, cls = "") => { const s = el("button", "link mono " + cls, clean(text)); s.style.cssText = "background:none;border:0;padding:0;text-align:left"; s.addEventListener("click", () => quiet(go(addr))); return s; };

function about() {
  const box = $("about");
  box.replaceChildren(el("h2", "", "What it does"));
  if (!fn.beliefs.length) box.append(el("p", "dim", "Nothing here matches a behaviour repX knows."));
  for (const b of fn.beliefs) {
    box.append(el("p", "claim", el("span", "meter", Math.round(b.confidence * 100) + "%"), el("b", "", clean(b.claim))));
    box.append(el("ul", "", ...b.evidence.map((e) => { const a = jump(e.addr, e.addr.slice(2)); a.onclick = null; const li = el("li", "", a, " " + clean(e.text)); return li; })));
  }
  const acts = el("div", "actions");
  if (fn.suggested) acts.append(button(`Name it ${fn.suggested}`, () => quiet(rename(fn.addr, fn.suggested))));
  acts.append(button("Rename…", () => promptRename(fn.addr)), button("Similar functions", () => quiet(question(`functions similar to ${fn.addr}`))));
  box.append(acts);
}

let shownRefs = null;
async function references(addr) {
  const r = await ask({ do: "xrefs", addr });
  shownRefs = addr;
  const box = $("refs");
  box.replaceChildren(el("h2", "", `${r.rows.length} reference${r.rows.length === 1 ? "" : "s"} to ${clean(r.name)}`));
  box.append(el("ul", "", ...r.rows.slice(0, 200).map((x) => el("li", "", jump(x.from, `${x.name}+0x${x.offset.toString(16)}`), el("span", "dim", " " + x.kind)))));
  if (r.rows.length > 200) box.append(el("p", "dim", `${r.rows.length - 200} more not shown`));
}

async function details() {
  const box = $("patches"), i = listing.rows.find((r) => r.a === sel);
  const p = await ask({ do: "patches" }).catch(() => null);
  if (!p) return;
  box.replaceChildren(el("h2", "", sel ? `At ${sel}` : "Patches"));
  if (i && i.m) {
    box.append(el("div", "mono", clean(`${i.m} ${i.o}`)), el("div", "mono dim", i.b.match(/../g).join(" ")));
    const acts = el("div", "actions", button("Comment…", () => promptComment(sel)), button("Edit bytes…", () => promptBytes(sel, i.b)), button("Remove (nop)", () => quiet(patch({ addr: sel, nop: true }))));
    if (i.f === "branch") acts.append(button("Invert jump", () => quiet(patch({ addr: sel, invert: true }))));
    box.append(acts);
  }
  if (p.rows.length) {
    box.append(el("h2", "", `${p.rows.length} patch${p.rows.length === 1 ? "" : "es"}`), el("ul", "", ...p.rows.map((x) => el("li", "", jump(x.addr, x.addr.slice(2)), el("span", "mono", ` ${x.old} → ${x.new}`)))), el("div", "actions", button("Undo last", () => quiet(patch(null)))));
    for (const n of p.notes) box.append(el("p", "note", n));
  }
  $("save").hidden = !p.rows.length;
}
async function patch(change) {
  const at = sel;
  await ask(change ? { do: "patch", ...change } : { do: "undo" });
  await load(fn.addr, at).catch(() => load(info.start, info.start));
  quiet(fill());
  status(change ? `Patched ${change.addr}. Your original file is unchanged.` : "Undone");
}
async function rename(addr, name) {
  const r = await ask({ do: "rename", addr, name });
  await Promise.all([fill(), load(fn.addr, sel)]);
  status(`${addr} is now ${r.name}`);
}

// ---- questions ----

async function question(q) {
  const talk = $("talk");
  talk.append(el("div", "q", q));
  const r = await ask({ do: "ask", q, focus: fn?.addr });
  if (r.understood) talk.append(el("div", "dim", `Read as: ${clean(r.read_as)}`));
  const names = r.places.filter((p) => p.name).sort((a, b) => b.name.length - a.name.length);
  for (const line of r.lines) {
    const d = el("div", "line");
    let rest = line;
    while (rest) {
      // Link the first address or known name in what's left.
      const hit = [rest.match(/0x[0-9a-f]{3,}/), ...names.map((p) => { const at = rest.indexOf(p.name); return at < 0 ? null : Object.assign([p.name], { index: at, go: p.addr }); })].filter(Boolean).sort((a, b) => a.index - b.index)[0];
      if (!hit) { d.append(clean(rest)); break; }
      d.append(clean(rest.slice(0, hit.index)), jump(hit.go || hit[0], hit[0]));
      rest = rest.slice(hit.index + hit[0].length);
    }
    talk.append(d);
  }
  talk.scrollTop = talk.scrollHeight;
}

// ---- prompts and keys ----

function prompt(label, value, act) {
  const d = $("prompt"), input = $("prompt-input");
  $("prompt-label").textContent = label;
  $("prompt-error").textContent = "";
  input.value = value;
  d.showModal();
  input.select();
  d.querySelector("form").onsubmit = async (e) => {
    if (e.submitter?.value === "cancel") return;
    e.preventDefault();
    try { await act(input.value); d.close(); } catch (x) { $("prompt-error").textContent = x.message; }
  };
}
const promptRename = (a) => prompt(`Name for ${a} (empty restores the original)`, a === fn.addr ? (fn.named ? fn.name : fn.suggested || "") : "", (v) => rename(a, v));
const promptComment = (a) => prompt(`Comment at ${a}`, listing.rows.find((r) => r.a === a)?.n || "", async (v) => { await ask({ do: "comment", addr: a, text: v }); await load(fn.addr, a); });
const promptBytes = (a, b) => prompt(`Bytes at ${a}, in hex`, b.match(/../g).join(" "), (v) => patch({ addr: a, bytes: v }));

addEventListener("keydown", (e) => {
  if (e.target.matches("input") || $("prompt").open || e.metaKey || e.ctrlKey || e.altKey || !info) return;
  const row = listing.rows.find((r) => r.a === sel);
  const act = {
    g: () => $("goto-input").focus(), "/": () => $("filter").focus(), "?": () => $("q").focus(),
    Escape: () => quiet(back()), Backspace: () => quiet(back()),
    x: () => quiet(references(row?.t || sel || fn.addr)), n: () => promptRename(fn.addr), ";": () => sel && promptComment(sel),
    1: () => setView("split"), 2: () => setView("graph"), 3: () => setView("hex"),
  }[e.key];
  if (act) { e.preventDefault(); act(); }
});

for (const b of $("views").children) b.addEventListener("click", () => setView(b.dataset.view));
for (const b of document.querySelectorAll("[data-list]")) b.addEventListener("click", () => {
  which = b.dataset.list;
  for (const o of document.querySelectorAll("[data-list]")) o.setAttribute("aria-selected", String(o === b));
  quiet(fill());
});
$("filter").addEventListener("input", () => quiet(fill()));
$("goto").addEventListener("submit", (e) => { e.preventDefault(); const i = $("goto-input"); if (i.value.trim()) go(i.value.trim()).then(() => { i.value = ""; i.blur(); }, () => {}); });
$("question").addEventListener("submit", (e) => { e.preventDefault(); const i = $("q"); if (i.value.trim()) { quiet(question(i.value.trim())); i.value = ""; } });
for (const i of document.querySelectorAll("input")) i.addEventListener("keydown", (e) => { if (e.key === "Escape" && !$("prompt").open) i.blur(); });

for (const g of document.querySelectorAll(".grip")) g.addEventListener("pointerdown", (e) => {
  g.setPointerCapture(e.pointerId);
  const id = g.dataset.resize, box = $(id), start = box.getBoundingClientRect().width, x = e.clientX, sign = id === "info" ? -1 : 1;
  const move = (m) => document.documentElement.style.setProperty("--" + id, Math.max(140, Math.min(innerWidth * 0.7, start + sign * (m.clientX - x))) + "px");
  g.addEventListener("pointermove", move);
  g.addEventListener("pointerup", () => g.removeEventListener("pointermove", move), { once: true });
});

// ---- opening and saving ----

async function show(i) {
  info = i;
  trail = []; fn = null; sel = null;
  $("welcome").hidden = true;
  $("desk").hidden = false;
  $("file").replaceChildren(el("b", "", clean(i.title)), ` ${i.format} · ${i.arch} · ${i.size.toLocaleString()} bytes`);
  document.title = `${clean(i.title)} · repX`;
  $("talk").replaceChildren();
  $("filter").value = "";
  if (view === "hex") setView("split");
  await fill();
  if (i.start) { await load(i.start, i.start); await references(i.start); }
  const b = await ask({ do: "behaviour" });
  const talk = $("talk");
  if (b.claims.length) talk.append(el("div", "dim", "From the code, this program:"));
  for (const c of b.claims.slice(0, 8)) talk.append(el("div", "line", "• " + clean(c.belief.claim) + " ", jump(c.addr, c.name || c.addr)));
  status(`${i.functions.toLocaleString()} functions, ${i.imports} imports`);
}
async function open(file) {
  if (!file) return;
  status(`Reading ${file.name}…`);
  $("why").textContent = "";
  const r = await api.open(file).catch((e) => ({ error: e.message }));
  if (r.error) { status(r.error); $("why").textContent = r.error; return; }
  await quiet(show(r));
}
for (const id of ["open", "open-2"]) $(id).addEventListener("click", () => $("picker").click());
$("picker").addEventListener("change", (e) => { open(e.target.files[0]); e.target.value = ""; });
$("save").addEventListener("click", async () => {
  const a = el("a"), url = URL.createObjectURL(await api.exported());
  a.href = url;
  a.download = info.title.replace(/(\.[^.]*)?$/, ".patched$1");
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
});
addEventListener("dragover", (e) => { e.preventDefault(); document.body.classList.add("drop"); });
addEventListener("dragleave", (e) => { if (!e.relatedTarget) document.body.classList.remove("drop"); });
addEventListener("drop", (e) => { e.preventDefault(); document.body.classList.remove("drop"); open(e.dataTransfer.files[0]); });

try {
  api = await connect();
  const i = await api.call({ do: "info" });
  if (!i.error) await quiet(show(i));
} catch (e) {
  $("why").textContent = "The analysis engine could not start: " + e.message;
}
