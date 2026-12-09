// repX in-browser inspector — phosphor terminal edition.
//
// Runs repx-core + the rule engine + identification (compiled to WebAssembly
// by site/build.sh) on a file the user picks. Nothing is uploaded: bytes go
// from File.arrayBuffer() straight into the module, and the page's CSP only
// allows connections to its own origin.
//
// Everything rendered from a binary (names, strings, versions, evidence) is
// attacker-controlled, so the DOM is built only with createElement and text
// nodes via h(). There is no innerHTML anywhere in this file.

import init, {
  inspect_json,
  inspect_slice_json,
  explain_json,
  ident_json,
  triage_json,
  strings_json,
  version,
  GraphBuilder,
  WasmModule,
  remx_system,
  file_prompt,
  content_hash,
} from "./pkg/repx_wasm.js";
import { mountGraph } from "./graph-view.js";

const MAX_BYTES = 256 * 1024 * 1024;
const MAX_PROJECT_FILES = 2000;
const MAX_LABEL = "256 MiB"; // MAX_BYTES, as people say it
const MAX_SYMBOL_ROWS = 500;
const HEX_ROWS = 32;
const $ = (id) => document.getElementById(id);

/** Build an element. String children become text nodes, never markup. */
function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

const hex = (n) => `0x${n.toString(16)}`;
const parseOffset = (s) => {
  const t = String(s).trim().toLowerCase();
  const n = t.startsWith("0x") ? parseInt(t.slice(2), 16) : parseInt(t, 10);
  return Number.isFinite(n) && n >= 0 ? n : null;
};

function fmtBytes(n) {
  if (n < 1000) return `${n} B`;
  if (n < 1e6) return `${(n / 1e3).toFixed(1)} KB`;
  if (n < 1e9) return `${(n / 1e6).toFixed(1)} MB`;
  return `${(n / 1e9).toFixed(2)} GB`;
}

// Browser storage is a per-viewer convenience only; it may be unavailable.
const store = {
  get(k) {
    try {
      return localStorage.getItem(k);
    } catch {
      return null;
    }
  },
  set(k, v) {
    try {
      localStorage.setItem(k, v);
    } catch {
      /* private mode / blocked: theme just won't persist */
    }
  },
};

// ---------- theme ----------

const themeButtons = [...document.querySelectorAll("[data-set-theme]")];
const lightQuery = matchMedia("(prefers-color-scheme: light)");

/** Graph views redraw with the theme's colors (they read CSS variables). */
const graphViews = new Set();

function applyTheme(name) {
  document.documentElement.dataset.theme = name;
  const effective = name === "auto" ? (lightQuery.matches ? "paper" : "green") : name;
  for (const b of themeButtons) b.setAttribute("aria-pressed", String(b.dataset.setTheme === effective));
  for (const v of graphViews) v.redraw();
}

for (const b of themeButtons) {
  b.addEventListener("click", () => {
    applyTheme(b.dataset.setTheme);
    store.set("repx-theme", b.dataset.setTheme);
  });
}
lightQuery.addEventListener("change", () => {
  if (document.documentElement.dataset.theme === "auto") applyTheme("auto");
});
applyTheme(store.get("repx-theme") || "auto");

// ---------- FX switchboard ----------
// Each effect is an attribute on <html> (data-scan / data-glow / data-refresh
// / data-motion = on|off) that the stylesheet keys on. Defaults follow the
// OS: reduced motion turns off motion + refresh band, increased contrast
// turns off scanlines + glow. Choices persist per viewer.

const FX_KEYS = ["scan", "glow", "refresh", "motion"];

function fxDefaults() {
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const contrast = matchMedia("(prefers-contrast: more)").matches;
  return { scan: !contrast, glow: !contrast, refresh: !reduce, motion: !reduce };
}

const fx = (() => {
  let saved = {};
  try {
    saved = JSON.parse(store.get("repx-fx") || "{}") || {};
  } catch {
    saved = {};
  }
  return { ...fxDefaults(), ...saved };
})();

function applyFx() {
  for (const k of FX_KEYS) document.documentElement.dataset[k] = fx[k] ? "on" : "off";
  for (const box of document.querySelectorAll("[data-fx]")) box.checked = !!fx[box.dataset.fx];
  for (const v of graphViews) v.redraw();
}

function setFx(changes) {
  Object.assign(fx, changes);
  store.set("repx-fx", JSON.stringify(fx));
  applyFx();
}

for (const box of document.querySelectorAll("[data-fx]")) {
  box.addEventListener("change", () => setFx({ [box.dataset.fx]: box.checked }));
}
for (const b of document.querySelectorAll("[data-fx-all]")) {
  b.addEventListener("click", () => setFx(Object.fromEntries(FX_KEYS.map((k) => [k, b.dataset.fxAll === "on"]))));
}
applyFx();

/** Smooth scrolling only while motion is on. */
const scrollMode = () => (fx.motion ? "smooth" : "auto");

// ---------- elements & state ----------

const els = {
  drop: $("drop"),
  panel: $("panel"),
  file: $("file"),
  sample: $("sample"),
  engine: $("engine"),
  result: $("result"),
  name: $("r-name"),
  size: $("r-size"),
  unparsed: $("r-unparsed"),
  ident: $("ident"),
  playbook: $("playbook"),
  facts: $("facts"),
  findings: $("findings"),
  sliceWrap: $("slice-wrap"),
  slice: $("slice"),
  symFilter: $("sym-filter"),
  symTable: $("sym-table"),
  hex: $("hex"),
  hexAt: $("hex-at"),
  hexWhere: $("hex-where"),
  raw: $("raw"),
  state: $("sb-state"),
};

/** The file currently shown, and what repX made of it. */
let current = null;
let ready = false;
const hexView = { at: 0, hlStart: -1, hlEnd: -1 };

function setState(s) {
  els.state.textContent = s;
}

function engineMessage(text, isErr = false) {
  els.engine.textContent = text;
  els.engine.classList.toggle("err", isErr);
}

// ---------- engine ----------

async function boot() {
  const t0 = performance.now();
  const flag = $("boot-wasm");
  try {
    await init();
    ready = true;
    const ms = Math.max(1, Math.round(performance.now() - t0));
    flag.textContent = "OK";
    flag.className = "ok";
    engineMessage(`engine ready · repx-core ${version()} · webassembly · ${ms} ms`);
    $("ver").textContent = `ENGINE repx-core ${version()} wasm`;
    setState("READY");
    remxProbe();
    const want = new URLSearchParams(location.search).get("sample");
    if (want === "wasm") loadSampleWasm();
    else if (want != null) loadSample();
  } catch (err) {
    flag.textContent = "FAIL";
    flag.className = "fail";
    engineMessage(`couldn't load the WebAssembly engine (${err.message}). Run site/build.sh and serve site/ over http.`, true);
    $("ver").textContent = "ENGINE unavailable";
    setState("ERROR");
  }
}

function run(slice) {
  const { bytes } = current;
  current.slice = slice;
  current.inspection = JSON.parse(slice >= 0 ? inspect_slice_json(bytes, slice) : inspect_json(bytes));
  current.findings = JSON.parse(explain_json(bytes, slice)).findings;
  current.ident = JSON.parse(ident_json(bytes, slice));
}

function analyze(name, buffer, fromProject = false) {
  if (!ready) return;
  if (buffer.byteLength > MAX_BYTES) {
    engineMessage(`${fmtBytes(buffer.byteLength)} is over the ${MAX_LABEL} in-browser limit. Use the CLI for this one.`, true);
    return;
  }
  engineMessage("analyzing…");
  els.drop.dataset.state = "busy";
  setState("BUSY");
  // A timeout, not requestAnimationFrame: rAF never fires in background tabs.
  setTimeout(() => {
    try {
      // The previous file's WebAssembly handle lives in the engine's memory.
      if (current && current.wasm) current.wasm.free();
      current = { name, bytes: new Uint8Array(buffer), fromProject };
      const t0 = performance.now();
      run(-1);
      openWasm();
      current.ms = performance.now() - t0;
      render();
      setState("READY");
    } catch (err) {
      engineMessage(`analysis failed: ${err.message}`, true);
      setState("ERROR");
    } finally {
      els.drop.dataset.state = "idle";
    }
  }, 30);
}

/** The sample module is this page's own engine: real rustc + wasm-bindgen output. */
async function loadSampleWasm() {
  try {
    const resp = await fetch("pkg/repx_wasm_bg.wasm");
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    analyze("repx_wasm_bg.wasm", await resp.arrayBuffer());
  } catch (err) {
    engineMessage(`couldn't load the sample module (${err.message}). Run site/build.sh.`, true);
  }
}

async function loadSample() {
  try {
    const resp = await fetch("sample/hello_x64.o");
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    analyze("hello_x64.o", await resp.arrayBuffer());
  } catch (err) {
    engineMessage(`couldn't load the sample (${err.message}). Run site/build.sh to place it.`, true);
  }
}

// ---------- rendering ----------

function render() {
  const { name, bytes, inspection, ms } = current;
  const t = inspection.triage;
  const p = inspection.program;

  els.name.textContent = name;
  els.size.textContent = `${fmtBytes(bytes.length)} · ${ms < 1 ? "<1" : Math.round(ms)} ms`;

  const fat = t.slices.length > 0;
  els.sliceWrap.hidden = !fat;
  if (fat && els.slice.dataset.for !== name) {
    els.slice.replaceChildren(...t.slices.map((arch, i) => h("option", { value: i }, `${i}:${arch}`)));
    els.slice.dataset.for = name;
  }
  if (fat) els.slice.value = String(Math.max(0, current.slice));

  els.unparsed.hidden = !!p;
  if (!p) {
    els.unparsed.textContent = `${t.format}: identified and carved, but its structure isn't parsed yet — no sections or symbols.`;
  }

  renderIdent();
  renderPlaybook();
  renderFacts(t, p);
  renderFindings();
  renderTables(t, p);
  els.raw.textContent = JSON.stringify({ ...inspection, ident: current.ident, findings: current.findings }, null, 2);

  Object.assign(hexView, { at: 0, hlStart: -1, hlEnd: -1 });
  renderHex();

  $("back-project").hidden = !current.fromProject;
  ensureOpen("inspect");
  els.drop.hidden = true;
  $("project").hidden = true;
  els.result.hidden = false;
  engineMessage("");
  // The graph tab is the default view (CODE for WebAssembly); a tab must be
  // visible before its canvas lays out.
  renderCode();
  selectTab(current.wasm ? $("tab-code") : $("tab-graph"));
  renderFileGraph();
  els.result.scrollIntoView({ block: "nearest", behavior: scrollMode() });
}

// ---------- single-file graph ----------

let fileGraph = null;

function renderFileGraph() {
  const b = new GraphBuilder();
  try {
    b.add(current.name, current.bytes);
    current.graph = JSON.parse(b.toJson(true));
  } finally {
    b.free();
  }
  if (!fileGraph) {
    fileGraph = mountGraph($("graph-1"), current.graph, {
      animate: () => fx.motion,
      onSelect: showFileGraphSelection,
      onOpen: (n) => {
        const off = parseOffset(n.attrs.offset ?? "");
        if (off != null) openHex(off, Number(n.attrs.size) || 16);
      },
    });
    graphViews.add(fileGraph);
  } else {
    fileGraph.setGraph(current.graph);
  }
  $("graph-1-sel").replaceChildren();
}

function showFileGraphSelection(n) {
  const out = $("graph-1-sel");
  if (!n) {
    out.replaceChildren();
    return;
  }
  const attrs = Object.entries(n.attrs).filter(([k]) => k !== "path").map(([k, v]) => `${k} ${v}`);
  const off = parseOffset(n.attrs.offset ?? "");
  out.replaceChildren(
    h(
      "span",
      {},
      h("span", { class: "hit-name" }, `[${n.kind}] ${n.label}`),
      attrs.length ? ` · ${attrs.join(" · ")}` : "",
      off != null ? [" ", gotoButton(off, Number(n.attrs.size) || 16, "[ SHOW BYTES ]")] : null,
    ),
  );
}

/** A clickable offset that opens the hex view there. */
function gotoButton(offset, len, label) {
  const off = typeof offset === "string" ? parseOffset(offset) : offset;
  if (off == null) return null;
  return h(
    "button",
    {
      type: "button",
      class: "goto",
      title: `show bytes at ${hex(off)}`,
      onclick: () => openHex(off, len || 16),
    },
    label || `@${hex(off)}`,
  );
}

function renderIdent() {
  const hits = current.ident.hits;
  if (!hits.length) {
    els.ident.replaceChildren(h("p", { class: "empty" }, "no toolchain, packer, library, crypto, or embedded-file signatures matched."));
    return;
  }
  const groups = [];
  for (const hit of hits) {
    const last = groups[groups.length - 1];
    if (last && last.kind === hit.kind) last.items.push(hit);
    else groups.push({ kind: hit.kind, items: [hit] });
  }
  els.ident.replaceChildren(
    ...groups.map((g) =>
      h(
        "div",
        { class: "idgroup" },
        h("span", { class: "idgroup-k" }, `[${g.kind}]`),
        h(
          "ul",
          { class: "idlist" },
          g.items.map((x) =>
            h(
              "li",
              {},
              h("span", { class: "hit-name" }, x.name),
              x.version ? h("span", { class: "hit-ver" }, ` ${x.version}`) : null,
              x.offset ? [" ", gotoButton(x.offset, x.size || 16)] : null,
              x.size ? h("span", { class: "dim" }, ` ${fmtBytes(x.size)}`) : null,
              x.kind !== "embedded" && x.evidence.length ? h("div", { class: "hit-ev" }, `└─ ${x.evidence[0]}`) : null,
            ),
          ),
        ),
      ),
    ),
  );
}

/** Same rule as the CLI: takes the file, or is a repx/npx invocation. */
function isCommand(tool) {
  return tool.includes("<file>") || tool.startsWith("repx ") || tool.startsWith("npx ");
}

function shellQuote(s) {
  return /^[\w./@:+-]+$/.test(s) ? s : `'${s.replace(/'/g, "'\\''")}'`;
}

function renderPlaybook() {
  const file = shellQuote(current.name);
  els.playbook.replaceChildren(
    ...current.ident.playbook.map((s) =>
      h(
        "li",
        {},
        h("span", { class: "step-title" }, s.title),
        h("p", { class: "step-detail" }, s.detail),
        s.tools.map((tool) => {
          const text = tool.replaceAll("<file>", file);
          // Runnable commands get a prompt and COPY; tool names are labels.
          return isCommand(tool)
            ? h("p", { class: "cmd" }, h("code", {}, text), copyButton(text))
            : h("p", { class: "tool" }, h("span", { class: "dim" }, "→ "), text);
        }),
      ),
    ),
  );
}

function copyButton(text) {
  const btn = h("button", { type: "button", class: "copy", "aria-label": `copy: ${text}` }, "COPY");
  btn.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(text);
      btn.textContent = "OK";
    } catch {
      btn.textContent = "N/A";
    }
    setTimeout(() => (btn.textContent = "COPY"), 1200);
  });
  return btn;
}

function kv(label, value, note) {
  return h(
    "div",
    { class: "kv" },
    h("dt", {}, label),
    h("span", { class: "leader", "aria-hidden": "true" }),
    h("dd", {}, value, note ? h("small", {}, note) : null),
  );
}

function renderFacts(t, p) {
  const cells = 20;
  const filled = Math.round((t.entropy / 8) * cells);
  const bar = h("span", { class: "bar", "aria-hidden": "true" }, `[${"█".repeat(filled)}${"░".repeat(cells - filled)}]`);
  const arch = p ? p.arch : t.arch;
  const layout = p ? `${p.word_size} ${p.endianness}` : `${t.word_size} ${t.endianness}`;
  els.facts.replaceChildren(
    kv("FORMAT", t.format, t.slices.length ? `slices: ${t.slices.join(", ")}` : null),
    kv("ARCH", arch),
    kv("LAYOUT", layout),
    current.wasm
      ? kv(
          "START",
          current.wasmInfo.start != null ? `func ${current.wasmInfo.start} ${current.wasmInfo.functions[current.wasmInfo.start]?.name ?? ""}` : "none",
          current.wasmInfo.start != null ? "runs at instantiation" : "the host calls the exports",
        )
      : kv("ENTRY", p && p.entry ? p.entry : "none", p && p.image_base ? `image base ${p.image_base}` : null),
    kv("SIZE", `${current.bytes.length.toLocaleString()} B`),
    kv("FNV-1a", t.content_hash),
    kv("ENTROPY", [bar, ` ${t.entropy.toFixed(2)}`], t.entropy_label),
  );
}

function renderFindings() {
  const f = current.findings;
  if (!f.length) {
    els.findings.replaceChildren(h("li", { class: "empty" }, "no rules fired."));
    return;
  }
  const label = { warn: "WARN", notice: "NOTE", info: "INFO" };
  els.findings.replaceChildren(
    ...f.map((x) =>
      h(
        "li",
        { class: "finding", dataset: { sev: x.severity } },
        h("span", { class: "sev" }, label[x.severity] || x.severity),
        h("span", { class: "f-id" }, x.id),
        h("span", { class: "f-title" }, x.title),
        x.evidence.length ? h("ul", { class: "f-ev" }, x.evidence.map((e) => h("li", {}, e))) : null,
      ),
    ),
  );
}

function perms(s) {
  return h("span", { class: "perm", "aria-label": s }, [...s].map((c) => h("span", { class: c === "-" ? "off" : "on" }, c)));
}

/** rows: arrays of cells; opts.jump(rowIndex) -> [offset, len] makes rows open the hex view. */
function table(head, rows, opts = {}) {
  if (!rows.length) return h("p", { class: "empty" }, opts.empty || "nothing to show.");
  const numeric = opts.numeric || [];
  return h(
    "div",
    { class: "scroll" },
    h(
      "table",
      {},
      h("thead", {}, h("tr", {}, head.map((c, i) => h("th", { scope: "col", class: numeric.includes(i) ? "num" : null }, c)))),
      h(
        "tbody",
        {},
        rows.map((r, ri) => {
          const target = opts.jump ? opts.jump(ri) : null;
          const tr = h(
            "tr",
            { class: target ? "jump" : null, title: target ? `show bytes at ${hex(target[0])}` : null },
            r.map((cell, i) => h("td", { class: numeric.includes(i) ? "num" : head[i] === "name" ? "name" : null }, cell)),
          );
          if (target) tr.addEventListener("click", () => openHex(target[0], target[1]));
          return tr;
        }),
      ),
    ),
  );
}

function setCount(tab, n) {
  const c = $(`tab-${tab}`).querySelector(".count");
  if (c) c.textContent = n == null ? "" : String(n);
}

function renderTables(t, p) {
  const sections = p ? p.sections : [];
  const segments = p ? p.segments : [];
  const libraries = p ? p.libraries : [];
  const notes = [...t.notes, ...(p ? p.notes : [])];
  const len = current.bytes.length;

  $("pane-sections").replaceChildren(
    table(
      ["#", "name", "addr", "offset", "size", "perm", "kind"],
      sections.map((s, i) => [i, s.name, s.addr, hex(s.offset), s.size.toLocaleString(), perms(s.perms), s.kind]),
      {
        numeric: [0, 4],
        jump: (i) => (sections[i].size > 0 && sections[i].offset < len ? [sections[i].offset, sections[i].size] : null),
        empty: "no sections.",
      },
    ),
  );
  $("pane-segments").replaceChildren(
    table(
      ["name", "vaddr", "vsize", "file off", "file size", "perm"],
      segments.map((s) => [s.name, s.vaddr, s.vsize.toLocaleString(), hex(s.file_off), s.file_size.toLocaleString(), perms(s.perms)]),
      {
        numeric: [2, 4],
        jump: (i) => (segments[i].file_size > 0 && segments[i].file_off < len ? [segments[i].file_off, segments[i].file_size] : null),
        empty: "no segments.",
      },
    ),
  );
  $("pane-libraries").replaceChildren(
    libraries.length ? h("ul", { class: "list" }, libraries.map((l) => h("li", {}, l))) : h("p", { class: "empty" }, "no dynamic libraries recorded."),
  );
  $("pane-notes").replaceChildren(
    notes.length ? h("ul", { class: "list" }, notes.map((n) => h("li", {}, n))) : h("p", { class: "empty" }, "no parser notes."),
  );

  setCount("sections", sections.length);
  setCount("segments", segments.length);
  setCount("symbols", p ? p.symbols.length : 0);
  setCount("libraries", libraries.length);
  setCount("notes", notes.length);

  els.symFilter.value = "";
  renderSymbols();
}

function renderSymbols() {
  const p = current && current.inspection.program;
  const all = p ? p.symbols : [];
  const q = els.symFilter.value.trim().toLowerCase();
  const matches = q ? all.filter((s) => s.name.toLowerCase().includes(q)) : all;
  const shown = matches.slice(0, MAX_SYMBOL_ROWS);
  const rows = shown.map((s) => [s.value, s.kind, s.defined ? "def" : h("span", { class: "tag-und" }, "UND"), s.global ? "global" : "local", s.name]);
  const note =
    matches.length > shown.length
      ? h("p", { class: "table-note" }, `showing ${shown.length} of ${matches.length} — filter to narrow, or [ SAVE JSON ] for all.`)
      : q
        ? h("p", { class: "table-note" }, `${matches.length} of ${all.length} match.`)
        : null;
  // `note` may be null; replaceChildren would print it as the text "null".
  els.symTable.replaceChildren(table(["value", "kind", "state", "scope", "name"], rows, { empty: "no symbols." }), ...(note ? [note] : []));
}

// ---------- hex viewer ----------

function rowWidth() {
  return matchMedia("(max-width: 600px)").matches ? 8 : 16;
}

/** Where an offset lives, like `repx hex` prints it. */
function placeOf(off) {
  const p = current.inspection.program;
  if (!p) return "";
  const s = p.sections.find((x) => x.size > 0 && off >= x.offset && off < x.offset + x.size);
  if (s) return `in ${s.name} (${s.perms})`;
  const g = p.segments.find((x) => x.file_size > 0 && off >= x.file_off && off < x.file_off + x.file_size);
  if (g) return `in segment ${g.name} (${g.perms})`;
  return "outside mapped sections";
}

function renderHex() {
  if (!current) return;
  const b = current.bytes;
  const w = rowWidth();
  const start = Math.min(Math.floor(hexView.at / w) * w, Math.max(0, Math.floor((b.length - 1) / w) * w));
  const end = Math.min(b.length, start + HEX_ROWS * w);
  const inHl = (i) => i >= hexView.hlStart && i < hexView.hlEnd;
  const frag = document.createDocumentFragment();

  // Merge runs of same-class characters into single nodes.
  const emit = (line, cls, text) => {
    const last = line[line.length - 1];
    if (last && last.cls === cls) last.text += text;
    else line.push({ cls, text });
  };

  for (let row = start; row < end; row += w) {
    const line = [];
    emit(line, "off", row.toString(16).padStart(8, "0"));
    emit(line, "", "  ");
    for (let i = 0; i < w; i++) {
      const at = row + i;
      if (i === 8) emit(line, "", " ");
      if (at >= b.length) {
        emit(line, "", "   ");
        continue;
      }
      const byte = b[at];
      emit(line, inHl(at) ? "hl" : byte === 0 ? "z" : "", byte.toString(16).padStart(2, "0"));
      emit(line, inHl(at) && inHl(at + 1) && i !== w - 1 ? "hl" : "", " ");
    }
    emit(line, "", " ");
    for (let i = 0; i < w && row + i < b.length; i++) {
      const byte = b[row + i];
      emit(line, inHl(row + i) ? "hl" : "asc", byte >= 0x20 && byte < 0x7f ? String.fromCharCode(byte) : ".");
    }
    emit(line, "", "\n");
    for (const seg of line) frag.append(seg.cls ? h("span", { class: seg.cls }, seg.text) : document.createTextNode(seg.text));
  }
  els.hex.replaceChildren(frag);
  els.hexAt.value = hex(hexView.at);
  els.hexWhere.textContent = `${hex(start)}..${hex(end)} of ${hex(b.length)} · ${placeOf(hexView.at)}`;
}

function openHex(offset, len = 16) {
  if (!current) return;
  const b = current.bytes;
  hexView.at = Math.min(Math.max(0, offset), Math.max(0, b.length - 1));
  hexView.hlStart = hexView.at;
  hexView.hlEnd = Math.min(b.length, hexView.at + Math.max(1, Math.min(len, HEX_ROWS * rowWidth())));
  selectTab($("tab-hex"));
  renderHex();
  $("tab-hex").scrollIntoView({ block: "start", behavior: scrollMode() });
}

$("hex-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const off = parseOffset(els.hexAt.value);
  if (off == null || !current) {
    els.hexWhere.textContent = "offset: decimal or 0x-prefixed hex";
    return;
  }
  openHex(off, 1);
});

$("hex-prev").addEventListener("click", () => {
  hexView.at = Math.max(0, hexView.at - HEX_ROWS * rowWidth());
  renderHex();
});

$("hex-next").addEventListener("click", () => {
  if (!current) return;
  hexView.at = Math.min(current.bytes.length - 1, hexView.at + HEX_ROWS * rowWidth());
  renderHex();
});

matchMedia("(max-width: 600px)").addEventListener("change", renderHex);

// ---------- tabs ----------

const tabs = [...document.querySelectorAll('[role="tab"]')];

function selectTab(tab) {
  for (const t of tabs) {
    const on = t === tab;
    t.setAttribute("aria-selected", String(on));
    t.tabIndex = on ? 0 : -1;
    $(t.getAttribute("aria-controls")).hidden = !on;
  }
  // A hidden canvas has no size; lay the graph out once its tab is shown.
  if (tab.id === "tab-graph" && fileGraph) {
    fileGraph.resize();
    fileGraph.fit();
  }
  if (tab.id === "tab-code" && callView) {
    callView.resize();
    callView.fit();
  }
}

for (const tab of tabs) {
  tab.addEventListener("click", () => selectTab(tab));
  tab.addEventListener("keydown", (e) => {
    // The CODE tab only exists for WebAssembly; skip it while hidden.
    const shown = tabs.filter((t) => !t.hidden);
    const i = shown.indexOf(tab);
    const next =
      e.key === "ArrowRight" ? shown[(i + 1) % shown.length] : e.key === "ArrowLeft" ? shown[(i - 1 + shown.length) % shown.length] : null;
    if (next) {
      e.preventDefault();
      selectTab(next);
      next.focus();
    }
  });
}

// ---------- code (WebAssembly) ----------
// For a module: the function table, a listing per function with clickable
// call targets, cross-references, and the call graph around the selection.
// Every function is decoded once when the file loads (WasmModule's call map);
// moving around only decodes the function being shown.

const CODE_LINES = 4000;
const FN_ROWS = 400;
// Depth 1 (direct callers + callees) stays readable around hub functions.
const code = { fn: -1, back: [], fwd: [], show: "all", depth: 1, all: false, full: false };
let callView = null;

function openWasm() {
  if (current.inspection.triage.format !== "WebAssembly") return;
  try {
    current.wasm = new WasmModule(current.bytes);
    current.wasmInfo = JSON.parse(current.wasm.infoJson());
  } catch (e) {
    current.wasm = null;
    current.wasmError = e.message || String(e);
  }
}

const fnInfo = (i) => current.wasmInfo.functions[i];

function renderCode() {
  const tab = $("tab-code");
  tab.hidden = !current.wasm;
  if (!current.wasm) return;
  const info = current.wasmInfo;
  const fns = info.functions;
  const imported = fns.filter((f) => f.imported).length;
  const produced = info.producers.map((p) => `${p.field}: ${p.values.join(", ")}`);
  $("code-summary").textContent = [
    `${fns.length} functions (${imported} imported, ${info.defined} defined — ${info.decoded_completely} decoded completely)`,
    `${info.exports.length} exports`,
    info.memory.count ? `${info.memory.count} memor${info.memory.count > 1 ? "ies" : "y"}${info.memory.memory64 ? " (64-bit)" : ""}${info.memory.shared ? " (shared)" : ""}` : "no memory",
    ...produced,
  ].join(" · ");
  setCount("code", fns.length);
  Object.assign(code, { fn: -1, back: [], fwd: [], full: false });
  $("fn-filter").value = "";
  renderFnList();
  // Start where the host does: the start function, else the first exported
  // function, else the first one with a body.
  const exported = info.exports.find((e) => e.kind === "func" && fns[e.index] && !fns[e.index].imported);
  const first = info.start ?? (exported ? exported.index : (fns.find((f) => !f.imported) || fns[0] || { index: -1 }).index);
  if (first >= 0) gotoFn(first, false);
}

function fnMatches() {
  const q = $("fn-filter").value.trim().toLowerCase();
  return current.wasmInfo.functions.filter(
    (f) =>
      (code.show === "all" || (code.show === "exports" ? f.exported : f.imported)) &&
      (!q || String(f.index) === q || f.name.toLowerCase().includes(q)),
  );
}

function fmtSize(n) {
  return n >= 10000 ? `${Math.round(n / 1000)}K` : String(n);
}

function renderFnList() {
  const m = fnMatches();
  const shown = m.slice(0, FN_ROWS);
  $("fn-list").replaceChildren(
    ...shown.map((f) =>
      h(
        "li",
        {},
        h(
          "button",
          { type: "button", class: "fn-row", "data-fn": f.index, "aria-current": f.index === code.fn ? "true" : null, title: `${f.name} ${f.type}` },
          h("span", { class: "fn-i" }, String(f.index)),
          h("span", { class: "fn-n" }, f.name),
          // Both can hold: a module may re-export an import.
          f.imported ? h("span", { class: "fn-tag" }, "IMP") : null,
          f.exported ? h("span", { class: "fn-tag" }, "EXP") : null,
          f.size ? h("span", { class: "fn-sz" }, fmtSize(f.size)) : null,
        ),
      ),
    ),
  );
  $("fn-note").textContent = m.length > shown.length ? `${shown.length} of ${m.length} shown — type to narrow` : `${m.length} function${m.length === 1 ? "" : "s"}`;
}

function markFnList() {
  for (const b of $("fn-list").querySelectorAll("[data-fn]")) {
    if (Number(b.dataset.fn) === code.fn) {
      b.setAttribute("aria-current", "true");
      b.scrollIntoView({ block: "nearest" });
    } else b.removeAttribute("aria-current");
  }
}

function gotoFn(i, push = true) {
  if (!current || !current.wasm || !(i >= 0 && i < current.wasmInfo.functions.length)) return;
  if (push && code.fn >= 0 && code.fn !== i) {
    code.back.push(code.fn);
    code.fwd = [];
  }
  code.fn = i;
  code.full = false;
  $("fn-back").disabled = !code.back.length;
  $("fn-fwd").disabled = !code.fwd.length;
  renderListing();
  renderXrefs();
  renderCallGraph();
  markFnList();
}

/** Mnemonic → color class, by what the instruction does. */
function opClass(op) {
  if (/^(call|return_call)/.test(op)) return "op-call";
  if (/^(block|loop|if|else|end|try|try_table|catch|catch_all|delegate|throw|throw_ref|rethrow|br|br_if|br_table|br_on_\w+|return|unreachable|nop)$/.test(op)) return "op-ctl";
  if (op.endsWith(".const")) return "op-const";
  if (/^(local|global|table)\./.test(op)) return "op-var";
  if (/\.(load|store)|^memory\.|atomic/.test(op)) return "op-mem";
  return "op";
}

function renderListing() {
  const f = fnInfo(code.fn);
  const L = JSON.parse(current.wasm.disasmJson(code.fn, code.full ? 1e7 : CODE_LINES));
  current.listing = L;
  // Through h(): replaceChildren would print a null as the text "null".
  $("fn-title").replaceChildren(
    h("span", {}, h("span", { class: "hit-name" }, `${code.fn} · ${f.name}`), f.type ? h("span", { class: "dim" }, ` ${f.type}`) : null),
  );
  $("fn-bytes").disabled = f.offset == null;
  const frag = document.createDocumentFragment();
  frag.append(h("span", { class: "ls-head" }, L.header), "\n");
  if (L.locals) frag.append(h("span", { class: "ls-dim" }, `          ;; ${L.locals}`), "\n");
  for (const ln of L.lines) {
    frag.append(h("span", { class: "ls-off" }, ln.o.toString(16).padStart(8, "0")), "  ");
    if (ln.d) frag.append(h("span", { class: "ls-guide" }, "│ ".repeat(ln.d)));
    const sp = ln.t.indexOf(" ");
    const op = sp < 0 ? ln.t : ln.t.slice(0, sp);
    frag.append(h("span", { class: opClass(op) }, op));
    if (ln.c != null) frag.append(" ", h("button", { type: "button", class: "ls-call", "data-fn": ln.c, title: `open function ${ln.c}` }, ln.t.slice(sp + 1)));
    else if (sp >= 0) frag.append(h("span", { class: "ls-arg" }, ln.t.slice(sp)));
    frag.append("\n");
  }
  if (L.error) frag.append(h("span", { class: "ls-err" }, `;; ${L.error}`), "\n");
  const el = $("listing");
  el.replaceChildren(frag);
  el.scrollTop = 0;
  const note = $("listing-note");
  if (L.truncated) {
    note.replaceChildren(
      `first ${CODE_LINES.toLocaleString()} lines shown. `,
      h("button", { type: "button", class: "goto", onclick: () => ((code.full = true), renderListing()) }, "[ SHOW ALL ]"),
    );
  } else {
    note.textContent = L.lines.length
      ? `${L.lines.length.toLocaleString()} instructions${L.complete ? " · decoded to the end" : " · decoding stopped early (see the last line)"}`
      : "";
  }
}

function fnLink(i) {
  const f = fnInfo(i);
  return h("button", { type: "button", class: "goto", "data-fn": i, title: f ? f.type : null }, `${i} ${f ? f.name : "?"}`);
}

function renderXrefs() {
  const x = JSON.parse(current.wasm.xrefsJson(code.fn));
  const exports = current.wasmInfo.exports.filter((e) => e.kind === "func" && e.index === code.fn).map((e) => e.name);
  const LIMIT = 24;
  const row = (label, ids) =>
    h(
      "p",
      { class: "xref" },
      h("span", { class: "xref-k" }, `${label} (${ids.length})`),
      " ",
      ids.length ? ids.slice(0, LIMIT).map((i) => [fnLink(i), " "]) : h("span", { class: "dim" }, "none"),
      ids.length > LIMIT ? h("span", { class: "dim" }, `+${ids.length - LIMIT} more — see the call graph`) : null,
    );
  $("fn-xrefs").replaceChildren(
    h("div", {},
      exports.length ? h("p", { class: "xref" }, h("span", { class: "xref-k" }, "EXPORTED AS"), " ", exports.join(", ")) : null,
      row("← CALLED BY", x.callers),
      row("→ CALLS", x.callees),
      x.indirect
        ? h("p", { class: "xref dim" }, `↯ ${x.indirect} indirect call${x.indirect > 1 ? "s" : ""} (call_indirect / call_ref): targets come from a table at run time, so they aren't drawn.`)
        : null,
    ),
  );
}

function renderCallGraph() {
  const g = JSON.parse(current.wasm.callgraphJson(code.all ? -1 : code.fn, code.depth, code.all ? 400 : 150));
  current.callGraph = g;
  const total = current.wasmInfo.functions.length;
  $("cg-stats").textContent = `${g.nodes.length} function${g.nodes.length === 1 ? "" : "s"} · ${g.edges.length} call edge${g.edges.length === 1 ? "" : "s"}${code.all && g.nodes.length < total ? ` · ${total - g.nodes.length} less-connected not shown` : ""}`;
  if (!callView) {
    callView = mountGraph($("graph-c"), g, { animate: () => fx.motion, onSelect: showCallSelection, onOpen: (n) => gotoFn(Number(n.attrs.index)) });
    graphViews.add(callView);
  } else {
    callView.setGraph(g);
  }
  callView.select(`fn:${code.fn}`);
}

function showCallSelection(n) {
  const out = $("graph-c-sel");
  if (!n) return out.replaceChildren();
  const a = n.attrs;
  const calls = n.edges.filter((e) => e.outgoing).length;
  const callers = n.edges.length - calls;
  out.replaceChildren(
    h(
      "span",
      {},
      h("span", { class: "hit-name" }, `[${n.kind}] ${n.label}`),
      ` · #${a.index}${a.type ? ` ${a.type}` : ""}${a.size ? ` · ${a.size} B` : ""} · calls ${calls} · called by ${callers} (in view)`,
      a.indirect_calls ? ` · ${a.indirect_calls} indirect` : "",
      Number(a.index) !== code.fn ? [" ", h("button", { type: "button", class: "goto", "data-fn": a.index }, "[ OPEN ]")] : null,
    ),
  );
}

// One listener for every function link in the pane: list rows, call
// operands, xrefs, [ OPEN ].
$("pane-code").addEventListener("click", (e) => {
  const b = e.target.closest("[data-fn]");
  if (b && $("pane-code").contains(b)) gotoFn(Number(b.dataset.fn));
});

$("fn-filter").addEventListener("input", () => current && current.wasm && renderFnList());
$("fn-filter").addEventListener("keydown", (e) => {
  if (e.key !== "Enter" || !current || !current.wasm) return;
  e.preventDefault();
  const hit = fnMatches()[0];
  if (hit) gotoFn(hit.index);
});
for (const b of document.querySelectorAll("[data-fn-show]")) {
  b.addEventListener("click", () => {
    code.show = b.dataset.fnShow;
    for (const o of document.querySelectorAll("[data-fn-show]")) o.setAttribute("aria-pressed", String(o === b));
    if (current && current.wasm) renderFnList();
  });
}

function codeBack() {
  if (!code.back.length) return;
  code.fwd.push(code.fn);
  gotoFn(code.back.pop(), false);
}

function codeForward() {
  if (!code.fwd.length) return;
  code.back.push(code.fn);
  gotoFn(code.fwd.pop(), false);
}

$("fn-back").addEventListener("click", codeBack);
$("fn-fwd").addEventListener("click", codeForward);
$("fn-bytes").addEventListener("click", () => {
  const f = current && current.wasm && fnInfo(code.fn);
  if (f && f.offset != null) openHex(parseOffset(f.offset), f.size);
});
$("fn-copy").addEventListener("click", async () => {
  const L = current && current.listing;
  if (!L) return;
  const text = [L.header, L.locals ? `  ;; ${L.locals}` : null, ...L.lines.map((x) => `${x.o.toString(16).padStart(8, "0")}  ${"  ".repeat(x.d)}${x.t}`), L.error ? `;; ${L.error}` : null]
    .filter((x) => x != null)
    .join("\n");
  const btn = $("fn-copy");
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = "[ COPIED ]";
  } catch {
    btn.textContent = "[ N/A ]";
  }
  setTimeout(() => (btn.textContent = "[ COPY ]"), 1200);
});
$("cg-depth").addEventListener("change", (e) => {
  code.depth = Number(e.target.value);
  if (current && current.wasm) renderCallGraph();
});
$("cg-all").addEventListener("change", (e) => {
  code.all = e.target.checked;
  $("cg-depth").disabled = code.all;
  if (current && current.wasm) renderCallGraph();
});
$("cg-fit").addEventListener("click", () => callView && callView.fit());

// ---------- input ----------

/** One file in, inspector; several in, project graph. */
async function handleInputs(items) {
  if (!ready || !items.length) return;
  if (items.length === 1) {
    const { file, path } = items[0];
    let buf;
    try {
      buf = await file.arrayBuffer();
    } catch (err) {
      // Permissions, a file deleted after picking, a vanished mount…
      engineMessage(`couldn't read ${path}: ${err.message || err.name}`, true);
      return;
    }
    analyze(path.split("/").pop() || file.name, buf);
    return;
  }
  await buildProject(items);
}

/** <input type=file> FileList → items; folder picks carry their relative path. */
function itemsFromFileList(list, walked) {
  return [...list].map((file) => ({ file, path: file.webkitRelativePath || file.name, walked }));
}

els.file.addEventListener("change", async () => {
  await handleInputs(itemsFromFileList(els.file.files, false));
  els.file.value = "";
});

$("folder").addEventListener("change", async () => {
  await handleInputs(itemsFromFileList($("folder").files, true));
  $("folder").value = "";
});

els.sample.addEventListener("click", loadSample);
$("sample-wasm").addEventListener("click", loadSampleWasm);
$("ask-remx").addEventListener("click", () => {
  showWindow("shell", "#term-in");
  runCommand("ask Explain what this binary is and what it does, then propose next steps.");
});

$("sample-graph").addEventListener("click", async () => {
  const names = ["main.o", "liba.o", "hello_x64.o", "hello_x86.o", "hello_a64.o", "hello_a64be.o", "hello_armeb.o"];
  try {
    const items = await Promise.all(
      names.map(async (n) => {
        const r = await fetch(`sample/${n}`);
        if (!r.ok) throw new Error(`HTTP ${r.status} for ${n}`);
        return { file: new File([await r.arrayBuffer()], n), path: `sample/${n}`, walked: false };
      }),
    );
    await buildProject(items);
  } catch (err) {
    engineMessage(`couldn't load the sample set (${err.message}). Run site/build.sh to place it.`, true);
  }
});

els.slice.addEventListener("change", () => {
  if (!current) return;
  const t0 = performance.now();
  run(Number(els.slice.value));
  current.ms = performance.now() - t0;
  render();
});

els.symFilter.addEventListener("input", renderSymbols);

function showDrop() {
  els.result.hidden = true;
  $("project").hidden = true;
  els.drop.hidden = false;
  engineMessage(ready ? "engine ready" : "engine unavailable", !ready);
  els.drop.scrollIntoView({ block: "nearest", behavior: scrollMode() });
}

$("reset").addEventListener("click", showDrop);
$("p-new").addEventListener("click", () => {
  project = null;
  showDrop();
});
$("back-project").addEventListener("click", showProject);

$("download").addEventListener("click", () => {
  if (!current) return;
  const out = { file: current.name, ...current.inspection, ident: current.ident, findings: current.findings };
  const url = URL.createObjectURL(new Blob([JSON.stringify(out, null, 2)], { type: "application/json" }));
  const a = h("a", { href: url, download: `repx-${current.name.replace(/[^\w.-]+/g, "_")}.json` });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
});

// Drop anywhere on the inspector panel; ignore drops elsewhere so the
// browser doesn't navigate away to the file.
let depth = 0;
for (const type of ["dragover", "drop"]) window.addEventListener(type, (e) => e.preventDefault());
els.panel.addEventListener("dragenter", (e) => {
  e.preventDefault();
  depth++;
  els.drop.dataset.state = "drag";
  if (!els.result.hidden || !$("project").hidden) {
    els.result.hidden = true;
    $("project").hidden = true;
    els.drop.hidden = false;
  }
});
els.panel.addEventListener("dragleave", () => {
  if (--depth <= 0) {
    depth = 0;
    els.drop.dataset.state = "idle";
  }
});
els.panel.addEventListener("drop", async (e) => {
  e.preventDefault();
  depth = 0;
  els.drop.dataset.state = "idle";
  const dt = e.dataTransfer;
  if (!dt) return;
  // Entries must be taken synchronously: the DataTransfer is invalidated as
  // soon as this handler yields.
  const entries = [...dt.items]
    .filter((i) => i.kind === "file")
    .map((i) => (i.webkitGetAsEntry ? i.webkitGetAsEntry() : null))
    .filter(Boolean);
  const plain = itemsFromFileList(dt.files, false);
  if (!entries.length || entries.every((en) => en.isFile)) {
    await handleInputs(plain);
    return;
  }
  engineMessage("reading folder…");
  await handleInputs(await walkEntries(entries));
});

/** Recursively expand dropped folders into {file, path} items (bounded). */
async function walkEntries(entries) {
  const out = [];
  const fileOf = (entry) => new Promise((resolve, reject) => entry.file(resolve, reject));
  const readBatch = (reader) => new Promise((resolve, reject) => reader.readEntries(resolve, reject));
  async function walk(entry) {
    if (out.length >= MAX_PROJECT_FILES) return;
    if (entry.isFile) {
      out.push({ file: await fileOf(entry), path: entry.fullPath.replace(/^\//, ""), walked: true });
    } else if (entry.isDirectory) {
      const reader = entry.createReader();
      for (let batch = await readBatch(reader); batch.length; batch = await readBatch(reader)) {
        for (const child of batch) await walk(child);
      }
    }
  }
  for (const en of entries) await walk(en);
  return out;
}

// ---------- project (many files → graph) ----------

/** { title, items: [{file, path}], skipped: [], builder, graph, view } */
let project = null;
let projectView = null;

const tick0 = () => new Promise((r) => setTimeout(r, 0));

async function buildProject(items) {
  if (!ready) return;
  setState("BUSY");
  els.drop.dataset.state = "busy";
  const builder = new GraphBuilder();
  const kept = [];
  const skipped = [];
  const list = items.slice(0, MAX_PROJECT_FILES);
  if (items.length > list.length) skipped.push(`stopped after ${MAX_PROJECT_FILES} files`);
  try {
    for (let i = 0; i < list.length; i++) {
      const it = list[i];
      if (i % 4 === 0) {
        engineMessage(`reading ${i + 1}/${list.length} · ${it.path}`);
        await tick0();
      }
      if (it.file.size > MAX_BYTES) {
        skipped.push(`${it.path}: larger than ${MAX_LABEL}`);
        continue;
      }
      let bytes;
      try {
        bytes = new Uint8Array(await it.file.arrayBuffer());
      } catch (err) {
        // One unreadable file shouldn't sink the whole project.
        skipped.push(`${it.path}: unreadable (${err.name})`);
        continue;
      }
      // In folders, skip what repX doesn't recognize (text, images, …);
      // files the user picked explicitly are always included.
      if (it.walked && JSON.parse(triage_json(bytes.subarray(0, 65536))).format === "unknown") {
        skipped.push(`${it.path}: unrecognized`);
        continue;
      }
      builder.add(it.path, bytes);
      kept.push(it);
    }
  } catch (err) {
    builder.free();
    engineMessage(`couldn't build the graph: ${err.message}`, true);
    setState("ERROR");
    els.drop.dataset.state = "idle";
    return;
  }
  els.drop.dataset.state = "idle";
  if (!kept.length) {
    builder.free();
    engineMessage(`no recognized files among ${list.length} — nothing to graph.`, true);
    setState("READY");
    return;
  }
  if (project) project.builder.free();
  const root = kept[0].path.includes("/") ? kept[0].path.split("/")[0] : "";
  const sameRoot = root && kept.every((k) => k.path.startsWith(`${root}/`));
  project = { title: sameRoot ? `${root}/ (${kept.length} files)` : `${kept.length} files`, items: kept, skipped, builder, detail: false };
  rebuildProjectGraph();
  showProject();
  setState("READY");
}

function rebuildProjectGraph() {
  project.graph = JSON.parse(project.builder.toJson(project.detail));
  const s = project.graph.stats;
  $("p-title").textContent = project.title;
  $("p-stats").textContent = `· ${s.nodes} nodes · ${s.edges} edges · ${s.by_edge_kind.resolves} resolves`;
  $("p-count").textContent = String(project.items.length);
  $("p-skipped").textContent = project.skipped.length
    ? `skipped ${project.skipped.length}: ${project.skipped.slice(0, 6).join(" · ")}${project.skipped.length > 6 ? " …" : ""}`
    : "";
  $("p-files").replaceChildren(
    ...project.items.map((it) =>
      h(
        "li",
        {},
        h("button", { type: "button", class: "goto", onclick: () => projectView && projectView.select(`bin:${it.path}`) }, it.path),
      ),
    ),
  );
  if (projectView) projectView.setGraph(project.graph);
}

function showProject() {
  if (!project) return;
  ensureOpen("inspect");
  els.drop.hidden = true;
  els.result.hidden = true;
  $("project").hidden = false;
  engineMessage("");
  const canvas = $("graph-p");
  if (!projectView) {
    projectView = mountGraph(canvas, project.graph, { animate: () => fx.motion, onSelect: showProjectSelection, onOpen: openProjectNode });
    graphViews.add(projectView);
  } else {
    projectView.resize();
    projectView.fit();
  }
  $("project").scrollIntoView({ block: "nearest", behavior: scrollMode() });
}

function openProjectNode(n) {
  if (n.kind !== "binary") return;
  const it = project.items.find((x) => `bin:${x.path}` === n.id) || project.items.find((x) => x.path === n.attrs.path);
  if (!it) return;
  it.file.arrayBuffer().then((buf) => analyze(it.path.split("/").pop(), buf, true));
}

function showProjectSelection(n) {
  const box = $("p-detail-box");
  if (!n) {
    box.replaceChildren(h("p", { class: "dim" }, "Select a node — click it in the graph or in the list below. Double-click a file to inspect it."));
    return;
  }
  const byId = new Map(project.graph.nodes.map((x) => [x.id, x]));
  const attrs = Object.entries(n.attrs).map(([k, v]) => kv(k.toUpperCase(), v));
  const groups = {};
  for (const e of n.edges) {
    const key = `${e.outgoing ? "→" : "←"} ${e.kind}`;
    (groups[key] = groups[key] || []).push(e);
  }
  // replaceChildren doesn't flatten arrays or skip nulls; h() does.
  box.replaceChildren(h("div", {},
    h("p", { class: "hit-name" }, `[${n.kind}] ${n.label}`),
    attrs.length ? h("dl", { class: "facts" }, attrs) : null,
    n.kind === "binary" ? h("p", {}, h("button", { type: "button", class: "key small", onclick: () => openProjectNode(n) }, "[ INSPECT FILE ]")) : null,
    Object.entries(groups).map(([key, list]) =>
      h(
        "div",
        { class: "conn" },
        h("p", { class: "conn-k" }, `${key} (${list.length})`),
        h(
          "ul",
          { class: "list" },
          list.slice(0, 60).map((e) => {
            const other = byId.get(e.other);
            return h(
              "li",
              {},
              h("button", { type: "button", class: "goto", onclick: () => projectView.select(e.other) }, other ? other.label : e.other),
              e.kind === "resolves" ? h("span", { class: "dim" }, ` ${e.weight}: ${e.label}`) : e.label ? h("span", { class: "dim" }, ` ${e.label}`) : null,
            );
          }),
          list.length > 60 ? h("li", { class: "dim" }, `… ${list.length - 60} more (export JSON for all)`) : null,
        ),
      ),
    ),
  ));
}

$("p-search").addEventListener("input", (e) => {
  if (!projectView) return;
  const ids = projectView.search(e.target.value);
  $("p-search").title = `${ids.length} match(es)`;
});
$("p-search").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && projectView) {
    const ids = projectView.search(e.target.value);
    if (ids.length) projectView.select(ids[0]);
  }
});
for (const box of document.querySelectorAll(".kinds input[data-kind]")) {
  box.addEventListener("change", () => {
    const hidden = [...document.querySelectorAll(".kinds input[data-kind]")].filter((b) => !b.checked).map((b) => b.dataset.kind);
    if (projectView) projectView.setHidden(new Set(hidden));
  });
}
$("p-detail").addEventListener("change", (e) => {
  if (!project) return;
  project.detail = e.target.checked;
  rebuildProjectGraph();
});
$("p-fit").addEventListener("click", () => projectView && projectView.fit());
$("p-unpin").addEventListener("click", () => projectView && projectView.unpinAll());

function download(name, blob) {
  const url = URL.createObjectURL(blob);
  const a = h("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

for (const btn of document.querySelectorAll("[data-export]")) {
  btn.addEventListener("click", async () => {
    if (!project) return;
    const kind = btn.dataset.export;
    const d = project.detail;
    if (kind === "json") download("repx-graph.json", new Blob([JSON.stringify(JSON.parse(project.builder.toJson(d)), null, 2)], { type: "application/json" }));
    else if (kind === "dot") download("repx-graph.dot", new Blob([project.builder.toDot(d)], { type: "text/vnd.graphviz" }));
    else if (kind === "graphml") download("repx-graph.graphml", new Blob([project.builder.toGraphml(d)], { type: "application/xml" }));
    else if (kind === "png" && projectView) download("repx-graph.png", await projectView.toPNG());
  });
}

// ---------- keyboard ----------

// ---------- windows ----------
// Progressive enhancement: each <section class="win"> gets a title bar with
// [_] minimize (roll up), [□] maximize (fill the screen; Esc restores) and
// [×] close, plus a chip in the taskbar to bring it back. Minimized/closed
// states persist per viewer.

const windows = [];
const winSaved = (() => {
  try {
    return JSON.parse(store.get("repx-windows") || "{}") || {};
  } catch {
    return {};
  }
})();

function stateOf(w) {
  if (w.el.hidden) return "closed";
  if (w.el.classList.contains("max")) return "max";
  return w.el.classList.contains("min") ? "min" : "open";
}

function persistWindows() {
  const s = {};
  for (const w of windows) {
    const st = stateOf(w);
    if (st === "min" || st === "closed") s[w.id] = st;
  }
  store.set("repx-windows", JSON.stringify(s));
}

/** Canvases need a new size after their window changes shape. */
function relayout() {
  setTimeout(() => {
    for (const v of graphViews) {
      v.resize();
      v.fit();
    }
  }, 0);
}

function button(w, act) {
  return w.el.querySelector(`.wbtn[data-act="${act}"]`);
}

function setMin(w, on, save = true) {
  if (on && w.el.classList.contains("max")) setMax(w, false);
  w.el.classList.toggle("min", on);
  const b = button(w, "min");
  b.textContent = on ? "▔" : "_";
  b.title = on ? "Restore" : "Minimize";
  b.setAttribute("aria-label", `${on ? "Restore" : "Minimize"} ${w.short}`);
  b.setAttribute("aria-expanded", String(!on));
  if (!on) relayout();
  if (save) persistWindows();
  renderTaskbar();
}

function setMax(w, on) {
  if (on) {
    for (const o of windows) if (o !== w && o.el.classList.contains("max")) setMax(o, false);
    w.el.hidden = false;
    w.el.classList.remove("min");
  }
  w.el.classList.toggle("max", on);
  document.body.classList.toggle("has-max", windows.some((o) => o.el.classList.contains("max")));
  const b = button(w, "max");
  b.textContent = on ? "▣" : "□";
  b.title = on ? "Restore size" : "Maximize";
  b.setAttribute("aria-label", `${on ? "Restore size of" : "Maximize"} ${w.short}`);
  b.setAttribute("aria-pressed", String(on));
  relayout();
  renderTaskbar();
  if (on) b.focus({ preventScroll: true });
}

function setClosed(w, on, save = true) {
  if (on && w.el.classList.contains("max")) setMax(w, false);
  w.el.hidden = on;
  if (!on) relayout();
  if (save) persistWindows();
  renderTaskbar();
}

/** Open (and un-minimize) a window, scroll to it, and focus its chrome. */
function showWindow(id, focusSel) {
  const w = windows.find((x) => x.id === id);
  if (!w) return;
  if (stateOf(w) === "closed") setClosed(w, false);
  if (stateOf(w) === "min") setMin(w, false);
  if (stateOf(w) !== "max") w.el.scrollIntoView({ block: "start", behavior: scrollMode() });
  const target = focusSel ? w.el.querySelector(focusSel) : button(w, "min");
  if (target) target.focus({ preventScroll: true });
}

/** Make sure a window is visible without moving focus (used by flows). */
function ensureOpen(id) {
  const w = windows.find((x) => x.id === id);
  if (!w) return;
  if (stateOf(w) === "closed") setClosed(w, false);
  if (stateOf(w) === "min") setMin(w, false);
}

function renderTaskbar() {
  const bar = $("taskbar");
  if (!bar) return;
  bar.replaceChildren(
    ...windows.map((w) => {
      const st = stateOf(w);
      const chip = h(
        "button",
        { type: "button", class: "task", "data-win": w.id, "data-state": st, title: `${w.label} — ${st}`, "aria-label": `${w.short} window, ${st}` },
        w.label.replace(" · ", " "),
      );
      chip.addEventListener("click", () => (stateOf(w) === "max" ? setMax(w, false) : showWindow(w.id)));
      return chip;
    }),
  );
}

function initWindows() {
  for (const el of document.querySelectorAll("section.win")) {
    const title = el.querySelector(":scope > .win-title");
    if (!title) continue;
    const label = title.textContent.replace(/[[\]]/g, "").trim(); // "1 · INSPECT"
    const short = label.split("·").pop().trim();
    const body = h("div", { class: "win-body", id: `${el.id}-body` });
    for (const node of [...el.childNodes]) if (node !== title) body.append(node);
    const w = { el, id: el.id, label, short };
    const mk = (act, text, name, extra = {}) =>
      h("button", { type: "button", class: "wbtn", "data-act": act, title: name, "aria-label": `${name} ${short}`, ...extra }, text);
    const ctl = h(
      "span",
      { class: "win-ctl", role: "group", "aria-label": `${short} window controls` },
      mk("min", "_", "Minimize", { "aria-expanded": "true", "aria-controls": body.id }),
      mk("max", "□", "Maximize", { "aria-pressed": "false" }),
      mk("close", "×", "Close"),
    );
    el.append(h("div", { class: "win-bar" }, title, ctl), body);
    ctl.addEventListener("click", (e) => {
      const act = e.target.closest("[data-act]")?.dataset.act;
      if (act === "min") setMin(w, !el.classList.contains("min"));
      else if (act === "max") setMax(w, !el.classList.contains("max"));
      else if (act === "close") {
        setClosed(w, true);
        document.querySelector(`.task[data-win="${w.id}"]`)?.focus();
      }
    });
    title.addEventListener("dblclick", () => setMax(w, !el.classList.contains("max")));
    windows.push(w);
    if (winSaved[w.id] === "min") setMin(w, true, false);
    else if (winSaved[w.id] === "closed") setClosed(w, true, false);
  }
  renderTaskbar();
}

initWindows();


// ---------- remX (the model) ----------
// Two ways to run repX's own model engine, same commands either way:
//  - server: `repx serve` answers on this origin (/api/remx) with a model
//    from disk — any tier, including 30B — and keeps the memory file;
//  - browser: a GGUF the user picks runs in a Web Worker in this tab
//    (wasm, single thread: the nano/small tier), memory in localStorage.
// Nothing is sent anywhere else: the page's CSP only allows this origin.

const remx = {
  mode: "none", // "server" | "browser" | "none"
  status: null,
  worker: null,
  busy: false,
  history: [], // [{role, content}] of the current conversation
  fileKey: null, // which loaded file the conversation is about
  abort: null,
  reqId: 0,
};

function remxChip() {
  const chip = $("remx-chip");
  if (!chip) return;
  const st = remx.status;
  let text = "REMX: OFF";
  if (remx.mode === "server" && st) {
    text = st.state === "ready" ? `REMX: ${st.model} · ${st.tier}` : st.state === "loading" ? `REMX: LOADING ${st.model}` : "REMX: NO MODEL";
  } else if (remx.mode === "browser" && st) {
    text = `REMX: ${st.name} · ${st.info.tier} (tab)`;
  }
  chip.textContent = text + (remx.busy ? " · THINKING" : "");
  chip.dataset.state = remx.busy ? "busy" : remx.mode;
}

async function remxProbe() {
  try {
    const r = await fetch("api/remx", { cache: "no-store" });
    if (r.ok) {
      remx.status = await r.json();
      remx.mode = "server";
      if (remx.status.state === "loading") setTimeout(remxProbe, 2000);
    }
  } catch {
    /* static hosting: no API */
  }
  remxChip();
}

function remxReady() {
  if (remx.mode === "server") return remx.status && remx.status.state === "ready";
  return remx.mode === "browser";
}

function remxHowTo() {
  if (remx.mode === "server" && remx.status) {
    return remx.status.state === "loading"
      ? `remX is still loading ${remx.status.model} — try again in a moment`
      : `the repx server has no model (${remx.status.reason || "none found"}). Put a GGUF in ~/.repx/models or \`ollama pull\` one, then restart \`repx serve\` — or \`model load\` one into this tab.`;
  }
  return "no model yet. Either run `repx serve` (uses models on disk, up to 30B) and reload, or `model load` to pick a small .gguf (e.g. Qwen3-0.6B-Q8_0.gguf) to run in this tab.";
}

// --- browser mode ---

function remxWorker() {
  if (!remx.worker) {
    remx.worker = new Worker(new URL("./remx-worker.js", import.meta.url), { type: "module" });
  }
  return remx.worker;
}

function remxLoadFile(file) {
  const w = remxWorker();
  out(`loading ${file.name} (${fmtBytes(file.size)}) into this tab…`, "ln-dim");
  remx.busy = true;
  remxChip();
  const t0 = performance.now();
  return new Promise((resolve) => {
    const onMsg = (e) => {
      const m = e.data;
      if (m.type !== "loaded" && m.type !== "error") return;
      w.removeEventListener("message", onMsg);
      remx.busy = false;
      if (m.type === "loaded") {
        remx.mode = "browser";
        remx.status = { name: m.name, describe: m.describe, info: m.info };
        remx.history = [];
        out(`remX ready in ${Math.round(performance.now() - t0)} ms · ${m.describe}`, "ln-hi");
        if (m.info.params > 4e9) out("this is a large model for a browser tab; expect slow answers — `repx serve` runs it natively", "ln-dim");
      } else {
        err(`couldn't load the model: ${m.message}`);
      }
      remxChip();
      resolve();
    };
    w.addEventListener("message", onMsg);
    w.postMessage({ type: "load", file, ctx: 2048 });
  });
}

// --- local memory (browser mode; the server keeps its own file) ---

function memLoad() {
  try {
    return JSON.parse(store.get("repx-remx-memory") || "[]") || [];
  } catch {
    return [];
  }
}

function memRecall(query, hash, k = 5) {
  const words = (t) => (t.toLowerCase().match(/[\p{L}\p{N}_]{2,}/gu) || []);
  const q = new Set(words(query));
  return memLoad()
    .map((n) => ({ n, score: words(`${n.question || ""} ${n.text}`).filter((w) => q.has(w)).length + (hash && n.hash === hash ? 5 : 0) }))
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score)
    .slice(0, k)
    .map((x) => x.n);
}

function memContext(query, hash) {
  const hits = memRecall(query, hash);
  if (!hits.length) return "";
  return "\n\n## Analyst memory\nNotes the analyst saved earlier (human-approved; may be outdated):\n" +
    hits.map((n) => `- [#${n.id}${n.file ? `, about ${n.file}` : ""}] ${n.question ? `Q: ${n.question} A: ` : ""}${n.text.slice(0, 600)}`).join("\n");
}

async function remxRemember(note) {
  if (remx.mode === "server") {
    const r = await fetch("api/remx/remember", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(note) });
    const j = await r.json();
    if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
    return j.id;
  }
  const notes = memLoad();
  const id = notes.reduce((m, n) => Math.max(m, n.id), 0) + 1;
  notes.push({ id, at: Date.now(), ...note });
  store.set("repx-remx-memory", JSON.stringify(notes));
  return id;
}

// --- asking ---

/** Stream remX's answer into the shell. */
async function remxAsk(question) {
  if (remx.busy) return err("remX is busy — `stop` to interrupt");
  if (!remxReady()) return err(remxHowTo());
  const compact = remx.mode === "browser";
  const key = current ? `${current.name}:${current.bytes.length}` : null;
  if (remx.fileKey !== key) {
    remx.history = []; // a new file starts a new conversation
    remx.fileKey = key;
  }
  const hash = current ? content_hash(current.bytes) : null;
  let messages;
  if (!remx.history.length) {
    const sys = remx_system(!!current, compact) + (compact ? memContext(question, hash) : "");
    const user = current ? file_prompt(current.bytes, current.slice ?? -1, current.name, question, compact) : question;
    remx.history = [{ role: "system", content: sys }, { role: "user", content: user }];
  } else {
    remx.history.push({ role: "user", content: question });
  }
  const line = h("div", { class: "ln-ai" });
  const meta = h("div", { class: "ln-dim" }, "remX is reading…");
  term.append(meta, line);
  term.scrollTop = term.scrollHeight;
  remx.busy = true;
  remxChip();
  const t0 = performance.now();
  let answer = "";
  let firstToken = 0;
  const onEvent = (ev) => {
    if (ev.prefill) {
      meta.textContent = `remX is reading the ${current ? "file's facts" : "question"}… ${ev.prefill[0]}/${ev.prefill[1]} tokens`;
    } else if (ev.t !== undefined) {
      if (!firstToken) {
        firstToken = performance.now();
        meta.textContent = `remX · ${remx.mode === "server" ? remx.status.model : remx.status.name} · proposals only`;
      }
      answer += ev.t;
      line.textContent = answer.replace(/^<think>[\s\S]*?<\/think>\s*/, "");
      term.scrollTop = term.scrollHeight;
    } else if (ev.done !== undefined) {
      const d = ev.done || {};
      const secs = (performance.now() - (firstToken || t0)) / 1000;
      const tps = d.gen_tokens && secs > 0 ? (d.gen_tokens / secs).toFixed(1) : "?";
      out(`read ${d.prompt_tokens - (d.cached_tokens || 0)} tokens in ${(((firstToken || performance.now()) - t0) / 1000).toFixed(1)}s · wrote ${d.gen_tokens} at ${tps} tok/s${d.stop === "length" ? " · hit the length limit" : d.stop === "cancelled" ? " · stopped" : ""}`, "ln-dim");
    } else if (ev.error) {
      err(`remX: ${ev.error}`);
    }
  };
  try {
    if (remx.mode === "server") {
      remx.abort = new AbortController();
      const r = await fetch("api/remx/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ messages: remx.history, max_tokens: 1024, hash }),
        signal: remx.abort.signal,
      });
      if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || `HTTP ${r.status}`);
      const reader = r.body.getReader();
      const dec = new TextDecoder();
      let buf = "";
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let nl;
        while ((nl = buf.indexOf("\n")) >= 0) {
          const ln = buf.slice(0, nl).trim();
          buf = buf.slice(nl + 1);
          if (ln) onEvent(JSON.parse(ln));
        }
      }
    } else {
      const w = remxWorker();
      const id = ++remx.reqId;
      await new Promise((resolve, reject) => {
        const onMsg = (e) => {
          const m = e.data;
          if (m.id !== id) return;
          if (m.type === "error") {
            w.removeEventListener("message", onMsg);
            reject(new Error(m.message));
            return;
          }
          onEvent(m.ev);
          if (m.ev.done !== undefined) {
            w.removeEventListener("message", onMsg);
            resolve();
          }
        };
        w.addEventListener("message", onMsg);
        w.postMessage({ type: "chat", id, messages: remx.history, max: 512, temp: 0.7 });
      });
    }
    remx.history.push({ role: "assistant", content: line.textContent });
    remx.last = { question, answer: line.textContent, file: current ? current.name : null, hash };
  } catch (e) {
    if (e.name === "AbortError") out("stopped", "ln-dim");
    else err(`remX: ${e.message}`);
    remx.history.pop(); // drop the unanswered question
  } finally {
    remx.busy = false;
    remx.abort = null;
    remxChip();
  }
}

function remxStop() {
  if (!remx.busy) return out("nothing running", "ln-dim");
  if (remx.abort) remx.abort.abort();
  if (remx.worker) remx.worker.postMessage({ type: "cancel" });
}

const modelPicker = h("input", { type: "file", accept: ".gguf", class: "visually-hidden", id: "model-file" });
document.body.append(modelPicker);
modelPicker.addEventListener("change", async () => {
  const f = modelPicker.files[0];
  modelPicker.value = "";
  if (f) await remxLoadFile(f);
});

// ---------- shell ----------
// The CLI, in the page: same engine, commands act on what INSPECT has loaded.
// Every line is written with textContent — names from binaries stay text.

const term = $("term");
const termIn = $("term-in");
const shellHistory = [];
let histPos = 0;
const MAX_LINES = 5000;

function out(text, cls) {
  const frag = document.createDocumentFragment();
  for (const line of String(text).split("\n")) frag.append(h("div", cls ? { class: cls } : {}, line || " "));
  term.append(frag);
  while (term.childElementCount > MAX_LINES) term.firstElementChild.remove();
  term.scrollTop = term.scrollHeight;
}

const err = (text) => out(text, "ln-err");
const pad = (s, n) => String(s).padEnd(n);

function needFile() {
  if (current) return true;
  err("no file loaded — drop one in INSPECT, or run `load` or `sample`");
  return false;
}

/** Same answers as the CLI's `repx disasm` when the file isn't a module. */
function needWasm() {
  if (!needFile()) return false;
  if (current.wasm) return true;
  const t = current.inspection.triage;
  if (t.format === "WebAssembly") err(`couldn't parse the module: ${current.wasmError}`);
  else if (t.format === "unknown" && t.entropy > 7.5) err(`not a recognized format; entropy ${t.entropy.toFixed(2)} bits/byte suggests it is encrypted or compressed as stored.`);
  else err(`${current.name} is ${t.format}, not WebAssembly. repX disassembles WebAssembly today; native ISAs (x86-64, AArch64) are on the roadmap (v0.3).`);
  return false;
}

/** `disasm`/`calls` argument → function index, or null (after an error). */
function fnArg(args, cmd) {
  const q = args.join(" ");
  if (!q) {
    err(`${cmd}: which function? (\`funcs\` lists them)`);
    return null;
  }
  const i = current.wasm.findFunc(q);
  if (i < 0) {
    err(`no function ${q} — try \`funcs ${q}\``);
    return null;
  }
  return i;
}

/** Files the shell can `open`: the project's, plus the inspected one. */
function workspace() {
  const list = project ? project.items.map((it) => ({ name: it.path, file: it.file })) : [];
  if (current && !list.some((x) => x.name.split("/").pop() === current.name)) list.push({ name: current.name, bytes: current.bytes });
  return list;
}

function xxd(bytes, at, len) {
  const lines = [];
  const end = Math.min(bytes.length, at + len);
  for (let row = at; row < end; row += 16) {
    const chunk = bytes.subarray(row, Math.min(end, row + 16));
    const hexs = [...chunk].map((b) => b.toString(16).padStart(2, "0"));
    const left = hexs.slice(0, 8).join(" ").padEnd(23);
    const right = hexs.slice(8).join(" ").padEnd(23);
    const asc = [...chunk].map((b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : ".")).join("");
    lines.push(`${row.toString(16).padStart(8, "0")}  ${left}  ${right}  |${asc}|`);
  }
  return lines.join("\n");
}

const COMMANDS = {
  help: {
    usage: "help",
    about: "this list",
    run() {
      out("COMMANDS", "ln-hi");
      for (const [name, c] of Object.entries(COMMANDS)) out(`  ${pad(c.usage, 26)} ${c.about}`);
      out("Commands act on the file shown in INSPECT. Offsets take 0x hex or decimal.", "ln-dim");
    },
  },
  ls: {
    usage: "ls",
    about: "files you can open (project + inspected)",
    run() {
      const ws = workspace();
      if (!ws.length) return out("(nothing loaded)", "ln-dim");
      ws.forEach((f, i) => out(`${String(i).padStart(3)} ${current && f.name.split("/").pop() === current.name ? "*" : " "} ${f.name}`));
    },
  },
  open: {
    usage: "open <n|name>",
    about: "inspect a workspace file",
    async run(args) {
      const ws = workspace();
      const q = args.join(" ");
      const f = /^\d+$/.test(q) ? ws[Number(q)] : ws.find((x) => x.name === q) || ws.find((x) => x.name.endsWith(q));
      if (!f) return err(`no such file: ${q} (see \`ls\`)`);
      const buf = f.bytes ? f.bytes.slice().buffer : await f.file.arrayBuffer();
      analyze(f.name.split("/").pop(), buf, !!project);
      out(`opened ${f.name}`, "ln-dim");
    },
  },
  load: { usage: "load", about: "pick files from disk", run: () => els.file.click() },
  sample: {
    usage: "sample [wasm]",
    about: "load the sample ELF (or this page's own .wasm)",
    run: (args) => ((args[0] || "").toLowerCase() === "wasm" ? loadSampleWasm() : loadSample()),
  },
  info: {
    usage: "info",
    about: "format, arch, layout, entry, structure",
    run() {
      if (!needFile()) return;
      const { triage: t, program: p } = current.inspection;
      const rows = [
        ["file", current.name],
        ["size", `${current.bytes.length} bytes`],
        ["format", t.format],
        ["arch", p ? p.arch : t.arch],
        ["layout", p ? `${p.word_size} / ${p.endianness}` : `${t.word_size} / ${t.endianness}`],
        ["hash", `${t.content_hash} (${t.hash_backend})`],
        ["entropy", `${t.entropy.toFixed(3)} bits/byte — ${t.entropy_label}`],
      ];
      if (p) {
        rows.push(["entry", p.entry || "none"]);
        rows.push(["segments", String(p.segments.length)], ["sections", String(p.sections.length)]);
        rows.push(["symbols", `${p.symbols.length} (${p.function_count} defined funcs, ${p.import_count} imports)`]);
        if (p.libraries.length) rows.push(["libs", p.libraries.slice(0, 6).join(", ") + (p.libraries.length > 6 ? ` (+${p.libraries.length - 6})` : "")]);
      }
      for (const [k, v] of rows) out(`${pad(k, 9)}: ${v}`);
    },
  },
  id: {
    usage: "id",
    about: "what built it, what's inside, next steps",
    run() {
      if (!needFile()) return;
      const { hits, playbook } = current.ident;
      if (!hits.length) out("no signatures matched", "ln-dim");
      let kind = null;
      for (const x of hits) {
        if (x.kind !== kind) out(`[${(kind = x.kind)}]`, "ln-hi");
        out(`  ${x.name}${x.version ? " " + x.version : ""}${x.offset ? " @" + x.offset : ""}${x.size ? ` (${x.size} bytes)` : ""} [${x.confidence}]`);
        if (x.kind !== "embedded") for (const e of x.evidence.slice(0, 2)) out(`      · ${e}`, "ln-dim");
      }
      out("[next steps]", "ln-hi");
      playbook.forEach((s, i) => {
        out(`  ${i + 1}. ${s.title}`);
        out(`     ${s.detail}`, "ln-dim");
        for (const t of s.tools) out(`     ${isCommand(t) ? "$" : "→"} ${t.replaceAll("<file>", shellQuote(current.name))}`);
      });
    },
  },
  explain: {
    usage: "explain",
    about: "rule-based findings (offline)",
    run() {
      if (!needFile()) return;
      if (!current.findings.length) return out("no rules fired", "ln-dim");
      for (const f of current.findings) {
        out(`${pad(f.severity.toUpperCase(), 7)} ${pad(f.id, 20)} ${f.title}`, f.severity === "warn" ? "ln-hi" : undefined);
        for (const e of f.evidence) out(`        · ${e}`, "ln-dim");
      }
    },
  },
  sections: {
    usage: "sections [filter]",
    about: "sections with offsets and perms",
    run(args) {
      if (!needFile()) return;
      const p = current.inspection.program;
      if (!p) return err("this format isn't structurally parsed");
      const q = (args[0] || "").toLowerCase();
      for (const s of p.sections.filter((x) => x.name.toLowerCase().includes(q))) {
        out(`${pad(s.name, 28)} addr ${pad(s.addr, 14)} off ${pad(hex(s.offset), 10)} ${pad(s.size, 10)} ${s.perms}  ${s.kind}`);
      }
    },
  },
  segments: {
    usage: "segments",
    about: "loadable segments",
    run() {
      if (!needFile()) return;
      const p = current.inspection.program;
      if (!p) return err("this format isn't structurally parsed");
      for (const s of p.segments) out(`${pad(s.name, 16)} vaddr ${pad(s.vaddr, 18)} vsize ${pad(s.vsize, 10)} file ${pad(hex(s.file_off), 10)} ${s.perms}`);
    },
  },
  symbols: {
    usage: "symbols [filter]",
    about: "symbols (first 300 matches)",
    run(args) {
      if (!needFile()) return;
      const p = current.inspection.program;
      if (!p) return err("this format isn't structurally parsed");
      const q = (args[0] || "").toLowerCase();
      const m = p.symbols.filter((s) => s.name.toLowerCase().includes(q));
      for (const s of m.slice(0, 300)) out(`${pad(s.value, 18)} ${pad(s.kind, 8)} ${s.defined ? "def" : "UND"} ${s.global ? "global" : "local "} ${s.name}${s.from ? `  ← ${s.from}` : ""}`);
      out(`${Math.min(300, m.length)} shown of ${m.length} match(es), ${p.symbols.length} total`, "ln-dim");
    },
  },
  strings: {
    usage: "strings [min] [filter]",
    about: "printable strings (first 300)",
    run(args) {
      if (!needFile()) return;
      const min = /^\d+$/.test(args[0] || "") ? Number(args.shift()) : 4;
      const q = (args.join(" ") || "").toLowerCase();
      const all = JSON.parse(strings_json(current.bytes, min, 50000));
      const m = q ? all.filter((s) => s.text.toLowerCase().includes(q)) : all;
      for (const s of m.slice(0, 300)) out(`${s.offset.toString(16).padStart(8)}  ${s.encoding === "ascii" ? "    " : "u16 "} ${s.text}`);
      out(`${Math.min(300, m.length)} shown of ${m.length}${all.length >= 50000 ? "+ (capped at 50000)" : ""}`, "ln-dim");
    },
  },
  hex: {
    usage: "hex [offset] [len]",
    about: "xxd-style dump (default 256 bytes)",
    run(args) {
      if (!needFile()) return;
      const at = args[0] != null ? parseOffset(args[0]) : 0;
      const len = args[1] != null ? parseOffset(args[1]) : 256;
      if (at == null || len == null) return err("offsets: decimal or 0x hex");
      if (at >= current.bytes.length) return err(`offset ${hex(at)} is past the end (${hex(current.bytes.length)})`);
      out(`# ${hex(at)} ${placeOf(at)}`, "ln-dim");
      out(xxd(current.bytes, at, Math.min(len, 64 * 1024)));
    },
  },
  funcs: {
    usage: "funcs [filter]",
    about: "WebAssembly functions (first 300)",
    run(args) {
      if (!needWasm()) return;
      const q = args.join(" ").toLowerCase();
      const info = current.wasmInfo;
      const m = info.functions.filter((f) => !q || String(f.index) === q || f.name.toLowerCase().includes(q));
      for (const f of m.slice(0, 300)) {
        out(`${String(f.index).padStart(6)}  ${pad(f.imported ? "import" : f.exported ? "export" : "", 6)} ${String(f.size || "").padStart(8)}  ${f.name}  ${f.type}`);
      }
      out(`${Math.min(300, m.length)} shown of ${m.length} · ${info.decoded_completely}/${info.defined} defined functions decoded completely`, "ln-dim");
    },
  },
  disasm: {
    usage: "disasm <n|name> [lines]",
    about: "WebAssembly listing (default 200 lines)",
    run(args) {
      if (!needWasm()) return;
      const lines = args.length > 1 && /^\d+$/.test(args[args.length - 1]) ? Number(args.pop()) : 200;
      const i = fnArg(args, "disasm");
      if (i == null) return;
      const L = JSON.parse(current.wasm.disasmJson(i, lines));
      out(L.header, "ln-hi");
      if (L.locals) out(`  ;; ${L.locals}`, "ln-dim");
      for (const x of L.lines) out(`${x.o.toString(16).padStart(8, "0")}  ${"  ".repeat(x.d)}${x.t}`);
      if (L.error) err(`;; ${L.error}`);
      if (L.truncated) out(`… first ${lines} lines — \`disasm ${i} ${lines * 5}\` for more, or open it in CODE`, "ln-dim");
      gotoFn(i);
    },
  },
  calls: {
    usage: "calls <n|name>",
    about: "callers, callees, indirect calls",
    run(args) {
      if (!needWasm()) return;
      const i = fnArg(args, "calls");
      if (i == null) return;
      const x = JSON.parse(current.wasm.xrefsJson(i));
      const name = (j) => `${String(j).padStart(6)}  ${fnInfo(j) ? fnInfo(j).name : "?"}`;
      out(`${i} ${fnInfo(i).name}  ${fnInfo(i).type}`, "ln-hi");
      out(`← called by (${x.callers.length})`, "ln-hi");
      for (const j of x.callers.slice(0, 200)) out(name(j));
      out(`→ calls (${x.callees.length})`, "ln-hi");
      for (const j of x.callees.slice(0, 200)) out(name(j));
      if (x.indirect) out(`↯ ${x.indirect} indirect call(s) — table targets, resolved at run time`, "ln-dim");
    },
  },
  graph: {
    usage: "graph",
    about: "how the loaded files connect",
    run() {
      const g = project ? project.graph : current && current.graph;
      if (!g) return err("load files first (drop several in INSPECT for a project graph)");
      const label = new Map(g.nodes.map((n) => [n.id, n.label]));
      const s = g.stats;
      out(`${s.nodes} nodes, ${s.edges} edges — ${Object.entries(s.by_edge_kind).filter(([, n]) => n).map(([k, n]) => `${n} ${k}`).join(" · ")}`, "ln-hi");
      const cross = g.edges.filter((e) => e.target.startsWith("bin:") && (e.kind === "links" || e.kind === "resolves"));
      for (const e of cross.slice(0, 80)) out(`  ${label.get(e.source)} ─${e.kind}→ ${label.get(e.target)}  ${e.kind === "resolves" ? e.label : ""}`);
      if (!cross.length) out("  (no links between your files)", "ln-dim");
    },
  },
  ask: {
    usage: "ask <question>",
    about: "ask remX (uses the loaded file's facts)",
    run: (args) => (args.length ? remxAsk(args.join(" ")) : err("ask: what? e.g. `ask what does this binary do?`")),
  },
  newchat: {
    usage: "newchat",
    about: "start a new remX conversation",
    run() {
      remx.history = [];
      if (remx.worker) remx.worker.postMessage({ type: "reset" });
      out("new conversation", "ln-dim");
    },
  },
  stop: { usage: "stop", about: "interrupt remX", run: () => remxStop() },
  model: {
    usage: "model [load]",
    about: "remX status, or load a .gguf into this tab",
    async run(args) {
      if ((args[0] || "") === "load") {
        if (remx.busy) return err("remX is busy");
        modelPicker.click();
        return;
      }
      await remxProbe();
      if (remx.mode === "server" && remx.status) {
        const st = remx.status;
        out(`remX via repx serve · ${st.state}`, "ln-hi");
        if (st.state === "ready") {
          out(`  ${st.describe}`);
          out(`  tier ${st.tier} · ${st.threads} threads · runs natively on this machine`, "ln-dim");
        } else out(`  ${st.reason || st.model || ""}`, "ln-dim");
      } else if (remx.mode === "browser") {
        out(`remX in this tab · ${remx.status.describe}`, "ln-hi");
        out("  wasm, one thread · `model load` swaps the model", "ln-dim");
      } else {
        out("remX is off", "ln-hi");
        out(`  ${remxHowTo()}`, "ln-dim");
      }
    },
  },
  remember: {
    usage: "remember <note>",
    about: "teach remX (recalled in later answers)",
    async run(args) {
      const text = args.join(" ").trim();
      if (!text && remx.last) {
        const id = await remxRemember({ question: remx.last.question, text: remx.last.answer, file: remx.last.file, hash: remx.last.hash });
        return out(`saved the last answer as #${id}`, "ln-dim");
      }
      if (!text) return err("remember <note>   (or `remember` alone to keep remX's last answer)");
      const id = await remxRemember({ text, file: current ? current.name : null, hash: current ? content_hash(current.bytes) : null });
      out(`remembered #${id}${remx.mode === "server" ? " (in repx serve's memory file)" : " (in this browser)"}`, "ln-dim");
    },
  },
  memory: {
    usage: "memory",
    about: "what remX has been taught",
    async run() {
      let notes;
      if (remx.mode === "server") {
        const r = await fetch("api/remx/memory", { cache: "no-store" });
        notes = (await r.json()).notes;
      } else notes = memLoad();
      if (!notes.length) return out("nothing yet — `remember <note>`", "ln-dim");
      for (const n of notes) out(`#${n.id}${n.file ? ` [${n.file}]` : ""} ${n.question ? `Q: ${n.question} → ` : ""}${n.text.replace(/\s+/g, " ").slice(0, 160)}`);
    },
  },
  theme: {
    usage: "theme <grn|amb|cyn|ppr|auto>",
    about: "switch the CRT",
    run(args) {
      const map = { grn: "green", amb: "amber", cyn: "cyan", ppr: "paper", auto: "auto", green: "green", amber: "amber", cyan: "cyan", paper: "paper" };
      const t = map[(args[0] || "").toLowerCase()];
      if (!t) return err("theme: grn | amb | cyn | ppr | auto");
      applyTheme(t);
      store.set("repx-theme", t);
    },
  },
  fx: {
    usage: "fx [on|off|<effect>]",
    about: "display effects (scan glow refresh motion)",
    run(args) {
      const a = (args[0] || "").toLowerCase();
      if (a === "on" || a === "off") setFx(Object.fromEntries(FX_KEYS.map((k) => [k, a === "on"])));
      else if (FX_KEYS.includes(a)) setFx({ [a]: !fx[a] });
      else if (a) return err("fx: on | off | scan | glow | refresh | motion");
      out(FX_KEYS.map((k) => `${k} ${fx[k] ? "on" : "off"}`).join(" · "));
    },
  },
  clear: { usage: "clear", about: "clear the screen (or Ctrl-L)", run: () => term.replaceChildren() },
  version: { usage: "version", about: "engine version", run: () => out(`repx-core ${ready ? version() : "(engine not loaded)"} · webassembly`) },
};

async function runCommand(line) {
  const text = line.trim();
  if (!text) return;
  out(text, "ln-cmd");
  if (shellHistory[shellHistory.length - 1] !== text) shellHistory.push(text);
  histPos = shellHistory.length;
  const [name, ...args] = text.split(/\s+/);
  const cmd = COMMANDS[name.toLowerCase()];
  if (!cmd) return err(`unknown command: ${name} — try \`help\``);
  if (!ready && !["help", "clear", "theme", "fx"].includes(name)) return err("engine not loaded yet");
  try {
    await cmd.run(args);
  } catch (e) {
    err(`${name}: ${e.message}`);
  }
}

$("term-form").addEventListener("submit", (e) => {
  e.preventDefault();
  const line = termIn.value;
  termIn.value = "";
  runCommand(line);
});

termIn.addEventListener("keydown", (e) => {
  if (e.key === "ArrowUp" && histPos > 0) {
    e.preventDefault();
    termIn.value = shellHistory[--histPos];
  } else if (e.key === "ArrowDown") {
    e.preventDefault();
    histPos = Math.min(shellHistory.length, histPos + 1);
    termIn.value = shellHistory[histPos] || "";
  } else if (e.key === "Tab") {
    e.preventDefault();
    const [head, ...rest] = termIn.value.split(" ");
    if (!rest.length) {
      const hits = Object.keys(COMMANDS).filter((c) => c.startsWith(head));
      if (hits.length === 1) termIn.value = `${hits[0]} `;
      else if (hits.length) out(hits.join("  "), "ln-dim");
    } else if (head === "open") {
      const hits = workspace().map((f) => f.name).filter((n) => n.includes(rest.join(" ")));
      if (hits.length === 1) termIn.value = `open ${hits[0]}`;
      else if (hits.length) out(hits.slice(0, 40).join("  "), "ln-dim");
    } else if ((head === "disasm" || head === "calls") && current && current.wasm) {
      const q = rest.join(" ");
      const hits = current.wasmInfo.functions.map((f) => f.name).filter((n) => n.startsWith(q));
      if (hits.length === 1) termIn.value = `${head} ${hits[0]}`;
      else if (hits.length) out(hits.slice(0, 40).join("  ") + (hits.length > 40 ? ` … +${hits.length - 40}` : ""), "ln-dim");
    }
  } else if (e.key === "l" && e.ctrlKey) {
    e.preventDefault();
    term.replaceChildren();
  } else if ((e.key === "c" && e.ctrlKey && !termIn.value) || (e.key === "Escape" && remx.busy)) {
    if (remx.busy) {
      e.preventDefault();
      remxStop();
    }
  }
});

out("repX shell — the CLI, in your browser. Type `help`.", "ln-hi");
out("Load a file in INSPECT (or type `sample`), then try: id · info · symbols · strings 8 · hex 0x40", "ln-dim");
out("WebAssembly (try `sample wasm`): funcs · disasm <name> · calls <name>", "ln-dim");
out("remX, the model: ask <question> · model · remember <note> — offline, nothing leaves this machine", "ln-dim");

// ---------- keyboard ----------

const jumps = { 1: "inspect", 2: "shell", 3: "explain", 4: "features", 5: "status", 6: "start" };
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !e.defaultPrevented) {
    const maxed = windows.find((w) => w.el.classList.contains("max"));
    if (maxed) {
      setMax(maxed, false);
      return;
    }
  }
  if (e.metaKey || e.ctrlKey || e.altKey) return;
  const t = e.target;
  if (t instanceof HTMLInputElement || t instanceof HTMLSelectElement || t instanceof HTMLTextAreaElement || t.isContentEditable) return;
  if (jumps[e.key]) {
    showWindow(jumps[e.key]);
  } else if (e.key === "o") {
    els.file.click();
  } else if (e.key === "`") {
    e.preventDefault();
    showWindow("shell", "#term-in");
  } else if ((e.key === "[" || e.key === "]") && !$("pane-code").hidden && !els.result.hidden) {
    e.preventDefault();
    if (e.key === "[") codeBack();
    else codeForward();
  }
});

boot();
