// The overview board: what a file is, on one screen, when it opens. It reads
// the same answers the detail windows do, one source at a time, and every
// card opens the window it summarizes. Where a reading doesn't apply to the
// file, the card says so rather than showing nothing.
import { icon } from "./liquid.js";
import { onTheme } from "./theme.js";

const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null && k !== false)); return e; };
const clean = (s) => String(s ?? "").replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "·");
const size = (n) => (n >= 1 << 20 ? `${(n / 2 ** 20).toFixed(1)} MB` : n >= 1 << 10 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`);
const pad = (n) => String(n).padStart(2, "0");
const utc = (d) => `${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}Z`;
const plural = (n, one, many = one + "s") => `${n.toLocaleString()} ${n === 1 ? one : many}`;

// What the file map's cells hold, in the band's colours.
const KINDS = [["c", "call", "named code"], ["f", "jump", "unnamed code"], ["i", "kw", "import stubs"], ["x", "dim", "code in no function"], ["s", "str", "text"], ["d", "num", "data"], ["z", "line", "zeros"]];
const SEV = { warn: ["alert", "WARN"], notice: ["caution", "NOTE"], info: ["", "INFO"] };
// Above this a run of bytes is likely packed, compressed or encrypted.
const HIGH = 7.2;

// Everything the board reads, in the order it asks.
const SOURCES = [
  ["map", { do: "map", bins: 720 }],
  ["findings", { do: "findings" }],
  ["file", { do: "info-file" }],
  ["entropy", { do: "entropy-map", bins: 480 }],
  ["functions", { do: "list", what: "functions" }],
  ["hidden", { do: "hidden" }],
  ["consts", { do: "constants" }],
  ["eh", { do: "exceptions" }],
  ["sigs", { do: "signatures" }],
];

export class Board {
  constructor(ui) {
    this.ui = ui;
    this.gen = 0;
    this.data = {};
    this.built = null;
    onTheme(() => requestAnimationFrame(() => this.drawEntropy()));
  }

  reset() { this.gen++; this.data = {}; this.for = null; }

  /** Ask for every reading in turn, filling the board as each arrives. */
  async survey(info) {
    const gen = ++this.gen, ops = this.ui.ops;
    this.data = { info };
    this.for = info.hash;
    this.failed = 0;
    this.render();
    for (let k = 0; k < SOURCES.length; k++) {
      ops.progress(k, SOURCES.length, this.failed);
      const [name, req] = SOURCES[k];
      const r = await this.ui.ask(req, true).catch(() => null);
      if (gen !== this.gen) return;
      if (r === null) this.failed++;
      this.data[name] = r;
      this.derive(name);
      this.render(name);
    }
    this.when = new Date();
    ops.progress(SOURCES.length, SOURCES.length, this.failed);
    this.render("head");
  }

  /** Readings the bands show as well. */
  derive(name) {
    const d = this.data, ops = this.ui.ops;
    if (name === "map" && d.map) {
      const code = d.map.cells.replace(/[sdz]/g, "");
      d.coverage = code.length ? code.replace(/x/g, "").length / code.length : null;
      ops.readings({ coverage: d.coverage });
    }
    if (name === "findings" && d.findings) {
      const n = (s) => d.findings.findings.filter((f) => f.severity === s).length;
      ops.readings({ warn: n("warn"), notice: n("notice") });
    }
    if (name === "file" && d.file) ops.hashed(d.file);
  }

  /** The panel came into view. */
  show() {
    const box = this.ui.paneEl("overview");
    if (!box) return;
    if (this.built !== box || !box.querySelector(".ob")) this.render();
    requestAnimationFrame(() => this.drawEntropy());
  }

  // ---- drawing ----

  /** Draw the whole board, or only the part a source feeds. */
  render(part) {
    const box = this.ui.paneEl("overview");
    if (!box) return;
    if (!part || this.built !== box || !box.querySelector(".ob")) { this.build(box); return; }
    const parts = { map: ["kpis", "sections"], findings: ["kpis", "findings", "caps", "sigs"], file: ["head", "kpis", "entropy"], entropy: ["entropy"], functions: ["largest", "kpis"], hidden: ["hidden"], consts: ["consts"], eh: ["eh"], sigs: ["sigs"], head: ["head"] }[part] || [];
    for (const p of parts) this.fill(p);
  }

  build(box) {
    this.built = box;
    this.slots = {};
    this.cards = 0;
    const slot = (name, cls = "") => { const s = el("div", cls); this.slots[name] = s; return s; };
    const entropy = this.card("entropy", "Entropy across the file", "graph", ["entropy"], "wide");
    const sections = this.card("sections", "Section map", "sections", ["structure"], "wide");
    const grid = el("div", "ob-grid",
      this.card("findings", "Findings by severity", "shield", ["findings"]),
      this.card("caps", "Imports by capability", "import", ["list", "imports"]),
      this.card("hidden", "Hidden strings and API hashes", "eye", ["hidden"]),
      this.card("consts", "Constants", "key", ["consts"]),
      this.card("eh", "Exceptions", "exception", ["exceptions"]),
      this.card("sigs", "Signatures matched", "library", ["sigs"]),
      this.card("largest", "Largest functions", "function", ["list", "functions"]));
    box.replaceChildren(el("div", "ob",
      slot("head", "ob-head"), slot("kpis", "ob-kpis"), entropy, sections, grid));
    for (const p of ["head", "kpis", "entropy", "sections", "findings", "caps", "hidden", "consts", "eh", "sigs", "largest"]) this.fill(p);
  }

  /** A card: a header with its ID and what it opens, and a body to fill. */
  card(name, title, pic, open, wide = "") {
    const n = el("b", "ob-n", "");
    const go = el("button", "ob-open", icon("external"));
    go.type = "button";
    const target = open[0] === "list" ? `the ${open[1]} list` : this.ui.dock().panels.get(open[0])?.title || open[0];
    go.title = `Open ${target}`;
    go.setAttribute("aria-label", `Open ${target}`);
    go.addEventListener("click", () => this.open(open));
    const id = el("span", "ob-id", `B${pad(++this.cards)}`);
    const h = el("h3", "", title);
    h.title = title;
    const head = el("header", "ob-ch", icon(pic), h, id, n, el("span", "ob-fill"), go);
    const body = el("div", "ob-cb");
    const c = el("section", `ob-card ${wide}`, head, body);
    c.dataset.card = name;
    c.setAttribute("aria-label", title);
    this.slots[name] = body;
    this.slots[name + ":n"] = n;
    return c;
  }

  open([what, arg]) {
    if (what === "list") { this.ui.dock().show("lists"); this.ui.showList(arg); return; }
    this.ui.pane(what);
  }

  /** A link to an address, as everywhere else in repX. */
  jump(addr, text, cls = "") {
    const b = el("button", `go ${cls}`, clean(text));
    b.type = "button";
    b.dataset.go = addr;
    b.addEventListener("click", () => this.ui.go(addr));
    return b;
  }

  /** A body that is still waiting, or has nothing for this file. */
  wait(name, text) { return el("p", "ob-wait", text ?? (this.data[name] === undefined ? "Reading…" : "Not available for this file.")); }

  fill(p) {
    const s = this.slots?.[p];
    if (!s) return;
    const d = this.data, i = d.info;
    const count = (n) => { const c = this.slots[p + ":n"]; if (c) c.textContent = n == null ? "" : n.toLocaleString(); };
    const f = this["f_" + p];
    if (!i) { s.replaceChildren(this.wait(p, "Open a file to see its overview.")); return; }
    s.replaceChildren(...[f.call(this, d, i, count)].flat(3).filter(Boolean));
    if (p === "entropy") requestAnimationFrame(() => this.drawEntropy());
  }

  f_head(d, i) {
    const state = d.file === undefined || !this.when ? "SURVEYING" : `SURVEYED ${utc(this.when)}`;
    const again = el("button", "ob-open", icon("redo"), "Survey again");
    again.type = "button";
    again.addEventListener("click", () => { if (this.ui.info()) this.survey(this.ui.info()); });
    const fact = (k, v) => el("span", "ob-fact", el("em", "", k), el("b", "", v));
    return [
      el("div", "ob-title", icon("map"), el("h2", "", "Overview"), el("b", "exact", clean(i.title)), el("span", "ob-state", state), el("span", "ob-fill"), again),
      el("div", "ob-facts",
        fact("FORMAT", clean(i.format)), fact("ARCH", clean(i.arch)), fact("SIZE", `${i.size.toLocaleString()} B`),
        fact("ENTRY", i.entry || "none"), d.file?.base ? fact("BASE", d.file.base) : null,
        d.file ? fact("MD5", d.file.md5) : null, d.file ? fact("SHA-256", d.file.sha256) : null),
    ];
  }

  f_kpis(d, i) {
    const warn = d.findings ? d.findings.findings.filter((f) => f.severity === "warn").length : null;
    const code = i.regions.filter((r) => r.code).reduce((s, r) => s + r.size, 0);
    const kpi = (label, value, sub, open, sig = "") => {
      const b = el("button", `ob-kpi ${sig}`, el("em", "", label), el("b", "", value), el("small", "", sub || ""));
      b.type = "button";
      if (open) b.addEventListener("click", () => this.open(open)); else b.disabled = true;
      return b;
    };
    const pct = d.coverage == null ? "…" : `${Math.round(d.coverage * 100)}%`;
    return [
      kpi("FUNCTIONS", i.functions.toLocaleString(), `${(i.named ?? 0).toLocaleString()} named`, ["list", "functions"]),
      kpi("XREFS", i.xrefs == null ? "—" : i.xrefs.toLocaleString(), "calls, jumps, data", ["xrefsto"]),
      kpi("IMPORTS", i.imports.toLocaleString(), plural(i.libraries.length, "library", "libraries"), ["list", "imports"]),
      kpi("SECTIONS", i.regions.length.toLocaleString(), `${size(code)} code`, ["list", "sections"]),
      kpi("COVERAGE", pct, "code in functions", ["structure"], d.coverage == null ? "" : d.coverage >= 0.8 ? "nominal" : d.coverage >= 0.5 ? "caution" : "alert"),
      kpi("ENTROPY", d.file ? d.file.entropy.toFixed(2) : "…", "bits per byte", ["entropy"], d.file && d.file.entropy >= HIGH ? "caution" : ""),
      kpi("FINDINGS", d.findings ? d.findings.findings.length.toLocaleString() : "…", warn == null ? "" : `${warn} warning${warn === 1 ? "" : "s"}`, ["findings"], warn ? "caution" : warn === 0 ? "nominal" : ""),
      kpi("PATCHES", (i.patches ?? 0).toLocaleString(), i.patches ? "unsaved" : "file unchanged", ["patches"], i.patches ? "caution" : ""),
    ];
  }

  f_entropy(d, i, count) {
    const e = d.entropy;
    if (!e) return this.wait("entropy");
    const high = e.values.filter((v) => v >= HIGH).length;
    count(null);
    const canvas = el("canvas", "ob-entropy");
    canvas.setAttribute("role", "img");
    canvas.setAttribute("aria-label", `Entropy across the file, ${e.values.length} samples of ${e.step} bytes; ${high} above ${HIGH} bits per byte`);
    canvas.addEventListener("click", () => this.open(["entropy"]));
    new ResizeObserver(() => this.drawEntropy()).observe(canvas);
    this.canvas = canvas;
    const legend = el("div", "ob-legend",
      el("span", "", el("i", "sw neutral"), "bits per byte, 0 to 8"),
      el("span", "", el("i", "sw caution"), `${HIGH} or more: packed, compressed or encrypted`),
      el("span", "ob-fill"),
      el("span", "mono", `${e.values.length} × ${e.step.toLocaleString()} B`),
      el("span", high ? "caution" : "nominal", high ? `${Math.round((high / e.values.length) * 100)}% HIGH` : "NOTHING HIGH"));
    return [canvas, legend];
  }

  drawEntropy() {
    const c = this.canvas, e = this.data.entropy;
    if (!c || !e || !c.isConnected) return;
    const dpr = devicePixelRatio || 1, w = c.clientWidth, h = c.clientHeight;
    if (!w || !h) return;
    c.width = Math.round(w * dpr); c.height = Math.round(h * dpr);
    const css = getComputedStyle(c), v = (n) => css.getPropertyValue("--" + n).trim(), k = c.getContext("2d");
    k.scale(dpr, dpr);
    const axis = 26, top = 4, base = h - 16, tall = base - top, n = e.values.length, step = (w - axis) / n;
    k.fillStyle = v("bg"); k.fillRect(0, 0, w, h);
    // The scale: 0, 4 and 8 bits, and the line where bytes look random.
    k.font = `10px ${v("mono") || "monospace"}`;
    k.textBaseline = "middle";
    for (const b of [0, 4, 8]) {
      const y = base - (b / 8) * tall;
      k.fillStyle = v("line"); k.fillRect(axis, Math.round(y), w - axis, 1);
      k.fillStyle = v("dim"); k.fillText(String(b), 4, y);
    }
    const hy = base - (HIGH / 8) * tall;
    k.fillStyle = v("jump"); k.globalAlpha = 0.6;
    for (let x = axis; x < w; x += 6) k.fillRect(x, Math.round(hy), 3, 1);
    k.globalAlpha = 1;
    for (let j = 0; j < n; j++) {
      const val = e.values[j], y = base - (val / 8) * tall;
      k.fillStyle = val >= HIGH ? v("jump") : val < 1 ? v("line") : v("call");
      k.globalAlpha = val >= HIGH ? 1 : 0.75;
      k.fillRect(axis + j * step, y, Math.max(1, step - (step > 3 ? 1 : 0)), base - y);
    }
    k.globalAlpha = 1;
    // Where each section starts in the file.
    k.textBaseline = "alphabetic";
    let last = -99;
    for (const s of e.sections) {
      const x = axis + (s.offset / Math.max(1, e.size)) * (w - axis);
      k.fillStyle = v("text"); k.globalAlpha = 0.55; k.fillRect(Math.round(x), top, 1, base - top + 3); k.globalAlpha = 1;
      if (x - last > 44) { k.fillStyle = v("dim"); k.fillText(s.name.slice(0, 10), x + 3, h - 3); last = x; }
    }
  }

  f_sections(d, i, count) {
    count(i.regions.length);
    const m = d.map;
    const comp = (k) => {
      if (!m) return null;
      const r = m.regions[k], from = r?.from ?? 0, to = m.regions[k + 1]?.from ?? m.cells.length, cells = m.cells.slice(from, to);
      return { cells, n: Math.max(1, cells.length) };
    };
    const max = Math.max(1, ...i.regions.map((r) => r.size));
    const rows = i.regions.map((r, k) => {
      const c = m ? comp(k) : null;
      const bar = el("span", "ob-comp");
      bar.style.setProperty("--w", Math.max(0.02, r.size / max));
      let cov = "";
      if (c && c.cells.length) {
        for (const [ch, color] of KINDS) {
          const share = c.cells.split(ch).length - 1;
          if (!share) continue;
          const seg = el("i");
          seg.style.flexGrow = share;
          seg.style.background = `var(--${color})`;
          bar.append(seg);
        }
        const code = c.cells.replace(/[sdz]/g, "");
        if (r.code && code.length) cov = `${Math.round((code.replace(/x/g, "").length / code.length) * 100)}%`;
      }
      const row = el("div", "ob-sec", this.jump(r.addr, r.name, "exact"), el("span", "mono", r.addr), el("span", "mono r", r.size.toLocaleString()), el("span", "mono", clean(r.perms)), el("span", r.code ? "tag code" : "tag", r.code ? "CODE" : "DATA"), bar, el("span", "mono r", cov || "—"));
      row.dataset.k = k;
      return row;
    });
    const head = el("div", "ob-sec ob-th", el("span", "", "NAME"), el("span", "", "ADDRESS"), el("span", "r", "SIZE"), el("span", "", "PERMS"), el("span", "", "KIND"), el("span", "", "COMPOSITION"), el("span", "r", "IN FN"));
    const legend = el("div", "ob-legend", ...KINDS.map(([, color, what]) => el("span", "", el("i", "sw", null), what)).map((s, k) => { s.firstChild.style.background = `var(--${KINDS[k][1]})`; return s; }));
    return [el("div", "ob-table", head, ...rows), m ? legend : this.wait("map")];
  }

  f_findings(d, i, count) {
    const f = d.findings;
    if (!f) return this.wait("findings");
    const all = f.findings.filter((x) => !x.id.startsWith("cap-"));
    count(f.findings.length);
    const by = { warn: 0, notice: 0, info: 0 };
    for (const x of f.findings) by[x.severity] = (by[x.severity] || 0) + 1;
    const bar = el("div", "ob-sevbar", ...["warn", "notice", "info"].map((s) => { const seg = el("i", SEV[s][0] || "neutral"); seg.style.flexGrow = by[s]; seg.title = `${by[s]} ${SEV[s][1]}`; return seg; }));
    const tally = el("div", "ob-tally", ...["warn", "notice", "info"].map((s) => el("span", SEV[s][0], el("b", "", String(by[s])), " ", SEV[s][1])));
    const order = { warn: 0, notice: 1, info: 2 };
    const rows = [...all].sort((a, b) => order[a.severity] - order[b.severity]).slice(0, 7).map((x) => {
      const b = el("button", "ob-row", el("span", `tag ${SEV[x.severity]?.[0] || ""}`, SEV[x.severity]?.[1] || x.severity), el("span", "t", clean(x.title)), el("span", "dim mono", x.evidence.length ? `×${x.evidence.length}` : ""));
      b.type = "button";
      b.title = x.evidence.slice(0, 6).map(clean).join("\n");
      b.addEventListener("click", () => this.open(["findings"]));
      return b;
    });
    return [f.findings.length ? [bar, tally] : null, rows.length ? el("div", "ob-rows", ...rows) : this.wait("findings", "Nothing stands out: no packer, no suspicious sections, no indicators.")];
  }

  f_caps(d, i, count) {
    const f = d.findings;
    if (!f) return this.wait("findings");
    const caps = f.findings.filter((x) => x.id.startsWith("cap-"));
    count(caps.length);
    const rows = caps.map((c) => {
      const names = c.evidence.filter((e) => e.startsWith("imports ")).map((e) => e.slice(8));
      const libs = c.evidence.filter((e) => e.startsWith("links ")).map((e) => e.slice(6));
      return el("div", "ob-cap",
        el("div", "ob-capt", el("span", `tag ${SEV[c.severity]?.[0] || ""}`, SEV[c.severity]?.[1] || ""), el("b", "", clean(c.title.replace(/^Can /, ""))), el("span", "dim mono", String(names.length + libs.length))),
        el("div", "ob-chips", ...names.slice(0, 6).map((n) => { const b = el("button", "chip", clean(n)); b.type = "button"; b.title = `Who uses ${n}`; b.addEventListener("click", () => this.ui.go(n, "refs")); return b; }), ...libs.slice(0, 3).map((l) => el("span", "chip dim", clean(l))), names.length > 6 ? el("span", "dim", `+${names.length - 6}`) : null));
    });
    const libs = i.libraries.slice(0, 8).map((l) => el("span", "chip dim", clean(l)));
    const foot = el("div", "ob-foot", el("em", "", "LINKS"), ...(libs.length ? libs : [el("span", "dim", "no libraries")]), i.libraries.length > 8 ? el("span", "dim", `+${i.libraries.length - 8}`) : null);
    if (!caps.length) return [this.wait("findings", i.imports ? `${plural(i.imports, "import")}, none in a capability repX watches: network, processes, loading code, memory protection, crypto, anti-debugging, other processes.` : "No imports: the file calls nothing in another library by name."), foot];
    return [el("div", "ob-rows", ...rows), foot];
  }

  f_hidden(d, i, count) {
    const h = d.hidden;
    if (!h) return this.wait("hidden");
    count(h.strings.length + h.hashes.length);
    if (!h.strings.length && !h.hashes.length) return this.wait("hidden", "No strings built on the stack, and no functions found by the hash of their name.");
    const str = h.strings.slice(0, 5).map((x) => el("div", "ob-line", el("span", "tag", x.wide ? "UTF-16" : "STACK"), el("code", "str", `“${clean(x.text)}”`), el("span", "ob-fill"), this.jump(x.function, x.name, "dim")));
    const hashes = h.hashes.slice(0, 5).map((x) => { const v = el("span", "mono dim", clean(x.algorithm)); v.title = x.value; return el("div", "ob-line", el("span", "tag caution", "HASH"), this.jump(x.addr, x.api), v, el("span", "ob-fill"), x.name ? this.jump(x.function, x.name, "dim") : null); });
    const more = (n, what) => (n > 5 ? el("p", "ob-more", `${n - 5} more ${what}`) : null);
    return [el("div", "ob-sub", el("em", "", "STACK STRINGS"), el("b", "", String(h.strings.length))), ...str, more(h.strings.length, "strings"),
      el("div", "ob-sub", el("em", "", "API HASHES"), el("b", "", String(h.hashes.length))), ...hashes, more(h.hashes.length, "hashes")];
  }

  f_consts(d, i, count) {
    const c = d.consts;
    if (!c) return this.wait("consts");
    count(c.uses.length + c.tables.length);
    if (!c.uses.length && !c.tables.length) return this.wait("consts", "No magic numbers of hashes, checksums, ciphers or random number generators.");
    const groups = new Map();
    for (const u of c.uses) { if (!groups.has(u.what)) groups.set(u.what, []); groups.get(u.what).push(u); }
    const rows = [...groups].slice(0, 6).map(([what, us]) => el("div", "ob-line", el("span", "tag", "CODE"), el("b", "", clean(what)), el("span", "dim mono", `×${us.length}`), el("span", "ob-fill"), this.jump(us[0].addr, us[0].name || us[0].addr, "dim")));
    const tables = c.tables.slice(0, 4).map((t) => el("div", "ob-line", el("span", "tag", "TABLE"), el("b", "", clean(t.what)), el("span", "ob-fill"), this.jump(t.addr, t.addr, "dim mono")));
    return [...rows, ...tables];
  }

  f_eh(d, i, count) {
    const e = d.eh;
    if (!e) return this.wait("eh");
    count(e.total);
    if (!e.total) return this.wait("eh", "No try blocks, landing pads or structured exception handlers.");
    const by = new Map();
    for (const t of e.rows) { const g = by.get(t.function) || { name: t.name, n: 0, types: new Set(), seh: false }; g.n++; for (const c of t.catches) g.types.add(c.type || "..."); if (t.seh) g.seh = true; by.set(t.function, g); }
    return [...by].slice(0, 7).map(([addr, g]) => el("div", "ob-line", el("span", "tag", g.seh ? "SEH" : "C++"), this.jump(addr, g.name), el("span", "dim mono", `×${g.n}`), el("span", "ob-fill"), el("span", "dim", clean([...g.types].slice(0, 2).join(", ")))));
  }

  f_sigs(d, i, count) {
    const hits = d.findings?.identify?.hits || [], applied = Array.isArray(d.sigs) ? d.sigs : [];
    if (d.findings === undefined && d.sigs === undefined) return this.wait("sigs");
    count(hits.length + applied.length);
    const id = hits.slice(0, 5).map((h) => el("div", "ob-line", el("span", "tag", clean(h.kind).toUpperCase().slice(0, 8)), el("b", "", clean(h.name)), h.version ? el("span", "dim mono", clean(h.version)) : null, el("span", "ob-fill"), el("span", "dim", clean(h.confidence))));
    const libs = applied.slice(0, 5).map((s) => el("div", "ob-line", el("span", "tag nominal", "SIGS"), el("b", "", clean(s.library)), el("span", "ob-fill"), el("span", "dim mono", `${s.count} named`)));
    if (!id.length && !libs.length) return this.wait("sigs", "No compiler, packer or library recognized, and no signatures applied yet.");
    return [...id, ...libs];
  }

  f_largest(d, i, count) {
    const f = d.functions;
    if (!f) return this.wait("functions");
    const real = f.rows.filter((r) => !r.thunk);
    count(f.rows.length);
    const top = [...real].sort((a, b) => b.size - a.size).slice(0, 7), max = Math.max(1, top[0]?.size || 1);
    const rows = top.map((r) => { const bar = el("span", "ob-size"); bar.style.setProperty("--w", r.size / max); return el("div", "ob-line", this.jump(r.addr, r.name, r.named === false ? "dim" : ""), el("span", "ob-fill"), bar, el("span", "mono r", r.size.toLocaleString()), el("span", "dim mono r", `${r.blocks}b`)); });
    const thunks = f.rows.length - real.length, unnamed = real.filter((r) => r.named === false).length;
    return [...rows, el("div", "ob-foot", el("em", "", "ALSO"), el("span", "dim", `${plural(thunks, "import stub")} · ${plural(unnamed, "unnamed function")}`))];
  }
}
