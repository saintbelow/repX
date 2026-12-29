// Phase 5's tools: the calculator and converter (IDA's ?, x64dbg's),
// checksums of a range (Ghidra's Checksum Generator), the entropy graph
// (Ghidra's), snapshots of the work (IDA's), comparing with another file and
// taking its names (BinDiff, Ghidra's Version Tracking), and searching
// every file of a project.
import { icon } from "./liquid.js";

const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null)); return e; };
const clean = (s) => String(s).replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "·");
const field = (cls, placeholder, value = "") => { const i = el("input", `rx-field ${cls}`); i.placeholder = placeholder; i.setAttribute("aria-label", placeholder); i.value = value; return i; };
const btn = (label, pic, act, cls = "rx-key") => { const b = el("button", cls, pic ? icon(pic) : null, label); b.type = "button"; b.addEventListener("click", act); return b; };
const b64 = async (file) => {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let bin = "";
  for (let k = 0; k < bytes.length; k += 0x8000) bin += String.fromCharCode(...bytes.subarray(k, k + 0x8000));
  return btoa(bin);
};
const pick = (accept, then) => {
  const f = el("input");
  f.type = "file";
  f.accept = accept;
  f.hidden = true;
  f.className = "tool-picker";
  document.body.append(f);
  f.addEventListener("change", () => { f.remove(); if (f.files[0]) then(f.files[0]); });
  f.click();
};

export class Tools {
  /** `ui` gives ask(r, quiet), edit(r, said), pane(id), show(id), jump(a, t),
      sel(), fn(), project(r), go(a), status(t). */
  constructor(ui) { this.ui = ui; }
  head(pic, text, ...more) { return el("h2", "rx-label", icon(pic), text, ...more); }

  // ---- the calculator ----
  calc() {
    const box = this.ui.pane("calc");
    if (box.querySelector(".calc-expr")) return box.querySelector(".calc-expr").focus();
    const expr = field("calc-expr mono", "An expression: main + 0x10, 0x41424344, 1 << 12, ~0");
    const out = el("table", "calc-out mono");
    const run = async () => {
      if (!expr.value.trim()) return out.replaceChildren();
      const r = await this.ui.ask({ do: "calc", expr: expr.value }, true).catch((e) => ({ error: e.message }));
      if (r.error) return out.replaceChildren(el("tr", "", el("td", "dim", r.error)));
      const rows = [["Hex", "hex"], ["Decimal", "dec"], ["Unsigned", "unsigned"], ["Octal", "oct"], ["Binary", "bin"], ["Signed 8, 16, 32", null], ["Float", "f32"], ["Double", "f64"], ["Bytes, little-endian", "bytes-le"], ["Bytes, big-endian", "bytes-be"], ["Text", "text"]];
      out.replaceChildren(...rows.map(([label, k]) => {
        const v = k ? r[k] : `${r.i8}, ${r.i16}, ${r.i32}`;
        const go = k === "hex" ? btn("Go there", "go", () => this.ui.go(r.hex), "pv-link") : null;
        return el("tr", "", el("th", "dim", label), el("td", "calc-" + (k || "signed"), clean(v)), el("td", "", go));
      }));
    };
    expr.addEventListener("input", () => { clearTimeout(this.t); this.t = setTimeout(run, 150); });
    box.replaceChildren(this.head("hash", "Calculator"), el("p", "dim", "Numbers in hex (0x), binary (0b), octal (0o) or decimal, names for their addresses, and + - * / % << >> & | ^ ~."), expr, out);
    expr.focus();
  }

  // ---- checksums of a range ----
  async checksums() {
    const box = this.ui.pane("checksums");
    const f = this.ui.fn();
    const start = field("ck-start mono", "From", this.ui.sel() || f?.addr || "");
    const len = field("ck-len mono", "Bytes", f ? String(f.size) : "16");
    const out = el("table", "calc-out mono");
    const run = async () => {
      const r = await this.ui.ask({ do: "checksum", addr: start.value.trim(), len: Number(len.value) }, true).catch((e) => ({ error: e.message }));
      if (r.error) return out.replaceChildren(el("tr", "", el("td", "dim", r.error)));
      out.replaceChildren(...["crc32", "adler32", "md5", "sha1", "sha256", "sum8", "xor8", "sum32"].map((k) => el("tr", "", el("th", "dim", k.toUpperCase().replace("ADLER", "Adler-").replace("CRC", "CRC-").replace("SUM", "Sum ").replace("XOR", "XOR ")), el("td", "ck-" + k, r[k]))));
    };
    box.replaceChildren(this.head("hash", "Checksums"), el("p", "dim", "Of the bytes from an address, as the file holds them: this function's by default."), el("div", "actions", start, len, btn("Compute", "go", run, "rx-key primary")), out);
    await run();
  }

  // ---- the entropy graph ----
  async entropy() {
    const box = this.ui.pane("entropy");
    const r = await this.ui.ask({ do: "entropy-map", bins: 512 }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Open a file first."));
    const c = el("canvas", "ent-graph");
    c.width = 900;
    c.height = 220;
    c.setAttribute("aria-label", "Entropy along the file");
    const g = c.getContext("2d");
    const css = getComputedStyle(document.documentElement);
    const col = (v) => css.getPropertyValue(v).trim() || "#7d9dff";
    const w = c.width / r.values.length;
    g.fillStyle = col("--bg");
    g.fillRect(0, 0, c.width, c.height);
    // Sections as bands under the line.
    const bands = ["--sel", "--hover"];
    r.sections.forEach((s, k) => { g.fillStyle = col(bands[k % 2]); g.fillRect(s.offset / r.size * c.width, 0, Math.max(1, s.size / r.size * c.width), c.height); });
    g.strokeStyle = col("--accent");
    g.lineWidth = 2;
    g.beginPath();
    r.values.forEach((v, k) => { const y = c.height - (v / 8) * (c.height - 10) - 5; if (k) g.lineTo(k * w + w / 2, y); else g.moveTo(w / 2, y); });
    g.stroke();
    g.strokeStyle = col("--ret");
    g.setLineDash([4, 4]);
    g.beginPath();
    const hi = c.height - (7.2 / 8) * (c.height - 10) - 5;
    g.moveTo(0, hi);
    g.lineTo(c.width, hi);
    g.stroke();
    const highest = Math.max(...r.values);
    const legend = el("div", "ent-legend", ...r.sections.slice(0, 24).map((s) => el("span", "", clean(s.name))));
    box.replaceChildren(this.head("graph", "Entropy"), el("p", "dim", `From 0 to 8 bits a byte, in steps of ${r.step.toLocaleString()} bytes; above the dashed line (7.2) is packed or encrypted. Highest: ${highest.toFixed(2)}.`), c, legend);
  }

  // ---- snapshots ----
  async snapshots() {
    const box = this.ui.pane("snapshots");
    const r = await this.ui.ask({ do: "snapshot" }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Open a file first."));
    const name = field("snap-name", "A name for this moment");
    const take = btn("Take a snapshot", "clock", async () => {
      if (!name.value.trim()) return name.focus();
      await this.ui.edit({ do: "snapshot", act: "take", name: name.value.trim() }, "Snapshot taken");
      await this.snapshots();
    }, "rx-key primary");
    const rows = r.snapshots.map((n) => el("li", "snap-row", icon("clock"), el("b", "", clean(n)),
      btn("Restore", "undo", async () => { await this.ui.edit({ do: "snapshot", act: "restore", name: n }, `Back to ${n}`); await this.snapshots(); }),
      btn("Delete", "close", async () => { await this.ui.edit({ do: "snapshot", act: "delete", name: n }, `Deleted ${n}`); await this.snapshots(); })));
    box.replaceChildren(this.head("clock", `Snapshots · ${r.snapshots.length}`), el("p", "dim", "Names, comments, types and every edit, kept under a name to come back to. Restoring is an edit too: Undo takes it back."), el("div", "actions", name, take), rows.length ? el("ul", "snap-list", ...rows) : el("p", "dim", "None yet."));
  }

  // ---- comparing with another file ----
  compare() {
    pick("*", async (file) => {
      const data = await b64(file);
      this.other = { name: file.name, data };
      this.ui.show("compare");
      await this.showCompare();
    });
  }

  async showCompare() {
    const box = this.ui.pane("compare");
    const o = this.other;
    if (!o) return box.replaceChildren(this.head("compare", "Compare"), el("p", "dim", "Tools ▸ Compare with another file picks the file."));
    box.replaceChildren(el("p", "dim pad", `Comparing with ${o.name}…`));
    const r = await this.ui.ask({ do: "diff", data: o.data }, true).catch((e) => ({ error: e.message }));
    if (r.error) return box.replaceChildren(el("p", "dim", r.error));
    const apply = btn("Take its names", "rename", async () => {
      const a = await this.ui.edit({ do: "diff-apply", data: o.data }, "Names taken");
      this.ui.status(`Took ${a.named} names from ${o.name}`);
      await this.showCompare();
    }, "rx-key primary");
    apply.title = "For each function here with no name that pairs with a named one there (90% alike or more)";
    const rows = r.rows.filter((x) => x.here || x.there).sort((a, b) => (a.similarity ?? 0) - (b.similarity ?? 0)).map((x) => el("li", "cmp-row",
      el("span", "cmp-sim " + (x.similarity >= 0.999 ? "same" : x.similarity > 0 ? "near" : "none"), x.here && x.there ? `${Math.round(x.similarity * 100)}%` : x.here ? "only here" : "only there"),
      x.here ? this.ui.jump(x.here, clean(x.name)) : el("span", "dim", "—"),
      el("span", "dim", " ↔ "), el("span", "mono", x.theirs ? clean(x.theirs) : x.there || "—")));
    box.replaceChildren(this.head("compare", `Compare with ${clean(o.name)}`),
      el("p", "dim", `${r.identical} identical, ${r.changed} changed, ${r.only_here} only here, ${r.only_there} only there.`),
      el("div", "actions", apply), el("ul", "cmp-list", ...rows));
  }

  // ---- search every file of a project ----
  async searchAll() {
    const box = this.ui.pane("projsearch");
    if (box.querySelector(".ps-q")) return box.querySelector(".ps-q").focus();
    const q = field("ps-q", "Text, bytes (48 8b ?? 05) or a number");
    const kind = el("select", "rx-field ps-kind");
    for (const [v, n] of [["text", "Text"], ["bytes", "Bytes"], ["value", "Number"]]) { const o = el("option", "", n); o.value = v; kind.append(o); }
    const out = el("div", "ps-out");
    const run = async () => {
      const r = await this.ui.project({ act: "search", kind: kind.value, q: q.value });
      if (r.error) return out.replaceChildren(el("p", "dim", r.error));
      out.replaceChildren(el("p", "dim", `${r.total} found in ${r.files.length} file${r.files.length === 1 ? "" : "s"}`),
        ...r.files.map((f) => el("div", "ps-file", el("b", "", clean(f.title)), el("ul", "", ...f.hits.slice(0, 50).map((h) => {
          const b = el("button", "go", h);
          b.addEventListener("click", () => this.ui.openAt(f.hash, h));
          return el("li", "", b);
        })))));
    };
    q.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
    box.replaceChildren(this.head("search", "Search the project"), el("p", "dim", "Every file of the project, at once."), el("div", "actions", q, kind, btn("Search", "search", run, "rx-key primary")), out);
    q.focus();
  }

  // ---- library signatures, as IDA's FLIRT ----
  loadSigs() {
    pick(".sig,.txt", async (file) => {
      const r = await this.ui.edit({ do: "apply-sigs", text: await file.text() }, "Signatures applied");
      this.ui.status(`${file.name}: ${r.named} functions named from ${r.signatures} signatures`);
      this.ui.show("sigs");
      await this.signatures();
    });
  }

  async signatures() {
    const box = this.ui.pane("sigs");
    const r = await this.ui.ask({ do: "signatures" }, true).catch(() => null);
    if (!r) return box.replaceChildren(el("p", "dim pad", "Open a file first."));
    const load = btn("Load a signature file…", "open", () => this.loadSigs(), "rx-key primary");
    const libs = r.map((l) => el("details", "cls-vt sig-lib", el("summary", "", icon("library"), " ", el("b", "", clean(l.library)), el("span", "dim", ` · ${l.count} named`)),
      el("ul", "cls-slots", ...l.named.map((n) => el("li", "", this.ui.jump(n.addr, clean(n.name)))))));
    box.replaceChildren(this.head("library", `Signatures · ${r.length}`), el("p", "dim", "Library signatures name the functions of a library linked into a stripped program. Make them with repx sigmake lib.a > lib.sig."),
      el("div", "actions", load), libs.length ? el("div", "", ...libs) : el("p", "dim", "None applied yet."));
  }

  // ---- the converter: bytes read one way, changed, written every way, as
  // x64dbg's calculator and CyberChef ----
  converter() {
    const box = this.ui.pane("convert");
    if (box.querySelector(".cv-input")) return box.querySelector(".cv-input").focus();
    const from = el("select", "rx-field cv-from");
    from.setAttribute("aria-label", "Read the input as");
    for (const [v, t] of [["hex", "Hex"], ["text", "Text"], ["escaped", "Text with \\ escapes"], ["base64", "Base64"], ["file", "The file, from an address"]]) from.append(new Option(t, v));
    const input = el("textarea", "rx-field cv-input mono");
    input.setAttribute("aria-label", "Input");
    const len = field("cv-len mono", "Bytes", "32");
    const steps = el("div", "cv-steps");
    const addStep = (op = "xor", arg = "") => {
      const s = el("div", "cv-step actions");
      const o = el("select", "rx-field cv-op");
      o.setAttribute("aria-label", "Step");
      for (const [v, t] of [["xor", "XOR with hex key"], ["add", "Add"], ["sub", "Subtract"], ["rol", "Rotate left"], ["ror", "Rotate right"], ["not", "NOT"], ["reverse", "Reverse"], ["swap16", "Swap byte pairs"], ["swap32", "Swap in fours"]]) o.append(new Option(t, v));
      o.value = op;
      const a = field("cv-arg mono", "Key or count", arg);
      s.append(o, a, btn("", "close", () => { s.remove(); run(); }, "rx-key icon-only"));
      o.addEventListener("change", run);
      a.addEventListener("input", run);
      steps.append(s);
    };
    const out = el("table", "calc-out mono cv-out");
    const run = async () => {
      if (!input.value.trim()) return out.replaceChildren();
      const st = [...steps.children].map((s) => {
        const op = s.querySelector(".cv-op").value, a = s.querySelector(".cv-arg").value.trim();
        return op === "xor" ? { op, key: a || "00" } : { op, n: Number(a) || 0 };
      });
      const req = { do: "convert", from: from.value, input: input.value, steps: st };
      if (from.value === "file") Object.assign(req, { addr: input.value.trim(), len: Number(len.value) || 16 });
      const r = await this.ui.ask(req, true).catch((e) => ({ error: e.message }));
      if (r.error) return out.replaceChildren(el("tr", "", el("td", "dim", r.error)));
      out.replaceChildren(...[["Text", "text"], ["Hex", "hex"], ["UTF-16", "utf16"], ["Base64", "base64"], ["C", "c"], ["Python", "python"]].map(([label, k]) =>
        el("tr", "", el("th", "dim", label), el("td", "cv-" + k, clean(r[k])), el("td", "", btn("Copy", "copy", () => navigator.clipboard?.writeText(r[k]), "pv-link")))));
    };
    for (const e of [input, len]) e.addEventListener("input", () => { clearTimeout(this.ct); this.ct = setTimeout(run, 150); });
    // How many bytes only matters when they come from the file.
    const fromFile = () => { len.hidden = from.value !== "file"; input.placeholder = from.value === "file" ? "An address or a name: enc_url, 0x401000" : "48 65 6c 6c 6f"; };
    from.addEventListener("change", () => { fromFile(); run(); });
    fromFile();
    box.replaceChildren(this.head("hash", "Converter"), el("p", "dim", "Bytes read one way, changed step by step (an XOR key, a rotation…), and written every way."),
      el("div", "actions", from, len), input, steps, el("div", "actions", btn("Add a step", "plus", () => { addStep(); run(); })), out);
    this.cvRun = run;
    this.cvStep = addStep;
    input.focus();
  }

  // ---- text hidden by a one-byte key, as XORSearch ----
  xorSearch() {
    const box = this.ui.pane("xorsearch");
    if (box.querySelector(".xs-text")) return box.querySelector(".xs-text").focus();
    const q = field("xs-text mono", "Text to look for: http, .exe, This program");
    const out = el("ul", "cls-list xs-out");
    const run = async () => {
      if (q.value.length < 3) return out.replaceChildren(el("li", "dim", "Give at least 3 characters."));
      const r = await this.ui.ask({ do: "xor-search", text: q.value }, true).catch((e) => ({ error: e.message }));
      if (r.error) return out.replaceChildren(el("li", "dim", r.error));
      out.replaceChildren(...(r.length ? r.map((h) => el("li", "cls-card xs-hit",
        el("div", "cls-name", icon("key"), el("b", "", h.encoding), el("code", "mono xs-found", `“${clean(h.text)}”`)),
        el("div", "cls-bases", el("span", "dim", `file offset ${h.offset}`), h.addr ? el("span", "", el("span", "dim", " · "), this.ui.jump(h.addr, h.addr.slice(2))) : null))) : [el("li", "dim", "Not found under any one-byte XOR, ADD or rotation.")]));
    };
    q.addEventListener("keydown", (e) => { if (e.key === "Enter") run(); });
    box.replaceChildren(this.head("key", "XOR search"), el("p", "dim", "Text hidden anywhere in the file by a one-byte XOR, ADD or rotation, decoded as far as it stays readable."),
      el("div", "actions", q, btn("Search", "search", run, "rx-key primary")), out);
    q.focus();
  }
}
