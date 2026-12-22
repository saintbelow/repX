// The band across the top: the whole file at once, by what each part holds.
// Click or use the arrow keys to go there.
import { onTheme } from "./theme.js";

const KINDS = { c: ["call", "named code"], f: ["jump", "unnamed code"], i: ["kw", "import stubs"], x: ["dim", "code in no function"], s: ["str", "text"], d: ["num", "data"], z: ["line", "zeros"] };

export class Band {
  constructor(canvas, tip, onGo) {
    Object.assign(this, { c: canvas, tip, onGo, m: null, marks: {} });
    new ResizeObserver(() => this.draw()).observe(canvas);
    onTheme(() => this.draw());
    const at = (e) => this.address(e.offsetX / canvas.clientWidth);
    let held = false;
    canvas.addEventListener("pointermove", (e) => { const a = at(e); if (a) { this.tip.textContent = `${a.region}  0x${a.addr.toString(16)}  ${KINDS[a.kind][1]}`; this.tip.hidden = false; this.tip.style.left = Math.min(canvas.clientWidth - 260, Math.max(4, e.offsetX - 60)) + "px"; } });
    canvas.addEventListener("pointerleave", () => { this.tip.hidden = true; });
    canvas.addEventListener("pointerdown", (e) => { held = true; const a = at(e); if (a) this.onGo(a); });
    addEventListener("pointerup", () => { held = false; });
    canvas.addEventListener("keydown", (e) => {
      const step = { ArrowRight: 1, ArrowLeft: -1, PageDown: 25, PageUp: -25 }[e.key];
      if (!step || !this.m) return;
      e.preventDefault();
      const i = Math.max(0, Math.min(this.m.cells.length - 1, (this.cell(this.marks.here) ?? 0) + step));
      this.onGo(this.address((i + 0.5) / this.m.cells.length));
    });
  }
  set(m) { this.m = m; this.marks = {}; this.draw(); }
  mark(name, addr) { if (this.marks[name] !== addr) { this.marks[name] = addr; this.draw(); } }
  address(x) {
    if (!this.m) return null;
    const i = Math.max(0, Math.min(this.m.cells.length - 1, Math.floor(x * this.m.cells.length)));
    const r = this.m.regions.findLast((r) => r.from <= i);
    return r && { addr: BigInt(r.addr) + BigInt(i - r.from) * BigInt(this.m.step), region: r.name, kind: this.m.cells[i] };
  }
  cell(addr) {
    if (addr == null || !this.m) return null;
    const a = BigInt(addr);
    for (let k = this.m.regions.length - 1; k >= 0; k--) {
      const r = this.m.regions[k], end = this.m.regions[k + 1]?.from ?? this.m.cells.length, off = a - BigInt(r.addr);
      if (off >= 0n && off < BigInt(end - r.from) * BigInt(this.m.step)) return r.from + Number(off / BigInt(this.m.step));
    }
    return null;
  }
  draw() {
    const { c, m } = this, dpr = devicePixelRatio || 1, w = c.clientWidth, h = c.clientHeight;
    if (!w || !m) return;
    c.width = Math.round(w * dpr); c.height = Math.round(h * dpr);
    const css = getComputedStyle(c), v = (n) => css.getPropertyValue("--" + n).trim(), k = c.getContext("2d");
    k.scale(dpr, dpr);
    k.fillStyle = v("bg"); k.fillRect(0, 0, w, h);
    const n = m.cells.length, step = w / n, theme = document.documentElement.dataset.theme, top = 3, tall = h - 6;
    for (let i = 0; i < n; ) {
      let j = i;
      while (j < n && m.cells[j] === m.cells[i]) j++;
      k.fillStyle = v(KINDS[m.cells[i]][0]);
      k.globalAlpha = "zx".includes(m.cells[i]) ? 0.5 : 0.9;
      // A trace on the instrument, cells on the terminal, a flat strip otherwise.
      if (theme === "analog") { const y = { c: 0.1, f: 0.25, i: 0.4, x: 0.6, s: 0.45, d: 0.6, z: 0.88 }[m.cells[i]]; k.fillRect(i * step, top + tall * y, (j - i) * step + 0.4, tall * (1 - y)); }
      else if (theme === "crt") for (let x = Math.ceil((i * step) / 4) * 4; x < j * step; x += 4) k.fillRect(x, top, 3, tall);
      else k.fillRect(i * step, top, (j - i) * step + 0.4, tall);
      i = j;
    }
    k.globalAlpha = 1;
    k.fillStyle = v("text");
    for (const r of m.regions.slice(1)) k.fillRect(Math.round(r.from * step), 0, 1, h);
    for (const [name, color] of [["here", "text"], ["pc", "accent"]]) {
      const i = this.cell(this.marks[name]);
      if (i == null) continue;
      const x = (i + 0.5) * step;
      k.fillStyle = v("bg"); k.fillRect(x - 2.5, 0, 5, h);
      k.fillStyle = v(color); k.fillRect(x - 1.5, 0, 3, h);
      k.beginPath(); k.moveTo(x - 5, 0); k.lineTo(x + 5, 0); k.lineTo(x, 6); k.fill();
    }
  }
}
