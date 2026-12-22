// Control-flow graph: layered layout, drawn on a canvas with pan and zoom.
import { calm } from "./liquid.js";
import { onTheme } from "./theme.js";

const CHAR = 7.2, LINE = 16, PAD = 10, GAP_X = 36, GAP_Y = 46;

/** Place blocks in layers so that edges mostly point down. */
export function layout(blocks, rowsOf) {
  const index = new Map(blocks.map((b, i) => [b.a, i]));
  const n = blocks.length;
  const succ = blocks.map((b) => b.succ.map(([t, k]) => [index.get(t), k]).filter(([t]) => t !== undefined));
  // Depth-first search finds back edges; the rest is acyclic.
  const state = new Uint8Array(n), order = [], back = new Set();
  for (let root = 0; root < n; root++) {
    if (state[root]) continue;
    const stack = [[root, 0]];
    state[root] = 1;
    while (stack.length) {
      const top = stack[stack.length - 1];
      const edge = succ[top[0]][top[1]++];
      if (!edge) { state[top[0]] = 2; order.push(top[0]); stack.pop(); continue; }
      if (state[edge[0]] === 0) { state[edge[0]] = 1; stack.push([edge[0], 0]); }
      else if (state[edge[0]] === 1) back.add(top[0] + ">" + edge[0]);
    }
  }
  order.reverse();
  const rank = new Int32Array(n);
  for (const u of order) for (const [v] of succ[u]) if (!back.has(u + ">" + v)) rank[v] = Math.max(rank[v], rank[u] + 1);
  const layers = [];
  for (const u of order) (layers[rank[u]] ||= []).push(u);
  // A few barycenter sweeps untangle most crossings.
  const pred = Array.from({ length: n }, () => []);
  succ.forEach((s, u) => s.forEach(([v]) => pred[v].push(u)));
  const at = new Float64Array(n);
  const number = () => layers.forEach((l) => l.forEach((u, i) => (at[u] = i - l.length / 2)));
  number();
  for (let sweep = 0; sweep < 8; sweep++) {
    const down = sweep % 2 === 0;
    for (const l of down ? layers : [...layers].reverse()) {
      const key = new Map(l.map((u) => {
        const near = (down ? pred[u] : succ[u].map(([v]) => v)).filter((v) => (down ? rank[v] < rank[u] : rank[v] > rank[u]));
        return [u, near.length ? near.reduce((s, v) => s + at[v], 0) / near.length : at[u]];
      }));
      l.sort((a, b) => key.get(a) - key.get(b));
      l.forEach((u, i) => (at[u] = i - l.length / 2));
    }
  }
  const nodes = blocks.map((b) => {
    const rows = rowsOf(b);
    const w = Math.max(90, ...rows.map((r) => r.reduce((s, [t]) => s + t.length, 0) * CHAR + PAD * 2));
    return { a: b.a, rows, w: Math.min(w, 620), h: rows.length * LINE + PAD * 2, x: 0, y: 0 };
  });
  let y = 0;
  for (const l of layers) {
    const total = l.reduce((s, u) => s + nodes[u].w + GAP_X, -GAP_X);
    let x = -total / 2;
    for (const u of l) { nodes[u].x = x; nodes[u].y = y; x += nodes[u].w + GAP_X; }
    y += Math.max(...l.map((u) => nodes[u].h)) + GAP_Y;
  }
  // Pull blocks under their parents where the layer has room.
  for (let pass = 0; pass < 6; pass++) {
    for (const l of layers) {
      l.forEach((u, i) => {
        const p = pred[u].filter((v) => rank[v] < rank[u]);
        if (!p.length) return;
        const want = p.reduce((s, v) => s + nodes[v].x + nodes[v].w / 2, 0) / p.length - nodes[u].w / 2;
        const lo = i ? nodes[l[i - 1]].x + nodes[l[i - 1]].w + GAP_X : -Infinity;
        const hi = i + 1 < l.length ? nodes[l[i + 1]].x - GAP_X - nodes[u].w : Infinity;
        nodes[u].x = Math.max(lo, Math.min(hi, want));
      });
    }
  }
  const edges = succ.flatMap((s, u) => s.map(([v, kind], i) => ({ u, v, kind, slot: (i + 1) / (s.length + 1), back: rank[v] <= rank[u] })));
  // An edge that skips layers goes through the nearest gap, not behind blocks.
  for (const e of edges) {
    if (e.back || rank[e.v] - rank[e.u] < 2) continue;
    const a = nodes[e.u], b = nodes[e.v], x1 = a.x + a.w * e.slot, x2 = b.x + b.w / 2;
    const between = layers.slice(rank[e.u] + 1, rank[e.v]).flat().map((u) => nodes[u]);
    const clear = (x) => between.every((n) => x < n.x - 8 || x > n.x + n.w + 8);
    const ways = [x1, x2, ...between.flatMap((n) => [n.x - 14, n.x + n.w + 14])].filter(clear);
    e.via = ways.sort((p, q) => Math.abs(p - x1) + Math.abs(p - x2) - Math.abs(q - x1) - Math.abs(q - x2))[0];
  }
  return { nodes, edges };
}

export class Graph {
  constructor(canvas, onPick) {
    this.c = canvas;
    this.onPick = onPick;
    this.g = { nodes: [], edges: [] };
    [this.x, this.y, this.z, this.sel, this.pc, this.stops] = [0, 0, 1, null, null, new Set()];
    new ResizeObserver(() => this.draw()).observe(canvas);
    onTheme(() => this.draw());
    let drag = null;
    canvas.addEventListener("pointerdown", (e) => { this.trip = null; drag = { x: e.clientX, y: e.clientY, moved: false }; canvas.setPointerCapture(e.pointerId); });
    canvas.addEventListener("pointermove", (e) => {
      if (!drag) return;
      const [dx, dy] = [e.clientX - drag.x, e.clientY - drag.y];
      if (Math.abs(dx) + Math.abs(dy) > 3) drag.moved = true;
      if (drag.moved) { this.x += dx; this.y += dy; drag.x = e.clientX; drag.y = e.clientY; this.draw(); }
    });
    canvas.addEventListener("pointerup", (e) => { if (drag && !drag.moved && !this.overviewPick(e)) this.pick(e, false); drag = null; });
    canvas.addEventListener("dblclick", (e) => this.pick(e, true));
    canvas.addEventListener("wheel", (e) => {
      e.preventDefault();
      this.trip = null;
      if (!e.ctrlKey && !e.metaKey) { this.x -= e.deltaX; this.y -= e.deltaY; return this.draw(); }
      this.zoom(Math.exp(-e.deltaY * 0.01), e.offsetX, e.offsetY);
    }, { passive: false });
    canvas.addEventListener("keydown", (e) => {
      const step = { ArrowLeft: [60, 0], ArrowRight: [-60, 0], ArrowUp: [0, 60], ArrowDown: [0, -60] }[e.key];
      if (step) this.glide((this.trip?.x ?? this.x) + step[0], (this.trip?.y ?? this.y) + step[1]);
      else if (e.key === "+" || e.key === "=") this.zoom(1.2);
      else if (e.key === "-") this.zoom(1 / 1.2);
      else if (e.key === "0") this.fit();
      else return;
      e.preventDefault();
    });
  }

  /** Move the view there, unless something else takes over on the way. */
  glide(x, y, z = this.z) {
    if (calm() || !this.c.clientWidth) { [this.x, this.y, this.z] = [x, y, z]; return this.draw(); }
    const from = [this.x, this.y, this.z], start = performance.now(), trip = (this.trip = { x, y });
    const step = (now) => {
      if (this.trip !== trip) return;
      const t = Math.min(1, (now - start) / 420), k = 1 - (1 - t) ** 4;
      this.x = from[0] + (x - from[0]) * k; this.y = from[1] + (y - from[1]) * k; this.z = from[2] + (z - from[2]) * k;
      this.draw();
      if (t < 1) requestAnimationFrame(step); else this.trip = null;
    };
    requestAnimationFrame(step);
  }

  zoom(k, px = this.c.clientWidth / 2, py = this.c.clientHeight / 2) {
    const z = Math.min(2.5, Math.max(0.05, this.z * k));
    this.x = px - ((px - this.x) * z) / this.z;
    this.y = py - ((py - this.y) * z) / this.z;
    this.z = z;
    this.draw();
  }

  set(blocks, rowsOf) {
    this.g = layout(blocks, rowsOf);
    this.trip = null;
    this.born = performance.now();
    this.home();
  }

  home() {
    this.z = 1;
    const n = this.g.nodes[0];
    if (n) { this.x = this.c.clientWidth / 2 - n.x - n.w / 2; this.y = 24; }
    this.draw();
  }

  fit() {
    const { nodes } = this.g;
    if (!nodes.length) return;
    const x0 = Math.min(...nodes.map((n) => n.x)), x1 = Math.max(...nodes.map((n) => n.x + n.w)), y1 = Math.max(...nodes.map((n) => n.y + n.h));
    const z = Math.min(1, (this.c.clientWidth - 40) / (x1 - x0), (this.c.clientHeight - 40) / y1);
    this.glide((this.c.clientWidth - (x1 + x0) * z) / 2, 20, z);
  }

  reveal(addr) {
    this.sel = addr;
    const n = this.g.nodes.find((n) => n.rows.some((r) => r.addr === addr));
    if (n) {
      const [sx, sy] = [n.x * this.z + this.x, n.y * this.z + this.y];
      if (sx < 0 || sy < 0 || sx + n.w * this.z > this.c.clientWidth || sy + 60 > this.c.clientHeight) {
        this.draw();
        return this.glide(this.c.clientWidth / 2 - (n.x + n.w / 2) * this.z, 60 - n.y * this.z);
      }
    }
    this.draw();
  }

  /** Where the overview sits, and the scale it draws the graph at. */
  overviewBox() {
    const { nodes } = this.g;
    if (!this.overview || !nodes.length) return null;
    const x0 = Math.min(...nodes.map((n) => n.x)), x1 = Math.max(...nodes.map((n) => n.x + n.w)), y1 = Math.max(...nodes.map((n) => n.y + n.h));
    const w = 170, h = 120, k = Math.min(w / Math.max(1, x1 - x0), h / Math.max(1, y1));
    return { x: this.c.clientWidth - w - 10, y: this.c.clientHeight - h - 10, w, h, k, x0 };
  }

  /** A click in the overview brings that part of the graph into view. */
  overviewPick(e) {
    const b = this.overviewBox();
    if (!b || e.offsetX < b.x || e.offsetY < b.y || e.offsetX > b.x + b.w || e.offsetY > b.y + b.h) return false;
    const gx = (e.offsetX - b.x) / b.k + b.x0, gy = (e.offsetY - b.y) / b.k;
    this.glide(this.c.clientWidth / 2 - gx * this.z, this.c.clientHeight / 2 - gy * this.z);
    return true;
  }

  drawOverview(k, v) {
    const b = this.overviewBox();
    if (!b) return;
    k.setTransform(devicePixelRatio || 1, 0, 0, devicePixelRatio || 1, 0, 0);
    k.globalAlpha = 0.92;
    k.fillStyle = v("raise"); k.strokeStyle = v("line");
    k.fillRect(b.x, b.y, b.w, b.h); k.strokeRect(b.x, b.y, b.w, b.h);
    k.fillStyle = v("dim");
    for (const n of this.g.nodes) k.fillRect(b.x + (n.x - b.x0) * b.k, b.y + n.y * b.k, Math.max(1, n.w * b.k), Math.max(1, n.h * b.k));
    // What the canvas shows now.
    k.strokeStyle = v("accent");
    k.strokeRect(b.x + (-this.x / this.z - b.x0) * b.k, b.y + (-this.y / this.z) * b.k, (this.c.clientWidth / this.z) * b.k, (this.c.clientHeight / this.z) * b.k);
    k.globalAlpha = 1;
  }

  pick(e, follow) {
    const [x, y] = [(e.offsetX - this.x) / this.z, (e.offsetY - this.y) / this.z];
    const n = this.g.nodes.find((n) => x >= n.x && x <= n.x + n.w && y >= n.y && y <= n.y + n.h);
    const r = n && n.rows[Math.floor((y - n.y - PAD) / LINE)];
    if (r && r.addr) this.onPick(r.addr, follow);
  }

  draw() {
    const { c } = this, dpr = devicePixelRatio || 1, w = c.clientWidth, h = c.clientHeight;
    if (!w || !h) return;
    if (c.width !== Math.round(w * dpr) || c.height !== Math.round(h * dpr)) { c.width = Math.round(w * dpr); c.height = Math.round(h * dpr); }
    const css = getComputedStyle(c), v = (n) => css.getPropertyValue("--" + n).trim(), k = c.getContext("2d");
    k.setTransform(dpr, 0, 0, dpr, 0, 0);
    k.clearRect(0, 0, w, h);
    k.setTransform(dpr * this.z, 0, 0, dpr * this.z, dpr * this.x, dpr * this.y);
    const color = { true: v("str"), false: v("ret"), jump: v("call"), next: v("dim") }, loop = v("kw");
    const { nodes, edges } = this.g;
    // New blocks settle in from the top; how far along each is, 0 to 1.
    const age = calm() ? Infinity : performance.now() - (this.born || 0);
    const settled = (n) => { const t = Math.max(0, Math.min(1, (age - Math.min(420, n.y * 0.5)) / 300)); return 1 - (1 - t) ** 3; };
    if (age < 760) requestAnimationFrame(() => this.draw());
    k.lineWidth = 1.3;
    for (const e of edges) {
      k.globalAlpha = Math.min(settled(nodes[e.u]), settled(nodes[e.v]));
      const a = nodes[e.u], b = nodes[e.v], x1 = a.x + a.w * e.slot, y1 = a.y + a.h, x2 = b.x + b.w / 2, y2 = b.y;
      k.strokeStyle = k.fillStyle = e.back ? loop : color[e.kind] || color.next;
      k.beginPath();
      k.moveTo(x1, y1);
      if (e.back) {
        // Loops go around the side they are closer to.
        const side = x1 < a.x + a.w / 2 ? Math.min(a.x, b.x) - 18 : Math.max(a.x + a.w, b.x + b.w) + 18;
        k.lineTo(x1, y1 + 12); k.lineTo(side, y1 + 12); k.lineTo(side, y2 - 16); k.lineTo(x2, y2 - 16); k.lineTo(x2, y2 - 5);
      } else {
        const mid = y2 - GAP_Y / 2 + (e.slot - 0.5) * 14;
        if (e.via !== undefined && e.via !== x1) { const y = y1 + GAP_Y / 2 + (e.slot - 0.5) * 14; k.lineTo(x1, y); k.lineTo(e.via, y); k.lineTo(e.via, mid); } else k.lineTo(x1, mid);
        k.lineTo(x2, mid); k.lineTo(x2, y2 - 5);
      }
      k.stroke();
      k.beginPath(); k.moveTo(x2 - 4, y2 - 7); k.lineTo(x2 + 4, y2 - 7); k.lineTo(x2, y2); k.fill();
    }
    k.globalAlpha = 1;
    const tiny = this.z < 0.35, round = parseFloat(v("radius")) || 0;
    k.font = `12px ${v("mono")}`;
    k.textBaseline = "middle";
    for (const n of nodes) {
      const [sx, sy] = [n.x * this.z + this.x, n.y * this.z + this.y];
      if (sx > w || sy > h || sx + n.w * this.z < 0 || sy + n.h * this.z < 0) continue;
      const s = settled(n);
      if (!s) continue;
      k.save(); k.globalAlpha = s; k.translate(0, (s - 1) * 22);
      k.fillStyle = v("panel"); k.strokeStyle = v("line");
      k.beginPath(); k.roundRect(n.x, n.y, n.w, n.h, round); k.fill(); k.stroke();
      // The first row names the block.
      k.fillStyle = v("raise"); k.beginPath(); k.roundRect(n.x + 1, n.y + 1, n.w - 2, PAD + LINE - 2, [round, round, 0, 0]); k.fill();
      if (tiny) { k.restore(); continue; }
      k.save(); k.beginPath(); k.rect(n.x, n.y, n.w - 4, n.h); k.clip();
      n.rows.forEach((r, i) => {
        const y = n.y + PAD + i * LINE;
        if (r.addr && r.addr === this.sel) { k.fillStyle = v("sel"); k.fillRect(n.x + 1, y, n.w - 2, LINE); }
        if (r.addr && r.addr === this.pc) { k.fillStyle = v("accent"); k.fillRect(n.x + 1, y, 4, LINE); k.globalAlpha = 0.18 * s; k.fillRect(n.x + 1, y, n.w - 2, LINE); k.globalAlpha = s; }
        if (this.stops.has(r.addr)) { k.fillStyle = v("ret"); k.beginPath(); k.arc(n.x + 6, y + LINE / 2, 3.2, 0, 7); k.fill(); }
        // What a trace or recorded run went through (debugwin.js sets it).
        if (this.covered?.has(r.addr)) { k.fillStyle = v("second"); k.globalAlpha = 0.16 * s; k.fillRect(n.x + 1, y, n.w - 2, LINE); k.globalAlpha = s; }
        let x = n.x + PAD;
        for (const [t, cls] of r) { k.fillStyle = v({ a: "dim", dim: "dim", call: "call", jump: "jump", branch: "jump", return: "ret", stop: "ret", str: "str", note: "note", label: "second" }[cls.replace(/^m /, "")] || "text"); k.fillText(t, x, y + LINE / 2); x += t.length * CHAR; }
      });
      k.restore();
      k.restore();
    }
    this.drawOverview(k, v);
  }
}
