// repX graph view — a dependency-free, canvas-based interactive network.
//
// Reusable on its own: give it a <canvas> and a graph in repX's JSON schema
// (docs/GRAPH.md) — or any {nodes:[{id,kind,label}], edges:[{source,target,kind}]}.
//
//   import { mountGraph } from "./graph-view.js";
//   const view = mountGraph(canvas, graph, {
//     onSelect: (node) => …,   // click (null on background)
//     onOpen:   (node) => …,   // double-click / Enter
//   });
//   view.search("libssl"); view.setHidden(new Set(["section"])); view.fit();
//
// Layout is a force simulation (Barnes–Hut repulsion, springs on edges,
// weak centering) with alpha cooling, like d3-force. `settle(n)` runs n ticks
// synchronously — for static rendering, PNG export, and tests. Colors come
// from CSS custom properties on the canvas (--bright, --fg, --dim, --faint,
// --bg), so the view follows the page theme; call `redraw()` after a change.
//
// Labels are drawn with fillText, never inserted as HTML, so untrusted names
// from binaries can't inject markup.

const KIND_ORDER = ["binary", "library", "ident", "embedded", "section", "function", "import"];
const SPRING = { links: 110, resolves: 120, identifies: 80, contains: 36, calls: 70 };
const DEFAULT_COLORS = { bright: "#c4ffd3", fg: "#5dfc86", dim: "#34a457", faint: "#164222", bg: "#040704" };

export const NODE_KINDS = KIND_ORDER;

export function mountGraph(canvas, graph, options = {}) {
  const ctx = canvas.getContext("2d");
  const opts = { labelZoom: 0.3, ...options };
  const state = {
    nodes: [],
    edges: [],
    byId: new Map(),
    adj: new Map(),
    hidden: new Set(),
    matches: new Set(),
    hover: null,
    selected: null,
    alpha: 1,
    view: { x: 0, y: 0, k: 1 },
    raf: 0,
    dragging: null,
    panning: null,
    pointers: new Map(),
    pinch: null,
    destroyed: false,
    colors: DEFAULT_COLORS,
  };

  // ---------- model ----------

  function setGraph(g) {
    const prev = new Map(state.nodes.map((n) => [n.id, n]));
    state.nodes = (g.nodes || []).map((n, i) => {
      const old = prev.get(n.id);
      // Phyllotaxis seed: deterministic, evenly spread, no overlap.
      const r = 10 * Math.sqrt(i + 0.5);
      const a = i * 2.399963229728653;
      return {
        ...n,
        x: old ? old.x : r * Math.cos(a),
        y: old ? old.y : r * Math.sin(a),
        vx: 0,
        vy: 0,
        fixed: old ? old.fixed : false,
        deg: 0,
      };
    });
    state.byId = new Map(state.nodes.map((n) => [n.id, n]));
    state.edges = (g.edges || [])
      .map((e) => ({ ...e, s: state.byId.get(e.source), t: state.byId.get(e.target) }))
      .filter((e) => e.s && e.t && e.s !== e.t);
    state.adj = new Map(state.nodes.map((n) => [n, new Set()]));
    for (const e of state.edges) {
      e.s.deg++;
      e.t.deg++;
      state.adj.get(e.s).add(e.t);
      state.adj.get(e.t).add(e.s);
    }
    for (const n of state.nodes) n.r = radius(n);
    if (state.selected) state.selected = state.byId.get(state.selected.id) || null;
    state.hover = null;
    state.alpha = 1;
    settle(Math.min(300, 60 + state.nodes.length));
    fit();
    kick();
  }

  function radius(n) {
    const base = { binary: 7, library: 6, ident: 6, embedded: 4, section: 3.5, function: 4.5, import: 4.5 }[n.kind] || 5;
    return base + Math.min(9, Math.sqrt(n.deg) * 1.2);
  }

  const visible = (n) => !state.hidden.has(n.kind);

  // ---------- simulation ----------

  function tick() {
    const nodes = state.nodes.filter(visible);
    if (!nodes.length) return;
    const alpha = state.alpha;

    // Repulsion via a Barnes–Hut quadtree.
    const tree = buildTree(nodes);
    for (const n of nodes) applyRepulsion(tree, n, alpha);

    // Springs.
    for (const e of state.edges) {
      if (!visible(e.s) || !visible(e.t)) continue;
      let dx = e.t.x - e.s.x;
      let dy = e.t.y - e.s.y;
      const d = Math.hypot(dx, dy) || 0.01;
      const want = SPRING[e.kind] || 90;
      // Hub-heavy nodes would otherwise be yanked around; damp by degree.
      const f = ((d - want) / d) * alpha * 0.08;
      dx *= f;
      dy *= f;
      const ws = e.t.deg / (e.s.deg + e.t.deg);
      e.s.vx += dx * ws;
      e.s.vy += dy * ws;
      e.t.vx -= dx * (1 - ws);
      e.t.vy -= dy * (1 - ws);
    }

    // Gravity toward the origin keeps disconnected parts on screen.
    for (const n of nodes) {
      n.vx -= n.x * 0.004 * alpha;
      n.vy -= n.y * 0.004 * alpha;
    }

    // Collision: keep glyphs from stacking at hubs. Pairwise, so only for
    // graphs small enough that O(n²) per tick stays cheap.
    if (nodes.length <= 800) {
      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const min = a.r + b.r + 6;
          const dx = b.x - a.x;
          const dy = b.y - a.y;
          const d2 = dx * dx + dy * dy;
          if (d2 >= min * min) continue;
          const d = Math.sqrt(d2) || 0.01;
          const push = ((min - d) / d) * 0.5;
          if (!a.fixed) {
            a.x -= dx * push;
            a.y -= dy * push;
          }
          if (!b.fixed) {
            b.x += dx * push;
            b.y += dy * push;
          }
        }
      }
    }

    for (const n of nodes) {
      if (n.fixed) {
        n.vx = n.vy = 0;
        continue;
      }
      n.vx *= 0.6;
      n.vy *= 0.6;
      n.x += n.vx;
      n.y += n.vy;
    }
    state.alpha *= 0.977;
  }

  function buildTree(nodes) {
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    for (const n of nodes) {
      if (n.x < x0) x0 = n.x;
      if (n.y < y0) y0 = n.y;
      if (n.x > x1) x1 = n.x;
      if (n.y > y1) y1 = n.y;
    }
    const size = Math.max(x1 - x0, y1 - y0, 1) + 1;
    const root = { x: x0, y: y0, size, mass: 0, cx: 0, cy: 0, node: null, kids: null };
    for (const n of nodes) insert(root, n, 0);
    return root;
  }

  function insert(cell, n, depth) {
    cell.cx = (cell.cx * cell.mass + n.x) / (cell.mass + 1);
    cell.cy = (cell.cy * cell.mass + n.y) / (cell.mass + 1);
    cell.mass++;
    if (!cell.kids) {
      if (!cell.node || depth > 24) {
        if (!cell.node) cell.node = n;
        return;
      }
      // Split: push the resident node down, then this one.
      const resident = cell.node;
      cell.node = null;
      cell.kids = [null, null, null, null];
      place(cell, resident, depth);
    }
    place(cell, n, depth);
  }

  function place(cell, n, depth) {
    const h = cell.size / 2;
    const i = (n.x >= cell.x + h ? 1 : 0) + (n.y >= cell.y + h ? 2 : 0);
    if (!cell.kids[i]) {
      cell.kids[i] = { x: cell.x + (i & 1 ? h : 0), y: cell.y + (i & 2 ? h : 0), size: h, mass: 0, cx: 0, cy: 0, node: null, kids: null };
    }
    insert(cell.kids[i], n, depth + 1);
  }

  function applyRepulsion(cell, n, alpha) {
    if (!cell || !cell.mass) return;
    const dx = cell.cx - n.x;
    const dy = cell.cy - n.y;
    const d2 = dx * dx + dy * dy || 0.01;
    if (cell.kids && (cell.size * cell.size) / d2 > 0.81) {
      for (const k of cell.kids) applyRepulsion(k, n, alpha);
      return;
    }
    if (cell.node === n) return;
    const f = (-900 * cell.mass * alpha) / Math.max(d2, 64);
    n.vx += dx * f;
    n.vy += dy * f;
  }

  function settle(ticks) {
    for (let i = 0; i < ticks && state.alpha > 0.005; i++) tick();
    draw();
  }

  // ---------- rendering ----------

  function readColors() {
    const cs = getComputedStyle(canvas);
    const get = (name, fallback) => cs.getPropertyValue(name).trim() || fallback;
    state.colors = {
      bright: get("--bright", DEFAULT_COLORS.bright),
      fg: get("--fg", DEFAULT_COLORS.fg),
      dim: get("--dim", DEFAULT_COLORS.dim),
      faint: get("--faint", DEFAULT_COLORS.faint),
      bg: get("--bg", DEFAULT_COLORS.bg),
    };
    // Each kind of node has its own hue where the page provides them.
    const c = state.colors;
    c.kinds = {
      binary: get("--accent", c.fg), library: get("--call", c.dim), ident: get("--jump", c.fg), embedded: get("--ret", c.fg),
      section: get("--str", c.fg), function: get("--call", c.fg), import: get("--kw", c.dim),
    };
    c.edges = { resolves: get("--second", c.fg), identifies: get("--jump", c.faint) };
  }

  function resize() {
    const dpr = Math.max(1, window.devicePixelRatio || 1);
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(1, Math.round(rect.width * dpr));
    const h = Math.max(1, Math.round(rect.height * dpr));
    if (canvas.width !== w || canvas.height !== h) {
      canvas.width = w;
      canvas.height = h;
    }
    draw();
  }

  // Device pixels per CSS pixel; computed once per frame (layout queries are
  // expensive and this would otherwise run per node).
  const dpr = () => canvas.width / Math.max(1, canvas.getBoundingClientRect().width);
  let frameR = 1;
  const toScreen = (n) => ({
    x: (n.x * state.view.k + state.view.x) * frameR,
    y: (n.y * state.view.k + state.view.y) * frameR,
  });

  function focusSet() {
    const f = state.selected || state.hover;
    if (!f) return null;
    const s = new Set(state.adj.get(f));
    s.add(f);
    return s;
  }

  function draw() {
    if (state.destroyed) return;
    readColors();
    const c = state.colors;
    const r = (frameR = dpr());
    ctx.setTransform(1, 0, 0, 1, 0, 0);
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    const focus = focusSet();
    const k = state.view.k;

    // Edges.
    for (const e of state.edges) {
      if (!visible(e.s) || !visible(e.t)) continue;
      const lit = focus && focus.has(e.s) && focus.has(e.t) && (e.s === (state.selected || state.hover) || e.t === (state.selected || state.hover));
      ctx.globalAlpha = focus && !lit ? 0.12 : 1;
      const a = toScreen(e.s);
      const b = toScreen(e.t);
      ctx.beginPath();
      ctx.strokeStyle = lit ? c.bright : e.kind === "resolves" ? c.edges?.resolves || c.fg : e.kind === "links" || e.kind === "calls" ? c.dim : c.faint;
      ctx.lineWidth = r * (e.kind === "resolves" ? 1 + Math.min(3, Math.log2(1 + (e.weight || 1)) * 0.5) : 1) * (lit ? 1.4 : 1);
      ctx.setLineDash(e.kind === "identifies" ? [5 * r, 4 * r] : e.kind === "contains" ? [1.5 * r, 3 * r] : []);
      ctx.moveTo(a.x, a.y);
      ctx.lineTo(b.x, b.y);
      ctx.stroke();
      if (e.kind === "links" || e.kind === "resolves" || e.kind === "calls") arrow(a, b, e.t.r * k * r, ctx.strokeStyle, r);
    }
    ctx.setLineDash([]);

    // Nodes.
    for (const n of state.nodes) {
      if (!visible(n)) continue;
      const p = toScreen(n);
      const sz = n.r * Math.max(0.6, Math.min(1.6, k)) * r;
      const isSel = n === state.selected;
      const lit = !focus || focus.has(n);
      ctx.globalAlpha = lit ? 1 : 0.18;
      const col = isSel || n === state.hover ? c.bright : c.kinds?.[n.kind] || (n.kind === "library" || n.kind === "import" ? c.dim : c.fg);
      glyph(n.kind, p.x, p.y, sz, col, c.bg, r);
      if (state.matches.has(n)) {
        ctx.strokeStyle = c.bright;
        ctx.lineWidth = 1.5 * r;
        ctx.strokeRect(p.x - sz - 4 * r, p.y - sz - 4 * r, (sz + 4 * r) * 2, (sz + 4 * r) * 2);
      }
    }

    // Labels in screen space, constant size. Greedy placement: candidates in
    // priority order claim their box; a label overlapping one already placed
    // is skipped, so hubs stay readable instead of piling text on text.
    ctx.globalAlpha = 1;
    ctx.font = `${11 * r}px ui-monospace, Menlo, Consolas, monospace`;
    ctx.textBaseline = "middle";
    const priority = (n) =>
      n === state.selected ? 4e6 : n === state.hover ? 3e6 : state.matches.has(n) ? 2e6 : focus && focus.has(n) ? 1e6 + n.deg : n.deg;
    // Space, not zoom, decides: everything important is a candidate (small
    // graphs: everything), and collision placement below keeps only what
    // fits. labelZoom is just a floor against text soup when zoomed far out.
    const small = state.nodes.filter(visible).length <= 60;
    const candidates = state.nodes
      .filter((n) => {
        if (!visible(n)) return false;
        const important =
          small || n.kind === "binary" || n.kind === "library" || n.kind === "ident" || n.kind === "import" || !!(n.attrs && n.attrs.exports);
        return n === state.selected || n === state.hover || state.matches.has(n) || (focus ? focus.has(n) : important && k >= opts.labelZoom);
      })
      .sort((a, b) => priority(b) - priority(a));
    const placed = [];
    for (const n of candidates) {
      const p = toScreen(n);
      const text = n.label.length > 40 ? `${n.label.slice(0, 39)}…` : n.label;
      const w = ctx.measureText(text).width;
      const gap = (n.r * Math.max(0.6, Math.min(1.6, k)) + 5) * r;
      const boxAt = (tx) => ({ x0: tx - 3 * r, y0: p.y - 8 * r, x1: tx + w + 3 * r, y1: p.y + 8 * r });
      const clear = (b) => !placed.some((o) => b.x0 < o.x1 && b.x1 > o.x0 && b.y0 < o.y1 && b.y1 > o.y0);
      const forced = n === state.selected || n === state.hover;
      // Right of the glyph first, then left; otherwise skip (hover reveals it).
      let x = p.x + gap;
      if (!forced && !clear(boxAt(x))) {
        x = p.x - gap - w;
        if (!clear(boxAt(x))) continue;
      }
      placed.push(boxAt(x));
      if (n === state.selected) {
        // Inverse video, like the rest of the UI.
        const w = ctx.measureText(text).width;
        ctx.fillStyle = c.fg;
        ctx.fillRect(x - 3 * r, p.y - 8 * r, w + 6 * r, 16 * r);
        ctx.fillStyle = c.bg;
      } else {
        ctx.fillStyle = focus && !focus.has(n) ? c.faint : n === state.hover ? c.bright : c.fg;
      }
      ctx.fillText(text, x, p.y);
    }
  }

  function arrow(a, b, gap, color, r) {
    const ang = Math.atan2(b.y - a.y, b.x - a.x);
    const tipX = b.x - Math.cos(ang) * (gap + 2 * r);
    const tipY = b.y - Math.sin(ang) * (gap + 2 * r);
    const s = 6 * r;
    ctx.beginPath();
    ctx.fillStyle = color;
    ctx.moveTo(tipX, tipY);
    ctx.lineTo(tipX - s * Math.cos(ang - 0.4), tipY - s * Math.sin(ang - 0.4));
    ctx.lineTo(tipX - s * Math.cos(ang + 0.4), tipY - s * Math.sin(ang + 0.4));
    ctx.closePath();
    ctx.fill();
  }

  // ■ binary (filled square) · □ library · ◇ ident · ● embedded · ○ section
  // Call graphs: ● function · □ import (code outside the module)
  function glyph(kind, x, y, s, col, bg, r) {
    ctx.lineWidth = 1.5 * r;
    ctx.strokeStyle = col;
    ctx.fillStyle = col;
    ctx.beginPath();
    if (kind === "binary") {
      ctx.fillRect(x - s, y - s, s * 2, s * 2);
      return;
    }
    if (kind === "library" || kind === "import") {
      ctx.fillStyle = bg;
      ctx.fillRect(x - s, y - s, s * 2, s * 2);
      ctx.strokeRect(x - s, y - s, s * 2, s * 2);
      return;
    }
    if (kind === "ident") {
      ctx.moveTo(x, y - s * 1.25);
      ctx.lineTo(x + s * 1.25, y);
      ctx.lineTo(x, y + s * 1.25);
      ctx.lineTo(x - s * 1.25, y);
      ctx.closePath();
      ctx.fillStyle = bg;
      ctx.fill();
      ctx.stroke();
      return;
    }
    ctx.arc(x, y, s, 0, Math.PI * 2);
    if (kind === "embedded" || kind === "function") ctx.fill();
    else {
      ctx.fillStyle = bg;
      ctx.fill();
      ctx.stroke();
    }
  }

  // ---------- animation ----------

  function loop() {
    state.raf = 0;
    if (state.destroyed) return;
    if (state.alpha > 0.005 || state.dragging) {
      tick();
      state.raf = requestAnimationFrame(loop);
    }
    draw();
  }

  function kick(alpha) {
    if (alpha) state.alpha = Math.max(state.alpha, alpha);
    if (!animate()) {
      settle(200); // jump straight to the settled layout
      return;
    }
    if (!state.raf) state.raf = requestAnimationFrame(loop);
  }

  // `options.animate()` lets the host page switch motion off; otherwise the
  // OS-level reduced-motion preference decides.
  const animate = () => (typeof opts.animate === "function" ? !!opts.animate() : !matchMedia("(prefers-reduced-motion: reduce)").matches);

  // ---------- view ----------

  function fit(padding = 40) {
    const nodes = state.nodes.filter(visible);
    const rect = canvas.getBoundingClientRect();
    if (!nodes.length || !rect.width) {
      draw();
      return;
    }
    let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
    for (const n of nodes) {
      x0 = Math.min(x0, n.x);
      y0 = Math.min(y0, n.y);
      x1 = Math.max(x1, n.x);
      y1 = Math.max(y1, n.y);
    }
    const w = Math.max(1, x1 - x0);
    const h = Math.max(1, y1 - y0);
    const k = Math.min(3, Math.max(0.08, Math.min((rect.width - padding * 2) / w, (rect.height - padding * 2) / h)));
    state.view = { k, x: rect.width / 2 - ((x0 + x1) / 2) * k, y: rect.height / 2 - ((y0 + y1) / 2) * k };
    draw();
  }

  function zoomAt(px, py, factor) {
    const v = state.view;
    const k = Math.min(6, Math.max(0.05, v.k * factor));
    v.x = px - ((px - v.x) * k) / v.k;
    v.y = py - ((py - v.y) * k) / v.k;
    v.k = k;
    draw();
  }

  function center(n) {
    const rect = canvas.getBoundingClientRect();
    state.view.x = rect.width / 2 - n.x * state.view.k;
    state.view.y = rect.height / 2 - n.y * state.view.k;
    draw();
  }

  // ---------- picking & input ----------

  function local(ev) {
    const rect = canvas.getBoundingClientRect();
    return { x: ev.clientX - rect.left, y: ev.clientY - rect.top };
  }

  function pick(px, py) {
    const v = state.view;
    let best = null;
    let bestD = Infinity;
    for (const n of state.nodes) {
      if (!visible(n)) continue;
      const sx = n.x * v.k + v.x;
      const sy = n.y * v.k + v.y;
      const d = Math.hypot(sx - px, sy - py);
      const hit = Math.max(8, n.r * Math.max(0.6, Math.min(1.6, v.k)) + 3);
      if (d < hit && d < bestD) {
        best = n;
        bestD = d;
      }
    }
    return best;
  }

  function select(n, notify = true) {
    state.selected = n || null;
    draw();
    if (notify && opts.onSelect) opts.onSelect(n ? publicNode(n) : null);
  }

  function publicNode(n) {
    const edges = state.edges
      .filter((e) => e.s === n || e.t === n)
      .map((e) => ({ source: e.source, target: e.target, kind: e.kind, weight: e.weight, label: e.label, other: e.s === n ? e.target : e.source, outgoing: e.s === n }));
    return { id: n.id, kind: n.kind, label: n.label, attrs: n.attrs || {}, degree: n.deg, edges };
  }

  const onPointerDown = (ev) => {
    canvas.setPointerCapture(ev.pointerId);
    const p = local(ev);
    state.pointers.set(ev.pointerId, p);
    if (state.pointers.size === 2) {
      const [a, b] = [...state.pointers.values()];
      state.pinch = { d: Math.hypot(a.x - b.x, a.y - b.y) };
      state.dragging = state.panning = null;
      return;
    }
    const n = pick(p.x, p.y);
    if (n) {
      state.dragging = { n, start: p, moved: false };
      n.fixed = true;
    } else {
      state.panning = { start: p, view: { ...state.view }, moved: false };
    }
  };

  const onPointerMove = (ev) => {
    const p = local(ev);
    if (state.pointers.has(ev.pointerId)) state.pointers.set(ev.pointerId, p);
    if (state.pinch && state.pointers.size === 2) {
      const [a, b] = [...state.pointers.values()];
      const d = Math.hypot(a.x - b.x, a.y - b.y);
      zoomAt((a.x + b.x) / 2, (a.y + b.y) / 2, d / state.pinch.d);
      state.pinch.d = d;
      return;
    }
    if (state.dragging) {
      const g = state.dragging;
      if (Math.hypot(p.x - g.start.x, p.y - g.start.y) > 3) g.moved = true;
      g.n.x = (p.x - state.view.x) / state.view.k;
      g.n.y = (p.y - state.view.y) / state.view.k;
      kick(0.12);
      draw();
      return;
    }
    if (state.panning) {
      const g = state.panning;
      if (Math.hypot(p.x - g.start.x, p.y - g.start.y) > 3) g.moved = true;
      state.view.x = g.view.x + (p.x - g.start.x);
      state.view.y = g.view.y + (p.y - g.start.y);
      draw();
      return;
    }
    const n = pick(p.x, p.y);
    if (n !== state.hover) {
      state.hover = n;
      canvas.style.cursor = n ? "pointer" : "grab";
      draw();
    }
  };

  const onPointerUp = (ev) => {
    state.pointers.delete(ev.pointerId);
    if (state.pointers.size < 2) state.pinch = null;
    if (state.dragging) {
      const g = state.dragging;
      state.dragging = null;
      if (!g.moved) {
        g.n.fixed = false; // a click doesn't pin
        select(g.n);
      }
    } else if (state.panning) {
      if (!state.panning.moved) select(null);
      state.panning = null;
    }
  };

  const onDblClick = (ev) => {
    const p = local(ev);
    const n = pick(p.x, p.y);
    if (n && opts.onOpen) opts.onOpen(publicNode(n));
  };

  const onWheel = (ev) => {
    ev.preventDefault();
    const p = local(ev);
    zoomAt(p.x, p.y, Math.exp(-ev.deltaY * 0.0015));
  };

  const onKey = (ev) => {
    const step = 60;
    const rect = canvas.getBoundingClientRect();
    const handled = {
      ArrowLeft: () => (state.view.x += step),
      ArrowRight: () => (state.view.x -= step),
      ArrowUp: () => (state.view.y += step),
      ArrowDown: () => (state.view.y -= step),
      "+": () => zoomAt(rect.width / 2, rect.height / 2, 1.25),
      "=": () => zoomAt(rect.width / 2, rect.height / 2, 1.25),
      "-": () => zoomAt(rect.width / 2, rect.height / 2, 0.8),
      0: () => fit(),
      Escape: () => select(null),
      Enter: () => state.selected && opts.onOpen && opts.onOpen(publicNode(state.selected)),
    }[ev.key];
    if (handled) {
      ev.preventDefault();
      handled();
      draw();
    }
  };

  canvas.addEventListener("pointerdown", onPointerDown);
  canvas.addEventListener("pointermove", onPointerMove);
  canvas.addEventListener("pointerup", onPointerUp);
  canvas.addEventListener("pointercancel", onPointerUp);
  canvas.addEventListener("pointerleave", () => {
    if (state.hover) {
      state.hover = null;
      draw();
    }
  });
  canvas.addEventListener("dblclick", onDblClick);
  canvas.addEventListener("wheel", onWheel, { passive: false });
  canvas.addEventListener("keydown", onKey);
  canvas.style.cursor = "grab";
  canvas.style.touchAction = "none";

  const ro = typeof ResizeObserver === "function" ? new ResizeObserver(() => resize()) : null;
  if (ro) ro.observe(canvas);
  resize();
  setGraph(graph);

  // ---------- public controller ----------

  return {
    setGraph,
    redraw: draw,
    resize,
    fit: () => fit(),
    settle,
    /** Select a node by id (and center on it); null clears. */
    select(id) {
      const n = id == null ? null : state.byId.get(id);
      select(n || null);
      if (n) center(n);
    },
    /** Highlight nodes whose label or id contains q; returns their ids. */
    search(q) {
      const needle = String(q || "").trim().toLowerCase();
      state.matches = new Set(needle ? state.nodes.filter((n) => visible(n) && (n.label.toLowerCase().includes(needle) || n.id.toLowerCase().includes(needle))) : []);
      draw();
      return [...state.matches].map((n) => n.id);
    },
    /** Hide node kinds (e.g. new Set(["section"])). */
    setHidden(kinds) {
      state.hidden = new Set(kinds);
      if (state.selected && !visible(state.selected)) select(null);
      kick(0.5);
      draw();
    },
    unpinAll() {
      for (const n of state.nodes) n.fixed = false;
      kick(0.6);
    },
    /** PNG of the current view, with the theme background filled in. */
    toPNG() {
      const out = document.createElement("canvas");
      out.width = canvas.width;
      out.height = canvas.height;
      const o = out.getContext("2d");
      o.fillStyle = state.colors.bg;
      o.fillRect(0, 0, out.width, out.height);
      o.drawImage(canvas, 0, 0);
      return new Promise((resolve) => out.toBlob(resolve, "image/png"));
    },
    /** For tests and tooling: current node positions and view. */
    snapshot() {
      return {
        view: { ...state.view },
        alpha: state.alpha,
        nodes: state.nodes.map((n) => ({ id: n.id, x: n.x, y: n.y, fixed: n.fixed })),
        selected: state.selected ? state.selected.id : null,
      };
    },
    destroy() {
      state.destroyed = true;
      if (state.raf) cancelAnimationFrame(state.raf);
      if (ro) ro.disconnect();
      canvas.removeEventListener("pointerdown", onPointerDown);
      canvas.removeEventListener("pointermove", onPointerMove);
      canvas.removeEventListener("pointerup", onPointerUp);
      canvas.removeEventListener("pointercancel", onPointerUp);
      canvas.removeEventListener("dblclick", onDblClick);
      canvas.removeEventListener("wheel", onWheel);
      canvas.removeEventListener("keydown", onKey);
    },
  };
}
