// Dockable windows, as in IDA and Ghidra. Every view is a panel: a tab in a
// group. Groups sit in rows and columns that can be resized. A tab can be
// dragged into another group, or to a side of one to split it, floated as a
// window of its own, closed and reopened, and its group maximized.
//
// A layout is plain JSON, so it can be saved and restored:
//   { root: NODE, floats: [{ id, x, y, w, h }] }
//   NODE = { s: "row" | "col", w: [weights], k: [NODE] }   a split
//        | { t: [panel ids], a: "active id" }              a group of tabs
import { icon } from "./liquid.js";

const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null)); return e; };
const clone = (x) => JSON.parse(JSON.stringify(x));

export class Dock {
  /**
   * `host` holds the layout. `onChange(layout)` is told after every change,
   * and `onShow(id)` when a panel comes into view.
   */
  constructor(host, { onChange = () => {}, onShow = () => {} } = {}) {
    this.host = host;
    this.panels = new Map();
    this.onChange = onChange;
    this.onShow = onShow;
    this.tree = { root: { t: [], a: null }, floats: [] };
    this.stash = el("div");
    this.stash.hidden = true;
    document.body.append(this.stash);
    this.zone = el("div", "dock-zone");
    this.zone.hidden = true;
    document.body.append(this.zone);
    host.classList.add("dock-host");
    addEventListener("keydown", (e) => { if (e.key === "Escape" && this.host.querySelector(".dock-group.max") && !document.querySelector(".rx-pop:popover-open:not(.rx-peek), .rx-radial, dialog[open]")) { this.unmax(); e.stopPropagation(); } }, true);
  }

  /** Make a view available as a panel. `home` names a panel to open beside. */
  add(id, { title, pic, el: body, home = null }) {
    body.classList.add("dock-panel");
    this.panels.set(id, { id, title, pic, el: body, home });
    this.stash.append(body);
  }

  /**
   * Give a panel a header of its own: `tools`, buttons at the end of its tabs
   * while it is in front, and `menu`, lines at the top of its ▾ menu. Tools
   * are { icon, name, keys, act, on, off }, or null for a gap; `on` and `off`
   * are asked again by `retool`. Both may be functions that give the list.
   */
  dress(id, { tools = null, menu = null } = {}) { const p = this.panels.get(id); if (p) Object.assign(p, { tools, menu }); }

  /** The buttons of the panel in front. */
  tools(id) {
    const box = el("span", "dock-tools"), list = this.panels.get(id)?.tools;
    box.dataset.of = id || "";
    box.setAttribute("role", "toolbar");
    for (const t of (typeof list === "function" ? list() : list) || []) {
      if (!t) { box.append(el("i", "dock-gap")); continue; }
      const b = el("button", "dock-tool", icon(t.icon));
      b.type = "button";
      b.title = t.keys ? `${t.name} (${t.keys})` : t.name;
      b.setAttribute("aria-label", t.name);
      b.tool = t;
      b.addEventListener("click", () => { t.act(b); this.retool(id); });
      box.append(b);
    }
    this.state(box);
    return box;
  }
  state(box) {
    for (const b of box.querySelectorAll(".dock-tool")) {
      b.disabled = !!b.tool.off?.();
      if (b.tool.on) b.setAttribute("aria-pressed", String(!!b.tool.on()));
    }
  }
  /** Ask a panel's buttons again whether they are on or off; all, without `id`. */
  retool(id) { for (const box of this.host.querySelectorAll(".dock-tools")) if (!id || box.dataset.of === id) this.state(box); }

  // ---- the tree ----

  *groups(node = this.tree.root) {
    if (node.t) yield node;
    else for (const k of node.k) yield* this.groups(k);
  }
  where(id) { for (const g of this.groups()) if (g.t.includes(id)) return g; return null; }
  isOpen(id) { return !!this.where(id) || this.tree.floats.some((f) => f.id === id); }
  visible(id) { const g = this.where(id); return g ? g.a === id : this.tree.floats.some((f) => f.id === id); }
  layout() { return clone(this.tree); }

  load(layout) {
    const known = (id) => this.panels.has(id);
    const tidy = (n) => {
      if (n.t) { n.t = [...new Set(n.t.filter(known))]; if (!n.t.includes(n.a)) n.a = n.t[0] || null; return n; }
      n.k = n.k.map(tidy);
      return n;
    };
    this.tree = { root: tidy(clone(layout.root)), floats: (layout.floats || []).filter((f) => known(f.id)) };
    this.prune();
    this.render();
  }

  /** Bring a panel forward, opening it where it last belonged if closed. */
  show(id) {
    if (!this.panels.has(id)) return;
    const f = this.tree.floats.find((x) => x.id === id);
    if (f) return this.render();
    let g = this.where(id);
    if (!g) {
      const home = this.panels.get(id).home;
      g = (home && this.where(home)) || [...this.groups()].sort((a, b) => b.t.length - a.t.length)[0];
      if (!g) { this.tree.root = { t: [id], a: id }; g = this.tree.root; } else g.t.push(id);
    }
    g.a = id;
    this.changed();
  }

  close(id) {
    this._remove(id);
    this.changed();
  }

  /** Take a panel out of the layout, without drawing. */
  _remove(id) {
    const g = this.where(id);
    if (g) { g.t = g.t.filter((x) => x !== id); if (g.a === id) g.a = g.t[0] || null; }
    this.tree.floats = this.tree.floats.filter((f) => f.id !== id);
  }

  toggle(id) { if (this.isOpen(id)) this.close(id); else this.show(id); }

  float(id, at = null) {
    if (!this.panels.has(id)) return;
    this._remove(id);
    const r = this.host.getBoundingClientRect();
    this.tree.floats.push({ id, x: at?.x ?? Math.round(r.width * 0.3), y: at?.y ?? 60, w: 420, h: 320 });
    this.changed();
  }

  /** Put `id` into group `g`: as a tab ("center"), or beside it. */
  place(id, g, side = "center") {
    this._remove(id);
    if (!g || side === "center") {
      (g || [...this.groups()][0]).t.push(id);
      (g || [...this.groups()][0]).a = id;
      return this.changed();
    }
    const fresh = { t: [id], a: id };
    const s = side === "left" || side === "right" ? "row" : "col", before = side === "left" || side === "top";
    const parent = this.parentOf(g);
    if (parent && parent.s === s) {
      const i = parent.k.indexOf(g), half = parent.w[i] / 2;
      parent.w[i] = half;
      parent.k.splice(before ? i : i + 1, 0, fresh);
      parent.w.splice(before ? i : i + 1, 0, half);
    } else {
      const split = { s, w: [0.5, 0.5], k: before ? [fresh, g] : [g, fresh] };
      if (parent) parent.k[parent.k.indexOf(g)] = split; else this.tree.root = split;
    }
    this.changed();
  }

  /** Beside the whole layout, at an edge of the host, with a share of it. */
  edge(id, side, share = 0.25) {
    this._remove(id);
    this.prune();
    const s = side === "left" || side === "right" ? "row" : "col", before = side === "left" || side === "top", fresh = { t: [id], a: id };
    const r = this.tree.root;
    if (r.s === s) { r.k.splice(before ? 0 : r.k.length, 0, fresh); r.w.splice(before ? 0 : r.w.length, 0, (share / (1 - share)) * r.w.reduce((a, b) => a + b, 0)); }
    else this.tree.root = { s, w: before ? [share, 1 - share] : [1 - share, share], k: before ? [fresh, r] : [r, fresh] };
    this.changed();
  }

  parentOf(node, at = this.tree.root) {
    if (at.t) return null;
    if (at.k.includes(node)) return at;
    for (const k of at.k) { const p = this.parentOf(node, k); if (p) return p; }
    return null;
  }

  /** Drop empty groups, and splits of one. */
  prune() {
    const walk = (n) => {
      if (n.t) return n.t.length ? n : null;
      const kept = [];
      n.k.forEach((k, i) => { const x = walk(k); if (x) kept.push([x, n.w[i] ?? 1]); });
      if (!kept.length) return null;
      if (kept.length === 1) return kept[0][0];
      const sum = kept.reduce((s, [, w]) => s + w, 0) || 1;
      return { s: n.s, k: kept.map(([x]) => x), w: kept.map(([, w]) => w / sum) };
    };
    this.tree.root = walk(this.tree.root) || { t: [], a: null };
  }

  changed() {
    this.prune();
    this.render();
    this.onChange(this.layout());
  }

  // ---- drawing ----

  render() {
    const was = this.host.querySelector(".dock-group.max")?.node?.a;
    for (const p of this.panels.values()) this.stash.append(p.el);
    this.host.replaceChildren(this.build(this.tree.root));
    for (const f of this.tree.floats) this.host.append(this.floating(f));
    // A maximized panel stays so; if this layout lacks it, nothing is.
    if (was) { const g = [...this.host.querySelectorAll(".dock-group")].find((x) => x.node.t.includes(was)); g?.classList.add("max"); if (!g) this.host.classList.remove("has-max"); }
    // With more tabs than fit, the one in front stays in sight.
    for (const t of this.host.querySelectorAll('.dock-tabs > [aria-selected="true"]')) { const bar = t.parentElement, end = t.offsetLeft - bar.offsetLeft + t.offsetWidth + 60; if (end > bar.clientWidth) bar.scrollLeft = end - bar.clientWidth; }
    for (const g of this.groups()) if (g.a) this.onShow(g.a);
    for (const f of this.tree.floats) this.onShow(f.id);
  }

  build(node) {
    if (node.t) return this.group(node);
    const box = el("div", `dock-split dock-${node.s}`);
    node.k.forEach((k, i) => {
      if (i) box.append(this.gutter(node, i, box));
      const c = this.build(k);
      c.style.flex = `${node.w[i] * 100} 1 0`;
      box.append(c);
    });
    return box;
  }

  group(node) {
    const g = el("div", "dock-group"), bar = el("div", "dock-tabs"), body = el("div", "dock-body");
    g.node = node;
    bar.setAttribute("role", "tablist");
    for (const id of node.t) {
      const p = this.panels.get(id), x = el("span", "dock-x", "×");
      const tab = el("button", "dock-tab", p.pic ? icon(p.pic) : null, el("span", "", p.title), x);
      tab.type = "button";
      tab.dataset.panel = id;
      tab.setAttribute("role", "tab");
      tab.setAttribute("aria-selected", String(id === node.a));
      tab.title = `${p.title}: drag to move, double-click to maximize`;
      x.title = "Close";
      x.addEventListener("click", (e) => { e.stopPropagation(); this.close(id); });
      tab.addEventListener("click", () => { if (node.a !== id) { node.a = id; this.changed(); } });
      tab.addEventListener("dblclick", () => (g.classList.contains("max") ? this.unmax() : this.max(g)));
      tab.addEventListener("pointerdown", (e) => this.drag(e, id, tab));
      bar.append(tab);
    }
    const more = el("button", "dock-more", icon("more"));
    more.type = "button";
    more.title = "Float, maximize or close";
    more.addEventListener("click", () => this.groupMenu(g, more));
    bar.append(el("span", "dock-fill"), this.tools(node.a), more);
    if (node.a) body.append(this.panels.get(node.a).el);
    g.append(bar, body);
    return g;
  }

  groupMenu(g, at) {
    const id = g.node.a;
    if (!id || !this.menu) return;
    const r = at.getBoundingClientRect(), bar = at.parentElement;
    // Tabs that don't fit can be picked here too.
    const more = bar.scrollWidth > bar.clientWidth + 2 ? [...g.node.t.map((t) => ({ icon: t === id ? "check" : this.panels.get(t).pic, name: this.panels.get(t).title, act: () => this.show(t) })), null] : [];
    const own = this.panels.get(id).menu, mine = (typeof own === "function" ? own() : own) || [];
    this.menu({ x: r.left, y: r.bottom }, [
      ...more,
      ...(mine.length ? [...mine, null] : []),
      { icon: "window", name: g.classList.contains("max") ? "Restore" : "Maximize", act: () => (g.classList.contains("max") ? this.unmax() : this.max(g)) },
      { icon: "external", name: `Float ${this.panels.get(id).title}`, act: () => this.float(id) },
      { icon: "close", name: `Close ${this.panels.get(id).title}`, act: () => this.close(id) },
    ], "Panel");
  }

  max(g) { this.unmax(); g.classList.add("max"); this.host.classList.add("has-max"); }
  unmax() { for (const x of this.host.querySelectorAll(".dock-group.max")) x.classList.remove("max"); this.host.classList.remove("has-max"); }

  gutter(node, i, box) {
    const gut = el("div", `dock-gutter dock-${node.s}`);
    gut.setAttribute("role", "separator");
    gut.addEventListener("pointerdown", (e) => {
      e.preventDefault();
      gut.setPointerCapture(e.pointerId);
      const kids = [...box.children].filter((c) => !c.classList.contains("dock-gutter"));
      const r = box.getBoundingClientRect(), along = node.s === "row" ? r.width : r.height;
      const start = node.s === "row" ? e.clientX : e.clientY, a = node.w[i - 1], b = node.w[i];
      const total = node.w.reduce((s, w) => s + w, 0);
      const move = (m) => {
        const d = ((node.s === "row" ? m.clientX : m.clientY) - start) / along * total;
        const min = total * 0.05, na = Math.max(min, Math.min(a + b - min, a + d));
        node.w[i - 1] = na;
        node.w[i] = a + b - na;
        kids[i - 1].style.flex = `${node.w[i - 1] * 100} 1 0`;
        kids[i].style.flex = `${node.w[i] * 100} 1 0`;
      };
      gut.addEventListener("pointermove", move);
      gut.addEventListener("pointerup", () => { gut.removeEventListener("pointermove", move); this.onChange(this.layout()); }, { once: true });
    });
    return gut;
  }

  floating(f) {
    const p = this.panels.get(f.id), w = el("div", "dock-float");
    const head = el("div", "dock-tabs", el("button", "dock-tab", p.pic ? icon(p.pic) : null, el("span", "", p.title)));
    const back = el("button", "dock-more", icon("window")), x = el("button", "dock-more", icon("close"));
    back.title = "Put it back";
    x.title = "Close";
    back.addEventListener("click", () => { this._remove(f.id); this.show(f.id); });
    x.addEventListener("click", () => this.close(f.id));
    head.append(el("span", "dock-fill"), this.tools(f.id), back, x);
    Object.assign(w.style, { left: f.x + "px", top: f.y + "px", width: f.w + "px", height: f.h + "px" });
    const body = el("div", "dock-body", p.el);
    w.append(head, body);
    head.firstChild.addEventListener("pointerdown", (e) => this.drag(e, f.id, head.firstChild, f, w));
    new ResizeObserver(() => { const r = w.getBoundingClientRect(); if (r.width) { f.w = Math.round(r.width); f.h = Math.round(r.height); } }).observe(w);
    w.addEventListener("pointerup", () => this.onChange(this.layout()));
    return w;
  }

  // ---- dragging a tab ----

  drag(e, id, tab, float = null, win = null) {
    if (e.button !== 0 || e.target.closest(".dock-x")) return;
    const x0 = e.clientX, y0 = e.clientY;
    let ghost = null, target = null;
    const host = this.host.getBoundingClientRect();
    const move = (m) => {
      if (!ghost && Math.hypot(m.clientX - x0, m.clientY - y0) < 6) return;
      if (!ghost) {
        ghost = el("div", "dock-ghost", this.panels.get(id).title);
        document.body.append(ghost);
        tab.setPointerCapture?.(m.pointerId);
      }
      ghost.style.transform = `translate(${m.clientX + 12}px, ${m.clientY + 10}px)`;
      // A floating window moves with the pointer until dropped on a zone.
      if (float && win) { win.style.left = float.x + (m.clientX - x0) + "px"; win.style.top = float.y + (m.clientY - y0) + "px"; }
      target = this.targetAt(m.clientX, m.clientY, host, win);
      this.showZone(target);
    };
    const up = (u) => {
      removeEventListener("pointermove", move, true);
      removeEventListener("pointerup", up, true);
      ghost?.remove();
      this.zone.hidden = true;
      if (!ghost) return;
      if (target?.edge) this.edge(id, target.edge);
      else if (target?.group) this.place(id, target.group.node, target.side);
      else if (float) { float.x += u.clientX - x0; float.y += u.clientY - y0; this.changed(); }
      else this.float(id, { x: u.clientX - host.left - 40, y: u.clientY - host.top - 12 });
    };
    addEventListener("pointermove", move, true);
    addEventListener("pointerup", up, true);
  }

  /** What dropping at a point would do. */
  targetAt(x, y, host, skip) {
    const near = 26;
    if (x >= host.left && x <= host.right && y >= host.top && y <= host.bottom) {
      if (x - host.left < near) return { edge: "left" };
      if (host.right - x < near) return { edge: "right" };
      if (host.bottom - y < near) return { edge: "bottom" };
    }
    if (skip) skip.style.pointerEvents = "none";
    const under = document.elementFromPoint(x, y);
    if (skip) skip.style.pointerEvents = "";
    const g = under?.closest(".dock-group");
    if (!g || !this.host.contains(g)) return null;
    const r = g.getBoundingClientRect(), fx = (x - r.left) / r.width, fy = (y - r.top) / r.height;
    if (under.closest(".dock-tabs")) return { group: g, side: "center" };
    const side = fx < 0.25 ? "left" : fx > 0.75 ? "right" : fy < 0.25 ? "top" : fy > 0.75 ? "bottom" : "center";
    return { group: g, side };
  }

  showZone(t) {
    const z = this.zone;
    if (!t) { z.hidden = true; return; }
    const r = t.edge ? this.host.getBoundingClientRect() : t.group.getBoundingClientRect();
    const side = t.edge || t.side;
    let { left, top, width, height } = r;
    if (side === "left") width /= t.edge ? 4 : 2;
    if (side === "right") { left += width - width / (t.edge ? 4 : 2); width /= t.edge ? 4 : 2; }
    if (side === "top") height /= 2;
    if (side === "bottom") { top += height - height / (t.edge ? 4 : 2); height /= t.edge ? 4 : 2; }
    Object.assign(z.style, { left: left + "px", top: top + "px", width: width + "px", height: height + "px" });
    z.hidden = false;
  }
}
