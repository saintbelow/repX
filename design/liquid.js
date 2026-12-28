// How repX moves. Popups pour out of what opened them, highlights stretch and
// flow to where they are going, and everything lands on a spring that each
// theme tunes to its own material (see "motion" in design/tokens.json).
//
// Motion never delays work: the page changes first, then the change is shown
// moving. With reduced motion everything simply appears.
import { BADGES, ICONS, PIXELS } from "./icons.js";
import { play } from "./sound.js";

const root = document.documentElement;
const reduce = matchMedia("(prefers-reduced-motion: reduce)");
const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null)); return e; };

/** Hold still? The system decides unless repX's own switch was used. */
export const calm = () => root.dataset.motion === "off" || (reduce.matches && root.dataset.motion !== "on");

const NS = "http://www.w3.org/2000/svg";

/** Icon sets: the same icons drawn seven ways. Each is [id, label, about]. */
export const ICON_SETS = [
  ["colour", "Colour", "Each in the colour of what it is about: code, text, numbers, types, links."],
  ["outline", "Outline", "Rounded strokes over a faint tinted shape: repX's own."],
  ["solid", "Solid", "Filled shapes, with the inner strokes cut out of them."],
  ["duotone", "Duotone", "Two colours: a strong tinted shape under lighter strokes."],
  ["tiles", "Tiles", "Each icon on a small rounded tile of its colour."],
  ["pixel", "Pixel", "Redrawn on a 16-pixel grid, square and crisp."],
  ["hairline", "Hairline", "Fine single strokes and nothing filled."],
];
let iconSet = "colour", cuts = 0;
export const currentIcons = () => iconSet;
/** Use another icon set, and redraw every icon already on the page in it. */
export function setIcons(id) {
  iconSet = ICON_SETS.some((x) => x[0] === id) ? id : "colour";
  root.dataset.icons = iconSet;
  for (const old of document.querySelectorAll("svg.ic[data-ic]:not([data-set])")) {
    const now = icon(old.dataset.ic);
    now.setAttribute("class", `${old.getAttribute("class").replace(/\bset-\w+/g, "").replace(/\s+/g, " ").trim()} set-${iconSet}`);
    old.replaceWith(now);
  }
}
/** An icon in a given set, whatever set the page uses: for previews. */
export function iconIn(set, name, cls = "") {
  const was = iconSet;
  iconSet = set;
  try { const s = icon(name, cls); s.dataset.set = set; return s; } finally { iconSet = was; }
}

const node = (tag, attrs) => { const e = document.createElementNS(NS, tag); for (const k in attrs) if (attrs[k] !== "") e.setAttribute(k, attrs[k]); return e; };
const path = (d, cls = "", more = {}) => node("path", { d, class: cls, ...more });
/** A mask over the icon's whole box (and the bit strokes reach past it). */
function mask(into, ...kids) {
  const id = `ic-${(++cuts).toString(36)}`, m = node("mask", { id, maskUnits: "userSpaceOnUse", x: -4, y: -4, width: 32, height: 32 });
  m.append(node("rect", { x: -4, y: -4, width: 32, height: 32, fill: "white" }), ...kids);
  into.append(m);
  return `url(#${id})`;
}

/** One glyph, [strokes, tinted shape, role], drawn into `g` in the current set. */
function glyph(g, defs, [line, fill, hue = ""], name) {
  if (iconSet === "pixel") {
    const [on, tint] = PIXELS[name] || PIXELS.info;
    if (tint) g.append(path(tint, "t"));
    g.append(path(on, "on"));
    return;
  }
  if (iconSet === "solid" && fill) {
    // The shape, solid, with every stroke cut out of it; then the strokes
    // only where they leave the shape or run along its edge.
    const cut = mask(defs, path(line, "knock"));
    const keep = mask(defs, path(fill, "", { fill: "black" }), path(fill, "edge"));
    g.append(path(fill, "solid", { mask: cut }), path(line, "", { mask: keep }));
    return;
  }
  if (iconSet === "colour") {
    const c = node("g", { "data-hue": hue || "text" });
    g.append(c);
    g = c;
  }
  if (iconSet === "tiles") {
    const t = node("g", { class: "tiled", transform: "translate(12 12) scale(.72) translate(-12 -12)" });
    g.append(node("rect", { x: 0.5, y: 0.5, width: 23, height: 23, rx: 6.5, class: "tile" }), t);
    g = t;
  }
  if (fill) g.append(path(fill, "t"));
  g.append(path(line, iconSet === "solid" ? "heavy" : ""));
}

/** An icon by name, in the chosen icon set. "function.plus" draws a badge in
    the corner: a smaller icon on a disc that cuts it out of the one beneath. */
export function icon(name, cls = "") {
  const [base, badge] = name.split(".");
  const known = ICONS[base] ? base : "info", pixel = iconSet === "pixel", side = pixel ? 16 : 24;
  const s = node("svg", { viewBox: `0 0 ${side} ${side}`, class: `ic ${cls} set-${iconSet}`.replace(/\s+/g, " "), "aria-hidden": "true" });
  s.dataset.ic = name;
  const defs = node("defs", {}), mark = badge && ICONS[BADGES[badge]] && BADGES[badge];
  s.append(defs);
  if (!mark) { glyph(s, defs, ICONS[known], known); return s; }
  // Cut a round hole where the badge sits, then draw the badge in it.
  const k = side / 24, under = node("g", { mask: mask(defs, node("circle", { cx: 18 * k, cy: 18 * k, r: 7.5 * k, fill: "black" })) });
  const said = { plus: "str", check: "str", x: "ret", minus: "ret", edit: "jump", clock: "jump", bolt: "jump" }[badge];
  const over = node("g", { class: "badge", transform: `translate(${12.2 * k} ${12.2 * k}) scale(.48)` });
  glyph(under, defs, ICONS[known], known);
  glyph(over, defs, [...ICONS[mark].slice(0, 2), said], mark);
  s.append(under, over);
  return s;
}

// ---- springs ----

function curve(name) {
  const c = getComputedStyle(root);
  return { easing: c.getPropertyValue(`--${name}`).trim() || "ease-out", duration: parseFloat(c.getPropertyValue(`--${name}-ms`)) || 400 };
}

/** Animate on a theme spring: "spring" for things that arrive, "quick" for things that follow. */
export function move(e, frames, { spring = "spring", ...more } = {}) {
  if (calm() || !e.animate) return null;
  try { return e.animate(frames, { ...curve(spring), fill: "backwards", ...more }); } catch { return e.animate(frames, { duration: 240, easing: "ease-out", fill: "backwards" }); }
}

export const enter = (e, { x = 0, y = 14, delay = 0, scale = 0.985 } = {}) =>
  move(e, [{ opacity: 0, transform: `translate(${x}px, ${y}px) scale(${scale})`, filter: "blur(6px)" }, { opacity: 1, transform: "none", filter: "blur(0)" }], { delay });

export const stagger = (list, gap = 28, how = {}) => [...list].slice(0, 24).forEach((e, i) => enter(e, { ...how, delay: (how.delay || 0) + i * gap }));

/** Change the layout, then let `e` travel from where it was. */
export function flip(e, change) {
  const a = e.getBoundingClientRect();
  change();
  const b = e.getBoundingClientRect();
  if (!a.width || !b.width) return enter(e);
  return move(e, [{ transformOrigin: "0 0", transform: `translate(${a.left - b.left}px, ${a.top - b.top}px) scale(${a.width / b.width}, ${a.height / b.height})` }, { transformOrigin: "0 0", transform: "none" }]);
}

// ---- liquid popups ----

/** Blur, then sharpen the edge: separate shapes that come close join up. */
function goo() {
  if (document.getElementById("rx-goo")) return;
  const s = document.createElementNS(NS, "svg");
  s.setAttribute("aria-hidden", "true"); s.setAttribute("width", "0"); s.setAttribute("height", "0");
  s.style.position = "absolute";
  const f = document.createElementNS(NS, "filter"), b = document.createElementNS(NS, "feGaussianBlur"), m = document.createElementNS(NS, "feColorMatrix");
  f.id = "rx-goo";
  for (const [k, v] of Object.entries({ x: "-40%", y: "-40%", width: "180%", height: "180%", "color-interpolation-filters": "sRGB" })) f.setAttribute(k, v);
  b.setAttribute("stdDeviation", "8"); m.setAttribute("values", "1 0 0 0 0  0 1 0 0 0  0 0 1 0 0  0 0 0 26 -11");
  f.append(b, m); s.append(f); document.body.append(s);
}

/** Give a dialog or popover the parts that `pour` animates. */
export function liquid(pop) {
  if (pop.querySelector(":scope > .rx-sheet")) return pop;
  const sheet = el("div", "rx-sheet", ...pop.childNodes), under = el("div", "rx-goo", el("i"), el("i"));
  under.setAttribute("aria-hidden", "true");
  pop.classList.add("rx-pop");
  pop.append(under, sheet);
  pop.addEventListener(pop.tagName === "DIALOG" ? "close" : "beforetoggle", (e) => { if (pop.tagName === "DIALOG" || e.newState === "closed") drain(pop); });
  return pop;
}

const px = (r, round) => ({ left: `${r.left}px`, top: `${r.top}px`, width: `${r.width}px`, height: `${r.height}px`, borderRadius: `${round}px` });
const cut = (r, w, h, round) => `inset(${r.top}px ${w - r.left - r.width}px ${h - r.top - r.height}px ${r.left}px round ${round}px)`;

function parts(pop) {
  const sheet = pop.querySelector(":scope > .rx-sheet"), under = pop.querySelector(":scope > .rx-goo"), box = sheet.getBoundingClientRect();
  const o = pop.pouredFrom || { left: box.left + box.width / 2 - 20, top: box.top - 10, width: 40, height: 10 };
  const from = { left: o.left - box.left, top: o.top - box.top, width: Math.max(8, o.width), height: Math.max(8, o.height) };
  return { sheet, under, box, from, round: Math.min(18, Math.min(from.width, from.height) / 2), full: { left: 0, top: 0, width: box.width, height: box.height }, corner: parseFloat(getComputedStyle(sheet).borderRadius) || 0 };
}

/** Open `pop` out of `rect`, the place on screen that it belongs to. */
export function pour(pop, rect) {
  pop.pouredFrom = rect || null;
  if (calm()) return;
  goo();
  const { sheet, under, box, from, round, full, corner } = parts(pop), [seed, body] = under.children;
  if (!box.width) return;
  pop.classList.add("pouring");
  Object.assign(seed.style, px(from, round));
  Object.assign(body.style, px(full, corner));
  // The drop stays with its source a moment, so a neck forms and lets go.
  move(seed, [{ transform: "none", opacity: 1 }, { transform: "none", opacity: 1, offset: 0.45 }, { transform: "translateY(9px) scale(.1)", opacity: 1 }], { duration: 260, easing: "ease-in", fill: "both" });
  const grow = move(body, [px(from, round), px(full, corner)]);
  move(sheet, [{ clipPath: cut(from, box.width, box.height, round) }, { clipPath: cut(full, box.width, box.height, corner) }]);
  stagger(sheet.querySelectorAll("li, fieldset, .rx-rise"), 22, { y: 9, delay: 70 });
  const done = () => { if (pop.pour === grow) pop.classList.remove("pouring"); };
  pop.pour = grow;
  grow?.finished.then(done, done);
}

function drain(pop) {
  if (calm()) return;
  const { sheet, under, box, from, round, full, corner } = parts(pop), body = under.children[1];
  if (!box.width) return;
  pop.classList.add("pouring");
  pop.pour = null;
  const how = { duration: 230, easing: "cubic-bezier(.5,0,.75,.4)", fill: "both" };
  const a = move(body, [px(full, corner), { ...px(from, round), opacity: 0.4 }], how), b = move(sheet, [{ clipPath: cut(full, box.width, box.height, corner), opacity: 1 }, { opacity: 0, offset: 0.7 }, { clipPath: cut(from, box.width, box.height, round), opacity: 0 }], how);
  a?.finished.then(() => { a.cancel(); b?.cancel(); if (!pop.matches(":popover-open, [open]")) pop.classList.remove("pouring"); }, () => {});
}

/** Put a popover beside `rect`, on the side with room. */
function place(pop, rect, side = "below") {
  const w = pop.offsetWidth, h = pop.offsetHeight, gap = 9, edge = 10;
  let x = side === "right" ? rect.left + rect.width + gap : rect.left, y = side === "right" ? rect.top - 6 : rect.top + rect.height + gap;
  if (y + h > innerHeight - edge) y = side === "right" ? innerHeight - edge - h : rect.top - gap - h;
  if (x + w > innerWidth - edge) x = side === "right" && rect.left - gap - w > edge ? rect.left - gap - w : innerWidth - edge - w;
  pop.style.left = `${Math.max(edge, x)}px`; pop.style.top = `${Math.max(edge, y)}px`;
}

function floating(cls, kind = "auto") {
  const p = el("div", cls);
  p.setAttribute("popover", kind);
  liquid(p);
  document.body.append(p);
  return p;
}
const fill = (pop, ...kids) => pop.querySelector(":scope > .rx-sheet").replaceChildren(...kids);

/** Show `content` in a popover under `button` each time it is pressed. */
export function attachPopup(button, content, { cls = "", align = "right" } = {}) {
  const pop = floating(cls);
  fill(pop, content);
  button.setAttribute("aria-expanded", "false");
  let shut = 0;
  pop.addEventListener("toggle", (e) => { button.setAttribute("aria-expanded", String(e.newState === "open")); if (e.newState === "closed") shut = performance.now(); });
  button.addEventListener("click", () => {
    if (performance.now() - shut < 250) return; // that press already closed it
    const r = button.getBoundingClientRect();
    pop.showPopover();
    play("popup");
    place(pop, align === "right" ? { left: r.right - pop.offsetWidth, top: r.top, width: r.width, height: r.height } : r);
    pour(pop, r);
  });
  return pop;
}

export function openDialog(d, from) {
  liquid(d);
  d.showModal();
  play("popup");
  pour(d, from?.getBoundingClientRect ? from.getBoundingClientRect() : from);
}

/**
 * A menu at a point. An item is null for a line, or
 * { icon, name, keys, act, off, on, sub }: `off` greys it out, `on` (true or
 * false) makes it one that is ticked, and `sub` opens more items beside it.
 * Each may be a function, asked as the menu opens; `sub` when it is reached.
 */
let menuPop = null;
export function menu(at, items, label = "Actions") {
  menuPop ||= floating("rx-menu");
  for (const f of menuPop.querySelectorAll(":scope > .rx-fly")) f.remove();
  const back = document.activeElement;
  const shut = () => { menuPop.hidePopover(); back?.focus?.({ preventScroll: true }); };
  const list = menuList(items, label, 0, (i) => { shut(); i.act?.(); }, shut);
  fill(menuPop, list);
  if (!menuPop.matches(":popover-open")) { menuPop.showPopover(); play("menu"); }
  const rect = at.width === undefined ? { left: at.x - 6, top: at.y - 6, width: 12, height: 12 } : at;
  place(menuPop, rect);
  pour(menuPop, rect);
  list.querySelector("button:enabled")?.focus({ preventScroll: true });
}
const told = (x) => (typeof x === "function" ? x() : x);
/** One list of a menu. `depth` counts from the menu itself, at 0. */
function menuList(items, label, depth, chosen, shut) {
  const list = el("ul");
  let due = 0;
  list.setAttribute("role", "menu"); list.setAttribute("aria-label", label);
  const kept = items.filter((x, k, all) => x || (k && k < all.length - 1 && all[k - 1]));
  if (kept.some((i) => i?.on !== undefined)) list.classList.add("ticks");
  const shutFrom = (n) => { for (const f of menuPop.querySelectorAll(":scope > .rx-fly")) if (Number(f.dataset.depth) >= n) f.remove(); for (const b of list.querySelectorAll('[aria-expanded="true"]')) b.setAttribute("aria-expanded", "false"); };
  /** Open an item's own items beside it. */
  const fly = (b, i, focus) => {
    clearTimeout(due);
    if (b.getAttribute("aria-expanded") !== "true") {
      shutFrom(depth + 1);
      b.setAttribute("aria-expanded", "true");
      const f = el("div", "rx-fly", menuList(told(i.sub) || [], i.name, depth + 1, chosen, shut)), r = b.getBoundingClientRect();
      f.dataset.depth = depth + 1;
      f.back = b;
      menuPop.append(f);
      const w = f.offsetWidth, h = f.offsetHeight, right = r.right + 3 + w <= innerWidth - 8;
      f.style.left = `${right ? r.right + 3 : Math.max(8, r.left - w - 3)}px`;
      f.style.top = `${Math.max(8, Math.min(r.top - 7, innerHeight - h - 8))}px`;
      f.addEventListener("pointerenter", () => clearTimeout(due));
      f.style.transformOrigin = right ? "0 0" : "100% 0";
      if (!calm()) f.animate([{ opacity: 0, transform: "scale(.97)" }, { opacity: 1, transform: "none" }], { duration: 110, easing: "ease-out" });
    }
    if (focus) menuPop.querySelector(`:scope > .rx-fly[data-depth="${depth + 1}"] button:enabled`)?.focus({ preventScroll: true });
  };
  for (const i of kept) {
    if (!i) { const li = el("li", "line"); li.setAttribute("role", "separator"); list.append(li); continue; }
    const on = told(i.on), b = el("button", "", el("i", "chk", on ? "✓" : ""), icon(i.icon), el("span", "", i.name), i.keys ? el("kbd", "", i.keys) : null, i.sub ? el("i", "more", "▸") : null), li = el("li", "", b);
    li.setAttribute("role", "none"); b.setAttribute("role", i.on === undefined ? "menuitem" : "menuitemcheckbox"); b.disabled = !!told(i.off);
    if (i.on !== undefined) b.setAttribute("aria-checked", String(!!on));
    if (i.sub) { b.setAttribute("aria-haspopup", "menu"); b.setAttribute("aria-expanded", "false"); }
    b.addEventListener("click", () => (i.sub ? fly(b, i, true) : chosen(i)));
    // A moment's grace, so a pointer can cut the corner to the items beside.
    b.addEventListener("pointerenter", () => { clearTimeout(due); due = setTimeout(() => (i.sub && !b.disabled ? fly(b, i) : shutFrom(depth + 1)), 130); });
    b.fly = i.sub ? () => fly(b, i, true) : null;
    list.append(li);
  }
  list.addEventListener("keydown", (e) => {
    const all = [...list.querySelectorAll("button:enabled")], at = all.indexOf(document.activeElement);
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key], end = { Home: 0, End: all.length - 1 }[e.key];
    let to = step ? (at + step + all.length) % all.length : end;
    if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); return shut(); }
    if ((e.key === "Enter" || e.key === " ") && at >= 0) { e.preventDefault(); e.stopPropagation(); return all[at].click(); }
    if (e.key === "ArrowRight" && all[at]?.fly) { e.preventDefault(); e.stopPropagation(); return all[at].fly(); }
    if (e.key === "ArrowLeft" && depth) { e.preventDefault(); e.stopPropagation(); const f = list.closest(".rx-fly"); f.back.focus({ preventScroll: true }); f.back.setAttribute("aria-expanded", "false"); return shutFrom(depth); }
    // A letter goes to the next item that starts with it.
    if (e.key.length === 1 && e.key !== " " && !e.metaKey && !e.ctrlKey && !e.altKey) {
      const said = (b) => b.querySelector("span:not(.ic)")?.textContent.toLowerCase().startsWith(e.key.toLowerCase());
      to = all.findIndex((b, k) => k > at && said(b));
      if (to < 0) to = all.findIndex(said);
      e.preventDefault(); e.stopPropagation();
    }
    if (to >= 0) { e.preventDefault(); all[to]?.focus(); }
  });
  return list;
}

/** Anything in a popover beside `rect`, one of each `cls` at a time. */
const pops = new Map();
export function popup(rect, content, cls = "") {
  let pop = pops.get(cls);
  if (!pop) {
    pops.set(cls, (pop = floating(cls)));
    // What it shows may grow: it stays beside its place, and in the window.
    new ResizeObserver(() => { if (pop.matches(":popover-open")) place(pop, pop.beside); }).observe(pop);
  }
  pop.beside = rect;
  fill(pop, ...[content].flat());
  if (!pop.matches(":popover-open")) { pop.showPopover(); play("popup"); }
  place(pop, rect);
  pour(pop, rect);
  return pop;
}

/** Tooltips from `title`, in repX's own style. A key in brackets becomes a keycap. */
export function tips() {
  const tip = el("div", "rx-tip");
  tip.setAttribute("popover", "manual"); tip.setAttribute("role", "tooltip");
  document.body.append(tip);
  let timer = 0, on = null, last = 0;
  const hide = () => { clearTimeout(timer); if (on) last = performance.now(); on = null; if (tip.matches(":popover-open")) tip.hidePopover(); };
  const show = (t) => {
    if (!t.isConnected) return;
    const [, text, key] = t.dataset.tip.match(/^([^]*?)(?: \(([^()]{1,12})\))?$/);
    tip.replaceChildren(text, key ? el("kbd", "", key) : "");
    tip.showPopover();
    const r = t.getBoundingClientRect(), up = r.bottom + tip.offsetHeight + 14 > innerHeight;
    tip.style.left = `${Math.max(8, Math.min(innerWidth - tip.offsetWidth - 8, r.left + r.width / 2 - tip.offsetWidth / 2))}px`;
    tip.style.top = `${up ? r.top - tip.offsetHeight - 8 : r.bottom + 8}px`;
    move(tip, [{ opacity: 0, transform: `translateY(${up ? 6 : -6}px) scale(.9)` }, { opacity: 1, transform: "none" }], { spring: "quick" });
    on = t;
  };
  addEventListener("pointerover", (e) => {
    const t = e.target.closest?.("[title], [data-tip]");
    if (t === on && t) return;
    hide();
    if (!t || e.pointerType === "touch") return;
    if (t.title) { t.dataset.tip = t.title; if (!t.hasAttribute("aria-label")) t.setAttribute("aria-description", t.title); t.removeAttribute("title"); }
    // The first waits; moving along a toolbar after that is immediate.
    timer = setTimeout(() => show(t), performance.now() - last < 500 ? 30 : 420);
  });
  for (const k of ["pointerdown", "keydown", "scroll", "blur"]) addEventListener(k, hide, { capture: true, passive: true });
}

/** A preview beside whatever matches `selector`, after the pointer rests on it. */
export function peek(selector, load) {
  const pop = floating("rx-peek", "manual");
  let timer = 0, on = null;
  const hide = () => { clearTimeout(timer); on = null; if (pop.matches(":popover-open")) pop.hidePopover(); };
  addEventListener("pointerover", (e) => {
    const t = e.target.closest?.(selector);
    if (t === on) return;
    hide();
    if (!t || e.pointerType === "touch") return;
    on = t;
    timer = setTimeout(async () => {
      const content = await load(t).catch(() => null);
      if (on !== t || !t.isConnected || !content) return;
      const r = t.getBoundingClientRect();
      fill(pop, content);
      pop.showPopover();
      place(pop, r);
      pour(pop, r);
    }, 380);
  });
  for (const k of ["pointerdown", "keydown", "wheel"]) addEventListener(k, hide, { capture: true, passive: true });
}

/** A short notice that rises from the bottom edge; `action` is {name, act}. */
export function toast(text, { icon: name = "info", kind = "", action = null, ms = 4200 } = {}) {
  let box = document.getElementById("rx-toasts");
  if (!box) { box = el("div"); box.id = "rx-toasts"; box.setAttribute("popover", "manual"); box.setAttribute("role", "status"); document.body.append(box); }
  if (box.matches(":popover-open")) box.hidePopover();
  box.showPopover(); // above any dialog opened since
  play(kind === "bad" ? "error" : "notice");
  const t = el("div", `rx-toast ${kind}`, icon(name), el("span", "", text));
  const gone = () => { const a = move(t, [{ opacity: 1, transform: "none", height: `${t.offsetHeight}px`, marginTop: "8px" }, { opacity: 0, transform: "translateY(18px) scale(.9)", height: "0px", marginTop: "0px" }], { duration: 260, easing: "ease-in", fill: "both" }); if (a) a.finished.then(() => t.remove(), () => t.remove()); else t.remove(); };
  if (action) { const b = el("button", "", action.name); b.addEventListener("click", () => { gone(); action.act(); }); t.append(b); }
  while (box.children.length > 2) box.firstChild.remove();
  box.append(t);
  move(t, [{ opacity: 0, transform: "translateY(46px) scale(.6, .35)", borderRadius: "40px" }, { opacity: 1, transform: "none" }]);
  setTimeout(gone, ms);
}

// ---- things that flow ----

/** The marker behind a chosen tab or segment stretches to the next one. */
export function flowTabs(box) {
  const pill = el("i", "rx-liquid"), chosen = '[aria-pressed="true"], [aria-selected="true"], [aria-current="true"], [aria-current="page"]';
  pill.setAttribute("aria-hidden", "true");
  box.prepend(pill);
  box.classList.add("rx-flow");
  let now = null, run = null;
  const settle = (animate) => {
    const on = box.querySelector(chosen);
    if (!on || !on.offsetWidth) { pill.style.opacity = 0; now = null; return; }
    const to = { left: on.offsetLeft, top: on.offsetTop, width: on.offsetWidth, height: on.offsetHeight };
    if (now && Object.keys(to).every((k) => to[k] === now[k])) return;
    const from = now && run?.playState === "running" ? { ...now, left: pill.offsetLeft, width: pill.offsetWidth } : now;
    now = to;
    for (const [k, v] of Object.entries(to)) pill.style[k] = `${v}px`;
    pill.style.opacity = 1;
    if (!animate || !from || from.top !== to.top) return;
    const s = (r) => ({ left: `${r.left}px`, width: `${r.width}px` }), left = Math.min(from.left, to.left), right = Math.max(from.left + from.width, to.left + to.width);
    run = move(pill, [{ ...s(from), transform: "none" }, { ...s({ left, width: right - left }), transform: "scaleY(.78)", offset: 0.3 }, { ...s(to), transform: "none" }]);
  };
  new MutationObserver(() => settle(true)).observe(box, { subtree: true, attributes: true, attributeFilter: ["aria-pressed", "aria-selected", "aria-current", "hidden"] });
  new ResizeObserver(() => settle(false)).observe(box);
}

/** A highlight in a long list that runs to its next row like a drop. */
export class Runner {
  constructor(parent, cls) { this.e = el("i", `rx-run ${cls}`); this.y = null; this.a = null; parent.append(this.e); }
  to(y, h = 20) {
    const from = this.y;
    if (y === from) return;
    this.y = y;
    const at = y !== null && from !== null && !calm() && Math.abs(y - from) < 900 ? (this.a?.playState === "running" ? new DOMMatrix(getComputedStyle(this.e).transform).f : from) : null;
    this.a?.cancel();
    this.e.style.opacity = y === null ? 0 : 1;
    if (y === null) return;
    this.e.style.transform = `translateY(${y}px)`;
    if (at === null) return;
    const reach = Math.min(Math.abs(y - at) + h, h * 5), top = y > at ? y + h - reach : y;
    this.a = move(this.e, [{ transform: `translateY(${at}px)`, height: `${h}px` }, { transform: `translateY(${top}px)`, height: `${reach}px`, offset: 0.32 }, { transform: `translateY(${y}px)`, height: `${h}px` }], { spring: "quick" });
  }
}

/** Swap the whole page's look, spreading like ink from `at`. */
export function wave(change, at) {
  if (calm() || !document.startViewTransition) return change();
  const [x, y] = at || [innerWidth / 2, 0], far = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y)) * 1.3;
  const blob = (k) => `polygon(${Array.from({ length: 56 }, (_, i) => { const a = (i / 56) * Math.PI * 2, w = 1 - k * 0.55, r = far * k * (1 + w * (0.13 * Math.sin(3 * a + k * 7) + 0.09 * Math.sin(5 * a - k * 9) + 0.05 * Math.sin(8 * a + k * 13))); return `${(x + r * Math.cos(a)).toFixed(1)}px ${(y + r * Math.sin(a)).toFixed(1)}px`; }).join(", ")})`;
  root.dataset.wave = "";
  const t = document.startViewTransition(change);
  t.ready.then(() => root.animate({ clipPath: [0, 0.08, 0.2, 0.38, 0.62, 1].map(blob) }, { duration: 950, easing: "cubic-bezier(.5,.05,.25,1)", pseudoElement: "::view-transition-new(root)" })).catch(() => {});
  t.finished.finally(() => { delete root.dataset.wave; });
}

/** Light and ink that follow the pointer across anything lit. */
export function pointerLight() {
  let next = null;
  addEventListener("pointermove", (e) => {
    const t = e.target.closest?.(".rx-key, .key, .rx-lit");
    if (!t) return;
    if (!next) requestAnimationFrame(() => { const [e, t] = next; next = null; const r = t.getBoundingClientRect(); t.style.setProperty("--mx", `${e.clientX - r.left}px`); t.style.setProperty("--my", `${e.clientY - r.top}px`); });
    next = [e, t];
  }, { passive: true });
}

/** Bring things in as they scroll into view. They are visible without this. */
export function rise(list, gap = 60) {
  if (calm()) return;
  const seen = new IntersectionObserver((all) => all.filter((e) => e.isIntersecting).forEach((e, i) => { seen.unobserve(e.target); e.target.classList.remove("rx-wait"); enter(e.target, { y: 34, delay: i * gap }); }), { rootMargin: "0px 0px -6% 0px" });
  for (const e of list) if (e.getBoundingClientRect().top > innerHeight * 0.9) { e.classList.add("rx-wait"); seen.observe(e); }
}
