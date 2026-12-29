// The radial menu: a ring of actions around the pointer, each in a segment of
// its own, with the action that is pointed at named in the hub. Pointing in an
// action's direction picks it, so with practice it is a flick: press, move, let
// go. A click works too, and so does the keyboard. A segment marked with a dot
// has more in it: rest on it, or go out past it, and a second ring opens there.
//
// The ring is solid: each segment has a face, an edge that catches the light
// and a side below it, and the one pointed at rises toward the pointer. Each
// theme gives it a material, in shared.css.
import { calm, icon } from "./liquid.js";
import { play } from "./sound.js";

const NS = "http://www.w3.org/2000/svg";
/** Measures in pixels: the hub, the ring, the second ring, and the thickness. */
const HUB = 41, IN = 47, OUT = 118, IN2 = 124, OUT2 = 190, THICK = 6;
/** Nearer the middle than this, nothing is pointed at. */
const DEAD = 17;
/** Half the drawing: the rings, what rises from them, and their shadow. */
const HALF = OUT2 + 26;
/** How long a segment is rested on before its second ring opens. */
const REST = 170;

const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null && k !== "")); return e; };
const svg = (tag, attrs) => { const e = document.createElementNS(NS, tag); for (const k in attrs) e.setAttribute(k, attrs[k]); return e; };
const told = (x) => (typeof x === "function" ? x() : x);
const rad = (deg) => (deg * Math.PI) / 180;
/** The point `r` away in direction `a`, in radians clockwise from the top. */
const at = (r, a) => [r * Math.sin(a), -r * Math.cos(a)];
/** The angle from `b` to `a` in degrees, the short way round. */
const turn = (a, b) => ((((a - b) % 360) + 540) % 360) - 180;

/** A piece of a ring from `r0` to `r1`, `span` degrees wide around `deg`, with
    straight gaps beside it and rounded corners. */
function piece(r0, r1, deg, span, gap, corner) {
  const from = (r) => rad(deg - span / 2) + Math.asin(gap / 2 / r), to = (r) => rad(deg + span / 2) - Math.asin(gap / 2 / r);
  const p = (r, a) => at(r, a).map((x) => x.toFixed(2)).join(" "), big = span > 180 ? 1 : 0;
  return `M${p(r1, from(r1) + corner / r1)}A${r1} ${r1} 0 ${big} 1 ${p(r1, to(r1) - corner / r1)}Q${p(r1, to(r1))} ${p(r1 - corner, to(r1 - corner))}`
    + `L${p(r0 + corner, to(r0 + corner))}Q${p(r0, to(r0))} ${p(r0, to(r0) - corner / r0)}A${r0} ${r0} 0 ${big} 0 ${p(r0, from(r0) + corner / r0)}`
    + `Q${p(r0, from(r0))} ${p(r0 + corner, from(r0 + corner))}L${p(r1 - corner, from(r1 - corner))}Q${p(r1, from(r1))} ${p(r1, from(r1) + corner / r1)}Z`;
}

/** Move an icon so that what is drawn sits in the middle, not the 24-unit box
    around it: an arrow's head or a tag's corner would pull it to one side. */
function centre(pic) {
  const b = pic.getBBox(), v = pic.viewBox.baseVal, k = pic.getBoundingClientRect().width / (v.width || 24);
  if (b.width && k) pic.style.transform = `translate(${((v.width / 2 - b.x - b.width / 2) * k).toFixed(2)}px, ${((v.height / 2 - b.y - b.height / 2) * k).toFixed(2)}px)`;
}

let ring = null;

/**
 * Open the ring at a point. `items` are up to eight, from the top clockwise:
 * { name, icon, keys, act, off, sub }, or null to leave a place empty, so that
 * the directions never move. `sub` is a list of the same, or a function that
 * gives one; an item with both is picked by a flick and opened by resting on
 * it. `title` and `note` are what the hub says while nothing is pointed at.
 */
export function radialMenu(point, items, { title = "", note = "" } = {}) {
  ring?.close(true);
  const room = OUT + 10, mid = { x: Math.min(Math.max(point.x, room), Math.max(room, innerWidth - room)), y: Math.min(Math.max(point.y, room), Math.max(room, innerHeight - room)) };
  const box = el("div", "rx-radial"), back = document.activeElement;
  box.setAttribute("popover", "manual");
  box.setAttribute("role", "menu");
  box.setAttribute("aria-label", title ? `Actions on ${title}` : "Actions");
  box.tabIndex = -1;
  box.style.left = `${mid.x}px`;
  box.style.top = `${mid.y}px`;
  document.body.append(box);
  const corner = parseFloat(getComputedStyle(box).getPropertyValue("--corner")) || 6;
  const glass = el("i", "glass"), draw = svg("svg", { class: "rings", viewBox: `${-HALF} ${-HALF} ${2 * HALF} ${2 * HALF}`, width: 2 * HALF, height: 2 * HALF, "aria-hidden": "true" });
  // The light comes from above, so faces and edges pale toward the top.
  const defs = svg("defs", {}), shade = (id, r) => { const g = svg("linearGradient", { id, gradientUnits: "userSpaceOnUse", x1: 0, y1: -r, x2: 0, y2: r }); g.append(svg("stop", { offset: 0, class: `${id}-a` }), svg("stop", { offset: 1, class: `${id}-b` })); return g; };
  defs.append(shade("rxr-face", OUT), shade("rxr-lit", OUT), shade("rxr-rim", OUT));
  const first = svg("g", { class: "first" }), second = svg("g", { class: "second" });
  draw.append(defs, svg("circle", { class: "well", r: (IN + OUT) / 2, "stroke-width": OUT - IN + 9 }), first, second);
  const what = el("b", ""), keys = el("kbd", ""), hub = el("div", "hub", el("i", "aim"), el("span", "words", what, keys));
  box.append(glass, draw, hub);

  /** One segment: drawn in the ring, with a button over it for its words. */
  function segment(it, k, r0, r1, deg, span, into) {
    const m = (r0 + r1) / 2, [x, y] = at(m, rad(deg)), [ox, oy] = at(5, rad(deg)), off = !!told(it.off);
    const g = svg("g", { class: `seg${off ? " off" : ""}` }), d = piece(r0, r1, deg, span, 3, corner);
    g.append(svg("path", { class: "side", d, transform: `translate(0 ${THICK})` }), svg("path", { class: "face", d }), svg("path", { class: "rim", d }));
    if (it.sub && !off) { const [dx, dy] = at(r1 - 7, rad(deg)); g.append(svg("circle", { class: "dot", cx: dx, cy: dy, r: 2.2 })); }
    const b = el("button", "spot", icon(it.icon), el("span", "", it.short || it.name));
    b.type = "button";
    b.disabled = off;
    b.id = `rxr-${into === second ? 2 : 1}-${k}`;
    b.tabIndex = -1;
    b.setAttribute("role", "menuitem");
    b.setAttribute("aria-label", it.name);
    if (it.sub) b.setAttribute("aria-haspopup", "menu");
    b.style.left = `${x}px`;
    b.style.top = `${y}px`;
    // Pressed by something that has no pointer, as a screen reader.
    b.addEventListener("click", (e) => { if (e.detail) return; if (into === second) hot2 = k; else { fold(); hot = k; } light(); pick(); });
    for (const e of [g, b]) { e.style.setProperty("--ox", `${ox}px`); e.style.setProperty("--oy", `${oy - 2}px`); e.style.setProperty("--k", k); }
    into.append(g);
    box.insertBefore(b, hub);
    return { it, k, g, b, deg, span, off, r: m };
  }

  const segs = items.slice(0, 8).map((it, k) => (it ? segment(it, k, IN, OUT, k * 45, 45, first) : null));
  let subs = [], openOf = -1, hot = -1, hot2 = -1, resting = 0, moved = false, done = false;

  box.showPopover();
  for (const s of segs) if (s) centre(s.b.firstChild);
  box.focus({ preventScroll: true });
  requestAnimationFrame(() => box.classList.add("in"));
  play("menu");

  /** Say what is pointed at, or what the ring is about. */
  function say() {
    const s = hot2 >= 0 ? subs[hot2] : hot >= 0 ? segs[hot] : null;
    what.textContent = s ? s.it.name : title;
    keys.textContent = s ? told(s.it.keys) || "" : note;
    hub.classList.toggle("idle", !s);
    box.setAttribute("aria-activedescendant", s ? s.b.id : "");
  }
  function light() {
    for (const s of segs) if (s) { s.g.classList.toggle("hot", s.k === hot); s.b.classList.toggle("hot", s.k === hot); }
    for (const s of subs) { s.g.classList.toggle("hot", s.k === hot2); s.b.classList.toggle("hot", s.k === hot2); }
    say();
  }

  /** The second ring, out from the segment it belongs to. */
  function fold() {
    clearTimeout(resting);
    for (const s of subs) { s.g.remove(); s.b.remove(); }
    subs = []; openOf = -1; hot2 = -1;
    box.classList.remove("deep");
  }
  function unfold(k) {
    const s = segs[k];
    if (!s?.it.sub || s.off || openOf === k) return;
    fold();
    const list = (told(s.it.sub) || []).filter(Boolean).slice(0, 9);
    if (!list.length) return;
    const span = Math.min(34, 300 / list.length), r = (IN2 + OUT2) / 2, all = span * (list.length - 1);
    // Where the window ends, the ring turns until all of it is inside.
    const fits = (mid_) => list.every((_, i) => { const [x, y] = at(r, rad(mid_ - all / 2 + i * span)); return mid.x + x > 40 && mid.x + x < innerWidth - 40 && mid.y + y > 34 && mid.y + y < innerHeight - 34; });
    let middle = s.deg;
    for (let t = 0; t <= 180; t += 7.5) { const good = [s.deg + t, s.deg - t].find(fits); if (good !== undefined) { middle = good; break; } }
    openOf = k;
    subs = list.map((it, i) => segment(it, i, IN2, OUT2, middle - all / 2 + i * span, span, second));
    for (const x of subs) centre(x.b.firstChild);
    box.classList.add("deep");
    requestAnimationFrame(() => second.isConnected && box.classList.add("deeper"));
    play("popup");
  }

  /** Where the pointer is, from the middle, decides everything. */
  function aim(x, y) {
    const dx = x - mid.x, dy = y - mid.y, d = Math.hypot(dx, dy), deg = ((Math.atan2(dx, -dy) * 180) / Math.PI + 360) % 360;
    hub.style.setProperty("--aim", `${deg}deg`);
    box.classList.toggle("aimed", d > DEAD);
    let k = -1, k2 = -1;
    if (Math.hypot(x - point.x, y - point.y) > 8) moved = true;
    if (d > DEAD) {
      const under = subs.length && d > (OUT + IN2) / 2 ? subs.findIndex((s) => Math.abs(turn(deg, s.deg)) <= s.span / 2) : -1;
      if (under >= 0) { k = openOf; k2 = subs[under].off ? -1 : under; }
      else { k = Math.round(deg / 45) % 8; if (!segs[k] || segs[k].off) k = -1; }
    }
    if (k !== hot && k2 < 0) {
      clearTimeout(resting);
      if (openOf >= 0 && k !== openOf) fold();
      if (k >= 0 && segs[k].it.sub) resting = setTimeout(() => { unfold(k); light(); }, d > OUT ? 0 : REST);
    } else if (k >= 0 && k === hot && k2 < 0 && openOf !== k && segs[k].it.sub && d > OUT) { clearTimeout(resting); resting = setTimeout(() => { unfold(k); light(); }, 40); }
    if (k === hot && k2 === hot2) return;
    if ((k >= 0 && k !== hot) || (k2 >= 0 && k2 !== hot2)) play("dial");
    hot = k; hot2 = k2;
    light();
  }

  /** Do what is pointed at. One with only a second ring opens it instead. */
  function pick() {
    const s = hot2 >= 0 ? subs[hot2] : segs[hot];
    if (!s || s.off || done) return;
    if (!s.it.act) { unfold(s.k); light(); return; }
    done = true;
    box.classList.add("picked");
    close();
    s.it.act();
  }

  const onMove = (e) => aim(e.clientX, e.clientY);
  // Letting go after a flick chooses; letting go where it opened keeps it.
  const onUp = (e) => { if (e.button !== 0 && e.button !== 2) return; aim(e.clientX, e.clientY); if (moved && (hot >= 0 || hot2 >= 0)) pick(); };
  const onDown = (e) => { const d = Math.hypot(e.clientX - mid.x, e.clientY - mid.y); e.preventDefault(); e.stopPropagation(); if (d > (subs.length ? OUT2 : OUT) + 12 || d <= DEAD) close(); else { aim(e.clientX, e.clientY); moved = true; } };
  const onMenu = (e) => { e.preventDefault(); e.stopPropagation(); };
  function onKey(e) {
    const live = (list, from, step) => { for (let n = 1; n <= list.length; n++) { const k = (from + step * n + list.length * n) % list.length; if (list[k] && !list[k].off) return k; } return from; };
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1, Tab: e.shiftKey ? -1 : 1 }[e.key];
    if (e.key === "Escape") { if (subs.length) { fold(); light(); } else close(); }
    else if (step) { if (subs.length) hot2 = live(subs, hot2 < 0 && step < 0 ? 0 : hot2, step); else hot = live(segs, hot < 0 && step > 0 ? -1 : Math.max(hot, 0), step); play("dial"); light(); }
    else if (/^[1-8]$/.test(e.key)) { const k = Number(e.key) - 1; if (segs[k] && !segs[k].off) { fold(); hot = k; light(); pick(); } }
    else if (e.key === " " && segs[hot]?.it.sub && !subs.length) { unfold(hot); hot2 = live(subs, -1, 1); light(); }
    else if (e.key === "Enter" || e.key === " ") pick();
    else if (e.key.length !== 1) return;
    e.preventDefault();
    e.stopImmediatePropagation();
  }
  const heard = [["pointermove", onMove], ["pointerup", onUp], ["pointerdown", onDown], ["contextmenu", onMenu], ["keydown", onKey]];
  for (const [n, f] of heard) addEventListener(n, f, { capture: true });
  const away = () => close();
  addEventListener("blur", away);
  addEventListener("resize", away);

  function close(now = false) {
    if (ring !== api) return;
    ring = null;
    clearTimeout(resting);
    for (const [n, f] of heard) removeEventListener(n, f, { capture: true });
    removeEventListener("blur", away);
    removeEventListener("resize", away);
    back?.focus?.({ preventScroll: true });
    const gone = () => { if (box.matches(":popover-open")) box.hidePopover(); box.remove(); };
    if (now || calm()) return gone();
    box.classList.add("out");
    setTimeout(gone, 130);
  }
  const api = { close };
  ring = api;
  say();
  return api;
}
