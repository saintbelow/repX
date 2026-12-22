// The menu bar, shared by the workspace and the website. One list of menus
// builds it, and each theme gives it a body: glass for Modern, an Amiga
// Workbench strip for CRT, an engraved panel for Analog. It behaves the same in
// all of them: once a menu is open, sliding along the bar switches menus;
// press, drag and release chooses; the right button works on the bar, as on an
// Amiga; F10, or Alt with a letter, reaches it by keyboard. A menu marked `app`
// is the name at the left, as the application menu is on a Mac.
//
// `markingMenu` is the radial menu: a ring of actions at the pointer, chosen
// by a flick in their direction.
import { icon } from "./liquid.js";
import { play } from "./sound.js";

const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null)); return e; };
const isMac = /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent);
const shut = (p) => { if (p.matches(":popover-open")) p.hidePopover(); };

/** "Ctrl Shift K" as this computer writes it: ⌘⇧K on a Mac. */
export function keys(k) {
  if (!k || !isMac) return k || "";
  const sign = { Ctrl: "⌘", Shift: "⇧", Alt: "⌥" };
  return k.split(" ").map((w) => sign[w] ?? w).join("");
}

/**
 * Build a menu bar at the top of `host`.
 * `menus`: [{ name, icon, items, search }]. An item is null for a line, or
 * { name, keys, icon, act, off: () => bool, on: () => bool, sub: [items] }:
 * `on` makes a tick item, `off` greys it out, `sub` opens a submenu. A menu
 * with `search: true` starts with a field that searches every command, and
 * one with `app: true` is shown as the application's name.
 */
export function menuBar(host, menus, { extras = [] } = {}) {
  const bar = el("nav", "rx-menubar");
  bar.setAttribute("role", "menubar");
  bar.setAttribute("aria-label", "Menus");
  const drop = el("div", "rx-dropdown"), side = el("div", "rx-dropdown sub");
  for (const d of [drop, side]) { d.setAttribute("popover", "manual"); d.rows = []; d.hot = -1; document.body.append(d); }
  let open = -1, dragged = false, pressAt = 0, busy = false;

  const titles = menus.map((m, i) => {
    const t = el("button", m.app ? "title brand" : "title"), at = Math.max(0, m.name.search(/[A-Za-z]/));
    // The menu's letter, for Alt, and always shown by the CRT theme.
    if (m.app) t.append(el("b", "", m.name));
    else {
      m.letter = m.name[at].toLowerCase();
      t.append(m.name.slice(0, at), el("u", "", m.name[at]), m.name.slice(at + 1));
    }
    t.type = "button";
    t.dataset.sound = "";
    t.dataset.menu = m.name;
    t.setAttribute("role", "menuitem");
    t.setAttribute("aria-haspopup", "menu");
    t.setAttribute("aria-expanded", "false");
    t.addEventListener("pointerdown", (e) => {
      if (e.button !== 0 && e.button !== 2) return;
      e.preventDefault();
      pressAt = performance.now();
      dragged = false;
      if (open === i && e.button === 0) close(); else show(i);
    });
    t.addEventListener("pointerenter", () => { if (open >= 0 && open !== i) show(i); });
    t.addEventListener("keydown", (e) => {
      if (["ArrowDown", "Enter", " "].includes(e.key)) { e.preventDefault(); show(i, true); }
      if (e.key === "ArrowRight" || e.key === "ArrowLeft") { e.preventDefault(); titles[(i + (e.key === "ArrowRight" ? 1 : -1) + menus.length) % menus.length].focus(); }
    });
    return t;
  });
  bar.append(...titles, el("span", "spacer"), ...extras);
  host.prepend(bar);
  bar.addEventListener("contextmenu", (e) => e.preventDefault());

  const every = (items) => items.flatMap((x) => (x?.sub ? every(x.sub) : [x]));

  function row(box, it, k) {
    if (!it) { const li = el("li", "line"); li.setAttribute("role", "separator"); return { li, it, b: null }; }
    const b = el("button", "", el("span", "chk", it.on?.() ? "✓" : ""), it.icon ? icon(it.icon) : el("span"), el("span", "n", it.name), el("kbd", "", keys(it.keys)), el("span", "more", it.sub ? "▸" : ""));
    b.type = "button";
    b.disabled = !!it.off?.();
    b.setAttribute("role", it.on ? "menuitemcheckbox" : "menuitem");
    if (it.on) b.setAttribute("aria-checked", String(!!it.on()));
    if (it.sub) { b.setAttribute("aria-haspopup", "menu"); b.dataset.sound = ""; }
    b.addEventListener("pointerenter", () => light(box, k));
    b.addEventListener("pointerup", (e) => { if (dragged || e.button === 2) b.click(); });
    b.addEventListener("click", () => choose(it, b));
    return { li: el("li", "", b), it, b };
  }

  function fill(box, items, search = false) {
    const ul = el("ul", "", el("i", "roll")), top = [];
    ul.setAttribute("role", "menu");
    const paint = (list) => {
      ul.replaceChildren(ul.firstChild, ...top);
      box.rows = list.map((it, k) => row(box, it, k));
      box.hot = -1;
      ul.append(...box.rows.map((r) => r.li));
    };
    if (search) {
      const f = el("input", "rx-field find");
      f.placeholder = "Search the menus";
      f.setAttribute("aria-label", "Search the menus");
      f.addEventListener("input", () => {
        const q = f.value.trim().toLowerCase();
        paint(!q ? items : menus.flatMap((m) => every(m.items).filter((x) => x?.act && x.name.toLowerCase().includes(q)).map((x) => ({ ...x, name: `${m.name} ▸ ${x.name}` }))).slice(0, 14));
      });
      top.push(el("li", "search", f));
    }
    paint(items);
    box.replaceChildren(ul);
    if (search) queueMicrotask(() => box.querySelector("input")?.focus());
  }

  // The highlight rolls from row to row.
  function light(box, k) {
    const r = box.rows[k];
    if (!r?.b || r.b.disabled) return;
    for (const x of box.rows) x.b?.classList.remove("hot");
    r.b.classList.add("hot");
    const roll = r.li.parentElement.querySelector(".roll");
    roll.style.transform = `translateY(${r.li.offsetTop}px)`;
    roll.style.height = `${r.b.offsetHeight}px`;
    roll.classList.add("on");
    box.hot = k;
    r.b.focus({ preventScroll: true });
    if (box === drop) { if (r.it.sub) openSub(r); else shut(side); }
  }

  function openSub(r) {
    fill(side, r.it.sub);
    if (!side.matches(":popover-open")) side.showPopover();
    const b = r.b.getBoundingClientRect();
    side.style.left = `${Math.max(4, Math.min(b.right - 4, innerWidth - side.offsetWidth - 8))}px`;
    side.style.top = `${Math.max(4, Math.min(b.top - 6, innerHeight - side.offsetHeight - 8))}px`;
  }

  function choose(it, b) {
    if (it.sub || busy) return;
    // A chosen item blinks once before the menu goes, as on a Mac.
    busy = true;
    b.classList.add("blink");
    setTimeout(() => { busy = false; close(); it.act(); }, 130);
  }

  function show(i, focus = false) {
    const m = menus[i];
    open = i;
    titles.forEach((t, k) => t.setAttribute("aria-expanded", String(k === i)));
    shut(side);
    fill(drop, m.items, m.search);
    if (!drop.matches(":popover-open")) drop.showPopover();
    const r = titles[i].getBoundingClientRect(), b = bar.getBoundingClientRect();
    drop.style.left = `${Math.max(4, Math.min(r.left, innerWidth - drop.offsetWidth - 8))}px`;
    drop.style.top = `${b.bottom}px`;
    play("menu");
    if (focus && !m.search) light(drop, drop.rows.findIndex((x) => x.b && !x.b.disabled));
  }

  function close() {
    if (open < 0) return -1;
    const was = open;
    open = -1;
    dragged = false;
    titles.forEach((t) => t.setAttribute("aria-expanded", "false"));
    shut(side);
    shut(drop);
    return was;
  }

  // Press on a title, drag down a menu, let go on an item.
  addEventListener("pointermove", (e) => { if (e.buttons && open >= 0 && performance.now() - pressAt > 120) dragged = true; });
  // Letting go of the right button chooses, as on an Amiga; a quick click on
  // a title leaves the menu open instead, as a browser user would expect.
  addEventListener("pointerup", (e) => {
    if (e.button !== 2 || open < 0 || e.target.closest?.(".rx-dropdown button")) return;
    if (!(e.target.closest?.(".rx-menubar .title") && performance.now() - pressAt < 350)) close();
  });
  addEventListener("pointerdown", (e) => { if (open >= 0 && !e.target.closest?.(".rx-menubar, .rx-dropdown")) close(); }, { capture: true });
  addEventListener("blur", () => close());

  // While a menu is open it has the keyboard, wherever the focus is, and its
  // keys never reach the page underneath.
  function steer(box, e) {
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key], list = box.rows;
    if (step) {
      let k = box.hot < 0 && step < 0 ? 0 : box.hot;
      for (let n = 0; n < list.length; n++) { k = (k + step + list.length) % list.length; if (list[k].b && !list[k].b.disabled) break; }
      light(box, k);
    } else if (e.key === "ArrowRight" && box === drop && list[box.hot]?.it?.sub) {
      light(side, side.rows.findIndex((r) => r.b && !r.b.disabled));
    } else if (e.key === "ArrowLeft" && box === side) {
      shut(side);
      drop.rows[drop.hot]?.b.focus();
    } else if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
      show((open + (e.key === "ArrowRight" ? 1 : -1) + menus.length) % menus.length, true);
    } else if (e.key === "Escape" || e.key === "F10") {
      titles[close()]?.focus();
    } else if (e.key === "Enter" || e.key === " ") {
      (e.target.closest?.(".rx-dropdown li > button") || list[box.hot]?.b)?.click();
    } else if (e.key.length === 1 && !e.target.matches?.("input") && !e.ctrlKey && !e.metaKey) {
      // A letter jumps to the next item that starts with it.
      const fits = (r) => r.b && !r.b.disabled && r.it.name.toLowerCase().startsWith(e.key.toLowerCase());
      let k = list.findIndex((r, n) => n > box.hot && fits(r));
      if (k < 0) k = list.findIndex(fits);
      if (k >= 0) light(box, k);
    } else return false;
    return true;
  }
  addEventListener("keydown", (e) => {
    if (open < 0 || e.key === "Tab" || e.ctrlKey || e.metaKey) return;
    // Alt with a letter switches menus, below.
    if (e.altKey && /^Key[A-Z]$/.test(e.code)) return;
    const box = e.target.closest?.(".rx-dropdown.sub") ? side : drop;
    // Typing in the Help menu's search is typing; Enter runs the first match.
    if (e.target.matches?.(".rx-dropdown input")) {
      if (e.key === "Enter") { e.preventDefault(); drop.rows.find((r) => r.b && !r.b.disabled)?.b.click(); }
      if (e.key !== "ArrowDown" && e.key !== "Escape") { e.stopImmediatePropagation(); return; }
    }
    steer(box, e);
    e.preventDefault();
    e.stopImmediatePropagation();
  }, { capture: true });

  // Holding Alt shows every menu's letter; F10 reaches the bar.
  addEventListener("keydown", (e) => {
    if (e.key === "Alt") bar.classList.add("alt");
    if (e.key === "F10") { e.preventDefault(); if (open >= 0) close(); else titles[0].focus(); return; }
    if (e.altKey && !e.ctrlKey && !e.metaKey && /^Key[A-Z]$/.test(e.code)) {
      const k = menus.findIndex((m) => m.letter === e.code.slice(3).toLowerCase());
      if (k >= 0) { e.preventDefault(); show(k, true); }
    }
  });
  addEventListener("keyup", (e) => { if (e.key === "Alt") bar.classList.remove("alt"); });

  return { bar, close, refresh: () => { if (open >= 0) show(open); } };
}

/**
 * The radial menu: up to eight actions on a ring at the pointer, starting at
 * the top and going round clockwise. Pointing in an action's direction picks
 * it, so with practice it is a flick: press, move, let go. A click works too,
 * and Escape or a click elsewhere closes it. `items` are
 * { name, icon, act, off }; a missing one leaves its place empty.
 */
let ring = null;
export function markingMenu(at, items) {
  ring?.close();
  // Keep the whole ring on screen; its middle stays where it opened if it can.
  at = { x: Math.min(Math.max(at.x, 150), innerWidth - 150), y: Math.min(Math.max(at.y, 104), innerHeight - 104) };
  const R = 86, DEAD = 20, box = el("div", "rx-marking"), hub = el("i", "hub"), line = el("i", "line");
  box.setAttribute("popover", "manual");
  box.setAttribute("role", "menu");
  box.setAttribute("aria-label", "Actions");
  box.style.left = `${at.x}px`;
  box.style.top = `${at.y}px`;
  box.append(line, hub);
  const chips = items.slice(0, 8).map((it, k) => {
    if (!it) return null;
    const b = el("button", "chip", icon(it.icon), el("span", "", it.name));
    b.type = "button";
    b.disabled = !!it.off;
    b.setAttribute("role", "menuitem");
    b.addEventListener("click", () => pick(k));
    b.style.transitionDelay = `${k * 14}ms`;
    box.append(b);
    return { b, it, deg: k * 45 };
  });
  document.body.append(box);
  box.showPopover();
  // Each chip sits outside the ring, its nearer edge on it, so none overlap.
  for (const c of chips.filter(Boolean)) {
    const a = (c.deg * Math.PI) / 180, sx = Math.sin(a), sy = -Math.cos(a), w = c.b.offsetWidth, h = c.b.offsetHeight;
    c.b.style.left = `${sx * (R + (Math.abs(sx) * w) / 2) - w / 2}px`;
    c.b.style.top = `${sy * (R + (Math.abs(sy) * h) / 2) - h / 2}px`;
  }
  requestAnimationFrame(() => box.classList.add("in"));
  play("menu");
  let hot = -1, moved = false, done = false;
  const aim = (x, y) => {
    const dx = x - at.x, dy = y - at.y, d = Math.hypot(dx, dy);
    line.style.width = `${Math.min(d, R)}px`;
    line.style.transform = `rotate(${Math.atan2(dy, dx)}rad)`;
    let k = -1;
    if (d > DEAD) {
      moved = true;
      k = Math.round(((Math.atan2(dx, -dy) * 180) / Math.PI + 360) % 360 / 45) % 8;
      if (!chips[k] || chips[k].b.disabled) k = -1;
    }
    if (k === hot) return;
    hot = k;
    chips.forEach((c, n) => c?.b.classList.toggle("hot", n === k));
    if (k >= 0) play("dial");
  };
  function pick(k) {
    const c = chips[k];
    if (!c || c.b.disabled || done) return;
    done = true;
    close();
    c.it.act();
  }
  const onMove = (e) => aim(e.clientX, e.clientY);
  // Letting go after a flick chooses; letting go where it opened keeps it.
  const onUp = () => { if (moved && hot >= 0) pick(hot); };
  const onDown = (e) => { if (!e.target.closest?.(".rx-marking")) close(); };
  const onKey = (e) => {
    if (e.key === "Escape") close();
    else if (e.key === "Enter" && hot >= 0) pick(hot);
    else return;
    e.preventDefault();
    e.stopImmediatePropagation();
  };
  addEventListener("pointermove", onMove);
  addEventListener("pointerup", onUp, { capture: true });
  addEventListener("pointerdown", onDown, { capture: true });
  addEventListener("keydown", onKey, { capture: true });
  addEventListener("blur", close);
  function close() {
    if (ring !== api) return;
    ring = null;
    removeEventListener("pointermove", onMove);
    removeEventListener("pointerup", onUp, { capture: true });
    removeEventListener("pointerdown", onDown, { capture: true });
    removeEventListener("keydown", onKey, { capture: true });
    removeEventListener("blur", close);
    if (box.matches(":popover-open")) box.hidePopover();
    box.remove();
  }
  const api = { close };
  ring = api;
  return api;
}
