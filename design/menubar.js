// The menu bar, shared by the workspace and the website. One list of menus
// builds it, and each theme gives it a body: glass for Modern, an Amiga
// Workbench strip for CRT, an engraved panel for Analog. It behaves the same in
// all of them: once a menu is open, sliding along the bar switches menus;
// press, drag and release chooses; the right button works on the bar, as on an
// Amiga; F10, or Alt with a letter, reaches it by keyboard.
//
// Hovering the name at the left opens the dial: the same menus on a ring, with
// a needle that sweeps to the one pointed at and its commands fanned out
// around it.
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
 * with `search: true` starts with a field that searches every command.
 */
export function menuBar(host, menus, { title = "repX", extras = [] } = {}) {
  const bar = el("nav", "rx-menubar"), brand = el("button", "brand", el("b", "", title));
  bar.setAttribute("role", "menubar");
  bar.setAttribute("aria-label", "Menus");
  brand.type = "button";
  brand.dataset.sound = "";
  brand.setAttribute("aria-haspopup", "menu");
  brand.setAttribute("aria-expanded", "false");
  brand.title = "Every menu on a dial";
  const drop = el("div", "rx-dropdown"), side = el("div", "rx-dropdown sub");
  for (const d of [drop, side]) { d.setAttribute("popover", "manual"); d.rows = []; d.hot = -1; document.body.append(d); }
  let open = -1, dragged = false, pressAt = 0, busy = false;

  const titles = menus.map((m, i) => {
    const t = el("button", "title"), at = Math.max(0, m.name.search(/[A-Za-z]/));
    // The menu's letter, for Alt, and always shown by the CRT theme.
    m.letter = m.name[at].toLowerCase();
    t.append(m.name.slice(0, at), el("u", "", m.name[at]), m.name.slice(at + 1));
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
  bar.append(brand, ...titles, el("span", "spacer"), ...extras);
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
    dial.close();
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

  // A command with a submenu, or a menu's search, opens the menu from the bar.
  const fromBar = (i, it) => {
    show(i, !menus[i].search);
    const k = drop.rows.findIndex((r) => r.it === it);
    if (k >= 0) light(drop, k);
  };
  const dial = radial(brand, menus, fromBar, () => close());

  return { bar, close, refresh: () => { if (open >= 0) show(open); } };
}

/**
 * The dial: every menu on a ring around the name, a needle that sweeps to the
 * one pointed at, and its commands fanned out on an outer ring. It opens when
 * the pointer rests on the name, or by keyboard from it.
 */
function radial(brand, menus, fromBar, closeBar) {
  const SIZE = 380, INNER = 96, OUTER = 160, STEP = 15;
  const pop = el("div", "rx-radial"), face = el("div", "face"), needle = el("i", "needle"), hub = el("div", "hub"), name = el("b"), note = el("span"), key = el("kbd");
  pop.setAttribute("popover", "manual");
  pop.setAttribute("role", "menu");
  pop.setAttribute("aria-label", "Menus");
  hub.append(name, note, key);
  face.append(el("i", "track"), needle, hub);
  pop.append(face);
  document.body.append(pop);
  let at = -1, item = -1, items = [], timer = 0, isOpen = false;
  const place = (b, deg, r) => { const a = (deg * Math.PI) / 180; b.style.left = `${SIZE / 2 + r * Math.sin(a)}px`; b.style.top = `${SIZE / 2 - r * Math.cos(a)}px`; };
  const angle = (i) => (360 * i) / menus.length;
  const point = (deg, r) => { face.style.setProperty("--a", `${deg}deg`); face.style.setProperty("--len", `${r - 30}px`); };
  const tell = (big, small = "", k = "") => { name.textContent = big; note.textContent = small; key.textContent = keys(k); key.hidden = !k; };

  const sectors = menus.map((m, i) => {
    const b = el("button", "sector", icon(m.icon || "more"), el("span", "", m.name));
    b.type = "button";
    b.dataset.menu = m.name;
    b.dataset.sound = "";
    b.setAttribute("role", "menuitem");
    b.setAttribute("aria-haspopup", "menu");
    place(b, angle(i), INNER);
    b.addEventListener("pointerenter", () => aim(i));
    b.addEventListener("focus", () => aim(i));
    b.addEventListener("click", () => { aim(i); items.find((x) => !x.disabled)?.focus(); });
    face.append(b);
    return b;
  });

  // Point at a menu: the needle swings to it and its commands fan out.
  function aim(i) {
    if (i === at) return;
    at = i;
    item = -1;
    sectors.forEach((s, k) => { s.classList.toggle("hot", k === i); s.setAttribute("aria-expanded", String(k === i)); });
    point(angle(i), INNER);
    const m = menus[i];
    tell(m.name, "menu");
    play("dial");
    for (const b of items) b.remove();
    const list = m.items.filter(Boolean);
    if (m.search) list.unshift({ name: "Search the menus", icon: "search", search: true });
    const span = STEP * (list.length - 1);
    items = list.map((it, k) => {
      const b = el("button", "item" + (it.on?.() ? " ticked" : ""), icon(it.icon || "right"));
      const deg = angle(i) - span / 2 + STEP * k;
      b.type = "button";
      b.disabled = !!it.off?.();
      b.setAttribute("role", it.on ? "menuitemcheckbox" : "menuitem");
      b.setAttribute("aria-label", it.name.replace("…", ""));
      if (it.on) b.setAttribute("aria-checked", String(!!it.on()));
      if (it.sub || it.search) b.dataset.sound = "";
      place(b, deg, OUTER);
      b.style.transitionDelay = `${Math.abs(k - (list.length - 1) / 2) * 18}ms`;
      const show = () => { item = k; point(deg, OUTER); tell(it.name.replace("…", ""), it.sub ? "more choices" : it.off?.() ? "not now" : m.name, it.keys); play("dial"); };
      b.addEventListener("pointerenter", show);
      b.addEventListener("focus", show);
      b.addEventListener("click", () => {
        close();
        if (it.sub || it.search) fromBar(i, it);
        else it.act();
      });
      face.append(b);
      requestAnimationFrame(() => b.classList.add("in"));
      return b;
    });
  }

  function openDial(focus = false) {
    clearTimeout(timer);
    if (isOpen) return;
    isOpen = true;
    closeBar();
    at = -1;
    tell("repX", "point at a menu");
    point(0, INNER);
    pop.showPopover();
    const r = brand.getBoundingClientRect(), bar = brand.closest(".rx-menubar").getBoundingClientRect();
    pop.style.left = `${Math.max(8, Math.min(r.left + r.width / 2 - SIZE / 2, innerWidth - SIZE - 8))}px`;
    pop.style.top = `${bar.bottom + 6}px`;
    brand.setAttribute("aria-expanded", "true");
    play("menu");
    if (focus) sectors[0].focus();
  }

  function close() {
    clearTimeout(timer);
    if (!isOpen) return;
    isOpen = false;
    shut(pop);
    brand.setAttribute("aria-expanded", "false");
    for (const b of items) b.remove();
    items = [];
    at = -1;
    sectors.forEach((s) => s.classList.remove("hot"));
  }
  const later = () => { clearTimeout(timer); timer = setTimeout(close, 280); };

  // Resting on the name opens it; leaving both closes it, after a moment.
  brand.addEventListener("pointerenter", () => { clearTimeout(timer); timer = setTimeout(openDial, 120); });
  brand.addEventListener("pointerleave", () => { if (isOpen) later(); else clearTimeout(timer); });
  brand.addEventListener("click", () => (isOpen ? close() : openDial()));
  brand.addEventListener("keydown", (e) => { if (["Enter", " ", "ArrowDown"].includes(e.key)) { e.preventDefault(); openDial(true); } });
  pop.addEventListener("pointerenter", () => clearTimeout(timer));
  pop.addEventListener("pointerleave", later);
  addEventListener("pointerdown", (e) => { if (isOpen && !e.target.closest?.(".rx-radial, .rx-menubar .brand")) close(); }, { capture: true });
  addEventListener("blur", () => close());

  // Round the ring with the arrows; Enter goes out to the commands and runs
  // one; Escape comes back in, then closes. A letter picks a menu.
  addEventListener("keydown", (e) => {
    if (!isOpen || e.key === "Tab" || e.ctrlKey || e.metaKey) return;
    const step = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 }[e.key];
    const onItem = items.includes(document.activeElement);
    if (step && onItem) {
      const live = items.filter((b) => !b.disabled);
      live[(live.indexOf(document.activeElement) + step + live.length) % live.length]?.focus();
    } else if (step) {
      sectors[((at < 0 ? -1 : at) + step + sectors.length) % sectors.length].focus();
    } else if (e.key === "Escape") {
      if (onItem) sectors[at].focus();
      else { close(); brand.focus(); }
    } else if (e.key === "Enter" || e.key === " ") {
      (onItem ? document.activeElement : sectors[Math.max(0, at)]).click();
    } else if (e.key.length === 1) {
      const k = menus.findIndex((m) => m.letter === e.key.toLowerCase());
      if (k >= 0) sectors[k].focus();
    } else return;
    e.preventDefault();
    e.stopImmediatePropagation();
  }, { capture: true });

  return { close };
}
