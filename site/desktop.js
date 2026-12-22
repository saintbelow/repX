// Shared display, storage and window controls for repX's pages.

import { startSound } from "./sound.js";
import { attachPicker, find as findTheme, onTheme, setTheme, startThemes } from "./theme.js";
import { calm, enter, flip, flowTabs, icon, pointerLight, tips } from "./liquid.js";
import { DEFAULT } from "./themes.js";

const $ = (id) => document.getElementById(id);

/** Build an element. String children become text nodes, never markup. */
function h(tag, props = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (v == null || v === false) continue;
    if (k === "class") el.className = v;
    else if (k === "dataset") Object.assign(el.dataset, v);
    else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

// Browser storage is a per-viewer convenience only; it may be unavailable.
const store = {
  get(k) {
    try {
      return localStorage.getItem(k);
    } catch {
      return null;
    }
  },
  set(k, v) {
    try {
      localStorage.setItem(k, v);
    } catch {
      /* private mode / blocked: theme just won't persist */
    }
  },
};

// ---------- theme ----------
// Themes, palettes and the picker are shared with the workspace (theme.js is
// generated from design/). The choice is stored where the workspace page also
// looks, so both always match.

const LOOK = "repx-look";
/** Graph views redraw with the theme's colors (they read CSS variables). */
const graphViews = new Set();
const look = (() => {
  try {
    return JSON.parse(store.get(LOOK)) || {};
  } catch {
    return {};
  }
})();
onTheme(() => {
  for (const v of graphViews) v.redraw();
});
// Theme and sound choices share one record, and neither overwrites the other.
let kept = look;
const remember = (s) => { kept = { ...kept, ...s }; store.set(LOOK, JSON.stringify(kept)); };
startThemes({ theme: look.theme, effects: look.effects, save: remember }, DEFAULT.site);
startSound({ ...look, save: remember });
if ($("themes")) attachPicker($("themes"));

/** Choose a palette by full or short name; "auto" goes back to the default. */
function applyTheme(name) {
  const id = name === "auto" ? null : findTheme(name);
  if (!id && name !== "auto") return false;
  setTheme(id);
  return true;
}

// ---------- FX switchboard ----------
// Each effect is an attribute on <html> (data-scan / data-glow / data-refresh
// / data-motion = on|off) that the stylesheet keys on. Defaults follow the
// OS: reduced motion turns off motion + refresh band, increased contrast
// turns off scanlines + glow. Choices persist per viewer.

const FX_KEYS = ["scan", "glow", "refresh", "motion"];

function fxDefaults() {
  const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
  const contrast = matchMedia("(prefers-contrast: more)").matches;
  return { scan: !contrast, glow: !contrast, refresh: !reduce, motion: !reduce };
}

const fx = (() => {
  let saved = {};
  try {
    saved = JSON.parse(store.get("repx-fx") || "{}") || {};
  } catch {
    saved = {};
  }
  return { ...fxDefaults(), ...saved };
})();

function applyFx() {
  for (const k of FX_KEYS) document.documentElement.dataset[k] = fx[k] ? "on" : "off";
  for (const box of document.querySelectorAll("[data-fx]")) box.checked = !!fx[box.dataset.fx];
  for (const v of graphViews) v.redraw();
}

function setFx(changes) {
  Object.assign(fx, changes);
  store.set("repx-fx", JSON.stringify(fx));
  applyFx();
}

for (const box of document.querySelectorAll("[data-fx]")) {
  box.addEventListener("change", () => setFx({ [box.dataset.fx]: box.checked }));
}
for (const b of document.querySelectorAll("[data-fx-all]")) {
  b.addEventListener("click", () => setFx(Object.fromEntries(FX_KEYS.map((k) => [k, b.dataset.fxAll === "on"]))));
}
applyFx();

/** Smooth scrolling only while motion is on. */
const scrollMode = () => (calm() ? "auto" : "smooth");

// ---------- windows ----------
// Progressive enhancement: each <section class="win"> gets a title bar with
// [_] minimize (roll up), [□] maximize (fill the screen; Esc restores) and
// [×] close, plus a chip in the taskbar to bring it back. Minimized/closed
// states persist per viewer.

const windows = [];
const windowStore = document.documentElement.dataset.windowStore || "repx-windows";
const winSaved = (() => {
  try {
    return JSON.parse(store.get(windowStore) || "{}") || {};
  } catch {
    return {};
  }
})();

function stateOf(w) {
  if (w.el.hidden) return "closed";
  if (w.el.classList.contains("max")) return "max";
  return w.el.classList.contains("min") ? "min" : "open";
}

function persistWindows() {
  const s = {};
  for (const w of windows) {
    const st = stateOf(w);
    if (st === "min" || st === "closed") s[w.id] = st;
  }
  store.set(windowStore, JSON.stringify(s));
}

/** Canvases need a new size after their window changes shape. */
function relayout() {
  setTimeout(() => {
    for (const v of graphViews) {
      v.resize();
      v.fit();
    }
  }, 0);
}

function button(w, act) {
  return w.el.querySelector(`.wbtn[data-act="${act}"]`);
}

function setMin(w, on, save = true) {
  if (on && w.el.classList.contains("max")) setMax(w, false);
  const body = w.el.querySelector(":scope > .win-body");
  w.el.classList.toggle("min", on);
  if (save && !on) enter(body, { y: -14 });
  const b = button(w, "min");
  b.replaceChildren(icon(on ? "down" : "minus"));
  b.title = on ? "Restore" : "Minimize";
  b.setAttribute("aria-label", `${on ? "Restore" : "Minimize"} ${w.short}`);
  b.setAttribute("aria-expanded", String(!on));
  if (!on) relayout();
  if (save) persistWindows();
  renderTaskbar();
}

function setMax(w, on) {
  if (on) {
    for (const o of windows) if (o !== w && o.el.classList.contains("max")) setMax(o, false);
    w.el.hidden = false;
    w.el.classList.remove("min");
  }
  flip(w.el, () => w.el.classList.toggle("max", on));
  document.body.classList.toggle("has-max", windows.some((o) => o.el.classList.contains("max")));
  const b = button(w, "max");
  b.replaceChildren(icon(on ? "similar" : "maximize"));
  b.title = on ? "Restore size" : "Maximize";
  b.setAttribute("aria-label", `${on ? "Restore size of" : "Maximize"} ${w.short}`);
  b.setAttribute("aria-pressed", String(on));
  relayout();
  renderTaskbar();
  if (on) b.focus({ preventScroll: true });
}

function setClosed(w, on, save = true) {
  if (on && w.el.classList.contains("max")) setMax(w, false);
  w.el.hidden = on;
  if (save && !on) enter(w.el, { y: 40 });
  if (!on) relayout();
  if (save) persistWindows();
  renderTaskbar();
}

/** Open (and un-minimize) a window, scroll to it, and focus its chrome. */
function showWindow(id, focusSel) {
  const w = windows.find((x) => x.id === id);
  if (!w) return;
  if (stateOf(w) === "closed") setClosed(w, false);
  if (stateOf(w) === "min") setMin(w, false);
  if (stateOf(w) !== "max") w.el.scrollIntoView({ block: "start", behavior: scrollMode() });
  const target = focusSel ? w.el.querySelector(focusSel) : button(w, "min");
  if (target) target.focus({ preventScroll: true });
}

/** Make sure a window is visible without moving focus (used by flows). */
function ensureOpen(id) {
  const w = windows.find((x) => x.id === id);
  if (!w) return;
  if (stateOf(w) === "closed") setClosed(w, false);
  if (stateOf(w) === "min") setMin(w, false);
}

function renderTaskbar() {
  const bar = $("taskbar");
  if (!bar) return;
  bar.replaceChildren(
    ...windows.map((w) => {
      const st = stateOf(w);
      const chip = h(
        "button",
        { type: "button", class: "task", "data-win": w.id, "data-state": st, title: `${w.label} — ${st}`, "aria-label": `${w.short} window, ${st}` },
        w.label.replace(" · ", " "),
      );
      chip.addEventListener("click", () => (stateOf(w) === "max" ? setMax(w, false) : showWindow(w.id)));
      return chip;
    }),
  );
}

function initWindows() {
  for (const el of document.querySelectorAll("section.win")) {
    const title = el.querySelector(":scope > .win-title");
    if (!title) continue;
    const label = title.textContent.replace(/[[\]]/g, "").trim(); // "1 · INSPECT"
    const short = label.split("·").pop().trim();
    const body = h("div", { class: "win-body", id: `${el.id}-body` });
    for (const node of [...el.childNodes]) if (node !== title) body.append(node);
    const w = { el, id: el.id, label, short };
    const mk = (act, text, name, extra = {}) =>
      h("button", { type: "button", class: "wbtn", "data-act": act, title: name, "aria-label": `${name} ${short}`, ...extra }, text);
    const ctl = h(
      "span",
      { class: "win-ctl", role: "group", "aria-label": `${short} window controls` },
      mk("min", icon("minus"), "Minimize", { "aria-expanded": "true", "aria-controls": body.id }),
      mk("max", icon("maximize"), "Maximize", { "aria-pressed": "false" }),
      mk("close", icon("close"), "Close"),
    );
    el.append(h("div", { class: "win-bar" }, title, ctl), body);
    ctl.addEventListener("click", (e) => {
      const act = e.target.closest("[data-act]")?.dataset.act;
      if (act === "min") setMin(w, !el.classList.contains("min"));
      else if (act === "max") setMax(w, !el.classList.contains("max"));
      else if (act === "close") {
        setClosed(w, true);
        document.querySelector(`.task[data-win="${w.id}"]`)?.focus();
      }
    });
    title.addEventListener("dblclick", () => setMax(w, !el.classList.contains("max")));
    windows.push(w);
    if (winSaved[w.id] === "min") setMin(w, true, false);
    else if (winSaved[w.id] === "closed") setClosed(w, true, false);
  }
  renderTaskbar();
}

initWindows();
tips();
pointerLight();
for (const box of document.querySelectorAll(".tabs, .menubar nav, .fn-show")) flowTabs(box);


document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && !e.defaultPrevented) {
    const maxed = windows.find((w) => w.el.classList.contains("max"));
    if (maxed) {
      setMax(maxed, false);
      e.preventDefault();
    }
  }
});

export { $, h, store, fx, FX_KEYS, applyTheme, setFx, graphViews, scrollMode, ensureOpen, showWindow };
