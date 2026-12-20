// Theme choice, shared by the workspace and the website.
import { DEFAULT, THEMES } from "./themes.js";

const root = document.documentElement;
const light = matchMedia("(prefers-color-scheme: light)");
const all = THEMES.flatMap((t) => t.palettes);
const watchers = new Set();
let chosen = null, effects = true, save = () => {}, fallback = null;

/** Run `f` now and whenever colours change, for things drawn on a canvas. */
export const onTheme = (f) => { watchers.add(f); };
export const current = () => chosen || fallback || (light.matches ? DEFAULT.light : DEFAULT.dark);

function show() {
  const id = current();
  root.dataset.palette = id;
  root.dataset.effects = effects ? "on" : "off";
  // Last, and always: canvases outside this module watch this attribute.
  root.dataset.theme = id.split("/")[0];
  for (const b of document.querySelectorAll(".rx-chip")) b.setAttribute("aria-checked", String(b.dataset.id === chosen || (!chosen && b.dataset.id === "auto")));
  for (const b of document.querySelectorAll("[data-effects-box]")) b.checked = effects;
  for (const f of watchers) f(id);
}

/** `id` is "theme/palette", or null to follow the system. */
export function setTheme(id, quiet = false) {
  chosen = all.some((p) => p.id === id) ? id : null;
  show();
  if (!quiet) save({ theme: chosen, effects });
}
export function setEffects(on, quiet = false) {
  effects = on;
  show();
  if (!quiet) save({ theme: chosen, effects });
}
export const find = (word) => all.find((p) => p.id === word || p.id.endsWith("/" + word))?.id || null;

/** `store.save({theme, effects})` keeps a choice; `preset` is used until one is made. */
export function startThemes(store, preset = null) {
  save = store.save;
  fallback = preset;
  effects = store.effects ?? !matchMedia("(prefers-contrast: more)").matches;
  light.addEventListener("change", show);
  setTheme(store.theme, true);
}

function chip(id, label, swatch) {
  const b = document.createElement("button"), c = document.createElement("canvas"), s = document.createElement("span");
  b.type = "button"; b.className = "rx-chip"; b.dataset.id = id; b.setAttribute("role", "radio");
  // A miniature listing in the palette's own colours.
  c.width = 236; c.height = 60; c.setAttribute("aria-hidden", "true");
  const k = c.getContext("2d");
  const paint = (w, at, width) => { const [bg, ...ink] = w; k.fillStyle = bg; k.fillRect(at, 0, width, 60); for (let y = 0; y < 4; y++) { let x = at + 10 + (y % 2) * 14; for (let i = 0; i < 4 && x < at + width - 12; i++) { const n = 14 + ((y * 7 + i * 5) % 4) * 9; k.fillStyle = ink[(y * 3 + i) % ink.length]; k.fillRect(x, 9 + y * 12, Math.min(n, at + width - 10 - x), 5); x += n + 6; } } };
  if (id === "auto") { paint(all.find((p) => p.id === DEFAULT.dark).swatch, 0, 118); paint(all.find((p) => p.id === DEFAULT.light).swatch, 118, 118); } else paint(swatch, 0, 236);
  s.textContent = label;
  b.append(c, s);
  b.addEventListener("click", () => setTheme(id === "auto" ? null : id));
  return b;
}

/** Build the picker. It works by keyboard as ordinary buttons. */
export function picker() {
  const box = document.createElement("div");
  box.className = "rx-picker";
  for (const t of THEMES) {
    const f = document.createElement("fieldset"), l = document.createElement("legend"), b = document.createElement("b"), a = document.createElement("span"), set = document.createElement("div");
    b.textContent = t.label; a.textContent = t.about; set.className = "set"; set.setAttribute("role", "radiogroup"); set.setAttribute("aria-label", t.label);
    l.append(b, a); set.append(...t.palettes.map((p) => chip(p.id, p.label, p.swatch))); f.append(l, set); box.append(f);
  }
  const row = document.createElement("div"), l = document.createElement("label"), i = document.createElement("input");
  row.className = "row"; i.type = "checkbox"; i.dataset.effectsBox = ""; i.addEventListener("change", () => setEffects(i.checked));
  l.append(i, " Scanlines and glow (CRT)");
  const auto = chip("auto", "Follow system");
  row.append(l, auto); box.append(row);
  queueMicrotask(show);
  return box;
}

/** Show the picker under `button` when it is clicked. */
export function attachPicker(button) {
  const d = document.createElement("div");
  d.setAttribute("popover", "auto"); d.id = "rx-themes"; d.append(picker());
  d.style.cssText = "margin:0;padding:0;border:0;background:none;position:fixed;inset:auto;overflow:visible";
  document.body.append(d);
  button.addEventListener("click", () => {
    const r = button.getBoundingClientRect();
    d.style.top = Math.round(r.bottom + 8) + "px"; d.style.right = Math.max(12, Math.round(innerWidth - r.right)) + "px";
    d.togglePopover();
  });
}
