// Theme choice, shared by the workspace and the website.
import { attachPopup, icon, wave } from "./liquid.js";
import { soundControls } from "./sound.js";
import { DEFAULT, THEMES } from "./themes.js";

const root = document.documentElement;
const light = matchMedia("(prefers-color-scheme: light)");
// Asking the system for more contrast picks the high-contrast palette, until one is chosen.
const more = matchMedia("(prefers-contrast: more)");
const all = THEMES.flatMap((t) => t.palettes);
const watchers = new Set();
let shown = false, chosen = null, effects = true, motion = null, save = () => {}, fallback = null;

/** Run `f` now and whenever colours change, for things drawn on a canvas. */
export const onTheme = (f) => { watchers.add(f); if (shown) f(current()); };
export const current = () => chosen || fallback || (more.matches && DEFAULT.contrast) || (light.matches ? DEFAULT.light : DEFAULT.dark);

function show() {
  const id = current();
  root.dataset.palette = id;
  root.dataset.effects = effects ? "on" : "off";
  if (motion !== null) root.dataset.motion = motion ? "on" : "off";
  // Last, and always: canvases outside this module watch this attribute.
  root.dataset.theme = id.split("/")[0];
  for (const b of document.querySelectorAll(".rx-chip")) b.setAttribute("aria-checked", String(b.dataset.id === chosen || (!chosen && b.dataset.id === "auto")));
  for (const b of document.querySelectorAll("[data-effects-box]")) b.checked = effects;
  for (const b of document.querySelectorAll("[data-motion-box]")) b.checked = motion ?? !matchMedia("(prefers-reduced-motion: reduce)").matches;
  shown = true;
  for (const f of watchers) f(id);
}

const keep = () => save({ theme: chosen, effects, ...(motion === null ? {} : { motion }) });

/** `id` is "theme/palette", or null to follow the system. The new look spreads
    from `at`, a point on screen. */
export function setTheme(id, quiet = false, at = null) {
  chosen = all.some((p) => p.id === id) ? id : null;
  if (quiet) return show();
  wave(show, at);
  keep();
}
export function setMotion(on) {
  motion = on;
  show();
  keep();
}
export function setEffects(on, quiet = false) {
  effects = on;
  show();
  if (!quiet) keep();
}
export const find = (word) => all.find((p) => p.id === word || p.id.endsWith("/" + word))?.id || null;

/** `store.save({theme, effects})` keeps a choice; `preset` is used until one is made. */
export function startThemes(store, preset = null) {
  save = store.save;
  fallback = preset;
  motion = store.motion ?? null;
  effects = store.effects ?? !matchMedia("(prefers-contrast: more)").matches;
  light.addEventListener("change", show);
  more.addEventListener("change", show);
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
  b.addEventListener("click", (e) => { const r = b.getBoundingClientRect(); setTheme(id === "auto" ? null : id, false, e.clientX ? [e.clientX, e.clientY] : [r.left + r.width / 2, r.top + r.height / 2]); });
  return b;
}

/** Build the picker. It works by keyboard as ordinary buttons. */
export function picker({ motionBox = false } = {}) {
  const box = document.createElement("div");
  box.className = "rx-picker";
  for (const t of THEMES) {
    const f = document.createElement("fieldset"), l = document.createElement("legend"), b = document.createElement("b"), a = document.createElement("span"), set = document.createElement("div");
    b.textContent = t.label; a.textContent = t.about; set.className = "set"; set.setAttribute("role", "radiogroup"); set.setAttribute("aria-label", t.label);
    l.append(b, a); set.append(...t.palettes.map((p) => chip(p.id, p.label, p.swatch))); f.append(l, set); box.append(f);
  }
  const row = document.createElement("div"), boxes = document.createElement("div");
  const tick = (name, pic, key, set) => { const l = document.createElement("label"), i = document.createElement("input"); i.type = "checkbox"; i.dataset[key] = ""; i.addEventListener("change", () => set(i.checked)); l.append(i, icon(pic), name); return l; };
  row.className = "row"; boxes.className = "boxes";
  boxes.append(tick("Scanlines and glow (CRT)", "effects", "effectsBox", setEffects));
  if (motionBox) boxes.append(tick("Liquid motion", "liquid", "motionBox", setMotion));
  row.append(boxes, chip("auto", "Follow system")); box.append(row, soundControls(icon));
  queueMicrotask(show);
  return box;
}

/** Show the picker when `button` is pressed. */
export const attachPicker = (button, how) => attachPopup(button, picker(how), { cls: "rx-themes" });
