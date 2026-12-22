// Sounds, shared by the workspace and the website. Nothing is recorded: each
// sound is made by the browser from the numbers in sounds.json, for the theme
// on screen. Retro themes start with sound on; Modern starts quiet.
import { SOUNDS } from "./sounds.js";

const root = document.documentElement;
let ctx = null, out = null, hiss = null;
/** true or false once a person chooses; null follows the theme. */
let chosen = null, volume = SOUNDS.volume, typing = false, save = () => {}, live = 0;
const last = new Map();

const theme = () => root.dataset.theme || "modern";
/** Whether sounds play now. */
export const soundOn = () => chosen ?? !!SOUNDS.on[theme()];
export const soundVolume = () => volume;
export const typingClicks = () => typing;

/** Browsers let a page make sound only after a person has done something. */
function wake(asked = false) {
  if (!soundOn() && !asked) return;
  if (ctx) { if (ctx.state === "suspended") ctx.resume(); return; }
  const Audio = window.AudioContext || window.webkitAudioContext;
  if (!Audio) return;
  ctx = new Audio();
  out = ctx.createGain();
  out.gain.value = volume;
  out.connect(ctx.destination);
  // One second of noise, the same every time, for clicks, drives and relays.
  hiss = ctx.createBuffer(1, ctx.sampleRate, ctx.sampleRate);
  const d = hiss.getChannelData(0);
  let s = 0x2545f491;
  for (let i = 0; i < d.length; i++) { s ^= s << 13; s ^= s >>> 17; s ^= s << 5; d[i] = (s >>> 0) / 2147483648 - 1; }
}

function voice(v, t) {
  const end = t + v.ms / 1000, rise = Math.max(0.001, Math.min((v.a ?? 2) / 1000, v.ms / 2000));
  let src;
  if (v.w === "noise") {
    src = ctx.createBufferSource();
    src.buffer = hiss;
    src.loop = true;
  } else {
    src = ctx.createOscillator();
    src.type = v.w;
    src.frequency.setValueAtTime(v.f, t);
    if (v.to) src.frequency.exponentialRampToValueAtTime(v.to, end);
  }
  const g = ctx.createGain();
  g.gain.setValueAtTime(0.0001, t);
  g.gain.linearRampToValueAtTime(v.g, t + rise);
  g.gain.exponentialRampToValueAtTime(0.0001, end);
  let tail = src;
  for (const [type, f] of [["highpass", v.hp], ["lowpass", v.lp]]) {
    if (!f) continue;
    const q = ctx.createBiquadFilter();
    q.type = type;
    q.frequency.value = f;
    tail.connect(q);
    tail = q;
  }
  tail.connect(g);
  g.connect(out);
  live++;
  src.onended = () => { live--; g.disconnect(); };
  src.start(t);
  src.stop(end + 0.02);
}

function sound(voices) {
  if (!ctx || ctx.state !== "running") return;
  const t0 = ctx.currentTime + 0.005;
  for (const v of voices) {
    for (let r = 0; r < (v.rep || 1); r++) voice(v, t0 + ((v.at || 0) + r * (v.gap || 0)) / 1000);
  }
}

/** Play one sound from the catalog, by its name there. */
export function play(name) {
  const e = SOUNDS.events[name];
  if (!e || !soundOn() || (e.optional && !typing)) return;
  wake();
  // A key held down, or a needle sweeping, mustn't turn into a buzz.
  const now = performance.now();
  if (now - (last.get(name) ?? -1e9) < 45 || live > 24) return;
  last.set(name, now);
  sound(e[theme()] ?? e.modern);
}

/** Play a sound as a theme makes it, because a person asked to hear it, even
    with sound off. For the catalog. */
export function preview(name, look) {
  const e = SOUNDS.events[name];
  if (!e) return;
  wake(true);
  if (ctx?.state === "suspended") ctx.resume().then(() => sound(e[look] ?? [])); else sound(e[look] ?? []);
}

function show() {
  const on = soundOn();
  for (const b of document.querySelectorAll("[data-sound-box]")) b.checked = on;
  for (const b of document.querySelectorAll("[data-typing-box]")) b.checked = typing;
  for (const r of document.querySelectorAll("[data-volume]")) r.value = Math.round(volume * 100);
  for (const b of document.querySelectorAll("[data-sound-button]")) {
    b.setAttribute("aria-pressed", String(on));
    b.title = on ? "Sound on (click to mute)" : "Sound off (click to turn on)";
    b.dataset.on = on ? "on" : "off";
  }
}

const keep = () => save({ ...(chosen === null ? {} : { sound: chosen }), volume: Math.round(volume * 100), typing });

/** `on` is true or false, or null to follow the theme. */
export function setSound(on) {
  chosen = on;
  wake();
  show();
  keep();
  play("toggle");
}
export function setVolume(v) {
  volume = Math.min(1, Math.max(0, v));
  if (out) out.gain.setTargetAtTime(volume, ctx.currentTime, 0.02);
  show();
  keep();
}
export function setTyping(on) {
  typing = on;
  show();
  keep();
}

/** `store.save({sound, volume, typing})` keeps a choice. Volume is a percentage. */
export function startSound(store = {}) {
  save = store.save || (() => {});
  chosen = typeof store.sound === "boolean" ? store.sound : null;
  if (typeof store.volume === "number") volume = Math.min(1, Math.max(0, store.volume / 100));
  typing = store.typing === true;
  show();
}

// Every control sounds without being wired one by one. An element can name
// its own sound with data-sound, or data-sound="" for none.
addEventListener("pointerdown", wake, { capture: true });
addEventListener("keydown", (e) => {
  wake();
  if (typing && e.key.length === 1 && e.target.matches?.("input:not([type=checkbox], [type=radio], [type=range]), textarea")) play("key");
}, { capture: true });
addEventListener("click", (e) => {
  const t = e.target.closest?.("[data-sound], button, [role=tab], [role=menuitem], summary, a[href]");
  if (!t || t.disabled) return;
  if (t.dataset.sound !== undefined) { if (t.dataset.sound) play(t.dataset.sound); return; }
  play(t.matches("[role=tab]") ? "tab" : t.matches("[role=menuitem]") ? "choose" : "click");
}, { capture: true });
addEventListener("change", (e) => {
  if (e.target.matches?.("input[type=checkbox]:not([data-sound-box])")) play("toggle");
}, { capture: true });
// Following the theme, a new theme can mean sound on or off.
new MutationObserver(show).observe(root, { attributes: true, attributeFilter: ["data-theme"] });

/** A speaker button that mutes and unmutes. */
export function soundButton(icon) {
  const b = document.createElement("button");
  b.type = "button";
  b.className = "rx-sound";
  b.dataset.soundButton = "";
  b.dataset.sound = "";
  b.setAttribute("aria-label", "Sound");
  b.append(icon("sound", "on"), icon("mute", "off"));
  b.addEventListener("click", () => setSound(!soundOn()));
  queueMicrotask(show);
  return b;
}

/** Sound controls for a settings panel: on or off, volume, typing clicks. */
export function soundControls(icon) {
  const box = document.createElement("div");
  box.className = "rx-soundset";
  const tick = (label, pic, key, set) => {
    const l = document.createElement("label"), i = document.createElement("input");
    i.type = "checkbox";
    i.dataset[key] = "";
    i.addEventListener("change", () => set(i.checked));
    l.append(i, icon(pic), label);
    return l;
  };
  const vol = document.createElement("input"), lv = document.createElement("label");
  vol.type = "range"; vol.min = "0"; vol.max = "100"; vol.step = "5"; vol.dataset.volume = "";
  vol.setAttribute("aria-label", "Volume");
  vol.addEventListener("input", () => setVolume(vol.valueAsNumber / 100));
  vol.addEventListener("change", () => play("click"));
  lv.className = "vol";
  lv.append(icon("sound"), vol);
  box.append(tick("Sound", "sound", "soundBox", setSound), lv, tick("Typing clicks", "keyboard", "typingBox", setTyping));
  queueMicrotask(show);
  return box;
}
