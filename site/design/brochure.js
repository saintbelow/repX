// The design page: every palette, icon and movement, taken from the same files
// the workspace uses, so this page can't drift from the product.
import { fluid } from "../fluid.js";
import { ICONS } from "../icons.js";
import { attachPopup, calm, enter, flowTabs, icon, menu, move, pointerLight, rise, Runner, stagger, tips, toast } from "../liquid.js";
import { preview, startSound } from "../sound.js";
import { SOUNDS } from "../sounds.js";
import { attachPicker, current, onTheme, setTheme, startThemes } from "../theme.js";
import { DEFAULT, THEMES } from "../themes.js";

const $ = (id) => document.getElementById(id);
const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null)); return e; };
const all = THEMES.flatMap((t) => t.palettes);
const store = { get: () => { try { return JSON.parse(localStorage.getItem("repx-look")) || {}; } catch { return {}; } }, save: (s) => { try { localStorage.setItem("repx-look", JSON.stringify(s)); } catch { /* storage is off */ } } };
const kept = store.get(), remember = (s) => store.save(Object.assign(kept, s));
startThemes({ ...kept, save: remember }, DEFAULT.site);
startSound({ ...kept, save: remember });
attachPicker($("themes"), { motionBox: true });

// ---- cover ----

const MATERIAL = { modern: "liquid", crt: "effects", analog: "clock" };
$("materials").append(...THEMES.map((t) => { const b = el("button", "material rx-lit", icon(MATERIAL[t.id]), el("b", "", t.label), el("span", "", t.about)); b.type = "button"; b.addEventListener("click", (e) => setTheme(t.palettes[0].id, false, [e.clientX || innerWidth / 2, e.clientY || 300])); return b; }));

// ---- palettes ----

const light = (h) => { const [r, g, b] = [1, 3, 5].map((i) => { const c = parseInt(h.slice(i, i + 2), 16) / 255; return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4; }); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
const contrast = (a, b) => { const [x, y] = [light(a), light(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
function swatch(p) {
  const c = p.colors, b = el("button", "swatch"), face = el("div", "face"), chips = el("div", "chips");
  b.type = "button"; b.dataset.id = p.id;
  face.style.background = c.panel; face.style.color = c.text;
  const word = (text, color) => { const s = el("span", "", text); s.style.color = c[color]; return s; };
  const head = el("b", "", p.label, el("small", "", `text ${contrast(c.text, c.panel).toFixed(1)}:1`));
  head.lastChild.style.color = c.dim;
  face.append(head, el("div", "", word("v1", "text"), " = ", word("hash_name", "call"), "(", word('"hello"', "str"), ");"), el("div", "", word("if", "kw"), " (v1 != ", word("0x1505", "num"), ") ", word("return", "ret"), "; ", word("// checked", "dim")), el("div", "", word("jne", "jump"), " ", word("loc_400020", "second"), "   ", word("← you are here", "accent")));
  for (const [name, hex] of Object.entries(c)) { const cell = el("span", "chipcell", name); cell.style.background = hex; cell.style.color = light(hex) > 0.28 ? "#000" : "#fff"; cell.title = `${name}  ${hex}`; chips.append(cell); }
  b.append(face, chips);
  b.addEventListener("click", (e) => setTheme(p.id, false, [e.clientX || innerWidth / 2, e.clientY || innerHeight / 2]));
  return b;
}
for (const t of THEMES) $("palette-list").append(el("h3", "family", t.label, el("span", "", `${t.palettes.length} palettes`)), el("div", "swatches", ...t.palettes.map(swatch)));

// ---- icons ----

function svgText(name) {
  const [d, t] = ICONS[name], s = THEMES.find((x) => x.id === document.documentElement.dataset.theme).shape;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="${s.stroke}" stroke-linecap="${s.cap}" stroke-linejoin="${s.join}">${t ? `<path d="${t}" fill="currentColor" fill-opacity="${s.tint}" stroke="none"/>` : ""}<path d="${d}"/></svg>`;
}
$("icon-list").append(...Object.keys(ICONS).map((n) => { const b = el("button", "icon-cell", icon(n), el("span", "", n)); b.type = "button"; b.dataset.name = n; b.addEventListener("click", () => navigator.clipboard?.writeText(svgText(n)).then(() => toast(`Copied ${n} as SVG`, { icon: n, kind: "good", ms: 2000 }), () => {})); return b; }));
$("icon-find").addEventListener("input", (e) => { const q = e.target.value.trim().toLowerCase(); for (const b of $("icon-list").children) b.hidden = !b.dataset.name.includes(q); });

// ---- sounds: the catalog ----

const voices = (v) => v.reduce((n, x) => n + (x.rep || 1), 0);
$("sound-list").append(...Object.entries(SOUNDS.events).map(([name, e]) => {
  const keys = THEMES.map((t) => {
    const v = e[t.id] || [], b = el("button", "rx-key", icon(v.length ? "sound" : "mute"), t.label);
    b.type = "button";
    b.dataset.sound = "";
    b.disabled = !v.length;
    b.title = v.length ? `${voices(v)} voice${voices(v) === 1 ? "" : "s"}: ${[...new Set(v.map((x) => x.w))].join(", ")}` : `${t.label} is silent here`;
    b.addEventListener("click", () => preview(name, t.id));
    return b;
  });
  return el("div", "sound-row", el("code", "", name), el("p", "", e.about, e.optional ? el("span", "dim", " Off unless typing clicks are on.") : null), el("div", "plays", ...keys));
}));

// ---- motion ----

for (const t of THEMES) {
  const [k, c] = t.motion.spring, w = Math.sqrt(k), z = c / (2 * w), d = w * Math.sqrt(1 - z * z), end = -Math.log(0.004) / (z * w);
  const at = (x) => 1 - Math.exp(-z * w * x) * (Math.cos(d * x) + ((z * w) / d) * Math.sin(d * x));
  const points = Array.from({ length: 80 }, (_, i) => `${(i / 79) * 200},${86 - at((end * i) / 79) * 62}`).join(" ");
  const NS = "http://www.w3.org/2000/svg", s = document.createElementNS(NS, "svg"), line = document.createElementNS(NS, "line"), curve = document.createElementNS(NS, "polyline");
  s.setAttribute("viewBox", "0 0 200 96"); s.setAttribute("preserveAspectRatio", "none"); s.setAttribute("aria-hidden", "true");
  for (const [a, v] of [["x1", 0], ["x2", 200], ["y1", 24], ["y2", 24]]) line.setAttribute(a, v);
  curve.setAttribute("points", points); s.append(line, curve);
  const ball = el("div", "ball"), box = el("div", "spring rx-lit", el("h3", "", t.label), s, ball, el("p", "", `stiffness ${k} · damping ${c} · ${Math.round(end * 1000)} ms`));
  const easing = `linear(${Array.from({ length: 40 }, (_, i) => at((end * i) / 39).toFixed(3)).join(", ")})`;
  const play = () => { if (!calm()) ball.animate([{ transform: "none" }, { transform: `translateX(${box.clientWidth - 60}px)` }], { duration: end * 1000, easing, fill: "forwards" }); };
  box.addEventListener("pointerenter", play);
  $("springs").append(box);
}
const sample = el("div", "pour-demo", el("h3", "rx-rise", icon("liquid"), "Poured"), el("p", "rx-rise", "The shape leaves the button as a drop, necks, and lets go. The content settles in after it."), el("p", "rx-rise", "Click anywhere else and it runs back."));
attachPopup($("demo-pour"), sample, { align: "left" });
for (const b of $("demo-tabs").querySelectorAll("button")) b.addEventListener("click", () => { for (const o of $("demo-tabs").querySelectorAll("button")) o.setAttribute("aria-pressed", String(o === b)); });
flowTabs($("demo-tabs"));
const code = ["movzx  edx, dl", "xor    rax, rdx", "imul   rax, rcx", "inc    rdi", "jne    loc_400020"], runner = new Runner($("demo-run"), "pc");
$("demo-run").append(...code.map((c) => el("div", "", c)));
let line = 0, visible = false;
runner.to(0);
new IntersectionObserver(([e]) => { visible = e.isIntersecting; }).observe($("demo-run"));
setInterval(() => { if (visible && !calm()) runner.to((line = (line + 1) % code.length) * 20); }, 620);
$("demo-toast").addEventListener("click", () => toast("Patched 0x400032. Your original file is unchanged.", { icon: "patch", kind: "good", action: { name: "Undo", act: () => toast("Undone", { icon: "undo", ms: 1800 }) } }));
const items = () => [{ icon: "right", name: "Follow", keys: "Enter", act() {} }, { icon: "xref", name: "References", keys: "x", act() {} }, null, { icon: "breakpoint", name: "Set breakpoint", keys: "F2", act() {} }, { icon: "invert", name: "Invert jump", act() {} }, { icon: "nop", name: "Remove instruction", off: true, act() {} }];
$("demo-menu").addEventListener("click", (e) => menu(e.currentTarget.getBoundingClientRect(), items(), "Example"));
$("demo-menu").closest(".demo").addEventListener("contextmenu", (e) => { e.preventDefault(); menu({ x: e.clientX, y: e.clientY }, items(), "Example"); });
$("demo-ink").addEventListener("click", (e) => { const i = all.findIndex((p) => p.id === current()), r = e.currentTarget.getBoundingClientRect(); setTheme(all[(i + 1) % all.length].id, false, [r.left + r.width / 2, r.top + r.height / 2]); });
for (const v of [0.35, 0.7, 0.95]) { const g = el("span", "rx-gauge"), s = el("span", "", g, `${Math.round(v * 100)}%`); g.style.setProperty("--v", v); $("gauges").append(s); }

onTheme((id) => { const p = all.find((p) => p.id === id), t = THEMES.find((t) => t.palettes.includes(p)); $("now").textContent = `${t.label} · ${p.label}`; for (const b of document.querySelectorAll(".swatch")) b.setAttribute("aria-pressed", String(b.dataset.id === id)); });
fluid($("hero-fluid"));
tips();
pointerLight();
flowTabs($("sections"));
const links = new Map([...document.querySelectorAll("#sections a")].map((a) => [a.hash.slice(1), a]));
const reading = new IntersectionObserver((list) => { for (const e of list) if (e.isIntersecting) for (const [id, a] of links) { if (id === e.target.id) a.setAttribute("aria-current", "true"); else a.removeAttribute("aria-current"); } }, { rootMargin: "-35% 0px -60% 0px" });
for (const id of links.keys()) reading.observe($(id));
reading.observe(document.querySelector(".cover"));
stagger(document.querySelectorAll(".cover > *:not(.materials)"), 90, { y: 34 });
stagger($("materials").children, 100, { y: 60, delay: 260 });
rise(document.querySelectorAll(".sheet > h2, .swatch, .spring, .demo, .parts > div, .specimen"), 45);
enter($("icon-list"), { y: 0 });
move(document.querySelector(".cover-mark"), [{ transform: "rotate(-90deg) scale(.5)" }, { transform: "none" }]);
