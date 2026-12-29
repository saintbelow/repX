// The page in a desktop program's window: `repx app`. What a browser would do
// (its own menu, reload, printing, selecting labels, dragging links out) is
// turned off, and the program around the window, its host, is told what it
// needs. The messages both ways are set out in crates/repx-cli/src/app.rs. In
// a browser, `repx gui`, this file does nothing.

/** The page is in a desktop window. */
export const DESKTOP = new URLSearchParams(location.search).has("desktop");
const HOST = DESKTOP ? window.webkit?.messageHandlers?.repx : null;
/** The window's own program can be talked to, as on a Mac. */
export const hosted = !!HOST;
/** Tell the host something. */
export const post = (what, more = {}) => HOST?.postMessage(JSON.stringify({ do: what, ...more }));

const root = document.documentElement;
const FIELD = 'input:not([type=checkbox], [type=radio], [type=range], [type=button], [type=submit], [type=color], [type=file]), textarea, [contenteditable="true"]';
/** The text field an event is in, if any. */
const fieldOf = (e) => e.target.closest?.(FIELD);

/** Names in a program aren't words to check or correct. */
const PLAIN = { spellcheck: "false", autocorrect: "off", autocapitalize: "off", autocomplete: "off", writingsuggestions: "false" };
function plain(node) {
  if (node.nodeType !== 1) return;
  for (const f of [...(node.matches(FIELD) ? [node] : []), ...node.querySelectorAll(FIELD)]) for (const [k, v] of Object.entries(PLAIN)) if (f.getAttribute(k) !== v) f.setAttribute(k, v);
}

/** Buttons and links keep the arrow: the hand is a web page's. */
function arrows() {
  const walk = (rules) => { for (const r of rules) { if (r.style?.cursor === "pointer") r.style.cursor = "default"; if (r.cssRules) walk(r.cssRules); } };
  for (const s of document.styleSheets) try { walk(s.cssRules); } catch { /* still loading */ }
}

/** Keys a browser has uses for. The page's commands have had their turn. */
function browserKey(e) {
  const k = e.key.toLowerCase(), main = e.ctrlKey || e.metaKey;
  if (k === "f5" || k === "browserback" || k === "browserforward" || k === "browserrefresh") return true;
  if (e.altKey && !main && (k === "arrowleft" || k === "arrowright")) return !fieldOf(e);
  return main && ["r", "p", "f", "g", "u", "j", "d", "l", "[", "]", "+", "=", "-", "0"].includes(k);
}

/** Files made here are saved by the host, which asks where. */
const made = new Map();
function saving() {
  const make = URL.createObjectURL.bind(URL), drop = URL.revokeObjectURL.bind(URL);
  URL.createObjectURL = (b) => { const u = make(b); if (b instanceof Blob) made.set(u, b); return u; };
  URL.revokeObjectURL = (u) => { made.delete(u); drop(u); };
  const click = HTMLAnchorElement.prototype.click;
  HTMLAnchorElement.prototype.click = function () { if (!save(this)) click.call(this); };
}
function save(a) {
  const blob = a.hasAttribute("download") && made.get(a.href);
  if (!blob) return false;
  const r = new FileReader();
  r.onload = () => post("save", { name: a.download, data: String(r.result).split(",")[1] || "" });
  r.readAsDataURL(blob);
  return true;
}

/** What the host may ask of the page, once `serveHost` has filled it in. */
const asked = {};

if (DESKTOP) {
  root.dataset.desktop = hosted ? "mac" : "window";
  const css = document.createElement("link");
  css.rel = "stylesheet";
  css.href = "native.css";
  document.head.append(css);

  // The page's own menus have had their turn by the time this hears of it.
  addEventListener("contextmenu", (e) => { if (!fieldOf(e)) e.preventDefault(); });
  addEventListener("keydown", (e) => { if (!e.defaultPrevented && browserKey(e)) e.preventDefault(); });
  addEventListener("dragstart", (e) => { if (!e.target.closest?.('[draggable="true"]')) e.preventDefault(); });
  // A middle click opens nothing, and links go through the host.
  addEventListener("auxclick", (e) => { if (e.target.closest?.("a")) e.preventDefault(); });
  addEventListener("click", (e) => {
    const a = e.target.closest?.("a[href]");
    if (!a || !hosted) return;
    if (save(a)) return e.preventDefault();
    if (/^https?:/.test(a.href) && !a.href.startsWith(location.origin)) { e.preventDefault(); post("link", { url: a.href }); }
  });
  // Pinching zooms what can zoom, a graph, and never the page.
  let pinch = 1;
  addEventListener("gesturestart", (e) => { e.preventDefault(); pinch = 1; }, { passive: false });
  addEventListener("gesturechange", (e) => {
    e.preventDefault();
    const by = Math.log(e.scale / pinch) * -100;
    pinch = e.scale;
    e.target.dispatchEvent(new WheelEvent("wheel", { deltaY: by, ctrlKey: true, clientX: e.clientX, clientY: e.clientY, bubbles: true, cancelable: true }));
  }, { passive: false });
  addEventListener("gestureend", (e) => e.preventDefault(), { passive: false });

  const tidy = () => { plain(document.body); arrows(); };
  addEventListener("DOMContentLoaded", tidy);
  addEventListener("load", tidy);
  document.addEventListener("load", (e) => { if (e.target.rel === "stylesheet") arrows(); }, true);
  if (document.body) tidy();
  new MutationObserver((all) => { for (const m of all) for (const n of m.addedNodes) plain(n); }).observe(root, { childList: true, subtree: true });
  if (hosted) {
    saving();
    window.repxHost = asked;
    Object.assign(asked, { frame, proxy });
    if (document.body) titleBar(); else addEventListener("DOMContentLoaded", titleBar);
  }
}

// ---- the title bar: the page's top row ----

let framed = null, tellState = () => {};
/** The window's buttons take `left` points of the row, or none in full screen. */
function frame(f) {
  framed = f;
  root.style.setProperty("--host-left", f.left + "px");
  root.toggleAttribute("data-full", f.full);
  proxyAt();
}
/** The row's empty parts are the window's to drag. */
const ROW = "#bar, [data-titlebar]";
const BUSY = "button, input, select, textarea, a, label, summary, canvas, [role=button], [role=tab], [tabindex]";
function titleBar() {
  addEventListener("mousedown", (e) => {
    if (e.button !== 0 || e.ctrlKey || !e.target.closest?.(ROW) || e.target.closest(BUSY)) return;
    post(e.detail === 2 ? "double" : "drag");
  });
  const watch = new ResizeObserver(proxyAt);
  for (const x of [document.body, document.getElementById("file")]) if (x) watch.observe(x);
  // The icon is the window's, over the page, so it goes while a dialog is up.
  new MutationObserver(proxyAt).observe(document.body, { subtree: true, attributes: true, attributeFilter: ["open"] });
}
/** Where the file's icon goes: the room kept before its name. */
let placed = "";
function proxyAt() {
  const r = document.getElementById("file")?.getBoundingClientRect(), kept = root.hasAttribute("data-proxy");
  const at = kept && r?.width ? { x: Math.round(r.left), middle: Math.round(r.top + r.height / 2), shown: !document.querySelector("dialog[open]") } : { x: 0, middle: 0, shown: false };
  if (JSON.stringify(at) !== placed) { placed = JSON.stringify(at); post("proxy", at); }
}
function proxy(on) {
  root.toggleAttribute("data-proxy", on);
  placed = ""; // the file may be another, in the same place
  proxyAt();
}

/** The theme's colours are on: the window takes them, and shows. */
let last = "";
export function look() {
  if (!hosted) return;
  const c = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
  c.fillStyle = getComputedStyle(document.body).backgroundColor;
  c.fillRect(0, 0, 1, 1);
  const [r, g, b] = c.getImageData(0, 0, 1, 1).data;
  const bg = "#" + [r, g, b].map((v) => v.toString(16).padStart(2, "0")).join("");
  if (bg !== last) post("look", { bg: (last = bg), dark: r * 0.3 + g * 0.6 + b * 0.1 < 128 });
}

/**
 * The page has started. `app` gives what the host asks for: `run(id)` a
 * command, `open(files)`, `full(on)`, `title()` of the open file, `said(text)` from saving a file,
 * `leave(all, windows)`, which asks before closing and answers whether to, and
 * `unsaved()`, whether closing now would lose something.
 */
export function serveHost(app, commands) {
  if (!hosted) return;
  const quiet = (f) => (...a) => { try { Promise.resolve(f(...a)).catch(() => {}); } catch { /* off just now */ } };
  const leave = (all) => (windows) => { post("asking"); quiet(app.leave)(all, windows, () => post(all ? "quit" : "close")); };
  Object.assign(asked, { run: quiet(app.run), open: quiet(app.open), said: app.said, close: leave(false), quit: leave(true) });
  asked.frame = (f) => { frame(f); app.full(f.full); };
  if (framed) app.full(framed.full);
  let told = "";
  tellState = () => { const s = { title: app.title(), unsaved: !!app.unsaved() }, now = JSON.stringify(s); if (now !== told) { told = now; post("state", s); } };
  setInterval(tellState, 1000);
  new MutationObserver(() => tellState()).observe(document.querySelector("title"), { childList: true });
  tellState();
  if (bar) tellMenus(); // with the analyst's keys, chosen since
  // The lines the Mac has its own of aren't counted, for its check.
  post("ready", { commands, lines: [...lines.keys()].filter((k) => !["about", "aboutHelp", "preferences", "quit"].includes(k)).length });
}

// ---- the program's own menu bar ----

/** What each line does, by the name the host knows it by, and how each was
    when the host last heard. */
let lines = new Map(), heard = {}, tree = "", bar = null, due = 0;
const off = (x) => { try { return !!x.off?.(); } catch { return true; } };
const on = (x) => { try { return !!x.on?.(); } catch { return false; } };

/** Give the host the menus, `all`, instead of drawing them in the page: false
    without a host to show them. `text` makes names from a file safe to show.
    A line is a command, a submenu, or null for a rule, as `menuBar` has them. */
export function hostMenus(all, text) {
  if (!hosted) return false;
  bar = { all, text };
  root.dataset.menus = "host";
  tellMenus();
  const field = () => post("field", { on: !!document.activeElement?.matches?.(FIELD) });
  addEventListener("focusin", field);
  addEventListener("focusout", () => setTimeout(field));
  asked.fresh = tellMenus;
  return true;
}

/** Soon after something was done, say which lines are on and off now. */
export function menusSoon() {
  if (bar) due ||= setTimeout(() => { due = 0; tellMenus(); tellState(); }, 150);
}

function tellMenus() {
  const now = new Map(), states = {};
  const walk = (items, path) => items.map((x, i) => {
    if (!x) return {};
    if (x.sub) return { name: bar.text(x.name), items: walk(typeof x.sub === "function" ? x.sub() : x.sub, `${path}/${i}`) };
    const ref = x.id || `${path}/${i}`, name = bar.text(x.name);
    now.set(ref, x);
    states[ref] = [off(x), on(x), name];
    // A command's name can follow its state (Show, Hide): it goes with that.
    return { ref, name: x.id ? "" : name, keys: x.keys || "" };
  });
  const menus = bar.all.map((m) => ({ name: m.name, items: walk(m.items, m.name) }));
  states.copy = [!bar.copy || off(bar.copy), false, ""];
  lines = now;
  const changed = Object.fromEntries(Object.entries(states).filter(([k, s]) => String(heard[k]) !== String(s)));
  heard = states;
  const shape = JSON.stringify(menus);
  // Names left out above are filled in where the host first needs them.
  if (shape !== tree) {
    tree = shape;
    const named = (items) => { for (const l of items) if (l.ref) l.name = states[l.ref][2]; else if (l.items) named(l.items); };
    for (const m of menus) named(m.items);
    post("states", { states });
    post("menus", { menus });
  } else if (Object.keys(changed).length) post("states", { states: changed });
}

/** Edit ▸ Copy when no field is being typed in: { act, off }. */
export function hostCopy(copy) { if (bar) bar.copy = copy; }

/** A menu line was picked: a command by its id, or a line of a list. */
export function picked(ref, run) {
  const x = lines.get(ref);
  if (ref === "copy") return bar.copy?.act();
  if (!x || x.id) return run(ref);
  if (!off(x)) return x.act();
}

/** Command-M, N, Q, H and W are the Mac's: the page's own keys don't hear them,
    and the menus do. Control with the same letter is repX's. */
if (hosted) addEventListener("keydown", (e) => {
  if (e.metaKey && !e.shiftKey && !e.ctrlKey && ["m", "n", "q", "h", "w", "`"].includes(e.key.toLowerCase())) e.stopImmediatePropagation();
}, true);
