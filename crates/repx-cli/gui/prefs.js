// Preferences: one window with a page for each kind of choice, in place of
// the theme popover. Appearance shows a live preview of every palette; the
// keyboard page switches between repX's keys and IDA's, Ghidra's or x64dbg's,
// and lets any command's key be changed.
import { enter, icon, openDialog } from "./liquid.js";
import { keys } from "./menubar.js";
import { soundControls } from "./sound.js";
import { setEffects, setMotion, setTheme } from "./theme.js";
import { THEMES } from "./themes.js";

const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null)); return e; };
const root = document.documentElement;

/** A few lines of listing and pseudo-C, drawn in whatever palette holds them. */
function sample() {
  const line = (...parts) => el("div", "", ...parts.map(([t, c]) => el("span", c || "", t)));
  return el("div", "pv-code",
    el("div", "pv-head", el("b", "", "parse_header"), el("span", "dim", "0x401220 · 38 instructions")),
    el("div", "pv-split",
      el("div", "pv-listing",
        line(["401220  ", "a"], ["push    ", "m"], ["rbp", ""]),
        line(["401224  ", "a"], ["cmp     ", "m"], ["dword ptr [rdi+0x8], ", ""], ["0x10", "num"]),
        line(["401228  ", "a"], ["jb      ", "m branch"], ["loc_401260", "label"]),
        line(["40122a  ", "a"], ["lea     ", "m"], ["rsi, ", ""], ['"magic"', "str"]),
        line(["401231  ", "a"], ["call    ", "m call"], ["memcmp", "call"]),
        line(["401236  ", "a"], ["ret", "m return"])),
      el("div", "pv-pseudo",
        line(["int ", "kw"], ["parse_header(", ""], ["struct hdr ", "kw"], ["*h)", ""]),
        line(["{", ""]),
        line(["  if ", "kw"], ["(h->len < ", ""], ["0x10", "num"], [")", ""]),
        line(["    return ", "kw"], ["-1", "num"], [";", ""]),
        line(["  return ", "kw"], ["memcmp", "call"], ["(h->tag, ", ""], ['"magic"', "str"], [", ", ""], ["5", "num"], [");", ""]),
        line(["}", ""]))));
}

export class Prefs {
  /**
   * `ui` gives: keymap(), setKeymap(id), KEYMAPS, commands(), custom keys
   * via customKey(id, key), codeSize(), zoom(d), toolbars [[id, label]],
   * toolbarShown(id), showToolbar(id, on), resetLayout(), counts().
   */
  constructor(ui) { this.ui = ui; }

  open(page = "appearance") {
    const d = el("dialog", "sheet prefs"), nav = el("nav", "pv-nav"), body = el("div", "pv-body");
    const pages = [["appearance", "Appearance", "theme"], ["code", "Code and size", "read"], ["keyboard", "Keyboard", "keyboard"], ["toolbars", "Toolbars and layout", "window"], ["workspace", "Workspace", "power"], ["sound", "Sound", "sound"], ["features", "Features", "guide"]];
    const show = (id) => {
      for (const b of nav.children) b.setAttribute("aria-current", String(b.dataset.page === id));
      body.replaceChildren(this[id]());
      enter(body, { x: 14, y: 0 });
    };
    for (const [id, label, pic] of pages) {
      const b = el("button", "pv-tab", icon(pic), label);
      b.type = "button";
      b.dataset.page = id;
      b.addEventListener("click", () => show(id));
      nav.append(b);
    }
    const x = el("button", "rx-key", "Done");
    x.type = "button";
    x.addEventListener("click", () => d.close());
    d.append(el("div", "pv-frame", el("div", "pv-side", el("h2", "rx-label", icon("options"), "Preferences"), nav), el("div", "pv-main", body, el("div", "actions", x))));
    d.addEventListener("close", () => setTimeout(() => d.remove(), 400));
    document.body.append(d);
    openDialog(d, null);
    show(pages.some((p) => p[0] === page) ? page : "appearance");
    this.dialog = d;
  }

  appearance() {
    const preview = el("div", "pv-preview");
    const paint = (id) => {
      const p = THEMES.flatMap((t) => t.palettes.map((x) => ({ ...x, theme: t.id }))).find((x) => x.id === id);
      const box = el("div", "pv-sample");
      box.dataset.theme = p?.theme || root.dataset.theme;
      box.dataset.palette = p?.id || root.dataset.palette;
      box.append(sample());
      preview.replaceChildren(box, el("p", "dim", p ? `${THEMES.find((t) => t.id === p.theme).label}: ${p.label}${p.dark ? ", dark" : ", light"}` : ""));
    };
    const list = el("div", "pv-themes");
    for (const t of THEMES) {
      const group = el("fieldset", "pv-group", el("legend", "", el("b", "", t.label), el("span", "dim", t.about)));
      for (const p of t.palettes) {
        const sw = el("span", "pv-swatch");
        for (const c of p.swatch.slice(0, 6)) { const s = el("i"); s.style.background = c; sw.append(s); }
        const b = el("button", "pv-palette", sw, el("span", "", p.label), el("span", "dim", p.dark ? "dark" : "light"));
        b.type = "button";
        b.setAttribute("aria-pressed", String(root.dataset.palette === p.id));
        b.addEventListener("pointerenter", () => paint(p.id));
        b.addEventListener("focus", () => paint(p.id));
        b.addEventListener("click", (e) => {
          setTheme(p.id, false, [e.clientX, e.clientY]);
          for (const o of list.querySelectorAll(".pv-palette")) o.setAttribute("aria-pressed", String(o === b));
          paint(p.id);
        });
        group.append(b);
      }
      list.append(group);
    }
    list.addEventListener("pointerleave", () => paint(root.dataset.palette));
    const system = el("button", "rx-key", icon("system"), "Follow the system");
    system.addEventListener("click", () => { setTheme(null); setTimeout(() => paint(root.dataset.palette), 50); });
    const tick = (label, pic, on, set) => {
      const i = el("input");
      i.type = "checkbox";
      i.checked = on;
      i.addEventListener("change", () => set(i.checked));
      return el("label", "pv-check", i, icon(pic), label);
    };
    paint(root.dataset.palette);
    return el("div", "pv-page",
      el("h3", "", "Appearance"), el("p", "dim", "Three themes, each with its own palettes, menu bar and sounds. Point at a palette to preview it here; click to use it everywhere."),
      el("div", "pv-appearance", list, el("div", "pv-right", preview,
        el("div", "pv-checks", system,
          tick("Scanlines and glow, in CRT", "effects", root.dataset.effects === "on", (v) => setEffects(v)),
          tick("Liquid motion", "liquid", root.dataset.motion !== "off", (v) => setMotion(v))))));
  }

  code() {
    const size = el("input");
    size.type = "range";
    size.min = 9;
    size.max = 22;
    size.value = this.ui.codeSize();
    const shown = el("b", "", `${size.value} px`);
    size.addEventListener("input", () => { this.ui.zoom(Number(size.value) - this.ui.codeSize()); shown.textContent = `${size.value} px`; });
    // The font code is set in, from those this computer may have.
    const font = el("select", "rx-field pv-font");
    font.setAttribute("aria-label", "Code font");
    for (const [v, label] of this.ui.fonts || []) { const o = el("option", "", label); o.value = v; o.selected = v === this.ui.font?.(); font.append(o); }
    font.addEventListener("change", () => this.ui.setFont?.(font.value));
    return el("div", "pv-page", el("h3", "", "Code and size"),
      el("p", "dim", "The size of listings, pseudo-C, bytes and lists. Ctrl = and Ctrl - change it as you work; Ctrl 0 goes back to 12 px."),
      el("label", "pv-range", "Code size", size, shown),
      el("label", "pv-range", "Code font", font),
      el("div", "pv-sample pv-inline", sample()));
  }

  keyboard() {
    const ui = this.ui, filter = el("input", "rx-field");
    filter.placeholder = "Find a command";
    filter.setAttribute("aria-label", "Find a command");
    const maps = el("div", "pv-maps");
    for (const [id, label] of ui.KEYMAPS) {
      const b = el("button", "pv-map", icon(id === "repx" ? "keyboard" : "keymap"), label);
      b.type = "button";
      b.setAttribute("aria-pressed", String(ui.keymap() === id));
      b.addEventListener("click", () => { ui.setKeymap(id); for (const o of maps.children) o.setAttribute("aria-pressed", String(o === b)); paint(); });
      maps.append(b);
    }
    const table = el("table", "keys-table pv-keys");
    const paint = () => {
      const q = filter.value.trim().toLowerCase(), used = new Map();
      for (const c of ui.commands()) if (c.keys) used.set(c.keys, (used.get(c.keys) || 0) + 1);
      table.replaceChildren(...ui.commands().filter((c) => !c.sub && (!q || c.name.toLowerCase().includes(q) || c.menu.toLowerCase().includes(q))).map((c) => {
        const k = el("button", "pv-key", c.keys ? keys(c.keys) : "—");
        k.type = "button";
        k.title = "Press to give it a new key; Backspace removes it";
        if (c.keys && used.get(c.keys) > 1) { k.classList.add("clash"); k.title = "Another command has this key too"; }
        k.addEventListener("click", () => {
          k.textContent = "Press keys…";
          k.classList.add("listening");
          const take = (e) => {
            if (["Shift", "Control", "Alt", "Meta"].includes(e.key)) return;
            e.preventDefault();
            e.stopPropagation();
            removeEventListener("keydown", take, true);
            const parts = [(e.ctrlKey || e.metaKey) && "Ctrl", e.altKey && "Alt", e.shiftKey && e.key.length > 1 && "Shift"].filter(Boolean);
            const key = e.code.startsWith("Key") ? e.code.slice(3) : e.code.startsWith("Digit") ? e.code.slice(5) : e.key;
            ui.customKey(c.id, e.key === "Backspace" ? "" : e.key === "Escape" ? null : [...parts, key].join(" "));
            paint();
          };
          addEventListener("keydown", take, true);
        });
        return el("tr", "", el("td", "", icon(c.icon), " ", c.name.replace("…", "")), el("td", "dim", c.menu.replace("/", " ▸ ")), el("td", "", k));
      }));
    };
    filter.addEventListener("input", paint);
    paint();
    return el("div", "pv-page", el("h3", "", "Keyboard"),
      el("p", "dim", "Use the keys you know. A keymap gives commands the keys they have in that tool; repX's own keys fill in where it has none. Click a key to change it."),
      maps, filter, el("div", "pv-scroll", table));
  }

  toolbars() {
    const ui = this.ui;
    const list = el("div", "pv-checks");
    for (const [id, label] of ui.toolbars) {
      const i = el("input");
      i.type = "checkbox";
      i.checked = ui.toolbarShown(id);
      i.addEventListener("change", () => ui.showToolbar(id, i.checked));
      list.append(el("label", "pv-check", i, label));
    }
    const reset = el("button", "rx-key", icon("window"), "Reset this view's layout");
    reset.addEventListener("click", () => ui.resetLayout());
    return el("div", "pv-page", el("h3", "", "Toolbars and layout"),
      el("p", "dim", "Toolbars to show. Tools that don't fit go into the » menu at the end."), list,
      el("h3", "", "Layout"), el("p", "dim", "Every view (Read, Graph, Bytes, Debug) keeps its own arrangement of panels. Drag a tab to move it, to a side of a panel to split it, or outside to float it; double-click a tab to maximize its panel."), reset);
  }

  workspace() {
    const ask = el("input");
    ask.type = "checkbox";
    ask.checked = !this.ui.quietQuit();
    ask.disabled = !this.ui.server();
    ask.addEventListener("change", () => this.ui.setQuietQuit(!ask.checked));
    const choice = (kind, label, pic, options) => {
      const row = el("div", "pv-choice", el("span", "pv-choice-label", icon(pic), label));
      const group = el("div", "pv-seg");
      group.setAttribute("role", "radiogroup");
      group.setAttribute("aria-label", label);
      for (const [value, name] of options) {
        const b = el("button", this.ui.click(kind) === value ? "on" : "", name);
        b.type = "button";
        b.dataset.value = value;
        b.setAttribute("role", "radio");
        b.setAttribute("aria-checked", String(this.ui.click(kind) === value));
        b.addEventListener("click", () => {
          this.ui.setClick(kind, value);
          for (const o of group.children) { o.classList.toggle("on", o === b); o.setAttribute("aria-checked", String(o === b)); }
        });
        group.append(b);
      }
      row.append(group);
      return row;
    };
    return el("div", "pv-page", el("h3", "", "Workspace"),
      el("h4", "", "Clicking an item in a list"),
      el("p", "dim", "The ⋯ on an item, and right-click, always give every choice. This is what a plain click, Enter or a double-click does."),
      el("div", "pv-choices",
        choice("code", "Functions and other code", "function", [["open", "Open it"], ["menu", "Ask with a menu"]]),
        choice("data", "Strings, data and imports", "string", [["menu", "Ask with a menu"], ["uses", "Go to where it's used"], ["bytes", "Show its bytes"]])),
      el("h4", "", "Quitting"),
      el("p", "dim", "repX ▸ Quit repX stops repx gui on this computer. Names, comments, types and layouts are kept as you work, so nothing else needs saving; patches are saved only by File ▸ Save patched copy."),
      el("label", "pv-check", ask, icon("power"), "Ask twice before quitting"),
      this.ui.server() ? null : el("p", "dim", "This page runs on its own, without repx gui, so there is nothing to quit."));
  }

  sound() {
    return el("div", "pv-page", el("h3", "", "Sound"), el("p", "dim", "Each theme has its own sounds. They are quiet, and off until you turn them on in Modern."), soundControls(icon));
  }

  features() {
    const [ready, planned, target] = this.ui.counts();
    return el("div", "pv-page", el("h3", "", "Features"),
      el("p", "", `${ready.toLocaleString()} features are ready, each proven by a test in repX's repository. ${planned.toLocaleString()} more are planned so far, toward ${target.toLocaleString()}.`),
      el("p", "dim", "Help ▸ What repX can do lists every one, with what it matches in IDA, Ghidra and x64dbg."));
  }
}
