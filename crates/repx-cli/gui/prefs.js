// Settings: one window with a page for each kind of choice. Pages are built
// from cards of rows, and a search over every page finds any setting by name.
// Appearance previews every theme and palette, Icons every icon set; the
// keyboard page switches between repX's keys and IDA's, Ghidra's or x64dbg's;
// About credits repX's author.
import { AREAS, FEATURES, TARGETS } from "./catalog.js";
import { ICON_SETS, currentIcons, enter, icon, iconIn, openDialog } from "./liquid.js";
import { keys } from "./menubar.js";
import { soundControls } from "./sound.js";
import { setEffects, setMotion, setTheme } from "./theme.js";
import { THEMES } from "./themes.js";

const el = (tag, cls, ...kids) => { const e = document.createElement(tag); if (cls) e.className = cls; e.append(...kids.filter((k) => k != null && k !== false)); return e; };
const root = document.documentElement;

/** Who made repX, as the About page and the chip in the sidebar show it. */
export const AUTHOR = { name: "Rishi Saha", handle: "saintbelow", initials: "RS", profile: "https://github.com/saintbelow", repo: "https://github.com/saintbelow/repX" };

/** repX's mark: the X from the menu bar, in the accent and second colours. */
export function mark(cls = "") {
  const NS = "http://www.w3.org/2000/svg", s = document.createElementNS(NS, "svg");
  s.setAttribute("viewBox", "0 0 28 28");
  s.setAttribute("class", `pv-mark ${cls}`.trim());
  s.setAttribute("aria-hidden", "true");
  s.innerHTML = '<path class="m1" d="M5 5l18 18"/><path class="m2" d="M23 5l-6.2 6.2M11.2 16.8L5 23"/>';
  return s;
}

/** The author chip: a monogram, the name and the GitHub handle. */
export function authorChip(onClick, big = false) {
  const b = el(onClick ? "button" : "a", `pv-author${big ? " big" : ""}`,
    el("span", "pv-avatar", AUTHOR.initials),
    el("span", "pv-who", el("b", "", AUTHOR.name), el("span", "", big ? `Author of repX · github.com/${AUTHOR.handle}` : `Author · @${AUTHOR.handle}`)));
  if (onClick) { b.type = "button"; b.addEventListener("click", onClick); b.title = "About repX and its author"; } else { b.href = AUTHOR.profile; b.target = "_blank"; b.rel = "noopener"; }
  return b;
}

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

// ---- the parts every page is made of ----

/** A card: a titled group of rows. */
const card = (title, about, ...rows) => el("section", "pv-card", title ? el("header", "pv-card-head", el("h4", "", title), about ? el("p", "dim", about) : null) : null, ...rows);
/** A row: an icon, a name and what it does, and its control on the right. */
const row = (pic, name, about, control, cls = "") => el("div", `pv-row ${cls}`.trim(), pic ? icon(pic) : el("span"), el("div", "pv-text", el("b", "", name), about ? el("span", "dim", about) : null), control ? el("div", "pv-control", control) : null);
/** A switch, which is a checkbox underneath. */
function toggle(on, set, label, disabled = false) {
  const i = el("input");
  i.type = "checkbox";
  i.checked = on;
  i.disabled = disabled;
  i.setAttribute("role", "switch");
  i.setAttribute("aria-label", label);
  i.addEventListener("change", () => set(i.checked));
  return el("label", "pv-switch", i, el("span", "pv-knob"));
}
/** Buttons of which one is chosen. */
function segmented(label, options, now, set) {
  const group = el("div", "pv-seg");
  group.setAttribute("role", "radiogroup");
  group.setAttribute("aria-label", label);
  for (const [value, name] of options) {
    const b = el("button", now === value ? "on" : "", name);
    b.type = "button";
    b.dataset.value = value;
    b.setAttribute("role", "radio");
    b.setAttribute("aria-checked", String(now === value));
    b.addEventListener("click", () => {
      set(value);
      for (const o of group.children) { o.classList.toggle("on", o === b); o.setAttribute("aria-checked", String(o === b)); }
    });
    group.append(b);
  }
  return group;
}
const button = (label, pic, act, cls = "rx-key") => { const b = el("button", cls, pic ? icon(pic) : null, el("span", "", label)); b.type = "button"; b.addEventListener("click", act); return b; };

const GROUPS = [
  ["Look", [["appearance", "Appearance", "theme", "Themes, palettes and the look of the workspace."], ["icons", "Icons", "guide", "Six icon sets, each drawn its own way."], ["code", "Code and size", "read", "The size and font of listings, pseudo-C and bytes."]]],
  ["Work", [["keyboard", "Keyboard", "keyboard", "Keys as in repX, IDA, Ghidra or x64dbg, and your own."], ["toolbars", "Toolbars and layout", "window", "Which toolbars show, and each view's panels."], ["workspace", "Workspace", "power", "Clicks, quitting, and your settings as a file."], ["sound", "Sound", "sound", "Each theme's quiet sounds."]]],
  ["repX", [["features", "Features", "zap", "What is ready, by area, against the 10,000 planned."], ["about", "About", "info", "The version, the licence and who made repX."]]],
];
const PAGES = GROUPS.flatMap(([, pages]) => pages);

export class Prefs {
  /**
   * `ui` gives: keymap(), setKeymap(id), KEYMAPS, commands(), custom keys
   * via customKey(id, key), codeSize(), zoom(d), toolbars [[id, label]],
   * toolbarShown(id), showToolbar(id, on), resetLayout(), counts(), icons(),
   * setIcons(id, follow), version(), settings(), replaceSettings(json),
   * catalog().
   */
  constructor(ui) { this.ui = ui; }

  open(page = "appearance") {
    const d = el("dialog", "sheet prefs"), nav = el("nav", "pv-nav"), body = el("div", "pv-body"), title = el("div", "pv-title");
    const search = el("input", "rx-field pv-search");
    search.type = "search";
    search.placeholder = "Search settings";
    search.setAttribute("aria-label", "Search settings");
    const show = (id) => {
      this.page = id;
      search.value = "";
      for (const b of nav.querySelectorAll(".pv-tab")) { b.setAttribute("aria-current", String(b.dataset.page === id)); b.classList.remove("dim-tab"); }
      const [, label, pic, about] = PAGES.find((p) => p[0] === id);
      title.replaceChildren(el("h3", "", icon(pic), label), el("p", "dim", about));
      body.replaceChildren(this[id]());
      body.scrollTop = 0;
      enter(body, { x: 14, y: 0 });
    };
    this.show = show;
    for (const [group, pages] of GROUPS) {
      nav.append(el("span", "pv-group-label", group));
      for (const [id, label, pic] of pages) {
        const b = el("button", "pv-tab", icon(pic), label);
        b.type = "button";
        b.dataset.page = id;
        b.addEventListener("click", () => show(id));
        nav.append(b);
      }
    }
    // Search: every card, on every page, whose words match.
    search.addEventListener("input", () => {
      const q = search.value.trim().toLowerCase();
      if (!q) return show(this.page);
      const found = el("div", "pv-page pv-found");
      let n = 0;
      for (const [id, label, pic] of PAGES) {
        const cards = [...this[id]().querySelectorAll(".pv-card")].filter((c) => c.textContent.toLowerCase().includes(q) || label.toLowerCase().includes(q));
        nav.querySelector(`[data-page="${id}"]`).classList.toggle("dim-tab", !cards.length);
        if (!cards.length) continue;
        n += cards.length;
        found.append(el("div", "pv-found-head", icon(pic), el("b", "", label), button("Open", "right", () => show(id), "pv-link")), ...cards);
      }
      title.replaceChildren(el("h3", "", icon("search"), `Settings matching “${search.value.trim()}”`), el("p", "dim", n ? `${n} group${n === 1 ? "" : "s"} of settings` : "Nothing matches. Try a word like font, keys, icons or sound."));
      body.replaceChildren(found);
    });
    const x = el("button", "rx-key primary", "Done");
    x.type = "button";
    x.addEventListener("click", () => d.close());
    const side = el("div", "pv-side",
      el("div", "pv-brand", mark(), el("div", "", el("b", "", "Settings"), el("span", "dim", `repX ${this.ui.version?.() || ""}`.trim()))),
      search, nav, el("div", "pv-fill"), authorChip(() => show("about")));
    d.append(el("div", "pv-frame", side, el("div", "pv-main", title, body, el("div", "actions", el("span", "dim pv-saved", icon("check"), "Changes are kept as you make them"), x))));
    d.addEventListener("close", () => setTimeout(() => d.remove(), 400));
    document.body.append(d);
    openDialog(d, null);
    show(PAGES.some((p) => p[0] === page) ? page : "appearance");
    this.dialog = d;
  }

  appearance() {
    const preview = el("div", "pv-preview");
    const all = THEMES.flatMap((t) => t.palettes.map((x) => ({ ...x, theme: t.id })));
    const paint = (id) => {
      const p = all.find((x) => x.id === id);
      const box = el("div", "pv-sample");
      box.dataset.theme = p?.theme || root.dataset.theme;
      box.dataset.palette = p?.id || root.dataset.palette;
      box.append(sample());
      preview.replaceChildren(box, el("p", "dim", p ? `${THEMES.find((t) => t.id === p.theme).label}: ${p.label}${p.dark ? ", dark" : ", light"}` : ""));
    };
    // The three themes, each drawn in its own look.
    const themes = el("div", "pv-theme-cards"), palettes = el("div", "pv-palettes");
    const pickTheme = (t) => {
      for (const c of themes.children) c.setAttribute("aria-pressed", String(c.dataset.id === t.id));
      palettes.replaceChildren(...t.palettes.map((p) => {
        const sw = el("span", "pv-swatch");
        for (const c of p.swatch.slice(0, 6)) { const s = el("i"); s.style.background = c; sw.append(s); }
        const b = el("button", "pv-palette", sw, el("span", "pv-pname", p.label), el("span", "dim", p.dark ? "dark" : "light"));
        b.type = "button";
        b.setAttribute("aria-pressed", String(root.dataset.palette === p.id));
        b.addEventListener("pointerenter", () => paint(p.id));
        b.addEventListener("focus", () => paint(p.id));
        b.addEventListener("click", (e) => {
          setTheme(p.id, false, [e.clientX, e.clientY]);
          for (const o of palettes.querySelectorAll(".pv-palette")) o.setAttribute("aria-pressed", String(o === b));
          paint(p.id);
        });
        return b;
      }));
    };
    for (const t of THEMES) {
      const first = t.palettes.find((p) => p.id === root.dataset.palette) || t.palettes[0];
      const look = el("div", "pv-theme-look", el("div", "pv-mini", el("i"), el("i"), el("i")));
      look.dataset.theme = t.id;
      look.dataset.palette = first.id;
      const c = el("button", "pv-theme-card", look, el("b", "", t.label), el("span", "dim", t.about));
      c.type = "button";
      c.dataset.id = t.id;
      c.addEventListener("click", () => pickTheme(t));
      c.addEventListener("pointerenter", () => paint(first.id));
      themes.append(c);
    }
    palettes.addEventListener("pointerleave", () => paint(root.dataset.palette));
    pickTheme(THEMES.find((t) => t.id === root.dataset.theme) || THEMES[0]);
    paint(root.dataset.palette);
    const system = button("Follow", "system", () => { setTheme(null); setTimeout(() => { paint(root.dataset.palette); pickTheme(THEMES.find((t) => t.id === root.dataset.theme) || THEMES[0]); }, 50); });
    return el("div", "pv-page",
      card("Theme", "Each theme has its own palettes, menu bar and sounds. Choose one to see its palettes.", themes),
      el("div", "pv-two",
        card("Palette", "Point at a palette to preview it; click to use it everywhere.", palettes),
        card("Preview", null, preview)),
      card("Look", null,
        row("system", "Follow the system", "Light or dark, as this computer is set.", system),
        row("effects", "Scanlines and glow", "In the CRT theme: the glass, its bloom and its lines.", toggle(root.dataset.effects === "on", (v) => setEffects(v), "Scanlines and glow")),
        row("liquid", "Liquid motion", "Popups pour out of what opened them and land on a spring.", toggle(root.dataset.motion !== "off", (v) => setMotion(v), "Liquid motion"))));
  }

  icons() {
    const ui = this.ui, { follow } = ui.icons();
    const SHOWN = ["function", "string", "graph", "bytes", "debug", "search", "open", "save"];
    const sets = el("div", "pv-sets");
    const big = el("div", "pv-iconwall");
    const wall = () => big.replaceChildren(...["read", "graph", "bytes", "debug", "function", "string", "import", "filter", "go", "pause", "into", "over", "out", "back", "search", "theme", "open", "save", "rename", "comment", "xref", "patch", "undo", "keyboard", "window", "sound", "power", "zap", "tag", "eye", "clock", "check"].map((n) => { const s = el("span", "pv-wall-cell", icon(n)); s.title = n; return s; }));
    const followBox = toggle(follow, (v) => {
      ui.setIcons(null, v);
      for (const o of sets.children) o.setAttribute("aria-pressed", String(o.dataset.set === currentIcons()));
      wall();
    }, "Follow the theme");
    for (const [id, label, about] of ICON_SETS) {
      const c = el("button", "pv-set", el("div", "pv-set-icons", ...SHOWN.map((n) => iconIn(id, n))), el("b", "", label), el("span", "dim", about));
      c.type = "button";
      c.dataset.set = id;
      c.setAttribute("aria-pressed", String(currentIcons() === id));
      c.addEventListener("click", () => {
        ui.setIcons(id, false);
        for (const o of sets.children) o.setAttribute("aria-pressed", String(o === c));
        followBox.querySelector("input").checked = false;
        wall();
      });
      sets.append(c);
    }
    wall();
    return el("div", "pv-page",
      card("Icon set", "The same icons, drawn seven ways. Every icon in menus, toolbars and lists changes at once.", sets),
      card(null, null, row("theme", "Follow the theme", "Outline in Modern, Pixel in CRT, Duotone in Analog.", followBox)),
      card("Preview", "Icons as the toolbars and lists show them.", big));
  }

  code() {
    const size = el("input");
    size.type = "range";
    size.min = 9;
    size.max = 22;
    size.value = this.ui.codeSize();
    size.setAttribute("aria-label", "Code size");
    const shown = el("b", "pv-value", `${size.value} px`);
    size.addEventListener("input", () => { this.ui.zoom(Number(size.value) - this.ui.codeSize()); shown.textContent = `${size.value} px`; });
    // The font code is set in, from those this computer may have.
    const font = el("select", "rx-field pv-font");
    font.setAttribute("aria-label", "Code font");
    for (const [v, label] of this.ui.fonts || []) { const o = el("option", "", label); o.value = v; o.selected = v === this.ui.font?.(); font.append(o); }
    font.addEventListener("change", () => this.ui.setFont?.(font.value));
    return el("div", "pv-page",
      card("Code", "Ctrl = and Ctrl - change the size as you work; Ctrl 0 goes back to 12 px.",
        row("read", "Code size", "Listings, pseudo-C, bytes and lists.", el("div", "pv-range", size, shown)),
        row("string", "Code font", "From the fonts this computer has.", font)),
      card("Names", "C++ (GCC, Clang and MSVC) and Rust names, everywhere they show.",
        row("function", "Mangled names", "Short: A::f. Full: int A::f(char) const. As in the file: _ZNK1A1fEc.",
          segmented("Mangled names", [["short", "Short"], ["full", "Full"], ["off", "As in the file"]], this.ui.names?.() || "short", (v) => this.ui.setNames?.(v)))),
      card("Preview", null, el("div", "pv-sample pv-inline", sample())));
  }

  keyboard() {
    const ui = this.ui, filter = el("input", "rx-field");
    filter.placeholder = "Find a command";
    filter.type = "search";
    filter.setAttribute("aria-label", "Find a command");
    const maps = el("div", "pv-maps");
    for (const [id, label] of ui.KEYMAPS) {
      const b = el("button", "pv-map", icon(id === "repx" ? "keyboard" : "keymap"), el("b", "", label), el("span", "dim", id === "repx" ? "repX's own keys" : `Keys as in ${label}`));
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
    return el("div", "pv-page",
      card("Keymap", "A keymap gives commands the keys they have in that tool; repX's own keys fill in where it has none.", maps),
      card("Commands", "Click a key to change it. A red key is shared with another command.", filter, el("div", "pv-scroll", table)));
  }

  toolbars() {
    const ui = this.ui;
    const rows = ui.toolbars.map(([id, label]) => row(null, label, null, toggle(ui.toolbarShown(id), (v) => ui.showToolbar(id, v), label), "pv-row-plain"));
    return el("div", "pv-page",
      card("Toolbars", "Tools that don't fit go into the » menu at the end.", el("div", "pv-rows-2", ...rows)),
      card("Layout", "Every view (Read, Graph, Bytes, Debug) keeps its own arrangement of panels. Drag a tab to move it, to a side of a panel to split it, or outside to float it; double-click a tab to maximize its panel.",
        row("window", "Reset this view's layout", "Put this view's panels back where they started.", button("Reset", "undo", () => ui.resetLayout()))));
  }

  workspace() {
    const ui = this.ui;
    const choice = (kind, label, pic, options) => row(pic, label, null, segmented(label, options, ui.click(kind), (v) => ui.setClick(kind, v)));
    // Settings as a file: kept, brought back, or cleared.
    const file = el("input");
    file.type = "file";
    file.accept = ".json,application/json";
    file.hidden = true;
    const status = el("p", "dim pv-status");
    file.addEventListener("change", async () => {
      const f = file.files[0];
      if (!f) return;
      try {
        const j = JSON.parse(await f.text());
        if (!j || typeof j !== "object" || Array.isArray(j)) throw new Error("it isn't a repX settings file");
        await ui.replaceSettings(j);
        status.textContent = `Settings read from ${f.name}. Reload the page to see all of them.`;
      } catch (e) { status.textContent = `Couldn't read ${f.name}: ${e.message}`; }
    });
    const save = button("Save…", "save", () => {
      const blob = new Blob([JSON.stringify(ui.settings(), null, 2) + "\n"], { type: "application/json" });
      const a = el("a");
      a.href = URL.createObjectURL(blob);
      a.download = "repx-settings.json";
      a.click();
      setTimeout(() => URL.revokeObjectURL(a.href), 10_000);
      status.textContent = "Settings saved as repx-settings.json.";
    });
    let armed = 0;
    const reset = button("Reset…", "undo", async () => {
      const said = reset.lastChild;
      if (!armed) {
        said.textContent = "Click again to reset";
        reset.classList.add("danger");
        armed = setTimeout(() => { armed = 0; said.textContent = "Reset…"; reset.classList.remove("danger"); }, 4000);
        return;
      }
      clearTimeout(armed);
      armed = 0;
      said.textContent = "Reset…";
      reset.classList.remove("danger");
      await ui.replaceSettings({});
      status.textContent = "Every setting is back to how repX starts. Reload the page to see all of them.";
    });
    reset.classList.add("pv-reset");
    return el("div", "pv-page",
      card("Clicking an item in a list", "The ⋯ on an item, and right-click, always give every choice. This is what a plain click, Enter or a double-click does.",
        choice("code", "Functions and other code", "function", [["open", "Open it"], ["menu", "Ask with a menu"]]),
        choice("data", "Strings, data and imports", "string", [["menu", "Ask with a menu"], ["uses", "Go to where it's used"], ["bytes", "Show its bytes"]])),
      card("Quitting", "repX ▸ Quit repX stops repx gui on this computer. Names, comments, types and layouts are kept as you work, so nothing else needs saving; patches are saved only by File ▸ Save patched copy.",
        row("power", "Ask twice before quitting", ui.server() ? null : "This page runs on its own, without repx gui, so there is nothing to quit.",
          toggle(!ui.quietQuit(), (v) => ui.setQuietQuit(!v), "Ask twice before quitting", !ui.server()))),
      card("Your settings", "Themes, keys, layouts, toolbars and every choice here, as one file to keep or move to another computer.",
        row("save", "Save settings to a file", null, save),
        row("open", "Read settings from a file", null, button("Open…", "open", () => file.click())),
        row("undo", "Reset every setting", "Clears every choice, after a second click.", reset),
        file, status));
  }

  sound() {
    return el("div", "pv-page", card("Sound", "Each theme has its own sounds. They are quiet, and off until you turn them on in Modern.", el("div", "pv-sound", soundControls(icon))));
  }

  features() {
    const [ready, planned, target] = this.ui.counts();
    const share = (n, of) => `${Math.max(0, Math.min(100, (n / of) * 100)).toFixed(2)}%`;
    const by = Object.keys(TARGETS).map((a) => [a, FEATURES.filter((f) => f.area === a && f.test).length, FEATURES.filter((f) => f.area === a && !f.test).length, TARGETS[a]]);
    const bar = (r, p, t) => { const b = el("div", "pv-bar"); const x = el("i", "ready"), y = el("i", "planned"); x.style.width = share(r, t); y.style.width = share(p, t); b.append(x, y); return b; };
    return el("div", "pv-page",
      el("div", "pv-stats",
        el("div", "pv-stat", el("b", "", ready.toLocaleString()), el("span", "dim", "ready, each proven by a test")),
        el("div", "pv-stat", el("b", "", planned.toLocaleString()), el("span", "dim", "planned for a numbered phase")),
        el("div", "pv-stat", el("b", "", target.toLocaleString()), el("span", "dim", "the aim"))),
      card("Toward 10,000", `${ready.toLocaleString()} features are ready, each proven by a test in repX's repository. ${planned.toLocaleString()} more are planned so far, toward ${target.toLocaleString()}.`, bar(ready, planned, target),
        el("div", "pv-legend", el("span", "", el("i", "ready"), "Ready"), el("span", "", el("i", "planned"), "Planned"))),
      card("By area", null, el("div", "pv-areas", ...by.map(([a, r, p, t]) => el("div", "pv-area", el("span", "", AREAS[a] || a), bar(r, p, t), el("span", "dim", `${r} / ${t.toLocaleString()}`))))),
      card(null, null, row("guide", "Every feature, with what it matches in IDA, Ghidra and x64dbg", "Help ▸ What repX can do.", button("Open the list", "right", () => { this.dialog?.close(); this.ui.catalog?.(); }))));
  }

  about() {
    const v = this.ui.version?.() || "";
    const link = (label, href, pic) => { const a = el("a", "rx-key", icon(pic), label); a.href = href; a.target = "_blank"; a.rel = "noopener"; return a; };
    return el("div", "pv-page",
      el("div", "pv-hero", mark("big"), el("div", "", el("h2", "", "repX", v ? el("span", "dim", ` ${v}`) : null), el("p", "dim", "A disassembler, decompiler and debugger that steps both ways, for programs, libraries and object files. No models, no network, nothing sent anywhere."))),
      card("Author", null, el("div", "pv-author-row", authorChip(null, true), el("div", "pv-links", link("GitHub profile", AUTHOR.profile, "external"), link("repX on GitHub", AUTHOR.repo, "external")))),
      card("Licence", null,
        row("shield", "MIT + No Capture (MITNC-1.1)", "Free to use, change, share and sell, except by the AI companies its section 2 excludes. The full text is LICENSE in the repository. Analyse only what you own or may examine.", null),
        row("library", "Ghidra's processor specifications", "The SLEIGH specifications for 48 CPU variants come from Ghidra 12.2, by the National Security Agency, under the Apache License 2.0.", null)),
      card("Built with", null,
        row("bytes", "No dependencies", "The native program uses only the Rust standard library: its JSON, hashes, decompressors and C parser are its own.", null),
        row("check", "Proven, not promised", "A feature counts as ready only when a test in the repository proves it.", null)));
  }
}
