#!/usr/bin/env node
// Check the graphical workspace in a real browser.
//
// Starts `repx gui` on a throwaway project of test fixtures, opens it in
// headless Chrome through the DevTools protocol, and runs every scenario
// below. Any uncaught exception or console error fails the run. No
// dependencies: Node 22 or later, and Chrome or Chromium.
//
//     cargo build --release -p repx-cli
//     node tools/gui_check.mjs [SCENARIO...] [--show] [--shots DIR]
//
// REPX_BIN names another build, CHROME another browser.
//
// A ready feature in design/features/*.json may name a scenario here as its
// test, as "gui:<id>"; tools/design.py checks that it exists.
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync, existsSync, readdirSync, rmSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, "..");
const REPX = process.env.REPX_BIN || join(ROOT, "target", "release", process.platform === "win32" ? "repx.exe" : "repx");
const FIX = join(ROOT, "crates", "repx-core", "tests", "fixtures");
const CHROME = [process.env.CHROME, "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Chromium.app/Contents/MacOS/Chromium", "/usr/bin/google-chrome", "/usr/bin/google-chrome-stable", "/usr/bin/chromium", "/usr/bin/chromium-browser"].find((p) => p && existsSync(p));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// ---- a browser over the DevTools protocol ----

export async function browser(url, { width = 1480, height = 920, scale = 1 } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "repx-chrome-"));
  const proc = spawn(CHROME, ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${dir}`, "--no-first-run", "--no-default-browser-check", "--disable-gpu", ...(process.env.CI ? ["--no-sandbox"] : []), `--window-size=${width},${height}`, "about:blank"], { stdio: "ignore" });
  // Chrome picks a free port and says which in its folder, so runs side by side don't meet.
  let tabs = [];
  for (let i = 0; i < 300 && !tabs.length; i++) {
    try {
      const port = readFileSync(join(dir, "DevToolsActivePort"), "utf8").split("\n")[0];
      tabs = (await (await fetch(`http://127.0.0.1:${port}/json`)).json()).filter((t) => t.type === "page");
    } catch { /* not up yet */ }
    if (!tabs.length) await sleep(100);
  }
  if (!tabs.length) throw new Error("Chrome did not start");
  const ws = new WebSocket(tabs[0].webSocketDebuggerUrl);
  await new Promise((r, x) => { ws.addEventListener("open", r); ws.addEventListener("error", x); });
  let id = 0;
  const waiting = new Map(), errors = [], listeners = new Map();
  ws.addEventListener("message", (m) => {
    const d = JSON.parse(m.data);
    if (d.method) for (const f of listeners.get(d.method) || []) f(d.params);
    if (d.id && waiting.has(d.id)) { waiting.get(d.id)(d); waiting.delete(d.id); }
    if (d.method === "Runtime.exceptionThrown") errors.push(d.params.exceptionDetails.exception?.description || d.params.exceptionDetails.text);
    if (d.method === "Runtime.consoleAPICalled" && d.params.type === "error") errors.push("console: " + d.params.args.map((a) => a.value ?? a.description).join(" "));
  });
  const send = (method, params = {}) => new Promise((r) => { const n = ++id; waiting.set(n, r); ws.send(JSON.stringify({ id: n, method, params })); });
  await send("Runtime.enable");
  await send("Page.enable");
  await send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: scale, mobile: false });
  const js = async (expr) => {
    const r = await send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true });
    const x = r.result?.exceptionDetails;
    if (x) throw new Error(x.exception?.description?.split("\n")[0] || x.text);
    return r.result?.result?.value;
  };
  const page = {
    errors, send, js,
    /** Hear a DevTools event, such as Page.screencastFrame. */
    on(method, f) { listeners.set(method, [...(listeners.get(method) || []), f]); },
    async go(u) { await send("Page.navigate", { url: u }); },
    async wait(expr, ms = 20000) {
      const t = Date.now();
      while (Date.now() - t < ms) { if (await js(expr).catch(() => false)) return; await sleep(80); }
      throw new Error("timed out waiting for " + expr);
    },
    async shot(file) { const r = await send("Page.captureScreenshot", { format: "png" }); writeFileSync(file, Buffer.from(r.result.data, "base64")); },
    /** Press a key: "Ctrl Shift Z", "Alt B", "N", "Escape", "F3". */
    async press(spec) {
      const parts = spec.split(" "), key = parts.pop();
      const mods = (parts.includes("Alt") ? 1 : 0) | (parts.includes("Ctrl") ? 2 : 0) | (parts.includes("Meta") ? 4 : 0) | (parts.includes("Shift") ? 8 : 0);
      const letter = /^[A-Za-z]$/.test(key), digit = /^[0-9]$/.test(key);
      const code = letter ? "Key" + key.toUpperCase() : digit ? "Digit" + key : key;
      const k = letter ? (parts.includes("Shift") ? key.toUpperCase() : key.toLowerCase()) : key;
      const text = (letter || digit || key.length === 1) && !(mods & 7) ? k : undefined;
      for (const type of ["keyDown", "keyUp"]) await send("Input.dispatchKeyEvent", { type, key: k, code, modifiers: mods, text: type === "keyDown" ? text : undefined, windowsVirtualKeyCode: letter ? key.toUpperCase().charCodeAt(0) : undefined });
      await sleep(60);
    },
    /** Click the first element matching `sel` whose text includes `text`. */
    async click(sel, text = "") {
      const ok = await js(`(() => { const e = [...document.querySelectorAll(${JSON.stringify(sel)})].find((e) => e.textContent.includes(${JSON.stringify(text)})); if (!e) return false; e.click(); return true; })()`);
      if (!ok) throw new Error(`nothing to click: ${sel} ${text}`);
      await sleep(120);
    },
    /** Answer the open prompt. */
    async answer(value) {
      await page.wait("document.getElementById('prompt').open");
      await js(`document.getElementById('prompt-input').value = ${JSON.stringify(value)}`);
      await js("document.querySelector('#prompt button.primary').click()");
      await page.wait("!document.getElementById('prompt').open").catch(() => {});
      await sleep(300);
    },
    text: (sel) => js(`document.querySelector(${JSON.stringify(sel)})?.innerText ?? ""`),
    /** Run a catalog command by id, as a menu would. */
    command: async (id) => { await js(`window.repxCommand(${JSON.stringify(id)})`); await sleep(250); },
    async close() {
      ws.close();
      proc.kill();
      await new Promise((r) => { proc.on("exit", r); setTimeout(r, 3000); });
      try { rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 }); } catch { /* Chrome's last writes */ }
    },
  };
  await page.go(url);
  return page;
}

// ---- scenarios ----

const SCENARIOS = new Map();
/** `id` is what a feature's `test` names, as "gui:<id>". */
function scenario(id, run) { SCENARIOS.set(id, run); }
const loaded = (p, name) => p.wait(`!document.getElementById('desk').hidden && document.getElementById('name').textContent === ${JSON.stringify(name)}`);
const assert = (ok, what) => { if (!ok) throw new Error(what); };

scenario("start", async (p) => {
  await loaded(p, "conn_fd");
  assert((await p.text("#file")).includes("Check project"), "the project's name is shown");
});

scenario("project.empty", async (p) => {
  // The regression: opening a project with no files.
  await p.command("closeProject");
  await p.wait("!document.getElementById('welcome').hidden");
  await p.js("window.repxProject({ act: 'new', name: 'Empty one' })");
  await p.wait("document.querySelector('#project-home') && !document.getElementById('project-home').hidden");
  assert((await p.text("#project-home")).includes("Empty one"), "an empty project shows its home");
  await p.command("closeProject");
  await p.wait("document.querySelector('#welcome .recent .pick')");
  await p.click("#welcome .recent .pick", "Empty one");
  await p.wait("!document.getElementById('project-home').hidden");
});

scenario("project.reopen", async (p) => {
  await p.command("closeProject");
  await p.wait("document.querySelector('#welcome .recent .pick')");
  await p.click("#welcome .recent .pick", "Check project");
  await p.wait("document.getElementById('file').textContent.includes('Check project')");
});

const pseudoText = (p) => p.text("#pseudo");
const closeDialogs = (p) => p.js("for (const d of document.querySelectorAll('dialog[open]')) d.close(); document.querySelectorAll('.rx-pop:popover-open').forEach((x) => x.hidePopover?.())");
const gotoFn = async (p, name) => { await p.command("funcs"); await p.js("document.getElementById('filter').value = ''"); await p.wait(`[...document.querySelectorAll('#list .row')].some((r) => r.textContent.includes(${JSON.stringify(name)}))`); await p.js(`[...document.querySelectorAll('#list .row')].find((r) => r.textContent.includes(${JSON.stringify(name)}))?.click()`); await p.wait(`document.getElementById('name').textContent === ${JSON.stringify(name)}`); await sleep(300); };

scenario("commands", async (p) => {
  // Every ready command that opens nothing permanent runs without an error.
  const ids = await p.js("[...new Set(Object.keys(window.repxCommandList()))]");
  const skip = new Set(["open", "addFiles", "importNames", "save", "closeProject", "newProject", "openProject", "fullScreen", "end", "emulate", "startDebug", "go", "pause", "step", "over", "out", "stepBack", "rewind", "runTo", "fork", "rejoin", "debug", "makeFunc", "nop", "invert", "bytes", "undo", "editUndo", "editRedo", "maximize", "resetLayout", "quit"]);
  // Phase 1's commands that change what later scenarios see, or edit.
  for (const id of ["funcNoReturn", "deleteFunc", "hide", "unhide", "makeCode", "makePascal", "align", "splitVar", "resetPtr", "mapVar", "collapse", "expandAll", "optBytes", "optPrefix", "optSp", "optAuto", "optAtt", "optUpper", "optHighlight", "syncViews", "hexW8", "hexW16", "hexW32", "hexW64", "hexBytes", "hexWords", "hexDwords", "hexQwords", "hexFloats", "hexAscii", "hexLatin1", "hexUtf16", "hexEbcdic", "hexEdit", "graphOverview", "selectRange", "searchWithin", "selectAll", "selectFunc", "reanalyze", "reanalyzeFunc", "fill", "importDif", "secondListing", "jumpNewWindow", "graphImage", "exportDif", "saveLayout", "deleteLayout"]) skip.add(id);
  // Phase 6: the listing's p-code lines, a listing option like those above.
  skip.add("optPcode");
  // And the program listing's toggles, which other scenarios try one by one.
  for (const id of ["program", "outline", "openData", "foldHere", "optOffset", "selAdd", "seekBack", "seekNot", "searchWithin", "selectRange"]) skip.add(id);
  let ran = 0;
  for (const id of ids) {
    if (skip.has(id) || id.startsWith("p.")) continue;
    const off = await p.js(`window.repxCommandList()[${JSON.stringify(id)}]`);
    if (off) continue;
    await p.js(`window.repxCommand(${JSON.stringify(id)})`).catch(() => {});
    await sleep(120);
    await closeDialogs(p);
    // A command may focus a field (the calculator's) or leave a file picker
    // open: put both back, so later scenarios' keys reach the workspace.
    await p.js("document.activeElement?.blur(); document.querySelectorAll('input[type=file][hidden]').forEach((i) => i.remove())");
    ran++;
  }
  assert(ran > 40, `ran ${ran} commands`);
  await p.command("read");
  await p.command("resetLayout");
  await p.command("zoomReset");
});

scenario("preferences", async (p) => {
  await p.command("preferences");
  await p.wait("document.querySelector('dialog.prefs[open]')");
  for (const page of ["Code and size", "Keyboard", "Toolbars and layout", "Sound", "Features", "Appearance"]) await p.click("dialog.prefs .pv-tab", page);
  const before = await p.js("document.documentElement.dataset.palette");
  await p.js("[...document.querySelectorAll('.pv-palette')].find((b) => b.getAttribute('aria-pressed') !== 'true').click()");
  await sleep(300);
  assert((await p.js("document.documentElement.dataset.palette")) !== before, "a palette is chosen in Preferences");
  assert(await p.js("!!document.querySelector('.pv-sample .pv-code')"), "the preview shows code");
  await p.js(`document.documentElement.dataset.palette = ${JSON.stringify(before)}`);
  await closeDialogs(p);
});

// ---- settings and icon sets ----
/** Open Settings once the last one has gone, so only one is on the page. */
const openSettings = async (p, command = "preferences") => {
  await p.wait("!document.querySelector('dialog.prefs')");
  await p.command(command);
  await p.wait("document.querySelector('dialog.prefs[open]')");
};
scenario("icons", async (p) => {
  await openSettings(p, "iconSettings");
  await p.wait("document.querySelectorAll('dialog.prefs .pv-set').length === 7");
  const look = { colour: "g[data-hue=call] path", solid: "path.solid[mask]", tiles: "rect.tile", pixel: "path.on", duotone: "path.t", hairline: "path", outline: "path" };
  for (const set of ["colour", "solid", "duotone", "tiles", "pixel", "hairline", "outline"]) {
    await p.js(`document.querySelector('dialog.prefs .pv-set[data-set=${set}]').click()`);
    await sleep(120);
    const [n, all] = await p.js(`[[...document.querySelectorAll('#toolbar svg.ic[data-ic]')].filter((s) => s.classList.contains('set-${set}')).length, document.querySelectorAll('#toolbar svg.ic[data-ic]').length]`);
    assert(n > 20 && n === all, `every toolbar icon is drawn in ${set}: ${n} of ${all}`);
    assert(await p.js(`!!document.querySelector('#toolbar svg.set-${set} ${look[set]}')`), `${set} icons are drawn as ${set}`);
    assert(await p.js(`document.querySelector('dialog.prefs .pv-set[data-set=${set}]').getAttribute('aria-pressed') === 'true'`), `${set} shows as chosen`);
  }
  assert(await p.js("document.querySelector('#toolbar svg.set-outline').getAttribute('viewBox') === '0 0 24 24'"), "outline icons are on the 24 grid");
  await p.js("document.querySelector('dialog.prefs .pv-set[data-set=pixel]').click()");
  assert(await p.js("document.querySelector('#toolbar svg.ic').getAttribute('viewBox') === '0 0 16 16'"), "pixel icons are on the 16 grid");
  // Each set card previews its own set, whatever the page uses.
  assert(await p.js("document.querySelectorAll('dialog.prefs .pv-set[data-set=solid] svg.set-solid').length === 8"), "the Solid card previews Solid icons");
  // Following the theme: Pixel in CRT, Outline in Modern.
  await p.js("document.querySelector('dialog.prefs input[aria-label=\"Follow the theme\"]').click()");
  const was = await p.js("document.documentElement.dataset.palette");
  await p.js("window.repxTheme('crt/phosphor')");
  await p.wait("!!document.querySelector('#toolbar svg.set-pixel')");
  await p.js("window.repxTheme('modern/graphite')");
  await p.wait("!!document.querySelector('#toolbar svg.set-outline')");
  // The choice is kept.
  await closeDialogs(p);
  await p.js("window.repxTheme(" + JSON.stringify(was) + ")");
  await openSettings(p, "iconSettings");
  await p.wait("document.querySelectorAll('dialog.prefs .pv-set').length === 7");
  await p.js("document.querySelector('dialog.prefs .pv-set[data-set=duotone]').click()");
  await sleep(500);
  const kept = JSON.parse(readFileSync(join(globalThis.CHECK_HOME, "settings.json"), "utf8"));
  assert(kept.ui?.icons === "duotone" && kept.ui?.iconsFollow === false, `the icon set is kept: ${JSON.stringify(kept.ui?.icons)}`);
  await p.js("document.querySelector('dialog.prefs .pv-set[data-set=outline]').click()");
  await closeDialogs(p);
});

scenario("settings.pages", async (p) => {
  await openSettings(p);
  const pages = await p.js("[...document.querySelectorAll('dialog.prefs .pv-tab')].map((b) => b.textContent)");
  assert(pages.join() === "Appearance,Icons,Code and size,Keyboard,Toolbars and layout,Workspace,Sound,Features,About", `pages: ${pages}`);
  // Every page is cards of rows, under its own title.
  for (const page of pages) {
    await p.click("dialog.prefs .pv-tab", page);
    assert(await p.js(`document.querySelector('dialog.prefs .pv-title h3').textContent === ${JSON.stringify(page)}`), `${page} has its title`);
    assert(await p.js("document.querySelectorAll('dialog.prefs .pv-body .pv-card').length > 0"), `${page} is made of cards`);
  }
  // Features: the counts and a bar for every area.
  await p.click("dialog.prefs .pv-tab", "Features");
  const [shown, ready] = await p.js("[document.querySelector('.pv-stat b').textContent, window.repxCounts?.()[0]]");
  assert(shown === ready.toLocaleString(), `Features shows ${shown} ready, the catalog has ${ready}`);
  assert(await p.js("document.querySelectorAll('.pv-area .pv-bar').length === 13"), "a bar for each of the 13 areas");
  // The author chip opens About, which credits the author and Ghidra.
  await p.js("document.querySelector('dialog.prefs .pv-side .pv-author').click()");
  await p.wait("document.querySelector('dialog.prefs .pv-title h3').textContent === 'About'");
  const about = await p.text("dialog.prefs .pv-body");
  for (const words of ["Rishi Saha", "@saintbelow", "github.com/saintbelow", "MITNC-1.1", "Ghidra 12.2", "Apache License 2.0"]) assert(about.includes(words) || (await p.text("dialog.prefs .pv-side")).includes(words), `About says ${words}`);
  assert(await p.js("document.querySelector('.pv-author.big').href === 'https://github.com/saintbelow'"), "the big chip links to the author's profile");
  await closeDialogs(p);
  // Help ▸ About repX and repX ▸ About repX open the same page.
  await openSettings(p, "aboutHelp");
  await p.wait("document.querySelector('dialog.prefs[open] .pv-title h3')?.textContent === 'About'");
  await closeDialogs(p);
});

scenario("settings.search", async (p) => {
  await openSettings(p);
  const find = (q) => p.js(`(() => { const s = document.querySelector('dialog.prefs .pv-search'); s.value = ${JSON.stringify(q)}; s.dispatchEvent(new Event('input')); return [...document.querySelectorAll('dialog.prefs .pv-found-head b')].map((b) => b.textContent); })()`);
  assert((await find("font")).includes("Code and size"), "font is found in Code and size");
  assert((await find("quitting")).join() === "Workspace", "quitting is found only in Workspace");
  assert((await find("pixel")).includes("Icons"), "pixel is found in Icons");
  assert(await p.js("[...document.querySelectorAll('dialog.prefs .pv-tab.dim-tab')].length >= 5"), "pages without a match are dimmed");
  // A found setting works where it is shown.
  await find("scanlines");
  assert(await p.js("!!document.querySelector('dialog.prefs .pv-found input[aria-label=\"Scanlines and glow\"]')"), "the found switch is there to use");
  assert((await find("zzzz nothing")).length === 0, "no match shows nothing");
  assert((await p.text("dialog.prefs .pv-title")).includes("Nothing matches"), "and says so");
  await p.js("(() => { const s = document.querySelector('dialog.prefs .pv-search'); s.value = ''; s.dispatchEvent(new Event('input')); })()");
  assert(await p.js("!document.querySelector('dialog.prefs .pv-tab.dim-tab')"), "clearing the search shows the page again");
  await closeDialogs(p);
});

scenario("settings.file", async (p) => {
  await openSettings(p);
  await p.click("dialog.prefs .pv-tab", "Workspace");
  // Save: the download is the settings repX keeps.
  const saved = await p.js(`new Promise((done) => {
    const was = URL.createObjectURL;
    URL.createObjectURL = (b) => { URL.createObjectURL = was; b.text().then(done); return "blob:x"; };
    [...document.querySelectorAll('dialog.prefs .pv-row')].find((r) => r.textContent.includes('Save settings')).querySelector('button').click();
  })`);
  const j = JSON.parse(saved);
  assert(j.ui && "keymap" in j.ui || j.theme !== undefined || j.effects !== undefined, `the file holds the settings: ${saved.slice(0, 80)}`);
  // Read: a file's settings replace those kept.
  await p.js(`(() => {
    const f = document.querySelector('dialog.prefs input[type=file]');
    const dt = new DataTransfer();
    dt.items.add(new File([JSON.stringify({ effects: false, ui: { keymap: "ghidra", icons: "tiles" } })], "mine.json", { type: "application/json" }));
    f.files = dt.files;
    f.dispatchEvent(new Event("change"));
  })()`);
  await p.wait("document.querySelector('dialog.prefs .pv-status').textContent.includes('mine.json')");
  let kept = JSON.parse(readFileSync(join(globalThis.CHECK_HOME, "settings.json"), "utf8"));
  assert(kept.ui?.keymap === "ghidra" && kept.ui?.icons === "tiles" && kept.effects === false, `read settings are kept: ${JSON.stringify(kept)}`);
  // A file that isn't settings is refused.
  await p.js(`(() => {
    const f = document.querySelector('dialog.prefs input[type=file]');
    const dt = new DataTransfer();
    dt.items.add(new File(["[1,2]"], "list.json"));
    f.files = dt.files;
    f.dispatchEvent(new Event("change"));
  })()`);
  await p.wait("document.querySelector('dialog.prefs .pv-status').textContent.includes(\"Couldn't read list.json\")");
  // Reset asks with a second click.
  const reset = "[...document.querySelectorAll('dialog.prefs .pv-row')].find((r) => r.textContent.includes('Reset every setting')).querySelector('button')";
  await p.js(`${reset}.click()`);
  assert((await p.js(`${reset}.textContent`)).includes("Click again"), "the first click only asks");
  kept = JSON.parse(readFileSync(join(globalThis.CHECK_HOME, "settings.json"), "utf8"));
  assert(kept.ui?.keymap === "ghidra", "nothing is reset yet");
  await p.js(`${reset}.click()`);
  await p.wait("document.querySelector('dialog.prefs .pv-status').textContent.includes('back to how repX starts')");
  kept = JSON.parse(readFileSync(join(globalThis.CHECK_HOME, "settings.json"), "utf8"));
  assert(!kept.ui && kept.effects === true, `every setting is reset: ${JSON.stringify(kept)}`);
  await closeDialogs(p);
  await p.js("window.repxKeymap('repx')");
});

scenario("keymaps", async (p) => {
  await p.js("window.repxKeymap('ida')");
  await sleep(150);
  assert((await p.js("window.repxCommandKeys('makeFunc')")) === "P", "IDA's P makes a function");
  assert((await p.js("window.repxCommandKeys('rename')")) === "N", "IDA's N renames");
  await p.js("window.repxKeymap('ghidra')");
  assert((await p.js("window.repxCommandKeys('rename')")) === "L", "Ghidra's L renames");
  await p.js("window.repxKeymap('x64')");
  assert((await p.js("window.repxCommandKeys('goto')")) === "Ctrl G", "x64dbg's Ctrl G goes to");
  await p.js("window.repxKeymap('repx')");
});

scenario("project.home", async (p) => {
  await p.command("projectHome");
  await p.wait("document.querySelector('#pane-project .ph-files')");
  const t = await p.text("#pane-project");
  assert(t.includes("types_x64.o") && t.includes("hello_x64.o"), "the project's files are listed");
  await p.js("[...document.querySelectorAll('#pane-project .go')].find((b) => b.textContent === 'hello_x64.o').click()");
  await p.wait("document.getElementById('file').textContent.includes('hello_x64.o')");
  await p.js("[...document.querySelectorAll('#pane-project .go, #list .row')].find((b) => b.textContent.includes('types_x64.o'))?.click()");
  await p.command("projectHome");
  await p.js("[...document.querySelectorAll('#pane-project .go')].find((b) => b.textContent === 'types_x64.o').click()");
  await p.wait("document.getElementById('file').textContent.includes('types_x64.o')");
  await loaded(p, "conn_fd");
});

scenario("file.info", async (p) => {
  await p.command("fileInfo");
  await p.wait("document.querySelector('dialog[open] .info-table')");
  const t = await p.text("dialog[open]");
  assert(/SHA256\s+[0-9a-f]{64}/.test(t) && /MD5\s+[0-9a-f]{32}/.test(t), "hashes are shown");
  await closeDialogs(p);
});

scenario("export", async (p) => {
  for (const what of ["c", "asm", "map", "names", "calls-dot", "calls-graphml"]) {
    const r = await p.js(`window.repxAsk({ do: "export", what: ${JSON.stringify(what)} })`);
    assert(r.text && r.name, `export ${what}`);
  }
  const cfg = await p.js("window.repxAsk({ do: 'export', what: 'cfg-dot', addr: '0x400000' })");
  assert(cfg.text.includes("digraph"), "a flow graph as DOT");
});

scenario("rename", async (p) => {
  await gotoFn(p, "conn_fd");
  await p.press("N");
  await p.answer("fd_of");
  await p.wait("document.getElementById('name').textContent === 'fd_of'");
  await p.press("Ctrl Z");
  await p.wait("document.getElementById('name').textContent === 'conn_fd'");
});

scenario("comment", async (p) => {
  await gotoFn(p, "conn_fd");
  await p.press(";");
  await p.answer("reads the descriptor");
  assert((await p.text("#listing")).includes("reads the descriptor"), "the comment shows in the listing");
  await p.press("Ctrl Z");
});

scenario("types", async (p) => {
  await p.command("p.types");
  await p.js(`window.repxAsk({ do: "declare", c: "enum state { IDLE, BUSY = 3, DONE }; struct hdr { unsigned short kind; unsigned int len; }; struct conn { int fd; enum state state; struct hdr hdr; long sent[4]; struct conn *next; char name[16]; }; int conn_fd(struct conn *c); int count_busy(struct conn *c);" })`);
  await gotoFn(p, "count_busy");
  const t = await pseudoText(p);
  assert(t.includes("c->state == BUSY") && t.includes("c = c->next"), "pseudo-C reads through the types");
  await p.command("signature");
  await p.answer("int count_busy(struct conn *list)");
  assert((await pseudoText(p)).includes("list->next"), "the signature names the parameter");
  await p.command("typeGlobal");
  await closeDialogs(p);
});

scenario("variables", async (p) => {
  await gotoFn(p, "count_busy");
  await p.js("[...document.querySelectorAll('#pseudo .var')].find((v) => v.textContent === 'v1').click()");
  await sleep(150);
  assert((await p.js("document.querySelectorAll('#pseudo .var.hot').length")) >= 3, "every use lights up");
  await p.js("document.getElementById('pseudo').focus()");
  await p.press("N");
  await p.answer("busy");
  assert((await pseudoText(p)).includes("busy"), "renamed");
  await p.js("[...document.querySelectorAll('#pseudo .var')].find((v) => v.textContent === 'busy').click()");
  await p.press("Y");
  await p.answer("unsigned int");
  assert((await pseudoText(p)).includes("unsigned int busy"), "typed");
});

scenario("bookmarks", async (p) => {
  await gotoFn(p, "finish");
  await p.press("Alt M");
  await p.answer("look here");
  assert(await p.js("!!document.querySelector('#listing .row.marked')"), "the bookmark shows");
  await gotoFn(p, "conn_fd");
  await p.press("Ctrl M");
  await p.wait("document.getElementById('name').textContent === 'finish'");
  await p.command("prevMark");
});

scenario("make.function", async (p) => {
  await gotoFn(p, "conn_fd");
  await p.js("[...document.querySelectorAll('#listing .row')].find((r) => r.textContent.includes('400002')).click()");
  await p.command("makeFunc");
  await p.wait("[...document.querySelectorAll('#list .row')].some((r) => r.textContent.includes('sub_400002'))");
  await p.press("Ctrl Z");
  await p.wait("![...document.querySelectorAll('#list .row')].some((r) => r.textContent.includes('sub_400002'))");
});

scenario("patches", async (p) => {
  await gotoFn(p, "conn_fd");
  await p.js("[...document.querySelectorAll('#listing .row')].find((r) => r.textContent.includes('400000')).click()");
  await p.command("nop");
  await p.wait("!document.getElementById('save').hidden");
  await p.command("undo");
  await p.wait("document.getElementById('save').hidden");
  // Undoing goes on from there: the edit before the patch is next.
  await p.command("comment");
  await p.answer("first");
  await p.command("nop");
  await p.wait("!document.getElementById('save').hidden");
  await p.command("undo");
  await p.wait("document.getElementById('save').hidden");
  const kept = "window.repxAsk({ do: 'project' }).then((j) => Object.values(j.comments || {}).includes('first'))";
  assert(await p.js(kept), "the comment outlives the patch");
  await p.command("editUndo");
  await p.wait(`${kept}.then((x) => !x)`);
});

scenario("copy", async (p) => {
  await gotoFn(p, "conn_fd");
  for (const id of ["copyAddr", "copyInsn", "copyBytes", "copyName", "copyFunction", "copyListing"]) await p.command(id);
});

scenario("navigation", async (p) => {
  await gotoFn(p, "conn_fd");
  await p.command("next");
  await p.wait("document.getElementById('name').textContent === 'total_sent'");
  // In a browser, Back is Backspace: Escape belongs to full screen there.
  assert((await p.js("window.repxCommandKeys('back')")) === "Backspace", "back is Backspace in a browser");
  assert((await p.text("#foot .keys")).includes("back"), "the footer names the back key");
  // Full screen asks the browser to leave Escape to the page. Headless Chrome
  // has no screen to fill, so its full screen is stood in for here.
  await p.js("window.lockedKeys = null; Object.defineProperty(navigator, 'keyboard', { value: { lock: async (k) => { window.lockedKeys = k; }, unlock() {} }, configurable: true }); document.documentElement.requestFullscreen = async () => {}; true");
  await p.command("fullScreen");
  await p.wait("JSON.stringify(window.lockedKeys) === '[\"Escape\"]'");
  await p.press("Backspace");
  await p.wait("document.getElementById('name').textContent === 'conn_fd'");
  await p.press("Ctrl Enter");
  await p.wait("document.getElementById('name').textContent === 'total_sent'");
  await p.command("navHistory");
  await p.wait("document.querySelector('dialog[open] .picks-plain')");
  await closeDialogs(p);
});

scenario("xrefs", async (p) => {
  await gotoFn(p, "announce");
  await p.command("xrefsFrom");
  await p.wait("document.getElementById('pane-results').innerText.includes('send_hdr')");
  await p.press("X");
});

scenario("calls", async (p) => {
  await gotoFn(p, "announce");
  await p.command("callTree");
  await p.wait("document.getElementById('pane-calls').innerText.includes('send_hdr')");
});

scenario("search", async (p) => {
  await p.press("Alt B");
  await p.answer("8b ?? c3");
  await p.wait("document.getElementById('pane-results').innerText.includes('conn_fd')");
  await p.command("searchPseudo");
  await p.answer("send_hdr(");
  await p.wait("document.getElementById('pane-results').innerText.includes('announce')");
  await p.press("F3");
  await p.press("Shift F3");
  await p.command("searchInsn");
  await p.answer("cmp");
  await p.wait("document.getElementById('pane-results').innerText.includes('count_busy')");
});

scenario("desktops", async (p) => {
  for (const [key, panel] of [["2", "graph"], ["3", "hex"], ["4", "registers"], ["1", "listing"]]) {
    await p.press(key);
    await p.wait(`!!document.querySelector('#dockhost [data-panel="${panel}"]')`);
  }
});

scenario("panels", async (p) => {
  await p.command("read");
  await p.command("p.findings");
  await p.wait("document.querySelector('#dockhost [data-panel=findings][aria-selected=true]')");
  await p.js("document.querySelector('#dockhost [data-panel=findings] .dock-x').click()");
  await sleep(150);
  assert(!(await p.js("!!document.querySelector('#dockhost [data-panel=findings]')")), "a panel closes");
  await p.command("p.findings");
  assert(await p.js("!!document.querySelector('#dockhost [data-panel=findings]')"), "and reopens");
  // Drag Calls to the left side of the listing's group: a new split.
  const groups = await p.js("document.querySelectorAll('#dockhost .dock-group').length");
  const at = await p.js("(() => { const t = document.querySelector('#dockhost [data-panel=calls]').getBoundingClientRect(); const g = document.querySelector('#dockhost [data-panel=listing]').closest('.dock-group').getBoundingClientRect(); return [t.x + 10, t.y + 8, g.x + 12, g.y + g.height / 2]; })()");
  await p.send("Input.dispatchMouseEvent", { type: "mousePressed", x: at[0], y: at[1], button: "left", clickCount: 1 });
  for (let i = 1; i <= 8; i++) await p.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: at[0] + (at[2] - at[0]) * i / 8, y: at[1] + (at[3] - at[1]) * i / 8, button: "left" });
  await p.send("Input.dispatchMouseEvent", { type: "mouseReleased", x: at[2], y: at[3], button: "left", clickCount: 1 });
  await sleep(300);
  assert((await p.js("document.querySelectorAll('#dockhost .dock-group').length")) === groups + 1, "dragging a tab to a side splits the group");
  await p.command("maximize");
  await p.command("maximize");
  await p.command("resetLayout");
  assert((await p.js("document.querySelectorAll('#dockhost .dock-group').length")) === 4, "reset restores the layout");
});

scenario("lists", async (p) => {
  for (const [id, has] of [["strs", ""], ["imps", ""], ["exps", "conn_fd"], ["secs", ".text"], ["syms", "conn_fd"], ["marks", ""], ["notes", ""], ["files", "hello_x64.o"], ["funcs", "conn_fd"]]) {
    await p.command(id);
    if (has) await p.wait(`document.getElementById('list').innerText.includes(${JSON.stringify(has)})`);
  }
});

scenario("toolbars", async (p) => {
  const n = await p.js("document.querySelectorAll('#toolbar .tool').length");
  assert(n > 40, `${n} tools`);
  await p.js("window.repxToolbar('debug', false)");
  assert(await p.js("document.querySelector('#toolbar [data-bar=debug]').hidden"), "a toolbar hides");
  await p.js("window.repxToolbar('debug', true)");
});

scenario("zoom", async (p) => {
  const row = () => p.js("getComputedStyle(document.documentElement).getPropertyValue('--row')");
  const before = await row();
  await p.press("Ctrl =");
  assert((await row()) !== before, "code grows");
  await p.press("Ctrl 0");
});

scenario("debug", async (p) => {
  await gotoFn(p, "conn_fd");
  await p.js("[...document.querySelectorAll('#listing .row')].find((r) => r.textContent.includes('400000')).click()");
  await p.press("F2");
  await p.command("emulate");
  await p.wait("document.body.dataset.session");
  await p.press("F7");
  await p.press("Shift F7");
  await p.command("p.threads");
  await p.command("p.modules");
  await p.command("clearBreaks");
  await p.command("end");
  await p.wait("!document.body.dataset.session");
  await p.command("read");
});
// ---- debugger: x64dbg's windows and commands (gui/debugwin.js) ----
// Each runs an emulated session of checksum() in mind_a64.o, which loops
// over the bytes it is given; a live process can't run here, so live-only
// commands are checked to be unavailable, and tests/live.rs runs them.
const DW = "window.repxDebugWindows";
/** Wait, and say where the session is if it times out. */
async function want(p, expr, ms = 20000) {
  try { await p.wait(expr, ms); } catch (e) { throw new Error(`${e.message} | ${JSON.stringify(await p.js(`({ reason: ${DW}.dbg.s?.reason, status: ${DW}.dbg.s?.status, count: ${DW}.dbg.s?.count, running: ${DW}.dbg.running })`))}`); }
}
const dbgState = (p, k) => p.js(`${DW}.dbg.s?.${k}`);
const stoppedHere = (p) => p.wait(`${DW}.dbg.s?.status === 'stopped' && !${DW}.dbg.running`);
/** As if just opened: other scenarios run every command, toggles included. */
const fresh = (p) => p.js(`${DW}.cover = false; ${DW}.stopAnimating(); Object.assign(${DW}.events, { entry: true, library: false, thread: false }); if (document.getElementById('start-entry')) document.getElementById('start-entry').checked = true; if (!${DW}.dbg.s) { ${DW}.dbg.pending = []; ${DW}.dbg.stops.clear(); }`);
async function openFile(p, name) {
  await p.command("projectHome");
  await want(p, "document.querySelector('#pane-project .go')");
  await p.js(`[...document.querySelectorAll('#pane-project .go')].find((b) => b.textContent === ${JSON.stringify(name)}).click()`);
  await want(p, `document.getElementById('file').textContent.includes(${JSON.stringify(name)})`);
  await sleep(300);
}
/** checksum's loop head, its start, and the address of bytes to sum. */
async function checksumFacts(p) {
  const at = (await p.js("window.repxAsk({ do: 'locate', q: 'checksum' })")).addr;
  const f = await p.js(`window.repxAsk({ do: 'function', addr: ${JSON.stringify(at)} })`);
  const head = f.blocks.find((b) => f.blocks.some((o) => BigInt(o.a) >= BigInt(b.a) && o.succ.some(([t]) => t === b.a))).a;
  const data = (await p.js("window.repxAsk({ do: 'locate', q: 'matmul' })")).addr;
  return { at, head, data };
}
const pickRow = (p, addr) => p.js(`(() => { const r = [...document.querySelectorAll('#listing .row')].find((r) => r.querySelector('.a')?.textContent.trim() === ${JSON.stringify(addr.slice(2))}); r?.click(); return !!r; })()`);
async function emulateChecksum(p, n = 6) {
  await fresh(p);
  await openFile(p, "mind_a64.o");
  await gotoFn(p, "checksum");
  const f = await checksumFacts(p);
  await p.js(`document.getElementById('start-input').value = ${JSON.stringify(`${f.data} ${n}`)}`);
  await p.command("emulate");
  await want(p, "document.body.dataset.session");
  await stoppedHere(p);
  return f;
}
async function endDebugging(p) {
  await closeDialogs(p);
  if (await p.js("!!document.body.dataset.session")) { await p.command("end"); await want(p, "!document.body.dataset.session"); }
  await p.js(`${DW}.dbg.pending = []; ${DW}.dbg.stops.clear()`);
  await openFile(p, "types_x64.o");
  await p.command("read");
}
const dialogButton = (p, text) => p.click("dialog[open] .actions button", text);
const off = (p, id) => p.js(`window.repxCommandList()[${JSON.stringify(id)}]`);

scenario("debug.points", async (p) => {
  await fresh(p);
  await openFile(p, "mind_a64.o");
  await gotoFn(p, "checksum");
  const f = await checksumFacts(p);
  // Made before starting: kept with its condition and log, and sent at the start.
  assert(await pickRow(p, f.head), "the loop head is in the listing");
  await p.command("bpCondition");
  await want(p, "document.querySelector('dialog.dw-editor[open]')");
  await p.js("document.querySelector('dialog.dw-editor input[data-k=condition]').value = '$hits == 3'; document.querySelector('dialog.dw-editor input[data-k=log]').value = 'pass {d:$hits}'");
  await dialogButton(p, "Save");
  assert((await p.js(`${DW}.dbg.pending.find((x) => x.addr === ${JSON.stringify(f.head)})?.condition`)) === "$hits == 3", "kept before starting");
  await p.command("p.bps");
  await want(p, "document.querySelector('#pane-bps .dw-bps')");
  await p.js(`document.getElementById('start-input').value = ${JSON.stringify(`${f.data} 6`)}`);
  await p.command("emulate");
  await want(p, "document.body.dataset.session");
  await stoppedHere(p);
  assert((await dbgState(p, "points[0]?.condition")) === "$hits == 3", "sent with the start");
  await p.press("F9");
  await want(p, `${DW}.dbg.s?.reason === 'breakpoint' && ${DW}.dbg.s?.points[0]?.hits === 3`);
  await p.command("p.log");
  await want(p, "document.getElementById('dw-log')?.textContent.includes('pass 3')");
  // Edited in the table: from hit 5, then off and on.
  await p.command("p.bps");
  await want(p, "document.querySelector('#pane-bps input[data-k=after]')");
  await p.js("{ const f = document.querySelector('#pane-bps input[data-k=after]'); f.value = '5'; f.dispatchEvent(new Event('change')) }");
  await want(p, `${DW}.dbg.s?.points[0]?.after === 5`);
  await p.js("{ const c = document.querySelector('#pane-bps input[data-k=enabled]'); c.checked = false; c.dispatchEvent(new Event('change')) }");
  await want(p, `${DW}.dbg.s?.points[0]?.enabled === false`);
  await p.command("bpEnableAll");
  await want(p, `${DW}.dbg.s?.points[0]?.enabled === true`);
  await p.command("bpDisableAll");
  await want(p, `${DW}.dbg.s?.points[0]?.enabled === false`);
  await pickRow(p, f.head);
  await p.command("bpToggle");
  await want(p, `${DW}.dbg.s?.points[0]?.enabled === true`);
  await p.command("bpOnce");
  await want(p, `${DW}.dbg.s?.points[0]?.once === true`);
  for (const [cmd, k, v] of [["bpLog", "log", "x={x0}"], ["bpCommand", "command", "log from a command"], ["bpHits", "after", "6"]]) {
    await p.command(cmd);
    await want(p, `document.activeElement?.dataset.k === ${JSON.stringify(k)}`);
    await p.js(`document.activeElement.value = ${JSON.stringify(v)}`);
    await dialogButton(p, "Save");
    await want(p, `String(${DW}.dbg.s?.points[0]?.${k}) === ${JSON.stringify(v)}`);
  }
  // Every other kind.
  await pickRow(p, f.at);
  await p.command("bpHardware");
  await want(p, `${DW}.dbg.s?.points.some((x) => x.kind === 'hardware')`);
  for (const [cmd, kind] of [["bpWrite", "write"], ["bpRead", "read"], ["bpAccess", "access"]]) {
    await p.command(cmd);
    await p.answer("sp - 16, 8");
    await want(p, `${DW}.dbg.s?.points.some((x) => x.kind === ${JSON.stringify(kind)} && x.size === 8)`);
  }
  await p.command("bpLibrary");
  await p.answer("libz");
  await want(p, `${DW}.dbg.s?.points.some((x) => x.kind === 'library' && x.name === 'libz')`);
  await p.command("bpImport");
  await p.answer("malloc");
  await want(p, `${DW}.dbg.s?.points.some((x) => x.name === 'malloc')`);
  await want(p, "document.querySelectorAll('#pane-bps tbody tr').length === 7");
  // Removed from a row's menu.
  await p.js("document.querySelectorAll('#pane-bps tbody tr')[6].querySelector('.more').click()");
  await menuSays(p, "Remove");
  await p.click(".rx-menu:popover-open button", "Remove");
  await want(p, `${DW}.dbg.s?.points.length === 6`);
  // Without its condition, the one-shot pauses on hit 6, runs its command,
  // and is gone.
  await p.js("{ const f = document.querySelector('#pane-bps input[data-k=condition]'); f.value = ''; f.dispatchEvent(new Event('change')) }");
  await want(p, `${DW}.dbg.s?.points[0]?.condition === ''`);
  await p.command("go");
  await want(p, `${DW}.dbg.s?.status === 'stopped' && !${DW}.dbg.s.points.some((x) => x.once)`);
  assert((await dbgState(p, "reason")) === "breakpoint", "paused at it");
  await want(p, "document.getElementById('dw-log')?.textContent.includes('from a command')");
  await endDebugging(p);
});

scenario("debug.run", async (p) => {
  const f = await emulateChecksum(p);
  const count = () => dbgState(p, "count");
  await p.command("stepN");
  await p.answer("5");
  await want(p, `${DW}.dbg.s?.count === 5 && !${DW}.dbg.running`);
  const pc = await dbgState(p, "pc");
  await p.command("skip");
  await want(p, `${DW}.dbg.s?.pc !== ${JSON.stringify(pc)} && ${DW}.dbg.s?.count === 5`);
  await pickRow(p, f.at);
  await p.command("setIp");
  await want(p, `${DW}.dbg.s?.pc === ${JSON.stringify(f.at)}`);
  await p.command("runUntil");
  await p.answer("$count >= 12");
  await want(p, `${DW}.dbg.s?.reason?.includes('after') && !${DW}.dbg.running`);
  assert((await count()) >= 12, "ran until");
  await p.command("traceInto");
  await want(p, "document.querySelector('dialog[open] input[data-k=until]')");
  await p.js("document.querySelector('dialog[open] input[data-k=until]').value = '$count >= 20'; document.querySelector('dialog[open] input[data-k=log]').value = 'traced {a:pc}'");
  await dialogButton(p, "Trace into");
  await want(p, `${DW}.dbg.s?.reason?.includes('after') && ${DW}.dbg.s?.count >= 20 && !${DW}.dbg.running`);
  await p.command("p.log");
  await want(p, "document.getElementById('dw-log')?.textContent.includes('traced 0x')");
  await p.command("traceOver");
  await want(p, "document.querySelector('dialog[open] input[data-k=max]')");
  await p.js("document.querySelector('dialog[open] input[data-k=max]').value = '3'");
  await dialogButton(p, "Trace over");
  await want(p, `${DW}.dbg.s?.reason === 'stepped 3 times' && !${DW}.dbg.running`);
  // Animating steps until stopped.
  const before = await count();
  await p.js("window.repxCommand('animateInto')");
  await want(p, `${DW}.dbg.s?.count >= ${before + 3}`);
  await p.command("stopTrace");
  await want(p, `!${DW}.animating && !${DW}.dbg.running`);
  const mid = await count();
  await p.js("window.repxCommand('animateOver')");
  await want(p, `${DW}.dbg.s?.count >= ${mid + 2}`);
  await p.command("animateOver");
  await want(p, `!${DW}.animating && !${DW}.dbg.running`);
  // Record what runs, colour it, and clear it.
  await p.command("traceRecord");
  await want(p, `${DW}.dbg.s?.recording === true`);
  await p.command("coverage");
  await p.command("go");
  await want(p, `${DW}.dbg.s?.status === 'ended'`);
  await want(p, `${DW}.covered.size > 5`);
  // The run returned, so the listing shows where it went; come back.
  await gotoFn(p, "checksum");
  await want(p, "document.querySelectorAll('#listing .row.covered').length > 3");
  assert(await p.js("window.repxDebugWindows.ui.graph.covered?.size > 5"), "the graph is told");
  await p.command("clearCoverage");
  await want(p, `${DW}.covered.size === 0`);
  await p.command("coverage");
  // Restarted with the same breakpoints; at the start again.
  await p.command("restart");
  await want(p, `${DW}.dbg.s?.reason?.startsWith('restarted') && ${DW}.dbg.s?.pc === ${JSON.stringify(f.at)}`);
  await p.command("runToUser");
  await want(p, `${DW}.dbg.s?.reason === "already in the program's own code"`);
  assert(await off(p, "detach"), "detaching is for live processes");
  assert(await off(p, "threadSuspend") && await off(p, "loadSymbols") && await off(p, "freeMemory"), "live only");
  await p.command("runOptions");
  await want(p, "document.getElementById('start-env') && document.getElementById('start-entry')?.checked");
  await endDebugging(p);
});

scenario("debug.memory", async (p) => {
  const f = await emulateChecksum(p);
  await p.command("p.memmap");
  await want(p, "document.querySelector('#pane-memmap .dw-map')?.innerText.includes('[stack]')");
  await p.command("allocMemory");
  await p.answer("4096, rw");
  await want(p, `${DW}.allocated`);
  const buf = await p.js(`${DW}.allocated`);
  await p.command("fillMemory");
  await p.answer(`${buf}, 32, de ad`);
  await p.command("findMemory");
  await p.answer("de ad ?? ad");
  await want(p, "document.querySelector('dialog[open]')?.innerText.includes('15 found')");
  await closeDialogs(p);
  const code = (await p.js(`window.repxAsk({ do: 'hex', addr: ${JSON.stringify(f.at)}, len: 4 })`)).bytes.match(/../g).join(" ");
  await p.command("findModules");
  await p.answer(code);
  await want(p, "/[1-9]\\d* found/.test(document.querySelector('dialog[open]')?.innerText || '')");
  await closeDialogs(p);
  // Dump 2 at an expression, in every format.
  await p.command("gotoDump");
  await p.answer(buf);
  await want(p, "document.querySelector('#pane-dump2 .dw-row')?.innerText.includes('de ad de ad')");
  for (const fmt of ["words", "dwords", "qwords", "addresses", "floats", "doubles", "code", "bytes"]) {
    await p.js(`{ const s = document.querySelector('#pane-dump2 select'); s.value = ${JSON.stringify(fmt)}; s.dispatchEvent(new Event('change')) }`);
    await want(p, "document.querySelectorAll('#pane-dump2 .dw-row').length > 3");
  }
  assert((await p.text("#pane-dump2 .dw-row")).includes("de ad"), "bytes again");
  for (const id of ["p.dump3", "p.dump4", "p.dump5"]) { await p.command(id); await want(p, `document.querySelector('#pane-${id.slice(2)} select')`); }
  await p.command("p.dump2");
  // Copy as C, edit as text, save to a file, and load one in.
  await p.js("document.querySelector('#pane-dump2 .dw-row').click()");
  await p.command("copyC");
  assert((await p.js(`${DW}.copied`)).includes("unsigned char data[16] = {\n  0xde, 0xad"), "a C array");
  await p.command("editText");
  await p.answer("hi\\0");
  assert((await p.js(`window.repxAsk({ do: 'debug', act: 'read', addr: ${JSON.stringify(buf)}, len: 3 })`)).bytes === "686900", "written as text");
  await p.command("saveMemory");
  await p.answer(`${buf}, 64`);
  await want(p, `${DW}.saved?.size === 64`);
  await p.js(`${DW}.nextFile = new File([new Uint8Array([0x41, 0x42, 0x43])], 'abc.bin')`);
  await p.command("loadMemory");
  await p.answer(buf);
  await want(p, `window.repxAsk({ do: 'debug', act: 'read', addr: ${JSON.stringify(buf)}, len: 3 }).then((r) => r.bytes === '414243')`);
  // Follow a register's value in the dump, the code and the stack.
  await p.js("[...document.querySelectorAll('#reg-rows tr')].find((r) => r.firstChild.textContent === 'sp').click()");
  await p.command("followStack");
  await p.command("followDump");
  await want(p, "document.querySelector('#dump .row')");
  await p.js("[...document.querySelectorAll('#reg-rows tr')].find((r) => r.firstChild.textContent === 'pc').click()");
  await p.command("followCode");
  await want(p, "document.getElementById('name').textContent === 'checksum'");
  await p.js("document.querySelector('#pane-memmap tbody tr')?.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, clientX: 300, clientY: 300 }))");
  await menuSays(p, "Follow in dump");
  await closeDialogs(p);
  await endDebugging(p);
});

scenario("debug.state", async (p) => {
  const f = await emulateChecksum(p);
  // Every register; flags flip when clicked, here and in Registers.
  await p.command("p.cpu");
  await want(p, "document.querySelector('#pane-cpu .dw-flags .flag')");
  assert(await p.js("document.getElementById('pane-cpu').textContent.includes('v31')"), "vector registers too");
  const z = await p.js(`${DW}.dbg.s.flags.z`);
  await p.js("document.querySelector('#pane-cpu .flag[data-flag=zf]').click()");
  await want(p, `${DW}.dbg.s.flags.z === ${!z}`);
  await p.js("[...document.querySelectorAll('#flags .flag')].find((b) => b.textContent === 'z').click()");
  await want(p, `${DW}.dbg.s.flags.z === ${z}`);
  // Increment, decrement and zero the picked register.
  await p.js("[...document.querySelectorAll('#reg-rows tr')].find((r) => r.firstChild.textContent === 'x5').click()");
  const x5 = () => p.js(`${DW}.dbg.s.registers.find((r) => r.name === 'x5').value`);
  const v = BigInt(await x5());
  await p.command("regIncrement");
  await want(p, `${DW}.dbg.s.registers.find((r) => r.name === 'x5').value === ${JSON.stringify("0x" + (v + 1n).toString(16))}`);
  await p.command("regDecrement");
  await want(p, `${DW}.dbg.s.registers.find((r) => r.name === 'x5').value === ${JSON.stringify("0x" + v.toString(16))}`);
  await p.command("regZero");
  await want(p, `${DW}.dbg.s.registers.find((r) => r.name === 'x5').value === '0x0'`);
  assert((await x5()) === "0x0", "zeroed");
  await p.js("[...document.querySelectorAll('#reg-rows tr')].find((r) => r.firstChild.textContent === 'x1').dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, clientX: 300, clientY: 300 }))");
  await menuSays(p, "Increment");
  await closeDialogs(p);
  await p.command("copyRegisters");
  assert((await p.js(`${DW}.copied`)).includes("x0 "), "every register copied");
  // The stack: at the frame pointer, locked, and back at the stack pointer.
  await p.command("stackFollowFp");
  await p.command("stackLock");
  await want(p, `${DW}.dbg.stackAt === null`);
  await p.command("stackLock");
  await want(p, `${DW}.dbg.stackAt`);
  await p.press("F7");
  await stoppedHere(p);
  assert(await p.js(`${DW}.dbg.stackAt`), "stays locked");
  await p.command("stackFollowSp");
  await want(p, `${DW}.dbg.stackAt === null`);
  await p.command("copyCallStack");
  assert((await p.js(`${DW}.copied`)).includes("checksum"), "the call stack copied");
  // Watch, Locals, Handles, Signals, Threads and Modules.
  await p.command("watchAdd");
  await p.answer("x1 + 1");
  await want(p, "document.querySelector('#pane-watch .dw-watch')?.innerText.includes('0x7')");
  await p.command("p.locals");
  await want(p, "document.getElementById('pane-locals').innerText.includes('Locals of checksum')");
  await p.command("p.handles");
  await want(p, "document.getElementById('pane-handles').innerText.includes('live process')");
  await p.command("p.signals");
  await want(p, "document.querySelector('#pane-signals input[data-signal=\"14\"][data-k=stop]')");
  await p.js("const c = document.querySelector('#pane-signals input[data-signal=\"14\"][data-k=stop]'); c.checked = true; c.dispatchEvent(new Event('change'))");
  await want(p, "window.repxAsk({ do: 'debug', act: 'signals' }).then((r) => r.rows.find((s) => s.signal === 14).stop)");
  await p.command("p.threads");
  await want(p, "document.getElementById('pane-threads').innerText.includes('one thread')");
  await p.command("p.modules");
  await want(p, "document.getElementById('pane-modules').innerText.includes('only this file')");
  // The command line, and the log.
  await p.command("commandLine");
  await want(p, "document.activeElement?.id === 'dw-command'");
  await p.js("document.getElementById('dw-command').value = '? 6 * 7'; document.querySelector('.dw-command').requestSubmit()");
  await want(p, "document.getElementById('dw-log').textContent.includes('0x2a = 42')");
  // Events, chosen for the next start too.
  for (const [cmd, k] of [["eventLibrary", "library"], ["eventThread", "thread"]]) {
    await p.command(cmd);
    await want(p, `${DW}.dbg.s?.events?.${k} === true`);
    await p.command(cmd);
    await want(p, `${DW}.dbg.s?.events?.${k} === false`);
  }
  await p.command("eventEntry");
  assert(!(await p.js(`${DW}.events.entry`)) && !(await p.js("document.getElementById('start-entry').checked")), "entry off");
  await p.command("eventEntry");
  // A snapshot, a change, the difference, and the file.
  await p.command("snapshot");
  await want(p, `${DW}.dbg.s?.snapshots === 1`);
  await p.command("regZero");
  await p.press("F7");
  await stoppedHere(p);
  await p.command("compareSnapshot");
  await want(p, "document.querySelector('dialog[open]')?.innerText.includes('Changed since the snapshot')");
  assert((await p.js(`${DW}.diffShown.registers`)) > 0, "registers changed");
  await closeDialogs(p);
  await p.command("saveSnapshot");
  await want(p, `${DW}.saved?.name === 'repx-snapshot.bin' && ${DW}.saved.size > 100`);
  // Comments and labels made while debugging are kept in the project.
  await pickRow(p, f.head);
  await p.command("comment");
  await p.answer("seen while debugging");
  await p.command("rename");
  await p.answer("crc_loop");
  const project = await p.js("window.repxAsk({ do: 'project' })");
  assert(JSON.stringify(project).includes("seen while debugging") && JSON.stringify(project).includes("crc_loop"), "kept in the project");
  await p.command("rename");
  await p.answer("");
  await p.command("comment");
  await p.answer("");
  await endDebugging(p);
});

scenario("debug.attach", async (p) => {
  // The process picker lists what this user can see, and filters it.
  await p.command("attach");
  await want(p, "document.querySelectorAll('dialog.dw-attach[open] .dw-proc').length > 1");
  const total = await p.js("document.querySelectorAll('dialog.dw-attach .dw-proc').length");
  const path = await p.js("[...document.querySelectorAll('dialog.dw-attach .dw-proc')].map((b) => b.lastChild.textContent).find((t) => t.length > 12)");
  await p.js(`{ const f = document.querySelector('dialog.dw-attach input'); f.value = ${JSON.stringify(path)}; f.dispatchEvent(new Event('input')) }`);
  await want(p, `[...document.querySelectorAll('dialog.dw-attach .dw-proc')].every((b) => b.textContent.toLowerCase().includes(${JSON.stringify(path.toLowerCase())}))`);
  assert((await p.js("document.querySelectorAll('dialog.dw-attach .dw-proc').length")) < total, "filtered");
  await dialogButton(p, "Attach");
  await want(p, "document.querySelector('dialog.dw-attach[open] .error')?.textContent.includes('Pick a process')");
  await dialogButton(p, "Cancel");
  await closeDialogs(p);
});

scenario("history", async (p) => {
  await gotoFn(p, "conn_fd");
  await p.press("Alt M");
  await p.answer("one");
  await p.command("p.history");
  await p.wait("document.getElementById('pane-history').innerText.includes('Bookmark')");
  await p.press("Ctrl Z");
  await p.press("Ctrl Shift Z");
  await p.press("Ctrl Z");
});

scenario("catalog", async (p) => {
  await p.command("catalog");
  await p.wait("document.querySelector('dialog[open] .cat-list .cat-row')");
  assert((await p.text("dialog[open]")).includes("ready"), "the catalog lists ready features");
  await closeDialogs(p);
});

const STATE_TYPES = "enum state { IDLE, BUSY = 3, DONE };\nstruct hdr { int kind; int len; };\nstruct conn { int fd; enum state state; struct hdr hdr; char name[24]; long sent; struct conn *next; };";
const listingRow = (text) => `[...document.querySelectorAll('#listing .row')].find((r) => r.textContent.includes(${JSON.stringify(text)}))`;
const menuSays = (p, t) => p.wait(`document.querySelector('.rx-menu:popover-open')?.innerText.includes(${JSON.stringify(t)})`);

scenario("operands", async (p) => {
  await p.js(`window.repxAsk({ do: "declare", c: ${JSON.stringify(STATE_TYPES)} })`);
  await gotoFn(p, "count_busy");
  // c->state == BUSY: the constant, shown each way.
  await p.js(`${listingRow(", 0x3")}.click()`);
  await p.press("H");
  await p.wait(`!!${listingRow("+ 0x4], 3")}`);
  await p.press("R");
  await p.wait(`!!${listingRow("x03'")}`);
  await p.press("M");
  await menuSays(p, "enum state");
  await p.click(".rx-menu:popover-open button", "enum state");
  await p.wait(`!!${listingRow("BUSY")}`);
  await p.command("opReset");
  await p.wait(`!!${listingRow(", 0x3")}`);
  // c->next: a displacement as a structure's field.
  await p.js(`${listingRow("0x30]")}.click()`);
  await p.press("T");
  await menuSays(p, "struct conn");
  await p.click(".rx-menu:popover-open button", "struct conn");
  await p.wait(`!!${listingRow("conn.next")}`);
  // In the right-click menu too, and on the toolbar.
  assert(await p.js("!!document.querySelector('#toolbar [data-bar=operand]')"), "an operands toolbar");
  await p.js(`(() => { const r = ${listingRow("conn.next")}, b = r.getBoundingClientRect(); r.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true })); })()`);
  await menuSays(p, "Binary");
  await closeDialogs(p);
  await p.command("editUndo");
  await p.wait(`!!${listingRow("0x30]")}`);
});

scenario("structures", async (p) => {
  await p.command("p.structs");
  const pane = "document.getElementById('pane-structs')";
  await p.wait(`${pane}.innerText.includes('conn')`);
  await p.js(`[...${pane}.querySelectorAll('summary')].find((x) => x.textContent.includes('conn')).click()`);
  await p.wait(`${pane}.querySelector('.rec-table')?.innerText.includes('next')`);
  // Add a field, then rename it, as IDA's structure window does.
  await p.click("#pane-structs button", "Add a field");
  await p.answer("unsigned short port");
  await p.wait(`${pane}.querySelector('.rec-table')?.innerText.includes('port')`);
  await p.js(`[...${pane}.querySelectorAll('.rec-table tr')].find((r) => r.textContent.includes('port')).querySelector('.more').click()`);
  await menuSays(p, "Rename");
  await p.click(".rx-menu:popover-open button", "Rename");
  await p.answer("remote_port");
  await p.wait(`${pane}.querySelector('.rec-table')?.innerText.includes('remote_port')`);
  // A new structure.
  await p.click("#pane-structs button", "New structure");
  await p.answer("packet");
  await p.wait(`${pane}.innerText.includes('packet') && ${pane}.innerText.includes('field_0')`);
  // Enums: a member added.
  await p.command("p.enums");
  const en = "document.getElementById('pane-enums')";
  await p.wait(`${en}.innerText.includes('state')`);
  await p.js(`[...${en}.querySelectorAll('summary')].find((x) => x.textContent.includes('state')).click()`);
  await p.wait(`${en}.querySelector('.rec-table')?.innerText.includes('BUSY')`);
  await p.click("#pane-enums button", "Add a member");
  await p.answer("GONE = 0x10");
  await p.wait(`${en}.querySelector('.rec-table')?.innerText.includes('GONE')`);
  const t = await p.js(`window.repxAsk({ do: "type-info", name: "enum state" })`);
  assert(t.values.some((v) => v.name === "GONE" && v.value === 16), "GONE is 16");
});

scenario("items", async (p) => {
  // hello_x64.o has a string, used by main.
  await p.command("projectHome");
  await p.wait("document.querySelector('#pane-project .ph-files')");
  await p.js("[...document.querySelectorAll('#pane-project .go')].find((b) => b.textContent === 'hello_x64.o').click()");
  await p.wait("document.getElementById('file').textContent.includes('hello_x64.o')");
  await loaded(p, "main");
  await p.command("strs");
  const row = "[...document.querySelectorAll('#list .row')].find((r) => r.textContent.includes('elf probe'))";
  await p.wait(`!!${row}`);
  const menuSays = (t) => p.wait(`document.querySelector('.rx-menu:popover-open')?.innerText.includes(${JSON.stringify(t)})`);
  const shown = (id) => p.js(`document.getElementById(${JSON.stringify(id)}).offsetParent !== null`);
  assert(await p.js(`!!${row}.querySelector('.more')`), "each item has its ⋯ button");
  // A plain click on a string asks; it doesn't jump to the bytes.
  await p.js(`${row}.click()`);
  await menuSays("Go to where it's used");
  assert(await shown("listing"), "the listing stays");
  await p.click(".rx-menu:popover-open button", "Go to where it's used");
  await p.wait("document.getElementById('name').textContent === 'main'");
  assert((await shown("listing")) && !(await shown("hex")), "where it's used is shown in the listing");
  // The ⋯ button has the same menu, with the bytes too, beside the item.
  await p.js(`${row}.querySelector('.more').click()`);
  await menuSays("Show its bytes");
  const beside = await p.js(`(() => { const m = document.querySelector('.rx-menu:popover-open').getBoundingClientRect(), r = ${row}.getBoundingClientRect(); return Math.abs(m.top - r.bottom) < 60 || Math.abs(m.bottom - r.top) < 60; })()`);
  assert(beside, "the menu opens beside its item");
  await p.click(".rx-menu:popover-open button", "Show its bytes");
  await p.wait("document.getElementById('hex').offsetParent !== null");
  // Right-click on a function: open it in another view.
  await p.command("funcs");
  const fnRow = "[...document.querySelectorAll('#list .row')].find((r) => r.textContent.includes('helper'))";
  await p.wait(`!!${fnRow}`);
  await p.js(`(() => { const r = ${fnRow}, b = r.getBoundingClientRect(); r.dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: b.x + 30, clientY: b.y + 6 })); })()`);
  await menuSays("Open in pseudo-C");
  await p.click(".rx-menu:popover-open button", "Open in pseudo-C");
  await p.wait("document.getElementById('name').textContent === 'helper'");
  assert(await shown("pseudo"), "pseudo-C is shown");
  // The analyst's choice: a click on a string goes to where it's used.
  await p.command("strs");
  await p.wait(`!!${row}`);
  await p.js(`${row}.querySelector('.more').click()`);
  await menuSays("When I click an item");
  await p.click(".rx-menu:popover-open button", "When I click an item");
  await p.wait("document.querySelectorAll('dialog[open] .pv-seg').length === 2");
  await p.js("document.querySelectorAll('dialog[open] .pv-seg')[1].querySelector('[data-value=uses]').click()");
  await closeDialogs(p);
  await p.js(`${row}.click()`);
  await p.wait("document.getElementById('name').textContent === 'main'");
  assert(!(await p.js("!!document.querySelector('.rx-menu:popover-open')")), "no menu this time");
  // Alt ← goes back, as in a browser.
  await p.press("Alt ArrowLeft");
  await p.wait("document.getElementById('name').textContent === 'helper'");
  await sleep(400);
  const kept = JSON.parse(readFileSync(join(globalThis.CHECK_HOME, "settings.json"), "utf8"));
  assert(kept.ui?.clickData === "uses", "the choice is kept");
});

scenario("data", async (p) => {
  // Still in hello_x64.o, from the items scenario.
  await p.command("names");
  const nameRow = (n) => `[...document.querySelectorAll('#list .row')].find((r) => r.querySelector('.n')?.textContent === ${JSON.stringify(n)})`;
  await p.wait(`!!${nameRow("global_counter")} && !!${nameRow("main")}`);
  await p.js(`${nameRow("global_counter")}.querySelector('.more').click()`);
  await menuSays(p, "Show its bytes");
  await p.click(".rx-menu:popover-open button", "Show its bytes");
  await p.wait("document.getElementById('hex').offsetParent !== null");
  const at = await p.js("window.repxAsk({ do: 'locate', q: 'global_counter' }).then((r) => r.addr)");
  const typeOf = () => p.js(`window.repxAsk({ do: 'data', addr: '${at}' }).then((r) => r.type || '')`);
  // D cycles byte, word, dword, qword; U undefines; * makes an array.
  await p.press("D");
  await p.wait(`window.repxAsk({ do: 'data', addr: '${at}' }).then((r) => r.type === 'unsigned char')`);
  await p.press("D");
  await p.wait(`window.repxAsk({ do: 'data', addr: '${at}' }).then((r) => r.type === 'unsigned short')`);
  await p.wait("!!document.querySelector('#hex .typed.first')");
  await p.press("U");
  await p.wait(`window.repxAsk({ do: 'data', addr: '${at}' }).then((r) => !r.type)`);
  await p.press("*");
  await p.answer("4");
  assert((await typeOf()) === "unsigned char [4]", "an array of four bytes");
  // Defined data lists it, with its type.
  await p.command("dataList");
  await p.wait(`${nameRow("global_counter")}?.textContent.includes("unsigned char [4]")`);
  // A string: A, and right-click in the bytes has the data commands.
  const str = await p.js("window.repxAsk({ do: 'list', what: 'strings' }).then((r) => r.rows[0].addr)");
  await p.command("strs");
  await p.js(`[...document.querySelectorAll('#list .row')][0].querySelector('.more').click()`);
  await menuSays(p, "Show its bytes");
  await p.click(".rx-menu:popover-open button", "Show its bytes");
  await p.press("A");
  await p.wait(`window.repxAsk({ do: 'data', addr: '${str}' }).then((r) => (r.type || '').startsWith('char ['))`);
  await p.js("(() => { const r = document.querySelector('#hex .row'), b = r.getBoundingClientRect(); r.querySelector('[data-k]').dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: b.x + 90, clientY: b.y + 5 })); })()");
  await menuSays(p, "Undefine");
  await closeDialogs(p);
});

// ---- phase 1: the rest of IDA's, Ghidra's and x64dbg's analysis commands ----
// These run in hello_x64.o, which "items" and "data" leave open, and switch
// to types_x64.o where they need structures.

const ask1 = (p, r) => p.js(`window.repxAsk(${JSON.stringify(r)})`);
const openFileAt = async (p, title, fn) => {
  await p.command("projectHome");
  await p.wait("document.querySelector('#pane-project .ph-files')");
  await p.js(`[...document.querySelectorAll('#pane-project .go')].find((b) => b.textContent === ${JSON.stringify(title)}).click()`);
  await p.wait(`document.getElementById('file').textContent.includes(${JSON.stringify(title)})`);
  if (fn) await gotoFn(p, fn);
  await p.js("window.repxShow('listing'); window.repxShow('pseudo')");
  await sleep(150);
};
const pickLine = (p, text) => p.js(`${listingRow(text)}.click()`);
const listingHas = (p, text) => p.wait(`document.getElementById('listing').innerText.includes(${JSON.stringify(text)})`);
const pseudoHas = (p, text) => p.wait(`document.getElementById('pseudo').innerText.includes(${JSON.stringify(text)})`);
const menuPick = async (p, text) => { await menuSays(p, text); await p.click(".rx-menu:popover-open button", text); };
const project1 = (p) => ask1(p, { do: "project" });

scenario("comments.kinds", async (p) => {
  await openFileAt(p, "types_x64.o", "conn_fd");
  await pickLine(p, "400000");
  for (const [id, text] of [["commentPre", "before the read"], ["commentPost", "after the read"], ["commentPlate", "THE DESCRIPTOR"]]) {
    await p.command(id);
    await p.answer(text);
    await listingHas(p, text);
  }
  await p.command("commentFunc");
  await p.answer("returns c->fd");
  await listingHas(p, "; returns c->fd");
  await pseudoHas(p, "// returns c->fd");
  // A repeatable comment on the import send_hdr shows where announce calls it.
  const start = await p.js("window.repxAsk({ do: 'locate', q: 'send_hdr' }).then((r) => r.addr)");
  await p.js(`window.repxGo(${JSON.stringify(start)}, 'bytes')`);
  await p.command("commentRepeat");
  await p.answer("writes the header");
  await gotoFn(p, "announce");
  await listingHas(p, "writes the header");
  // Colours, of an instruction and of a function.
  await pickLine(p, (await p.js("window.repxAsk({ do: 'locate', q: 'announce' }).then((r) => r.addr)")).slice(2));
  await p.command("insnColor");
  await menuPick(p, "Blue");
  await p.wait("[...document.querySelectorAll('#listing .row')].some((r) => r.style.background.includes('color-mix'))");
  await p.command("funcColor");
  await menuPick(p, "Green");
  await p.wait("(window.repxAsk({ do: 'project' })).then((j) => Object.keys(j.fcolors).length === 1)");
  // Hidden, then shown again.
  await gotoFn(p, "count_busy");
  await p.js(`[...document.querySelectorAll('#listing .row')].filter((r) => r.querySelector('.m'))[1].click()`);
  await p.command("hide");
  await listingHas(p, "hidden");
  await p.command("unhide");
  await p.wait("!document.getElementById('listing').innerText.includes('hidden,')");
});

scenario("functions.edit", async (p) => {
  await openFileAt(p, "hello_x64.o", "main");
  // Never returns, and back.
  await p.command("funcNoReturn");
  await p.wait("window.repxAsk({ do: 'function', addr: '0x400000' }).then((f) => f.noreturn)");
  await p.command("funcNoReturn");
  await p.wait("window.repxAsk({ do: 'function', addr: '0x400000' }).then((f) => !f.noreturn)");
  // The stack pointer, corrected by hand.
  await pickLine(p, "400008");
  await p.command("spDelta");
  await p.answer("-8");
  await p.wait("window.repxAsk({ do: 'project' }).then((j) => j.sp['0x400008'] === -8)");
  // The frame: main keeps a zero at rbp - 4.
  await p.command("frame");
  await p.wait("document.getElementById('pane-frame').innerText.includes('var_c')");
  // K names it in the operand.
  await pickLine(p, "400008");
  await p.press("K");
  await listingHas(p, "{var_c}");
  // A register by another name.
  await p.command("renameReg");
  await p.answer("rbp frame");
  await listingHas(p, "frame -");
  // Bounds and a tail.
  await p.command("funcBounds");
  await p.answer("0x400010");
  await p.wait("window.repxAsk({ do: 'function', addr: '0x400000' }).then((f) => f.size <= 16)");
  await p.press("Ctrl Z");
  await p.wait("window.repxAsk({ do: 'function', addr: '0x400000' }).then((f) => f.size > 40)");
  await p.command("funcTags");
  await p.answer("entry, prints");
  await p.wait("window.repxAsk({ do: 'function', addr: '0x400000' }).then((f) => (f.tags || []).includes('prints'))");
  // Deleted, and back.
  await gotoFn(p, "helper");
  await p.command("deleteFunc");
  await p.click("dialog[open] button", "Delete");
  await p.wait("window.repxAsk({ do: 'list', what: 'functions' }).then((r) => !r.rows.some((f) => f.name === 'helper'))");
  await p.press("Ctrl Z");
  await p.wait("window.repxAsk({ do: 'list', what: 'functions' }).then((r) => r.rows.some((f) => f.name === 'helper'))");
  // Code made by hand in the string's bytes.
  const str = await p.js("window.repxAsk({ do: 'list', what: 'strings' }).then((r) => r.rows[0].addr)");
  await p.js(`window.repxGo(${JSON.stringify(str)}, 'bytes')`);
  await p.wait("document.getElementById('hex').offsetParent !== null");
  await p.command("makeCode");
  await p.wait(`window.repxAsk({ do: 'function', addr: ${JSON.stringify(str)} }).then((f) => f.loose)`);
  await p.wait(`!!${listingRow(str.slice(2))}`);
  await p.press("Ctrl Z");
  await gotoFn(p, "main");
  await p.command("funcTail");
  await p.answer("0x400040 0x400044");
  await p.wait("window.repxAsk({ do: 'function', addr: '0x400000' }).then((f) => f.blocks.some((b) => b.a === '0x400040'))");
  await p.press("Ctrl Z");
});

scenario("operands.more", async (p) => {
  await openFileAt(p, "types_x64.o", "count_busy");
  const cmp = await p.js(`${listingRow(", 0x3")}?.querySelector('.a').textContent.trim()`);
  assert(cmp, "the compare with 3");
  await pickLine(p, cmp);
  await p.press("_");
  await listingHas(p, ", -0xfd");
  await p.press("~");
  await listingHas(p, ", ~0xfc");
  await p.press("E");
  await p.answer("STATE_BUSY");
  await listingHas(p, ", STATE_BUSY");
  await p.command("p.equates");
  await p.wait("document.getElementById('tb-equates').innerText.includes('STATE_BUSY')");
  await p.command("opManual");
  await p.answer("c->state, BUSY");
  await listingHas(p, "c->state, BUSY");
  await p.command("opManual");
  await p.answer("");
  await p.command("opReset");
  await listingHas(p, ", 0x3");
  // O: on AArch64 a page address is an address in the file.
  await openFileAt(p, "mind_a64.o");
  const adrp = await p.js("window.repxAsk({ do: 'search', what: 'insn', q: 'adrp' }).then((r) => r.rows[0]?.addr)");
  assert(adrp, "an adrp");
  await p.js(`window.repxGo(${JSON.stringify(adrp)}, 'listing')`);
  await p.wait(`!!${listingRow(adrp.slice(2))}`);
  await pickLine(p, adrp.slice(2));
  await p.press("O");
  await listingHas(p, "offset ");
});

scenario("types.more", async (p) => {
  await openFileAt(p, "hello_x64.o", "main");
  const g = await p.js("window.repxAsk({ do: 'locate', q: 'global_counter' }).then((r) => r.addr)");
  await p.js(`window.repxGo(${JSON.stringify(g)}, 'bytes')`);
  await p.wait("document.getElementById('hex').offsetParent !== null");
  await p.js("document.querySelector('#hex .row [data-k]').click()");
  // A structure from four selected bytes.
  await p.command("selectRange");
  await p.js("document.querySelectorAll('#hex .row')[0].querySelectorAll('[data-k]')[3].click()");
  await p.wait("document.querySelectorAll('#hex .ranged').length >= 4");
  await p.command("structFromSel");
  await p.answer("counter_box");
  await p.wait(`window.repxAsk({ do: 'data', addr: '${g}' }).then((d) => d.type === 'struct counter_box')`);
  await p.command("selectNone");
  // Alt Q applies it elsewhere.
  const next = await p.js("window.repxAsk({ do: 'list', what: 'strings' }).then((r) => r.rows[0].addr)");
  await p.js(`window.repxGo('${next}', 'bytes')`);
  await p.js("document.querySelector('#hex .row [data-k]').click()");
  await p.press("Alt Q");
  await menuPick(p, "struct counter_box");
  await p.wait(`window.repxAsk({ do: 'data', addr: '${next}' }).then((d) => d.type === 'struct counter_box')`);
  // An alignment directive, from an odd address.
  const odd = "0x" + (BigInt(next) | 1n).toString(16);
  await p.js(`window.repxGo('${odd}', 'bytes')`);
  await p.js("document.querySelector('#hex .row [data-k]').click()");
  await p.command("align");
  await p.answer("16");
  await p.wait("window.repxAsk({ do: 'project' }).then((j) => Object.keys(j.aligns).length === 1)");
  // A bit-field enum.
  await ask1(p, { do: "declare", c: "enum perm { P_READ = 4, P_WRITE = 2, P_EXEC = 1 };" });
  await p.command("bitfieldEnum");
  await menuPick(p, "enum perm");
  await p.wait("window.repxAsk({ do: 'type-info', name: 'enum perm' }).then((t) => t.flags)");
  // Type libraries.
  await p.command("p.typelibs");
  await p.wait("document.getElementById('pane-typelibs').innerText.includes('POSIX')");
  assert((await p.text("#pane-typelibs")).includes("printf"), "printf has the C library's prototype");
  await p.js("document.querySelectorAll('#pane-typelibs input[type=checkbox]')[1].click()");
  await p.wait("window.repxAsk({ do: 'libraries' }).then((l) => !l.automatic && !l.rows[1].on)");
  await p.wait("document.getElementById('pane-typelibs').innerText.includes('Back to the format')");
  await p.click("#pane-typelibs button", "Back to the format");
  await p.wait("window.repxAsk({ do: 'libraries' }).then((l) => l.automatic)");
});

scenario("pseudo.actions", async (p) => {
  await openFileAt(p, "types_x64.o");
  await ask1(p, { do: "declare", c: STATE_TYPES });
  const busy = await p.js("window.repxAsk({ do: 'locate', q: 'count_busy' }).then((r) => r.addr)");
  await ask1(p, { do: "signature", addr: busy, text: "int count_busy(struct conn *c)" });
  await gotoFn(p, "count_busy");
  await pseudoHas(p, "->next");
  const line = (t) => `[...document.querySelectorAll('#pseudo .row')].find((r) => r.textContent.includes(${JSON.stringify(t)}))`;
  // A block comment, and a number shown in binary.
  await p.js(`${line("== ")}.click()`);
  await p.command("commentPseudo");
  await p.answer("busy ones only");
  await pseudoHas(p, "// busy ones only");
  await p.js("document.querySelector('#pseudo .row .num').click()");
  await p.command("pseudoNumber");
  await menuPick(p, "Binary");
  await pseudoHas(p, "0b");
  // Fold a block, find its brace, unfold.
  const open = await p.js("[...document.querySelectorAll('#pseudo .row')].findIndex((r, i) => i > 1 && /\\{\\s*$/.test(r.textContent))");
  assert(open > 0, "a block to fold");
  await p.js(`document.querySelectorAll('#pseudo .row')[${open}].click()`);
  await p.press("%");
  await p.wait(`document.querySelector('#pseudo .row.sel')?.textContent.trim().startsWith('}')`);
  await p.js(`document.querySelectorAll('#pseudo .row')[${open}].click()`);
  await p.command("collapse");
  await pseudoHas(p, "{ … ");
  await p.command("expandAll");
  await p.wait("!document.getElementById('pseudo').innerText.includes('{ … ')");
  // References to a field: c->next.
  await p.js(`${line("->next")}.click()`);
  await p.command("fieldRefs");
  await p.wait("document.getElementById('pane-results').innerText.includes('count_busy')");
  // A variable: a structure made of its accesses, reset, typed, mapped.
  await gotoFn(p, "finish");
  await p.js("[...document.querySelectorAll('#pseudo .var')].find((v) => v.textContent === 'a1').click()");
  await p.command("newStructVar");
  await p.answer("finish_ctx");
  await pseudoHas(p, "struct finish_ctx *a1");
  await p.js("[...document.querySelectorAll('#pseudo .var')].find((v) => v.textContent === 'a1').click()");
  await p.command("resetPtr");
  await p.wait("!document.getElementById('pseudo').innerText.includes('struct finish_ctx *a1')");
  await p.js("[...document.querySelectorAll('#pseudo .var')].find((v) => v.textContent === 'a1').click()");
  await p.command("toStructPtr");
  await menuPick(p, "struct conn");
  await pseudoHas(p, "struct conn *a1");
  const local = await p.js("[...document.querySelectorAll('#pseudo .var')].find((v) => /^v\\d/.test(v.textContent))?.textContent");
  if (local) {
    await p.js(`[...document.querySelectorAll('#pseudo .var')].find((v) => v.textContent === ${JSON.stringify(local)}).click()`);
    await p.command("mapVar");
    await menuSays(p, "Its own variable again");
    await closeDialogs(p);
  }
  await p.js("[...document.querySelectorAll('#pseudo .row')].find((r) => r.textContent.includes('='))?.click()");
  await p.command("splitVar").catch(() => {});
});

scenario("windows.more", async (p) => {
  await openFileAt(p, "types_x64.o", "announce");
  for (const [id, pane, has] of [["p.tree", "tree", ".text"], ["p.symbols", "symbols", "Functions"], ["p.proximity", "proximity", "send_hdr"], ["p.callgraph", "callgraph", "announce"], ["p.xrefsfrom", "xrefsfrom", "send_hdr"]]) {
    await p.command(id);
    await p.wait(`document.getElementById('pane-${pane}').textContent.includes(${JSON.stringify(has)})`);
  }
  assert(await p.js("!!document.querySelector('#pane-proximity canvas')"), "the proximity browser draws a graph");
  const send = await p.js("window.repxAsk({ do: 'locate', q: 'send_hdr' }).then((r) => r.addr)");
  await p.js(`window.repxGo(${JSON.stringify(send)}, 'bytes')`);
  await p.command("p.xrefsto");
  await p.wait("document.getElementById('pane-xrefsto').textContent.includes('announce')");
  await p.js("[...document.querySelectorAll('#pane-tree summary')].find((s) => s.textContent.includes('.text')).click()");
  await p.wait("document.getElementById('pane-tree').innerText.includes('conn_fd')");
  // The notepad keeps what is typed.
  await p.command("p.notepad");
  await p.wait("!!document.querySelector('#pane-notepad textarea')");
  await p.js("const t = document.querySelector('#pane-notepad textarea'); t.value = 'check the BUSY state'; t.dispatchEvent(new Event('input'))");
  await p.wait("window.repxAsk({ do: 'notepad' }).then((n) => n.text === 'check the BUSY state')");
});

scenario("patches.more", async (p) => {
  await openFileAt(p, "hello_x64.o", "main");
  await pickLine(p, "40002a");
  await p.command("fill");
  await p.answer("2 90");
  await p.wait("!document.getElementById('save').hidden");
  await p.command("p.patches");
  await p.wait("document.getElementById('tb-patches').innerText.includes('90 90')");
  await p.command("exportDif");
  await p.wait("document.getElementById('status').textContent.includes('.dif')");
  await pressTable(p, "patches", "90 90");
  await p.press("Delete");
  await p.wait("document.getElementById('save').hidden");
});

scenario("lists.columns", async (p) => {
  await openFileAt(p, "types_x64.o", "conn_fd");
  await p.command("funcColumns");
  await menuPick(p, "Locals");
  await p.wait("document.querySelector('.list-head')?.innerText.includes('Locals')");
  await p.wait("!!document.querySelector('#list .col-locals')");
  // Sorted by size, largest first, then smallest first.
  const sizes = () => p.js("window.repxAsk({ do: 'list', what: 'functions' }).then((r) => r.rows.map((f) => f.name))");
  await p.click(".list-head button", "Name");
  const first = () => p.js("document.querySelector('#list .row .n').textContent");
  const names = await sizes();
  assert((await first()) === [...names].sort()[0], "sorted by name");
  await p.click(".list-head button", "Name");
  assert((await first()) === [...names].sort().at(-1), "and the other way");
  await p.command("funcColumns");
  await menuPick(p, "As repX shows it");
  await openFileAt(p, "hello_x64.o", "main");
  await p.command("strrefs");
  await p.wait("document.getElementById('list').innerText.includes('elf probe')");
  await p.command("intercalls");
  await p.wait("document.getElementById('list').innerText.includes('printf')");
  await p.command("stringsSetup");
  await p.wait("document.querySelector('dialog[open] input[type=number]')");
  await p.js("document.querySelector('dialog[open] input[type=number]').value = '40'");
  await p.click("dialog[open] button", "Show");
  await p.wait("document.getElementById('count').textContent === '0'");
  await p.command("stringsSetup");
  await p.click("dialog[open] button", "As repX shows them");
});

scenario("search.more", async (p) => {
  await openFileAt(p, "hello_x64.o", "main");
  await p.command("searchRegex");
  await menuPick(p, "In the listing");
  await p.answer("^push\\s+rbp");
  await p.wait("document.getElementById('pane-results').innerText.includes('main')");
  // Within the selection: main's instructions only.
  await gotoFn(p, "main");
  await p.command("selectFunc");
  await p.command("searchWithin");
  await p.command("searchAll");
  await p.answer("call");
  await p.wait("document.getElementById('pane-results').innerText.includes('everywhere')");
  await p.wait("document.getElementById('status').textContent.includes('in the selection')");
  const n = await p.js("document.querySelectorAll('#pane-results .results li').length");
  assert(n === 2, `two calls in main, not ${n}`);
  await p.command("searchWithin");
  await p.command("selectNone");
  for (const id of ["searchNotFunc", "searchSuspicious", "searchErrors", "searchTables", "searchEncoded"]) {
    await p.command(id);
    await p.wait("document.getElementById('pane-results').innerText.includes('for ')");
  }
  await p.command("searchScalars");
  await p.answer("0x10 0x10");
  await p.wait("document.getElementById('pane-results').innerText.includes('0x10')");
  const str = await p.js("window.repxAsk({ do: 'list', what: 'strings' }).then((r) => r.rows[0].addr)");
  await p.command("searchDirect");
  await p.answer(str);
  await p.wait("document.getElementById('pane-results').innerText.includes('main')");
  await gotoFn(p, "main");
  await pickLine(p, "400001");
  await p.command("searchLike");
  await p.wait("document.getElementById('pane-results').innerText.includes('mov rbp, rsp')");
});

scenario("jumps", async (p) => {
  await openFileAt(p, "hello_x64.o", "main");
  await p.command("jumpFunc");
  await p.wait("document.querySelector('dialog[open] .chooser button')");
  await p.js("const q = document.querySelector('dialog[open] input'); q.value = 'helper'; q.dispatchEvent(new Event('input'))");
  await p.wait("[...document.querySelectorAll('dialog[open] .chooser button')].length === 1");
  await p.click("dialog[open] .chooser button", "helper");
  await p.wait("document.getElementById('name').textContent === 'helper'");
  await p.command("jumpName");
  await p.wait("document.querySelector('dialog[open] .chooser button')");
  await p.click("dialog[open] .chooser button", "main");
  await p.wait("document.getElementById('name').textContent === 'main'");
  // File offset 0x80 is helper's first byte.
  await p.command("jumpOffset");
  await p.answer("0x80");
  await p.wait("document.getElementById('name').textContent === 'helper'");
  await gotoFn(p, "main");
  await pickLine(p, "400000");
  await p.command("nextCode");
  await p.wait("document.querySelector('#listing .row.sel')?.textContent.includes('400001')");
  for (const id of ["nextData", "nextUnexplored", "nextExplored"]) await p.command(id);
  await gotoFn(p, "main");
  await pickLine(p, "400000");
  await p.command("nextImm");
  await p.answer("0x10");
  await p.wait("document.querySelector('#listing .row.sel')?.textContent.includes('400004')");
  await p.command("jumpProblem").catch(() => {});
  // The second listing, beside the first.
  await gotoFn(p, "main");
  await pickLine(p, "400015");
  await p.command("jumpNewWindow");
  await p.wait("document.getElementById('listing2').dataset.name === 'helper' && document.getElementById('listing2').offsetParent !== null");
  assert((await p.text("#name")) === "main", "the first listing stays");
  await p.command("secondListing");
  await p.wait("document.getElementById('listing2').dataset.name === 'main'");
  await pickLine(p, "400015");
  await p.command("jumpOperand");
  await p.wait("document.getElementById('name').textContent === 'helper'");
});

// Phase 6: View ▸ Listing ▸ P-code shows each instruction's p-code under it,
// as the workbench's "pcode" request gives it (Ghidra's SLEIGH).
scenario("listing.pcode", async (p) => {
  await openFileAt(p, "hello_x64.o", "main");
  await p.command("optPcode");
  await p.wait("document.querySelectorAll('#listing .extra.pcode').length > 0");
  const shown = await p.js("[...document.querySelectorAll('#listing .extra.pcode')].map((e) => e.textContent.trim())");
  const want = await p.js(`(async () => { const at = (await window.repxAsk({ do: "locate", q: "main" })).addr; const r = await window.repxAsk({ do: "pcode", addr: at, count: 1 }); return r.insns[0].named; })()`);
  assert(want.length > 0 && want.every((t, k) => shown[k] === t), `p-code shown ${JSON.stringify(shown.slice(0, want.length))}, workbench ${JSON.stringify(want)}`);
  await p.command("optPcode");
  await p.wait("document.querySelectorAll('#listing .extra.pcode').length === 0");
});

scenario("listing.options", async (p) => {
  await openFileAt(p, "hello_x64.o", "main");
  const toggles = [["optBytes", ".ob"], ["optPrefix", ".a"], ["optSp", ".sp"], ["optAuto", ".auto"]];
  for (const [id, sel] of toggles) {
    await p.command(id);
    await p.wait(`!!document.querySelector('#listing ${sel}')`);
  }
  await listingHas(p, ".text:");
  await listingHas(p, "Move");
  await p.command("optAtt");
  await listingHas(p, "%rsp");
  await p.command("optUpper");
  await listingHas(p, "PUSH");
  for (const id of ["optBytes", "optPrefix", "optSp", "optAuto", "optAtt", "optUpper"]) await p.command(id);
  await p.wait("!document.getElementById('listing').innerText.includes('%rsp')");
  // A register picked lights up wherever it is.
  await p.js(`[...${listingRow("400001")}.querySelectorAll('span')].find((s) => s.textContent.includes('rsp')).click()`);
  await p.wait("document.querySelectorAll('#listing .lit-word').length >= 2");
  // Views not synchronised: the pseudo-C stays where it was.
  await p.command("syncViews");
  const twin = () => p.js("[...document.querySelectorAll('#pseudo .row')].findIndex((r) => r.classList.contains('twin'))");
  const before = await twin();
  await pickLine(p, "400025");
  assert((await twin()) === before, "the pseudo-C doesn't follow");
  await p.command("syncViews");
  await pickLine(p, "40002a");
  // The graph: laid out again, fitted, an overview, and saved.
  await p.js("window.repxGraph(2)");
  await p.command("relayout");
  await p.wait("window.repxGraph().z === 1 && window.repxGraph().nodes > 0");
  await p.js("window.repxGraph(2)");
  await p.command("fitGraph");
  await p.wait("window.repxGraph().z <= 1");
  await p.command("graphOverview");
  assert(await p.js("window.repxGraph().overview"), "the overview is on");
  await p.command("graphImage");
  await p.wait("document.getElementById('status').textContent.includes('graph.png')");
  await p.command("graphOverview");
  await p.command("read");
});

scenario("bytes.options", async (p) => {
  await openFileAt(p, "hello_x64.o", "main");
  await p.js("window.repxGo('0x400000', 'bytes')");
  await p.wait("document.querySelectorAll('#hex .row').length > 0");
  const cells = () => p.js("document.querySelector('#hex .row').querySelectorAll('[data-k]').length");
  await p.command("hexW8");
  await p.wait("document.querySelector('#hex .row').querySelectorAll('[data-k]').length === 16");
  await p.command("hexW32");
  await p.wait("document.querySelector('#hex .row').querySelectorAll('[data-k]').length === 64");
  await p.command("hexW16");
  await p.command("hexDwords");
  await p.wait("document.querySelector('#hex .row').querySelectorAll('[data-k]').length === 4 + 16");
  for (const [id, n] of [["hexWords", 8 + 16], ["hexQwords", 2 + 16], ["hexFloats", 4 + 16], ["hexBytes", 32]]) {
    await p.command(id);
    await p.wait(`document.querySelector('#hex .row').querySelectorAll('[data-k]').length === ${n}`);
  }
  // main starts 55 48 89 e5: Latin-1 has å, EBCDIC reads 0x89 as i, UTF-16 one cell a pair.
  const text = () => p.js("[...document.querySelector('#hex .row').querySelectorAll('[data-k]')].slice(16).map((s) => s.textContent).join('')");
  await p.command("hexLatin1");
  assert((await text()).includes("å"), "Latin-1");
  await p.command("hexEbcdic");
  assert((await text()).startsWith("..i"), "EBCDIC");
  await p.command("hexUtf16");
  await p.wait("document.querySelector('#hex .row').querySelectorAll('[data-k]').length === 16 + 8");
  await p.command("hexAscii");
  // Typed over in place: 55 becomes 90.
  await p.command("hexEdit");
  await p.js("document.querySelector('#hex .row [data-k]').click(); document.getElementById('hex').focus()");
  await p.press("9");
  await p.press("0");
  await p.wait("!document.getElementById('save').hidden");
  await p.command("hexEdit");
  await p.command("undo");
  await p.wait("document.getElementById('save').hidden");
  await p.command("read");
});

scenario("layouts", async (p) => {
  await p.command("read");
  await p.command("saveLayout");
  await p.answer("reading");
  await p.wait("window.repxLayouts().includes('reading')");
  await p.command("p.notepad");
  await p.js("window.repxLayout('reading')");
  await sleep(400);
  const kept = JSON.parse(readFileSync(join(globalThis.CHECK_HOME, "settings.json"), "utf8"));
  assert(kept.ui?.layouts?.reading, "the layout is kept");
  await p.command("deleteLayout");
  await menuPick(p, "reading");
  await p.wait("!window.repxLayouts().includes('reading')");
  // A font for code, in Preferences.
  await p.command("preferences");
  await p.click("dialog.prefs .pv-tab", "Code and size");
  await p.wait("!!document.querySelector('dialog.prefs .pv-font')");
  await p.js("(() => { const f = document.querySelector('dialog.prefs .pv-font'); f.value = 'Menlo, monospace'; f.dispatchEvent(new Event('change')); })()");
  await p.wait("document.documentElement.style.getPropertyValue('--mono').includes('Menlo')");
  await p.js("(() => { const f = document.querySelector('dialog.prefs .pv-font'); f.value = ''; f.dispatchEvent(new Event('change')); })()");
  await closeDialogs(p);
});

scenario("selection", async (p) => {
  await openFileAt(p, "hello_x64.o", "main");
  await p.command("selectAll");
  await p.wait("document.querySelectorAll('#listing .row.ranged').length > 10");
  await p.command("selectNone");
  await p.wait("document.querySelectorAll('#listing .row.ranged').length === 0");
  await pickLine(p, "400001");
  await p.press("Alt L");
  await pickLine(p, "400008");
  await p.wait("document.querySelectorAll('#listing .row.ranged').length === 3");
  await p.press("Alt L");
  await p.command("selectFunc");
  await p.wait("document.querySelectorAll('#listing .row.ranged').length === document.querySelectorAll('#listing .row .m').length");
  await p.command("selectNone");
});

scenario("analysis", async (p) => {
  await openFileAt(p, "hello_x64.o", "main");
  await p.command("reanalyze");
  await p.wait("document.getElementById('rx-toasts')?.textContent.includes('Analysed again')");
  await p.command("reanalyzeFunc");
  await p.wait("document.getElementById('name').textContent === 'main'");
});

scenario("a11y", async (p) => {
  // Every tool says what it does to a screen reader, as do the list's columns.
  const missing = await p.js("[...document.querySelectorAll('#toolbar button')].filter((b) => !b.getAttribute('aria-label')).map((b) => b.title || b.outerHTML.slice(0, 60))");
  assert(!missing.length, `toolbar buttons without labels: ${missing.join(", ")}`);
  assert(await p.js("[...document.querySelectorAll('.list-head button')].every((b) => b.getAttribute('aria-label'))"), "list columns are labelled");
  assert(await p.js("document.querySelectorAll('#toolbar button').length > 50"), "the toolbar has the new tools");
});

// ---- design: the console around the code (ops.js, board.js) ----

const survey = (p) => p.wait("document.querySelector('#ops-status .os-state')?.dataset.s === 'complete'");

scenario("ops.board", async (p) => {
  // A file opens onto its overview, full size, and the survey completes.
  await dropFixture(p, "obfus_x64.dll", "obfus_x64.dll");
  await p.wait("!!document.querySelector('#dockhost .dock-group.max #pane-overview')");
  await survey(p);
  const cards = await p.js("[...document.querySelectorAll('#pane-overview .ob-card')].map((c) => c.dataset.card)");
  for (const c of ["entropy", "sections", "findings", "caps", "hidden", "consts", "eh", "sigs", "largest"]) assert(cards.includes(c), `no ${c} card: ${cards}`);
  // The readings are the file's: its sections, and what the analyzers found in it.
  assert((await p.text("#pane-overview [data-card=sections]")).includes(".rdata"), "the section map");
  const hidden = await p.text("#pane-overview [data-card=hidden]");
  assert(hidden.includes("cmd.exe /c whoami") && hidden.includes("LoadLibraryA"), `hidden: ${hidden}`);
  assert(await p.js("document.querySelector('#pane-overview .ob-entropy').width > 0"), "the entropy strip is drawn");
  // Every panel's tab carries a short ID; the board is P00.
  assert(await p.js("document.querySelector('.dock-tab[data-panel=overview]').dataset.pid === 'P00'"), "panel IDs");
  // Every card opens its window, and the board steps back for it.
  const opens = { hidden: "hidden", findings: "findings", consts: "consts", eh: "exceptions", sigs: "sigs", entropy: "entropy", sections: "structure" };
  for (const [card, panel] of Object.entries(opens)) {
    await p.js(`document.querySelector('#pane-overview [data-card=${card}] .ob-open').click()`);
    await p.wait(`!!document.querySelector('.dock-tab[data-panel=${panel}][aria-selected=true]') && !document.querySelector('#dockhost.has-max')`);
  }
  await p.js("document.querySelector('#pane-overview [data-card=caps] .ob-open').click()");
  await p.wait("document.querySelector('[data-list=imports]').getAttribute('aria-selected') === 'true'");
  await p.command("funcs");
  // 0 brings the board back, full size; going to code leaves it for the listing.
  await p.press("0");
  await p.wait("!!document.querySelector('#dockhost .dock-group.max #pane-overview')");
  await p.js("[...document.querySelectorAll('#pane-overview [data-card=largest] .go')].find((b) => b.textContent === 'resolve').click()");
  await p.wait("document.getElementById('name').textContent === 'resolve' && !!document.querySelector('.dock-tab[data-panel=listing][aria-selected=true]')");
});

scenario("ops.status", async (p) => {
  await dropFixture(p, "obfus_x64.dll", "obfus_x64.dll");
  await survey(p);
  const t = await p.text("#ops-status");
  for (const want of ["LOCAL SESSION", "OFFLINE", "obfus_x64.dll", "PE", "x86-64", "COMPLETE"]) assert(t.includes(want), `the band lacks ${want}: ${t}`);
  // The hash shown is the file's own SHA-256.
  const sha = (await p.js("window.repxAsk({ do: 'info-file' })")).sha256;
  assert((await p.text("#ops-status [data-k=hash] b")).startsWith(sha.slice(0, 8)), "the SHA-256");
  // The session clock runs.
  const before = await p.text("#ops-status [data-k=clock] b");
  await sleep(1150);
  assert((await p.text("#ops-status [data-k=clock] b")) !== before, "the clock ticks");
  // Back at the opening screen, nothing is open and the band says so.
  await p.command("closeProject");
  await p.wait("!document.getElementById('welcome').hidden");
  assert((await p.text("#ops-status .os-state")).includes("STANDBY"), "standby");
  await p.wait("document.querySelector('#welcome .recent .pick')");
  await p.click("#welcome .recent .pick", "Check project");
  await p.wait("document.getElementById('file').textContent.includes('Check project')");
});

scenario("ops.telemetry", async (p) => {
  await openFileAt(p, "types_x64.o", "conn_fd");
  await survey(p);
  // Each reading is the file's.
  assert(await p.js("window.repxAsk({ do: 'info' }).then((i) => document.querySelector('#ops-tele [data-k=funcs] b').textContent === i.functions.toLocaleString() && document.querySelector('#ops-tele [data-k=xrefs] b').textContent === i.xrefs.toLocaleString() && i.xrefs > 0)"), "functions and references");
  assert(/^\d+%$/.test(await p.text("#ops-tele [data-k=cov] b")), "coverage");
  assert(await p.js("window.repxAsk({ do: 'findings' }).then((f) => document.querySelector('#ops-tele [data-k=warn] b').textContent === String(f.findings.filter((x) => x.severity === 'warn').length))"), "warnings");
  // The debugger's state follows a session.
  assert((await p.text("#ops-tele [data-k=dbg]")).includes("IDLE"), "idle");
  await p.command("emulate");
  await p.wait("document.body.dataset.session");
  await p.wait("!document.querySelector('#ops-tele [data-k=dbg]').innerText.includes('IDLE')");
  await p.command("end");
  await p.wait("!document.body.dataset.session");
  await p.wait("document.querySelector('#ops-tele [data-k=dbg]').innerText.includes('IDLE')");
  await p.command("read");
});

scenario("ops.toolbars", async (p) => {
  await openFileAt(p, "types_x64.o", "conn_fd");
  const shown = () => p.js("[...document.querySelectorAll('#toolbar .group')].filter((g) => !g.hidden && !g.classList.contains('ctx-off')).map((g) => g.dataset.bar)");
  // Only what applies to the view: operands for code, data for bytes, the debugger for debugging.
  await p.command("read");
  let s = await shown();
  assert(s.includes("operand") && !s.includes("data") && !s.includes("debug"), `read: ${s}`);
  await p.command("hex");
  s = await shown();
  assert(s.includes("data") && !s.includes("operand"), `bytes: ${s}`);
  await p.command("debug");
  s = await shown();
  assert(s.includes("debug"), `debug: ${s}`);
  await p.command("read");
  // Every group is labelled, and a tool that can't be used says why.
  assert(await p.js("[...document.querySelectorAll('#toolbar .group')].every((g) => g.querySelector('.tb-cap')?.textContent)"), "every group is labelled");
  const why = await p.js("(() => { const b = [...document.querySelectorAll('#toolbar .group:not(.ctx-off) .tool')].find((b) => b.disabled); return b ? `${b.dataset.tip}|${b.getAttribute('aria-description')}` : ''; })()");
  assert(/: .+\|Unavailable: .+/.test(why), `a disabled tool: ${why}`);
});

scenario("ops.idle", async (p) => {
  await openFileAt(p, "types_x64.o", "conn_fd");
  await p.command("debug");
  // With no session, the debugger's panes say what they will show and how to fill them.
  await p.wait("!!document.querySelector('#dockhost .ops-idle[data-panel=memory]')");
  const t = await p.text("#dockhost .ops-idle[data-panel=memory]");
  for (const want of ["MEMORY", "NO SESSION", "TO FILL IT", "Emulate this function", "RECENT", "conn_fd"]) assert(t.includes(want), `the idle card lacks ${want}: ${t}`);
  // Its button does what it says, and the pane fills.
  await p.js("[...document.querySelectorAll('#dockhost .ops-idle[data-panel=memory] button')].find((b) => b.textContent.includes('Emulate')).click()");
  await p.wait("document.body.dataset.session");
  await p.wait("!document.querySelector('#dockhost .ops-idle[data-panel=memory]')");
  await p.command("end");
  await p.wait("!document.body.dataset.session");
  await p.wait("!!document.querySelector('#dockhost .ops-idle[data-panel=memory]')");
  await p.command("read");
});

scenario("ops.contrast", async (p) => {
  const was = await p.js("document.documentElement.dataset.palette");
  const contrast = () => p.js(`(() => {
    const lum = (c) => { const [r, g, b] = c.match(/[\\d.]+/g).slice(0, 3).map(Number).map((v) => { v /= 255; return v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }); return 0.2126 * r + 0.7152 * g + 0.0722 * b; };
    const s = getComputedStyle(document.body), a = lum(s.color), b = lum(s.backgroundColor);
    return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
  })()`);
  // Ops is the default, and its high-contrast palette can be chosen.
  assert((await p.js("document.documentElement.dataset.theme")) === "ops", "Ops is the theme");
  await p.js("window.repxTheme('ops/stark')");
  await p.wait("document.documentElement.dataset.palette === 'ops/stark'");
  const r = await contrast();
  assert(r >= 15, `high contrast reads at ${r.toFixed(1)}:1`);
  // Asking the system for more contrast picks it, until a palette is chosen.
  await p.js("window.repxTheme(null)");
  await p.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-contrast", value: "more" }] });
  await p.wait("document.documentElement.dataset.palette === 'ops/stark'");
  await p.send("Emulation.setEmulatedMedia", { features: [] });
  await p.wait("document.documentElement.dataset.palette !== 'ops/stark'");
  await p.js("window.repxTheme(" + JSON.stringify(was) + ")");
});

scenario("relocations", async (p) => {
  // types_x64.o is an object file: its calls and data references are
  // relocations, placed where repX laid out .text.
  await openFileAt(p, "types_x64.o");
  await p.command("p.relocs");
  await p.wait("document.getElementById('tb-relocations').innerText.includes('R_X86_64')");
  // As llvm-readelf -r lists them: two references to g_config, one call.
  const rows = await tableRows(p, "relocations");
  assert(rows.length === 3, `${rows.length} relocations`);
  const is = (r, ...all) => all.every((x) => r.includes(x));
  assert(rows.filter((r) => is(r, "R_X86_64_PC32", "g_config")).length === 2 && rows.some((r) => is(r, "R_X86_64_PLT32", "send_hdr")), rows.join(" | "));
  // A filter narrows them; a row goes to where it applies.
  await filterTable(p, "relocations", "send_hdr");
  await tableCount(p, "relocations", "1 of 3");
  await pressTable(p, "relocations", "send_hdr");
  await p.wait("document.getElementById('name').textContent === 'announce'");
});

// ---- formats: the File structure panel ----
// ---- phase 4: the analyzers ----
/** Drop a fixture into the project, as a person drags a file in. */
const dropFixture = (p, rel, name) => dropBytes(p, readFileSync(join(FIX, rel)), name);
async function dropBytes(p, content, name) {
  const b64 = content.toString("base64");
  await p.js(`(() => { const bytes = Uint8Array.from(atob(${JSON.stringify(b64)}), (c) => c.charCodeAt(0)); const dt = new DataTransfer(); dt.items.add(new File([bytes], ${JSON.stringify(name)})); dispatchEvent(new DragEvent("drop", { dataTransfer: dt, bubbles: true, cancelable: true })); return true; })()`);
  await p.wait(`document.getElementById('file').textContent.includes(${JSON.stringify(name)})`);
}

scenario("classes", async (p) => {
  // A stripped Linux library: its classes come only from RTTI.
  await dropFixture(p, "libzoo_x86_64.so", "libzoo_x86_64.so");
  await p.command("p.classes");
  await p.wait("document.querySelectorAll('#pane-classes .cls-card').length === 11");
  const names = await p.js("[...document.querySelectorAll('#pane-classes .cls-name b')].map((b) => b.textContent)");
  assert(names.includes("zoo::Duck") && names.includes("zoo::Lichen"), `classes: ${names}`);
  const duck = await p.js("[...document.querySelectorAll('#pane-classes .cls-card')].find((c) => c.querySelector('b').textContent === 'zoo::Duck').innerText");
  assert(duck.includes("zoo::Bird") && duck.includes("zoo::Swimmer") && duck.includes("at 16"), `Duck's bases: ${duck}`);
  // A base's name shows that class.
  await p.js("[...document.querySelectorAll('#pane-classes .cls-card')].find((c) => c.querySelector('b').textContent === 'zoo::Duck').querySelector('.cls-base').click()");
  await p.wait("document.querySelectorAll('#pane-classes .cls-card').length >= 1 && [...document.querySelectorAll('#pane-classes .cls-name b')].every((b) => b.textContent.includes('Bird') || document.querySelector('#pane-classes .cls-filter').value === 'zoo::Bird')");
  // A slot goes to its function, named after its class.
  await p.js("(() => { const i = document.querySelector('#pane-classes .cls-filter'); i.value = 'Dog'; i.dispatchEvent(new Event('input')); })()");
  await p.wait("document.querySelectorAll('#pane-classes .cls-card').length === 1");
  await p.js("document.querySelector('#pane-classes .cls-vt').open = true");
  await p.js("[...document.querySelectorAll('#pane-classes .cls-slots [data-go]')][2].click()");
  await p.wait("document.getElementById('name').textContent === 'zoo::Dog::vfunc2'");
  // Files without RTTI say why the list is empty.
  await openFile(p, "hello_x64.o");
  await p.command("p.classes");
  await p.wait("(document.querySelector('#pane-classes')?.innerText || '').includes('no RTTI')");
});

scenario("exceptions", async (p) => {
  await dropFixture(p, "zoo_x64.dll", "zoo_x64.dll");
  await p.command("p.exceptions");
  await p.wait("document.querySelectorAll('#pane-exceptions .eh-card').length === 2");
  const t = await p.text("#pane-exceptions");
  assert(t.includes("zoo::safe_find") && t.includes("zoo::NotFound") && t.includes("..."), `the try blocks: ${t}`);
  // A catch goes to its funclet, named for what it catches.
  await p.js("[...document.querySelectorAll('#pane-exceptions .eh-card')][0].querySelectorAll('.cls-slots [data-go]')[1].click()");
  await p.wait("document.getElementById('name').textContent === 'zoo::safe_find::catch (zoo::Error)'");
  await p.js("(() => { const i = document.querySelector('#pane-exceptions .eh-filter'); i.value = 'notfound'; i.dispatchEvent(new Event('input')); })()");
  await p.wait("document.querySelectorAll('#pane-exceptions .eh-card').length === 1");
});

scenario("seh", async (p) => {
  await dropFixture(p, "seh_x64.dll", "seh_x64.dll");
  await p.command("p.exceptions");
  // An earlier scenario may have left a filter.
  await p.js("(() => { const i = document.querySelector('#pane-exceptions .eh-filter'); if (i && i.value) { i.value = ''; i.dispatchEvent(new Event('input')); } })()");
  await p.wait("document.querySelectorAll('#pane-exceptions .eh-card').length === 5");
  const t = await p.text("#pane-exceptions");
  assert(t.includes("__except") && t.includes("__finally") && t.includes("1: always handled"), `the __try blocks: ${t}`);
  // A filter goes to its funclet.
  await p.js("[...document.querySelectorAll('#pane-exceptions .seh [data-go]')].find((b) => b.textContent === 'guarded_read::__except filter').click()");
  await p.wait("document.getElementById('name').textContent === 'guarded_read::__except filter'");
});

scenario("interop", async (p) => {
  await openFile(p, "types_x64.o");
  await p.js("window.repxAsk({ do: 'rename', addr: '0x400000', name: 'conn_descriptor' })");
  // Each export is what a download would hold.
  const saved = (cmd) => p.js(`new Promise((done) => {
    const was = URL.createObjectURL;
    URL.createObjectURL = (b) => { URL.createObjectURL = was; b.text().then(done); return "blob:x"; };
    window.repxCommand(${JSON.stringify(cmd)});
  })`);
  assert((await saved("exportIdc")).includes('set_name(0x400000, "conn_descriptor"'), "the IDC script names it");
  assert((await saved("exportGhidra")).includes('createLabel(at(0x400000), "conn_descriptor"'), "the Ghidra script names it");
  assert(JSON.parse(await saved("exportX64dbg")).labels.some((l) => l.text === "conn_descriptor"), "the x64dbg database names it");
  assert((await saved("exportR2")).includes("f conn_descriptor @ 0x400000"), "the radare2 script names it");
  assert((await saved("exportCsv")).startsWith("address,name,"), "the table has its header");
  assert((await saved("exportHtml")).includes("conn_descriptor"), "the report lists it");
  assert(JSON.parse(await saved("exportSarif")).version === "2.1.0", "SARIF 2.1.0");
  // An IDC script read back: its names and comments are taken.
  await p.command("importScript");
  await p.js(`(() => {
    const f = document.querySelector('input[type=file][accept^=".idc"]');
    const dt = new DataTransfer();
    dt.items.add(new File(['#include <idc.idc>\\nstatic main() {\\n  set_name(0x400010, "sent_total", SN_NOWARN);\\n  set_cmt(0x400010, "adds up", 0);\\n}\\n'], "names.idc"));
    f.files = dt.files;
    f.dispatchEvent(new Event("change"));
  })()`);
  await p.wait("[...document.querySelectorAll('#list .row')].some((r) => r.textContent.includes('sent_total'))");
  await p.js("window.repxAsk({ do: 'rename', addr: '0x400000', name: '' })");
  await p.js("window.repxAsk({ do: 'rename', addr: '0x400010', name: '' })");
});

scenario("script", async (p) => {
  await openFile(p, "types_x64.o");
  await p.command("scriptCommand");
  await p.wait("!!document.querySelector('#pane-script .sc-code')");
  const run = async (code) => {
    // Clicked later, outside DevTools' evaluation, as a person's click is.
    await p.js(`(() => { const c = document.querySelector('#pane-script .sc-code'); c.value = ${JSON.stringify(code)}; setTimeout(() => document.querySelector('#pane-script .actions .primary').click(), 0); })()`);
  };
  await run("const fs = await repx.functions(); print('found', fs.length); return fs.find((f) => f.name === 'conn_fd').addr;");
  await p.wait("(document.querySelector('#pane-script .sc-out')?.innerText || '').includes('found 6')");
  assert((await p.text("#pane-script .sc-out")).includes("0x400000"), "what a script returns is printed");
  // Scripts edit as the analyst does, and can be undone.
  await run("await repx.rename('0x400010', 'sent_sum'); print(await repx.locate('sent_sum'));");
  await p.wait("[...document.querySelectorAll('#list .row')].some((r) => r.textContent.includes('sent_sum'))");
  await p.command("editUndo");
  await p.wait("![...document.querySelectorAll('#list .row')].some((r) => r.textContent.includes('sent_sum'))");
  // Errors are shown, not thrown.
  await run("throw new Error('boom')");
  await p.wait("(document.querySelector('#pane-script .sc-error')?.textContent || '').includes('boom')");
  // A script file runs too.
  await p.command("scriptFile");
  await p.js(`(() => {
    const f = document.querySelector('input[type=file][accept=".js,.txt"]');
    const dt = new DataTransfer();
    dt.items.add(new File(["print('from a file', (await repx.info()).format)"], "hello.js"));
    f.files = dt.files;
    f.dispatchEvent(new Event("change"));
  })()`);
  await p.wait("(document.querySelector('#pane-script .sc-out')?.innerText || '').includes('from a file ELF')");
  // The sandbox can't reach the workspace itself: only by asking.
  await run("try { print(parent.document.title) } catch (e) { print('walled off') }");
  await p.wait("(document.querySelector('#pane-script .sc-out')?.innerText || '').includes('walled off')");
  await run("await repx.secretToken()");
  await p.wait("(document.querySelector('#pane-script .sc-error:last-child')?.textContent || '').includes(\"isn't something scripts can do\")");
});

scenario("debuginfo", async (p) => {
  // A library built with -g: DWARF names the parameters and places the code.
  await dropFixture(p, "libdebug_x64.so", "libdebug_x64.so");
  const at = (await p.js("window.repxAsk({ do: 'locate', q: 'packet_ok' })")).addr;
  await p.js(`window.repxGo(${JSON.stringify(at)})`);
  await p.wait("document.getElementById('name').textContent === 'packet_ok'");
  await p.wait("(document.getElementById('pseudo')?.innerText || '').includes('struct packet *p, int limit')");
  await p.wait("[...document.querySelectorAll('#listing .src')].some((s) => s.textContent.includes('debug.c:39'))");
  assert(await p.js("[...document.querySelectorAll('#listing .src')].some((s) => s.textContent.includes('debug_util.h:'))"), "inlined code shows the header's lines");
});

scenario("pdb", async (p) => {
  await dropFixture(p, "debug_x64.dll", "debug_x64.dll");
  await p.command("loadPdb");
  const b64 = readFileSync(join(FIX, "debug_x64.pdb")).toString("base64");
  await p.js(`(() => {
    const f = document.querySelector('input[type=file][accept=".pdb"]');
    const bytes = Uint8Array.from(atob(${JSON.stringify(b64)}), (c) => c.charCodeAt(0));
    const dt = new DataTransfer();
    dt.items.add(new File([bytes], "debug_x64.pdb"));
    f.files = dt.files;
    f.dispatchEvent(new Event("change"));
  })()`);
  await p.js("window.repxGo('0x180001000')");
  await p.wait("(document.getElementById('pseudo')?.innerText || '').includes('packet_ok(struct packet *p, int limit)')");
  // A file that isn't Windows can't take one.
  await openFile(p, "hello_x64.o");
  assert(await p.js("window.repxCommandList().loadPdb === true"), "Load a PDB file is off for an ELF file");
});

scenario("tools", async (p) => {
  await openFileAt(p, "types_x64.o", "conn_fd");
  // The calculator reads names and numbers, every way.
  await p.command("calculator");
  await p.wait("!!document.querySelector('#pane-calc .calc-expr')");
  await p.js("(() => { const e = document.querySelector('#pane-calc .calc-expr'); e.value = 'count_busy + 0x4'; e.dispatchEvent(new Event('input')); })()");
  await p.wait("(document.querySelector('#pane-calc .calc-hex')?.textContent || '') === '0x400044'");
  await p.js("(() => { const e = document.querySelector('#pane-calc .calc-expr'); e.value = '0x44434241'; e.dispatchEvent(new Event('input')); })()");
  await p.wait("(document.querySelector('#pane-calc .calc-text')?.textContent || '') === 'ABCD'");
  // Checksums of the function in view.
  await p.command("checksums");
  await p.wait("(document.querySelector('#pane-checksums .ck-sum8')?.textContent || '') === '55'");
  // The entropy graph draws, with the file's sections named under it.
  await p.command("entropyGraph");
  await p.wait("!!document.querySelector('#pane-entropy .ent-graph') && (document.querySelector('#pane-entropy .ent-legend')?.textContent || '').includes('.text')");
  // Snapshots: taken, listed, restored.
  await p.js("window.repxAsk({ do: 'rename', addr: '0x400000', name: 'snap_before' })");
  await p.command("snapshotManager");
  await p.wait("!!document.querySelector('#pane-snapshots .snap-name')");
  await p.js("(() => { document.querySelector('#pane-snapshots .snap-name').value = 'first'; document.querySelector('#pane-snapshots .actions .primary').click(); })()");
  await p.wait("[...document.querySelectorAll('#pane-snapshots .snap-row b')].some((b) => b.textContent === 'first')");
  await p.js("window.repxAsk({ do: 'rename', addr: '0x400000', name: 'snap_after' })");
  await p.js("[...document.querySelectorAll('#pane-snapshots .snap-row')].find((r) => r.textContent.includes('first')).querySelector('button').click()");
  await p.wait("[...document.querySelectorAll('#list .row')].some((r) => r.textContent.includes('snap_before'))");
  await p.js("window.repxAsk({ do: 'rename', addr: '0x400000', name: '' })");
});

scenario("compare", async (p) => {
  // A stripped library against the object it was built from.
  await dropFixture(p, "libflow_x64.so", "libflow_x64.so");
  await p.command("compareFile");
  const b64 = readFileSync(join(FIX, "flow_x64.o")).toString("base64");
  await p.js(`(() => {
    const f = document.querySelector('input.tool-picker');
    const bytes = Uint8Array.from(atob(${JSON.stringify(b64)}), (c) => c.charCodeAt(0));
    const dt = new DataTransfer();
    dt.items.add(new File([bytes], "flow_x64.o"));
    f.files = dt.files;
    f.dispatchEvent(new Event("change"));
  })()`);
  await p.wait("document.querySelectorAll('#pane-compare .cmp-row').length > 10");
  assert((await p.text("#pane-compare")).includes("sub_1830") && (await p.text("#pane-compare")).includes("work"), "sub_1830 pairs with work");
  await p.js("document.querySelector('#pane-compare .actions .primary').click()");
  // The list draws only the rows in view: ask for the names themselves.
  await p.wait("window.repxAsk({ do: 'list', what: 'functions' }).then((r) => ['work', 'die', 'fail', 'on_flush'].every((n) => r.rows.some((x) => x.name === n)))");
  assert(await p.js("window.repxCommandList().takeMatchedNames === false"), "taking names again is on, with a file compared");
});

scenario("projsearch", async (p) => {
  // The check project's three files, searched at once.
  await p.command("searchProject");
  await p.wait("!!document.querySelector('#pane-projsearch .ps-q')");
  await p.js("(() => { document.querySelector('#pane-projsearch .ps-q').value = 'elf probe'; document.querySelector('#pane-projsearch .actions .primary').click(); })()");
  await p.wait("(document.querySelector('#pane-projsearch .ps-out')?.innerText || '').includes('hello_x64.o')");
  await p.js("(() => { document.querySelector('#pane-projsearch .ps-q').value = 'c3'; document.querySelector('#pane-projsearch .ps-kind').value = 'bytes'; document.querySelector('#pane-projsearch .actions .primary').click(); })()");
  await p.wait("(document.querySelector('#pane-projsearch .ps-out')?.innerText || '').includes('types_x64.o')");
});

scenario("signatures", async (p) => {
  await dropFixture(p, "sigprog_x64.so", "sigprog_x64.so");
  // repx sigmake libsig.a, as a file to load.
  const sigs = execFileSync(REPX, ["sigmake", join(FIX, "libsig.a")], { stdio: ["ignore", "pipe", "ignore"] }).toString();
  await p.command("loadSigs");
  await p.js(`(() => {
    const f = document.querySelector('input.tool-picker');
    const dt = new DataTransfer();
    dt.items.add(new File([${JSON.stringify(sigs)}], "libsig.sig"));
    f.files = dt.files;
    f.dispatchEvent(new Event("change"));
  })()`);
  await p.wait("(document.querySelector('#pane-sigs .sig-lib summary')?.textContent || '').includes('libsig · 10 named')");
  await p.js("document.querySelector('#pane-sigs .sig-lib').open = true");
  await p.js("[...document.querySelectorAll('#pane-sigs .cls-slots [data-go]')].find((b) => b.textContent === 'sig_crc32').click()");
  await p.wait("document.getElementById('name').textContent === 'sig_crc32'");
});

scenario("conventions", async (p) => {
  await dropFixture(p, "conv_x86.obj", "conv_x86.obj");
  const at = (await p.js("window.repxAsk({ do: 'locate', q: 's_add@8' })")).addr;
  await p.js(`window.repxGo(${JSON.stringify(at)})`);
  await p.wait("(document.getElementById('about')?.innerText || '').includes('__stdcall')");
});

scenario("constants", async (p) => {
  await dropFixture(p, "mind_a64.o", "mind_a64.o");
  await p.command("p.consts");
  await p.wait("document.getElementById('tb-constants').innerText.includes('FNV-1a 64-bit offset basis')");
  await p.wait("document.getElementById('tb-constants').innerText.includes('CRC-32 table')");
  // It names who uses the table, and goes to where the number is.
  assert((await tableRows(p, "constants")).some((r) => r.includes("CRC-32 table") && r.includes("checksum")), "checksum uses the CRC table");
  await pressTable(p, "constants", "FNV-1a 64-bit offset basis");
  await p.wait("document.getElementById('name').textContent === 'hash_name'");
});

scenario("panics", async (p) => {
  await dropFixture(p, "libpanics_a64.dylib", "libpanics_a64.dylib");
  await p.command("p.panics");
  await p.wait("(document.querySelector('#pane-panics .panic-file summary')?.textContent || '').includes('panics.rs')");
  // A use goes to the code, whose function's Details say where it is.
  await p.js("[...document.querySelectorAll('#pane-panics .cls-slots [data-go]')].find((b) => b.textContent === 'ratio').click()");
  await p.wait("document.getElementById('name').textContent === 'ratio'");
  await p.wait("(document.getElementById('about')?.innerText || '').includes('panics.rs:15')");
});

scenario("hidden", async (p) => {
  await dropFixture(p, "obfus_x64.dll", "obfus_x64.dll");
  await p.command("p.hidden");
  await p.wait("(document.querySelector('#pane-hidden')?.innerText || '').includes('cmd.exe /c whoami')");
  const t = await p.text("#pane-hidden");
  assert(t.includes("kernel32.dll") && t.includes("LoadLibraryA") && t.includes("ror13"), `what's hidden: ${t}`);
  await p.js("[...document.querySelectorAll('#pane-hidden [data-go]')].find((b) => b.textContent === 'stack_command').click()");
  await p.wait("document.getElementById('name').textContent === 'stack_command'");
});

scenario("layout.fits", async (p) => {
  // Whatever a pane holds, the workspace stays inside the window: long
  // hex, wide tables and long names wrap or scroll within their pane.
  await dropFixture(p, "obfus_x64.dll", "obfus_x64.dll");
  const fits = "document.documentElement.scrollWidth <= innerWidth && document.querySelector('.dock-host').getBoundingClientRect().right <= innerWidth + 1";
  for (const cmd of ["p.hidden", "converter", "xorSearch", "p.consts", "calculator"]) {
    await p.command(cmd);
    await sleep(200);
    assert(await p.js(fits), `${cmd} widened the workspace`);
  }
  await p.js(`(() => { const i = document.querySelector('#pane-convert .cv-input'); i.value = '41 '.repeat(400); i.dispatchEvent(new Event('input')); })()`);
  await p.wait("(document.querySelector('#pane-convert .cv-hex')?.textContent || '').length > 600");
  assert(await p.js(fits), "a long conversion widened the workspace");
});

scenario("converter", async (p) => {
  await dropFixture(p, "obfus_x64.dll", "obfus_x64.dll");
  await p.command("converter");
  await p.wait("!!document.querySelector('#pane-convert .cv-input')");
  // enc_url, read from the file and XORed with 0x5a.
  const at = (await p.js("window.repxAsk({ do: 'locate', q: 'enc_url' })")).addr;
  await p.js(`(() => {
    const box = document.getElementById('pane-convert');
    const from = box.querySelector('.cv-from'); from.value = 'file'; from.dispatchEvent(new Event('change'));
    const len = box.querySelector('.cv-len'); len.value = '26';
    const i = box.querySelector('.cv-input'); i.value = ${JSON.stringify(at)}; i.dispatchEvent(new Event('input'));
    [...box.querySelectorAll('button')].find((b) => b.textContent.includes('Add a step')).click();
    const k = box.querySelector('.cv-arg'); k.value = '5a'; k.dispatchEvent(new Event('input'));
  })()`);
  await p.wait("(document.querySelector('#pane-convert .cv-text')?.textContent || '') === 'http://c2.example/gate.php'");
});

scenario("xorsearch", async (p) => {
  await dropFixture(p, "obfus_x64.dll", "obfus_x64.dll");
  await p.command("xorSearch");
  await p.wait("!!document.querySelector('#pane-xorsearch .xs-text')");
  await p.js("(() => { const q = document.querySelector('#pane-xorsearch .xs-text'); q.value = 'powershell'; q.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' })); })()");
  await p.wait("(document.querySelector('#pane-xorsearch .xs-out')?.innerText || '').includes('ROL 3')");
  const t = await p.text("#pane-xorsearch .xs-out");
  assert(t.includes("powershell -nop -w hidden"), `decoded: ${t}`);
});

scenario("names", async (p) => {
  // The object of tests/fixtures/classes.cpp keeps its C++ symbols.
  await dropFixture(p, "cxx_x64.o", "cxx_x64.o");
  await p.command("funcs");
  // Only safe_find, whatever the list's order: "find" is in every style.
  const only = () => p.js("(() => { const f = document.getElementById('filter'); f.value = 'find'; f.dispatchEvent(new Event('input')); })()");
  await only();
  await p.wait("[...document.querySelectorAll('#list .row')].some((r) => r.textContent.includes('zoo::safe_find'))");
  const pick = async (v) => {
    await openSettings(p);
    await p.click("dialog.prefs .pv-tab", "Code and size");
    await p.js(`document.querySelector('dialog.prefs .pv-seg[aria-label="Mangled names"] [data-value=${v}]').click()`);
    await closeDialogs(p);
    await only();
  };
  await pick("full");
  await p.wait("[...document.querySelectorAll('#list .row')].some((r) => r.textContent.includes('zoo::safe_find(int)'))");
  await pick("off");
  await p.wait("[...document.querySelectorAll('#list .row')].some((r) => r.textContent.includes('_ZN3zoo9safe_findEi'))");
  await sleep(600);
  const kept = JSON.parse(readFileSync(join(globalThis.CHECK_HOME, "settings.json"), "utf8"));
  assert(kept.ui?.names === "off", "the choice is kept");
  await pick("short");
  await p.wait("[...document.querySelectorAll('#list .row')].some((r) => r.textContent.trim().includes('zoo::safe_find') && !r.textContent.includes('(int)'))");
  await p.js("(() => { const f = document.getElementById('filter'); f.value = ''; f.dispatchEvent(new Event('input')); })()");
});

scenario("structure", async (p) => {
  // Drop a signed, resource-rich Windows DLL into the project.
  const b64 = readFileSync(join(FIX, "formats", "pe_full_x64.dll")).toString("base64");
  await p.js(`(() => { const bytes = Uint8Array.from(atob(${JSON.stringify(b64)}), (c) => c.charCodeAt(0)); const dt = new DataTransfer(); dt.items.add(new File([bytes], "pe_full_x64.dll")); dispatchEvent(new DragEvent("drop", { dataTransfer: dt, bubbles: true, cancelable: true })); return true; })()`);
  await p.wait("document.getElementById('file').textContent.includes('pe_full_x64.dll')");
  await p.command("p.structure");
  await p.wait("document.querySelector('#pane-structure .st-tree')");
  const t = await p.text("#pane-structure");
  for (const part of ["PE32+ x86-64 DLL", "Rich header", "Imports", "Delay-load imports", "Exports", "TLS directory", "Load configuration", "Certificates", "Resources", "Overlay", "Checksum"]) assert(t.includes(part), `the panel shows ${part}`);
  // Icons and the bitmap are drawn as images.
  await p.wait("[...document.querySelectorAll('#pane-structure .st-gallery img')].length >= 4 && [...document.querySelectorAll('#pane-structure .st-gallery img')].every((i) => i.complete && i.naturalWidth > 0)");
  const sizes = await p.js("[...document.querySelectorAll('#pane-structure .st-gallery img')].map((i) => i.naturalWidth).sort((a, b) => a - b).join(' ')");
  assert(sizes === "8 16 32 48", `pictures of 8, 16, 32 and 48 pixels, not ${sizes}`);
  // Version strings and the signer, found by the filter.
  const find = (what) => p.js(`{ const q = document.querySelector('#pane-structure .st-head input'); q.value = ${JSON.stringify(what)}; q.dispatchEvent(new Event('input')); }`);
  await find("CompanyName");
  assert((await p.text("#pane-structure .st-hits")).includes("repX fixtures"), "the version strings are found");
  await find("Code Signing");
  assert((await p.text("#pane-structure .st-hits")).includes("CN=repX Fixture Code Signing"), "the signer is found");
  // Opening a node shows what is below it: the manifest as text.
  await find("");
  await p.js("[...document.querySelectorAll('#pane-structure details > summary')].find((s) => s.textContent.startsWith('Resources')).click()");
  await p.js("[...document.querySelectorAll('#pane-structure details')].find((d) => d.querySelector('summary').textContent.startsWith('MANIFEST')).querySelector('summary').click()");
  // Each level fills in when it opens.
  for (let i = 0; i < 4; i++) {
    await sleep(150);
    await p.js("[...document.querySelectorAll('#pane-structure details')].find((d) => d.querySelector('summary').textContent.startsWith('MANIFEST')).querySelectorAll('details:not([open]) > summary').forEach((s) => s.click())");
  }
  await p.wait("[...document.querySelectorAll('#pane-structure pre.st-text')].some((x) => x.textContent.includes('asInvoker'))");
});

// ---- phase 6: the whole program as one listing (program.js) ----

/** Rows of the program listing on screen, as text; `w` keeps one kind. */
const programRows = (p, w = "") => p.js(`[...document.querySelectorAll('#program .row${w ? `[data-w="${w}"]` : ""}')].map((r) => r.textContent)`);
const programRow = (text, w = "") => `[...document.querySelectorAll('#program .row${w ? `[data-w="${w}"]` : ""}')].find((r) => r.textContent.includes(${JSON.stringify(text)}))`;
/** A click on a row at its middle, with keys held: Shift, or the key that adds
    to a selection (a Mac opens a menu on Ctrl and a click). */
const SHIFT = 8, ADD = process.platform === "darwin" ? 4 : 2;
const pressRow = async (p, text, modifiers = 0, w = "") => {
  await p.wait(`!!${programRow(text, w)}`);
  const [x, y] = await p.js(`(() => { const b = ${programRow(text, w)}.getBoundingClientRect(); return [b.left + 90, b.top + b.height / 2]; })()`);
  for (const type of ["mousePressed", "mouseReleased"]) await p.send("Input.dispatchMouseEvent", { type, x, y, button: "left", clickCount: 1, modifiers });
  await sleep(120);
};
let copies = 0;
/** The program listing of a hello_x64.o nobody has worked on: a header byte
    that nothing reads tells each copy apart, so it has work of its own. */
const openProgram = async (p, fn) => {
  const content = readFileSync(join(FIX, "hello_x64.o"));
  content[15] = ++copies;
  await dropBytes(p, content, `listing${copies}.o`);
  await gotoFn(p, fn);
  await p.command("program");
  await p.wait("document.querySelectorAll('#program .row:not([data-wait])').length > 5");
  await p.command("selectNone").catch(() => {});
  await p.js(`window.repxGo(${JSON.stringify(fn)})`);
  await p.wait(`!!document.querySelector('#program .row.sel')`);
};
const caretAt = (p, a) => p.wait(`document.querySelector('#program .row.sel')?.textContent.includes(${JSON.stringify(a)})`);
const picked_ = (p, n) => p.wait(`document.querySelector('#program .pg-bar').hidden ? ${n} === 0 : document.querySelector('#program .pg-count b').textContent.startsWith('${n} ')`);

/** What the rows of a table say, and doing things to them. */
const tableRows = (p, id) => p.js(`[...document.querySelectorAll('#tb-${id} .tb-row:not([data-wait])')].map((r) => r.textContent)`);
const tableCount = (p, id, text) => p.wait(`document.querySelector('#tb-${id} .tb-count')?.textContent === ${JSON.stringify(text)}`);
const filterTable = (p, id, q) => p.js(`(() => { const i = document.querySelector('#tb-${id} .tb-q'); i.value = ${JSON.stringify(q)}; i.dispatchEvent(new Event('input')); })()`);
const pressTable = async (p, id, text, modifiers = 0) => {
  const row = `[...document.querySelectorAll('#tb-${id} .tb-row')].find((r) => r.textContent.includes(${JSON.stringify(text)}))`;
  await p.wait(`!!${row}`);
  const [x, y] = await p.js(`(() => { const b = ${row}.getBoundingClientRect(); return [b.left + 60, b.top + b.height / 2]; })()`);
  for (const type of ["mousePressed", "mouseReleased"]) await p.send("Input.dispatchMouseEvent", { type, x, y, button: "left", clickCount: 1, modifiers });
  await sleep(150);
};

scenario("program.rows", async (p) => {
  await openProgram(p, "main");
  // Sections, functions under their headers, instructions, strings and
  // padding, one after another.
  const all = await programRows(p);
  for (const [what, text] of [["a section", ".text"], ["a function's header", "main(void)"], ["its size", "14 instructions"], ["an instruction", "push     rbp"], ["a call by name", "call     helper"], ["padding", "align"], ["who calls it", "main+0x15"]]) {
    assert(all.some((r) => r.includes(text)), `the listing shows ${what} (${text})`);
  }
  // A call leads to what it calls, and the other views follow.
  await p.js(`${programRow("call     helper")}.querySelector('.link').click()`);
  await caretAt(p, "400040");
  await p.wait("document.getElementById('name').textContent === 'helper'");
  await p.wait("document.getElementById('pseudo').innerText.includes('helper')");
  // Escape comes back.
  await p.command("back");
  await p.wait("document.getElementById('name').textContent === 'main'");
  // The keys move the caret; the end of the program is a key away.
  await p.js("document.querySelector('#program .pg-view').focus()");
  await p.press("End");
  await p.wait("!!document.querySelector('#program .row.sel[data-w=bss]')");
  const at = await p.js("(() => { const s = document.querySelector('#program .pg-strip'); return [s.getAttribute('aria-valuenow'), s.getAttribute('aria-valuemax')]; })()");
  assert(Number(at[1]) > 0 && Number(at[0]) >= Number(at[1]) - 1, `the strip says the end shows: ${at}`);
  await p.press("ArrowUp");
  await p.wait("document.querySelector('#program .row.sel')?.textContent.includes('printf')");
  await p.press("Home");
  await p.wait("document.querySelector('#program .row.sel')?.dataset.w === 'sec'");
  // The wheel scrolls it, and so does the strip.
  const [x, y] = await p.js("(() => { const b = document.querySelector('#program .pg-view').getBoundingClientRect(); return [b.left + 200, b.top + 200]; })()");
  await p.send("Input.dispatchMouseEvent", { type: "mouseWheel", x, y, deltaX: 0, deltaY: 200 });
  await p.wait("Number(document.querySelector('#program .pg-strip').getAttribute('aria-valuenow')) >= 9");
  const [sx, sy] = await p.js("(() => { const b = document.querySelector('#program .pg-strip').getBoundingClientRect(); return [b.left + 10, b.top + 3]; })()");
  for (const type of ["mousePressed", "mouseReleased"]) await p.send("Input.dispatchMouseEvent", { type, x: sx, y: sy, button: "left", clickCount: 1 });
  await p.wait("document.querySelector('#program .pg-strip').getAttribute('aria-valuenow') === '0'");
  // Data shows here at its own address, and says what refers to it.
  await p.js("window.repxGo('global_counter')");
  await caretAt(p, "400060");
  assert((await programRows(p, "label")).some((r) => r.includes("global_counter") && r.includes("main+0xf")), "data says who uses it");
  assert((await programRows(p, "str")).some((r) => r.includes("repX elf probe")), "a string reads as text");
  // Behind another panel, its own command brings it back.
  await p.js("window.repxShow('hex')");
  await p.wait("!document.querySelector('#program .pg-view').clientHeight");
  await p.command("program");
  await p.wait("document.querySelector('#program .pg-view').clientHeight > 100");
  // A new name shows at once.
  await p.js("window.repxAsk({ do: 'rename', addr: '0x400060', name: 'hits' })");
  await p.wait(`!!${programRow("hits:", "label")}`);
  await p.command("editUndo");
  await p.wait(`!!${programRow("global_counter:", "label")}`);
  await p.command("read");
});

scenario("program.columns", async (p) => {
  await openProgram(p, "main");
  const line = () => p.js(`${programRow("mov      rbp, rsp", "insn")}.textContent`);
  assert(!(await line()).includes("48 89 e5"), "opcode bytes are off at first");
  await p.command("optBytes");
  await p.wait(`${programRow("mov      rbp, rsp", "insn")}.textContent.includes('48 89 e5')`);
  // Where the file holds it: .text starts at 0x40.
  await p.command("optOffset");
  await p.wait(`/400001\\s+41\\s/.test(${programRow("mov      rbp, rsp", "insn")}.textContent)`);
  await p.command("optSp");
  await p.wait(`/400001\\s+41\\s+-?0008\\s/.test(${programRow("mov      rbp, rsp", "insn")}.textContent)`);
  for (const id of ["optBytes", "optOffset", "optSp"]) await p.command(id);
  await p.wait(`!${programRow("mov      rbp, rsp", "insn")}.textContent.includes('48 89 e5')`);
  // Its own head has the same tools, each saying what it does.
  assert(await p.js("[...document.querySelectorAll('#program .pg-tools .tool')].every((b) => b.getAttribute('aria-label') && b.querySelector('svg'))"), "the listing's tools have names and icons");
  await p.command("read");
});

scenario("program.fold", async (p) => {
  await openProgram(p, "main");
  // One function folds to its header, and opens again.
  await p.js(`${programRow("main(void)", "fn")}.querySelector('.pg-fold').click()`);
  await p.wait(`!!${programRow("50 bytes of main, folded", "folded")}`);
  assert((await programRows(p, "insn")).every((r) => !r.includes("0x10")), "its instructions are out of sight");
  await p.js(`${programRow("50 bytes of main", "folded")}.querySelector('.pg-fold').click()`);
  await p.wait(`!!${programRow("push     rbp", "insn")}`);
  // Every function at once, as an outline of the program.
  await p.command("outline");
  await p.wait("document.querySelectorAll('#program .row[data-w=folded]').length === 2 && !document.querySelector('#program .row[data-w=insn]')");
  await p.command("outline");
  await p.wait("!!document.querySelector('#program .row[data-w=insn]')");
  await p.command("foldHere");
  await p.wait("document.querySelectorAll('#program .row[data-w=folded]').length === 1");
  await p.command("foldHere");
  await p.wait("!document.querySelector('#program .row[data-w=folded]')");
  // A structure opens into its fields.
  await p.js("window.repxAsk({ do: 'declare', c: 'struct two { short lo; short hi; };' })");
  await p.js("window.repxAsk({ do: 'data', addr: '0x400060', type: 'struct two' })");
  await p.js("window.repxGo('global_counter')");
  await p.wait(`!!${programRow("struct two", "data")}`);
  await p.command("openData");
  await p.wait("document.querySelectorAll('#program .row[data-w=field]').length === 2");
  assert((await programRows(p, "field"))[0].includes("lo"), "with their names");
  await p.command("openData");
  await p.wait("!document.querySelector('#program .row[data-w=field]')");
  await p.command("editUndo");
  await p.command("editUndo");
  await p.command("read");
});

scenario("program.select", async (p) => {
  await openProgram(p, "main");
  // Dragging over rows selects them all.
  const [x, y, y2] = await p.js(`(() => { const a = ${programRow("push     rbp", "insn")}.getBoundingClientRect(), b = ${programRow("sub      rsp", "insn")}.getBoundingClientRect(); return [a.left + 90, a.top + 10, b.top + 10]; })()`);
  await p.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", buttons: 1, clickCount: 1 });
  for (let i = 1; i <= 6; i++) await p.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y: y + ((y2 - y) * i) / 6, button: "left", buttons: 1 });
  await p.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y: y2, button: "left", clickCount: 1 });
  await picked_(p, 1);
  assert((await p.text("#program .pg-count")).includes("8 bytes"), "three instructions, eight bytes");
  assert(await p.js("document.querySelectorAll('#program .row[data-w=insn].ranged').length === 3"), "and they are marked");
  // Ctrl adds a row elsewhere, and takes it away; Shift reaches to a row.
  await pressRow(p, "xor      eax, eax", ADD, "insn");
  await picked_(p, 2);
  await pressRow(p, "xor      eax, eax", ADD, "insn");
  await picked_(p, 1);
  await pressRow(p, "pop      rbp", 0, "insn");
  await picked_(p, 0);
  await pressRow(p, "ret", SHIFT, "insn");
  assert((await p.text("#program .pg-count")).includes("2 bytes"), "Shift reaches from one row to the next");
  // The Select menu finds things by what they are and by how they relate.
  await p.command("selectNone");
  await p.command("selStrings");
  await picked_(p, 1);
  await p.wait("document.querySelectorAll('#program .row[data-w=str].ranged').length === 1");
  await p.command("selComplement");
  await p.wait("!document.querySelector('#program .row[data-w=str].ranged') && document.querySelectorAll('#program .row[data-w=insn].ranged').length > 3");
  await p.command("selRestore");
  await p.wait("document.querySelectorAll('#program .row[data-w=str].ranged').length === 1");
  // Added to, not replaced, while that is on.
  await p.command("selAdd");
  await p.command("selUndefined");
  await p.wait("document.querySelectorAll('#program .row[data-w=str].ranged').length === 1 && Number(document.querySelector('#program .pg-count b').textContent.split(' ')[0]) > 1");
  await p.command("selAdd");
  await p.command("selectNone");
  await p.js("window.repxGo('main')");
  await caretAt(p, "400000");
  await p.command("selCallees");
  await p.wait("[...document.querySelectorAll('#program .row[data-w=insn].ranged')].length === 6");
  await p.command("selectNone");
  await p.js("window.repxGo('main')");
  await p.command("selFlowFrom");
  await p.wait("document.getElementById('status').textContent.startsWith('Selected')");
  // So many bytes from here, by hand.
  await p.command("selectNone");
  await p.command("selBytes");
  await p.answer("4");
  await p.wait("document.querySelector('#program .pg-count').textContent.includes('4 bytes')");
  // From range to range, and all of them as a table.
  await p.command("selectNone");
  await p.command("selUndefined");
  await p.command("selNext");
  const first = await p.js("document.querySelector('#program .row.sel').textContent");
  await p.command("selNext");
  assert((await p.js("document.querySelector('#program .row.sel').textContent")) !== first, "the next range");
  await p.command("selPrev");
  await p.wait(`document.querySelector('#program .row.sel').textContent === ${JSON.stringify(first)}`);
  await p.command("selTable");
  await p.wait("document.querySelectorAll('#tb-ranges .tb-row:not([data-wait])').length >= 3");
  await p.command("selectNone");
  await picked_(p, 0);
  await p.command("read");
});

scenario("program.highlight", async (p) => {
  await openProgram(p, "main");
  const lit = (n) => p.wait(`document.querySelectorAll('#program .row[data-w=insn].high').length === ${n}`);
  await pressRow(p, "push     rbp", 0, "insn");
  await pressRow(p, "mov      rbp, rsp", SHIFT, "insn");
  await p.command("highSet");
  await lit(2);
  // It stays while the selection comes and goes.
  await p.command("selectNone");
  await lit(2);
  await pressRow(p, "pop      rbp", 0, "insn");
  await pressRow(p, "ret", SHIFT, "insn");
  await p.command("highAdd");
  await lit(4);
  // From inside a range to its start, then to the one before.
  await p.command("highPrev");
  await caretAt(p, "400030");
  await p.command("highPrev");
  await caretAt(p, "400000");
  await p.command("highNext");
  await caretAt(p, "400030");
  await p.command("selectNone");
  await p.command("highPick");
  await picked_(p, 2);
  await p.command("selectNone");
  await pressRow(p, "mov      rbp, rsp", ADD, "insn");
  await p.command("highCut");
  await lit(3);
  await p.command("highClear");
  await lit(0);
  await p.command("selectNone");
  await p.command("read");
});

scenario("program.seek", async (p) => {
  await openProgram(p, "main");
  const step = async (id, a) => { await p.command(id); await caretAt(p, a); };
  await step("seekFunc", "400040");
  await step("seekLabel", "400060");
  await step("seekString", "400080");
  await step("seekUndef", "4000b0");
  // Backwards, then for what isn't one.
  await p.command("seekBack");
  assert(await p.js("document.querySelector('#toolbar .tool[aria-label=\"Look backwards\"]').classList.contains('on')"), "the toolbar says which way");
  await step("seekString", "400080");
  await step("seekFunc", "400040");
  await p.command("seekBack");
  await p.command("seekNot");
  await step("seekInsn", "400060");
  await p.command("seekNot");
  // Where it has been, and forgetting it.
  await p.command("back");
  await caretAt(p, "400040");
  await p.command("forgetPlaces");
  assert(await p.js("window.repxCommandList().back"), "nothing to go back to");
  await p.command("read");
});

scenario("details.place", async (p) => {
  await openProgram(p, "main");
  await p.js("window.repxShow('details')");
  const here = () => p.text("#here");
  const says = (what) => p.wait(`document.getElementById('here').innerText.includes(${JSON.stringify(what)})`);
  // An instruction: what it does, uses and sets, and where it leads.
  await pressRow(p, "push     rbp", 0, "insn");
  await says("0x400000");
  let t = await here();
  for (const want of ["push rbp", "RBP", "RSP", "writes", ".text"]) assert(t.includes(want), `the push says ${want}: ${t}`);
  await pressRow(p, "call     helper", 0, "insn");
  await says("Calls");
  assert(await p.js("[...document.querySelectorAll('#here .go')].some((b) => b.textContent === 'helper')"), "with what it calls, to follow");
  // Data: its bytes read as numbers, and who uses it. Its type is a click away.
  await p.js("window.repxGo('global_counter')");
  await says("0x400060");
  t = await here();
  for (const want of ["32 bits", "0x00000007", "main+0xf", ".data"]) assert(t.includes(want), `the counter says ${want}: ${t}`);
  await p.click("#here .actions button", "Set the type");
  await p.answer("int");
  await says("int global_counter");
  assert((await p.text("#here .value")).trim() === "7", "and its value");
  // Text says what it reads.
  await p.js("window.repxGo('0x400080')");
  await says("repX elf probe");
  await p.command("read");
});

scenario("tables", async (p) => {
  await openProgram(p, "main");
  await p.command("program");
  // Every table opens, and shows what the engine has for it.
  const all = await p.js("import('/tables.js').then((m) => m.TABLES.map(({ id, panel, name, quick, of }) => ({ id, panel, name, quick, of })))");
  assert(all.length >= 34, `${all.length} tables`);
  const have = await p.js("window.repxAsk({ do: 'tables' }).then((r) => r.tables.map((t) => t.id))");
  assert(have.every((id) => all.some((t) => t.id === id)) && all.every((t) => have.includes(t.id)), "the page has a window for each table of the engine's");
  for (const t of all) {
    await p.command(`p.${t.panel}`);
    const box = `document.getElementById('tb-${t.id}')`;
    await p.wait(`${box}.isConnected && !document.getElementById('stash').contains(${box}) && (${box}.querySelector('.tb-row:not([data-wait])') || !${box}.querySelector('.tb-empty')?.hidden)`);
    assert(await p.js(`${box}.querySelectorAll('.tb-h').length > 0 || !${box}.querySelector('.tb-empty').hidden`), `${t.name} has headings`);
    assert(await p.js(`${box}.querySelector('.tb-wrong').hidden`), `${t.name} reads its filter`);
    // The filters it offers all mean something.
    for (const [name, q] of t.quick || []) {
      const r = await p.js(`window.repxAsk({ do: 'table', what: ${JSON.stringify(t.id)}, count: 1, filter: ${JSON.stringify(q)}, ${t.id === "refs" ? "of: '0x400000'" : ""} }).then((r) => r.problem || '', (e) => e.message)`);
      assert(!r, `${t.name}, ${name}: ${r}`);
    }
    await p.command(`p.${t.panel}`);
  }
  // They open beside each other, in one place under the listing.
  await p.command("p.t-functions");
  await p.command("p.t-imports");
  assert(await p.js("document.querySelector('#tb-imports').closest('.dock-group').textContent.includes('Functions')"), "tables share a group");
  await p.wait("document.querySelector('#tb-imports .tb-row')?.textContent.includes('printf')");
  assert((await p.text("#tb-imports .tb-count")) === "1", "one import");
  // A table behind another when the letters change is measured when it shows.
  const heads = (id) => p.js(`[...document.querySelectorAll('#tb-${id} .tb-h')].map((h) => h.clientWidth)`);
  const before = await heads("imports");
  await p.command("p.t-functions");
  await p.js("window.repxTheme('analog/bench')");
  await p.js("window.repxTheme('ops')");
  await p.command("p.t-imports");
  await p.wait("document.querySelector('#tb-imports').getBoundingClientRect().height > 0");
  await sleep(200);
  const after = await heads("imports");
  assert(before.every((w, i) => Math.abs(w - after[i]) <= 2), `columns keep their widths: ${before} then ${after}`);
});

scenario("tables.filter", async (p) => {
  await openProgram(p, "main");
  await p.js("window.repxTable('functions')");
  await tableCount(p, "functions", "2");
  // Words, as they are typed; what they matched is lit up.
  await filterTable(p, "functions", "help");
  await tableCount(p, "functions", "1 of 2");
  assert((await p.text("#tb-functions mark")).toLowerCase() === "help", "the match is lit");
  // A filter that can't be read says why.
  await filterTable(p, "functions", "name~[");
  await p.wait("!document.querySelector('#tb-functions .tb-wrong').hidden");
  assert((await p.text("#tb-functions .tb-wrong")).includes("["), "and names what is wrong");
  await p.js("document.querySelector('#tb-functions .tb-q').focus()");
  await p.press("Escape");
  await tableCount(p, "functions", "2");
  assert(await p.js("document.querySelector('#tb-functions .tb-wrong').hidden"), "the note goes with the filter");
  // Click a heading to sort by it, again for the other way, again for none.
  const names = () => p.js("[...document.querySelectorAll('#tb-functions .tb-row')].sort((a, b) => a.dataset.i - b.dataset.i).map((r) => r.querySelector('.c-name').textContent)");
  const head = (id) => `#tb-functions .tb-h[data-c=${id}]`;
  await p.click(head("name"));
  await p.wait(`document.querySelector('${head("name")}').getAttribute('aria-sort') === 'ascending'`);
  const up = await names();
  assert(up.join() === [...up].sort((a, b) => a.toLowerCase() < b.toLowerCase() ? -1 : 1).join(), `from A: ${up}`);
  await p.click(head("name"));
  await p.wait(`document.querySelector('${head("name")}').getAttribute('aria-sort') === 'descending'`);
  assert((await names()).join() === [...up].reverse().join(), "from Z");
  await p.click(head("name"));
  await p.wait(`document.querySelector('${head("name")}').getAttribute('aria-sort') === 'none'`);
  // A heading's menu: how the sizes spread, and each value to pick.
  await p.click(`${head("refs")} .tb-more`);
  await p.wait("document.querySelector('.tb-popup:popover-open .tb-val')");
  assert(await p.js("document.querySelectorAll('.tb-popup .tb-chart button').length > 1"), "a bar for each doubling");
  const [value, rows] = await p.js("(() => { const b = document.querySelector('.tb-popup .tb-val'); return [b.querySelector('span').textContent, b.querySelector('.tb-n').textContent]; })()");
  await p.click(".tb-popup .tb-val");
  await tableCount(p, "functions", `${rows} of 2`);
  assert((await p.js("document.querySelector('#tb-functions .tb-q').value")) === `refs=${value}`, "it is written in the filter");
  await p.click(".tb-popup .tb-val");
  await tableCount(p, "functions", "2");
  await p.press("Escape");
  // Another column, and away with it.
  await p.click("#tb-functions .tb-tools button[aria-label=Columns]");
  await p.wait("document.querySelector('.tb-popup:popover-open .tb-picks')");
  await p.click(".tb-popup .tb-pick b", "Bytes");
  await p.wait("document.querySelector('#tb-functions .tb-h[data-c=bytes]') && document.querySelector('#tb-functions .tb-row .c-bytes')?.textContent.length >= 2");
  await p.click(".tb-popup .rx-key", "As it comes");
  await p.wait("!document.querySelector('#tb-functions .tb-h[data-c=bytes]')");
  await p.press("Escape");
  // Only what is in the function at the caret, wherever that goes.
  await p.js("window.repxTable('scalars')");
  await p.wait("document.querySelector('#tb-scalars .tb-row .c-at')");
  const whole = Number((await p.text("#tb-scalars .tb-count")).replace(/\D/g, ""));
  await p.click("#tb-scalars .tb-scope");
  await p.click(".rx-menu button", "The function at the caret");
  await p.wait(`Number(document.querySelector('#tb-scalars .tb-count').textContent.replace(/\\D/g, '')) < ${whole}`);
  assert((await p.text("#tb-scalars .tb-scope")).includes("main"), "it says which");
  await p.js("window.repxGo('helper')");
  await p.wait("document.querySelector('#tb-scalars .tb-scope').textContent.includes('helper')");
  await p.click("#tb-scalars .tb-scope");
  await p.click(".rx-menu button", "The whole program");
  await p.wait(`Number(document.querySelector('#tb-scalars .tb-count').textContent.replace(/\\D/g, '')) === ${whole}`);
});

scenario("tables.rows", async (p) => {
  await openProgram(p, "main");
  await p.js("window.repxTable('functions')");
  await tableCount(p, "functions", "2");
  // The caret's function is marked, and the caret follows a row picked.
  await p.wait("document.querySelector('#tb-functions .tb-row.at')?.textContent.includes('main')");
  await pressTable(p, "functions", "helper");
  await p.wait("document.querySelector('#program .row.sel')?.textContent.includes('helper') || document.getElementById('name').textContent === 'helper'");
  await p.js("window.repxGo('main')");
  await p.wait("document.querySelector('#tb-functions .tb-row.at')?.textContent.includes('main')");
  // Several rows: one change to them all is one step to undo.
  await pressTable(p, "functions", "main");
  await pressTable(p, "functions", "helper", ADD);
  await p.wait("document.querySelector('#tb-functions .tb-many')?.textContent === '2 chosen'");
  await p.click("#tb-functions .tb-foot button[aria-label^=Bookmark]");
  await p.answer("look here");
  await p.js("window.repxTable('bookmarks')");
  await tableCount(p, "bookmarks", "2");
  await p.command("editUndo");
  await p.wait("!document.querySelector('#tb-bookmarks .tb-empty').hidden");
  await p.command("editRedo");
  await tableCount(p, "bookmarks", "2");
  // Text is changed where it is, and rows go with Delete.
  await pressTable(p, "bookmarks", "main");
  await p.press("F2");
  await p.wait("document.querySelector('#tb-bookmarks .tb-edit')");
  await p.js("document.querySelector('#tb-bookmarks .tb-edit').value = 'the start'");
  await p.press("Enter");
  await p.wait("document.getElementById('tb-bookmarks').innerText.includes('the start')");
  await pressTable(p, "bookmarks", "the start");
  await p.press("Delete");
  await tableCount(p, "bookmarks", "1");
  // The memory of the rows chosen, selected in the listing.
  await p.js("window.repxTable('functions')");
  await p.js("document.querySelector('#tb-functions .tb-view').focus()");
  await p.press(process.platform === "darwin" ? "Meta A" : "Ctrl A");
  await p.wait("document.querySelector('#tb-functions .tb-many')?.textContent === '2 chosen'");
  await p.click("#tb-functions .tb-foot button[aria-label^=Select]");
  await p.wait("!document.querySelector('#program .pg-bar').hidden");
  await p.command("selectNone");
  // A right click offers what a row can do, and to filter by the cell.
  const [x, y] = await p.js("(() => { const b = [...document.querySelectorAll('#tb-functions .tb-row')].find((r) => r.textContent.includes('main')).querySelector('.c-name').getBoundingClientRect(); return [b.left + 12, b.top + 8]; })()");
  await p.press("Escape");
  for (const type of ["mousePressed", "mouseReleased"]) await p.send("Input.dispatchMouseEvent", { type, x, y, button: "right", clickCount: 1 });
  await p.wait("document.querySelector('.rx-menu:popover-open')?.textContent.includes('What refers to it')");
  await p.click(".rx-menu button", "Only name main");
  await tableCount(p, "functions", "1 of 2");
  // What refers to a place stays with it while the caret goes on.
  await p.js("window.repxGo('helper')");
  await p.js("window.repxTable('refs', { of: '0x400000' })");
  await p.wait("document.querySelector('#tb-refs .tb-scope')?.textContent === 'to main'");
  await p.js("window.repxGo('main')");
  await p.js("window.repxGo('helper')");
  await sleep(300);
  assert((await p.text("#tb-refs .tb-scope")) === "to main", "the references stay with their place");
  // Followed again, the table shows what refers to where the caret is.
  await p.click("#tb-refs .tb-tools button[aria-label^=Follow]");
  await p.wait("document.querySelector('#tb-refs .tb-scope').textContent === 'to helper' && document.querySelectorAll('#tb-refs .tb-row').length === 1");
});

scenario("tables.gallery", async (p) => {
  await openProgram(p, "main");
  await p.command("windows");
  await p.wait("document.querySelectorAll('dialog.gal[open] .gal-card').length > 60");
  // Found by the name another tool has for it.
  await p.js("(() => { const q = document.querySelector('dialog.gal input'); q.value = 'findcrypt'; q.dispatchEvent(new Event('input')); })()");
  await p.wait("document.querySelectorAll('dialog.gal .gal-card').length === 1");
  assert((await p.text("dialog.gal .gal-card b")) === "Known constants", "IDA's FindCrypt is Known constants here");
  await p.js("document.querySelector('dialog.gal input').focus()");
  await p.press("Enter");
  await p.wait("!document.getElementById('stash').contains(document.getElementById('tb-constants')) && !document.querySelector('dialog.gal[open]')");
});

scenario("quit.ask", async (p) => {
  // Two questions; cancelling either keeps repX running.
  for (const cancelAt of [1, 2]) {
    await p.command("quit");
    await p.wait("document.querySelector('dialog[open]')?.innerText.includes('Quit repX?')");
    if (cancelAt === 1) { await p.click("dialog[open] button", "Cancel"); continue; }
    await p.click("dialog[open] button", "Quit…");
    await p.wait("document.querySelector('dialog[open]')?.innerText.includes('Really quit?')");
    assert(await p.js("!!document.getElementById('quiet-quit')"), "the second question offers not to ask again");
    await p.click("dialog[open] button", "Cancel");
  }
  await sleep(300);
  assert((await p.js("fetch('api/gui', { headers: { 'X-Repx-Token': location.hash.slice(1) } }).then((r) => r.ok)")), "still running");
});

// Last: this one stops the server.
scenario("quit", async (p) => {
  await p.command("quit");
  await p.click("dialog[open] button", "Quit…");
  await p.wait("document.getElementById('quiet-quit')");
  await p.js("document.getElementById('quiet-quit').click()");
  await p.click("dialog[open] button", "Quit repX");
  await p.wait("document.querySelector('.quit-screen')");
  await sleep(600);
  const up = await p.js("fetch('api/gui').then(() => true, () => false)");
  assert(!up, "repx gui has stopped");
  const kept = JSON.parse(readFileSync(join(globalThis.CHECK_HOME, "settings.json"), "utf8"));
  assert(kept.ui?.quietQuit === true, "not asking again is kept");
  // Started again, it quits without asking.
  const again = spawn(REPX, ["gui", "--project", "Check project", "--no-open", "--port", "0"], { env: globalThis.CHECK_ENV, stdio: ["ignore", "pipe", "ignore"] });
  try {
    const url = await new Promise((r) => { let out = ""; again.stdout.on("data", (d) => { out += d; const m = out.match(/http:\/\/127\.0\.0\.1:\d+\/#\w+/); if (m) r(m[0]); }); });
    await p.go(url);
    await p.wait("!document.getElementById('desk').hidden && typeof window.repxCommand === 'function'");
    await p.command("quit");
    assert(!(await p.js("!!document.querySelector('dialog[open]')")), "no question this time");
    await p.wait("document.querySelector('.quit-screen')");
    const gone = await new Promise((r) => { if (again.exitCode !== null) return r(true); again.on("exit", () => r(true)); setTimeout(() => r(again.exitCode !== null), 3000); });
    assert(gone, "repx gui stopped without asking");
  } finally {
    again.kill();
  }
});

// Parts of the workspace bring scenarios of their own: each file of tools/gui/
// exports a function given this. They run before "quit", which ends the page.
const KIT = {
  scenario, assert, sleep, loaded, FIX, ROOT, ask1, openFileAt, openProgram, openFile, gotoFn, closeDialogs, dropFixture, dropBytes,
  programRows, programRow, pressRow, caretAt, tableRows, tableCount, filterTable, pressTable, listingRow, pickLine, listingHas, pseudoHas, menuSays, menuPick, dialogButton, off,
};
{
  const quit = SCENARIOS.get("quit"), own = join(HERE, "gui");
  SCENARIOS.delete("quit");
  for (const f of readdirSync(own).filter((f) => f.endsWith(".mjs")).sort()) (await import(pathToFileURL(join(own, f)))).default(KIT);
  SCENARIOS.set("quit", quit);
}

const argv = process.argv.slice(2);
const SHOTS = argv.includes("--shots") ? argv[argv.indexOf("--shots") + 1] : null;
const SKIP = new Set(argv.filter((a, i) => !a.startsWith("--") && argv[i - 1] !== "--shots"));

async function main() {
  if (!CHROME) { console.log("no Chrome or Chromium found: set CHROME"); process.exit(2); }
  if (!existsSync(REPX)) { console.log(`build first: cargo build --release -p repx-cli (${REPX})`); process.exit(2); }
  const home = mkdtempSync(join(tmpdir(), "repx-gui-check-"));
  globalThis.CHECK_HOME = home;
  const env = { ...process.env, REPX_WORKSPACES: join(home, "ws"), REPX_PROJECTS: join(home, "projects"), REPX_SETTINGS: join(home, "settings.json"), NO_COLOR: "1" };
  globalThis.CHECK_ENV = env;
  execFileSync(REPX, ["project", "new", "Check project", join(FIX, "types_x64.o"), join(FIX, "hello_x64.o"), join(FIX, "mind_a64.o")], { env, stdio: "ignore" });
  const server = spawn(REPX, ["gui", "--project", "Check project", "--no-open", "--port", "0"], { env, stdio: ["ignore", "pipe", "pipe"] });
  let said = "";
  server.stderr.on("data", (d) => { said += d; });
  const stop = () => server.kill();
  process.on("exit", stop);
  const url = await new Promise((r, x) => {
    let out = "";
    server.stdout.on("data", (d) => { out += d; const m = out.match(/http:\/\/127\.0\.0\.1:\d+\/#\w+/); if (m) r(m[0]); });
    server.on("exit", () => x(new Error("repx gui stopped: " + said)));
    setTimeout(() => x(new Error("repx gui did not start: " + said)), 20000);
  });
  const p = await browser(url);
  const show = process.argv.includes("--show");
  let failed = 0, ran = 0;
  try {
    for (const [id, run] of SCENARIOS) {
      if (SKIP.size && !SKIP.has(id) && id !== "start") continue;
      ran++;
      const before = p.errors.length;
      try {
        await run(p);
        if (SHOTS) { await sleep(400); await p.shot(join(SHOTS, `${id}.png`)); }
        if (p.errors.length > before) throw new Error(p.errors.slice(before).join("\n"));
        console.log(`  ok    ${id}`);
      } catch (e) {
        failed++;
        console.log(`  FAIL  ${id}: ${e.message}`);
        if (show) await p.shot(join(home, `fail-${id}.png`));
      }
    }
  } finally {
    await p.close();
    server.kill();
  }
  console.log(`${ran} scenarios: ${ran - failed} passed${failed ? `, ${failed} failed` : ""}${show && failed ? ` (screenshots in ${home})` : ""}`);
  if (!show) rmSync(home, { recursive: true, force: true });
  process.exit(failed ? 1 : 0);
}

/** A server on a throwaway project, for scripts that import this file. */
export async function serve() {
  const home = mkdtempSync(join(tmpdir(), "repx-gui-check-"));
  const env = { ...process.env, REPX_WORKSPACES: join(home, "ws"), REPX_PROJECTS: join(home, "projects"), REPX_SETTINGS: join(home, "settings.json"), NO_COLOR: "1" };
  execFileSync(REPX, ["project", "new", "Check project", join(FIX, "types_x64.o"), join(FIX, "hello_x64.o"), join(FIX, "mind_a64.o")], { env, stdio: "ignore" });
  const server = spawn(REPX, ["gui", "--project", "Check project", "--no-open", "--port", "0"], { env, stdio: ["ignore", "pipe", "pipe"] });
  process.on("exit", () => server.kill());
  const url = await new Promise((r) => { let out = ""; server.stdout.on("data", (d) => { out += d; const m = out.match(/http:\/\/127\.0\.0\.1:\d+\/#\w+/); if (m) r(m[0]); }); });
  return { url, server, home };
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) main().catch((e) => { console.error(e); process.exit(2); });
