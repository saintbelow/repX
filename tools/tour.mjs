#!/usr/bin/env node
// The README's screenshots and tour video, made the way tools/gui_check.mjs
// drives the workspace: headless Chrome, a throwaway project, and repX's own
// sample program, tools/beacon.c. Nothing is staged by hand.
//
//     cargo build --release -p repx-cli
//     node tools/tour.mjs [shots|video|all]
//
// Writes docs/media/*.webp, tour.mp4 and tour.webp. Needs cc, ffmpeg and
// cwebp. The debugger runs beacon for real, so it needs a debug server
// (Apple's debugserver, or gdbserver).
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { browser } from "./gui_check.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const OUT = join(ROOT, "docs", "media");
const REPX = process.env.REPX_BIN || join(ROOT, "target", "release", "repx");
const FIX = join(ROOT, "crates", "repx-core", "tests", "fixtures");
const [W, H] = [1600, 1000];
// A key beacon accepts: see tools/beacon.c.
const KEY = "RFXDOSXJWBYHPEPU";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const what = process.argv[2] || "all";

mkdirSync(OUT, { recursive: true });
const home = mkdtempSync(join(tmpdir(), "repx-tour-"));
const env = { ...process.env, REPX_WORKSPACES: join(home, "ws"), REPX_PROJECTS: join(home, "projects"), REPX_SETTINGS: join(home, "settings.json"), NO_COLOR: "1" };
const beacon = join(home, "beacon");
execFileSync("cc", ["-O2", "-o", beacon, join(ROOT, "tools", "beacon.c")]);
execFileSync(REPX, ["project", "new", "Tour", beacon, join(FIX, "formats", "pe_full_x64.dll"), join(FIX, "cpus", "rv64-O2.o"), join(FIX, "types_x64.o")], { env, stdio: "ignore" });

const servers = [];
async function serve(args) {
  const s = spawn(REPX, ["gui", ...args, "--no-open", "--port", "0"], { env, stdio: ["ignore", "pipe", "ignore"] });
  servers.push(s);
  return new Promise((r) => { let out = ""; s.stdout.on("data", (d) => { out += d; const m = out.match(/http:\/\/127\.0\.0\.1:\d+\/#\w+/); if (m) r(m[0]); }); });
}
process.on("exit", () => { for (const s of servers) s.kill(); try { rmSync(home, { recursive: true, force: true }); } catch { /* still closing */ } });

// ---- driving the page as a person would, with a pointer the video shows ----

const POINTER = `(() => {
  if (document.getElementById("tour-pointer")) return;
  const c = document.createElement("div");
  c.id = "tour-pointer";
  c.style.cssText = "position:fixed;z-index:2147483647;left:0;top:0;width:20px;height:20px;margin:-10px 0 0 -10px;border-radius:50%;background:rgba(255,255,255,.9);box-shadow:0 0 0 2px rgba(10,12,16,.55),0 6px 18px rgba(0,0,0,.45);pointer-events:none;transition:transform .6s cubic-bezier(.2,.8,.2,1),opacity .3s;transform:translate(${W / 2}px,${H / 2}px)";
  document.body.appendChild(c);
  window.tourMove = (x, y) => { c.style.transform = "translate(" + x + "px," + y + "px)"; };
  window.tourTap = () => c.animate([{ boxShadow: "0 0 0 2px rgba(10,12,16,.55),0 0 0 0 rgba(125,157,255,.8)" }, { boxShadow: "0 0 0 2px rgba(10,12,16,.55),0 0 0 22px rgba(125,157,255,0)" }], { duration: 500 });
  window.tourShow = (on) => { c.style.opacity = on ? "1" : "0"; };
})()`;

function driver(p) {
  const untip = () => p.js("document.querySelectorAll('.rx-tip').forEach((t) => t.matches(':popover-open') && t.hidePopover()); true");
  const at = async (expr) => {
    const r = await p.js(`(() => { const e = ${expr}; if (!e) return null; e.scrollIntoView?.({ block: "nearest" }); const b = e.getBoundingClientRect(); return [b.x + Math.min(b.width / 2, 60), b.y + b.height / 2]; })()`);
    if (!r) throw new Error("nothing to point at: " + expr);
    return r;
  };
  const d = {
    async pointer() { await p.js(POINTER); },
    async move(expr, pause = 650) {
      await untip();
      const [x, y] = await at(expr);
      await p.js(`tourMove(${x}, ${y})`);
      await p.send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
      await sleep(pause);
      await untip();
      return [x, y];
    },
    async click(expr, { pause = 650, after = 600, double = false } = {}) {
      const [x, y] = await d.move(expr, pause);
      await p.js("tourTap()");
      for (const n of double ? [1, 2] : [1]) {
        await p.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "left", clickCount: n });
        await p.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "left", clickCount: n });
      }
      await sleep(after);
    },
    async right(expr, after = 900) {
      const [x, y] = await d.move(expr);
      await p.js("tourTap()");
      await p.send("Input.dispatchMouseEvent", { type: "mousePressed", x, y, button: "right", clickCount: 1 });
      await p.send("Input.dispatchMouseEvent", { type: "mouseReleased", x, y, button: "right", clickCount: 1 });
      await sleep(after);
    },
    /** Scroll a list smoothly until a row with this text is drawn. */
    async scrollTo(list, text) {
      for (let i = 0; i < 200; i++) {
        const found = await p.js(`!!${d.row(list, text)}`);
        if (found) return;
        await p.js(`document.querySelector('${list}').scrollTop += 36`);
        await sleep(40);
      }
      throw new Error(`no row ${text} in ${list}`);
    },
    async type(text, each = 70) { for (const ch of text) { await p.send("Input.insertText", { text: ch }); await sleep(each); } },
    async key(spec, after = 450) { await p.press(spec); await sleep(after); },
    row: (list, text) => `[...document.querySelectorAll('${list} .row')].find((r) => r.textContent.includes(${JSON.stringify(text)}))`,
    // A still, without the pointer.
    async shot(name) {
      await p.send("Input.dispatchMouseEvent", { type: "mouseMoved", x: W - 4, y: H - 40 });
      await sleep(150);
      await untip();
      await p.js("window.tourShow && tourShow(false)");
      await sleep(250);
      const r = await p.send("Page.captureScreenshot", { format: "png" });
      const png = join(home, name + ".png");
      writeFileSync(png, Buffer.from(r.result.data, "base64"));
      execFileSync("cwebp", ["-quiet", "-q", "90", "-m", "6", png, "-o", join(OUT, name + ".webp")]);
      await p.js("window.tourShow && tourShow(true)");
      console.log("  shot", name);
    },
  };
  return d;
}

/** Open a function from the list as a person would, making sure it opened. */
async function openFn(p, d, name) {
  await p.js("window.repxShow('lists')");
  await p.command("funcs");
  await sleep(300);
  await d.click(d.row("#list", name), { after: 700 });
  const opened = await p.wait(`document.getElementById('name').textContent === ${JSON.stringify(name)}`, 3000).then(() => true, () => false);
  if (!opened) await p.js(`window.repxGo(${JSON.stringify(name)})`);
  await p.wait(`document.getElementById('name').textContent === ${JSON.stringify(name)}`);
  await sleep(500);
}

async function ready(p) {
  await p.wait("typeof window.repxCommand === 'function' && document.readyState === 'complete'", 30000);
  await p.js(POINTER);
  await sleep(800);
}
async function openMember(p, d, title, fn) {
  await p.command("projectHome");
  await p.wait("document.querySelector('#pane-project .ph-files')");
  await d.click(`[...document.querySelectorAll('#pane-project .go')].find((b) => b.textContent === ${JSON.stringify(title)})`);
  await p.wait(`document.getElementById('file')?.textContent.includes(${JSON.stringify(title)})`, 30000);
  await sleep(600);
  if (fn) {
    await p.js("window.repxShow('lists')"); await p.command("funcs");
    await d.click(d.row("#list", fn), { after: 900 });
    await p.wait(`document.getElementById('name').textContent === ${JSON.stringify(fn)}`);
  }
}

// What the analyst would have declared by now: beacon's structure, and
// prototypes, so the pseudo-C reads through them.
const TYPES = `enum mode { MODE_IDLE, MODE_SCAN = 3, MODE_SEND, MODE_STOP };
struct peer { unsigned int id; char name[16]; unsigned short port; unsigned char flags; enum mode mode; struct peer *next; };`;
async function declare(p) {
  await p.js(`window.repxAsk({ do: "declare", c: ${JSON.stringify(TYPES)} })`);
  for (const [fn, proto] of [["count_busy", "int count_busy(const struct peer *p)"], ["dispatch", "int dispatch(struct peer *list, const char *cmd)"], ["add_peer", "struct peer *add_peer(struct peer *list, const char *name, unsigned short port)"], ["describe", "const char *describe(enum mode m)"], ["check_key", "int check_key(const char *key)"], ["fnv1a", "unsigned int fnv1a(const char *s)"]]) {
    const a = await p.js(`window.repxAsk({ do: "locate", q: ${JSON.stringify(fn)} }).then((r) => r.addr)`);
    await p.js(`window.repxAsk({ do: "signature", addr: "${a}", text: ${JSON.stringify(proto)} })`);
  }
}

// ---- the stills ----

async function shots() {
  {
    // The start: nothing open yet, the project among the recent ones.
    const w = await browser(await serve([]), { width: W, height: H });
    await ready(w);
    await w.js("window.repxTheme('modern/graphite')");
    await sleep(1500);
    await driver(w).shot("welcome");
    await w.close();
  }
  const p = await browser(await serve(["--project", "Tour"]), { width: W, height: H });
  const d = driver(p);
  await ready(p);
  await p.js("window.repxTheme('modern/graphite')");
  await openMember(p, d, "beacon", "dispatch");
  await declare(p);
  await p.js("window.repxShow('lists')"); await p.command("funcs");
  await d.click(d.row("#list", "dispatch"), { after: 1200 });
  await d.shot("read");
  // The themes, on the same function.
  for (const [id, name] of [["crt/phosphor", "theme-crt"], ["analog/bench", "theme-analog"], ["modern/daylight", "theme-light"]]) {
    await p.js(`window.repxTheme('${id}')`);
    await sleep(900);
    await d.shot(name);
  }
  await p.js("window.repxTheme('modern/graphite')");
  await sleep(600);
  // The graph of main.
  await p.js("window.repxShow('lists')"); await p.command("funcs");
  await d.click(d.row("#list", "main"), { after: 900 });
  await p.command("graph");
  await sleep(1400);
  await d.shot("graph");
  await p.command("read");
  // The ⋯ menu on a string.
  await p.js("window.repxShow('lists')"); await p.command("strs");
  await sleep(500);
  await d.click(`${d.row("#list", "peer relay")}?.querySelector('.more')`, { after: 900 });
  if (!(await p.js("!!document.querySelector('.rx-menu:popover-open')"))) await p.js(`${d.row("#list", "peer relay")}.querySelector('.more').click()`);
  await sleep(700);
  await d.shot("item-menu");
  await d.key("Escape");
  await p.js("document.querySelectorAll('.rx-pop:popover-open').forEach((x) => x.hidePopover()); true");
  // The bytes, with the mask defined as an array.
  const mask = await p.js("window.repxAsk({ do: 'locate', q: 'mask' }).then((r) => r.addr)");
  await p.js(`window.repxAsk({ do: 'data', addr: '${mask}', type: 'unsigned char[16]' })`);
  await p.js(`window.repxGo('${mask}', 'bytes')`);
  await sleep(1200);
  await d.shot("bytes");
  // Structures and enums, as declared.
  await p.command("p.structs");
  await sleep(500);
  await p.js("[...document.querySelectorAll('#pane-structs summary')].find((x) => x.textContent.includes('peer'))?.click()");
  await sleep(900);
  await openFn(p, d, "count_busy");
  await p.js("window.repxShow('listing'); window.repxShow('structs')");
  await sleep(700);
  await d.shot("structures");
  // The command palette.
  await d.key("Ctrl K", 600);
  await d.type("struct", 40);
  await sleep(700);
  await d.shot("palette");
  await d.key("Escape");
  // Preferences.
  await p.command("preferences");
  await sleep(1000);
  await d.shot("preferences");
  await d.key("Escape");
  await p.js("for (const x of document.querySelectorAll('dialog[open]')) x.close()");
  // Calls around a function.
  await p.js("window.repxShow('lists')"); await p.command("funcs");
  await d.click(d.row("#list", "dispatch"), { after: 800 });
  await p.js("window.repxShow('proximity')");
  await sleep(1500);
  await d.shot("proximity");
  // The catalog of everything repX does.
  await p.command("catalog");
  await sleep(1200);
  await d.shot("catalog");
  await p.js("for (const x of document.querySelectorAll('dialog[open]')) x.close()");
  // A DLL's structure, with its resources.
  await openMember(p, d, "pe_full_x64.dll");
  await p.command("p.structure");
  await sleep(1200);
  await p.js("document.querySelector('#pane-structure input, #pane-structure button')?.focus()");
  await p.command("maximize");
  await sleep(600);
  for (const name of ["Resources", "Icon", "Version"]) {
    await p.js(`[...document.querySelectorAll('#pane-structure summary, #pane-structure .st-name')].find((x) => x.textContent.trim().startsWith(${JSON.stringify(name)}))?.click()`);
    await sleep(500);
  }
  await sleep(700);
  await d.shot("structure");
  await p.command("maximize");
  // RISC-V, decoded from Ghidra's specification.
  await openMember(p, d, "rv64-O2.o", "loop_sum");
  await sleep(800);
  await d.shot("riscv");
  await p.close();
}

// ---- the debugger, on beacon running for real ----

async function debugShots() {
  const p = await browser(await serve([beacon]), { width: W, height: H });
  const d = driver(p);
  await ready(p);
  await p.js("window.repxTheme('modern/graphite')");
  await declare(p);
  await p.js("window.repxShow('lists')"); await p.command("funcs");
  await d.click(d.row("#list", "dispatch"), { after: 900 });
  await d.key("F2");
  await p.command("startDebug");
  await sleep(600);
  await p.js("document.querySelector('#start [value=launch]').click()");
  await p.js(`document.getElementById('start-input').value = '${KEY} list scan list'`);
  await d.click("document.getElementById('start-go')", { after: 2500 });
  await p.wait("document.body.dataset.session", 30000);
  await p.command("go");
  await p.wait("document.getElementById('name')?.textContent === 'dispatch' && !!document.querySelector('#listing .row.pc')", 30000);
  await sleep(1200);
  await d.key("F7", 700);
  await d.key("F7", 900);
  await p.js("window.repxShow('registers')");
  await sleep(600);
  await d.shot("debug");
  await p.command("p.memmap");
  await sleep(1200);
  await d.shot("memory-map");
  await p.command("p.bps");
  await sleep(900);
  await d.shot("breakpoints");
  await p.command("end").catch(() => {});
  await p.close();
}

// ---- the video ----

async function video() {
  const frames = [];
  const p = await browser(await serve(["--project", "Tour"]), { width: W, height: H });
  const d = driver(p);
  p.on("Page.screencastFrame", (f) => { frames.push({ t: f.metadata.timestamp, data: f.data }); p.send("Page.screencastFrameAck", { sessionId: f.sessionId }); });
  await ready(p);
  await p.js("window.repxTheme('modern/graphite')");
  await d.pointer();
  await p.send("Page.startScreencast", { format: "jpeg", quality: 90, maxWidth: W, maxHeight: H, everyNthFrame: 1 });
  await sleep(1200);
  // Open the program from the project.
  await openMember(p, d, "beacon");
  await declare(p);
  await p.js("window.repxShow('lists')"); await p.command("funcs");
  await d.click(d.row("#list", "main"), { after: 1400 });
  // Follow main's call into dispatch, and back.
  await d.scrollTo("#listing", "dispatch");
  await sleep(400);
  await d.click(d.row("#listing", "dispatch"), { double: true, after: 1600 });
  await d.move("document.getElementById('pseudo')", 1400);
  await d.key("Backspace", 1200);
  // The graph.
  await d.click("document.querySelector('#views [data-view=graph]')", { after: 2000 });
  await d.click("document.querySelector('#views [data-view=read]')", { after: 900 });
  // Go to dispatch through the command palette.
  await d.key("Ctrl K", 500);
  await d.type("dispatch", 90);
  await sleep(700);
  await d.click("document.querySelector('#found li')", { after: 1400 });
  if (await p.js("document.getElementById('finder').open")) await p.js("document.getElementById('goto').requestSubmit()");
  await p.wait("document.getElementById('name').textContent === 'dispatch'");
  await sleep(600);
  // A string, its menu, and where it is used.
  await p.js("window.repxShow('lists')");
  await d.move("document.querySelector('[data-list=strings]')", 600);
  await p.js("tourTap()");
  await p.command("strs");
  await p.wait(`!!${d.row("#list", "peer relay")}`);
  await sleep(600);
  await d.click(`${d.row("#list", "peer relay")}?.querySelector('.more')`, { after: 900 });
  if (!(await p.js("!!document.querySelector('.rx-menu:popover-open')"))) await p.js(`${d.row("#list", "peer relay")}.querySelector('.more').click()`);
  await sleep(700);
  await d.click(`[...document.querySelectorAll('.rx-menu:popover-open button')].find((b) => b.textContent.includes("where it's used"))`, { after: 1600 });
  // Structures.
  await openFn(p, d, "count_busy");
  await p.command("p.structs");
  await sleep(500);
  await d.click("[...document.querySelectorAll('#pane-structs summary')].find((x) => x.textContent.includes('peer'))", { after: 1600 });
  // The bytes.
  await d.click("document.querySelector('#views [data-view=hex]')", { after: 1600 });
  await d.click("document.querySelector('#views [data-view=read]')", { after: 700 });
  // Themes.
  for (const id of ["crt/phosphor", "analog/bench", "modern/daylight", "modern/graphite"]) {
    await p.js(`window.repxTheme('${id}')`);
    await sleep(1500);
  }
  await sleep(800);
  await p.send("Page.stopScreencast");
  await p.close();
  return frames;
}

// The video's second part: beacon debugged for real.
async function videoDebug() {
  const frames = [];
  const p = await browser(await serve([beacon]), { width: W, height: H });
  const d = driver(p);
  p.on("Page.screencastFrame", (f) => { frames.push({ t: f.metadata.timestamp, data: f.data }); p.send("Page.screencastFrameAck", { sessionId: f.sessionId }); });
  await ready(p);
  await p.js("window.repxTheme('modern/graphite')");
  await declare(p);
  await openFn(p, d, "dispatch");
  await p.send("Page.startScreencast", { format: "jpeg", quality: 90, maxWidth: W, maxHeight: H, everyNthFrame: 1 });
  await sleep(900);
  // A breakpoint where dispatch starts, then run beacon with a key and commands.
  await d.click(d.row("#listing", "sub"), { after: 300 });
  await d.key("F2", 700);
  await d.click("document.querySelector('#views [data-view=debug]')", { after: 900 });
  await d.click("document.querySelector('#start [value=launch]')", { after: 400 });
  await d.click("document.getElementById('start-input')", { after: 200 });
  await d.type(`${KEY} list scan list`, 45);
  await d.click("document.getElementById('start-go')", { after: 1800 });
  await p.wait("document.body.dataset.session", 30000);
  await p.command("go");
  await p.wait("document.getElementById('name')?.textContent === 'dispatch' && !!document.querySelector('#listing .row.pc')", 30000);
  await sleep(1400);
  for (let i = 0; i < 4; i++) await d.key("F8", 900);
  await p.js("window.repxShow('registers')");
  await sleep(1600);
  await p.command("p.memmap");
  await sleep(1800);
  await p.send("Page.stopScreencast");
  await p.command("end").catch(() => {});
  await p.close();
  return frames;
}

function encode(frames) {
  const dir = join(home, "frames");
  mkdirSync(dir, { recursive: true });
  const list = [];
  frames.forEach((f, i) => {
    const name = join(dir, `f${String(i).padStart(5, "0")}.jpg`);
    writeFileSync(name, Buffer.from(f.data, "base64"));
    const next = frames[i + 1]?.t ?? f.t + 2;
    list.push(`file '${name}'`, `duration ${Math.max(0.001, next - f.t).toFixed(4)}`);
  });
  list.push(`file '${join(dir, `f${String(frames.length - 1).padStart(5, "0")}.jpg`)}'`);
  writeFileSync(join(dir, "list.txt"), list.join("\n") + "\n");
  const mp4 = join(OUT, "tour.mp4");
  execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", join(dir, "list.txt"), "-vf", "fps=30,format=yuv420p", "-c:v", "libx264", "-preset", "slow", "-crf", "24", "-movflags", "+faststart", mp4]);
  // An animated WebP for the README, which plays inline on GitHub.
  const pngs = join(home, "anim");
  mkdirSync(pngs, { recursive: true });
  execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-i", mp4, "-vf", "fps=10,scale=1000:-1:flags=lanczos", join(pngs, "a%05d.png")]);
  const files = execFileSync("ls", [pngs]).toString().trim().split("\n").filter(Boolean);
  execFileSync("img2webp", ["-loop", "0", "-lossy", "-q", "70", "-m", "4", "-d", "100", ...files.map((f) => join(pngs, f)), "-o", join(OUT, "tour.webp")]);
  console.log(`  video: ${frames.length} frames`);
}

if (what === "shots" || what === "all") { await shots(); if (existsSync("/Library/Developer/CommandLineTools") || process.platform === "linux") await debugShots(); }
if (what === "video" || what === "all") {
  const first = await video();
  const second = await videoDebug();
  // One timeline: the second part follows the first after a beat.
  const end = first.at(-1).t + 0.6, shift = second.length ? end - second[0].t : 0;
  encode([...first, ...second.map((f) => ({ ...f, t: f.t + shift }))]);
}
process.exit(0);
