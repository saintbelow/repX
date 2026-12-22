#!/usr/bin/env node
// Render the desktop app's icon, crates/repx-cli/app/icon.svg, to the PNGs
// repx app puts in the macOS bundle, the Linux menu and the Dock:
//
//     node tools/app_icon.mjs
//
// Headless Chrome draws them, as tools/gui_check.mjs drives it; nothing else
// is needed. The PNGs are kept in the repository, so building repX never runs
// this.
import { writeFileSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { browser } from "./gui_check.mjs";

const HERE = join(dirname(fileURLToPath(import.meta.url)), "..", "crates", "repx-cli", "app");
const svg = readFileSync(join(HERE, "icon.svg"), "utf8");
const page = await browser("about:blank");
try {
  await page.send("Emulation.setDefaultBackgroundColorOverride", { color: { r: 0, g: 0, b: 0, a: 0 } });
  for (const size of [512, 256, 64]) {
    await page.send("Emulation.setDeviceMetricsOverride", { width: size, height: size, deviceScaleFactor: 1, mobile: false });
    await page.js(`document.documentElement.style.background = "transparent"; document.body.style.cssText = "margin:0;background:transparent"; document.body.innerHTML = ${JSON.stringify(svg.replace("<svg ", `<svg width="${size}" height="${size}" `))}; true`);
    await new Promise((r) => setTimeout(r, 150));
    const r = await page.send("Page.captureScreenshot", { format: "png", clip: { x: 0, y: 0, width: size, height: size, scale: 1 } });
    writeFileSync(join(HERE, `icon-${size}.png`), Buffer.from(r.result.data, "base64"));
    console.log(`icon-${size}.png`);
  }
} finally {
  await page.close();
}
