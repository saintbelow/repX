// Draws repX's Pixel icon set: every icon in design/icons.json, redrawn on a
// 16-pixel grid with square pixels, by rasterizing its strokes and tinted shape
// in headless Chrome and keeping the pixels they mostly cover.
//
//     node tools/pixel_icons.mjs          writes design/icons-pixel.json
//     node tools/pixel_icons.mjs --sheet  also writes a contact sheet PNG
//
// Run it after changing icons.json; tools/design.py --check fails while an icon
// has no pixel version.
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { browser } from "./gui_check.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const icons = JSON.parse(readFileSync(join(ROOT, "design", "icons.json"), "utf8"));
delete icons.about;

const page = await browser("about:blank", { width: 400, height: 300 });
const grid = await page.js(`(() => {
  const icons = ${JSON.stringify(icons)}, N = 16, out = {};
  const c = document.createElement("canvas"); c.width = c.height = N;
  const g = c.getContext("2d", { willReadFrequently: true });
  // The share of a pixel a shape must cover for the pixel to be drawn.
  const cover = (draw, least) => {
    g.setTransform(1, 0, 0, 1, 0, 0); g.clearRect(0, 0, N, N);
    g.setTransform(N / 24, 0, 0, N / 24, 0, 0);
    draw();
    const a = g.getImageData(0, 0, N, N).data, on = [];
    for (let i = 0; i < N * N; i++) on.push(a[i * 4 + 3] >= least * 255);
    return on;
  };
  // Pixels in runs along each row, as one path.
  const runs = (on) => {
    let d = "";
    for (let y = 0; y < N; y++) for (let x = 0; x < N; x++) {
      if (!on[y * N + x] || (x && on[y * N + x - 1])) continue;
      let n = 1; while (x + n < N && on[y * N + x + n]) n++;
      d += "M" + x + " " + y + "h" + n + "v1h-" + n + "z";
    }
    return d;
  };
  for (const [name, [line, fill]] of Object.entries(icons)) {
    const strokes = cover(() => { g.lineWidth = 1.9; g.lineCap = "square"; g.lineJoin = "miter"; g.strokeStyle = "#000"; g.stroke(new Path2D(line)); }, 0.42);
    const shape = fill ? cover(() => { g.fillStyle = "#000"; g.fill(new Path2D(fill)); }, 0.5) : [];
    out[name] = [runs(strokes), runs(shape.map((v, i) => v && !strokes[i]))];
  }
  return out;
})()`);

writeFileSync(join(ROOT, "design", "icons-pixel.json"), JSON.stringify({ about: "The Pixel icon set: design/icons.json on a 16-pixel grid, drawn by tools/pixel_icons.mjs. Do not edit.", ...grid }, null, 0).replace(/\],"/g, '],\n"') + "\n");
console.log(`${Object.keys(grid).length} pixel icons`);

if (process.argv.includes("--sheet")) {
  const names = Object.keys(grid), cols = 12;
  await page.js(`(() => {
    const g = ${JSON.stringify(grid)}, names = ${JSON.stringify(names)}, S = 3, cell = 16 * S + 26, cols = ${cols};
    document.body.style.margin = 0; document.body.style.background = "#11151a";
    const c = document.createElement("canvas"); c.width = cols * cell; c.height = Math.ceil(names.length / cols) * cell;
    document.body.append(c);
    const x = c.getContext("2d");
    names.forEach((n, i) => {
      x.setTransform(S, 0, 0, S, (i % cols) * cell + 13, Math.floor(i / cols) * cell + 8);
      x.fillStyle = "rgba(125,157,255,.45)"; x.fill(new Path2D(g[n][1]));
      x.fillStyle = "#e6eaf0"; x.fill(new Path2D(g[n][0]));
    });
  })()`);
  await page.send("Emulation.setDeviceMetricsOverride", { width: cols * 74, height: Math.ceil(names.length / cols) * 74, deviceScaleFactor: 1, mobile: false });
  const out = process.argv[process.argv.indexOf("--sheet") + 1] || "pixel-icons.png";
  await page.shot(out);
  console.log(`sheet: ${out}`);
}
await page.close();
