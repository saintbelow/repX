import { isLand, latLonToVec3, centerLonFromYaw, projectMorph } from "./projection.js";

const radians = Math.PI / 180;
const clamp = (n, low, high) => Math.max(low, Math.min(high, n));
const point = (lat, lon) => ({ lat, lon, vec: latLonToVec3(lat, lon) });

// Adapted from IEEE-SB-Website/components/enroll/IeeeGlobeModal.jsx.
export function createGlobe(canvas, onSelect) {
  const ctx = canvas.getContext("2d");
  const land = [], grid = [];
  for (let lat = -82; lat <= 82; lat += 1.7) {
    for (let lon = -180; lon < 180; lon += 1.7) {
      if (isLand(lat, lon)) {
        // Fixed grain stays in place while the globe rotates or unrolls.
        const seed = Math.sin(lat * 12.9898 + lon * 78.233) * 43758.5453;
        const grain = seed - Math.floor(seed);
        const p = point(lat + (grain - 0.5) * 0.65, lon + Math.sin(seed) * 0.35);
        land.push({ ...p, grain });
      }
    }
  }
  for (let lon = -180; lon < 180; lon += 30)
    for (let lat = -85; lat <= 85; lat += 3) grid.push(point(lat, lon));
  for (let lat = -60; lat <= 60; lat += 30)
    for (let lon = -180; lon < 180; lon += 3) grid.push(point(lat, lon));

  let yaw = -0.65, pitch = 0.27, zoom = 1, morph = 0, target = 0, frame = 0;
  let markers = [], hits = [], selected = "", drag = null;
  const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)");
  function requestDraw() {
    if (!frame) frame = requestAnimationFrame(draw);
  }
  function draw() {
    frame = 0;
    morph += (target - morph) * (reduceMotion.matches || document.documentElement.dataset.motion === "off" ? 1 : 0.20);
    if (Math.abs(morph - target) < 0.002) morph = target;
    const w = canvas.clientWidth, h = canvas.clientHeight, ratio = Math.min(devicePixelRatio || 1, 2);
    if (!w || !h) return;
    if (canvas.width !== Math.round(w * ratio) || canvas.height !== Math.round(h * ratio)) {
      canvas.width = Math.round(w * ratio);
      canvas.height = Math.round(h * ratio);
    }
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ctx.clearRect(0, 0, w, h);
    const cx = w / 2, cy = h / 2, r = Math.min(w * 0.47, h * 0.47) * zoom;
    const mapW = Math.min(w * 0.95, (h - 60) * 2) * zoom, mapH = mapW / 2;
    const project = p => projectMorph(p.vec, p.lat, p.lon, yaw, pitch, r, cx, cy,
      morph, centerLonFromYaw(yaw), mapW, mapH);

    const css = getComputedStyle(canvas);
    const ink = name => css.getPropertyValue("--" + name).trim();
    const bg = ink("bg"), surface = ink("bg-2"), dim = ink("dim");
    const fg = ink("fg"), bright = ink("bright"), invert = ink("inv-fg");
    if (morph < 1) {
      ctx.globalAlpha = 1 - morph;
      const ocean = ctx.createRadialGradient(cx - r * 0.34, cy - r * 0.38, r * 0.1, cx, cy, r);
      ocean.addColorStop(0, surface); ocean.addColorStop(1, bg);
      ctx.fillStyle = ocean; ctx.strokeStyle = dim; ctx.lineWidth = 1;
      ctx.beginPath(); ctx.arc(cx, cy, r, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
    }
    ctx.fillStyle = dim;
    for (const p of grid) {
      const q = project(p);
      if (!q.front) continue;
      ctx.globalAlpha = q.vis * clamp(0.15 + q.depth * 0.42, 0.1, 0.6);
      ctx.fillRect(q.x, q.y, 1, 1);
    }
    const size = clamp(r / 115, 1.1, 2.4);
    ctx.font = "7px " + css.fontFamily;
    for (const p of land) {
      const q = project(p);
      if (!q.front) continue;
      ctx.fillStyle = p.grain > 0.72 ? fg : dim;
      ctx.globalAlpha = q.vis * clamp(0.27 + q.depth * 0.64, 0.16, 0.94);
      if (p.grain > 0.967 && r > 125) ctx.fillText(p.grain > 0.985 ? "1" : "0", q.x, q.y);
      else ctx.fillRect(q.x, q.y, size, size);
    }
    ctx.globalAlpha = 1;
    hits = [];
    let label;
    for (const m of markers) {
      const pos = project(m);
      if (!pos.front || pos.vis < 0.4) continue;
      const radius = 1.4 + Math.min(3.8, Math.log10(1 + m.count) * 0.56);
      ctx.globalAlpha = pos.vis;
      ctx.strokeStyle = bright; ctx.lineWidth = 1;
      ctx.fillStyle = bg;
      ctx.beginPath(); ctx.arc(pos.x, pos.y, radius, 0, Math.PI * 2); ctx.fill(); ctx.stroke();
      if (radius >= 3.1) {
        ctx.fillStyle = fg;
        ctx.fillRect(pos.x - 0.85, pos.y - 0.85, 1.7, 1.7);
      }
      hits.push({ x: pos.x, y: pos.y, radius, code: m.code, name: m.name, count: m.count });
      if (m.code === selected) label = { ...pos, name: m.name, radius };
    }
    ctx.globalAlpha = 1;
    if (label) {
      const { x, y, radius } = label, arm = radius + 8;
      ctx.strokeStyle = bright; ctx.lineWidth = 1.2;
      ctx.beginPath();
      ctx.moveTo(x - arm, y); ctx.lineTo(x - radius - 1, y);
      ctx.moveTo(x + arm, y); ctx.lineTo(x + radius + 1, y);
      ctx.moveTo(x, y - arm); ctx.lineTo(x, y - radius - 1);
      ctx.moveTo(x, y + arm); ctx.lineTo(x, y + radius + 1); ctx.stroke();
      ctx.font = "bold 12px " + css.fontFamily;
      const width = ctx.measureText(label.name).width;
      const tx = clamp(x + arm + 4, 8, w - width - 10), ty = clamp(y - 10, 15, h - 10);
      ctx.fillStyle = fg; ctx.fillRect(tx - 4, ty - 12, width + 8, 17);
      ctx.fillStyle = invert; ctx.fillText(label.name, tx, ty);
    }
    if (morph !== target) requestDraw();
  }
  function hit(event) {
    const box = canvas.getBoundingClientRect();
    const x = event.clientX - box.left, y = event.clientY - box.top;
    let best, distance = Infinity;
    for (const p of hits) {
      const d = Math.hypot(x - p.x, y - p.y);
      if (d < distance && d < p.radius + 5) { best = p; distance = d; }
    }
    return best;
  }
  canvas.addEventListener("pointerdown", e => {
    if (!e.isPrimary) return;
    drag = { id: e.pointerId, x: e.clientX, y: e.clientY, yaw, pitch, moved: false };
    canvas.setPointerCapture(e.pointerId);
  });
  canvas.addEventListener("pointermove", e => {
    if (!drag || drag.id !== e.pointerId) {
      const p = hit(e); canvas.title = p ? p.name + " · " + p.count.toLocaleString() : "Drag to rotate";
      return;
    }
    const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
    if (Math.hypot(dx, dy) > 4) drag.moved = true;
    if (drag.moved) {
      yaw = drag.yaw - dx * 0.008 / zoom;
      pitch = clamp(drag.pitch + dy * 0.008 / zoom, -1.5, 1.5);
      requestDraw();
    }
  });
  canvas.addEventListener("pointerup", e => {
    if (drag?.id !== e.pointerId) return;
    if (!drag.moved) { const p = hit(e); if (p) onSelect(p.code); }
    drag = null;
  });
  canvas.addEventListener("pointercancel", () => { drag = null; });
  new ResizeObserver(requestDraw).observe(canvas);
  new MutationObserver(requestDraw).observe(document.documentElement, {
    attributes: true, attributeFilter: ["data-theme", "data-motion", "data-glow"],
  });
  matchMedia("(prefers-color-scheme: light)").addEventListener("change", requestDraw);
  return {
    setMarkers(rows) {
      markers = rows.map(m => ({ ...m, ...point(...m.coords) })).sort((a,b) => b.count - a.count);
      requestDraw();
    },
    select(code, locate) {
      selected = code;
      const m = markers.find(p => p.code === code);
      if (locate && m) { yaw = (m.lon - 90) * radians; pitch = m.lat * radians; }
      requestDraw();
    },
    flat(value) { target = Number(value); requestDraw(); },
    zoom(step) { zoom = clamp(zoom * step, 0.65, 2.8); requestDraw(); },
    reset() { yaw = target ? -Math.PI / 2 : -0.65; pitch = 0.27; zoom = 1; requestDraw(); },
  };
}
