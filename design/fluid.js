// A slow liquid behind opening screens, in the palette's own colours: silk for
// Modern, phosphor for CRT, contour ink for Analog. It draws at 30 frames a
// second, stops when out of sight, and is a still picture with reduced motion.
import { onTheme } from "./theme.js";
import { calm } from "./liquid.js";

const VERTEX = `#version 300 es
in vec2 p; void main() { gl_Position = vec4(p, 0., 1.); }`;
const FRAGMENT = `#version 300 es
precision highp float;
uniform vec2 size, mouse; uniform float time, mode, light, scale;
uniform vec3 ground, c1, c2, c3, c4;
out vec4 color;
float field(vec2 q, float t, out vec2 w) {
  for (int i = 1; i < 6; i++) { float k = float(i); q += .62 / k * cos(k * 1.27 * q.yx + vec2(t * 1.1 + k * .9, 1.7 * k - t * .9)); }
  w = q; return .5 + .5 * sin(q.x * 1.35 + q.y * 1.1);
}
void main() {
  vec2 u = (gl_FragCoord.xy * 2. - size) / min(size.x, size.y); float t = time * .13;
  // The pointer presses a dent that the liquid flows around.
  vec2 d = u - mouse; u += d * .38 * exp(-dot(d, d) * 2.6);
  vec2 w; float h = field(u * .82, t, w), g = .5 + .5 * cos(w.y * 1.5 - w.x * .6 + t * 1.4);
  vec3 ink = mix(mix(c1, c2, h), mix(c3, c4, g), smoothstep(.25, .85, g * .7 + h * .3));
  float edge = 1. - smoothstep(.55, 2.3, length((gl_FragCoord.xy * 2. - size) / size * vec2(1., 1.2)));
  if (mode < .5) {
    // Silk: folds catch the light along their slope.
    vec2 n = vec2(dFdx(h), dFdy(h)) * size.y * .16; float shine = pow(max(0., 1. - abs(dot(n, normalize(vec2(.6, .8))) - .42) * 2.4), 6.);
    float body = smoothstep(.12, .95, h) * .55 + .12;
    color = vec4(mix(ground, ink, body * edge * mix(.66, .42, light)) + shine * edge * mix(.13, .24, light) * mix(vec3(1), ink, .4), 1.);
  } else if (mode < 1.5) {
    // Phosphor: the same liquid through a shadow mask.
    float row = mod(gl_FragCoord.y / scale, 4.), dots = mod(gl_FragCoord.x / scale, 3.);
    float glow = pow(h * .75 + g * .25, 2.2);
    float mask = (row < 2.6 ? 1. : .18) * (dots < 2.2 ? 1. : .55);
    color = vec4(mix(ground, mix(c1, c2, smoothstep(.62, 1., h * g * 1.6)), glow * mask * edge * .5), 1.);
  } else {
    // Contours: ink lines of equal height on instrument paper.
    float v = h * 8. + g * 3., f = fwidth(v), line = 1. - smoothstep(f * .7, f * 1.9, abs(fract(v) - .5)), bold = step(3.5, mod(floor(v), 4.));
    color = vec4(mix(mix(ground, ink, h * .13 * edge), mix(c1, c2, h), line * edge * mix(.22, .5, bold)), 1.);
  }
}`;

const rgb = (h) => [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255);

export function fluid(canvas) {
  const gl = canvas.getContext("webgl2", { alpha: false, antialias: false, powerPreference: "low-power" });
  if (!gl) return;
  const program = gl.createProgram();
  for (const [kind, text] of [[gl.VERTEX_SHADER, VERTEX], [gl.FRAGMENT_SHADER, FRAGMENT]]) { const s = gl.createShader(kind); gl.shaderSource(s, text); gl.compileShader(s); gl.attachShader(program, s); }
  gl.linkProgram(program);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) { console.warn("fluid:", gl.getProgramInfoLog(program)); return; }
  gl.useProgram(program);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  gl.enableVertexAttribArray(0); gl.vertexAttribPointer(gl.getAttribLocation(program, "p"), 2, gl.FLOAT, false, 0, 0);
  const at = Object.fromEntries(["size", "mouse", "time", "mode", "light", "scale", "ground", "c1", "c2", "c3", "c4"].map((n) => [n, gl.getUniformLocation(program, n)]));
  let seen = true, last = 0, clock = 20, frame = 0, colours = "";
  const mouse = [3, 3], want = [3, 3];

  function draw() {
    // Soft shapes don't need every pixel.
    const scale = Math.min(1, 1100 / Math.max(1, canvas.clientWidth)), w = Math.round(canvas.clientWidth * scale), h = Math.round(canvas.clientHeight * scale);
    if (!w || !h || !colours) return;
    if (canvas.width !== w || canvas.height !== h) { canvas.width = w; canvas.height = h; }
    gl.viewport(0, 0, w, h);
    for (const i of [0, 1]) mouse[i] += (want[i] - mouse[i]) * 0.09;
    gl.uniform2f(at.size, w, h); gl.uniform2f(at.mouse, ...mouse); gl.uniform1f(at.time, clock); gl.uniform1f(at.scale, Math.max(0.5, scale));
    gl.drawArrays(gl.TRIANGLES, 0, 3);
    canvas.dataset.drawn = colours;
  }
  function tick(now) {
    frame = 0;
    if (!seen || document.hidden || !canvas.isConnected) return;
    if (now - last >= 32) { clock += Math.min(0.1, (now - last) / 1000); last = now; draw(); }
    if (!calm()) frame = requestAnimationFrame(tick);
  }
  const wake = () => { if (!frame) frame = requestAnimationFrame(tick); };
  onTheme((id) => {
    colours = id;
    const c = getComputedStyle(document.documentElement), v = (n) => rgb(c.getPropertyValue(`--${n}`).trim());
    for (const [n, k] of [["ground", "bg"], ["c1", "accent"], ["c2", "second"], ["c3", "kw"], ["c4", "call"]]) gl.uniform3f(at[n], ...v(k));
    gl.uniform1f(at.mode, { modern: 0, crt: 1, analog: 2 }[document.documentElement.dataset.theme] ?? 0);
    gl.uniform1f(at.light, c.colorScheme === "light" ? 1 : 0);
    draw(); wake();
  });
  addEventListener("pointermove", (e) => { const r = canvas.getBoundingClientRect(), m = Math.min(r.width, r.height); want[0] = ((e.clientX - r.left) * 2 - r.width) / m; want[1] = (r.height - (e.clientY - r.top) * 2) / m; }, { passive: true });
  new IntersectionObserver(([e]) => { seen = e.isIntersecting; wake(); }).observe(canvas);
  new ResizeObserver(() => { draw(); wake(); }).observe(canvas);
  document.addEventListener("visibilitychange", wake);
}
