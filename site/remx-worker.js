// remX in a Web Worker: the in-page model engine (repx-wasm's RemxEngine).
//
// Generation runs here so the page never freezes. The worker yields between
// steps (one prompt chunk or one token each), so "stop" lands immediately.
// The model file is read from the user's disk and never leaves the tab.

import init, { RemxEngine } from "./pkg/repx_wasm.js";

const ready = init();
let engine = null;
let cancelled = false;

const tick = () => new Promise((r) => setTimeout(r, 0));

self.onmessage = async (e) => {
  const m = e.data;
  try {
    await ready;
    if (m.type === "load") {
      if (engine) engine.free();
      engine = null;
      const bytes = new Uint8Array(await m.file.arrayBuffer());
      engine = new RemxEngine(bytes, m.ctx || 2048);
      self.postMessage({ type: "loaded", describe: engine.describe(), info: JSON.parse(engine.infoJson()), name: m.file.name });
    } else if (m.type === "chat") {
      if (!engine) throw new Error("no model loaded");
      cancelled = false;
      engine.start(JSON.stringify(m.messages), m.max || 512, m.temp ?? 0.7, (Math.random() * 2 ** 31) | 0);
      for (;;) {
        if (cancelled) engine.cancel();
        const ev = JSON.parse(engine.step());
        self.postMessage({ type: "event", id: m.id, ev });
        if (ev.done !== undefined) break;
        await tick(); // let a "cancel" message in
      }
    } else if (m.type === "cancel") {
      cancelled = true;
    } else if (m.type === "reset") {
      if (engine) engine.reset();
    }
  } catch (err) {
    self.postMessage({ type: "error", id: m.id, message: String((err && err.message) || err) });
  }
};
