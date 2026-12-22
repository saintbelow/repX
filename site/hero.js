// The live panel at the top of the page: the same engine as `repx debug`,
// emulating a real compiled function. Nothing here is recorded.

import { calm, Runner } from "./liquid.js";

const $ = (id) => document.getElementById(id);
const el = (tag, cls, text) => { const e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; };
const SHOWN = ["rdi", "rax", "rdx", "rcx"];

export async function startTrace(Workbench) {
  const r = await fetch("sample/mind_x64.o");
  if (!r.ok) return;
  const w = new Workbench("mind_x64.o", new Uint8Array(await r.arrayBuffer()));
  const ask = (q) => { const a = JSON.parse(w.call(JSON.stringify(q))); if (a.error) throw new Error(a.error); return a; };
  const f = ask({ do: "function", addr: ask({ do: "locate", q: "hash_name" }).addr });
  const word = ask({ do: "list", what: "strings", filter: "hello" }).rows[0];
  const rows = f.blocks.flatMap((b) => b.insns);
  const lines = new Map(rows.map((i) => {
    const e = el("div", "t-row");
    e.append(el("span", "t-a", i.a.slice(2)), el("span", "t-m " + (i.f || "next"), i.m.padEnd(7)), el("span", "t-o", i.o));
    return [i.a, e];
  }));
  const at = [...lines.keys()], run = $("trace-code");
  run.replaceChildren(...lines.values());
  const here = new Runner(run, "pc");

  let s = ask({ do: "debug", act: "emulate", addr: f.addr, args: [word.addr] }), furthest = 0, timer = null;
  // Run once to learn how long it is, then return to the start.
  while (s.status !== "ended") s = ask({ do: "debug", act: "go" });
  const total = s.count, result = s.registers.find((r) => r.name === "rax").value;
  s = ask({ do: "debug", act: "seek", count: 0 });
  const slider = $("trace-time");
  slider.max = total;

  function show() {
    for (const [a, e] of lines) e.classList.toggle("pc", a === s.pc && s.count < total);
    here.to(s.count < total ? 8 + at.indexOf(s.pc) * 22 : null, 22);
    slider.value = s.count;
    $("trace-step").textContent = `${s.count} of ${total}`;
    $("trace-regs").replaceChildren(...SHOWN.map((n) => {
      const r = s.registers.find((r) => r.name === n), e = el("div", r.changed ? "changed" : "");
      e.append(el("span", "t-a", n), el("b", "", r.value), el("span", "str", r.note.startsWith('"') ? r.note : ""));
      return e;
    }));
    $("trace-note").textContent = s.count >= total ? `hash_name("hello") = ${result}` : `hash_name("hello"), emulated in this page`;
  }
  const move = (act, more = {}) => { s = ask({ do: "debug", act, ...more }); furthest = Math.max(furthest, s.count); show(); };
  const stop = () => { clearInterval(timer); timer = null; $("trace-play").lastElementChild.textContent = "Play"; };
  const play = () => { if (s.count >= total) move("seek", { count: 0 }); $("trace-play").lastElementChild.textContent = "Pause"; timer = setInterval(() => (s.count < total ? move("seek", { count: s.count + 1 }) : stop()), 260); };
  slider.addEventListener("input", () => { stop(); move("seek", { count: slider.value }); });
  $("trace-play").addEventListener("click", () => (timer ? stop() : play()));
  $("trace-back").addEventListener("click", () => { stop(); if (s.count) move("seek", { count: s.count - 1 }); });
  $("trace-next").addEventListener("click", () => { stop(); if (s.count < total) move("seek", { count: s.count + 1 }); });
  show();
  for (const id of ["trace-play", "trace-back", "trace-next", "trace-time"]) $(id).disabled = false;
  if (!calm()) play();
  // Don't work for nobody: stop when scrolled away.
  new IntersectionObserver(([e]) => { if (!e.isIntersecting) stop(); }).observe($("trace"));
}
