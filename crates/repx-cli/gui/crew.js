// Chat and agents. repX's model decides what to do; this shows it happening.
import { attachPopup, calm, enter, icon, move, stagger, toast } from "./liquid.js";

const $ = (id) => document.getElementById(id);
/** What an answer cost, in words, as the terminal and CLI say it. */
const price = (d) => { const c = d * 100; return c < 1 ? "under 1¢" : c < 99.5 ? `about ${Math.round(c)}¢` : `about $${d.toFixed(2)}`; };
const VERB = { overview: "read", start: "guide", identify: "identify", findings: "shield", names: "rename", urls: "string", risky: "warn", imports: "import", sections: "sections", count: "info", find: "search", read: "read", code: "function", callers: "xref", callees: "calls", path: "map", text: "string", similar: "similar", rank: "filter", at: "bytes", emulate: "emulate", know: "guide", look: "guide", library: "guide", dig: "guide", sum: "info", look_for: "search", list_functions: "filter", read_function: "function", find_text: "string", run_function: "emulate", suggest_name: "rename", look_up: "guide", start_agents: "agents", name: "rename", open: "right", view: "right", spawn: "agents", agents: "agents", stop: "stop", wait: "clock" };
const ROLES = [["lead", "Lead", "agents", "the whole program"], ["network", "Network", "network", "where it connects"], ["crypto", "Crypto", "crypto", "encryption and hashing"], ["files", "Files", "file", "what it reads and writes"], ["naming", "Naming", "rename", "names for functions"], ["strings", "Text", "string", "telling text"], ["packing", "Build", "package", "packer and compiler"], ["threats", "Threats", "shield", "signs of malware"], ["bugs", "Bugs", "warn", "unsafe calls"], ["explain", "Explain", "function", "one function in depth"], ["trace", "Trace", "map", "a path between two"], ["emulate", "Emulate", "emulate", "run one function"], ["research", "Research", "guide", "a subject, in the library"]];
const NEEDS = { explain: "Which function?", trace: "From where to where?", emulate: "Which function, with what numbers?", research: "Learn about what?" };

export class Crew {
  /** `ui`: ask, el, clean, jump, go, setView, changed, server. */
  constructor(ui) {
    Object.assign(this, { ui, cards: new Map(), open: new Set(), running: false, told: new Set(), waiting: false });
    $("question").addEventListener("submit", (e) => { e.preventDefault(); const i = $("q"), t = i.value.trim(); if (this.waiting) this.halt = true; else if (t) { i.value = ""; this.say(t); } });
    $("crew-lead").addEventListener("click", () => this.start("lead"));
    $("crew-stop").addEventListener("click", () => this.act("stop"));
    $("learn").addEventListener("submit", (e) => { e.preventDefault(); const t = $("learn-what").value.trim(); if (t) { $("learn-what").value = ""; this.start("research", `learn about ${t}`); } });
    $("forget-all").addEventListener("click", async () => { await this.ui.ask({ do: "knowledge", act: "forget" }); this.known(); });
    $("add-doc").addEventListener("click", () => $("doc").click());
    $("doc").addEventListener("change", () => { this.documents([...$("doc").files]); $("doc").value = ""; });
    $("knowledge").addEventListener("toggle", () => { if ($("knowledge").open) this.known(); });
    this.form();
  }

  learning() { this.ui.pane("agents"); $("knowledge").open = true; $("learn-what").focus(); }

  /** Set the chat's "who answers" line and the button that manages Claude.
   *  `c` is the Claude state the server sent, or absent on the static site. */
  ai(c) {
    const b = $("ai-set"), mind = $("mind");
    if (!this.ui.server || !c) { b.hidden = true; return; }
    b.hidden = false;
    b.textContent = c.on ? `${c.name} ⌄` : "Use Claude ⌄";
    b.title = c.on ? "Claude is answering, online" : "Answer with Claude, over the internet";
    if (c.on) mind.textContent = `Answered by ${c.name}, online. What you ask, and what repX looks up to answer it, go to Anthropic. It can be wrong; its steps are kept beside each answer.`;
    if (!this.aiPop) this.aiPop = attachPopup(b, this.aiForm());
    b.addEventListener("click", () => this.fillAi(c), { once: false });
  }

  /** The panel for switching Claude on, signing in, and switching it off. */
  aiForm() {
    const { el } = this.ui;
    this.aiBody = el("div", "ai-body");
    return el("form", "ai-set", el("h3", "", "Claude, over the internet"), this.aiBody);
  }

  /** Fill that panel from how things stand right now. */
  async fillAi(c) {
    const { el } = this.ui, body = this.aiBody;
    if (!body) return;
    c = (await this.ui.claude({ act: "look" })) || c;
    const say = (t, cls = "dim") => el("p", cls, t);
    const act = async (a, extra = {}) => {
      const r = await this.ui.claude({ act: a, ...extra });
      if (r?.error) toast(r.error, { icon: "warn", kind: "bad" });
      else { toast(a === "off" ? "Claude is off" : a === "forget" ? "Key removed" : "Claude is on", { icon: "check", kind: "good" }); this.reset(); }
      if (r) this.fillAi(r);
    };
    const kids = [];
    kids.push(say(c.on
      ? `On. ${c.name} answers, with ${c.way || "your sign-in"}.`
      : c.way ? `Off. You're signed in with ${c.way}.` : "Off. Nothing you ask leaves this computer."));
    kids.push(say("Your questions, and the code, names and text repX looks up to answer them, are sent to Anthropic. Your account pays — usually a few cents a question, more for an agent.", "note"));
    if (c.on) {
      const off = el("button", "rx-key", icon("stop"), "Turn off");
      off.type = "button"; off.addEventListener("click", () => act("off"));
      kids.push(off);
    } else {
      const on = el("button", "rx-key primary", icon("go"), "Turn on");
      on.type = "button"; on.disabled = !c.way && !c.saved;
      on.addEventListener("click", () => act("on"));
      kids.push(on);
      if (!c.way) kids.push(say("To sign in, run  ant auth login  in a terminal (Anthropic's own tool), or paste a key below.", "note"));
    }
    const key = el("input", "rx-field"); key.type = "password"; key.placeholder = "Paste an API key"; key.setAttribute("aria-label", "Anthropic API key");
    const save = el("button", "rx-key", icon("save"), c.saved ? "Replace key" : "Save key");
    save.type = "button"; save.addEventListener("click", () => { const k = key.value.trim(); if (k) { key.value = ""; act("key", { key: k }); } });
    kids.push(el("div", "actions", key, save));
    if (c.saved) { const f = el("button", "rx-key", icon("close"), "Forget key"); f.type = "button"; f.addEventListener("click", () => act("forget")); kids.push(f); }
    body.replaceChildren(...kids);
  }

  /** Show what was learned from the web, newest first. */
  async known() {
    const { el, clean } = this.ui, rows = (await this.ui.ask({ do: "knowledge", act: "list" }, true)).rows;
    $("known").textContent = rows.length ? `${rows.length} read` : "";
    $("forget-all").hidden = !rows.length;
    $("learned").replaceChildren(...rows.slice(0, 300).map((r) => {
      const a = this.link(r), x = el("button", "", icon("close"));
      a.title = clean(r.summary); x.title = `Forget ${clean(r.name)}`;
      x.addEventListener("click", async () => { await this.ui.ask({ do: "knowledge", act: "forget", name: r.name }); this.known(); });
      return el("li", "", a, x);
    }));
    if (!rows.length) $("learned").append(el("li", "dim", "Add notes, manuals or source code, and repX will answer from them. They stay on this computer."));
  }

  /** Read text files into its knowledge. */
  async documents(files) {
    let n = 0;
    for (const f of files) { if (f.size > 8e6) { toast(`${f.name} is too large`, { icon: "warn", kind: "bad" }); continue; } n += (await this.ui.ask({ do: "knowledge", act: "add", name: f.name, text: await f.text() })).sections; }
    if (n) toast(`Read ${n} section${n === 1 ? "" : "s"}`, { icon: "guide", kind: "good" });
    this.known();
  }

  link(e) { const a = this.ui.el("a", "", this.ui.clean(e.name)); if (/^https:\/\/((?:simple|en)\.wikipedia\.org|reverseengineering\.stackexchange\.com|security\.stackexchange\.com)\//.test(e.url)) a.href = e.url; a.target = "_blank"; a.rel = "noopener noreferrer"; return a; }

  async reset() {
    this.cards.clear(); this.told.clear();
    $("crew").replaceChildren(); $("talk").replaceChildren(); $("proposals").hidden = true;
    this.badge(0);
    const { el } = this.ui, about = () => this.ui.model().then((m) => {
      $("mind").textContent = m.model ? `Answered by ${m.model}. It can be wrong; its steps are kept beside each answer.` : "Answered by repX's small built-in model.";
      this.ai(m.claude);
      $("learn-row").hidden = !m.model;
      if (m.lessons) $("lessons").textContent = m.learning != null ? `learning, ${m.learning}%` : `${m.lessons[0]} new of ${m.lessons[1]}`;
      return m;
    }).catch(() => ({}));
    clearInterval(this.watch);
    await about();
    this.warm();
    this.watch = setInterval(about, 5000);
    $("hints").replaceChildren(...["What does this do?", "Is it packed?", "What is ASLR?", "Analyse everything"].map((t) => { const b = el("button", "rx-key", t); b.type = "button"; b.addEventListener("click", () => this.say(t)); return b; }));
  }

  // ---- chat ----

  sentence(parts) {
    const { el, jump, clean } = this.ui;
    return parts.map((p) => {
      if (p.a) return jump(p.a, p.t);
      if (p.agent !== undefined) { const b = el("button", "go", clean(p.t)); b.addEventListener("click", () => { this.ui.pane("agents"); this.reveal(p.agent); }); return b; }
      return document.createTextNode(clean(p.t));
    });
  }

  message(...kids) { const m = this.ui.el("div", "reply", ...kids); $("talk").append(m); enter(m, { y: 16 }); $("talk").scrollTop = $("talk").scrollHeight; return m; }

  /** Say something to repX and show what it does and answers. */
  async say(text) {
    const { el } = this.ui, talk = $("talk");
    this.ui.pane("chat");
    const mine = el("div", "said", text), wait = el("div", "did", el("i", "think"));
    talk.append(mine, wait);
    move(mine, [{ transform: "translate(30px, 26px) scale(.6)", opacity: 0, transformOrigin: "100% 100%" }, { transform: "none", opacity: 1, transformOrigin: "100% 100%" }]);
    talk.scrollTop = talk.scrollHeight;
    this.busy(true);
    let live = null, agents = false, r;
    try {
      r = await this.ui.ask({ do: "chat", text, ...this.ui.screen() }, true);
      // The larger model takes seconds, so its answer grows on the page.
      while (r.more !== undefined) {
        live ||= this.message(el("div", "did"), el("pre", "proof"), el("div", "words"));
        wait.remove();
        this.grow(live, r);
        if (r.open) this.ui.go(r.open);
        agents ||= r.agents;
        if (!r.more) break;
        r = await this.ui.ask({ do: "chat", act: this.halt ? "stop" : "more" }, true);
      }
    } catch (e) { wait.remove(); this.message(e.message); return; } finally { this.busy(false); live?.querySelector(".think")?.remove(); }
    wait.remove();
    if (!live) agents = this.answered(r); else if (r.lesson !== undefined) this.rating(live, r.lesson);
    if (agents || (r.steps || []).some((s) => ["spawn", "stop", "name", "suggest_name"].includes(s.verb))) { await this.refresh(); this.work(); }
  }

  /** Have the larger model read its instructions before anyone asks. */
  async warm() {
    const turn = (this.warming = {});
    try {
      while (this.warming === turn && !(await this.ui.model()).model) await new Promise((r) => setTimeout(r, 1500));
      while (this.warming === turn && !this.waiting && (await this.ui.ask({ do: "chat", act: "warm" }, true)).more);
    } catch { /* no larger model, or the file was closed */ }
  }

  /** Right or wrong: what a person says here is what it learns from. */
  rating(live, lesson) {
    const { el } = this.ui, row = el("div", "rate");
    for (const [act, pic, title] of [["good", "check", "Right. Learn from it"], ["bad", "close", "Wrong. Don't learn it"]]) {
      const b = el("button", "", icon(pic)); b.title = title;
      b.addEventListener("click", async () => { await this.ui.ask({ do: "chat", act, lesson }, true); row.replaceChildren(el("span", "dim", act === "good" ? "It will learn from this" : "It won't learn this")); enter(row.firstChild); });
      row.append(b);
    }
    live.append(row); enter(row);
  }

  /** While an answer is being written, the button stops it. */
  busy(on) {
    this.waiting = on; this.halt = false;
    $("send").replaceChildren(icon(on ? "stop" : "right"));
    $("send").title = on ? "Stop" : "Send";
  }

  chip(s, proof) {
    const { el, clean } = this.ui, b = el(s.lines.length ? "button" : "span", "", icon(VERB[s.verb] || "info"), clean(s.what + (s.result ? `: ${s.result}` : "")));
    if (s.lines.length) { b.title = "Show the evidence"; b.addEventListener("click", () => { const same = !proof.hidden && proof.dataset.of === s.what; proof.hidden = same; proof.dataset.of = s.what; proof.replaceChildren(...this.lines(s.lines)); if (!same) enter(proof, { y: -8 }); }); }
    return b;
  }

  /** Bring a growing answer up to date. */
  grow(live, r) {
    const { el, clean } = this.ui, [did, proof, words] = live.children, talk = $("talk"), low = talk.scrollHeight - talk.scrollTop - talk.clientHeight < 60;
    if (!live.dataset.steps) { proof.hidden = true; live.dataset.steps = 0; did.append(el("span", "musing"), el("i", "think")); }
    for (const s of r.steps.slice(+live.dataset.steps)) { const c = this.chip(s, proof); did.insertBefore(c, did.querySelector(".musing")); enter(c, { x: -12, y: 0 }); }
    live.dataset.steps = r.steps.length;
    // What Claude says it is thinking about, until words arrive.
    const musing = did.querySelector(".musing");
    if (musing) musing.textContent = r.more && !(r.parts || []).length && r.thinking ? clean(r.thinking) : "";
    if (!r.more) { did.querySelector(".think")?.remove(); musing?.remove(); }
    words.replaceChildren(...this.written(r.parts || []));
    // Who answered, and what it cost, once it is done.
    if (!r.more && r.by) words.append(el("div", "by", r.by + (r.cost != null ? ` · ${price(r.cost)}` : "")));
    if (low) talk.scrollTop = talk.scrollHeight;
  }

  /** The larger model's words: paragraphs, lists, bold, code and links to
   *  places. Everything is made as text, never as markup. */
  written(parts) {
    const { el, jump, clean, paint } = this.ui, out = [];
    let block = null, list = null, fence = null;
    const close = () => { if (block?.childNodes.length) (list || out).push?.(block) ?? list.append(block); block = null; };
    const open = () => (block ||= el("p"));
    const inline = (t) => { for (const [i, x] of t.split(/(\*\*[^*]+\*\*|`[^`]+`)/).entries()) if (x) open().append(i % 2 ? el(x[0] === "`" ? "code" : "strong", "", clean(x.replace(/^[*`]+|[*`]+$/g, ""))) : clean(x)); };
    for (const p of parts) {
      if (p.a) { if (fence === null) open().append(jump(p.a, p.t)); else fence += p.t; continue; }
      const lines = p.t.split("\n");
      lines.forEach((line, i) => {
        if (/^\s*```/.test(line)) { if (fence === null) { close(); list = null; fence = ""; } else { out.push(el("pre", "proof code", ...paint(fence.split("\n")))); fence = null; } return; }
        if (fence !== null) { fence += line + (i < lines.length - 1 ? "\n" : ""); return; }
        if (i > 0) { close(); if (!line.trim()) list = null; }
        const item = i > 0 || !block ? line.match(/^\s*(?:[-*•]|\d+[.)])\s+(.*)/) : null, head = i > 0 || !block ? line.match(/^#{1,4}\s+(.*)/) : null;
        if (item) { if (!list) out.push(list = el("ul")); block = el("li"); inline(item[1]); } else if (head) { block = el("p", "", el("strong", "", clean(head[1]))); } else inline(line);
      });
    }
    if (fence) out.push(el("pre", "proof code", ...paint(fence.split("\n"))));
    close();
    return out;
  }

  /** The small model's answer, which comes whole. Returns whether agents were
   *  started. */
  answered(r) {
    const { el, clean } = this.ui, out = [], steps = r.steps || [];
    if (steps.length) { const proof = el("pre", "proof"); proof.hidden = true; out.push(el("div", "did", ...steps.map((s) => this.chip(s, proof))), proof); }
    out.push(el("div", "", ...this.sentence(r.parts || [])));
    const read = (r.entries || []).filter((e) => e.url);
    if (read.length) out.push(el("div", "sources", ...read.map((e) => { const a = this.link(e); a.append(el("span", "", e.site)); a.title = clean(e.summary); return a; })));
    for (const e of (r.entries || []).filter((e) => !e.url).slice(0, 2)) out.push(el("div", "card-entry", el("b", "", icon(e.language ? "source" : "guide"), e.name), ...e.parts.map(([h, t]) => el("p", "", el("strong", "", h + ". "), t))));
    if (r.code?.length) out.push(el("pre", "proof code", ...this.ui.paint(r.code)));
    const last = steps.at(-1);
    if (!r.code?.length && !r.entries?.length && !["library", "dig"].includes(last?.verb) && last?.lines.length && last.lines.length < 40) out.push(el("pre", "proof", ...this.lines(last.lines)));
    this.message(...out);
    if (r.view) this.ui.setView(r.view);
    if (r.open) this.ui.go(r.open);
    return steps.some((s) => s.verb === "spawn");
  }

  /** Evidence, with its addresses made into links. */
  lines(lines) {
    const { jump, clean } = this.ui;
    return lines.flatMap((l) => [...l.split(/(0x[0-9a-f]{3,})/).map((t, i) => (i % 2 ? jump(t, t) : document.createTextNode(clean(t)))), document.createTextNode("\n")]);
  }

  // ---- agents ----

  form() {
    const { el } = this.ui, grid = el("div", "roles"), goal = el("input", "rx-field"), start = el("button", "rx-key primary", icon("go"), "Start"), f = el("form", "new-agent", el("h3", "", "What should it look into?"), grid, goal, start);
    for (const [id, name, pic, what] of ROLES) { const i = el("input"), l = el("label", "rx-rise", i, icon(pic), name); i.type = "radio"; i.name = "role"; i.value = id; i.checked = id === "network"; l.title = what[0].toUpperCase() + what.slice(1); grid.append(l); }
    goal.setAttribute("aria-label", "Goal"); goal.spellcheck = false;
    const role = () => f.querySelector(":checked").value, hint = () => { goal.placeholder = NEEDS[role()] || "Anything to add (optional)"; goal.required = role() in NEEDS; };
    grid.addEventListener("change", hint); hint();
    const pop = attachPopup($("crew-new"), f);
    f.addEventListener("submit", (e) => { e.preventDefault(); const r = role(), g = goal.value.trim(), verb = { explain: "explain", trace: "trace the path from", emulate: "emulate", research: "learn about" }[r]; pop.hidePopover(); goal.value = ""; this.start(r, g && verb && !g.startsWith(verb) ? `${verb} ${g}` : g); });
  }

  async start(role, goal = "", local = false) {
    this.ui.pane("agents");
    // `local` keeps an agent on this computer even when Claude is on, so that
    // opening a file never spends money on its own.
    try { this.show(await this.ui.ask({ do: "crew", act: "new", role, goal, ...(local ? { local: true } : {}) })); } catch { return; }
    this.work();
  }
  async act(act, id) { this.show(await this.ui.ask({ do: "crew", act, ...(id ? { id } : {}) })); if (act === "resume") this.work(); }
  async refresh() { this.show(await this.ui.ask({ do: "crew", act: "list" }, true)); }

  /** Keep agents working, a step at a time, until none has anything to do. */
  async work() {
    if (this.running) return;
    this.running = true;
    try {
      for (;;) {
        const s = await this.ui.ask({ do: "crew", act: "tick" }, true);
        this.show(s);
        if (!s.busy) break;
        await new Promise((r) => setTimeout(r, this.ui.server ? 0 : 40)); // let the page breathe
      }
    } catch { /* the file was closed, or this build has no model */ } finally { this.running = false; }
  }

  badge(n) { const b = $("busy"), was = b.textContent; b.hidden = !n; b.textContent = n; if (n && String(n) !== was) move(b, [{ transform: "scale(.2)" }, { transform: "none" }]); }

  reveal(id) { const c = this.cards.get(id)?.root; if (c) { c.scrollIntoView({ block: "center", behavior: calm() ? "auto" : "smooth" }); move(c, [{ transform: "scale(1.035)" }, { transform: "none" }]); } }

  show(s) {
    const { el, clean } = this.ui, live = new Set(s.agents.map((a) => a.id));
    for (const [id, c] of this.cards) if (!live.has(id)) { c.root.remove(); this.cards.delete(id); }
    // Each agent sits under the one that started it.
    const order = s.agents.filter((a) => !a.parent).reverse().flatMap((a) => [a, ...s.agents.filter((c) => c.parent === a.id)]);
    for (const a of [...order, ...s.agents.filter((a) => !order.includes(a))]) {
      let c = this.cards.get(a.id);
      if (!c) {
        const pic = ROLES.find((r) => r[0] === a.role)[2];
        c = { root: el("article", "agent" + (a.parent ? " child" : "")), hold: el("button"), end: el("button", "", icon("close")), now: el("div", "now"), report: el("p", "report"), list: el("ol"), more: el("summary"), seen: 0 };
        c.hold.addEventListener("click", () => this.act(c.root.dataset.phase === "paused" ? "resume" : "pause", a.id));
        c.end.title = "Stop this agent"; c.end.addEventListener("click", () => this.act("stop", a.id));
        c.root.append(el("header", "", icon(pic), el("b", "", a.name), c.hold, c.end), el("p", "goal", clean(a.goal)), c.now, c.report, el("details", "", c.more, c.list));
        this.cards.set(a.id, c);
        const before = order[order.indexOf(a) + 1] && this.cards.get(order[order.indexOf(a) + 1]?.id)?.root;
        if (a.parent) { const kids = [...$("crew").children].filter((x) => x.dataset.parent === String(a.parent)), at = kids.at(-1) || this.cards.get(a.parent)?.root; at ? at.after(c.root) : $("crew").append(c.root); } else $("crew").insertBefore(c.root, before && before.parentNode === $("crew") ? before : $("crew").firstChild);
        c.root.dataset.parent = a.parent || "";
        enter(c.root, { y: a.parent ? 0 : 24, x: a.parent ? 26 : 0 });
      }
      const active = ["working", "waiting", "paused"].includes(a.phase), last = a.steps.at(-1);
      if (c.root.dataset.phase !== a.phase) { c.root.dataset.phase = a.phase; c.hold.replaceChildren(icon(a.phase === "paused" ? "go" : "pause")); c.hold.title = a.phase === "paused" ? "Carry on" : "Pause"; c.hold.hidden = c.end.hidden = !active; }
      if (a.steps.length !== c.seen || !c.now.childNodes.length) {
        for (const st of a.steps.slice(c.seen)) { const li = el("li", "", el("em", "", clean(st.what)), st.result ? `: ${clean(st.result)}` : ""); c.list.append(li); }
        c.seen = a.steps.length;
        c.more.textContent = `${c.seen} step${c.seen === 1 ? "" : "s"}`;
      }
      const text = a.phase === "waiting" ? "Waiting for the others" : a.phase === "paused" ? "Paused" : last ? last.what : "Thinking";
      if (active && c.said !== text) { c.said = text; c.now.replaceChildren(el("i", "think"), el("span", "", clean(text))); enter(c.now.lastChild, { x: 10, y: 0 }); }
      if (!active && c.now.childNodes.length) c.now.replaceChildren();
      if (a.phase === "done" && !c.report.childNodes.length) {
        c.report.append(...this.sentence(a.report));
        enter(c.report);
        if (!a.parent && !this.told.has(a.id)) {
          this.told.add(a.id);
          this.message(el("div", "did", el("span", "", icon("check"), `${a.name} has finished`)), el("div", "", ...this.sentence(a.report)));
          if ($("pane-agents").hidden) toast(`${a.name} has finished`, { icon: "agents", kind: "good", action: { name: "Read it", act: () => { this.ui.pane("agents"); this.reveal(a.id); } } });
        }
      }
    }
    const busy = s.agents.filter((a) => a.phase === "working" || a.phase === "waiting").length;
    this.badge(busy);
    $("crew-stop").hidden = !busy;
    if (!s.agents.length && !$("crew").children.length) $("crew").append(el("p", "dim", "Agents work on their own and report back. They read and emulate, but never run the program or change it.")); else $("crew").querySelector(":scope > p")?.remove();
    this.proposals(s.proposals);
  }

  proposals(p) {
    const { el, jump, clean } = this.ui, box = $("proposals"), was = box.hidden, key = p.map((x) => x.id).join();
    if (box.dataset.key === key) return;
    box.dataset.key = key;
    box.hidden = !p.length;
    if (!p.length) return;
    const settle = async (act, id) => { await this.act(act, id); if (act === "approve") { toast(id ? "Name applied" : "Names applied", { icon: "rename", kind: "good" }); this.ui.changed(); } };
    const key_ = (pic, title, f) => { const b = el("button", "rx-key", icon(pic)); b.title = title; b.addEventListener("click", f); return b; };
    const all = el("button", "rx-key primary", icon("check"), p.length > 1 ? `Approve all ${p.length}` : "Approve"), none = el("button", "rx-key", icon("close"), "Dismiss");
    all.addEventListener("click", () => settle("approve")); none.addEventListener("click", () => settle("reject"));
    box.replaceChildren(el("h2", "rx-label", icon("rename"), "Suggested names"), el("ul", "", ...p.map((x) => { const li = el("li", "", el("span", "", jump(x.addr, x.old), " → ", el("b", "", clean(x.name))), key_("check", "Approve", () => settle("approve", x.id)), key_("close", "Dismiss", () => settle("reject", x.id))); li.title = `Because it ${x.why}`; return li; })), el("div", "actions", all, none));
    if (was) { enter(box, { y: -12 }); stagger(box.querySelectorAll("li"), 30, { x: 14, y: 0 }); }
  }
}
