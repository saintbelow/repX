// The shell around the windows: menus inside menus, and window headers.
export default ({ scenario, assert, sleep, openProgram, closeDialogs }) => {
  const rows = (p, at = "") => p.js(`[...document.querySelectorAll('.rx-menu:popover-open ${at} button')].map((b) => b.querySelector('span:not(.ic)').textContent)`);

  scenario("shell.submenus", async (p) => {
    await p.wait("!document.getElementById('desk').hidden");
    // Ticks, a level inside a level, and choosing from the last.
    await p.js(`import("/liquid.js").then((m) => m.menu({ x: 200, y: 200 }, [
      { icon: "eye", name: "Shown", on: true, act() {} },
      { icon: "data", name: "Data", sub: () => [{ icon: "byte", name: "byte", act() {} }, { icon: "word", name: "More", sub: [{ icon: "qword", name: "qword", act() { document.body.dataset.took = "qword"; } }] }] },
      { icon: "copy", name: "Copy", off: () => true, act() {} },
    ], "Test"))`);
    await p.wait("document.querySelector('.rx-menu:popover-open button')");
    assert((await p.js("document.querySelector('.rx-menu:popover-open [role=menuitemcheckbox]').getAttribute('aria-checked')")) === "true", "an item that is on is ticked");
    assert(await p.js("[...document.querySelectorAll('.rx-menu:popover-open button')].at(-1).disabled"), "an item that is off can't be chosen");
    // By keyboard: a letter, then into the levels and out again.
    await p.press("D");
    await p.press("ArrowRight");
    assert((await rows(p, '[data-depth="1"]')).join() === "byte,More", "the items beside: " + (await rows(p, '[data-depth="1"]')));
    await p.press("ArrowDown");
    await p.press("ArrowRight");
    assert((await rows(p, '[data-depth="2"]')).join() === "qword", "a third level");
    await p.press("ArrowLeft");
    assert(await p.js("!document.querySelector('.rx-fly[data-depth=\"2\"]') && document.activeElement.textContent.includes('More')"), "Left goes back a level");
    await p.press("ArrowRight");
    await p.press("Enter");
    await p.wait("document.body.dataset.took === 'qword' && !document.querySelector('.rx-menu:popover-open')");
    // It stays in the window at an edge.
    await p.js(`import("/liquid.js").then((m) => m.menu({ x: innerWidth - 20, y: innerHeight - 20 }, [{ icon: "data", name: "Data", sub: [1, 2, 3, 4].map((n) => ({ icon: "byte", name: "Item " + n, act() {} })) }], "Edge"))`);
    await p.wait("document.querySelector('.rx-menu:popover-open button')");
    await p.press("ArrowRight");
    const r = await p.js("(({ left, right, top, bottom }) => ({ left, right, top, bottom, w: innerWidth, h: innerHeight }))(document.querySelector('.rx-fly').getBoundingClientRect())");
    assert(r.left >= 0 && r.top >= 0 && r.right <= r.w && r.bottom <= r.h, "the items beside stay in the window: " + JSON.stringify(r));
    await p.press("Escape");
    await p.wait("!document.querySelector('.rx-menu:popover-open')");
    await sleep(300);
  });

  // ---- the radial menu ----
  const mouse = async (p, type, x, y, button = "none") => p.send("Input.dispatchMouseEvent", { type, x, y, button, clickCount: type === "mouseMoved" ? 0 : 1, buttons: type === "mousePressed" ? (button === "right" ? 2 : 1) : 0 });
  const ring = (p) => p.js("(() => { const r = document.querySelector('.rx-radial:not(.out)'); return r && { x: parseFloat(r.style.left), y: parseFloat(r.style.top), said: r.querySelector('.words b').textContent, first: r.querySelectorAll('.first .seg').length, second: r.querySelectorAll('.second .seg').length, names: [...r.querySelectorAll('.spot')].map((b) => b.textContent) }; })()");
  /** Right-click an instruction and wait for the ring. */
  const openRing = async (p) => {
    await p.wait("document.querySelectorAll('#program .row[data-w=\"insn\"]').length > 6");
    await sleep(250);
    const at = await p.js("(() => { const v = document.querySelector('#program .p-list, #program').getBoundingClientRect(), all = [...document.querySelectorAll('#program .row[data-w=\"insn\"]')].map((r) => r.getBoundingClientRect()).filter((r) => r.top > v.top + 60 && r.bottom < v.bottom - 20); const r = all[Math.floor(all.length / 2)]; return { x: Math.round(r.left + 330), y: Math.round(r.top + r.height / 2) }; })()");
    await mouse(p, "mouseMoved", at.x, at.y);
    await mouse(p, "mousePressed", at.x, at.y, "right");
    await mouse(p, "mouseReleased", at.x, at.y, "right");
    await p.wait("document.querySelector('.rx-radial:not(.out)')");
    await sleep(320);
    return at;
  };

  scenario("shell.radial", async (p) => {
    await openProgram(p, "main");
    await openRing(p);
    let r = await ring(p);
    assert(r.first === 8 && r.names.length === 8, "eight segments: " + r.names);
    // Every icon's drawing is centred over its word, and the two together are
    // centred on the middle of their segment.
    const off = await p.js(`(() => { const ring = document.querySelector('.rx-radial'), cx = parseFloat(ring.style.left), cy = parseFloat(ring.style.top); return [...ring.querySelectorAll('.spot')].map((b, k) => {
      const s = b.querySelector('svg'), bb = s.getBBox(), m = s.getScreenCTM(), t = (x, y) => [m.a * x + m.c * y + m.e, m.b * x + m.d * y + m.f];
      const [ix, iy] = t(bb.x + bb.width / 2, bb.y + bb.height / 2), w = b.querySelector('span').getBoundingClientRect(), icon = b.querySelector('svg').getBoundingClientRect(), box = b.getBoundingClientRect();
      const a = k * Math.PI / 4, mx = cx + 82.5 * Math.sin(a), my = cy - 82.5 * Math.cos(a);
      return { name: b.textContent, icon: ix - mx, word: (w.left + w.right) / 2 - mx, box: (box.top + box.bottom) / 2 - my };
    }); })()`);
    for (const o of off) assert(Math.abs(o.icon) < 0.75 && Math.abs(o.word) < 0.75 && Math.abs(o.box) < 0.75, "centred in its segment: " + JSON.stringify(o));
    // It is solid: a side is drawn below each face, and the ring has a shadow.
    assert(await p.js("[...document.querySelectorAll('.rx-radial .seg')].every((g) => g.querySelector('.side') && g.querySelector('.face') && g.querySelector('.rim')) && getComputedStyle(document.querySelector('.rx-radial .rings')).filter.includes('drop-shadow')"), "segments have a face, an edge and a side");

    // Resting on a segment opens its second ring; the hub names what is pointed at.
    await mouse(p, "mouseMoved", r.x + 58, r.y - 58);
    await p.wait("document.querySelectorAll('.rx-radial .second .seg').length >= 5");
    r = await ring(p);
    assert(r.said.startsWith("Comment"), "the hub names it: " + r.said);
    assert(r.names.includes("Plate") && r.names.includes("Repeats"), "the kinds of comment: " + r.names);
    const plate = await p.js("(({ left, top, width, height }) => ({ x: left + width / 2, y: top + height / 2 }))([...document.querySelectorAll('.rx-radial .spot')].find((b) => b.textContent === 'Plate').getBoundingClientRect())");
    await mouse(p, "mouseMoved", plate.x, plate.y);
    assert((await ring(p)).said.startsWith("Plate"), "the second ring is pointed at: " + (await ring(p)).said);
    await mouse(p, "mousePressed", plate.x, plate.y, "left");
    await mouse(p, "mouseReleased", plate.x, plate.y, "left");
    await p.wait("document.querySelector('dialog[open]')");
    assert(/plate/i.test(await p.js("document.querySelector('dialog[open]').textContent")), "the plate comment is asked for");
    await closeDialogs(p);
    await p.wait("!document.querySelector('dialog[open]') && !document.querySelector('.rx-radial')");

    // A flick: press, move, let go.
    const at = await openRing(p);
    await p.press("Escape");
    await p.wait("!document.querySelector('.rx-radial')");
    await mouse(p, "mouseMoved", at.x, at.y);
    await mouse(p, "mousePressed", at.x, at.y, "right");
    // The page opens a menu on the press on a Mac and on the release elsewhere.
    if (!(await ring(p))) { await mouse(p, "mouseReleased", at.x, at.y, "right"); await p.wait("document.querySelector('.rx-radial')"); }
    r = await ring(p);
    for (const d of [20, 40, 70]) await mouse(p, "mouseMoved", r.x + d * 0.7, r.y - d * 0.7);
    await mouse(p, "mouseReleased", r.x + 49, r.y - 49, "right");
    await p.wait("document.querySelector('dialog[open]')");
    assert(/comment/i.test(await p.js("document.querySelector('dialog[open]').textContent")), "a flick up and to the right comments");
    await closeDialogs(p);
    await p.wait("!document.querySelector('dialog[open]') && !document.querySelector('.rx-radial')");

    // By keyboard, and Escape one level at a time.
    await openRing(p);
    await p.press("ArrowRight");
    await p.press("ArrowRight");
    assert((await ring(p)).said.startsWith("Comment"), "arrows go round: " + (await ring(p)).said);
    for (const type of ["keyDown", "keyUp"]) await p.send("Input.dispatchKeyEvent", { type, key: " ", code: "Space", windowsVirtualKeyCode: 32 });
    await sleep(80);
    r = await ring(p);
    assert(r.second === 6, "Space opens the second ring: " + r.second);
    await p.press("Escape");
    r = await ring(p);
    assert(r && r.second === 0, "Escape closes the second ring first");
    await p.press("Escape");
    await p.wait("!document.querySelector('.rx-radial')");

    // At the window's corner, all of both rings stays in the window.
    await p.js(`import("/radial.js").then((m) => m.radialMenu({ x: innerWidth - 4, y: innerHeight - 4 }, Array.from({ length: 8 }, (_, k) => ({ icon: "tag", name: "Item " + k, act() {}, sub: [1, 2, 3, 4, 5].map((n) => ({ icon: "data", name: "Sub " + n, act() {} })) })), { title: "Corner" }))`);
    await p.wait("document.querySelector('.rx-radial')");
    r = await ring(p);
    await mouse(p, "mouseMoved", r.x + 80, r.y);
    await p.wait("document.querySelectorAll('.rx-radial .second .seg').length === 5");
    const out = await p.js("[...document.querySelectorAll('.rx-radial .spot')].map((b) => b.getBoundingClientRect()).filter((b) => b.left < 0 || b.top < 0 || b.right > innerWidth || b.bottom > innerHeight).length");
    assert(out === 0, "nothing hangs off the window: " + out);
    await p.press("Escape");
    await p.press("Escape");
    await p.wait("!document.querySelector('.rx-radial')");
  });

  scenario("shell.desk", async (p) => {
    await openProgram(p, "main");
    await p.command("resetLayout");
    await p.wait("document.querySelectorAll('#program .row[data-w=\"insn\"]').length > 6");
    const front = () => p.js("[...document.querySelectorAll('#dockhost .dock-tab[aria-selected=true]')].map((t) => t.dataset.panel)");
    // Trees, listing, pseudo-C and a table are all in view, none over another.
    let f = await front();
    for (const want of ["tree", "symbols", "types", "program", "pseudo", "t-functions"]) assert(f.includes(want), `${want} is in view: ${f}`);
    await p.wait("document.querySelectorAll('#pseudo .row').length > 3");
    await p.wait("document.querySelectorAll('#tb-functions tr, #tb-functions [role=row]').length > 1");
    // What stands above the desk is a title row, a toolbar and the map.
    const top = await p.js("document.getElementById('desk').getBoundingClientRect().top");
    assert(top <= 88, "the desk starts near the top: " + top);
    assert(await p.js("(() => { const f = document.getElementById('foot').getBoundingClientRect(); return f.height <= 24 && Math.abs(f.bottom - innerHeight) < 1 && f.width === innerWidth; })()"), "one status bar along the bottom");
    // Arrangements like other tools', from the Layouts menu.
    const layout = async (name) => p.js(`window.repxLayout(${JSON.stringify(name)})`);
    await layout("Like IDA");
    await p.wait("document.querySelector('.dock-tab[data-panel=script][aria-selected=true]')");
    f = await front();
    assert(f.length === 3 && f.includes("t-functions") && f.includes("program"), "like IDA: " + f);
    await layout("Like x64dbg");
    await p.wait("document.body.dataset.view === 'debug'");
    f = await front();
    for (const want of ["listing", "registers", "memory", "stack"]) assert(f.includes(want), `like x64dbg, ${want}: ${f}`);
    await p.command("resetLayout");
    await p.command("program");
    await layout("Like Ghidra");
    // Choosing a desk brings its own window out from behind the others.
    await p.command("overview");
    await p.command("read");
    await p.command("program");
    assert((await front()).includes("program"), "the listing is in front: " + (await front()));
    // Right-click on the toolbar turns its groups on and off.
    await p.js("document.getElementById('toolbar').dispatchEvent(new MouseEvent('contextmenu', { bubbles: true, cancelable: true, clientX: 200, clientY: 50 }))");
    await p.wait("document.querySelector('.rx-menu:popover-open [role=menuitemcheckbox]')");
    const gone = () => p.js("document.querySelectorAll('#toolbar .group[hidden]').length");
    const was = await gone();
    await p.js("document.querySelector('.rx-menu:popover-open [role=menuitemcheckbox]').click()");
    await sleep(200);
    assert((await gone()) === was + 1, "a group is hidden");
    await p.js("window.repxToolbar('file', true)");
    assert((await gone()) === was, "and shown again");
  });
};
