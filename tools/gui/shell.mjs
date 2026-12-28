// The shell around the windows: menus inside menus, and window headers.
export default ({ scenario, assert, sleep }) => {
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
};
