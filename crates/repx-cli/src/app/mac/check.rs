//! `repx app --check` on a Mac: proves, behind everything else on screen, that
//! the window works and that nothing in it gives away a browser. Each step
//! waits for the page to answer; the first that fails ends the check with
//! what was wrong. `app.rs` gives up on a check that stops half way.

use super::menu;
use super::objc::*;
use super::web;
use super::window::{self, Win};
use repx_core::Json;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
}

/// What the check is waiting for.
#[derive(Clone, Copy, PartialEq)]
enum Step {
    /// The page starts.
    Start,
    /// The page says how it treats right-clicks, keys and text.
    Manners,
    /// A field has the keyboard, and a letter that is a command's key is typed.
    Typing,
    /// It starts again after WebKit's process is ended.
    Return,
    Done,
}

thread_local! {
    static STEP: Cell<Step> = const { Cell::new(Step::Start) };
    static PICTURE: RefCell<Option<String>> = const { RefCell::new(None) };
}

pub fn start(picture: Option<&str>) {
    PICTURE.with(|p| *p.borrow_mut() = picture.map(Into::into));
}

fn fail(m: &str) -> ! {
    eprintln!("error: {m}");
    std::process::exit(1)
}

fn need(ok: bool, what: &str) {
    if !ok {
        fail(what);
    }
}

/// Asks the page how it behaves; it answers with `{do: "checked", …}`.
const MANNERS: &str = r#"(async () => {
  // Neither may happen: if one did, this never gets to answer.
  location.reload();
  location.href = "http://127.0.0.1:9/elsewhere";
  await new Promise((r) => setTimeout(r, 300));
  const right = (on) => { const e = new MouseEvent("contextmenu", { bubbles: true, cancelable: true }); on.dispatchEvent(e); return e.defaultPrevented; };
  const press = (key, more) => { const e = new KeyboardEvent("keydown", { key, metaKey: true, bubbles: true, cancelable: true, ...more }); document.body.dispatchEvent(e); return e.defaultPrevented; };
  // Before the fields below move anything.
  const row = document.getElementById("bar"), box = row.getBoundingClientRect();
  const field = document.createElement("input"), label = document.createElement("button");
  document.body.append(field, label);
  await null; // the page tidies new fields as they come
  const said = {
    do: "checked",
    body: right(document.body), label: right(label), field: !right(field),
    reload: press("r"), print: press("p"),
    select: getComputedStyle(label).webkitUserSelect === "none" && getComputedStyle(field).webkitUserSelect === "text",
    cursor: getComputedStyle(label).cursor !== "pointer",
    spelling: field.getAttribute("spellcheck") === "false",
    left: Math.round(parseFloat(getComputedStyle(row).paddingLeft)),
    middle: Math.round(box.top + box.height / 2),
  };
  field.remove(); label.remove();
  window.webkit.messageHandlers.repx.postMessage(JSON.stringify(said));
})()"#;

/// Puts the caret in a field, and says so.
const FIELD: &str = r#"(() => {
  const f = Object.assign(document.createElement("input"), { id: "check-field", value: "abc" });
  document.body.append(f);
  f.focus();
  f.setSelectionRange(3, 3);
  setTimeout(() => window.webkit.messageHandlers.repx.postMessage('{"do":"focused"}'), 100);
})()"#;

/// What typing in it did.
const TYPED: &str = r#"setTimeout(() => {
  const f = document.getElementById("check-field");
  window.webkit.messageHandlers.repx.postMessage(JSON.stringify({ do: "typed", value: f.value, all: f.selectionStart === 0 && f.selectionEnd === f.value.length, asked: !!document.querySelector("dialog[open]") }));
  f.remove();
}, 200)"#;

/// The page said something, which the window has dealt with already.
pub unsafe fn heard(me: Id, win: &Rc<Win>, what: &str, j: &Json) {
    let yes = |k: &str| matches!(j.get(k), Some(Json::Bool(true)));
    match (STEP.get(), what) {
        (Step::Start, "ready") => {
            let n = j.get("commands").and_then(Json::as_u64).unwrap_or(0);
            println!("window ok: the workspace started in it, with {n} commands");
            menus_offer_nothing(win);
            menu_bar(j.get("lines").and_then(Json::as_u64).unwrap_or(0) as usize);
            view_stays_put(win);
            STEP.set(Step::Manners);
            win.eval(&format!("void {MANNERS}"));
        }
        (Step::Manners, "ready") => fail("the page reloaded itself"),
        (Step::Manners, "checked") => {
            for (k, wrong) in [
                ("body", "right-clicking the page isn't repX's"),
                ("label", "right-clicking a button isn't repX's"),
                ("field", "right-clicking a field offers nothing"),
                ("reload", "Command-R gets past the page"),
                ("print", "Command-P gets past the page"),
                ("select", "labels can be selected as in a web page"),
                ("cursor", "buttons have a web page's hand cursor"),
                ("spelling", "fields check spelling"),
            ] {
                need(yes(k), wrong);
            }
            println!(
                "page ok: no browser's menu, reload, printing, hand cursor or selected labels"
            );
            let at = |k: &str| j.get(k).and_then(Json::as_u64).unwrap_or(0) as f64;
            title_bar(win, at("left"), at("middle"));
            STEP.set(Step::Typing);
            win.eval(FIELD);
        }
        (Step::Typing, "focused") => {
            need(
                win.field.get(),
                "the page didn't say a field has the keyboard",
            );
            // N is Rename. The bar must leave it, and the field take it.
            let n = press(win, "n", 0, 45);
            let bar = send!(app(), "mainMenu" => Id);
            let took = send!(bar, "performKeyEquivalent:", n; Id => i8);
            need(took == 0, "the menu bar takes a letter being typed");
            send!(win.window, "sendEvent:", n; Id => ());
            send!(win.web, "selectAll:", NIL; Id => ());
            win.eval(TYPED);
        }
        (Step::Typing, "typed") => {
            let value = j.get("value").and_then(Json::as_str).unwrap_or("");
            need(
                value == "abcn",
                &format!("typing n in a field gave {value:?}"),
            );
            need(!yes("asked"), "typing n in a field ran Rename");
            need(yes("all"), "Edit ▸ Select All doesn't reach the field");
            println!(
                "keys ok: letters go to the field being typed in, and so does Edit ▸ Select All"
            );
            let pid = send!(win.web, "_webProcessIdentifier" => i32);
            need(pid > 0, "WebKit didn't say which process draws the page");
            STEP.set(Step::Return);
            // WebKit's own process for this page, started by this check.
            need(kill(pid, 9) == 0, "couldn't end the page's process");
        }
        (Step::Return, "ready") => {
            println!("recovery ok: the workspace came back after WebKit's process ended");
            STEP.set(Step::Done);
            // Let the first function load and the page settle for a picture.
            let wait = PICTURE.with(|p| if p.borrow().is_some() { 2.5 } else { 0.0 });
            later(me, "checkEnds:", NIL, wait);
        }
        _ => {}
    }
}

/// Whatever WebKit proposes for a menu, only a field's editing lines are left.
unsafe fn menus_offer_nothing(win: &Win) {
    let offer = |names: &[(&str, &str)]| {
        let menu = new("NSMenu");
        for (title, id) in names {
            let i = send!(menu, "addItemWithTitle:action:keyEquivalent:",
                ns(title); Id, sel("reload:"); Sel, ns(""); Id => Id);
            send!(i, "setIdentifier:", ns(id); Id => ());
        }
        send!(win.web, "willOpenMenu:withEvent:", menu; Id, NIL; Id => ());
        items(send!(menu, "itemArray" => Id))
            .iter()
            .map(|&i| text(send!(i, "title" => Id)))
            .filter(|t| !t.is_empty())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let page = offer(&[
        ("Reload", "WKMenuItemIdentifierReload"),
        ("Inspect Element", "WKMenuItemIdentifierInspectElement"),
    ]);
    need(
        page.is_empty(),
        &format!("right-click offers a browser's {page}"),
    );
    let field = offer(&[
        ("Look Up", "WKMenuItemIdentifierLookUp"),
        ("Paste", "WKMenuItemIdentifierPaste"),
    ]);
    need(
        field == "Cut, Copy, Paste, Select All",
        &format!("right-click in a field offers {field:?}"),
    );
    println!("right-click ok: nothing of a browser's, and four lines in a field");
}

/// A key going down, as if typed.
unsafe fn press(win: &Win, key: &str, mask: usize, code: u16) -> Id {
    let at = Point { x: 0.0, y: 0.0 };
    let number = send!(win.window, "windowNumber" => isize);
    send!(class("NSEvent"),
        "keyEventWithType:location:modifierFlags:timestamp:windowNumber:context:characters:charactersIgnoringModifiers:isARepeat:keyCode:",
        10usize; usize, at; Point, mask; usize, 0.0f64; f64, number; isize, NIL; Id,
        ns(key); Id, ns(key); Id, 0i8; i8, code; u16 => Id)
}

/// The line with this title, anywhere under `menu`.
unsafe fn find(menu: Id, title: &str) -> Option<Id> {
    for i in items(send!(menu, "itemArray" => Id)) {
        if text(send!(i, "title" => Id)) == title {
            return Some(i);
        }
        let sub = send!(i, "submenu" => Id);
        if !sub.is_null() {
            if let Some(i) = find(sub, title) {
                return Some(i);
            }
        }
    }
    None
}

/// The Mac's menu bar holds every line of the page's, and the Mac's own.
unsafe fn menu_bar(lines: usize) {
    let bar = send!(app(), "mainMenu" => Id);
    let tops: Vec<String> = items(send!(bar, "itemArray" => Id))
        .iter()
        .map(|&i| text(send!(i, "title" => Id)))
        .collect();
    let want = "repX File Edit Select Jump Search View Analysis Debug Tools Window Help";
    need(tops.join(" ") == want, &format!("the menus are {tops:?}"));
    let n = menu::count();
    need(
        lines > 400 && n == lines,
        &format!("the menus hold {n} of the page's {lines} lines"),
    );
    for (title, action, key, mask) in [
        ("About repX", "showAbout:", "", 0),
        ("Settings…", "menuPicked:", ",", menu::COMMAND),
        ("Hide repX", "hide:", "h", menu::COMMAND),
        ("Quit repX", "menuQuit:", "q", menu::COMMAND),
        ("Undo", "undo:", "z", menu::COMMAND),
        ("Paste", "paste:", "v", menu::COMMAND),
        ("Rename…", "menuPicked:", "n", 0),
        ("Close Window", "performClose:", "w", menu::COMMAND),
        ("Minimize", "performMiniaturize:", "m", menu::COMMAND),
        ("Bring All to Front", "arrangeInFront:", "", 0),
    ] {
        let Some(i) = find(bar, title) else {
            fail(&format!("no {title} in the menus"));
        };
        let k = text(send!(i, "keyEquivalent" => Id));
        need(
            send!(i, "action" => Sel) == sel(action)
                && k == key
                && (k.is_empty() || send!(i, "keyEquivalentModifierMask" => usize) == mask),
            &format!(
                "{title} in the menus has the key {k:?}, held {:x}",
                send!(i, "keyEquivalentModifierMask" => usize)
            ),
        );
    }
    for (what, title) in [
        ("servicesMenu", "Services"),
        ("windowsMenu", "Window"),
        ("helpMenu", "Help"),
    ] {
        let m = send!(app(), what => Id);
        need(
            text(send!(m, "title" => Id)) == title,
            &format!("the system doesn't know the {title} menu"),
        );
    }
    // No project is open, so this line is off; Settings always works.
    let me = send!(app(), "delegate" => Id);
    let on = |title: &str| {
        find(bar, title).is_some_and(|i| send!(me, "validateMenuItem:", i; Id => i8) != 0)
    };
    need(!on("Close project"), "a line that is off can be picked");
    need(on("Settings…"), "Settings can't be picked");
    println!("menus ok: the Mac's menu bar has the page's {n} lines, with their keys");
}

/// The page's top row is the window's title bar, with the file's name and icon.
unsafe fn title_bar(win: &Win, left: f64, middle: f64) {
    let window = win.window;
    need(
        send!(window, "styleMask" => usize) & 1 << 15 != 0
            && send!(window, "titlebarAppearsTransparent" => i8) != 0,
        "the page doesn't reach the window's top",
    );
    let zoom = send!(window, "standardWindowButton:", 2usize; usize => Id);
    let b = rect(zoom, "frame");
    need(
        left > b.at.x + b.size.w,
        &format!("the page's top row starts at {left}, under the window's buttons"),
    );
    // Its middle, from the window's top.
    let holder = rect(send!(zoom, "superview" => Id), "bounds").size.h;
    let centre = holder - b.at.y - b.size.h / 2.0;
    need(
        (centre - middle).abs() <= 3.0,
        &format!("the window's buttons are {centre} down, and the page's top row {middle}"),
    );
    // A click between the buttons and the right edge is the page's.
    let content = rect(window, "frame").size;
    let at = Point {
        x: content.w / 2.0,
        y: content.h - middle,
    };
    let frame = send!(send!(window, "contentView" => Id), "superview" => Id);
    let hit = send!(frame, "hitTest:", at; Point => Id);
    need(
        hit == win.web || send!(hit, "isDescendantOf:", win.web; Id => i8) != 0,
        "clicks on the page's top row don't reach it",
    );
    let shown = text(send!(window, "title" => Id));
    let file = send!(window, "representedURL" => Id);
    let path = text(send!(file, "path" => Id));
    need(
        path.is_empty() || path.ends_with(&format!("/{shown}")),
        &format!("the window is called {shown:?} for {path:?}"),
    );
    if !path.is_empty() {
        let icon = win.icon.get();
        need(
            !icon.is_null() && send!(icon, "isHidden" => i8) == 0,
            "the file's icon isn't in the title bar",
        );
        need(
            rect(icon, "frame").at.x >= b.at.x + b.size.w,
            "the file's icon is under the window's buttons",
        );
    }
    println!("title bar ok: {shown} beside the window's buttons, {left} points in");
}

/// No swiping back, zooming, previewing links, or dragging things out.
unsafe fn view_stays_put(win: &Win) {
    for (on, wrong) in [
        ("allowsBackForwardNavigationGestures", "swiping goes back"),
        ("allowsMagnification", "pinching zooms the page"),
        ("allowsLinkPreview", "links show previews"),
    ] {
        need(send!(win.web, on => i8) == 0, wrong);
    }
    let out = send!(win.web, "draggingSession:sourceOperationMaskForDraggingContext:",
        NIL; Id, 0isize; isize => usize);
    need(out == 0, "the page can be dragged out to other programs");
}

unsafe extern "C" fn picture_taken(_: Id, image: Id, _: Id) {
    let path = PICTURE.with(|p| p.borrow().clone()).unwrap_or_default();
    if !web::write_png(image, &path) {
        fail("couldn't save a picture of the window");
    }
    println!("saved a picture of the window to {path}");
    super::terminate();
}

extern "C" fn ends(_: Id, _: Sel, _: Id) {
    unsafe {
        match window::front() {
            Some(w) if PICTURE.with(|p| p.borrow().is_some()) => web::picture(w.web, picture_taken),
            _ => super::terminate(),
        }
    }
}

pub const DELEGATE: &[(&str, Imp, &str)] = &[("checkEnds:", ends as Imp, "v@:@")];
