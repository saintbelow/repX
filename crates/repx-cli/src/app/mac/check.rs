//! `repx app --check` on a Mac: proves, behind everything else on screen, that
//! the window works and that nothing in it gives away a browser. Each step
//! waits for the page to answer; the first that fails ends the check with
//! what was wrong. `app.rs` gives up on a check that stops half way.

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
    title: document.title,
  };
  field.remove(); label.remove();
  window.webkit.messageHandlers.repx.postMessage(JSON.stringify(said));
})()"#;

/// The page said something, which the window has dealt with already.
pub unsafe fn heard(me: Id, win: &Rc<Win>, what: &str, j: &Json) {
    let yes = |k: &str| matches!(j.get(k), Some(Json::Bool(true)));
    match (STEP.get(), what) {
        (Step::Start, "ready") => {
            let n = j.get("commands").and_then(Json::as_u64).unwrap_or(0);
            println!("window ok: the workspace started in it, with {n} commands");
            menus_offer_nothing(win);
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
