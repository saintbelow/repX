//! The Mac's own menu bar, made from the page's menus. The page sends its
//! whole tree and which lines are off or ticked; this adds what every Mac
//! program has (About, Services, Hide, Cut and Paste, the window list, the
//! Help menu's search field) and tells the page what was picked.
//!
//! Many of repX's keys are plain letters. The menus show them, but the bar
//! only ever acts on keys held with Command: the page has the rest, and knows
//! when a letter is being typed in a field.

use super::objc::*;
use super::window::{self, Win};
use repx_core::Json;
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

pub const COMMAND: usize = 1 << 20;
const SHIFT: usize = 1 << 17;
const OPTION: usize = 1 << 19;
const CONTROL: usize = 1 << 18;
/// The four held keys, of an event's flags.
const HELD: usize = COMMAND | SHIFT | OPTION | CONTROL;

/// How one of the page's lines is: greyed out, ticked, and what it says.
#[derive(Clone, Default)]
pub struct State {
    pub off: bool,
    pub on: bool,
    pub name: String,
}
pub type States = HashMap<String, State>;

thread_local! {
    /// A menu is open: a new tree waits until it closes.
    static OPEN: Cell<bool> = const { Cell::new(false) };
    static STALE: Cell<bool> = const { Cell::new(false) };
    /// The delegate, which menu items report to.
    static ME: Cell<Id> = const { Cell::new(NIL) };
    static ITEMS: RefCell<usize> = const { RefCell::new(0) };
}

/// Keys as the page writes them, `Ctrl Shift Z`, as a menu item takes them.
/// Command-M, N, Q, H and W belong to the Mac, so repX's commands on those keys
/// show and answer to Control.
pub fn key(keys: &str) -> Option<(String, usize)> {
    let mut mask = 0;
    let mut parts: Vec<&str> = keys.split(' ').collect();
    let last = parts.pop().filter(|k| !k.is_empty())?;
    for p in parts {
        mask |= match p {
            "Ctrl" => COMMAND,
            "Shift" => SHIFT,
            "Alt" => OPTION,
            _ => return None,
        };
    }
    if mask & COMMAND != 0 && matches!(last, "M" | "N" | "Q" | "H" | "W") && mask & SHIFT == 0 {
        mask = mask & !COMMAND | CONTROL;
    }
    let function = last
        .strip_prefix('F')
        .and_then(|n| n.parse::<u32>().ok())
        .filter(|n| (1..=35).contains(n));
    let k = match last {
        "Enter" => '\r',
        "Escape" => '\u{1b}',
        "Tab" => '\t',
        "Space" => ' ',
        "Backspace" => '\u{8}',
        "ArrowUp" => '\u{f700}',
        "ArrowDown" => '\u{f701}',
        "ArrowLeft" => '\u{f702}',
        "ArrowRight" => '\u{f703}',
        "Insert" => '\u{f727}',
        "Delete" => '\u{f728}',
        "Home" => '\u{f729}',
        "End" => '\u{f72b}',
        "PageUp" => '\u{f72c}',
        "PageDown" => '\u{f72d}',
        _ => match function {
            Some(n) => char::from_u32(0xf703 + n)?,
            None => {
                let mut c = last.chars();
                let k = c.next()?;
                if c.next().is_some() {
                    return None;
                }
                k.to_ascii_lowercase()
            }
        },
    };
    Some((k.to_string(), mask))
}

unsafe fn item(menu: Id, title: &str, action: &str, keys: &str, target: Id) -> Id {
    let (k, mask) = key(keys).unwrap_or_default();
    let action = if action.is_empty() {
        std::ptr::null()
    } else {
        sel(action)
    };
    let i = send!(send!(class("NSMenuItem"), "alloc" => Id),
        "initWithTitle:action:keyEquivalent:", ns(title); Id, action; Sel, ns(&k); Id => Id);
    if !k.is_empty() {
        send!(i, "setKeyEquivalentModifierMask:", mask; usize => ());
        // `[` is `[` whatever the keyboard's layout.
        if answers(i, "setAllowsAutomaticKeyEquivalentLocalization:") {
            send!(i, "setAllowsAutomaticKeyEquivalentLocalization:", 0i8; i8 => ());
        }
    }
    if !target.is_null() {
        send!(i, "setTarget:", target; Id => ());
    }
    send!(menu, "addItem:", i; Id => ());
    send!(i, "release" => ());
    i
}

/// One of the Mac's own lines. Command-Q and the like are the Mac's here, so
/// the mask is given.
unsafe fn standard(menu: Id, title: &str, action: &str, k: &str, mask: usize, target: Id) {
    let i = item(menu, title, action, "", target);
    if !k.is_empty() {
        send!(i, "setKeyEquivalent:", ns(k); Id => ());
        send!(i, "setKeyEquivalentModifierMask:", mask; usize => ());
    }
}

unsafe fn line(menu: Id) {
    // One line between things, however many were asked for.
    let n = send!(menu, "numberOfItems" => isize);
    if n > 0 {
        let last = send!(menu, "itemAtIndex:", n - 1; isize => Id);
        if send!(last, "isSeparatorItem" => i8) == 0 {
            let i = send!(class("NSMenuItem"), "separatorItem" => Id);
            send!(menu, "addItem:", i; Id => ());
        }
    }
}

unsafe fn submenu(bar: Id, title: &str) -> Id {
    let holder = item(bar, title, "", "", NIL);
    let m = send!(send!(class("NSMenu"), "alloc" => Id), "initWithTitle:", ns(title); Id => Id);
    send!(holder, "setSubmenu:", m; Id => ());
    send!(m, "release" => ());
    m
}

fn str_of<'a>(j: &'a Json, k: &str) -> &'a str {
    j.get(k).and_then(Json::as_str).unwrap_or("")
}

fn list_of<'a>(j: &'a Json, k: &str) -> &'a [Json] {
    match j.get(k) {
        Some(Json::Array(v)) => v,
        _ => &[],
    }
}

/// Lines the Mac has its own of.
const OWN: &[&str] = &["about", "aboutHelp", "preferences", "quit"];

/// The page's lines, in its order.
unsafe fn add(menu: Id, lines: &[Json], depth: usize) {
    let me = ME.get();
    for l in lines {
        let (name, id) = (str_of(l, "name"), str_of(l, "ref"));
        if name.is_empty() {
            line(menu);
        } else if OWN.contains(&id) {
            continue;
        } else if matches!(l.get("items"), Some(Json::Array(_))) {
            if depth < 8 {
                add(submenu(menu, name), list_of(l, "items"), depth + 1);
            }
        } else {
            match id {
                // These are the text field's while one is being typed in.
                "editUndo" => item(menu, name, "undo:", "Ctrl Z", NIL),
                "editRedo" => item(menu, name, "redo:", "Ctrl Shift Z", NIL),
                _ => {
                    let i = item(menu, name, "menuPicked:", str_of(l, "keys"), me);
                    send!(i, "setRepresentedObject:", ns(id); Id => ());
                    i
                }
            };
            ITEMS.with(|n| *n.borrow_mut() += 1);
            if id == "editRedo" {
                line(menu);
                item(menu, "Cut", "cut:", "Ctrl X", NIL);
                item(menu, "Copy", "copy:", "Ctrl C", NIL);
                item(menu, "Paste", "paste:", "Ctrl V", NIL);
                item(menu, "Select All", "selectAll:", "Ctrl A", NIL);
            }
        }
    }
}

/// How many of the page's lines the menus hold.
pub fn count() -> usize {
    ITEMS.with(|n| *n.borrow())
}

/// Build the bar for the window in front.
pub unsafe fn build() {
    if OPEN.get() {
        STALE.set(true);
        return;
    }
    ITEMS.with(|n| *n.borrow_mut() = 0);
    let me = ME.get();
    let front = window::front();
    let tree = front.as_ref().and_then(|w| w.menus.borrow().clone());
    let empty = Json::Array(vec![]);
    let Json::Array(tops) = tree.as_ref().unwrap_or(&empty) else {
        return;
    };
    let class_ = define(
        "RepxMenuBar",
        "NSMenu",
        &[("performKeyEquivalent:", bar_key as Imp, "c@:@")],
        &[],
    );
    let bar = send!(send!(class_, "alloc" => Id), "init" => Id);
    let of = |name: &str| {
        tops.iter()
            .find(|t| str_of(t, "name") == name)
            .map_or(&[][..], |t| list_of(t, "items"))
    };

    // The first menu is the program's, and takes its name from it.
    let a = submenu(bar, "repX");
    standard(a, "About repX", "showAbout:", "", 0, me);
    line(a);
    let i = item(a, "Settings…", "menuPicked:", "", me);
    send!(i, "setRepresentedObject:", ns("preferences"); Id => ());
    send!(i, "setKeyEquivalent:", ns(","); Id => ());
    add(a, of("repX"), 0);
    line(a);
    let services = submenu(a, "Services");
    send!(app(), "setServicesMenu:", services; Id => ());
    line(a);
    standard(a, "Hide repX", "hide:", "h", COMMAND, NIL);
    let others = "hideOtherApplications:";
    standard(a, "Hide Others", others, "h", COMMAND | OPTION, NIL);
    standard(a, "Show All", "unhideAllApplications:", "", 0, NIL);
    line(a);
    standard(a, "Quit repX", "menuQuit:", "q", COMMAND, me);

    // Before the page has sent its menus, only what the Mac needs.
    let fallback = ["File", "Edit", "Window", "Help"];
    let names: Vec<&str> = if tops.is_empty() {
        fallback.to_vec()
    } else {
        tops.iter().map(|t| str_of(t, "name")).collect()
    };
    for name in names.into_iter().filter(|n| *n != "repX") {
        let m = submenu(bar, name);
        if name == "Window" {
            standard(m, "Minimize", "performMiniaturize:", "m", COMMAND, NIL);
            standard(m, "Zoom", "performZoom:", "", 0, NIL);
            line(m);
        }
        if name == "File" {
            standard(m, "New Window", "newWindow:", "n", COMMAND, me);
        }
        add(m, of(name), 0);
        match name {
            "File" => {
                line(m);
                standard(m, "Close Window", "performClose:", "w", COMMAND, NIL);
            }
            "Window" => {
                line(m);
                standard(m, "Bring All to Front", "arrangeInFront:", "", 0, NIL);
                // AppKit lists the open windows here.
                send!(app(), "setWindowsMenu:", m; Id => ());
            }
            // The system puts its search field at the top of this one.
            "Help" => send!(app(), "setHelpMenu:", m; Id => ()),
            _ => {}
        }
    }
    send!(app(), "setMainMenu:", bar; Id => ());
    send!(bar, "release" => ());
}

/// Keys held with Command are the menus'; all others go on to the window.
extern "C" fn bar_key(me: Id, _: Sel, event: Id) -> i8 {
    unsafe {
        if send!(event, "modifierFlags" => usize) & HELD & COMMAND == 0 {
            return 0;
        }
        send_super!(me, "NSMenu", "performKeyEquivalent:", event; Id => i8)
    }
}

extern "C" fn picked(_: Id, _: Sel, item: Id) {
    unsafe {
        let id = text(send!(item, "representedObject" => Id));
        if let Some(w) = window::front() {
            w.tell("run", &Json::str(id));
        }
    }
}

/// AppKit asks as a menu opens and before a key acts: is this line on?
extern "C" fn validate(_: Id, _: Sel, item: Id) -> i8 {
    unsafe {
        let id = text(send!(item, "representedObject" => Id));
        if id.is_empty() {
            return 1;
        }
        let Some(w) = window::front() else { return 0 };
        let states = w.states.borrow();
        let s = states.get(&id).cloned().unwrap_or_default();
        send!(item, "setState:", s.on as isize; isize => ());
        if !s.name.is_empty() {
            send!(item, "setTitle:", ns(&s.name); Id => ());
        }
        !s.off as i8
    }
}

extern "C" fn opened(_: Id, _: Sel, _: Id) {
    OPEN.set(true);
    if let Some(w) = window::front() {
        w.tell("fresh", &Json::Null);
    }
}

extern "C" fn shut(_: Id, _: Sel, _: Id) {
    OPEN.set(false);
    if STALE.replace(false) {
        unsafe { later(ME.get(), "buildMenus:", NIL, 0.0) };
    }
}

extern "C" fn build_later(_: Id, _: Sel, _: Id) {
    unsafe { build() };
}

/// The page's menus, whole. They change as projects, sections and layouts do.
pub unsafe fn tree(win: &Win, j: &Json) {
    *win.menus.borrow_mut() = j.get("menus").cloned();
    if window::front().is_some_and(|w| w.window == win.window) {
        build();
    }
}

/// What changed of the lines' states. An open menu shows it at once.
pub unsafe fn states(win: &Win, j: &Json) {
    if let Some(Json::Object(all)) = j.get("states") {
        let mut states = win.states.borrow_mut();
        for (id, s) in all {
            let Json::Array(s) = s else { continue };
            let is = |i: usize| matches!(s.get(i), Some(Json::Bool(true)));
            states.insert(
                id.clone(),
                State {
                    off: is(0),
                    on: is(1),
                    name: s.get(2).and_then(Json::as_str).unwrap_or("").into(),
                },
            );
        }
    }
    if !OPEN.get() {
        return;
    }
    let mut menu = send!(app(), "mainMenu" => Id);
    for _ in 0..8 {
        let over = send!(menu, "highlightedItem" => Id);
        if over.is_null() || send!(over, "hasSubmenu" => i8) == 0 {
            break;
        }
        menu = send!(over, "submenu" => Id);
        send!(menu, "update" => ());
    }
}

/// The system's About panel.
extern "C" fn about(_: Id, _: Sel, _: Id) {
    unsafe {
        let info = about_info();
        send!(app(), "orderFrontStandardAboutPanelWithOptions:", info; Id => ());
    }
}

pub unsafe fn about_info() -> Id {
    let d = new("NSMutableDictionary");
    let set = |k: &str, v: Id| send!(d, "setObject:forKey:", v; Id, ns(k); Id => ());
    set("ApplicationName", ns("repX"));
    set("ApplicationVersion", ns(env!("CARGO_PKG_VERSION")));
    set("Version", ns(""));
    set("Copyright", ns("© Rishi Saha"));
    let words =
        "A reverse-engineering workspace.\nMIT + No Capture License (MITNC-1.1)\ngithub.com/saintbelow/repX";
    let s = send!(send!(class("NSMutableAttributedString"), "alloc" => Id),
        "initWithString:", ns(words); Id => Id);
    let style = new("NSMutableParagraphStyle");
    send!(style, "setAlignment:", 1isize; isize => ()); // centred
    let all = (0usize, words.encode_utf16().count());
    let put = |k: &str, v: Id, at: (usize, usize)| send!(s, "addAttribute:value:range:", ns(k); Id, v; Id, Range(at.0, at.1); Range => ());
    put("NSParagraphStyle", style, all);
    let font = send!(class("NSFont"), "systemFontOfSize:", 11.0f64; f64 => Id);
    put("NSFont", font, all);
    let ink = send!(class("NSColor"), "labelColor" => Id);
    put("NSColor", ink, all);
    let at = words
        .rfind('\n')
        .map_or(0, |i| words[..=i].encode_utf16().count());
    let url = send!(class("NSURL"), "URLWithString:",
        ns("https://github.com/saintbelow/repX"); Id => Id);
    put("NSLink", url, (at, all.1 - at));
    set("Credits", s);
    d
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Range(usize, usize);

/// Make the first bar, and hear when menus open and close.
pub unsafe fn start(me: Id) {
    ME.set(me);
    build();
    let center = send!(class("NSNotificationCenter"), "defaultCenter" => Id);
    for (what, name) in [
        ("menuOpened:", "NSMenuDidBeginTrackingNotification"),
        ("menuShut:", "NSMenuDidEndTrackingNotification"),
    ] {
        send!(center, "addObserver:selector:name:object:",
            me; Id, sel(what); Sel, ns(name); Id, NIL; Id => ());
    }
}

pub const DELEGATE: &[(&str, Imp, &str)] = &[
    ("menuPicked:", picked as Imp, "v@:@"),
    ("validateMenuItem:", validate as Imp, "c@:@"),
    ("menuOpened:", opened as Imp, "v@:@"),
    ("menuShut:", shut as Imp, "v@:@"),
    ("buildMenus:", build_later as Imp, "v@:@"),
    ("showAbout:", about as Imp, "v@:@"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_keys_are_the_pages_and_leave_the_macs_alone() {
        let k = |s| key(s).unwrap();
        assert_eq!(k("N"), ("n".into(), 0));
        assert_eq!(k("Ctrl Shift Z"), ("z".into(), COMMAND | SHIFT));
        assert_eq!(k("Alt F1"), ("\u{f704}".into(), OPTION));
        assert_eq!(k("F12"), ("\u{f70f}".into(), 0));
        assert_eq!(k("Ctrl Enter"), ("\r".into(), COMMAND));
        assert_eq!(k(";"), (";".into(), 0));
        // Command-M minimizes and Command-Q quits, whatever repX's keymap says.
        assert_eq!(k("Ctrl M"), ("m".into(), CONTROL));
        assert_eq!(k("Ctrl Q"), ("q".into(), CONTROL));
        assert_eq!(k("Ctrl Alt H"), ("h".into(), CONTROL | OPTION));
        assert_eq!(k("Ctrl Shift W"), ("w".into(), COMMAND | SHIFT));
        assert_eq!(key(""), None);
        assert_eq!(key("Ctrl Nonsense"), None);
    }
}
