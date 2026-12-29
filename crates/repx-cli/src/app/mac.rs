//! repX as a Mac program: AppKit's windows and menus, with the system's
//! WebKit drawing the page inside them, called through the Objective-C
//! runtime's C functions, so repX still needs no crates.
//!
//! One object stands in for every delegate: the application's, each window's,
//! and WebKit's. Each method runs on the main thread, as AppKit calls it.
//! What the page and this program say to each other is set out in `app.rs`.

mod check;
mod objc;
mod web;
mod window;

use super::Server;
use objc::*;
use repx_core::Json;
use std::cell::{Cell, OnceCell};
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};

static CHECK: AtomicBool = AtomicBool::new(false);

/// Whether this is `--check`: nothing may show in front, take the keyboard,
/// ask a question or leave a trace in the analyst's settings.
fn checking() -> bool {
    CHECK.load(Ordering::Relaxed)
}

/// Makes the server for another window.
type Make = Box<dyn Fn() -> Option<Server>>;

thread_local! {
    static MAKE: OnceCell<Make> = const { OnceCell::new() };
    /// The analyst has agreed to quit.
    static QUIT: Cell<bool> = const { Cell::new(false) };
}

unsafe fn terminate() {
    QUIT.set(true);
    send!(app(), "terminate:", NIL; Id => ());
}

/// Quit, asking in the front window first, as the analyst chose. Before a page
/// is up there is nothing to lose.
unsafe fn quit() {
    let windows = window::all();
    match window::front().filter(|w| w.ready.get()) {
        Some(w) => w.tell("quit", &Json::U64(windows.len() as u64)),
        None => terminate(),
    }
}

extern "C" fn yes(_: Id, _: Sel, _: Id) -> i8 {
    1
}

/// Quit from the Dock, or the Mac shutting down: at once, unless something
/// would be lost.
extern "C" fn should_terminate(_: Id, _: Sel, _: Id) -> usize {
    if QUIT.get() || !window::all().iter().any(|w| w.unsaved.get()) {
        return 1; // NSTerminateNow
    }
    unsafe { quit() };
    0 // NSTerminateCancel
}

extern "C" fn will_terminate(_: Id, _: Sel, _: Id) {
    for w in window::all() {
        (w.server.stop)();
    }
}

extern "C" fn window_should_close(_: Id, _: Sel, window: Id) -> i8 {
    window::of_window(window).map_or(1, |w| w.may_close() as i8)
}

extern "C" fn window_will_close(_: Id, _: Sel, note: Id) {
    unsafe { window::closed(send!(note, "object" => Id)) };
}

/// Shows a window whose page never said it was ready to be seen.
extern "C" fn show_window(_: Id, _: Sel, window: Id) {
    if let Some(w) = window::of_window(window) {
        w.show();
    }
}

extern "C" fn menu_quit(_: Id, _: Sel, _: Id) {
    unsafe { quit() };
}

/// A menu item that runs one of the page's commands, named by the item.
extern "C" fn menu_command(_: Id, _: Sel, item: Id) {
    unsafe {
        let id = text(send!(item, "representedObject" => Id));
        if let Some(w) = window::front() {
            w.tell("run", &Json::str(id));
        }
    }
}

unsafe fn full_screen(note: Id, on: bool) {
    if let Some(w) = window::of_window(send!(note, "object" => Id)) {
        w.tell("full", &Json::Bool(on));
    }
}

extern "C" fn entered_full_screen(_: Id, _: Sel, note: Id) {
    unsafe { full_screen(note, true) };
}

extern "C" fn left_full_screen(_: Id, _: Sel, note: Id) {
    unsafe { full_screen(note, false) };
}

/// What the page says: `window.webkit.messageHandlers.repx.postMessage(TEXT)`.
extern "C" fn message(me: Id, _: Sel, _: Id, msg: Id) {
    unsafe {
        let body = send!(msg, "body" => Id);
        let Some(win) = window::of_web(send!(msg, "webView" => Id)) else {
            return;
        };
        if !is_a(body, "NSString") {
            return;
        }
        let Ok(j) = Json::parse(&text(body)) else {
            return;
        };
        let field = |k: &str| j.get(k).and_then(Json::as_str).unwrap_or("");
        let on = |k: &str| matches!(j.get(k), Some(Json::Bool(true)));
        match field("do") {
            "look" => win.look(field("bg"), on("dark")),
            "ready" => win.started(),
            "state" => win.unsaved.set(on("unsaved")),
            "fullscreen" => send!(win.window, "toggleFullScreen:", NIL; Id => ()),
            "save" => save(&win, field("name"), field("data")),
            "link" => {
                web::outside(field("url"));
            }
            "asking" => win.asked.set(None),
            "close" => send!(win.window, "close" => ()),
            "quit" => terminate(),
            _ => {}
        }
        if checking() {
            check::heard(me, &win, field("do"), &j);
        }
    }
}

/// Ask where to save a file the page made, and write it.
unsafe fn save(win: &window::Win, name: &str, data: &str) {
    let Some(bytes) = super::base64(data) else {
        return;
    };
    let panel = send!(class("NSSavePanel"), "savePanel" => Id);
    send!(panel, "setNameFieldStringValue:", ns(name); Id => ());
    if checking() || send!(panel, "runModal" => isize) != 1 {
        return;
    }
    let path = text(send!(send!(panel, "URL" => Id), "path" => Id));
    let said = match std::fs::write(&path, bytes) {
        Ok(()) => format!("Saved {path}"),
        Err(e) => format!("Couldn't save {path}: {e}"),
    };
    win.tell("said", &Json::str(said));
}

// ---- the menus ----

const COMMAND: usize = 1 << 20;
const SHIFT: usize = 1 << 17;
const OPTION: usize = 1 << 19;
const CONTROL: usize = 1 << 18;

unsafe fn item(menu: Id, title: &str, action: &str, key: &str, mask: usize, target: Id) -> Id {
    let i = send!(send!(class("NSMenuItem"), "alloc" => Id),
        "initWithTitle:action:keyEquivalent:", ns(title); Id, sel(action); Sel, ns(key); Id => Id);
    if !key.is_empty() {
        send!(i, "setKeyEquivalentModifierMask:", mask; usize => ());
    }
    if !target.is_null() {
        send!(i, "setTarget:", target; Id => ());
    }
    send!(menu, "addItem:", i; Id => ());
    i
}

/// An item that runs the page's command `id`.
unsafe fn command(menu: Id, title: &str, id: &str, key: &str, mask: usize, me: Id) {
    let i = item(menu, title, "menuCommand:", key, mask, me);
    send!(i, "setRepresentedObject:", ns(id); Id => ());
}

unsafe fn line(menu: Id) {
    send!(menu, "addItem:", send!(class("NSMenuItem"), "separatorItem" => Id); Id => ());
}

unsafe fn submenu(bar: Id, title: &str) -> Id {
    let holder = item(bar, title, "", "", 0, NIL);
    let m = send!(send!(class("NSMenu"), "alloc" => Id), "initWithTitle:", ns(title); Id => Id);
    send!(holder, "setSubmenu:", m; Id => ());
    m
}

unsafe fn menus(app: Id, me: Id) {
    let bar = new("NSMenu");
    let a = submenu(bar, "repX");
    command(a, "About repX", "about", "", 0, me);
    line(a);
    command(a, "Settings…", "preferences", ",", COMMAND, me);
    line(a);
    item(a, "Hide repX", "hide:", "h", COMMAND, NIL);
    item(
        a,
        "Hide Others",
        "hideOtherApplications:",
        "h",
        COMMAND | OPTION,
        NIL,
    );
    item(a, "Show All", "unhideAllApplications:", "", 0, NIL);
    line(a);
    item(a, "Quit repX…", "menuQuit:", "q", COMMAND, me);

    let f = submenu(bar, "File");
    command(f, "Open…", "open", "o", COMMAND, me);
    command(f, "New project…", "newProject", "", 0, me);
    line(f);
    item(f, "Close Window", "performClose:", "w", COMMAND, NIL);

    // Text fields in the page need these to cut, copy and paste.
    let e = submenu(bar, "Edit");
    item(e, "Undo", "undo:", "z", COMMAND, NIL);
    item(e, "Redo", "redo:", "z", COMMAND | SHIFT, NIL);
    line(e);
    item(e, "Cut", "cut:", "x", COMMAND, NIL);
    item(e, "Copy", "copy:", "c", COMMAND, NIL);
    item(e, "Paste", "paste:", "v", COMMAND, NIL);
    item(e, "Select All", "selectAll:", "a", COMMAND, NIL);

    let v = submenu(bar, "View");
    command(v, "Command palette…", "find", "", 0, me);
    line(v);
    item(
        v,
        "Enter Full Screen",
        "toggleFullScreen:",
        "f",
        COMMAND | CONTROL,
        NIL,
    );

    let w = submenu(bar, "Window");
    item(w, "Minimize", "performMiniaturize:", "m", COMMAND, NIL);
    item(w, "Zoom", "performZoom:", "", 0, NIL);
    send!(app, "setWindowsMenu:", w; Id => ());

    let h = submenu(bar, "Help");
    command(h, "Keyboard shortcuts", "shortcuts", "", 0, me);
    command(h, "What repX can do", "catalog", "", 0, me);
    send!(app, "setHelpMenu:", h; Id => ());

    send!(app, "setMainMenu:", bar; Id => ());
}

/// Open a window on `first` and run until repX quits. `check` proves in the
/// background that the window works, for tests, and then quits, after saving
/// a picture of it to `picture` if given.
pub fn run(first: Server, make: Make, icon: &[u8], check: bool, picture: Option<&str>) -> ! {
    CHECK.store(check, Ordering::Relaxed);
    MAKE.with(|m| {
        let _ = m.set(make);
    });
    unsafe {
        let _pool = new("NSAutoreleasePool");
        web::defaults();
        let app = app();
        // A check has no Dock icon, and never takes the keyboard from what the
        // analyst is doing.
        send!(app, "setActivationPolicy:", if check { 1isize } else { 0 }; isize => i8);
        let data = send!(class("NSData"), "dataWithBytes:length:",
            icon.as_ptr() as *const c_void; *const c_void, icon.len(); usize => Id);
        let image = send!(send!(class("NSImage"), "alloc" => Id), "initWithData:", data; Id => Id);
        if !image.is_null() {
            send!(app, "setApplicationIconImage:", image; Id => ());
        }

        let mut methods: Vec<(&str, Imp, &str)> = vec![
            (
                "applicationShouldTerminateAfterLastWindowClosed:",
                yes as Imp,
                "c@:@",
            ),
            (
                "applicationShouldTerminate:",
                should_terminate as Imp,
                "Q@:@",
            ),
            ("applicationWillTerminate:", will_terminate as Imp, "v@:@"),
            ("windowShouldClose:", window_should_close as Imp, "c@:@"),
            ("windowWillClose:", window_will_close as Imp, "v@:@"),
            (
                "windowDidEnterFullScreen:",
                entered_full_screen as Imp,
                "v@:@",
            ),
            ("windowDidExitFullScreen:", left_full_screen as Imp, "v@:@"),
            ("showWindow:", show_window as Imp, "v@:@"),
            ("menuQuit:", menu_quit as Imp, "v@:@"),
            ("menuCommand:", menu_command as Imp, "v@:@"),
            (
                "userContentController:didReceiveScriptMessage:",
                message as Imp,
                "v@:@@",
            ),
        ];
        methods.extend_from_slice(web::DELEGATE);
        methods.extend_from_slice(check::DELEGATE);
        let me_class = define(
            "RepxDelegate",
            "NSObject",
            &methods,
            &[
                "NSApplicationDelegate",
                "NSWindowDelegate",
                "WKScriptMessageHandler",
                "WKUIDelegate",
                "WKNavigationDelegate",
            ],
        );
        let me = send!(send!(me_class, "alloc" => Id), "init" => Id);
        send!(app, "setDelegate:", me; Id => ());
        menus(app, me);
        window::open(me, first);
        if check {
            check::start(picture);
        }
        send!(app, "run" => ());
    }
    std::process::exit(0)
}
