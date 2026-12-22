//! The macOS window: AppKit and WebKit, called through the Objective-C
//! runtime's C functions, so repX still needs no crates.
//!
//! One object stands in for every delegate: the application's (quit when the
//! window closes), the window's (ask the page first, and say when it goes full
//! screen), WebKit's message handler (`window.webkit.messageHandlers.repx`:
//! the page saying it is ready, asking to save a file, or to go full screen)
//! and WebKit's UI delegate (file choosers and links that open a new window).
//! Each runs on the main thread, as AppKit calls them.

use std::ffi::{c_char, c_void, CStr, CString};
use std::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::sync::OnceLock;

type Id = *mut c_void;
type Sel = *const c_void;
type Imp = *const c_void;
const NIL: Id = std::ptr::null_mut();

#[repr(C)]
#[derive(Clone, Copy)]
struct Point {
    x: f64,
    y: f64,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Size {
    w: f64,
    h: f64,
}
#[repr(C)]
#[derive(Clone, Copy)]
struct Rect {
    at: Point,
    size: Size,
}

#[link(name = "objc")]
extern "C" {
    fn objc_getClass(name: *const c_char) -> Id;
    fn sel_registerName(name: *const c_char) -> Sel;
    fn objc_msgSend();
    #[cfg(target_arch = "x86_64")]
    fn objc_msgSend_stret();
    fn objc_allocateClassPair(superclass: Id, name: *const c_char, extra: usize) -> Id;
    fn objc_registerClassPair(class: Id);
    fn class_addMethod(class: Id, name: Sel, imp: Imp, types: *const c_char) -> i8;
    fn objc_getProtocol(name: *const c_char) -> Id;
    fn class_addProtocol(class: Id, protocol: Id) -> i8;
}
extern "C" {
    static _NSConcreteGlobalBlock: c_void;
}
#[link(name = "AppKit", kind = "framework")]
extern "C" {}
#[link(name = "WebKit", kind = "framework")]
extern "C" {}

/// Send a message: `send!(obj, "sel:with:", a; A, b; B => R)`. Each argument
/// is given with its C type, since `objc_msgSend` must be called through a
/// pointer of the method's exact type.
macro_rules! send {
    ($obj:expr, $sel:expr $(, $a:expr ; $t:ty)* => $r:ty) => {{
        #[allow(clippy::missing_transmute_annotations)]
        let f: unsafe extern "C" fn(Id, Sel $(, $t)*) -> $r =
            std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        f($obj, sel($sel) $(, $a)*)
    }};
}

fn class(name: &str) -> Id {
    let c = CString::new(name).unwrap_or_default();
    unsafe { objc_getClass(c.as_ptr()) }
}

fn sel(name: &str) -> Sel {
    let c = CString::new(name).unwrap_or_default();
    unsafe { sel_registerName(c.as_ptr()) }
}

/// An NSString, autoreleased.
unsafe fn ns(s: &str) -> Id {
    let c = CString::new(s.replace('\0', "")).unwrap_or_default();
    send!(class("NSString"), "stringWithUTF8String:", c.as_ptr(); *const c_char => Id)
}

unsafe fn text(s: Id) -> String {
    if s.is_null() {
        return String::new();
    }
    let p = send!(s, "UTF8String" => *const c_char);
    if p.is_null() {
        String::new()
    } else {
        CStr::from_ptr(p).to_string_lossy().into_owned()
    }
}

unsafe fn new(class_name: &str) -> Id {
    send!(send!(class(class_name), "alloc" => Id), "init" => Id)
}

/// A class of our own, with these methods and protocols.
unsafe fn define(name: &str, methods: &[(&str, Imp, &str)], protocols: &[&str]) -> Id {
    let n = CString::new(name).unwrap_or_default();
    let cls = objc_allocateClassPair(class("NSObject"), n.as_ptr(), 0);
    if cls.is_null() {
        return class(name); // defined already
    }
    for (s, imp, types) in methods {
        let t = CString::new(*types).unwrap_or_default();
        class_addMethod(cls, sel(s), *imp, t.as_ptr());
    }
    for p in protocols {
        let pn = CString::new(*p).unwrap_or_default();
        let proto = objc_getProtocol(pn.as_ptr());
        if !proto.is_null() {
            class_addProtocol(cls, proto);
        }
    }
    objc_registerClassPair(cls);
    cls
}

/// The part of the main screen windows may use.
unsafe fn visible_frame() -> Rect {
    let screen = send!(class("NSScreen"), "mainScreen" => Id);
    let fallback = Rect {
        at: Point { x: 0.0, y: 0.0 },
        size: Size {
            w: 1440.0,
            h: 900.0,
        },
    };
    if screen.is_null() {
        return fallback;
    }
    // A struct this size comes back through memory on Intel Macs.
    #[cfg(target_arch = "x86_64")]
    {
        #[allow(clippy::missing_transmute_annotations)]
        let f: unsafe extern "C" fn(*mut Rect, Id, Sel) =
            std::mem::transmute(objc_msgSend_stret as unsafe extern "C" fn());
        let mut r = fallback;
        f(&mut r, screen, sel("visibleFrame"));
        r
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        send!(screen, "visibleFrame" => Rect)
    }
}

// ---- what the window shares with its callbacks ----

static WEB: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
static WINDOW: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());
/// The page has started, so closing the window can ask it first.
static READY: AtomicBool = AtomicBool::new(false);
static CHECK: AtomicBool = AtomicBool::new(false);
/// With `--check -o FILE`: where to save a picture of the page.
static SNAPSHOT: OnceLock<String> = OnceLock::new();
static STOP: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();

/// Run JavaScript in the page; nothing comes back.
unsafe fn eval(js: &str) {
    let web = WEB.load(Ordering::Relaxed);
    if !web.is_null() {
        send!(web, "evaluateJavaScript:completionHandler:", ns(js); Id, NIL; Id => ());
    }
}

unsafe fn terminate() {
    let app = send!(class("NSApplication"), "sharedApplication" => Id);
    send!(app, "terminate:", NIL; Id => ());
}

/// Quit as the page does: it asks, as the analyst chose, then stops the server
/// and so this process. Before the page is up there is nothing to lose.
unsafe fn quit() {
    if READY.load(Ordering::Relaxed) {
        eval("window.repxCommand ? repxCommand('quit') : 0");
    } else {
        terminate();
    }
}

extern "C" fn yes(_: Id, _: Sel, _: Id) -> i8 {
    1
}

extern "C" fn will_terminate(_: Id, _: Sel, _: Id) {
    if let Some(stop) = STOP.get() {
        stop();
    }
}

extern "C" fn window_should_close(_: Id, _: Sel, _: Id) -> i8 {
    if READY.load(Ordering::Relaxed) {
        unsafe { quit() };
        0
    } else {
        1
    }
}

extern "C" fn menu_quit(_: Id, _: Sel, _: Id) {
    unsafe { quit() };
}

/// A menu item that runs one of the page's commands, named by the item.
extern "C" fn menu_command(_: Id, _: Sel, item: Id) {
    unsafe {
        let id = text(send!(item, "representedObject" => Id));
        if id.bytes().all(|b| b.is_ascii_alphanumeric()) {
            eval(&format!(
                "window.repxCommand && Promise.resolve().then(() => repxCommand('{id}')).catch(() => 0)"
            ));
        }
    }
}

extern "C" fn entered_full_screen(_: Id, _: Sel, _: Id) {
    unsafe { eval("window.repxShellState && repxShellState({ full: true })") };
}

extern "C" fn left_full_screen(_: Id, _: Sel, _: Id) {
    unsafe { eval("window.repxShellState && repxShellState({ full: false })") };
}

/// `window.webkit.messageHandlers.repx.postMessage(JSON text)`.
extern "C" fn message(_: Id, _: Sel, _: Id, msg: Id) {
    unsafe {
        let body = send!(msg, "body" => Id);
        if body.is_null() || send!(body, "isKindOfClass:", class("NSString"); Id => i8) == 0 {
            return;
        }
        let Ok(j) = repx_core::Json::parse(&text(body)) else {
            return;
        };
        let field = |k: &str| j.get(k).and_then(repx_core::Json::as_str).unwrap_or("");
        match field("do") {
            "ready" => {
                READY.store(true, Ordering::Relaxed);
                if CHECK.load(Ordering::Relaxed) {
                    let n = j.get("commands").and_then(repx_core::Json::as_u64);
                    println!(
                        "window ok: the workspace started in it, with {} commands",
                        n.unwrap_or(0)
                    );
                    if SNAPSHOT.get().is_some() {
                        // Let the first function load and the page settle.
                        let me = send!(msg, "webView" => Id);
                        let me = send!(me, "UIDelegate" => Id);
                        send!(me, "performSelector:withObject:afterDelay:",
                            sel("snapshot:"); Sel, NIL; Id, 2.5f64; f64 => ());
                    } else {
                        terminate();
                    }
                }
            }
            "fullscreen" => {
                let w = WINDOW.load(Ordering::Relaxed);
                if !w.is_null() {
                    send!(w, "toggleFullScreen:", NIL; Id => ());
                }
            }
            "save" => save(field("name"), field("data")),
            _ => {}
        }
    }
}

/// Ask where to save a file the page made, and write it.
unsafe fn save(name: &str, data: &str) {
    let Some(bytes) = super::base64(data) else {
        return;
    };
    let panel = send!(class("NSSavePanel"), "savePanel" => Id);
    send!(panel, "setNameFieldStringValue:", ns(name); Id => ());
    if send!(panel, "runModal" => isize) != 1 {
        return;
    }
    let path = text(send!(send!(panel, "URL" => Id), "path" => Id));
    let said = match std::fs::write(&path, bytes) {
        Ok(()) => format!("Saved {path}"),
        Err(e) => format!("Couldn't save {path}: {e}"),
    };
    eval(&format!(
        "window.repxShellSaid && repxShellSaid({})",
        repx_core::Json::str(said)
    ));
}

/// A block of our own that lives for the whole run, for WebKit to call back.
#[repr(C)]
struct GlobalBlock {
    isa: *const c_void,
    flags: i32,
    reserved: i32,
    invoke: unsafe extern "C" fn(*const GlobalBlock, Id, Id),
    descriptor: *const [usize; 2],
}

extern "C" fn snapshot(_: Id, _: Sel, _: Id) {
    unsafe {
        let web = WEB.load(Ordering::Relaxed);
        let descriptor = Box::leak(Box::new([0usize, std::mem::size_of::<GlobalBlock>()]));
        let block = Box::leak(Box::new(GlobalBlock {
            isa: std::ptr::addr_of!(_NSConcreteGlobalBlock),
            flags: 1 << 28, // global: copying it gives it back
            reserved: 0,
            invoke: snapshot_taken,
            descriptor,
        }));
        send!(web, "takeSnapshotWithConfiguration:completionHandler:",
            NIL; Id, block as *const GlobalBlock as Id; Id => ());
    }
}

unsafe extern "C" fn snapshot_taken(_: *const GlobalBlock, image: Id, _: Id) {
    let mut saved = false;
    if !image.is_null() {
        let tiff = send!(image, "TIFFRepresentation" => Id);
        let bitmap = send!(class("NSBitmapImageRep"), "imageRepWithData:", tiff; Id => Id);
        let none = send!(class("NSDictionary"), "dictionary" => Id);
        // NSBitmapImageFileTypePNG
        let png =
            send!(bitmap, "representationUsingType:properties:", 4usize; usize, none; Id => Id);
        if !png.is_null() {
            let len = send!(png, "length" => usize);
            let bytes = send!(png, "bytes" => *const u8);
            if let Some(path) = SNAPSHOT.get() {
                saved = std::fs::write(path, std::slice::from_raw_parts(bytes, len)).is_ok();
                if saved {
                    println!("saved a picture of the window to {path}");
                }
            }
        }
    }
    if !saved {
        eprintln!("error: couldn't save a picture of the window");
    }
    terminate();
}

/// The block WebKit gives for a file chooser's answer.
#[repr(C)]
struct Block {
    isa: *const c_void,
    flags: i32,
    reserved: i32,
    invoke: unsafe extern "C" fn(*mut Block, Id),
}

/// `<input type=file>`: AppKit's open panel.
extern "C" fn open_panel(_: Id, _: Sel, _: Id, params: Id, _: Id, done: Id) {
    unsafe {
        let panel = send!(class("NSOpenPanel"), "openPanel" => Id);
        let many = send!(params, "allowsMultipleSelection" => i8);
        send!(panel, "setAllowsMultipleSelection:", many; i8 => ());
        send!(panel, "setCanChooseFiles:", 1; i8 => ());
        send!(panel, "setCanChooseDirectories:", 0; i8 => ());
        let urls = if send!(panel, "runModal" => isize) == 1 {
            send!(panel, "URLs" => Id)
        } else {
            NIL
        };
        let b = done as *mut Block;
        if !b.is_null() {
            ((*b).invoke)(b, urls);
        }
    }
}

/// A link to another site opens in the analyst's browser.
extern "C" fn new_window(_: Id, _: Sel, _: Id, _: Id, action: Id, _: Id) -> Id {
    unsafe {
        let url = send!(send!(action, "request" => Id), "URL" => Id);
        if !url.is_null() {
            let ws = send!(class("NSWorkspace"), "sharedWorkspace" => Id);
            send!(ws, "openURL:", url; Id => i8);
        }
    }
    NIL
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
    command(a, "Preferences…", "preferences", ",", COMMAND, me);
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
    command(f, "Close window", "quit", "w", COMMAND, me);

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

/// Open the window on `url` and run until it closes. `check` closes it as
/// soon as the page says it has started, for tests, after saving a picture
/// of it to `picture` if given. `stop` runs as repX quits.
pub fn run(
    url: &str,
    icon: &[u8],
    check: bool,
    picture: Option<&str>,
    stop: Box<dyn Fn() + Send + Sync>,
) -> ! {
    CHECK.store(check, Ordering::Relaxed);
    if let Some(p) = picture {
        let _ = SNAPSHOT.set(p.to_string());
    }
    let _ = STOP.set(stop);
    unsafe {
        let _pool = new("NSAutoreleasePool");
        let app = send!(class("NSApplication"), "sharedApplication" => Id);
        // A check runs in the background: no Dock icon, and it never takes
        // the keyboard from what the analyst is doing.
        send!(app, "setActivationPolicy:", if check { 1isize } else { 0 }; isize => i8);
        let data = send!(class("NSData"), "dataWithBytes:length:",
            icon.as_ptr() as *const c_void; *const c_void, icon.len(); usize => Id);
        let image = send!(send!(class("NSImage"), "alloc" => Id), "initWithData:", data; Id => Id);
        if !image.is_null() {
            send!(app, "setApplicationIconImage:", image; Id => ());
        }

        let me_class = define(
            "RepxWindowDelegate",
            &[
                (
                    "applicationShouldTerminateAfterLastWindowClosed:",
                    yes as Imp,
                    "c@:@",
                ),
                ("applicationWillTerminate:", will_terminate as Imp, "v@:@"),
                ("windowShouldClose:", window_should_close as Imp, "c@:@"),
                (
                    "windowDidEnterFullScreen:",
                    entered_full_screen as Imp,
                    "v@:@",
                ),
                ("windowDidExitFullScreen:", left_full_screen as Imp, "v@:@"),
                ("menuQuit:", menu_quit as Imp, "v@:@"),
                ("menuCommand:", menu_command as Imp, "v@:@"),
                ("snapshot:", snapshot as Imp, "v@:@"),
                (
                    "userContentController:didReceiveScriptMessage:",
                    message as Imp,
                    "v@:@@",
                ),
                (
                    "webView:runOpenPanelWithParameters:initiatedByFrame:completionHandler:",
                    open_panel as Imp,
                    "v@:@@@@?",
                ),
                (
                    "webView:createWebViewWithConfiguration:forNavigationAction:windowFeatures:",
                    new_window as Imp,
                    "@@:@@@@",
                ),
            ],
            &[
                "NSApplicationDelegate",
                "NSWindowDelegate",
                "WKScriptMessageHandler",
                "WKUIDelegate",
            ],
        );
        let me = send!(send!(me_class, "alloc" => Id), "init" => Id);
        send!(app, "setDelegate:", me; Id => ());
        menus(app, me);

        // Most of the screen, centred; after that, where the analyst left it.
        let screen = visible_frame();
        let size = Size {
            w: (screen.size.w * 0.9).max(720.0),
            h: (screen.size.h * 0.9).max(480.0),
        };
        let frame = Rect {
            at: Point {
                x: screen.at.x + (screen.size.w - size.w) / 2.0,
                y: screen.at.y + (screen.size.h - size.h) / 2.0,
            },
            size,
        };
        // Titled, closable, miniaturizable, resizable; buffered.
        let window = send!(send!(class("NSWindow"), "alloc" => Id),
            "initWithContentRect:styleMask:backing:defer:",
            frame; Rect, 15usize; usize, 2usize; usize, 0i8; i8 => Id);
        WINDOW.store(window, Ordering::Relaxed);
        send!(window, "setTitle:", ns("repX"); Id => ());
        send!(window, "setDelegate:", me; Id => ());
        send!(window, "setReleasedWhenClosed:", 0i8; i8 => ());
        send!(window, "setTabbingMode:", 2isize; isize => ());
        send!(window, "setCollectionBehavior:", 1usize << 7; usize => ());
        send!(window, "setMinSize:", Size { w: 720.0, h: 480.0 }; Size => ());
        let dark = send!(class("NSColor"), "colorWithSRGBRed:green:blue:alpha:",
            0.055f64; f64, 0.063f64; f64, 0.075f64; f64, 1.0f64; f64 => Id);
        send!(window, "setBackgroundColor:", dark; Id => ());
        send!(window, "setFrameAutosaveName:", ns("repX workspace"); Id => i8);

        let config = new("WKWebViewConfiguration");
        let content = send!(config, "userContentController" => Id);
        send!(content, "addScriptMessageHandler:name:", me; Id, ns("repx"); Id => ());
        let web = send!(send!(class("WKWebView"), "alloc" => Id),
            "initWithFrame:configuration:", frame; Rect, config; Id => Id);
        WEB.store(web, Ordering::Relaxed);
        send!(web, "setUIDelegate:", me; Id => ());
        // No white flash before the page paints.
        send!(web, "setValue:forKey:",
            send!(class("NSNumber"), "numberWithBool:", 0i8; i8 => Id); Id,
            ns("drawsBackground"); Id => ());
        if std::env::var_os("REPX_INSPECT").is_some()
            && send!(web, "respondsToSelector:", sel("setInspectable:"); Sel => i8) != 0
        {
            send!(web, "setInspectable:", 1i8; i8 => ());
        }
        send!(window, "setContentView:", web; Id => ());

        let address = send!(class("NSURL"), "URLWithString:", ns(url); Id => Id);
        let request = send!(class("NSURLRequest"), "requestWithURL:", address; Id => Id);
        send!(web, "loadRequest:", request; Id => Id);

        if check {
            send!(window, "orderBack:", NIL; Id => ());
        } else {
            send!(window, "makeKeyAndOrderFront:", NIL; Id => ());
            send!(app, "activateIgnoringOtherApps:", 1i8; i8 => ());
        }
        send!(app, "run" => ());
    }
    std::process::exit(0)
}
