//! The view the system's WebKit draws the page in, kept to what a program's
//! window does: no browser's menu, reload, history, printing, zooming, or
//! dragging things out, and nothing opens but repX's own page. The page asks
//! for most of this itself (gui/native.js); here it holds even if its script
//! doesn't run.

use super::objc::*;
use super::window::{self, Win};
use std::ffi::c_void;
use std::rc::Rc;

/// The class of our own web view.
const VIEW: &str = "RepxPageView";

/// What a browser would do on these is nothing here.
const REFUSED: &[&str] = &[
    "reload:",
    "reloadFromOrigin:",
    "goBack:",
    "goForward:",
    "print:",
    "stopLoading:",
    "performFindPanelAction:",
    "performTextFinderAction:",
    "smartMagnifyWithEvent:",
    "quickLookWithEvent:",
    "makeTextLarger:",
    "makeTextSmaller:",
    "makeTextStandardSize:",
];

extern "C" fn nothing(_: Id, _: Sel, _: Id) {}

/// WebKit is about to show its menu. Over a text field it becomes the four
/// lines a field needs; anywhere else it is emptied, which shows nothing.
extern "C" fn will_open_menu(_: Id, _: Sel, menu: Id, _event: Id) {
    unsafe {
        let field = items(send!(menu, "itemArray" => Id)).iter().any(|&i| {
            let id = send!(i, "identifier" => Id);
            text(id) == "WKMenuItemIdentifierPaste"
        });
        send!(menu, "removeAllItems" => ());
        send!(menu, "setAllowsContextMenuPlugIns:", 0i8; i8 => ());
        if !field {
            send!(menu, "cancelTrackingWithoutAnimation" => ());
            return;
        }
        for (name, action) in [
            ("Cut", "cut:"),
            ("Copy", "copy:"),
            ("Paste", "paste:"),
            ("Select All", "selectAll:"),
        ] {
            if name == "Select All" {
                let line = send!(class("NSMenuItem"), "separatorItem" => Id);
                send!(menu, "addItem:", line; Id => ());
            }
            send!(menu, "addItemWithTitle:action:keyEquivalent:",
                ns(name); Id, sel(action); Sel, ns(""); Id => Id);
        }
    }
}

/// Edit ▸ Undo, Cut, Copy and the rest: a text field's while one is being
/// typed in, and otherwise the command of repX's that does as much.
const EDITS: &[(&str, &str)] = &[
    ("undo:", "editUndo"),
    ("redo:", "editRedo"),
    ("cut:", ""),
    ("copy:", "copy"),
    ("paste:", ""),
    ("selectAll:", "selectAll"),
];

extern "C" fn edit(me: Id, what: Sel, from: Id) {
    unsafe {
        let Some(win) = window::of_web(me) else {
            return;
        };
        let Some((name, command)) = EDITS.iter().find(|e| sel(e.0) == what) else {
            return;
        };
        if !win.field.get() {
            if !command.is_empty() {
                win.tell("run", &repx_core::Json::str(*command));
            }
            return;
        }
        let undo = send!(me, "undoManager" => Id);
        match *name {
            "undo:" => send!(undo, "undo" => ()),
            "redo:" => send!(undo, "redo" => ()),
            _ => send_super!(me, "WKWebView", name, from; Id => ()),
        }
    }
}

/// Whether one of those can be used now.
extern "C" fn edit_is_on(me: Id, s: Sel, item: Id) -> i8 {
    unsafe {
        let action = send!(item, "action" => Sel);
        let found = EDITS.iter().find(|e| sel(e.0) == action);
        let (Some((name, command)), Some(win)) = (found, window::of_web(me)) else {
            if s == sel("validateMenuItem:") {
                return 1;
            }
            let to = "validateUserInterfaceItem:";
            return send_super!(me, "WKWebView", to, item; Id => i8);
        };
        if win.field.get() {
            let undo = send!(me, "undoManager" => Id);
            return match *name {
                "undo:" => send!(undo, "canUndo" => i8),
                "redo:" => send!(undo, "canRedo" => i8),
                _ => 1,
            };
        }
        let states = win.states.borrow();
        states.get(*command).is_some_and(|s| !s.off) as i8
    }
}

/// Nothing in the page can be dragged to another program; inside it, as is.
extern "C" fn drag_mask(me: Id, _: Sel, session: Id, context: isize) -> usize {
    if context == 0 {
        return 0;
    }
    unsafe {
        send_super!(me, "WKWebView", "draggingSession:sourceOperationMaskForDraggingContext:",
            session; Id, context; isize => usize)
    }
}

/// The paths of the files being dragged over the window.
unsafe fn dragged(info: Id) -> Vec<String> {
    let board = send!(info, "draggingPasteboard" => Id);
    let classes = send!(class("NSArray"), "arrayWithObject:", class("NSURL"); Id => Id);
    let only = send!(class("NSDictionary"), "dictionaryWithObject:forKey:",
        number(true); Id, ns("NSPasteboardURLReadingFileURLsOnlyKey"); Id => Id);
    let urls = send!(board, "readObjectsForClasses:options:", classes; Id, only; Id => Id);
    items(urls)
        .into_iter()
        .map(|u| text(send!(u, "path" => Id)))
        .filter(|p| !p.is_empty())
        .collect()
}

/// Files dropped on the window open in it, by their paths.
extern "C" fn dropped(me: Id, _: Sel, info: Id) -> i8 {
    unsafe {
        let paths = dragged(info);
        let Some(win) = window::of_web(me) else {
            return 0;
        };
        if paths.is_empty() {
            return send_super!(me, "WKWebView", "performDragOperation:", info; Id => i8);
        }
        win.eval("document.body.classList.remove('drop')");
        win.open(&paths);
        1
    }
}

/// Only repX's own page opens here, and only when this program loads it.
extern "C" fn decide(_: Id, _: Sel, web: Id, action: Id, done: Id) {
    unsafe {
        let url = send!(send!(action, "request" => Id), "URL" => Id);
        let url = text(send!(url, "absoluteString" => Id));
        let frame = send!(action, "targetFrame" => Id);
        let main = !frame.is_null() && send!(frame, "isMainFrame" => i8) != 0;
        let go = match window::of_web(web) {
            Some(w) => allowed(&w, &url, frame.is_null(), main),
            None => false,
        };
        answer(done, go as isize);
    }
}

fn allowed(w: &Rc<Win>, url: &str, new_window: bool, main: bool) -> bool {
    if new_window {
        outside(url);
        return false;
    }
    // The page is loaded once, and again if WebKit's process ends.
    if main {
        return url.starts_with(&w.base) && w.loading.replace(false);
    }
    url.starts_with(&w.base) || url == "about:srcdoc" || url == "about:blank"
}

/// The author's pages, linked from About, open in the default browser.
/// Nothing else leaves the window.
pub fn outside(url: &str) -> bool {
    let ours = super::super::LINKS
        .iter()
        .any(|l| url == *l || url.strip_prefix(l).is_some_and(|r| r.starts_with('/')));
    if ours && !super::checking() {
        unsafe {
            let u = send!(class("NSURL"), "URLWithString:", ns(url); Id => Id);
            let ws = send!(class("NSWorkspace"), "sharedWorkspace" => Id);
            send!(ws, "openURL:", u; Id => i8);
        }
    }
    ours
}

extern "C" fn new_window(_: Id, _: Sel, _: Id, _: Id, action: Id, _: Id) -> Id {
    unsafe {
        let url = send!(send!(action, "request" => Id), "URL" => Id);
        outside(&text(send!(url, "absoluteString" => Id)));
    }
    NIL
}

/// The process that draws the page ended. Its work is in this process, so the
/// page is loaded again and comes back with the same file and project.
extern "C" fn page_ended(_: Id, _: Sel, web: Id) {
    if let Some(w) = window::of_web(web) {
        w.recover();
    }
}

/// `<input type=file>`: AppKit's open panel.
extern "C" fn open_panel(_: Id, _: Sel, _: Id, params: Id, _: Id, done: Id) {
    unsafe {
        let panel = send!(class("NSOpenPanel"), "openPanel" => Id);
        let many = send!(params, "allowsMultipleSelection" => i8);
        send!(panel, "setAllowsMultipleSelection:", many; i8 => ());
        send!(panel, "setCanChooseDirectories:", 0i8; i8 => ());
        let urls = if send!(panel, "runModal" => isize) == 1 {
            send!(panel, "URLs" => Id)
        } else {
            NIL
        };
        answer(done, urls);
    }
}

/// What the delegate does for WebKit.
pub const DELEGATE: &[(&str, Imp, &str)] = &[
    (
        "webView:decidePolicyForNavigationAction:decisionHandler:",
        decide as Imp,
        "v@:@@@?",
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
    (
        "webViewWebContentProcessDidTerminate:",
        page_ended as Imp,
        "v@:@",
    ),
];

/// WebKit reads these for every field: names in a program aren't English.
pub unsafe fn defaults() {
    let d = new("NSMutableDictionary");
    for k in [
        "WebContinuousSpellCheckingEnabled",
        "WebGrammarCheckingEnabled",
        "WebAutomaticSpellingCorrectionEnabled",
        "WebAutomaticQuoteSubstitutionEnabled",
        "WebAutomaticDashSubstitutionEnabled",
        "WebAutomaticLinkDetectionEnabled",
        "WebAutomaticTextReplacementEnabled",
        "WebSmartInsertDeleteEnabled",
        "NSFullScreenMenuItemEverywhere",
    ] {
        send!(d, "setObject:forKey:", number(false); Id, ns(k); Id => ());
    }
    let user = send!(class("NSUserDefaults"), "standardUserDefaults" => Id);
    // Registered, not written: nothing is left behind.
    send!(user, "registerDefaults:", d; Id => ());
}

/// The view for a window of `frame`, reporting to `me`.
pub unsafe fn view(me: Id, frame: Rect) -> Id {
    let mut methods: Vec<(&str, Imp, &str)> = REFUSED
        .iter()
        .map(|s| (*s, nothing as Imp, "v@:@"))
        .collect();
    methods.extend([
        ("willOpenMenu:withEvent:", will_open_menu as Imp, "v@:@@"),
        (
            "draggingSession:sourceOperationMaskForDraggingContext:",
            drag_mask as Imp,
            "Q@:@q",
        ),
        ("mouseDown:", super::title::pressed as Imp, "v@:@"),
        ("performDragOperation:", dropped as Imp, "c@:@"),
    ]);
    methods.extend(EDITS.iter().map(|e| (e.0, edit as Imp, "v@:@")));
    methods.extend([
        ("validateMenuItem:", edit_is_on as Imp, "c@:@"),
        ("validateUserInterfaceItem:", edit_is_on as Imp, "c@:@"),
    ]);
    let view = define(VIEW, "WKWebView", &methods, &[]);
    let config = new("WKWebViewConfiguration");
    let content = send!(config, "userContentController" => Id);
    send!(content, "addScriptMessageHandler:name:", me; Id, ns("repx"); Id => ());
    // Nothing the page fetched is kept on disk.
    let store = send!(class("WKWebsiteDataStore"), "nonPersistentDataStore" => Id);
    send!(config, "setWebsiteDataStore:", store; Id => ());
    let web = send!(send!(view, "alloc" => Id),
        "initWithFrame:configuration:", frame; Rect, config; Id => Id);
    send!(web, "setUIDelegate:", me; Id => ());
    send!(web, "setNavigationDelegate:", me; Id => ());
    send!(web, "setAllowsBackForwardNavigationGestures:", 0i8; i8 => ());
    send!(web, "setAllowsMagnification:", 0i8; i8 => ());
    send!(web, "setAllowsLinkPreview:", 0i8; i8 => ());
    // The window's own colour shows until the page paints: no white flash.
    send!(web, "setValue:forKey:", number(false); Id, ns("drawsBackground"); Id => ());
    // Only for work on repX itself.
    if std::env::var_os("REPX_INSPECT").is_some() && answers(web, "setInspectable:") {
        send!(web, "setInspectable:", 1i8; i8 => ());
    }
    // A check runs behind other windows, where WebKit would stop drawing.
    if super::checking() && answers(web, "_setWindowOcclusionDetectionEnabled:") {
        send!(web, "_setWindowOcclusionDetectionEnabled:", 0i8; i8 => ());
    }
    web
}

/// Save a picture of the page to `path`, then call `then`.
pub unsafe fn picture(web: Id, then: unsafe extern "C" fn(Id, Id, Id)) {
    send!(web, "takeSnapshotWithConfiguration:completionHandler:",
        NIL; Id, block(then); Id => ());
}

/// An NSImage as a PNG file.
pub unsafe fn write_png(image: Id, path: &str) -> bool {
    if image.is_null() {
        return false;
    }
    let tiff = send!(image, "TIFFRepresentation" => Id);
    let bitmap = send!(class("NSBitmapImageRep"), "imageRepWithData:", tiff; Id => Id);
    let none = send!(class("NSDictionary"), "dictionary" => Id);
    // NSBitmapImageFileTypePNG
    let png = send!(bitmap, "representationUsingType:properties:", 4usize; usize, none; Id => Id);
    if png.is_null() {
        return false;
    }
    let len = send!(png, "length" => usize);
    let bytes = send!(png, "bytes" => *const c_void) as *const u8;
    !bytes.is_null() && std::fs::write(path, std::slice::from_raw_parts(bytes, len)).is_ok()
}
