//! The title bar. The page's top row is the window's: the traffic lights sit
//! at its left end, its empty parts drag the window, and the open file's icon
//! stands before its name, to be dragged or Command-clicked as in any Mac
//! document window.

use super::objc::*;
use super::window::{self, Win};
use repx_core::Json;
use std::cell::Cell;

thread_local! {
    /// The last press of the mouse in a page, which a drag of the window needs.
    static PRESS: Cell<Id> = const { Cell::new(NIL) };
}

/// Set the window up: content to its top edge, and a bar as tall as the
/// page's top row, which centres the traffic lights in it.
pub unsafe fn dress(window: Id) {
    let mask = send!(window, "styleMask" => usize);
    send!(window, "setStyleMask:", mask | 1 << 15; usize => ()); // full-size content
    send!(window, "setTitlebarAppearsTransparent:", 1i8; i8 => ());
    send!(window, "setTitleVisibility:", 1isize; isize => ()); // the page shows it
    let bar = send!(send!(class("NSToolbar"), "alloc" => Id), "initWithIdentifier:", ns("repX"); Id => Id);
    send!(window, "setToolbar:", bar; Id => ());
    send!(bar, "release" => ());
    if answers(window, "setToolbarStyle:") {
        send!(window, "setToolbarStyle:", 4isize; isize => ()); // unified, compact
        send!(window, "setTitlebarSeparatorStyle:", 1isize; isize => ()); // none
    }
}

pub unsafe fn is_full(window: Id) -> bool {
    send!(window, "styleMask" => usize) & 1 << 14 != 0
}

/// Tell the page how much of its top row the traffic lights take.
pub unsafe fn inset(win: &Win) {
    let full = is_full(win.window);
    let zoom = send!(win.window, "standardWindowButton:", 2usize; usize => Id);
    let mut left = 0.0;
    if !full && !zoom.is_null() {
        let r = rect(zoom, "frame");
        left = r.at.x + r.size.w + 10.0;
    }
    win.tell(
        "frame",
        &Json::Object(vec![
            ("left".into(), Json::U64(left as u64)),
            ("full".into(), Json::Bool(full)),
        ]),
    );
}

/// The mouse went down in the page: keep it, in case the page says it was on
/// an empty part of its top row.
pub extern "C" fn pressed(me: Id, _: Sel, event: Id) {
    unsafe {
        let old = PRESS.replace(send!(event, "retain" => Id));
        if !old.is_null() {
            send!(old, "release" => ());
        }
        send_super!(me, "WKWebView", "mouseDown:", event; Id => ());
    }
}

/// The page says the press was on its title bar.
pub unsafe fn drag(win: &Win) {
    let event = PRESS.get();
    if !event.is_null() && !super::checking() && !is_full(win.window) {
        send!(win.window, "performWindowDragWithEvent:", event; Id => ());
    }
}

/// A double click there does what System Settings says it does.
pub unsafe fn double_click(win: &Win) {
    if super::checking() || is_full(win.window) {
        return;
    }
    let user = send!(class("NSUserDefaults"), "standardUserDefaults" => Id);
    match text(send!(user, "stringForKey:", ns("AppleActionOnDoubleClick"); Id => Id)).as_str() {
        "None" => {}
        "Minimize" => send!(win.window, "performMiniaturize:", NIL; Id => ()),
        _ => send!(win.window, "performZoom:", NIL; Id => ()),
    }
}

/// The file's name, where it is, and whether it has changes to lose.
pub unsafe fn name(win: &Win, title: &str, unsaved: bool) {
    let title = if title.is_empty() { "repX" } else { title };
    send!(win.window, "setTitle:", ns(title); Id => ());
    send!(win.window, "setDocumentEdited:", unsaved as i8; i8 => ());
    let path = (win.server.path)().filter(|p| std::path::Path::new(p).exists());
    let url = match &path {
        Some(p) => send!(class("NSURL"), "fileURLWithPath:", ns(p); Id => Id),
        None => NIL,
    };
    send!(win.window, "setRepresentedURL:", url; Id => ());
    win.tell("proxy", &Json::Bool(path.is_some()));
}

// ---- the file's icon ----

const ICON: f64 = 16.0;

/// Put the icon where the page keeps room for it: `x` and the row's middle,
/// from the window's top left corner.
pub unsafe fn icon(win: &Win, x: f64, middle: f64, shown: bool) {
    let url = send!(win.window, "representedURL" => Id);
    let mut view = win.icon.get();
    if view.is_null() {
        if url.is_null() {
            return;
        }
        let class_ = define(
            "RepxFileIcon",
            "NSImageView",
            &[
                ("mouseDown:", icon_pressed as Imp, "v@:@"),
                ("mouseDragged:", icon_dragged as Imp, "v@:@"),
                ("rightMouseDown:", icon_menu as Imp, "v@:@"),
                (
                    "draggingSession:sourceOperationMaskForDraggingContext:",
                    icon_mask as Imp,
                    "Q@:@q",
                ),
                ("showFolder:", show_folder as Imp, "v@:@"),
            ],
            &["NSDraggingSource"],
        );
        view = send!(send!(class_, "alloc" => Id), "init" => Id);
        // Over the page, and under the traffic lights.
        send!(win.web, "addSubview:", view; Id => ());
        win.icon.set(view);
    }
    send!(view, "setHidden:", (url.is_null() || !shown) as i8; i8 => ());
    if url.is_null() {
        return;
    }
    let path = send!(url, "path" => Id);
    let ws = send!(class("NSWorkspace"), "sharedWorkspace" => Id);
    let image = send!(ws, "iconForFile:", path; Id => Id);
    send!(image, "setSize:", Size { w: ICON, h: ICON }; Size => ());
    send!(view, "setImage:", image; Id => ());
    send!(view, "setToolTip:", path; Id => ());
    let mut y = middle - ICON / 2.0;
    if send!(win.web, "isFlipped" => i8) == 0 {
        y = rect(win.web, "bounds").size.h - middle - ICON / 2.0;
    }
    let frame = Rect {
        at: Point { x, y },
        size: Size { w: ICON, h: ICON },
    };
    send!(view, "setFrame:", frame; Rect => ());
}

unsafe fn file_of(view: Id) -> Id {
    send!(send!(view, "window" => Id), "representedURL" => Id)
}

extern "C" fn icon_pressed(me: Id, _: Sel, event: Id) {
    unsafe {
        let held = send!(event, "modifierFlags" => usize);
        if held & (super::menu::COMMAND | 1 << 18) != 0 {
            icon_menu(me, std::ptr::null(), event);
        }
    }
}

/// Drag the file itself: into Finder, a terminal or another program.
extern "C" fn icon_dragged(me: Id, _: Sel, event: Id) {
    unsafe {
        let url = file_of(me);
        if url.is_null() {
            return;
        }
        let item = send!(send!(class("NSDraggingItem"), "alloc" => Id),
            "initWithPasteboardWriter:", url; Id => Id);
        send!(item, "setDraggingFrame:contents:",
            rect(me, "bounds"); Rect, send!(me, "image" => Id); Id => ());
        let items = send!(class("NSArray"), "arrayWithObject:", item; Id => Id);
        send!(me, "beginDraggingSessionWithItems:event:source:",
            items; Id, event; Id, me; Id => Id);
    }
}

/// The file may be copied or linked, never moved away.
extern "C" fn icon_mask(_: Id, _: Sel, _: Id, _: isize) -> usize {
    1 | 2
}

/// The file and the folders it is in; picking one shows it in Finder.
extern "C" fn icon_menu(me: Id, _: Sel, event: Id) {
    unsafe {
        let path = text(send!(file_of(me), "path" => Id));
        if path.is_empty() {
            return;
        }
        let menu = new("NSMenu");
        let ws = send!(class("NSWorkspace"), "sharedWorkspace" => Id);
        let files = send!(class("NSFileManager"), "defaultManager" => Id);
        for p in std::path::Path::new(&path).ancestors() {
            let p = ns(&p.to_string_lossy());
            let name = send!(files, "displayNameAtPath:", p; Id => Id);
            let i = send!(menu, "addItemWithTitle:action:keyEquivalent:",
                name; Id, sel("showFolder:"); Sel, ns(""); Id => Id);
            let image = send!(ws, "iconForFile:", p; Id => Id);
            send!(image, "setSize:", Size { w: ICON, h: ICON }; Size => ());
            send!(i, "setImage:", image; Id => ());
            send!(i, "setTarget:", me; Id => ());
            send!(i, "setRepresentedObject:", p; Id => ());
        }
        send!(class("NSMenu"), "popUpContextMenu:withEvent:forView:",
            menu; Id, event; Id, me; Id => ());
    }
}

extern "C" fn show_folder(_: Id, _: Sel, item: Id) {
    unsafe {
        let path = send!(item, "representedObject" => Id);
        let ws = send!(class("NSWorkspace"), "sharedWorkspace" => Id);
        send!(ws, "selectFile:inFileViewerRootedAtPath:", path; Id, ns(""); Id => i8);
    }
}

// ---- full screen ----

/// In full screen the bar hides with the menu bar, and comes with it.
extern "C" fn presentation(_: Id, _: Sel, _: Id, _proposed: usize) -> usize {
    1 << 10 | 1 << 11 | 1 << 2 | 1
}

extern "C" fn full_screen_changed(_: Id, _: Sel, note: Id) {
    unsafe {
        if let Some(w) = window::of_window(send!(note, "object" => Id)) {
            inset(&w);
        }
    }
}

pub const DELEGATE: &[(&str, Imp, &str)] = &[
    (
        "window:willUseFullScreenPresentationOptions:",
        presentation as Imp,
        "Q@:@Q",
    ),
    (
        "windowDidEnterFullScreen:",
        full_screen_changed as Imp,
        "v@:@",
    ),
    (
        "windowDidExitFullScreen:",
        full_screen_changed as Imp,
        "v@:@",
    ),
];
