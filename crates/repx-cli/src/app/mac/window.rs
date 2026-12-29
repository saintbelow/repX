//! repX's windows: each has a page, and a server with a project of its own.

use super::super::Server;
use super::objc::*;
use super::web;
use repx_core::Json;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Instant;

pub struct Win {
    pub web: Id,
    pub window: Id,
    pub server: Server,
    /// Where the page is served from: `http://127.0.0.1:PORT/`.
    pub base: String,
    /// The page has started, so closing the window can ask it first.
    pub ready: Cell<bool>,
    /// This program is loading the page; no other load is allowed.
    pub loading: Cell<bool>,
    shown: Cell<bool>,
    /// Closing now would lose something: patches, or a debugging session.
    pub unsaved: Cell<bool>,
    /// When the page was asked to close and hasn't answered yet.
    pub asked: Cell<Option<Instant>>,
    /// A text field in the page has the keyboard.
    pub field: Cell<bool>,
    /// The open file's icon in the title bar, once there is one.
    pub icon: Cell<Id>,
    /// The page's menus, and how each line in them is.
    pub menus: RefCell<Option<Json>>,
    pub states: RefCell<super::menu::States>,
    /// Files to open once the page has started.
    waiting: RefCell<Vec<String>>,
    /// When WebKit's process ended, lately.
    ends: RefCell<Vec<Instant>>,
}

thread_local! {
    // AppKit calls everything here on the main thread.
    static WINDOWS: RefCell<Vec<Rc<Win>>> = const { RefCell::new(Vec::new()) };
}

pub fn all() -> Vec<Rc<Win>> {
    WINDOWS.with(|w| w.borrow().clone())
}

pub fn of_web(web: Id) -> Option<Rc<Win>> {
    all().into_iter().find(|w| w.web == web)
}

pub fn of_window(window: Id) -> Option<Rc<Win>> {
    all().into_iter().find(|w| w.window == window)
}

/// The window in front.
pub fn front() -> Option<Rc<Win>> {
    let (key, main) = unsafe {
        (
            send!(app(), "keyWindow" => Id),
            send!(app(), "mainWindow" => Id),
        )
    };
    of_window(key)
        .or_else(|| of_window(main))
        .or_else(|| all().into_iter().last())
}

/// The part of the main screen windows may use.
unsafe fn visible_frame() -> Rect {
    let screen = send!(class("NSScreen"), "mainScreen" => Id);
    if screen.is_null() {
        return Rect {
            at: Point { x: 0.0, y: 0.0 },
            size: Size {
                w: 1440.0,
                h: 900.0,
            },
        };
    }
    rect(screen, "visibleFrame")
}

unsafe fn colour((r, g, b): (u8, u8, u8)) -> Id {
    let part = |v: u8| f64::from(v) / 255.0;
    send!(class("NSColor"), "colorWithSRGBRed:green:blue:alpha:",
        part(r); f64, part(g); f64, part(b); f64, 1.0f64; f64 => Id)
}

/// The colour the page will have, before it says.
unsafe fn first_colour() -> (u8, u8, u8) {
    if let Some(p) = crate::settings::theme() {
        return p.bg;
    }
    let look = send!(app(), "effectiveAppearance" => Id);
    let dark = text(send!(look, "name" => Id)).contains("Dark");
    let id = if dark { "ops/console" } else { "ops/dayshift" };
    crate::settings::find(id).map_or((14, 16, 19), |p| p.bg)
}

/// Open a window on `server`'s page.
pub unsafe fn open(me: Id, server: Server) -> Rc<Win> {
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
    send!(window, "setTitle:", ns("repX"); Id => ());
    send!(window, "setDelegate:", me; Id => ());
    send!(window, "setReleasedWhenClosed:", 0i8; i8 => ());
    send!(window, "setTabbingMode:", 2isize; isize => ());
    send!(window, "setCollectionBehavior:", 1usize << 7; usize => ());
    send!(window, "setMinSize:", Size { w: 720.0, h: 480.0 }; Size => ());
    send!(window, "setBackgroundColor:", colour(first_colour()); Id => ());
    super::title::dress(window);
    let before = all().into_iter().last();
    if super::checking() {
        // Leaves no trace in the analyst's settings.
    } else if let Some(w) = before {
        // Another window, a little down and to the right of the last.
        let frame = rect(w.window, "frame");
        send!(window, "setFrame:display:", frame; Rect, 0i8; i8 => ());
        let top = Point {
            x: frame.at.x + 24.0,
            y: frame.at.y + frame.size.h - 24.0,
        };
        send!(window, "setFrameTopLeftPoint:", top; Point => ());
    } else {
        send!(window, "setFrameAutosaveName:", ns("repX workspace"); Id => i8);
    }
    let web = web::view(me, frame);
    send!(window, "setContentView:", web; Id => ());
    send!(window, "makeFirstResponder:", web; Id => i8);

    let base = server.url.split(['?', '#']).next().unwrap_or("").into();
    let win = Rc::new(Win {
        web,
        window,
        base,
        server,
        ready: Cell::new(false),
        loading: Cell::new(false),
        shown: Cell::new(false),
        unsaved: Cell::new(false),
        asked: Cell::new(None),
        field: Cell::new(false),
        icon: Cell::new(NIL),
        menus: RefCell::default(),
        states: RefCell::default(),
        waiting: RefCell::default(),
        ends: RefCell::default(),
    });
    WINDOWS.with(|w| w.borrow_mut().push(win.clone()));
    win.load();
    // If the page can't say it has its colours, show the window anyway.
    later(me, "showWindow:", window, 4.0);
    win
}

/// The window is closing: put its file down, and let its page go.
pub unsafe fn closed(window: Id) {
    let Some(w) = of_window(window) else { return };
    WINDOWS.with(|all| all.borrow_mut().retain(|o| !Rc::ptr_eq(o, &w)));
    (w.server.stop)();
}

impl Win {
    /// Run JavaScript in the page; nothing comes back.
    pub fn eval(&self, js: &str) {
        unsafe {
            send!(self.web, "evaluateJavaScript:completionHandler:", ns(js); Id, NIL; Id => ());
        }
    }

    /// Call one of the page's functions for its host (gui/native.js).
    pub fn tell(&self, function: &str, with: &Json) {
        self.eval(&format!("window.repxHost?.{function}({with})"));
    }

    fn load(&self) {
        self.loading.set(true);
        unsafe {
            let url = send!(class("NSURL"), "URLWithString:", ns(&self.server.url); Id => Id);
            let request = send!(class("NSURLRequest"), "requestWithURL:", url; Id => Id);
            send!(self.web, "loadRequest:", request; Id => Id);
        }
    }

    /// Show the window, once.
    pub fn show(&self) {
        if self.shown.replace(true) {
            return;
        }
        unsafe {
            // A check runs behind everything, and never takes the keyboard.
            if super::checking() {
                send!(self.window, "orderBack:", NIL; Id => ());
            } else {
                send!(self.window, "makeKeyAndOrderFront:", NIL; Id => ());
                send!(app(), "activateIgnoringOtherApps:", 1i8; i8 => ());
            }
        }
    }

    /// The page has its theme: the window takes its colour and shows.
    pub fn look(&self, bg: &str, dark: bool) {
        let hex = |i: usize| {
            bg.get(i..i + 2)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
        };
        unsafe {
            if let (7, Some(r), Some(g), Some(b)) = (bg.len(), hex(1), hex(3), hex(5)) {
                send!(self.window, "setBackgroundColor:", colour((r, g, b)); Id => ());
            }
            let name = if dark {
                "NSAppearanceNameDarkAqua"
            } else {
                "NSAppearanceNameAqua"
            };
            let look = send!(class("NSAppearance"), "appearanceNamed:", ns(name); Id => Id);
            send!(self.window, "setAppearance:", look; Id => ());
        }
        self.show();
    }

    /// The page has started: give it what was waiting.
    pub fn started(&self) {
        self.ready.set(true);
        let files = self.waiting.take();
        if !files.is_empty() {
            self.open(&files);
        }
    }

    /// Open files by their paths. The page asks its server for each with a
    /// word good for that one file, once.
    pub fn open(&self, paths: &[String]) {
        if !self.ready.get() {
            self.waiting.borrow_mut().extend_from_slice(paths);
            return;
        }
        let files = paths
            .iter()
            .map(|p| {
                let name = p.rsplit('/').next().unwrap_or(p);
                Json::Object(vec![
                    ("name".into(), Json::str(name)),
                    ("grant".into(), Json::str((self.server.grant)(p))),
                ])
            })
            .collect();
        self.tell("open", &Json::Array(files));
    }

    /// Whether the window can close now. If the page is up it is asked, and
    /// closes the window itself; one that has stopped answering can't hold it.
    pub fn may_close(&self) -> bool {
        let stuck = self.asked.get().is_some_and(|t| t.elapsed().as_secs() >= 2);
        if !self.ready.get() || stuck {
            return true;
        }
        self.asked.set(self.asked.get().or(Some(Instant::now())));
        self.tell("close", &Json::U64(all().len() as u64));
        false
    }

    /// Load the page again after the process that draws it ended, unless that
    /// keeps happening.
    pub fn recover(&self) {
        self.ready.set(false);
        let mut ends = self.ends.borrow_mut();
        ends.retain(|t| t.elapsed().as_secs() < 60);
        ends.push(Instant::now());
        if ends.len() <= 3 {
            self.loading.set(true);
            unsafe { send!(self.web, "reload" => Id) };
            return;
        }
        ends.clear();
        drop(ends);
        unsafe {
            let alert = new("NSAlert");
            send!(alert, "setMessageText:", ns("The window's page keeps stopping"); Id => ());
            let more = "Your names, comments and types are saved. Close the window and open the file again.";
            send!(alert, "setInformativeText:", ns(more); Id => ());
            if !super::checking() {
                send!(alert, "beginSheetModalForWindow:completionHandler:",
                    self.window; Id, NIL; Id => ());
            }
        }
    }
}
