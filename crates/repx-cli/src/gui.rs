//! `repx gui [file]`: the graphical workspace.
//!
//! The page is built into this binary and talks to one endpoint that forwards
//! JSON to a [`Workbench`]. The server listens on loopback only. Every API
//! call needs the random token from the URL printed at startup, so other users
//! and programs on the machine can't read the open file, and the same-origin
//! checks from [`serve`](crate::serve) keep web pages out.

use crate::serve::{error, json, query_param, read_request, respond, same_origin, Request};
use crate::{design, native_cmd, settings, Args};
use repx_assist::project::Project;
use repx_assist::workspace::Workspace;
use repx_assist::Workbench;
use repx_core::Json;
use std::net::{TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const JS: &str = "text/javascript; charset=utf-8";
const CSS: &str = "text/css; charset=utf-8";

/// Each page file, served at its name, built into the binary.
macro_rules! assets {
    ($($name:literal: $kind:expr),* $(,)?) => {
        [$((concat!("/", $name), $kind, include_str!(concat!("../gui/", $name)))),*]
    };
}

const ASSETS: &[(&str, &str, &str)] = &assets![
    "index.html": "text/html; charset=utf-8",
    "app.js": JS,
    "work.js": JS,
    // What the page does for a desktop program's window.
    "native.js": JS,
    "native.css": CSS,
    "dock.js": JS,
    "debug.js": JS,
    // debugger: its windows and their styles
    "debugwin.js": JS,
    "debugwin.css": CSS,
    "graph.js": JS,
    "map.js": JS,
    "liquid.js": JS,
    "fluid.js": JS,
    "icons.js": JS,
    "menubar.js": JS,
    "radial.js": JS,
    "sound.js": JS,
    "sounds.js": JS,
    "theme.js": JS,
    "themes.js": JS,
    "style.css": CSS,
    "themes.css": CSS,
    "catalog.js": JS,
    "prefs.js": JS,
    "prefs.css": CSS,
    "project.js": JS,
    // Phase 1's windows.
    "views.js": JS,
    // formats: the File structure panel.
    "structure.js": JS,
    "structure.css": CSS,
    // Phase 4: the analyzers' windows.
    "analyzers.js": JS,
    // Phase 5: the script console's sandbox, and the tools.
    "script.html": "text/html; charset=utf-8",
    "tools.js": JS,
    // The console around the code: status band, telemetry and the overview board.
    "ops.js": JS,
    "board.js": JS,
    "ops.css": CSS,
    // Phase 6: the whole program as one listing.
    "program.js": JS,
    "program.css": CSS,
    // One place in full, in the Details panel.
    "here.js": JS,
    // Ghidra's table windows, and the table they share.
    "tables.js": JS,
    "table.js": JS,
    "table.css": CSS,
    // Parts of the workspace that keep to files of their own.
    "parts.js": JS,
];

/// For work on the page itself: `REPX_GUI_DIR` names a folder whose files are
/// served in place of the ones built in, so an edit shows without a build.
/// Only names in [`ASSETS`] are ever read from it.
fn page_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("REPX_GUI_DIR").map(Into::into)
}

/// Largest file the page can send.
const MAX_FILE: usize = 1 << 30;

struct Gui {
    port: u16,
    token: String,
    state: Mutex<State>,
    /// The page has asked for its settings: it is up and running.
    connected: AtomicBool,
    /// Files a desktop host lets the page open by path: a word for each, good once.
    grants: Mutex<Vec<(String, String)>>,
    /// Where the open file is, if it was opened by path. Kept apart from
    /// `state`, which is busy while a file is analyzed.
    at: Mutex<Option<String>>,
    /// The window has closed: stop listening.
    gone: AtomicBool,
}

impl Gui {
    fn is_at(&self, path: Option<String>) {
        *self.at.lock().unwrap_or_else(|e| e.into_inner()) = path;
    }
}

/// The open project, if any, and the open file.
struct State {
    bench: Option<Workbench>,
    project: Option<Workspace>,
}

/// 128 bits from the operating system, by way of the hasher keys std draws
/// from it.
pub(crate) fn token() -> String {
    use std::hash::{BuildHasher, Hasher};
    let word = || {
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
    };
    format!("{:016x}{:016x}", word(), word())
}

pub(crate) fn load(title: &str, bytes: &[u8], args: Option<&Args>) -> Result<Workbench, String> {
    let mut w = open_bench(title, bytes, args)?;
    w.attach(Project::open(w.hash()));
    Ok(w)
}

/// A file of a project, with the work kept in the project.
fn load_member(ws: &Workspace, hash: u64) -> Result<Workbench, String> {
    let m = ws.member(hash).ok_or("that file isn't in the project")?;
    let bytes = ws.read(hash)?;
    let mut w = open_bench(&m.title, &bytes, None)?;
    w.attach(ws.project(hash));
    Ok(w)
}

fn open_bench(title: &str, bytes: &[u8], args: Option<&Args>) -> Result<Workbench, String> {
    Ok(match args.and_then(|a| a.arch.as_deref().map(|n| (a, n))) {
        Some((a, n)) => Workbench::open_raw(
            title,
            bytes,
            native_cmd::arch_name(n)?,
            a.base.unwrap_or(0) as u64,
        )?,
        None => Workbench::open(title, bytes, args.and_then(|a| a.slice))?,
    })
}

fn base_name(path: &str) -> &str {
    path.rsplit(['/', '\\', '!'])
        .next()
        .filter(|n| !n.is_empty())
        .unwrap_or("program")
}

pub(crate) fn browse(url: &str) {
    let (program, first): (&str, &[&str]) = if cfg!(target_os = "macos") {
        ("open", &[])
    } else if cfg!(windows) {
        ("cmd", &["/C", "start", ""])
    } else {
        ("xdg-open", &[])
    };
    let quiet = std::process::Stdio::null;
    let _ = std::process::Command::new(program)
        .args(first)
        .arg(url)
        .stdin(quiet())
        .stdout(quiet())
        .stderr(quiet())
        .spawn();
}

pub fn run_gui(args: &Args) -> ExitCode {
    let served = match start(args) {
        Ok(s) => s,
        Err(code) => return code,
    };
    let url = served.url("");
    println!(
        "{} {url}  {}",
        design::paint("accent", "repx gui →"),
        design::paint("muted", "(this machine only; Ctrl-C to stop)")
    );
    if !args.no_open {
        browse(&url);
    }
    served.serve();
    ExitCode::SUCCESS
}

/// A workspace server, listening and ready to serve: `repx gui` serves it to a
/// browser, and `repx app` to a window of its own.
pub(crate) struct Served {
    listener: TcpListener,
    gui: Arc<Gui>,
}

impl Served {
    /// The page's address; `query` goes before the token, as `?desktop=1`.
    pub(crate) fn url(&self, query: &str) -> String {
        format!(
            "http://127.0.0.1:{}/{query}#{}",
            self.gui.port, self.gui.token
        )
    }

    /// Let the page open a file by its path. It asks with the word given back,
    /// which works once: the page itself can never name a path.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn granter(&self) -> impl Fn(&str) -> String + Send + Sync + 'static {
        let g = self.gui.clone();
        move |path| {
            let word = token();
            let mut all = g.grants.lock().unwrap_or_else(|e| e.into_inner());
            all.push((word.clone(), path.to_string()));
            word
        }
    }

    /// Where the open file is, if it was opened by path.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn path(&self) -> impl Fn() -> Option<String> + Send + Sync + 'static {
        let g = self.gui.clone();
        move || g.at.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Whether the page has started and called the server.
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    pub(crate) fn connected(&self) -> impl Fn() -> bool + Send + Sync + 'static {
        let g = self.gui.clone();
        move || g.connected.load(Ordering::Relaxed)
    }

    /// What to do when the window closes: put the file down, which ends a
    /// debugging session the way the debugger leaves a process.
    pub(crate) fn stopper(&self) -> impl Fn() + Send + Sync + 'static {
        let g = self.gui.clone();
        move || {
            let mut s = g.state.lock().unwrap_or_else(|e| e.into_inner());
            s.bench = None;
            s.project = None;
            g.gone.store(true, Ordering::Relaxed);
            // Wakes the listener, which then stops.
            let _ = TcpStream::connect(("127.0.0.1", g.port));
        }
    }

    /// Serve until the window closes or the process ends.
    pub(crate) fn serve(self) {
        for stream in self.listener.incoming().flatten() {
            if self.gui.gone.load(Ordering::Relaxed) {
                return;
            }
            let st = self.gui.clone();
            std::thread::spawn(move || {
                let _ = handle(&st, stream);
            });
        }
    }
}

/// Open the file or project `args` name, and listen on loopback.
pub(crate) fn start(args: &Args) -> Result<Served, ExitCode> {
    let fail = |m: String| {
        eprintln!("{} {m}", design::paint_err("err", "error:"));
        ExitCode::FAILURE
    };
    let project = match &args.project {
        None => None,
        Some(q) => match Workspace::find(q) {
            Ok(ws) => Some(ws),
            Err(e) => return Err(fail(e)),
        },
    };
    let mut at = None;
    let bench = match (args.at(1), &project) {
        (None, Some(ws)) => match ws.active.or_else(|| ws.files.first().map(|f| f.hash)) {
            Some(h) => match design::spin_while("analyzing", || load_member(ws, h)) {
                Ok(w) => Some(w),
                Err(e) => return Err(fail(e)),
            },
            None => None,
        },
        (None, None) => None,
        (Some(_), Some(_)) => {
            return Err(fail(
                "give a file or --project, not both; add files with `repx project add`".into(),
            ))
        }
        (Some(p), None) => {
            let bytes = match crate::archive_cmd::read(p) {
                Ok(b) => b,
                Err(e) => return Err(fail(e)),
            };
            match design::spin_while("analyzing", || load(base_name(p), &bytes, Some(args))) {
                Ok(mut w) => {
                    // A real file, not `archive!member`, can be run to debug it.
                    if let Ok(full) = std::fs::canonicalize(p) {
                        w.located(&full.to_string_lossy());
                        at = Some(full.to_string_lossy().into_owned());
                    }
                    Some(w)
                }
                Err(e) => return Err(fail(format!("{p}: {e}"))),
            }
        }
    };
    let want = args.port.unwrap_or(0);
    let listener = match TcpListener::bind(("127.0.0.1", want)) {
        Ok(l) => l,
        Err(e) => return Err(fail(format!("127.0.0.1:{want}: {e}"))),
    };
    let port = listener.local_addr().map_or(want, |a| a.port());
    let gui = Arc::new(Gui {
        port,
        token: token(),
        state: Mutex::new(State { bench, project }),
        connected: AtomicBool::new(false),
        grants: Mutex::default(),
        at: Mutex::new(at),
        gone: AtomicBool::new(false),
    });
    Ok(Served { listener, gui })
}

/// Compare without leaking how much matched.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

fn handle(st: &Gui, mut s: TcpStream) -> std::io::Result<()> {
    let Some(req) = read_request(&s, MAX_FILE)? else {
        return Ok(());
    };
    if !same_origin(st.port, &req) {
        return error(&mut s, "403 Forbidden", "cross-origin request refused");
    }
    let path = if req.path == "/" {
        "/index.html"
    } else {
        req.path.as_str()
    };
    if let Some((_, kind, body)) = ASSETS.iter().find(|a| a.0 == path && req.method == "GET") {
        // Only the script sandbox may be framed, and only by repX's page.
        let frames = if path == "/script.html" {
            "SAMEORIGIN"
        } else {
            "DENY"
        };
        let edited = page_dir().and_then(|d| std::fs::read(d.join(&path[1..])).ok());
        let body = edited.as_deref().unwrap_or(body.as_bytes());
        return crate::serve::respond_framed(&mut s, "200 OK", kind, body, frames);
    }
    if !req.path.starts_with("/api/") {
        return respond(&mut s, "404 Not Found", "text/plain", b"not found");
    }
    if !req
        .header("x-repx-token")
        .is_some_and(|t| same(t, &st.token))
    {
        return error(
            &mut s,
            "403 Forbidden",
            "open the address `repx gui` printed, including the part after #",
        );
    }
    api(st, &req, &mut s)
}

fn api(st: &Gui, req: &Request, s: &mut TcpStream) -> std::io::Result<()> {
    // A panic while analyzing one file must not take the server down.
    let mut state = st.state.lock().unwrap_or_else(|e| e.into_inner());
    let State { bench, project } = &mut *state;
    let typed = |t: &str| req.header("content-type").is_some_and(|c| c.starts_with(t));
    let body = || Json::parse(&String::from_utf8_lossy(&req.body)).ok();
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/gui") => {
            st.connected.store(true, Ordering::Relaxed);
            let mut j = settings::Choices::now().to_json();
            if let Json::Object(v) = &mut j {
                v.retain(|f| f.0 != "theme");
                v.push(("version".into(), Json::str(env!("CARGO_PKG_VERSION"))));
                let theme = settings::theme().map_or(Json::Null, |p| Json::str(p.id));
                v.push(("theme".into(), theme));
                v.push(("projects".into(), Json::Bool(true)));
            }
            json(s, "200 OK", &j)
        }
        ("POST", "/api/settings") if typed("application/json") => {
            let Some(r) = body() else {
                return error(s, "400 Bad Request", "body is not JSON");
            };
            match settings::Choices::read(&r).save() {
                Ok(()) => json(s, "200 OK", &Json::Object(vec![])),
                Err(e) => error(s, "200 OK", &e),
            }
        }
        ("POST", "/api/workbench") if typed("application/json") => {
            let Some(w) = bench.as_mut() else {
                return error(s, "200 OK", "no file is open");
            };
            let Some(r) = body() else {
                return error(s, "400 Bad Request", "body is not JSON");
            };
            let mut reply = w.call(&r);
            if w.take_edited() {
                if let Err(e) = w.project.save() {
                    reply = Json::Object(vec![(
                        "error".into(),
                        Json::str(format!("not saved to {}: {e}", w.project.path().display())),
                    )]);
                }
            }
            json(s, "200 OK", &reply)
        }
        ("POST", "/api/open") if typed("application/octet-stream") => {
            let mut name = query_param(&req.query, "name").unwrap_or_default();
            // A desktop host's window opens a file by path, with its word for it.
            let mut from = None;
            if let Some(word) = query_param(&req.query, "grant") {
                match granted(st, &word) {
                    Ok(path) => {
                        name = path.clone();
                        from = Some(path);
                    }
                    Err(e) => return error(s, "200 OK", &e),
                }
            }
            let read = match &from {
                Some(path) => read_file(path),
                None => Ok(std::borrow::Cow::Borrowed(&req.body[..])),
            };
            // With a project open, a file opened is a file added to it.
            let loaded = read.and_then(|bytes| match project.as_mut() {
                Some(ws) => ws
                    .add(base_name(&name), &bytes)
                    .and_then(|h| ws.set_active(h).map(|()| h))
                    .and_then(|h| load_member(ws, h)),
                None => load(base_name(&name), &bytes, None).map(|mut w| {
                    // It can be run where it is, to debug it.
                    if let Some(p) = &from {
                        w.located(p);
                    }
                    w
                }),
            });
            match loaded {
                Ok(mut w) => {
                    let info = w.call(&Json::Object(vec![("do".into(), Json::str("info"))]));
                    *bench = Some(w);
                    // A project keeps a copy of its own.
                    st.is_at(from.filter(|_| project.is_none()));
                    json(s, "200 OK", &info)
                }
                Err(e) => error(s, "200 OK", &e),
            }
        }
        ("GET", "/api/projects") => {
            let list = Workspace::list()
                .iter()
                .map(|w| summary(w, false))
                .collect();
            let reply = Json::Object(vec![
                ("projects".into(), Json::Array(list)),
                (
                    "current".into(),
                    project.as_ref().map_or(Json::Null, |w| summary(w, true)),
                ),
                (
                    "root".into(),
                    Json::str(repx_assist::workspace::root().display().to_string()),
                ),
                (
                    "open".into(),
                    bench
                        .as_ref()
                        .map_or(Json::Null, |w| Json::str(format!("0x{:016x}", w.hash()))),
                ),
            ]);
            json(s, "200 OK", &reply)
        }
        ("POST", "/api/project") if typed("application/json") => {
            let Some(r) = body() else {
                return error(s, "400 Bad Request", "body is not JSON");
            };
            match project_request(&r, bench, project) {
                Ok(j) => {
                    if project.is_some() || bench.is_none() {
                        st.is_at(None);
                    }
                    json(s, "200 OK", &j)
                }
                Err(e) => error(s, "200 OK", &e),
            }
        }
        // Quit from the page: end any debugging session the way the debugger
        // leaves a process, answer, then stop the server.
        ("POST", "/api/quit") if typed("application/json") => {
            *bench = None;
            *project = None;
            json(
                s,
                "200 OK",
                &Json::Object(vec![("quit".into(), Json::Bool(true))]),
            )?;
            println!(
                "{} quit from the workspace",
                design::paint("accent", "repx gui →")
            );
            std::thread::spawn(|| {
                std::thread::sleep(std::time::Duration::from_millis(200));
                std::process::exit(0);
            });
            Ok(())
        }
        ("GET", "/api/export") => match bench.as_ref() {
            Some(w) => respond(s, "200 OK", "application/octet-stream", w.export()),
            None => error(s, "404 Not Found", "no file is open"),
        },
        _ => error(s, "404 Not Found", "no such API"),
    }
}

/// The path a word was given for, which is then used up.
fn granted(st: &Gui, word: &str) -> Result<String, String> {
    let mut all = st.grants.lock().unwrap_or_else(|e| e.into_inner());
    let at = all.iter().position(|(w, _)| same(w, word));
    at.map(|i| all.swap_remove(i).1)
        .ok_or_else(|| "that file wasn't given to this window".into())
}

/// A file named by a desktop host, kept to what the page could send.
fn read_file(path: &str) -> Result<std::borrow::Cow<'static, [u8]>, String> {
    use std::io::Read;
    let wrong = |e: std::io::Error| format!("cannot read {path}: {e}");
    // Not a pipe or a device, which might never end.
    if !std::fs::metadata(path).map_err(wrong)?.is_file() {
        return Err(format!("{path} isn't a file"));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(wrong)?
        .take(MAX_FILE as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(wrong)?;
    if bytes.len() > MAX_FILE {
        return Err(format!("{path} is over {} MB", MAX_FILE >> 20));
    }
    Ok(bytes.into())
}

/// A project for the page: its name, folder and files.
fn summary(w: &Workspace, files: bool) -> Json {
    let hex = |v: u64| Json::str(format!("0x{v:016x}"));
    let mut v = vec![
        ("name".into(), Json::str(w.name.clone())),
        ("dir".into(), Json::str(w.dir.display().to_string())),
        ("count".into(), Json::U64(w.files.len() as u64)),
        ("created".into(), Json::U64(w.created)),
    ];
    if files {
        v.push((
            "files".into(),
            Json::Array(
                w.files
                    .iter()
                    .map(|f| {
                        Json::Object(vec![
                            ("title".into(), Json::str(f.title.clone())),
                            ("hash".into(), hex(f.hash)),
                            ("added".into(), Json::U64(f.added)),
                        ])
                    })
                    .collect(),
            ),
        ));
        v.push(("active".into(), w.active.map_or(Json::Null, hex)));
    }
    Json::Object(v)
}

/// Search every file of a project: `kind` is text (any case), bytes (a
/// pattern, ?? for any byte) or value (a number as code or data holds it).
fn search_all(ws: &Workspace, kind: &str, q: &str) -> Result<Json, String> {
    if q.is_empty() {
        return Err("give something to look for".into());
    }
    let pattern = if kind == "bytes" {
        Some(repx_core::search::Pattern::parse(q)?)
    } else {
        None
    };
    let value = if kind == "value" {
        let t = q.trim();
        Some(
            match t.strip_prefix("0x") {
                Some(h) => u64::from_str_radix(h, 16),
                None => t.parse(),
            }
            .map_err(|_| format!("{t} isn't a number"))?,
        )
    } else {
        None
    };
    let mut files = Vec::new();
    let mut total = 0;
    for m in &ws.files {
        let Ok(bytes) = ws.read(m.hash) else { continue };
        let Some(im) = repx_core::image::Image::load(&bytes) else {
            continue;
        };
        let hits: Vec<u64> = match (&pattern, value) {
            (Some(p), _) => repx_core::search::bytes(&im, p, 200),
            (_, Some(v)) => repx_core::search::value(&im, v, 200)
                .into_iter()
                .map(|h| h.0)
                .collect(),
            _ => repx_core::search::text(&im, q, true, 200)
                .into_iter()
                .map(|h| h.0)
                .collect(),
        };
        if hits.is_empty() {
            continue;
        }
        total += hits.len();
        files.push(Json::Object(vec![
            ("title".into(), Json::str(m.title.clone())),
            ("hash".into(), Json::str(format!("0x{:016x}", m.hash))),
            (
                "hits".into(),
                Json::Array(hits.iter().map(|a| Json::str(format!("0x{a:x}"))).collect()),
            ),
        ]));
    }
    Ok(Json::Object(vec![
        ("total".into(), Json::U64(total as u64)),
        ("files".into(), Json::Array(files)),
    ]))
}

/// `{"act":"new|open|switch|remove|rename|close", …}`.
fn project_request(
    r: &Json,
    bench: &mut Option<Workbench>,
    project: &mut Option<Workspace>,
) -> Result<Json, String> {
    let text = |k: &str| {
        r.get(k)
            .and_then(Json::as_str)
            .unwrap_or("")
            .trim()
            .to_string()
    };
    let hash = || {
        let h = text("hash");
        u64::from_str_radix(h.strip_prefix("0x").unwrap_or(&h), 16)
            .map_err(|_| "which file?".to_string())
    };
    let info = |w: &mut Workbench| w.call(&Json::Object(vec![("do".into(), Json::str("info"))]));
    let reply = |p: &Option<Workspace>, b: &mut Option<Workbench>| {
        Json::Object(vec![
            (
                "current".into(),
                p.as_ref().map_or(Json::Null, |w| summary(w, true)),
            ),
            ("info".into(), b.as_mut().map_or(Json::Null, info)),
        ])
    };
    match text("act").as_str() {
        // Every file of the project, searched at once.
        "search" => {
            let ws = project.as_ref().ok_or("no project is open")?;
            return search_all(ws, &text("kind"), &text("q"));
        }
        "new" => {
            let ws = Workspace::create(&text("name"))?;
            *bench = None;
            *project = Some(ws);
        }
        "open" => {
            let ws = Workspace::find(&text("dir"))?;
            *bench = match ws.active.or_else(|| ws.files.first().map(|f| f.hash)) {
                Some(h) => Some(load_member(&ws, h)?),
                None => None,
            };
            *project = Some(ws);
        }
        "switch" => {
            let ws = project.as_mut().ok_or("no project is open")?;
            let h = hash()?;
            *bench = Some(load_member(ws, h)?);
            ws.set_active(h)?;
        }
        "remove" => {
            let ws = project.as_mut().ok_or("no project is open")?;
            let h = hash()?;
            ws.remove(h)?;
            if bench.as_ref().is_some_and(|w| w.hash() == h) {
                *bench = match ws.active {
                    Some(a) => Some(load_member(ws, a)?),
                    None => None,
                };
            }
        }
        "rename" => project
            .as_mut()
            .ok_or("no project is open")?
            .rename(&text("name"))?,
        "close" => {
            *project = None;
            *bench = None;
        }
        a => return Err(format!("unknown project action {a:?}")),
    }
    Ok(reply(project, bench))
}
