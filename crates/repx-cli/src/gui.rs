//! `repx gui [file]`: the graphical workspace.
//!
//! The page is built into this binary and talks to one endpoint that forwards
//! JSON to a [`Workbench`]. The server listens on loopback only. Every API
//! call needs the random token from the URL printed at startup, so other users
//! and programs on the machine can't read the open file, and the same-origin
//! checks from [`serve`](crate::serve) keep web pages out.

use crate::serve::{error, json, query_param, read_request, respond, same_origin, Request};
use crate::{claude_cmd, design, native_cmd, settings, Args};
use repx_assist::project::Project;
use repx_assist::Workbench;
use repx_core::Json;
use std::net::{TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

const ASSETS: [(&str, &str, &str); 13] = [
    (
        "/",
        "text/html; charset=utf-8",
        include_str!("../gui/index.html"),
    ),
    (
        "/app.js",
        "text/javascript; charset=utf-8",
        include_str!("../gui/app.js"),
    ),
    (
        "/debug.js",
        "text/javascript; charset=utf-8",
        include_str!("../gui/debug.js"),
    ),
    (
        "/graph.js",
        "text/javascript; charset=utf-8",
        include_str!("../gui/graph.js"),
    ),
    (
        "/map.js",
        "text/javascript; charset=utf-8",
        include_str!("../gui/map.js"),
    ),
    (
        "/crew.js",
        "text/javascript; charset=utf-8",
        include_str!("../gui/crew.js"),
    ),
    (
        "/liquid.js",
        "text/javascript; charset=utf-8",
        include_str!("../gui/liquid.js"),
    ),
    (
        "/fluid.js",
        "text/javascript; charset=utf-8",
        include_str!("../gui/fluid.js"),
    ),
    (
        "/icons.js",
        "text/javascript; charset=utf-8",
        include_str!("../gui/icons.js"),
    ),
    (
        "/theme.js",
        "text/javascript; charset=utf-8",
        include_str!("../gui/theme.js"),
    ),
    (
        "/themes.js",
        "text/javascript; charset=utf-8",
        include_str!("../gui/themes.js"),
    ),
    (
        "/style.css",
        "text/css; charset=utf-8",
        include_str!("../gui/style.css"),
    ),
    (
        "/themes.css",
        "text/css; charset=utf-8",
        include_str!("../gui/themes.css"),
    ),
];

/// Largest file the page can send.
const MAX_FILE: usize = 1 << 30;

struct Gui {
    port: u16,
    token: String,
    bench: Mutex<Option<Workbench>>,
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
    let mut w = match args.and_then(|a| a.arch.as_deref().map(|n| (a, n))) {
        Some((a, n)) => Workbench::open_raw(
            title,
            bytes,
            native_cmd::arch_name(n)?,
            a.base.unwrap_or(0) as u64,
        )?,
        None => Workbench::open(title, bytes, args.and_then(|a| a.slice))?,
    };
    w.attach(Project::open(w.hash()));
    crate::knowledge_cmd::remember();
    Ok(w)
}

fn base_name(path: &str) -> &str {
    path.rsplit(['/', '\\', '!'])
        .next()
        .filter(|n| !n.is_empty())
        .unwrap_or("program")
}

fn browse(url: &str) {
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
    let fail = |m: String| {
        eprintln!("{} {m}", design::paint_err("err", "error:"));
        ExitCode::FAILURE
    };
    let bench = match args.at(1) {
        None => None,
        Some(p) => {
            let bytes = match crate::archive_cmd::read(p) {
                Ok(b) => b,
                Err(e) => return fail(e),
            };
            match design::spin_while("analyzing", || load(base_name(p), &bytes, Some(args))) {
                Ok(mut w) => {
                    // A real file, not `archive!member`, can be run to debug it.
                    if let Ok(full) = std::fs::canonicalize(p) {
                        w.located(&full.to_string_lossy());
                    }
                    Some(w)
                }
                Err(e) => return fail(format!("{p}: {e}")),
            }
        }
    };
    let want = args.port.unwrap_or(0);
    let listener = match TcpListener::bind(("127.0.0.1", want)) {
        Ok(l) => l,
        Err(e) => return fail(format!("127.0.0.1:{want}: {e}")),
    };
    let port = listener.local_addr().map_or(want, |a| a.port());
    // Two gigabytes take a moment; the window needn't wait.
    std::thread::spawn(|| {
        claude_cmd::refresh();
        // With Claude answering, this one is loaded only when it is needed.
        if !claude_cmd::on() {
            crate::brain_cmd::load();
        }
        crate::train_cmd::remember();
        crate::train_cmd::by_itself();
    });
    let st = Arc::new(Gui {
        port,
        token: token(),
        bench: Mutex::new(bench),
    });
    let url = format!("http://127.0.0.1:{port}/#{}", st.token);
    println!(
        "{} {url}  {}",
        design::paint("accent", "repx gui →"),
        design::paint("muted", "(this machine only; Ctrl-C to stop)")
    );
    if !args.no_open {
        browse(&url);
    }
    for stream in listener.incoming().flatten() {
        let st = st.clone();
        std::thread::spawn(move || {
            let _ = handle(&st, stream);
        });
    }
    ExitCode::SUCCESS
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
    if let Some((_, kind, body)) = ASSETS
        .iter()
        .find(|a| a.0 == req.path && req.method == "GET")
    {
        return respond(&mut s, "200 OK", kind, body.as_bytes());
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
    // This may wait for the internet, so it doesn't hold up the open file.
    if (req.method.as_str(), req.path.as_str()) == ("POST", "/api/claude") {
        let typed = req.header("content-type");
        let r = Json::parse(&String::from_utf8_lossy(&req.body)).ok();
        return match r.filter(|_| typed.is_some_and(|c| c.starts_with("application/json"))) {
            Some(r) => json(&mut s, "200 OK", &claude_cmd::request(&r)),
            None => error(&mut s, "400 Bad Request", "body is not JSON"),
        };
    }
    api(st, &req, &mut s)
}

fn api(st: &Gui, req: &Request, s: &mut TcpStream) -> std::io::Result<()> {
    // A panic while analyzing one file must not take the server down.
    let mut bench = st.bench.lock().unwrap_or_else(|e| e.into_inner());
    let typed = |t: &str| req.header("content-type").is_some_and(|c| c.starts_with(t));
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/gui") => {
            let mut j = settings::Choices::now().to_json();
            if let Json::Object(v) = &mut j {
                v.retain(|f| f.0 != "theme" && f.0 != "claude");
                v.push(("claude".into(), claude_cmd::state()));
                v.push(("version".into(), Json::str(env!("CARGO_PKG_VERSION"))));
                let brain =
                    repx_slm::brain::shared().map_or(Json::Null, |b| Json::str(b.name.clone()));
                v.push(("model".into(), brain));
                let learning = crate::train_cmd::progress().map_or(Json::Null, Json::U64);
                v.push(("learning".into(), learning));
                let (new, all) = repx_assist::lessons::count();
                v.push((
                    "lessons".into(),
                    Json::Array(vec![Json::U64(new as u64), Json::U64(all as u64)]),
                ));
                let theme = settings::theme().map_or(Json::Null, |p| Json::str(p.id));
                v.push(("theme".into(), theme));
            }
            json(s, "200 OK", &j)
        }
        ("POST", "/api/settings") if typed("application/json") => {
            let Ok(r) = Json::parse(&String::from_utf8_lossy(&req.body)) else {
                return error(s, "400 Bad Request", "body is not JSON");
            };
            // A page that was open for a while must not switch Claude on or off.
            let chosen = settings::Choices {
                claude: settings::Choices::now().claude,
                ..settings::Choices::read(&r)
            };
            match chosen.save() {
                Ok(()) => json(s, "200 OK", &Json::Object(vec![])),
                Err(e) => error(s, "200 OK", &e),
            }
        }
        ("POST", "/api/workbench") if typed("application/json") => {
            let Some(w) = bench.as_mut() else {
                return error(s, "200 OK", "no file is open");
            };
            let Ok(r) = Json::parse(&String::from_utf8_lossy(&req.body)) else {
                return error(s, "400 Bad Request", "body is not JSON");
            };
            let mut reply = w.call(&r);
            let edits = matches!(
                r.get("do").and_then(Json::as_str),
                Some("rename" | "comment")
            ) || matches!(r.get("act").and_then(Json::as_str), Some("approve"));
            if edits && reply.get("error").is_none() {
                if let Err(e) = w.project.save() {
                    reply = Json::Object(vec![(
                        "error".into(),
                        Json::str(format!("not saved to {}: {e}", w.project.path().display())),
                    )]);
                }
            }
            if r.get("act").and_then(Json::as_str) == Some("forget") {
                crate::knowledge_cmd::forget(r.get("name").and_then(Json::as_str));
            }
            crate::knowledge_cmd::keep();
            crate::train_cmd::touched();
            crate::train_cmd::keep();
            json(s, "200 OK", &reply)
        }
        ("POST", "/api/open") if typed("application/octet-stream") => {
            let name = query_param(&req.query, "name").unwrap_or_default();
            match load(base_name(&name), &req.body, None) {
                Ok(mut w) => {
                    let info = w.call(&Json::Object(vec![("do".into(), Json::str("info"))]));
                    *bench = Some(w);
                    json(s, "200 OK", &info)
                }
                Err(e) => error(s, "200 OK", &e),
            }
        }
        ("GET", "/api/export") => match bench.as_ref() {
            Some(w) => respond(s, "200 OK", "application/octet-stream", w.export()),
            None => error(s, "404 Not Found", "no file is open"),
        },
        _ => error(s, "404 Not Found", "no such API"),
    }
}
