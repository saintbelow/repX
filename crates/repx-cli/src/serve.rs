//! `repx serve`: the web UI and its same-origin API, on loopback.
//!
//! Serves the `site/` directory and, beside it:
//!
//! - `GET  /api/status`: version
//! - `GET  /api/notes?q=…&hash=…`: the analyst's notes
//! - `POST /api/notes`: `{text, file?, hash?}`
//! - `GET  /api/atlas/…`: Malware Atlas feeds
//!
//! Hand-rolled HTTP/1.1 (one request per connection), no dependencies.
//! It binds 127.0.0.1 only, and every API call must carry a loopback `Host`
//! (no DNS rebinding) and, if the browser sends one, a same-origin `Origin`;
//! POSTs must be `application/json`, which a cross-site form can't send
//! without a CORS preflight this server never approves.

use crate::{design, Args};
use repx_assist::{Note, Notebook};
use repx_core::Json;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

struct Server {
    site: Option<PathBuf>,
    port: u16,
    notes: Mutex<Notebook>,
    atlas_locks: [Mutex<()>; 3],
}

pub fn run_serve(args: &Args) -> ExitCode {
    let port = args.port.unwrap_or(8000);
    let site = args.site.clone().map(PathBuf::from).or_else(|| {
        Path::new("site/index.html")
            .is_file()
            .then(|| PathBuf::from("site"))
    });
    let listener = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "{} 127.0.0.1:{port}: {e}",
                design::paint_err("err", "error:")
            );
            return ExitCode::FAILURE;
        }
    };
    let state = Arc::new(Server {
        site: site.clone(),
        port,
        atlas_locks: [Mutex::new(()), Mutex::new(()), Mutex::new(())],
        notes: Mutex::new(Notebook::open_default()),
    });
    println!(
        "{} http://127.0.0.1:{port}/  {}",
        design::paint("accent", "repx serve →"),
        design::paint(
            "muted",
            &format!(
                "(site: {}; loopback only, Ctrl-C to stop)",
                site.as_ref()
                    .map_or_else(|| "none — API only".into(), |s| s.display().to_string())
            )
        )
    );
    for conn in listener.incoming() {
        let Ok(stream) = conn else { continue };
        let st = state.clone();
        std::thread::spawn(move || {
            let _ = handle(&st, stream);
        });
    }
    ExitCode::SUCCESS
}

pub struct Request {
    pub method: String,
    pub path: String,
    pub query: String,
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Request {
    pub fn header(&self, k: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(h, _)| h == k)
            .map(|(_, v)| v.as_str())
    }
}

/// Read one request whose body is at most `max` bytes.
pub fn read_request(stream: &TcpStream, max: usize) -> std::io::Result<Option<Request>> {
    let mut r = BufReader::new(stream.try_clone()?);
    let mut line = String::new();
    if r.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let mut parts = line.split_whitespace();
    let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
        return Ok(None);
    };
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let mut headers = Vec::new();
    let mut total = 0;
    loop {
        let mut h = String::new();
        let n = r.read_line(&mut h)?;
        total += n;
        if n == 0 || h == "\r\n" || h == "\n" || total > 32 * 1024 {
            break;
        }
        if let Some((k, v)) = h.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    let len: usize = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    if len > max {
        return Ok(None);
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body)?;
    Ok(Some(Request {
        method: method.to_string(),
        path: path.to_string(),
        query: query.to_string(),
        headers,
        body,
    }))
}

pub fn respond(s: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) -> std::io::Result<()> {
    write!(
        s,
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    s.write_all(body)
}

pub fn json(s: &mut TcpStream, status: &str, j: &Json) -> std::io::Result<()> {
    respond(s, status, "application/json", j.to_string().as_bytes())
}

pub fn error(s: &mut TcpStream, status: &str, msg: &str) -> std::io::Result<()> {
    json(
        s,
        status,
        &Json::Object(vec![("error".into(), Json::str(msg))]),
    )
}

/// Loopback Host (blocks DNS rebinding) and, when present, a same-origin
/// Origin (blocks other sites from calling the API through the user's browser).
pub fn same_origin(port: u16, req: &Request) -> bool {
    let ok_host =
        |h: &str| h == format!("127.0.0.1:{}", port) || h == format!("localhost:{}", port);
    let host_ok = req.header("host").is_some_and(ok_host);
    let origin_ok = req
        .header("origin")
        .map_or(true, |o| o.strip_prefix("http://").is_some_and(ok_host));
    host_ok && origin_ok
}

fn handle(st: &Server, mut s: TcpStream) -> std::io::Result<()> {
    let Some(req) = read_request(&s, 4 << 20)? else {
        return Ok(());
    };
    if req.path.starts_with("/api/") {
        if !same_origin(st.port, &req) {
            return error(&mut s, "403 Forbidden", "cross-origin request refused");
        }
        if req.method == "POST"
            && !req
                .header("content-type")
                .is_some_and(|c| c.starts_with("application/json"))
        {
            return error(
                &mut s,
                "415 Unsupported Media Type",
                "send application/json",
            );
        }
        return match (req.method.as_str(), req.path.as_str()) {
            (
                "GET",
                "/api/atlas/sinkholes"
                | "/api/atlas/controllers"
                | "/api/atlas/claims"
                | "/api/atlas/sensor",
            ) => atlas(st, &req.path, &mut s),
            ("GET", path) if path.starts_with("/api/atlas/tag/") && path.len() <= 160 => {
                atlas(st, path, &mut s)
            }
            ("GET", "/api/status") => json(
                &mut s,
                "200 OK",
                &Json::Object(vec![(
                    "version".into(),
                    Json::str(env!("CARGO_PKG_VERSION")),
                )]),
            ),
            ("GET", "/api/notes") => list_notes(st, &req, &mut s),
            ("POST", "/api/notes") => add_note(st, &req, &mut s),
            _ => error(&mut s, "404 Not Found", "no such API"),
        };
    }
    if req.method != "GET" && req.method != "HEAD" {
        return error(&mut s, "405 Method Not Allowed", "GET only");
    }
    static_file(st, &req, &mut s)
}

pub fn query_param(q: &str, key: &str) -> Option<String> {
    q.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == key).then(|| percent_decode(&v.replace('+', " ")))
    })
}

fn list_notes(st: &Server, req: &Request, s: &mut TcpStream) -> std::io::Result<()> {
    let q = query_param(&req.query, "q").unwrap_or_default();
    let hash = query_param(&req.query, "hash");
    let book = st.notes.lock().unwrap();
    let hits: Vec<&Note> = if q.is_empty() && hash.is_none() {
        book.notes.iter().rev().take(50).collect()
    } else {
        book.recall(&q, hash.as_deref(), 20)
    };
    let rows = hits.iter().map(|n| n.to_json()).collect();
    json(
        s,
        "200 OK",
        &Json::Object(vec![
            ("notes".into(), Json::Array(rows)),
            ("total".into(), Json::U64(book.notes.len() as u64)),
        ]),
    )
}

fn add_note(st: &Server, req: &Request, s: &mut TcpStream) -> std::io::Result<()> {
    let Ok(body) = Json::parse(&String::from_utf8_lossy(&req.body)) else {
        return error(s, "400 Bad Request", "body is not JSON");
    };
    let get = |k: &str| body.get(k).and_then(Json::as_str).map(str::to_string);
    let Some(text) = get("text").filter(|t| !t.trim().is_empty()) else {
        return error(s, "400 Bad Request", "text is required");
    };
    let note = Note {
        id: 0,
        at: 0,
        text,
        file: get("file"),
        hash: get("hash"),
    };
    match st.notes.lock().unwrap().add(note) {
        Ok(id) => json(
            s,
            "200 OK",
            &Json::Object(vec![("id".into(), Json::U64(id))]),
        ),
        Err(e) => error(s, "500 Internal Server Error", &e.to_string()),
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Use the collector bundled at compile time, including when serving a custom site directory.
fn atlas(st: &Server, path: &str, stream: &mut TcpStream) -> std::io::Result<()> {
    let layer = percent_decode(path.trim_start_matches("/api/atlas/"));
    let _guard = match layer.as_str() {
        tag if tag.starts_with("tag/") => Some(st.atlas_locks[0].lock().unwrap()),
        "sinkholes" => Some(st.atlas_locks[0].lock().unwrap()),
        "claims" => Some(st.atlas_locks[1].lock().unwrap()),
        "controllers" => Some(st.atlas_locks[2].lock().unwrap()),
        _ => None,
    };
    let output = std::process::Command::new(if cfg!(windows) { "python" } else { "python3" })
        .args(["-I", "-c", include_str!("../../../tools/atlas.py"), &layer])
        .output();
    match output {
        Ok(out) if out.status.success() => {
            respond(stream, "200 OK", "application/json", &out.stdout)
        }
        _ => error(
            stream,
            "503 Service Unavailable",
            "Atlas collector unavailable. Check Python 3.8+ and the local cache directory.",
        ),
    }
}

fn mime(path: &Path) -> &'static str {
    match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "wasm" => "application/wasm",
        "json" => "application/json",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "txt" | "md" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn static_file(st: &Server, req: &Request, s: &mut TcpStream) -> std::io::Result<()> {
    let Some(root) = &st.site else {
        return respond(
            s,
            "404 Not Found",
            "text/plain",
            b"repx serve: no site directory (pass --site DIR)",
        );
    };
    let rel = percent_decode(req.path.trim_start_matches('/'));
    // No parent components, no absolute paths, no hidden files.
    if rel.split('/').any(|c| c == ".." || c.starts_with('.'))
        || rel.contains('\\')
        || rel.contains('\0')
    {
        return respond(s, "400 Bad Request", "text/plain", b"bad path");
    }
    let mut path = root.join(&rel);
    if path.is_dir() {
        path = path.join("index.html");
    }
    match std::fs::read(&path) {
        Ok(body) if req.method == "HEAD" => {
            write!(s, "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n", mime(&path), body.len())
        }
        Ok(body) => respond(s, "200 OK", mime(&path), &body),
        Err(_) => respond(s, "404 Not Found", "text/plain", b"not found"),
    }
}
