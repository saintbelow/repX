//! `repx serve`: the web UI plus remX over a same-origin API, on loopback.
//!
//! Serves the `site/` directory and, beside it:
//!
//! - `GET  /api/remx` — engine status (loading / ready / none, model, tier)
//! - `POST /api/remx/chat` — `{messages:[{role,content}], max_tokens?,
//!   temperature?, hash?}` → NDJSON stream of `{"prefill":[done,total]}`,
//!   `{"t":"text"}`, then `{"done":{…stats}}` or `{"error":"…"}`
//! - `GET  /api/remx/memory?q=…&hash=…` — recalled notes
//! - `POST /api/remx/remember` — `{text, question?, file?, hash?}`
//!
//! Hand-rolled HTTP/1.1 (one request per connection), no dependencies.
//! It binds 127.0.0.1 only, and every API call must carry a loopback `Host`
//! (no DNS rebinding) and, if the browser sends one, a same-origin `Origin`;
//! POSTs must be `application/json`, which a cross-site form can't send
//! without a CORS preflight this server never approves.

use crate::{design, remx_cmd, Args};
use remx::chat::{Message, Role};
use repx_assist::local::{Event, Local};
use repx_assist::memory::{Memory, Note};
use repx_assist::prompt::{self, REMX_SYSTEM};
use repx_core::Json;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};

enum Engine {
    None(String),
    Loading(String),
    Ready(Arc<Local>),
    Failed(String),
}

struct Server {
    site: Option<PathBuf>,
    port: u16,
    engine: Mutex<Engine>,
    memory: Mutex<Memory>,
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
    let spec = remx_cmd::model_spec(args);
    let state = Arc::new(Server {
        site: site.clone(),
        port,
        atlas_locks: [Mutex::new(()), Mutex::new(()), Mutex::new(())],
        engine: Mutex::new(Engine::Loading(spec.clone())),
        memory: Mutex::new(Memory::load(&Memory::default_path())),
    });
    println!(
        "{} http://127.0.0.1:{port}/  {}",
        design::paint("accent", "repx serve →"),
        design::paint(
            "muted",
            &format!(
                "(site: {}, remX: {spec}; loopback only, Ctrl-C to stop)",
                site.as_ref()
                    .map_or_else(|| "none — API only".into(), |s| s.display().to_string())
            )
        )
    );
    // Load the model in the background so the page is up immediately.
    if args.no_model {
        *state.engine.lock().unwrap() = Engine::None("started with --no-model".into());
    } else {
        let st = state.clone();
        let threads = args.threads;
        let ctx = args.ctx;
        let max = args.max;
        std::thread::spawn(move || {
            let a = Args {
                threads,
                ctx,
                max,
                ..Args::default()
            };
            let e = match remx::catalog::resolve(&spec) {
                Err(e) => Engine::None(e),
                Ok(_) => match remx_cmd::load(&a, &spec) {
                    Ok(l) => {
                        eprintln!(
                            "{} {}",
                            design::paint_err("accent", "remX ready:"),
                            l.rx.describe()
                        );
                        Engine::Ready(Arc::new(l))
                    }
                    Err(e) => Engine::Failed(e),
                },
            };
            *st.engine.lock().unwrap() = e;
        });
    }
    for conn in listener.incoming() {
        let Ok(stream) = conn else { continue };
        let st = state.clone();
        std::thread::spawn(move || {
            let _ = handle(&st, stream);
        });
    }
    ExitCode::SUCCESS
}

struct Request {
    method: String,
    path: String,
    query: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Request {
    fn header(&self, k: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(h, _)| h == k)
            .map(|(_, v)| v.as_str())
    }
}

fn read_request(stream: &TcpStream) -> std::io::Result<Option<Request>> {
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
    if len > 4 << 20 {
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

fn respond(s: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) -> std::io::Result<()> {
    write!(
        s,
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    s.write_all(body)
}

fn json(s: &mut TcpStream, status: &str, j: &Json) -> std::io::Result<()> {
    respond(s, status, "application/json", j.to_string().as_bytes())
}

fn error(s: &mut TcpStream, status: &str, msg: &str) -> std::io::Result<()> {
    json(
        s,
        status,
        &Json::Object(vec![("error".into(), Json::str(msg))]),
    )
}

/// Loopback Host (blocks DNS rebinding) and, when present, a same-origin
/// Origin (blocks other sites driving the model from the user's browser).
fn same_origin(st: &Server, req: &Request) -> bool {
    let ok_host =
        |h: &str| h == format!("127.0.0.1:{}", st.port) || h == format!("localhost:{}", st.port);
    let host_ok = req.header("host").is_some_and(ok_host);
    let origin_ok = req
        .header("origin")
        .map_or(true, |o| o.strip_prefix("http://").is_some_and(ok_host));
    host_ok && origin_ok
}

fn handle(st: &Server, mut s: TcpStream) -> std::io::Result<()> {
    let Some(req) = read_request(&s)? else {
        return Ok(());
    };
    if req.path.starts_with("/api/") {
        if !same_origin(st, &req) {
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
            ("GET", "/api/remx") => json(&mut s, "200 OK", &status(st)),
            ("POST", "/api/remx/chat") => chat(st, &req, &mut s),
            ("GET", "/api/remx/memory") => memory(st, &req, &mut s),
            ("POST", "/api/remx/remember") => remember(st, &req, &mut s),
            _ => error(&mut s, "404 Not Found", "no such API"),
        };
    }
    if req.method != "GET" && req.method != "HEAD" {
        return error(&mut s, "405 Method Not Allowed", "GET only");
    }
    static_file(st, &req, &mut s)
}

fn status(st: &Server) -> Json {
    let e = st.engine.lock().unwrap();
    let mut f = vec![
        ("engine".into(), Json::str("remX")),
        ("version".into(), Json::str(env!("CARGO_PKG_VERSION"))),
    ];
    match &*e {
        Engine::None(why) => f.extend([
            ("state".into(), Json::str("none")),
            ("reason".into(), Json::str(why.clone())),
        ]),
        Engine::Loading(spec) => f.extend([
            ("state".into(), Json::str("loading")),
            ("model".into(), Json::str(spec.clone())),
        ]),
        Engine::Failed(why) => f.extend([
            ("state".into(), Json::str("error")),
            ("reason".into(), Json::str(why.clone())),
        ]),
        Engine::Ready(l) => {
            let c = &l.rx.model.cfg;
            f.extend([
                ("state".into(), Json::str("ready")),
                ("model".into(), Json::str(l.label.clone())),
                ("describe".into(), Json::str(l.rx.describe())),
                ("tier".into(), Json::str(l.tier.name())),
                ("params".into(), Json::U64(c.params)),
                ("active_params".into(), Json::U64(c.active_params)),
                ("arch".into(), Json::str(c.arch.clone())),
                ("quant".into(), Json::str(c.quant.clone())),
                (
                    "threads".into(),
                    Json::U64(l.rx.model.pool.threads() as u64),
                ),
            ]);
        }
    }
    Json::Object(f)
}

fn chunk(s: &mut TcpStream, line: &Json) -> std::io::Result<()> {
    let body = format!("{line}\n");
    write!(s, "{:x}\r\n{body}\r\n", body.len())?;
    s.flush()
}

fn chat(st: &Server, req: &Request, s: &mut TcpStream) -> std::io::Result<()> {
    let local = match &*st.engine.lock().unwrap() {
        Engine::Ready(l) => l.clone(),
        Engine::Loading(m) => {
            return error(
                s,
                "503 Service Unavailable",
                &format!("remX is still loading {m}"),
            )
        }
        Engine::None(w) | Engine::Failed(w) => return error(s, "503 Service Unavailable", w),
    };
    let Ok(body) = Json::parse(&String::from_utf8_lossy(&req.body)) else {
        return error(s, "400 Bad Request", "body is not JSON");
    };
    let mut msgs: Vec<Message> = Vec::new();
    for m in body.get("messages").and_then(Json::as_array).unwrap_or(&[]) {
        let role = match m.get("role").and_then(Json::as_str) {
            Some("system") => Role::System,
            Some("assistant") => Role::Assistant,
            Some("user") => Role::User,
            _ => {
                return error(
                    s,
                    "400 Bad Request",
                    "role must be system, user, or assistant",
                )
            }
        };
        let content = m
            .get("content")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();
        msgs.push(Message::new(role, content));
    }
    let Some(last_user) = msgs
        .iter()
        .rev()
        .find(|m| m.role == Role::User)
        .map(|m| m.content.clone())
    else {
        return error(s, "400 Bad Request", "no user message");
    };
    // The page may supply the system prompt (a file's rules); otherwise
    // remX's persona. Either way the analyst's memory is appended here.
    let hash = body.get("hash").and_then(Json::as_str).map(str::to_string);
    let mem = st
        .memory
        .lock()
        .unwrap()
        .context(&last_user, hash.as_deref(), 2500);
    if msgs.first().is_some_and(|m| m.role == Role::System) {
        msgs[0].content = prompt::with_memory(&msgs[0].content, &mem);
    } else {
        msgs.insert(
            0,
            Message::new(Role::System, prompt::with_memory(REMX_SYSTEM, &mem)),
        );
    }
    let mut params = local.params.clone();
    if let Some(n) = body.get("max_tokens").and_then(Json::as_u64) {
        params.max_tokens = (n as usize).clamp(1, 8192);
    }
    if let Some(t) = body.get("temperature").and_then(|j| match j {
        Json::F64(f) => Some(*f),
        Json::U64(u) => Some(*u as f64),
        _ => None,
    }) {
        params.sampler.temperature = t.clamp(0.0, 2.0) as f32;
    }
    write!(
        s,
        "HTTP/1.1 200 OK\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n"
    )?;
    let mut alive = true;
    let result = local.stream_with(&msgs, &params, &mut |e| {
        let line = match e {
            Event::Prefill { done, total } => Json::Object(vec![(
                "prefill".into(),
                Json::Array(vec![Json::U64(done as u64), Json::U64(total as u64)]),
            )]),
            Event::Text(t) => Json::Object(vec![("t".into(), Json::str(t))]),
        };
        // A closed tab stops generation.
        alive = chunk(s, &line).is_ok();
        alive
    });
    if alive {
        let end = match result {
            Ok((_, stats)) => Json::Object(vec![(
                "done".into(),
                Json::Object(vec![
                    (
                        "prompt_tokens".into(),
                        Json::U64(stats.prompt_tokens as u64),
                    ),
                    (
                        "cached_tokens".into(),
                        Json::U64(stats.cached_tokens as u64),
                    ),
                    ("gen_tokens".into(), Json::U64(stats.gen_tokens as u64)),
                    ("prefill_ms".into(), Json::F64(stats.prefill_ms)),
                    ("decode_ms".into(), Json::F64(stats.decode_ms)),
                    ("stop".into(), Json::str(stats.stop)),
                    ("model".into(), Json::str(local.label.clone())),
                ]),
            )]),
            Err(e) => Json::Object(vec![("error".into(), Json::str(e.to_string()))]),
        };
        chunk(s, &end)?;
        write!(s, "0\r\n\r\n")?;
    }
    Ok(())
}

fn query_param(q: &str, key: &str) -> Option<String> {
    q.split('&').find_map(|kv| {
        let (k, v) = kv.split_once('=')?;
        (k == key).then(|| percent_decode(&v.replace('+', " ")))
    })
}

fn memory(st: &Server, req: &Request, s: &mut TcpStream) -> std::io::Result<()> {
    let q = query_param(&req.query, "q").unwrap_or_default();
    let hash = query_param(&req.query, "hash");
    let m = st.memory.lock().unwrap();
    let notes: Vec<&Note> = if q.is_empty() && hash.is_none() {
        m.notes.iter().rev().take(50).collect()
    } else {
        m.recall(&q, hash.as_deref(), 20)
    };
    let rows = notes
        .iter()
        .map(|n| {
            Json::Object(vec![
                ("id".into(), Json::U64(n.id)),
                (
                    "question".into(),
                    n.question.clone().map_or(Json::Null, Json::Str),
                ),
                ("text".into(), Json::str(n.text.clone())),
                ("file".into(), n.file.clone().map_or(Json::Null, Json::Str)),
            ])
        })
        .collect();
    json(
        s,
        "200 OK",
        &Json::Object(vec![
            ("notes".into(), Json::Array(rows)),
            ("total".into(), Json::U64(m.notes.len() as u64)),
        ]),
    )
}

fn remember(st: &Server, req: &Request, s: &mut TcpStream) -> std::io::Result<()> {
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
        question: get("question"),
        file: get("file"),
        hash: get("hash"),
    };
    match st.memory.lock().unwrap().add(note) {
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
