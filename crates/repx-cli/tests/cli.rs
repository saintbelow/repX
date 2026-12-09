//! End-to-end tests that run the real `repx` binary (no third-party harness).

use std::process::{Command, Output};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../repx-core/tests/fixtures/hello_x64.o"
);

fn repx(args: &[&str]) -> Output {
    repx_env(args, &[])
}

/// Run repx with extra environment; models and memory are isolated from the
/// developer's own (no ~/.repx, no Ollama store).
fn repx_env(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_repx"));
    c.args(args)
        .env("NO_COLOR", "1")
        // Don't let a developer's model config leak into tests.
        .env_remove("REPX_ENDPOINT")
        .env_remove("REPX_MODEL")
        .env("REPX_MODELS", "/nonexistent/repx-models")
        .env("OLLAMA_MODELS", "/nonexistent/ollama")
        .env("REPX_MEMORY", "/nonexistent/repx-memory.jsonl");
    for (k, v) in env {
        c.env(k, v);
    }
    c.output().expect("spawn repx")
}

/// One-shot fake OpenAI-compatible server on an ephemeral loopback port.
fn fake_model(content: &str) -> (String, std::thread::JoinHandle<String>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body =
        format!(r#"{{"choices":[{{"message":{{"role":"assistant","content":{content:?}}}}}]}}"#);
    let handle = std::thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut req = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = s.read(&mut buf).unwrap();
            req.extend_from_slice(&buf[..n]);
            let t = String::from_utf8_lossy(&req);
            if let Some(h) = t.find("\r\n\r\n") {
                let len: usize = t
                    .lines()
                    .find_map(|l| l.strip_prefix("Content-Length: "))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                if req.len() >= h + 4 + len {
                    break;
                }
            }
            if n == 0 {
                break;
            }
        }
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        s.write_all(resp.as_bytes()).unwrap();
        String::from_utf8_lossy(&req).into_owned()
    });
    (format!("http://{addr}/v1"), handle)
}

/// A loopback URL with (almost certainly) nothing listening.
fn closed_endpoint() -> String {
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    format!("http://127.0.0.1:{port}/v1")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn info_shows_structure() {
    let o = repx(&["info", FIXTURE]);
    assert!(o.status.success());
    let s = stdout(&o);
    assert!(s.contains("format  : ELF"), "{s}");
    assert!(s.contains("arch    : x86-64"), "{s}");
    assert!(s.contains("sections:"), "{s}");
    assert!(s.contains("defined funcs"), "{s}");
}

#[test]
fn info_json_is_one_object_with_program() {
    let o = repx(&["info", FIXTURE, "--json"]);
    assert!(o.status.success());
    let s = stdout(&o);
    let t = s.trim();
    assert!(t.starts_with('{') && t.ends_with('}'), "{t}");
    assert!(t.contains("\"program\": {"), "{t}");
    assert!(t.contains("\"name\": \"main\""), "{t}");
}

#[test]
fn sections_and_symbols_list_real_entries() {
    let s = stdout(&repx(&["sections", FIXTURE]));
    assert!(s.contains(".text") && s.contains("r-x"), "{s}");

    let s = stdout(&repx(&["symbols", FIXTURE, "help"]));
    assert!(s.contains("helper"), "{s}");
    assert!(!s.contains("global_counter"), "filter leaked: {s}");
}

#[test]
fn strings_finds_the_probe_literal() {
    let s = stdout(&repx(&["strings", FIXTURE, "--min", "6"]));
    assert!(s.contains("repX elf probe"), "{s}");
}

#[test]
fn errors_exit_nonzero() {
    assert!(!repx(&["info"]).status.success()); // missing path
    assert!(!repx(&["info", "/definitely/not/here"]).status.success());
    assert!(!repx(&["info", FIXTURE, "--slice", "1"]).status.success()); // not fat
    assert!(!repx(&["no-such-command"]).status.success());
}

#[test]
fn explain_offline_reports_findings_without_contacting_a_model() {
    let o = repx(&["explain", FIXTURE, "--offline"]);
    assert!(o.status.success());
    let s = stdout(&o);
    assert!(s.contains("relocatable-object"), "{s}");
    assert!(
        !s.contains("assistant:"),
        "offline must not try a model: {s}"
    );
}

#[test]
fn explain_prompt_prints_and_sends_nothing() {
    // Point at a closed port: --prompt must succeed without connecting.
    let o = repx(&[
        "explain",
        FIXTURE,
        "--prompt",
        "--endpoint",
        &closed_endpoint(),
    ]);
    assert!(o.status.success());
    let s = stdout(&o);
    assert!(
        s.contains("=== system ===") && s.contains("FACTS (from repX static parsing)"),
        "{s}"
    );
    assert!(s.contains("<<<REPX_UNTRUSTED_DATA"), "{s}");
}

#[test]
fn explain_uses_model_and_reports_proposals() {
    let (endpoint, server) =
        fake_model("## Summary\nA tiny test object.\n## Proposals\n1. [annotate] main");
    let o = repx(&[
        "explain",
        FIXTURE,
        "--endpoint",
        &endpoint,
        "--model",
        "fake-1",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let s = stdout(&o);
    assert!(s.contains("assistant: fake-1 @ http://127.0.0.1:"), "{s}");
    assert!(s.contains("proposals only"), "{s}");
    assert!(s.contains("A tiny test object."), "{s}");
    let req = server.join().unwrap();
    assert!(req.contains("\"model\":\"fake-1\""), "{req}");
    assert!(
        req.contains("relocatable-object"),
        "findings must reach the model: {req}"
    );
}

#[test]
fn explain_json_includes_findings_and_assistant() {
    let (endpoint, _server) = fake_model("ok");
    let o = repx(&[
        "explain",
        FIXTURE,
        "--json",
        "--endpoint",
        &endpoint,
        "--model",
        "m",
    ]);
    assert!(o.status.success());
    let s = stdout(&o);
    assert!(s.contains("\"findings\": ["), "{s}");
    assert!(s.contains("\"id\": \"relocatable-object\""), "{s}");
    assert!(s.contains("\"text\": \"ok\""), "{s}");
}

#[test]
fn explain_degrades_gracefully_but_unanswered_questions_fail() {
    let ep = closed_endpoint();
    let o = repx(&["explain", FIXTURE, "--endpoint", &ep, "--model", "m"]);
    assert!(o.status.success(), "findings alone are still a success");
    assert!(stdout(&o).contains("unavailable"));

    let o = repx(&[
        "explain",
        FIXTURE,
        "--endpoint",
        &ep,
        "--model",
        "m",
        "--ask",
        "what is it?",
    ]);
    assert!(
        !o.status.success(),
        "an explicit question that went unanswered must fail"
    );
}

#[test]
fn explain_refuses_remote_endpoint_without_opt_in() {
    // 192.0.2.0/24 is TEST-NET-1: never routed, so even an accidental
    // connect attempt could not reach anyone.
    let o = repx(&[
        "explain",
        FIXTURE,
        "--endpoint",
        "http://192.0.2.1:11434/v1",
        "--model",
        "m",
    ]);
    assert!(stdout(&o).contains("refusing to send binary analysis to non-local host 192.0.2.1"));
}

#[test]
fn unknown_flags_are_rejected() {
    let o = repx(&["info", FIXTURE, "--jsn"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("unknown option --jsn"));
}

#[test]
fn id_does_not_identify_its_own_signature_table() {
    // The repx binary contains repX's whole signature table. Signatures are
    // stored masked, so running `repx id` on repx itself must not "find"
    // installers, packers, runtimes, or crypto tables in its own data.
    let me = env!("CARGO_BIN_EXE_repx");
    let o = repx(&["id", me, "--json"]);
    assert!(o.status.success());
    let s = stdout(&o);
    for kind in ["installer", "packer"] {
        assert!(
            !s.contains(&format!("\"kind\": \"{kind}\"")),
            "self-matched {kind}: {s}"
        );
    }
    // Crypto tables are found by structure, so a real one is a true positive:
    // optimized builds link a CRC-32 table from Rust's runtime libraries
    // (repX's own CRC code is bitwise). None of repX's crypto signatures
    // may match themselves, though.
    for name in ["AES", "SHA-", "MD5", "ChaCha", "Blowfish", "Base64"] {
        assert!(!s.contains(name), "self-matched {name}: {s}");
    }
    for name in [
        "\"Go\"",
        "Electron",
        "PyInstaller",
        "AutoIt",
        "single-executable",
    ] {
        assert!(!s.contains(name), "self-matched {name}: {s}");
    }
    assert!(
        s.contains("\"name\": \"Rust\""),
        "repx is a Rust binary: {s}"
    );
}

#[test]
fn id_and_hex_on_a_real_object() {
    let s = stdout(&repx(&["id", FIXTURE]));
    assert!(s.contains("[toolchain]") && s.contains("clang"), "{s}");
    assert!(s.contains("[next steps]"), "{s}");

    // Offsets accept hex, and the dump is labeled with its section.
    let o = repx(&["hex", FIXTURE, "--at", "0x40", "--len", "32"]);
    assert!(o.status.success());
    let out = stdout(&o);
    assert_eq!(out.lines().count(), 2, "{out}");
    assert!(out.starts_with("00000040  "), "{out}");
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("in section"),
        "label"
    );
    assert!(!repx(&["hex", FIXTURE, "--at", "0xffffff"]).status.success());
}

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../repx-core/tests/fixtures");

#[test]
fn graph_links_real_objects_in_every_format() {
    let main = format!("{FIXTURES}/graph_main_x64.o");
    let liba = format!("{FIXTURES}/graph_liba_x64.o");

    let s = stdout(&repx(&["graph", &main, &liba]));
    assert!(s.contains("2 file(s)"), "{s}");
    assert!(
        s.contains("graph_main_x64.o ─resolves→ graph_liba_x64.o  helper_add, helper_scale"),
        "{s}"
    );

    let json = stdout(&repx(&["graph", &main, &liba, "--format", "json"]));
    assert!(json.contains("\"repx_graph\": 1"), "{json}");
    assert!(json.contains("\"kind\": \"resolves\""), "{json}");

    let dot = stdout(&repx(&["graph", &main, &liba, "--format", "dot"]));
    assert!(dot.starts_with("digraph repx {"), "{dot}");

    let gml = stdout(&repx(&[
        "graph", &main, &liba, "--format", "graphml", "--detail",
    ]));
    assert!(
        gml.contains("<graphml") && gml.contains("<data key=\"kind\">section</data>"),
        "{gml}"
    );
}

#[test]
fn graph_walks_directories_and_skips_non_binaries() {
    let s = stdout(&repx(&["graph", FIXTURES]));
    // The fixtures dir holds .o files plus C sources, which are skipped.
    assert!(
        s.contains("graph_main_x64.o ─resolves→ graph_liba_x64.o"),
        "{s}"
    );
    assert!(s.contains("unrecognized file(s) in directories"), "{s}");
}

#[test]
fn graph_rejects_bad_input() {
    assert!(!repx(&["graph"]).status.success());
    assert!(!repx(&["graph", FIXTURE, "--format", "svg"])
        .status
        .success());
}

const WASM: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../repx-core/tests/fixtures/sample.wasm"
);

#[test]
fn explain_does_not_report_its_own_rules() {
    // The findings rules carry UPX/shell/URL needles; they are stored masked,
    // so repx explaining itself must not flag its own rule text.
    let me = env!("CARGO_BIN_EXE_repx");
    let o = repx(&["explain", me, "--offline"]);
    assert!(o.status.success());
    let s = stdout(&o);
    for id in ["packer-upx", "ind-shell"] {
        assert!(!s.contains(id), "self-reported {id}: {s}");
    }
}

#[test]
fn disasm_summarizes_a_module() {
    let o = repx(&["disasm", WASM]);
    assert!(o.status.success());
    let s = stdout(&o);
    assert!(s.contains("WebAssembly v1"), "{s}");
    assert!(s.contains("2 defined (2 decoded completely)"), "{s}");
    assert!(s.contains("env.log"), "{s}");
    assert!(s.contains("processed-by: rustc 1.91.1"), "{s}");
}

#[test]
fn disasm_func_prints_offsets_depth_and_call_targets() {
    for q in ["main", "2"] {
        let o = repx(&["disasm", WASM, "--func", q]);
        assert!(o.status.success());
        let s = stdout(&o);
        assert!(
            s.starts_with("(func $main (;2;) (type 2) (result i32)"),
            "{s}"
        );
        assert!(s.contains("  00000051  block (result i32)"), "{s}");
        // Nested one level inside the block.
        assert!(s.contains("  00000057    call 1 <add>"), "{s}");
        assert!(s.contains("  0000005f  call 0 <env.log>"), "{s}");
    }
}

#[test]
fn disasm_json_is_only_json() {
    let o = repx(&["disasm", WASM, "--json"]);
    assert!(o.status.success());
    let s = stdout(&o);
    let t = s.trim();
    assert!(t.starts_with('{') && t.ends_with('}'), "{s}");
    assert!(t.contains("\"decoded_completely\": 2"), "{s}");
    assert!(t.contains("\"callers\": 1"), "{s}");
}

#[test]
fn callgraph_in_every_format() {
    let s = stdout(&repx(&["callgraph", WASM]));
    assert!(s.contains("3 functions, 2 call edges"), "{s}");
    assert!(
        s.contains("main → add") && s.contains("main → env.log"),
        "{s}"
    );

    let dot = stdout(&repx(&[
        "callgraph",
        WASM,
        "--func",
        "add",
        "--depth",
        "1",
        "--format",
        "dot",
    ]));
    assert!(dot.starts_with("digraph repx {"), "{dot}");
    assert!(dot.contains("\"fn:2\" -> \"fn:1\""), "{dot}");
    assert!(
        !dot.contains("env.log"),
        "depth 1 from add excludes log: {dot}"
    );

    let json = stdout(&repx(&["callgraph", WASM, "--json"]));
    assert!(json.contains("\"kind\": \"calls\""), "{json}");
    assert!(json.contains("\"kind\": \"import\""), "{json}");

    let gml = stdout(&repx(&["callgraph", WASM, "--format", "graphml"]));
    assert!(gml.contains("<graphml"), "{gml}");
}

#[test]
fn disasm_is_honest_about_what_it_cannot_do() {
    let o = repx(&["disasm", FIXTURE]);
    assert!(!o.status.success());
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(e.contains("this is ELF") && e.contains("roadmap"), "{e}");

    let o = repx(&["disasm", WASM, "--func", "nope"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("no function \"nope\""));

    let o = repx(&["callgraph", WASM, "--func", "99"]);
    assert!(!o.status.success());
}

/// A scratch dir with the toy remX model in it.
fn toy_dir(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("repx-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("toy-moe.gguf"), remx::toy::model(true, 9)).unwrap();
    d
}

#[test]
fn models_lists_by_tier() {
    let d = toy_dir("models");
    let dir = d.to_str().unwrap();
    let s = stdout(&repx_env(&["models"], &[("REPX_MODELS", dir)]));
    assert!(s.contains("1 found"), "{s}");
    assert!(
        s.contains("nano") && s.contains("qwen3moe") && s.contains("toy-moe"),
        "{s}"
    );
    let j = stdout(&repx_env(&["models", "--json"], &[("REPX_MODELS", dir)]));
    assert!(
        j.contains("\"runnable\": true") && j.contains("\"default\": true"),
        "{j}"
    );
    let none = stdout(&repx(&["models"]));
    assert!(none.contains("0 found"), "{none}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn ask_streams_an_answer_and_explain_uses_remx() {
    let d = toy_dir("ask");
    let model = d.join("toy-moe.gguf");
    let m = model.to_str().unwrap();
    let o = repx(&[
        "ask", "what", "is", "this?", "--model", m, "--max", "6", "--seed", "1", "--temp", "0",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(
        e.contains("remX") && e.contains("read ") && e.contains("tok/s"),
        "{e}"
    );
    let j = stdout(&repx(&[
        "ask", "hi", "--model", m, "--max", "4", "--json", "--file", FIXTURE,
    ]));
    assert!(
        j.contains("\"answer\"") && j.contains("\"gen_tokens\""),
        "{j}"
    );
    // With a local model and no --endpoint, explain answers in-process.
    let x = stdout(&repx(&["explain", FIXTURE, "--model", m, "--max", "4"]));
    assert!(x.contains("assistant: remX · toy-moe.gguf"), "{x}");
    // No models at all: a clear message, not a crash.
    let n = repx(&["ask", "hi"]);
    assert!(!n.status.success());
    assert!(String::from_utf8_lossy(&n.stderr).contains("no models found"));
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn memory_is_taught_listed_forgotten_and_exported() {
    let d = toy_dir("mem");
    let mem = d.join("memory.jsonl");
    let env = [("REPX_MEMORY", mem.to_str().unwrap())];
    assert!(repx_env(
        &["remember", "func", "280", "is", "the", "license", "check"],
        &env
    )
    .status
    .success());
    assert!(
        repx_env(&["remember", "uses BoringSSL", "--file", FIXTURE], &env)
            .status
            .success()
    );
    let l = stdout(&repx_env(&["memory"], &env));
    assert!(
        l.contains("2 notes")
            && l.contains("#1")
            && l.contains("license check")
            && l.contains("hello_x64.o"),
        "{l}"
    );
    let out = d.join("sft.jsonl");
    let x = stdout(&repx_env(
        &["memory", "--export", out.to_str().unwrap()],
        &env,
    ));
    assert!(x.contains("exported 2 records"), "{x}");
    assert!(std::fs::read_to_string(&out)
        .unwrap()
        .contains("{\"text\":\"func 280 is the license check\"}"));
    assert!(repx_env(&["memory", "--forget", "1"], &env)
        .status
        .success());
    assert!(!repx_env(&["memory", "--forget", "1"], &env)
        .status
        .success());
    assert!(stdout(&repx_env(&["memory", "--json"], &env)).contains("\"id\": 2"));
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn serve_streams_remx_and_refuses_cross_origin() {
    use std::io::{Read, Write};
    let d = toy_dir("serve");
    let site = d.join("site");
    std::fs::create_dir_all(&site).unwrap();
    std::fs::write(site.join("index.html"), "<p>hi</p>").unwrap();
    std::fs::write(d.join("secret.txt"), "no").unwrap();
    let port = 20000 + (std::process::id() % 20000) as u16;
    let mut child = Command::new(env!("CARGO_BIN_EXE_repx"))
        .args([
            "serve",
            "--port",
            &port.to_string(),
            "--site",
            site.to_str().unwrap(),
            "--model",
            d.join("toy-moe.gguf").to_str().unwrap(),
            "--max",
            "5",
        ])
        .env("NO_COLOR", "1")
        .env("REPX_MEMORY", d.join("mem.jsonl"))
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let req = |raw: String| -> String {
        let mut s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(raw.as_bytes()).unwrap();
        let mut out = String::new();
        let _ = s.read_to_string(&mut out);
        out
    };
    let host = format!("127.0.0.1:{port}");
    let get = |path: &str| req(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n"));
    let post = |path: &str, body: &str, extra: &str| {
        req(format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{extra}\r\n{body}", body.len()))
    };
    // Wait for the server and the model.
    let mut ready = false;
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_ok()
            && get("/api/remx").contains("\"state\":\"ready\"")
        {
            ready = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let result = std::panic::catch_unwind(|| {
        assert!(ready, "server never became ready");
        assert!(get("/").contains("<p>hi</p>"));
        assert!(get("/../secret.txt").starts_with("HTTP/1.1 400"));
        assert!(get("/%2e%2e/secret.txt").starts_with("HTTP/1.1 400"));
        let chat = post(
            "/api/remx/chat",
            r#"{"messages":[{"role":"user","content":"hello"}],"temperature":0}"#,
            "",
        );
        assert!(
            chat.contains("200 OK")
                && chat.contains("{\"prefill\":[")
                && chat.contains("{\"done\":{"),
            "{chat}"
        );
        // Other sites can't drive the model from the user's browser…
        let x = post(
            "/api/remx/chat",
            r#"{"messages":[{"role":"user","content":"x"}]}"#,
            "Origin: https://evil.example\r\n",
        );
        assert!(x.starts_with("HTTP/1.1 403"), "{x}");
        // …nor reach it through a rebound DNS name…
        let r = req(format!(
            "GET /api/remx HTTP/1.1\r\nHost: evil.example:{port}\r\n\r\n"
        ));
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");
        // …and a form post (text/plain) is refused.
        let f = req(format!("POST /api/remx/chat HTTP/1.1\r\nHost: {host}\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nhi"));
        assert!(f.starts_with("HTTP/1.1 415"), "{f}");
        let m = post(
            "/api/remx/remember",
            r#"{"text":"func 12 parses headers"}"#,
            "",
        );
        assert!(m.contains("{\"id\":1}"), "{m}");
        assert!(get("/api/remx/memory?q=headers").contains("func 12 parses headers"));
    });
    let _ = child.kill();
    let _ = child.wait();
    std::fs::remove_dir_all(d).unwrap();
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}
