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
        .env("REPX_MEMORY", "/nonexistent/repx-memory.jsonl")
        // Nor may a test ask Claude on a developer's account.
        .env("REPX_SETTINGS", "/nonexistent/repx/settings.json")
        .env("REPX_BRAIN", "/nonexistent/repx/brain.bin")
        .env("ANTHROPIC_BASE_URL", "http://127.0.0.1:9")
        .env_remove("ANTHROPIC_API_KEY")
        .env_remove("ANTHROPIC_AUTH_TOKEN");
    for (k, v) in env {
        c.env(k, v);
    }
    c.output().expect("spawn repx")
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
    assert!(!s.contains("packer-upx"), "self-reported: {s}");
    // On Windows repx does use a shell: `cmd /C start` opens the browser.
    if !cfg!(windows) {
        assert!(!s.contains("ind-shell"), "self-reported: {s}");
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
    // Not code, and not claimed to be.
    let o = repx(&["disasm", concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml")]);
    assert!(!o.status.success());
    let e = String::from_utf8_lossy(&o.stderr);
    assert!(e.contains("no native code to analyze"), "{e}");

    let o = repx(&["disasm", FIXTURE, "--func", "nope"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("no function \"nope\""));

    let o = repx(&["disasm", WASM, "--func", "nope"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("no function \"nope\""));

    let o = repx(&["callgraph", WASM, "--func", "99"]);
    assert!(!o.status.success());
}

/// An empty scratch dir of this test process's own.
fn scratch(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("repx-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn explain_reports_findings_as_text_and_json() {
    let s = stdout(&repx(&["explain", FIXTURE]));
    assert!(s.contains("relocatable-object"), "{s}");
    let j = stdout(&repx(&["explain", FIXTURE, "--json"]));
    let v = repx_core::Json::parse(&j).expect("one JSON document");
    let f = v
        .get("findings")
        .and_then(repx_core::Json::as_array)
        .unwrap();
    assert!(f
        .iter()
        .any(|x| x.get("id").and_then(repx_core::Json::as_str) == Some("relocatable-object")));
}

#[test]
fn model_commands_are_gone() {
    for c in ["models", "pull"] {
        let o = repx(&[c]);
        assert!(!o.status.success());
        assert!(String::from_utf8_lossy(&o.stderr).contains("unknown command"));
    }
}

#[test]
fn notes_are_saved_searched_and_deleted() {
    let d = scratch("notes");
    let file = d.join("notes.jsonl");
    let env = [("REPX_NOTES", file.to_str().unwrap())];
    let ok = |a: &[&str]| assert!(repx_env(a, &env).status.success(), "{a:?}");
    ok(&["note", "func", "280", "is", "the", "license", "check"]);
    ok(&["note", "uses BoringSSL", "--file", FIXTURE]);
    let l = stdout(&repx_env(&["notes"], &env));
    assert!(l.contains("2 of 2") && l.contains("hello_x64.o"), "{l}");
    let q = stdout(&repx_env(&["notes", "license"], &env));
    assert!(q.contains("1 of 2") && q.contains("func 280"), "{q}");
    ok(&["notes", "--forget", "1"]);
    assert!(!repx_env(&["notes", "--forget", "1"], &env).status.success());
    assert!(stdout(&repx_env(&["notes", "--json"], &env)).contains("\"id\": 2"));
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn serve_is_same_origin_and_stays_inside_the_site() {
    use std::io::{Read, Write};
    let d = scratch("serve");
    let site = d.join("site");
    std::fs::create_dir_all(&site).unwrap();
    std::fs::write(site.join("index.html"), "<p>hi</p>").unwrap();
    std::fs::write(d.join("secret.txt"), "no").unwrap();
    let port = 20000 + (std::process::id() % 20000) as u16;
    let mut child = Command::new(env!("CARGO_BIN_EXE_repx"))
        .args(["serve", "--port", &port.to_string()])
        .args(["--site", site.to_str().unwrap()])
        .env("NO_COLOR", "1")
        .env("REPX_NOTES", d.join("notes.jsonl"))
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
    let post = |ctype: &str, body: &str, extra: &str| {
        req(format!("POST /api/notes HTTP/1.1\r\nHost: {host}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n{extra}\r\n{body}", body.len()))
    };
    let up = (0..100).any(|_| {
        let ok = std::net::TcpStream::connect(("127.0.0.1", port)).is_ok();
        if !ok {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        ok
    });
    let result = std::panic::catch_unwind(|| {
        assert!(up, "server never came up");
        assert!(get("/").contains("<p>hi</p>"));
        assert!(get("/../secret.txt").starts_with("HTTP/1.1 400"));
        assert!(get("/%2e%2e/secret.txt").starts_with("HTTP/1.1 400"));
        assert!(get("/api/status").contains(env!("CARGO_PKG_VERSION")));
        assert!(get("/api/remx").starts_with("HTTP/1.1 404"));
        let note = r#"{"text":"func 12 parses headers"}"#;
        // Other sites can't write through the user's browser...
        let x = post("application/json", note, "Origin: https://evil.example\r\n");
        assert!(x.starts_with("HTTP/1.1 403"), "{x}");
        // ...nor reach the API through a rebound DNS name...
        let r = req(format!(
            "GET /api/notes HTTP/1.1\r\nHost: evil.example:{port}\r\n\r\n"
        ));
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");
        // ...and a cross-site form post (text/plain) is refused.
        let f = post("text/plain", note, "");
        assert!(f.starts_with("HTTP/1.1 415"), "{f}");
        let m = post("application/json", note, "");
        assert!(m.contains("{\"id\":1}"), "{m}");
        assert!(get("/api/notes?q=headers").contains("func 12 parses headers"));
    });
    let _ = child.kill();
    let _ = child.wait();
    std::fs::remove_dir_all(d).unwrap();
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}

const FIX: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../repx-core/tests/fixtures/");

#[test]
fn native_code_is_disassembled_with_names_resolved() {
    // x86-64, x86 and AArch64 objects built from the same C source.
    for (file, call) in [
        ("hello_x64.o", "call"),
        ("hello_x86.o", "call"),
        ("hello_a64.o", "bl"),
    ] {
        let path = format!("{FIX}{file}");
        let s = stdout(&repx(&["disasm", &path, "--func", "main"]));
        assert!(s.starts_with("main @ 0x"), "{file}: {s}");
        // The relocated call to an undefined symbol carries its name.
        assert!(
            s.lines()
                .any(|l| l.contains(call) && l.contains("; printf")),
            "{file}: {s}"
        );
        assert!(
            s.lines().any(|l| l.trim_end().ends_with("ret")),
            "{file}: {s}"
        );
    }
}

#[test]
fn raw_code_needs_an_architecture() {
    let d = scratch("raw");
    let p = d.join("code.bin");
    // xor eax, eax; inc eax; ret
    std::fs::write(&p, [0x31, 0xc0, 0xff, 0xc0, 0xc3]).unwrap();
    let p = p.to_str().unwrap();
    assert!(!repx(&["disasm", p]).status.success());
    let s = stdout(&repx(&["disasm", p, "--arch", "x64", "--base", "0x400000"]));
    assert!(
        s.contains("400002  inc eax") && s.contains("400004  ret"),
        "{s}"
    );
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn gui_needs_its_token_and_its_own_origin() {
    use std::io::{BufRead, BufReader, Read, Write};
    let d = scratch("gui");
    let mut child = Command::new(env!("CARGO_BIN_EXE_repx"))
        .args(["gui", &format!("{FIX}mind_x64.o"), "--no-open"])
        .env("NO_COLOR", "1")
        .env("REPX_PROJECTS", &d)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let result = std::panic::catch_unwind(|| {
        let url = line
            .split_whitespace()
            .find(|w| w.starts_with("http://"))
            .expect(&line);
        let (host, token) = url
            .strip_prefix("http://")
            .unwrap()
            .split_once("/#")
            .unwrap();
        assert!(token.len() >= 32, "{token}");
        let send = |raw: String| -> String {
            let mut s = std::net::TcpStream::connect(host).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut out = Vec::new();
            let _ = s.read_to_end(&mut out);
            String::from_utf8_lossy(&out).into_owned()
        };
        let call = |body: &str, extra: &str| {
            send(format!("POST /api/workbench HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n{extra}Content-Length: {}\r\n\r\n{body}", body.len()))
        };
        let auth = format!("X-Repx-Token: {token}\r\n");
        let page = send(format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"));
        assert!(
            page.contains("200 OK") && page.contains("Open a program") && !page.contains(token)
        );
        for asset in ["app.js", "graph.js", "style.css"] {
            assert!(
                send(format!("GET /{asset} HTTP/1.1\r\nHost: {host}\r\n\r\n")).contains("200 OK"),
                "{asset}"
            );
        }
        let info = r#"{"do":"info"}"#;
        assert!(call(info, "").starts_with("HTTP/1.1 403"), "no token");
        assert!(
            call(info, "X-Repx-Token: guess\r\n").starts_with("HTTP/1.1 403"),
            "wrong token"
        );
        assert!(
            call(info, &format!("{auth}Origin: https://evil.example\r\n"))
                .starts_with("HTTP/1.1 403"),
            "other origin"
        );
        assert!(call(info, &auth).contains("\"arch\":\"x86-64\""));
        // A rename is kept on disk, so the next session and the TUI see it.
        let r = call(r#"{"do":"rename","addr":"0x400000","name":"fnv"}"#, &auth);
        assert!(r.contains("\"name\":\"fnv\""), "{r}");
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        let bad = "not a program";
        let o = send(format!("POST /api/open?name=x HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/octet-stream\r\n{auth}Content-Length: {}\r\n\r\n{bad}", bad.len()));
        assert!(o.contains("no native code"), "{o}");
        assert!(
            call(info, &auth).contains("mind_x64.o"),
            "a failed open keeps the current file"
        );
        let x = send(format!(
            "GET /api/export HTTP/1.1\r\nHost: {host}\r\n{auth}\r\n"
        ));
        assert!(x.contains("\u{7f}ELF"), "the exported file is the program");
    });
    let _ = child.kill();
    let _ = child.wait();
    std::fs::remove_dir_all(d).unwrap();
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}

#[test]
fn native_call_graph_follows_calls() {
    let f = format!("{FIX}mind_x64.o");
    let s = stdout(&repx(&["callgraph", &f, "--func", "start", "--depth", "1"]));
    for line in ["start → call_home", "start → run_it"] {
        assert!(s.contains(line), "{s}");
    }
    assert!(!s.contains("tree_sum"), "unrelated functions stay out: {s}");
    let j = stdout(&repx(&["callgraph", &f, "--json"]));
    let g = repx_core::Json::parse(&j).expect("JSON");
    assert!(
        g.get("nodes")
            .and_then(repx_core::Json::as_array)
            .is_some_and(|n| n.len() > 20),
        "{j}"
    );
}

#[test]
fn help_lists_every_command() {
    let h = stdout(&repx(&["help"]));
    for c in [
        "gui",
        "debug",
        "tui",
        "explain",
        "ask",
        "chat",
        "id",
        "info",
        "scan",
        "funcs",
        "disasm",
        "decompile",
        "cfg",
        "callgraph",
        "xrefs",
        "diff",
        "sections",
        "symbols",
        "strings",
        "hex",
        "graph",
        "members",
        "extract",
        "note",
        "notes",
        "serve",
    ] {
        assert!(
            h.split(|x: char| !x.is_alphanumeric()).any(|w| w == c),
            "help is missing {c}"
        );
    }
    assert!(
        h.lines().skip(8).all(|l| l.chars().count() <= 84),
        "help fits a terminal"
    );
}

/// Run `repx debug` with commands on stdin.
fn debug(args: &[&str], script: &str) -> Output {
    use std::io::Write;
    let mut c = Command::new(env!("CARGO_BIN_EXE_repx"))
        .arg("debug")
        .args(args)
        .env("NO_COLOR", "1")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("run repx");
    c.stdin
        .take()
        .expect("stdin")
        .write_all(script.as_bytes())
        .expect("write");
    c.wait_with_output().expect("wait")
}

#[test]
fn debugging_from_a_script() {
    let f = "../repx-core/tests/fixtures/mind_x64.o";
    let s = stdout(&debug(
        &[f, "--emulate", "tree_sum", "0"],
        "n\nr\nbk\nl\np\nc\n",
    ));
    assert!(s.contains("[emulated] ready to emulate"), "{s}");
    assert!(s.contains("stepped back") && s.contains("tree_sum("), "{s}");
    assert!(s.contains("rdi") && s.contains("flags:"), "{s}");
    assert!(s.contains("returned 0x0"), "{s}");
    for (args, script) in [
        (vec![f, "--emulate", "no_such_function"], ""),
        (vec![f, "--emulate", "tree_sum", "many"], ""),
        (vec![f, "--connect", "127.0.0.1:1"], ""),
        (vec![f, "--emulate", "tree_sum", "0"], "dance\n"),
    ] {
        assert!(!debug(&args, script).status.success(), "{args:?} {script}");
    }
}

/// Someone who answers like Anthropic does, on this computer. `replies` are
/// given to questions in turn: a status, and the body. Returns the address, and
/// every request as it came.
fn stand_in(
    replies: Vec<(u16, String)>,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    use std::io::{BufRead, BufReader, Read, Write};
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let at = format!("http://{}", l.local_addr().unwrap());
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let kept = seen.clone();
    std::thread::spawn(move || {
        let mut replies = replies.into_iter();
        for s in l.incoming() {
            let mut s = s.unwrap();
            let (mut head, mut r) = (String::new(), BufReader::new(s.try_clone().unwrap()));
            while r.read_line(&mut head).unwrap() > 2 {}
            let len = head.lines().find_map(|l| {
                l.to_lowercase()
                    .strip_prefix("content-length: ")?
                    .parse()
                    .ok()
            });
            let mut body = vec![0; len.unwrap_or(0)];
            r.read_exact(&mut body).unwrap();
            let asked = head.starts_with("POST");
            head += &String::from_utf8_lossy(&body);
            kept.lock().unwrap().push(head);
            let (status, body) = if asked {
                replies.next().expect("asked too often")
            } else {
                (200, "{}".into())
            };
            let _ = write!(
                s,
                "HTTP/1.1 {status} X\r\nconnection: close\r\ncontent-length: {}\r\n\r\n{body}",
                body.len()
            );
        }
    });
    (at, seen)
}

/// A reply as it comes over the wire.
fn events(block: &str, stop: &str) -> (u16, String) {
    let all = [
        r#"{"type":"message_start","message":{"model":"claude-opus-5-5","usage":{"input_tokens":5000}}}"#.to_string(),
        format!(r#"{{"type":"content_block_start","index":0,"content_block":{block}}}"#),
        r#"{"type":"content_block_stop","index":0}"#.to_string(),
        format!(r#"{{"type":"message_delta","delta":{{"stop_reason":"{stop}"}},"usage":{{"output_tokens":100}}}}"#),
        r#"{"type":"message_stop"}"#.to_string(),
    ];
    let each = all.iter().map(|e| format!("event: x\ndata: {e}\n\n"));
    (200, each.collect())
}

#[test]
fn claude_answers_only_when_it_was_switched_on() {
    const KEY: &str = "sk-ant-test-0123456789";
    let no = |s: u16, m: &str| {
        (
            s,
            format!(r#"{{"type":"error","error":{{"message":"{m}"}}}}"#),
        )
    };
    let (at, seen) = stand_in(vec![
        no(529, "Overloaded"),
        events(
            r#"{"type":"tool_use","id":"t","name":"overview","input":{}}"#,
            "tool_use",
        ),
        events(
            r#"{"type":"text","text":"It is a small test."}"#,
            "end_turn",
        ),
        no(401, "invalid x-api-key"),
    ]);
    let dir = scratch("claude");
    let settings = dir.join("settings.json");
    let run = |args: &[&str], input: &str, at: &str| {
        use std::io::Write;
        let mut c = Command::new(env!("CARGO_BIN_EXE_repx"));
        c.args(args)
            .env("NO_COLOR", "1")
            // Nothing called `ant` may be found and sign us in.
            .env("PATH", "/nonexistent")
            .env("REPX_SETTINGS", &settings)
            .env("REPX_BRAIN", dir.join("brain.bin"))
            .env("HOME", &dir)
            .env("USERPROFILE", &dir)
            .env("ANTHROPIC_BASE_URL", at)
            .env_remove("ANTHROPIC_API_KEY")
            .env_remove("ANTHROPIC_AUTH_TOKEN")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let mut child = c.spawn().unwrap();
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        let o = child.wait_with_output().unwrap();
        let all = stdout(&o) + &String::from_utf8_lossy(&o.stderr);
        assert!(!all.contains(KEY), "the key was shown: {all}");
        (o.status.success(), all)
    };
    let asked = || seen.lock().unwrap().len();

    // It can't be switched on without a sign-in, and having a key isn't enough.
    assert!(!run(&["claude", "on"], "", &at).0);
    let (ok, said) = run(&["claude", "key"], &format!("{KEY}\n"), &at);
    assert!(ok && said.contains("sent to Anthropic"), "{said}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(dir.join("claude.key")).unwrap();
        assert_eq!(m.permissions().mode() & 0o777, 0o600);
    }
    assert_eq!(asked(), 1);
    run(&["chat", FIXTURE], "what does this do?\n", &at);
    assert_eq!(asked(), 1, "it was asked while it was off");

    let (ok, said) = run(&["claude", "on"], "", &at);
    assert!(ok && said.contains("a few cents"), "{said}");
    let (_, said) = run(&["chat", FIXTURE], "what does this do?\n", &at);
    assert!(said.contains("It is a small test."), "{said}");
    assert!(said.contains("Looked the program over"), "{said}");
    assert!(said.contains("Claude Opus 5.5, about 4 cents"), "{said}");
    {
        let seen = seen.lock().unwrap();
        // Two checks of the key, one try that was refused, and two rounds.
        assert_eq!(seen.len(), 5);
        assert!(seen[0].starts_with("GET /v1/models/claude-opus-5-5 "));
        for r in &seen[2..] {
            assert!(r.starts_with("POST /v1/messages "), "{r}");
            let head = r.to_lowercase();
            for h in [
                "anthropic-version: 2026-10-21",
                "content-type: application/json",
                KEY,
            ] {
                assert!(head.contains(h), "{h}");
            }
        }
        assert!(seen[4].contains("tool_result"));
    }

    // Not in this run, whatever was chosen.
    let (_, said) = run(&["chat", FIXTURE, "--offline"], "who calls main?\n", &at);
    assert!(!said.contains("Claude"), "{said}");
    assert_eq!(asked(), 5);
    // Nobody there: the local model answers and says so.
    let (_, said) = run(
        &["chat", FIXTURE],
        "what does this do?\n",
        "http://127.0.0.1:9",
    );
    assert!(
        said.contains("A model on this computer answers instead"),
        "{said}"
    );
    // A sign-in that no longer works is said plainly.
    let (_, said) = run(&["chat", FIXTURE], "hello\n", &at);
    assert!(said.contains("didn't accept the sign-in"), "{said}");

    run(&["claude", "off"], "", &at);
    run(&["claude", "forget"], "", &at);
    let left: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|f| f.file_name().to_string_lossy().into_owned())
        .filter(|n| n.contains("claude"))
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");
}
