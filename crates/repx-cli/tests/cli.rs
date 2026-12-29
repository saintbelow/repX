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
        // Nor a developer's saved settings.
        .env("REPX_SETTINGS", "/nonexistent/repx/settings.json");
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
fn scan_does_not_report_its_own_rules() {
    // The findings rules carry UPX/shell/URL needles; they are stored masked,
    // so repx scanning itself must not flag its own rule text.
    let me = env!("CARGO_BIN_EXE_repx");
    let o = repx(&["scan", me]);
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
fn scan_reports_findings_as_text_and_json() {
    let s = stdout(&repx(&["scan", FIXTURE]));
    assert!(
        s.contains("relocatable-object") && s.contains("findings:"),
        "{s}"
    );
    // `info` stays short: no findings there.
    assert!(!stdout(&repx(&["info", FIXTURE])).contains("findings:"));
    let j = stdout(&repx(&["scan", FIXTURE, "--json"]));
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
    // repX is a structural tool: no models, chat, agents or notes.
    for c in [
        "models",
        "pull",
        "chat",
        "ask",
        "explain",
        "agent",
        "learn",
        "brain",
        "claude",
        "train",
        "knowledge",
        "note",
        "notes",
    ] {
        let o = repx(&[c]);
        assert!(!o.status.success());
        assert!(String::from_utf8_lossy(&o.stderr).contains("unknown command"));
    }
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
        req(format!("POST /api/status HTTP/1.1\r\nHost: {host}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n{extra}\r\n{body}", body.len()))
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
        let body = r#"{"a":1}"#;
        // Other sites can't call the API through the user's browser...
        let x = post("application/json", body, "Origin: https://evil.example\r\n");
        assert!(x.starts_with("HTTP/1.1 403"), "{x}");
        // ...nor reach it through a rebound DNS name...
        let r = req(format!(
            "GET /api/status HTTP/1.1\r\nHost: evil.example:{port}\r\n\r\n"
        ));
        assert!(r.starts_with("HTTP/1.1 403"), "{r}");
        // ...and a cross-site form post (text/plain) is refused.
        let f = post("text/plain", body, "");
        assert!(f.starts_with("HTTP/1.1 415"), "{f}");
        // There is nothing to write to.
        let m = post("application/json", body, "");
        assert!(m.starts_with("HTTP/1.1 404"), "{m}");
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
fn cpus_lists_the_decoders_and_raw_code_takes_any_of_them() {
    let s = stdout(&repx(&["cpus"]));
    assert!(
        s.contains("mipsel")
            && s.contains("Ghidra MIPS:LE:32:default")
            && s.contains("z180:LE:16:default"),
        "{s}"
    );
    let d = scratch("rawmips");
    let p = d.join("code.bin");
    // jr ra; nop, as big-endian MIPS
    std::fs::write(&p, [0x03, 0xe0, 0x00, 0x08, 0, 0, 0, 0]).unwrap();
    let p = p.to_str().unwrap();
    let s = stdout(&repx(&["disasm", p, "--arch", "mips", "--base", "0x1000"]));
    assert!(s.contains("1000  jr ra") && s.contains("1004  nop"), "{s}");
    // A Ghidra language id names a CPU too.
    let s = stdout(&repx(&["disasm", p, "--arch", "MIPS:BE:32:default"]));
    assert!(s.contains("jr ra"), "{s}");
    assert!(!repx(&["disasm", p, "--arch", "no-such-cpu"])
        .status
        .success());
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
        "cpus",
        "sections",
        "symbols",
        "strings",
        "hex",
        "graph",
        "members",
        "extract",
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

#[test]
fn x64dbg_commands_at_the_debug_prompt() {
    let f = "../repx-core/tests/fixtures/mind_x64.o";
    let s = stdout(&debug(
        &[f, "--emulate", "checksum", "0x400000", "5"],
        "bp checksum+0x20, $hits == 2\nbplog checksum+0x20, rcx={d:rcx}\nrun\n? rsi\nrax = 7\nlog {rax}\nbplist\nhelp\n",
    ));
    assert!(s.contains("breakpoint 0 at 0x400060"), "{s}");
    assert!(s.contains("rcx=0") && s.contains("rcx=1"), "log text: {s}");
    assert!(s.contains("[emulated] breakpoint"), "{s}");
    assert!(
        s.contains("0x5 = 5") && s.contains("rax = 0x7") && s.contains("0x7\n"),
        "{s}"
    );
    assert!(s.contains("if $hits == 2 hits 2"), "{s}");
    assert!(s.contains("bpcond/bplog/bpcmd"), "the help lists them: {s}");
}

#[test]
fn demangle_reads_names_and_filters_lines() {
    let o = repx(&[
        "demangle",
        "_ZN3zoo9safe_findEi",
        "?f@A@@QEAAXH@Z",
        "_RNvNtCs1234_7mycrate5inner3run",
        "plain",
    ]);
    assert!(o.status.success());
    assert_eq!(
        stdout(&o),
        "zoo::safe_find(int)\npublic: void __cdecl A::f(int)\nmycrate::inner::run\nplain\n"
    );
    let o = repx(&["demangle", "--names", "short", "_ZNK3zoo3Dog4legsEv"]);
    assert_eq!(stdout(&o), "zoo::Dog::legs\n");
    // As a filter, mangled words are read where they stand.
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_repx"));
    let mut child = c
        .args(["demangle"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    use std::io::Write;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"call __ZN3zoo4find(i)? no: call _ZN3zoo4findEi now\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        "call __ZN3zoo4find(i)? no: call zoo::find(int) now\n"
    );
}

#[test]
fn classes_lists_rtti_classes() {
    let lib = format!("{FIXTURES}/libzoo_x86_64.so");
    let o = repx(&["classes", &lib, "duck"]);
    assert!(o.status.success());
    let t = stdout(&o);
    assert!(
        t.contains("zoo::Duck : zoo::Bird at 0, zoo::Swimmer at 16"),
        "{t}"
    );
    assert!(
        t.contains("vtable at 16") && t.contains("zoo::Duck::vfunc4"),
        "{t}"
    );
    let o = repx(&["classes", &format!("{FIXTURES}/hello_x64.o")]);
    assert!(stdout(&o).contains("no C++ classes"));
}

#[test]
fn exceptions_lists_try_blocks() {
    let o = repx(&["exceptions", &format!("{FIXTURES}/zoo_x64.dll")]);
    let t = stdout(&o);
    assert!(t.contains("zoo::safe_find try 0x"), "{t}");
    assert!(
        t.contains("catch (zoo::NotFound) at 0x") && t.contains("catch (...) at 0x"),
        "{t}"
    );
    let o = repx(&["exceptions", &format!("{FIXTURES}/hello_x64.o")]);
    assert!(stdout(&o).contains("no exception data"));
    let t = stdout(&repx(&["exceptions", &format!("{FIXTURES}/seh_x64.dll")]));
    for want in [
        "__except (guarded_read::__except filter) at 0x",
        "__except (1: always handled) at 0x",
        "__finally always_cleans::__finally",
        "__finally nested::__finally",
    ] {
        assert!(t.contains(want), "{want} in {t}");
    }
}

#[test]
fn pipe_answers_requests_and_json_rpc() {
    use std::io::Write;
    let home = std::env::temp_dir().join(format!("repx-pipe-{}", std::process::id()));
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_repx"))
        .args(["pipe", FIXTURE])
        .env("REPX_WORKSPACES", home.join("ws"))
        .env("REPX_PROJECTS", home.join("projects"))
        .env("REPX_SETTINGS", home.join("settings.json"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut i = child.stdin.take().unwrap();
    writeln!(i, r#"{{"do":"info"}}"#).unwrap();
    writeln!(
        i,
        r#"{{"jsonrpc":"2.0","id":7,"method":"locate","params":{{"q":"main"}}}}"#
    )
    .unwrap();
    writeln!(i, r#"{{"jsonrpc":"2.0","id":8,"method":"rename","params":{{"addr":"0x0","name":"bad name!"}}}}"#).unwrap();
    writeln!(i, "not json").unwrap();
    drop(i);
    let out = child.wait_with_output().unwrap();
    let lines: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert!(lines[0].contains("\"format\":\"ELF\""), "{}", lines[0]);
    assert!(
        lines[1].starts_with(r#"{"jsonrpc":"2.0","id":7,"result":{"#)
            && lines[1].contains("\"addr\""),
        "{}",
        lines[1]
    );
    assert!(
        lines[2].contains(r#""id":8,"error":{"code":-32000"#),
        "{}",
        lines[2]
    );
    assert!(lines[3].contains("-32700"), "{}", lines[3]);
    let _ = std::fs::remove_dir_all(home);
}

#[test]
fn python_client_works() {
    // python3 is on every CI runner; a machine without it skips this.
    let Ok(py) = std::process::Command::new("python3")
        .arg("--version")
        .output()
    else {
        eprintln!("no python3: skipped");
        return;
    };
    assert!(py.status.success());
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../clients/python");
    let o = std::process::Command::new("python3")
        .arg(format!("{dir}/test_repx.py"))
        .arg(env!("CARGO_BIN_EXE_repx"))
        .arg(FIXTURES)
        .output()
        .unwrap();
    assert!(
        o.status.success(),
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

#[test]
fn dwarf_lists_units_functions_and_types() {
    let so = format!("{FIXTURES}/libdebug_x64.so");
    let t = stdout(&repx(&["dwarf", &so]));
    assert!(t.contains("debug.c DWARF 5"), "{t}");
    assert!(
        t.contains("int packet_ok(const struct packet *p, int limit)  debug.c:38"),
        "{t}"
    );
    assert!(t.contains("inlined clamp from debug.c:39"), "{t}");
    assert!(t.contains("struct packet g_head"), "{t}");
    let c = stdout(&repx(&["dwarf", &so, "--c"]));
    assert!(
        c.contains("typedef int (*handler_fn)(int, void *);")
            && c.contains("struct packet *chain(struct packet *a, struct packet *b);"),
        "{c}"
    );
    assert!(stdout(&repx(&["dwarf", FIXTURE])).contains("no DWARF"));
}

#[test]
fn pdb_reads_a_programs_database() {
    let dll = format!("{FIXTURES}/debug_x64.dll");
    let pdb = format!("{FIXTURES}/debug_x64.pdb");
    let t = stdout(&repx(&["pdb", &dll, &pdb]));
    assert!(
        t.contains("is the PDB the program names (debug_x64.pdb"),
        "{t}"
    );
    assert!(
        t.contains("0x180001000  int packet_ok(const struct packet *p, int limit)"),
        "{t}"
    );
    assert!(t.contains("struct packet g_head"), "{t}");
    // With --pdb, other commands read the program with it.
    let d = stdout(&repx(&[
        "decompile",
        &dll,
        "--func",
        "packet_ok",
        "--pdb",
        &pdb,
    ]));
    assert!(
        d.starts_with("int packet_ok(struct packet *p, int limit)"),
        "{d}"
    );
}

#[test]
fn sigmake_and_sig_name_a_stripped_program() {
    let lib = format!("{FIXTURES}/libsig.a");
    let o = repx(&["sigmake", &lib]);
    assert!(o.status.success());
    let sigs = stdout(&o);
    assert!(
        sigs.starts_with("repX signatures 1\nlibrary libsig\n"),
        "{sigs}"
    );
    let path = std::env::temp_dir().join(format!("repx-sig-{}.sig", std::process::id()));
    std::fs::write(&path, &sigs).unwrap();
    let prog = format!("{FIXTURES}/sigprog_x64.so");
    let before = stdout(&repx(&["funcs", &prog]));
    assert!(!before.contains("sig_crc32"));
    let after = stdout(&repx(&["funcs", &prog, "--sig", path.to_str().unwrap()]));
    for n in ["sig_crc32", "sig_sort", "sig_check", "sig_strlen"] {
        assert!(after.contains(n), "{n} in {after}");
    }
    let _ = std::fs::remove_file(path);
}

#[test]
fn constants_names_hashes_and_their_tables() {
    let o = repx(&["constants", &format!("{FIXTURES}/mind_x64.o")]);
    assert!(o.status.success());
    let out = stdout(&o);
    assert!(
        out.contains("FNV-1a 64-bit offset basis  in hash_name"),
        "{out}"
    );
    assert!(out.contains("CRC-32 table  read by checksum"), "{out}");
    assert_eq!(
        stdout(&repx(&["constants", &format!("{FIXTURES}/hello_x64.o")])).trim(),
        "no known constants"
    );
}

#[test]
fn panics_place_a_stripped_rust_library_in_its_source() {
    let out = stdout(&repx(&[
        "panics",
        &format!("{FIXTURES}/libpanics_a64.dylib"),
    ]));
    for want in [
        "panics.rs:10:5  pick",
        "panics.rs:15:5  ratio",
        "panics.rs:35:",
    ] {
        assert!(out.contains(want), "{want} in {out}");
    }
    assert_eq!(
        stdout(&repx(&["panics", &format!("{FIXTURES}/hello_x64.o")])).trim(),
        "no Rust panic locations"
    );
}

#[test]
fn stackstrings_and_apihashes_show_what_code_hides() {
    let f = format!("{FIXTURES}/obfus_x64.o");
    let out = stdout(&repx(&["stackstrings", &f]));
    assert!(
        out.contains("\"cmd.exe /c whoami\"  in stack_command")
            && out.contains("\"kernel32.dll\"  in stack_wide  (UTF-16)"),
        "{out}"
    );
    let out = stdout(&repx(&["apihashes", &f]));
    assert!(
        out.contains("0xec0e4e8e  LoadLibraryA (ror13)  in resolve")
            && out.contains("WriteProcessMemory (djb2)  in is_wpm"),
        "{out}"
    );
    let plain = format!("{FIXTURES}/hello_x64.o");
    assert_eq!(
        stdout(&repx(&["stackstrings", &plain])).trim(),
        "no stack strings"
    );
    assert_eq!(
        stdout(&repx(&["apihashes", &plain])).trim(),
        "no API hashes"
    );
}

#[test]
fn xorsearch_finds_text_hidden_by_a_key() {
    let f = format!("{FIXTURES}/obfus_x64.dll");
    let out = stdout(&repx(&["xorsearch", &f, "http"]));
    assert!(
        out.contains("XOR 0x5a  \"http://c2.example/gate.php\""),
        "{out}"
    );
    let out = stdout(&repx(&["xorsearch", &f, "powershell"]));
    assert!(out.contains("ROL 3  \"powershell -nop -w hidden"), "{out}");
    let out = stdout(&repx(&[
        "xorsearch",
        &format!("{FIXTURES}/hello_x64.o"),
        "http",
    ]));
    assert_eq!(
        out.trim(),
        "not found under any one-byte XOR, ADD or rotation"
    );
}

/// Phase 6's file systems through the commands: members, extract, a
/// program opened inside an image, and several layers in one path.
#[test]
fn file_systems_list_extract_and_open_programs_inside() {
    let fs = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../repx-core/tests/fixtures/fs"
    );
    let o = repx(&["members", &format!("{fs}/tree_xz.sqfs")]);
    assert!(o.status.success(), "{o:?}");
    let list = stdout(&o);
    assert!(list.contains("bin/libtest.so"), "{list}");
    assert!(
        list.contains("ELF x86_64") || list.contains("ELF x86-64"),
        "{list}"
    );
    assert!(list.contains("members : 8 of 8"), "{list}");
    // A program inside a cpio archive opens as if it were a file.
    let o = repx(&["info", &format!("{fs}/tree_newc.cpio!bin/libtest.so")]);
    assert!(o.status.success(), "{o:?}");
    assert!(stdout(&o).contains("ELF"));
    // Unpacked through a gzip'd sparse image, its ext4 image, then a file.
    let dir = scratch("fs");
    let out = dir.join("hello.txt");
    let o = repx(&[
        "extract",
        &format!("{fs}/ext4.simg.gz!data!image.raw!hello.txt"),
        "-o",
        out.to_str().unwrap(),
    ]);
    assert!(o.status.success(), "{o:?}");
    assert_eq!(std::fs::read(&out).unwrap(), b"hello from repX\n");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn funcs_uses_function_start_patterns_unless_told_not_to() {
    // A stripped program whose functions nothing calls (tools/
    // make_fstart_fixtures.sh): Ghidra's patterns find all twelve its symbol
    // table had; without them, only the entry point.
    let f = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../repx-core/tests/fixtures/fstart/fstart_x64"
    );
    let truth = std::fs::read_to_string(format!("{f}.syms")).unwrap();
    let count = |o: &str| {
        o.lines()
            .find_map(|l| l.strip_prefix("total   : "))
            .and_then(|l| l.split(' ').next()?.parse::<usize>().ok())
            .unwrap()
    };
    assert_eq!(count(&stdout(&repx(&["funcs", f]))), truth.lines().count());
    assert_eq!(count(&stdout(&repx(&["funcs", f, "--no-patterns"]))), 1);
}

#[test]
fn languages_lists_and_shows_ghidras_language_specs() {
    let fix = concat!(env!("CARGO_MANIFEST_DIR"), "/../repx-core/tests/fixtures");
    // As Ghidra's own C++ reads the vendored .ldefs, .pspec and .cspec
    // (tools/make_spec_fixtures.sh).
    let ghidra = std::fs::read_to_string(format!("{fix}/spec/ghidra_specs.txt")).unwrap();
    let ids: Vec<&str> = ghidra
        .lines()
        .filter_map(|l| l.strip_prefix("language "))
        .collect();
    let list = stdout(&repx(&["languages"]));
    for id in &ids {
        assert!(list.lines().any(|l| l.trim_start().starts_with(id)), "{id}");
    }
    assert!(
        list.contains(&format!("{} language variants", ids.len())),
        "{list}"
    );
    let one = stdout(&repx(&["languages", "x86:LE:64:default", "gcc"]));
    let block: Vec<&str> = ghidra
        .lines()
        .skip_while(|l| *l != "spec x86:LE:64:default gcc")
        .skip(1)
        .take_while(|l| l.starts_with(' '))
        .collect();
    for want in block
        .iter()
        .filter(|l| l.starts_with(" stackpointer") || l.starts_with(" default"))
    {
        assert!(one.lines().any(|l| l == *want), "{want}\n{one}");
    }
    // The language Ghidra's loader picks for a file.
    let loaded = std::fs::read_to_string(format!("{fix}/spec/ghidra_languages.txt")).unwrap();
    let want = loaded
        .lines()
        .find_map(|l| l.strip_prefix("zoo_x64.dll\t"))
        .unwrap()
        .replace('\t', " ");
    let got = stdout(&repx(&[
        "languages",
        "--file",
        &format!("{fix}/zoo_x64.dll"),
    ]));
    assert_eq!(got.trim(), want);
}

/// `repx pcode` on raw code prints what Ghidra 12.0.3's own SLEIGH printed
/// for the same bytes (the corpora of repx-core/tests/fixtures/pcode).
#[test]
fn pcode_prints_ghidras_pcode() {
    for (arch, stem) in [
        ("x86-64", "x86_LE_64_default"),
        ("arm", "ARM_LE_32_v8"),
        ("mips", "MIPS_BE_32_default"),
    ] {
        let bin = format!("{FIX}pcode/{stem}.gen.bin");
        let o = repx(&[
            "pcode", "--arch", arch, "--base", "0x1000", &bin, "0x1000", "--len", "100000",
        ]);
        assert!(
            o.status.success(),
            "{arch}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let out = stdout(&o);
        let got: Vec<&str> = out.lines().skip(1).collect();
        let xz = std::fs::read(format!("{FIX}pcode/{stem}.gen.dump.xz")).unwrap();
        let want = repx_core::compress::xz::decompress(&xz, 1 << 28).unwrap();
        let want = String::from_utf8(want).unwrap();
        let want: Vec<&str> = want.lines().collect();
        assert_eq!(got.len(), want.len(), "{arch}");
        for (g, w) in got.iter().zip(&want) {
            assert_eq!(g, w, "{arch}");
        }
    }
    // A file's function, with the language named first.
    let o = repx(&["pcode", FIXTURE]);
    assert!(o.status.success());
    let out = stdout(&o);
    assert!(out.starts_with("# x86:LE:64:default\n"), "{out}");
    assert!(
        out.lines().nth(1).is_some_and(|l| l.starts_with("0x")),
        "{out}"
    );
    let j = stdout(&repx(&["pcode", FIXTURE, "--json"]));
    assert!(j.contains("\"language\": \"x86:LE:64:default\""), "{j}");
}

#[test]
fn table_shows_sorts_filters_and_writes_tables() {
    // What there is, and what a table can show.
    let o = repx(&["tables"]);
    let s = stdout(&o);
    for t in ["functions", "symbols", "relocations", "memory", "bookmarks"] {
        assert!(s.lines().any(|l| l.starts_with(t)), "{t} in {s}");
    }
    assert!(stdout(&repx(&["tables", "functions"])).contains("complexity"));
    // Which tables a file fills.
    let s = stdout(&repx(&["table", FIXTURE]));
    assert!(s.lines().any(|l| l.contains("2  functions")), "{s}");
    // Sorted, filtered, with the columns asked for, as CSV.
    let base = ["table", FIXTURE, "functions"];
    let csv = |more: &[&str]| {
        let o = repx(&[&base[..], more, &["--format", "csv"]].concat());
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        stdout(&o)
    };
    assert_eq!(
        csv(&["--columns", "name,size", "--sort", "size"]),
        "Name,Size\nhelper,13\nmain,50\n"
    );
    assert_eq!(
        csv(&["size>20", "--columns", "name,callees"]),
        "Name,Callees\nmain,2\n"
    );
    // Of a place, by its name.
    let o = repx(&["table", FIXTURE, "refs", "--of", "helper", "--json"]);
    let s = stdout(&o);
    assert!(s.contains("\"function\":\"main\""), "{s}");
    // To a file, never over one that is there.
    let dir = scratch("table");
    std::fs::create_dir_all(&dir).unwrap();
    let out = dir.join("f.md");
    let path = out.to_str().unwrap();
    assert!(repx(&["table", FIXTURE, "functions", "-o", path])
        .status
        .success());
    let s = std::fs::read_to_string(&out).unwrap();
    assert!(s.starts_with("| Name | Address |"), "{s}");
    assert!(!repx(&["table", FIXTURE, "functions", "-o", path])
        .status
        .success());
    std::fs::remove_dir_all(&dir).ok();
    // Mistakes are said, not passed over.
    for (args, why) in [
        (&["nothing"][..], "no table"),
        (&["functions", "--columns", "nope"], "no column"),
        (&["functions", "name>3"], "in the filter"),
        (&["refs", "--of", "nobody"], "nobody"),
    ] {
        let o = repx(&[&["table", FIXTURE], args].concat());
        let e = String::from_utf8_lossy(&o.stderr).into_owned();
        assert!(!o.status.success() && e.contains(why), "{args:?}: {e}");
    }
}
