//! End-to-end tests that run the real `repx` binary (no third-party harness).

use std::process::{Command, Output};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../repx-core/tests/fixtures/hello_x64.o"
);

fn repx(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_repx"))
        .args(args)
        .env("NO_COLOR", "1")
        // Don't let a developer's model config leak into tests.
        .env_remove("REPX_ENDPOINT")
        .env_remove("REPX_MODEL")
        .output()
        .expect("spawn repx")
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
