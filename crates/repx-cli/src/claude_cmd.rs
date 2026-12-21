//! `repx claude`: answers from Claude, for whoever switches it on.
//!
//! This is the only place in repX that uses the internet. It does so when
//! three things hold: a person switched Claude on, they are signed in with
//! their own Anthropic account, and they asked something. Then the question,
//! and what repX looks up to answer it, go to Anthropic.
//!
//! repX has no cryptography of its own, so the secure connection is made by the
//! `curl` program that comes with macOS, Windows and most Linux systems. The
//! key goes to it through a pipe, never on the command line, where other
//! programs could read it.

use crate::{brain_cmd, design, settings, Args};
use repx_assist::claude::{self, Heard, MODEL, NAME};
use repx_core::Json;
use std::io::{BufRead, BufReader, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

const VERSION: &str = "2026-10-21";
/// Lets Anthropic pass a question that a safeguard stopped to another model.
const BETA: &str = "server-side-fallback-2026-07-01";
/// Marks the line on which curl reports how it went.
const STATUS: &str = "repx-status ";

/// What a person agrees to. The GUI says the same.
const TERMS: &str = "With Claude on, your questions, and the code, names and text repX looks up to answer them, are sent to Anthropic.\nYour Anthropic account pays: usually a few cents a question, more for an agent.";

/// Set by `--offline`: not in this run, whatever was chosen.
pub static OFFLINE: AtomicBool = AtomicBool::new(false);

/// How the person is signed in, as last seen.
static WAY: Mutex<Option<&str>> = Mutex::new(None);

fn key_file() -> PathBuf {
    settings::path().with_file_name("claude.key")
}

/// Whether this can stand in a header.
fn clean(secret: &str) -> bool {
    secret.len() > 8
        && secret
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"\"\\".contains(&b))
}

/// How to sign in, and the header that does it. A key given to repX itself
/// comes first, then what other tools for Claude would use.
fn credential() -> Option<(&'static str, String)> {
    let key = |k: &str| format!("x-api-key: {}", k.trim());
    let token = |t: &str| format!("authorization: Bearer {}", t.trim());
    let some = |s: String| Some(s.trim().to_string()).filter(|s| clean(s));
    let var = |k: &str| std::env::var(k).ok().and_then(some);
    if let Some(k) = std::fs::read_to_string(key_file()).ok().and_then(some) {
        return Some(("a key saved in repX", key(&k)));
    }
    if let Some(k) = var("ANTHROPIC_API_KEY") {
        return Some(("the key in ANTHROPIC_API_KEY", key(&k)));
    }
    if let Some(t) = var("ANTHROPIC_AUTH_TOKEN") {
        return Some(("the token in ANTHROPIC_AUTH_TOKEN", token(&t)));
    }
    // Anthropic's own command-line tool keeps a sign-in and renews it. Another
    // program called `ant` prints something that isn't a token.
    let out = Command::new("ant")
        .args(["auth", "print-credentials", "--access-token"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())?;
    let t = some(String::from_utf8(out.stdout).ok()?)?;
    Some(("your sign-in with `ant`", token(&t)))
}

/// Connect conversations to Claude if that was chosen and somebody is signed
/// in; cut them off otherwise.
pub fn refresh() {
    let way = credential().map(|c| c.0);
    *WAY.lock().unwrap_or_else(PoisonError::into_inner) = way;
    let on = settings::Choices::now().claude && !OFFLINE.load(Ordering::Relaxed);
    claude::provide((on && way.is_some()).then(|| -> Arc<claude::Wire> { Arc::new(send) }));
    sweep();
}

pub fn on() -> bool {
    claude::wire().is_some()
}

/// For the GUI: whether it is on, and how the person is signed in.
pub fn state() -> Json {
    let way = *WAY.lock().unwrap_or_else(PoisonError::into_inner);
    Json::Object(vec![
        ("on".into(), Json::Bool(on())),
        ("name".into(), Json::str(NAME)),
        ("way".into(), way.map_or(Json::Null, Json::str)),
        ("saved".into(), Json::Bool(key_file().is_file())),
    ])
}

/// A file only this user can read, gone when it is dropped.
struct Private(PathBuf);

impl Private {
    fn new(path: PathBuf, bytes: &[u8]) -> std::io::Result<Private> {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&path)?;
        let p = Private(path);
        f.write_all(bytes)?;
        Ok(p)
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

const ASIDE: &str = "claude-request-";

/// Remove requests left behind by a repX that was killed while asking.
fn sweep() {
    let dir = settings::path();
    let Some(dir) = dir.parent().and_then(|d| std::fs::read_dir(d).ok()) else {
        return;
    };
    for f in dir.flatten() {
        let old = |m: std::fs::Metadata| {
            let age = m.modified().ok().and_then(|t| t.elapsed().ok());
            age.is_some_and(|a| a > Duration::from_secs(1200))
        };
        if f.file_name().to_string_lossy().starts_with(ASIDE) && f.metadata().is_ok_and(old) {
            let _ = std::fs::remove_file(f.path());
        }
    }
}

/// The system's own curl, so that no other program of that name is run.
fn curl() -> PathBuf {
    let own = if cfg!(windows) {
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        PathBuf::from(root).join("System32").join("curl.exe")
    } else {
        PathBuf::from("/usr/bin/curl")
    };
    if own.is_file() {
        own
    } else {
        "curl".into()
    }
}

/// Where the API is. Another address can be given, as with Anthropic's own
/// tools; without encryption only on this computer.
fn base() -> (String, bool) {
    let b = std::env::var("ANTHROPIC_BASE_URL").unwrap_or_default();
    let b = b.trim().trim_end_matches('/');
    let fine = b
        .bytes()
        .all(|c| c.is_ascii_graphic() && !b"\"\\".contains(&c));
    let here = ["http://127.0.0.1:", "http://localhost:"];
    let here = here.iter().any(|h| b.starts_with(h));
    if fine && (b.starts_with("https://") || here) {
        (b.to_string(), here)
    } else {
        ("https://api.anthropic.com".into(), false)
    }
}

/// Start curl for one request. The body, if any, is in a file.
fn start(path: &str, sign: &str, body: Option<&Path>) -> std::io::Result<Child> {
    let (base, here) = base();
    let mut c = Command::new(curl());
    // `-q` ignores the person's own curl settings, which could log the key.
    c.args(["-q", "--silent", "--show-error", "--no-buffer"])
        .args(["--connect-timeout", "10", "--max-time", "1200"])
        // Anthropic sends something every few seconds, even while thinking.
        .args(["--speed-limit", "1", "--speed-time", "90"])
        .args(["--proto", if here { "=http" } else { "=https" }])
        .args(["--write-out", &format!("\n{STATUS}%{{http_code}}\n")])
        .args(["--config", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = c.spawn()?;
    let mut lines = vec![
        format!("url = \"{base}{path}\""),
        format!("header = \"{sign}\""),
        format!("header = \"anthropic-version: {VERSION}\""),
    ];
    if let Some(p) = body {
        let p = p
            .to_string_lossy()
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        lines.push(format!("header = \"anthropic-beta: {BETA}\""));
        lines.push("header = \"content-type: application/json\"".into());
        lines.push(format!("data-binary = \"@{p}\""));
    }
    if let Some(mut to) = child.stdin.take() {
        to.write_all((lines.join("\n") + "\n").as_bytes())?;
    }
    Ok(child)
}

/// How one request ended.
enum Ended {
    /// A reply came, whole or not.
    Replied,
    /// Nobody could be reached.
    Lost(String),
    /// The status, and what was said.
    Refused(u16, String),
    /// Nobody is listening any more.
    HungUp,
}

/// Read what curl brings, passing events on as they come. The request body, if
/// there was one, is deleted the moment a reply begins: by then curl has sent
/// it, so it never outlives the request even if repX is killed mid-answer.
fn read(mut child: Child, to: Option<&Sender<Heard>>, mut body: Option<Private>) -> Ended {
    let (mut status, mut events, mut other) = (0, false, String::new());
    // Reading both ends at once, so that neither fills up.
    let errors = child
        .stderr
        .take()
        .map(|e| std::thread::spawn(move || std::io::read_to_string(e).unwrap_or_default()));
    for line in BufReader::new(child.stdout.take().expect("it is piped")).lines() {
        let Ok(line) = line else { break };
        body.take();
        if let Some(e) = line.strip_prefix("data:") {
            events = true;
            let e = Heard::Event(e.trim_start().to_string());
            if to.is_some_and(|t| t.send(e).is_err()) {
                let _ = child.kill();
                let _ = child.wait();
                return Ended::HungUp;
            }
        } else if let Some(s) = line.strip_prefix(STATUS) {
            status = s.trim().parse().unwrap_or(0);
        } else if !line.starts_with("event:") && other.len() < 100_000 {
            other += &line;
            other.push('\n');
        }
    }
    let code = child.wait().ok().and_then(|s| s.code()).unwrap_or(-1);
    let errors = errors.and_then(|e| e.join().ok()).unwrap_or_default();
    if events || (status == 200 && code == 0) {
        return Ended::Replied;
    }
    if status >= 300 {
        let said = Json::parse(&other).ok();
        let said = said
            .as_ref()
            .and_then(|j| j.get("error")?.get("message")?.as_str());
        return Ended::Refused(status, said.unwrap_or("").to_string());
    }
    Ended::Lost(match code {
        5 | 6 => "there is no connection to the internet, or its address couldn't be found.".into(),
        7 => "the connection was refused.".into(),
        28 => "it took too long to answer.".into(),
        35 | 51 | 53 | 58 | 59 | 60 | 77 | 83 | 90 => {
            "a secure connection couldn't be made.".into()
        }
        _ => {
            let e = errors.trim().trim_start_matches("curl: ");
            format!("{}.", if e.is_empty() { "nothing came back" } else { e })
        }
    })
}

/// What a refusal means to a person.
fn meaning(status: u16, said: &str) -> String {
    let said = if said.is_empty() {
        String::new()
    } else {
        format!(" It said: {said}")
    };
    match status {
        401 => format!("Anthropic didn't accept the sign-in. `repx claude` shows which one is used.{said}"),
        402 => format!("Anthropic reports a problem with payment.{said}"),
        413 => "That was too much text for one question.".into(),
        429 => format!("Too many requests for your Anthropic account just now. Wait a little and ask again.{said}"),
        500.. => "Claude is overloaded or has a problem right now. Try again in a minute.".into(),
        _ => format!("Anthropic refused the request ({status}).{said}"),
    }
}

/// Ask Claude. What it says arrives as it is written.
fn send(body: String) -> Receiver<Heard> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let last = attempt(&body, &tx);
        if matches!(last, Heard::Lost(_)) {
            // The model on this computer is wanted now after all.
            brain_cmd::load();
        }
        let _ = tx.send(last);
    });
    rx
}

fn attempt(body: &str, tx: &Sender<Heard>) -> Heard {
    let mut waits = [1, 4].into_iter();
    loop {
        // A sign-in with `ant` is renewed every so often, so look each time.
        let Some((_, sign)) = credential() else {
            return Heard::Failed(
                "You aren't signed in to Anthropic any more. See `repx claude`.".into(),
            );
        };
        let name = format!("{ASIDE}{}.json", crate::gui::token());
        let file = match Private::new(settings::path().with_file_name(name), body.as_bytes()) {
            Ok(f) => f,
            Err(e) => return Heard::Failed(format!("The question couldn't be written down: {e}")),
        };
        let child = match start("/v1/messages", &sign, Some(&file.0)) {
            Ok(c) => c,
            Err(_) => {
                return Heard::Lost(
                    "the curl program, which makes repX's secure connections, isn't installed."
                        .into(),
                )
            }
        };
        match read(child, Some(tx), Some(file)) {
            Ended::Replied | Ended::HungUp => return Heard::End,
            Ended::Lost(why) => return Heard::Lost(why),
            Ended::Refused(status, said) => match waits.next() {
                Some(s) if matches!(status, 408 | 429 | 500..) => {
                    std::thread::sleep(Duration::from_secs(s));
                }
                _ => return Heard::Failed(meaning(status, &said)),
            },
        }
    }
}

/// See whether the sign-in works, by asking about the model. It is free, and
/// says nothing about any file. Not reaching anyone isn't a fault of the key.
fn check() -> Result<bool, String> {
    let (_, sign) = credential().ok_or("nobody is signed in")?;
    let path = format!("/v1/models/{MODEL}");
    match start(&path, &sign, None).map(|c| read(c, None, None)) {
        Ok(Ended::Refused(s, said)) => Err(meaning(s, &said)),
        Ok(Ended::Replied) => Ok(true),
        _ => Ok(false),
    }
}

fn choose(on: bool) -> Result<(), String> {
    let mut c = settings::Choices::now();
    c.claude = on;
    c.save()?;
    refresh();
    Ok(())
}

/// Switch it on. Says whether the sign-in was seen to work.
fn switch_on() -> Result<bool, String> {
    if credential().is_none() {
        return Err("nobody is signed in to Anthropic on this computer".into());
    }
    let seen = check()?;
    choose(true)?;
    Ok(seen)
}

fn save_key(key: &str) -> Result<(), String> {
    let key = key.trim();
    if !clean(key) {
        return Err("that doesn't look like a key".into());
    }
    let path = key_file();
    let new = path.with_extension(crate::gui::token());
    let put = || {
        let f = Private::new(new.clone(), key.as_bytes())?;
        std::fs::rename(&new, &path)?;
        // It has moved, so there is nothing to remove.
        std::mem::forget(f);
        Ok(())
    };
    put().map_err(|e: std::io::Error| format!("{}: {e}", path.display()))
}

fn forget_key() -> Result<(), String> {
    match std::fs::remove_file(key_file()) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(format!("{}: {e}", key_file().display()))
        }
        _ => {
            refresh();
            Ok(())
        }
    }
}

/// `{"act":"on"|"off"|"forget"}`, or `{"act":"key","key":"..."}`, for the GUI.
pub fn request(r: &Json) -> Json {
    let text = |k: &str| r.get(k).and_then(Json::as_str).unwrap_or("");
    let done = match text("act") {
        "on" => switch_on().map(|_| ()),
        "off" => {
            // Its answers come from this computer again.
            std::thread::spawn(brain_cmd::load);
            choose(false)
        }
        "forget" => forget_key(),
        "key" => save_key(text("key")).and_then(|()| {
            switch_on().map(|_| ()).inspect_err(|_| {
                // A key that doesn't work is of no use.
                let _ = forget_key();
            })
        }),
        // Somebody may have signed in meanwhile.
        "look" => {
            refresh();
            Ok(())
        }
        other => Err(format!("Claude can't {other:?}")),
    };
    let mut j = state();
    if let (Err(e), Json::Object(v)) = (done, &mut j) {
        v.push(("error".into(), Json::Str(e)));
    }
    j
}

/// What an answer cost, in words.
pub fn price(dollars: f64) -> String {
    let cents = dollars * 100.0;
    if cents < 1.0 {
        "under 1 cent".into()
    } else if cents < 99.5 {
        let n = cents.round();
        format!("about {n} cent{}", if n == 1.0 { "" } else { "s" })
    } else {
        format!("about ${dollars:.2}")
    }
}

/// Ask for a key without showing it as it is typed.
fn ask_key() -> Option<String> {
    let input = std::io::stdin();
    let typed = input.is_terminal();
    let echo = |how: &str| {
        if typed && cfg!(unix) {
            let _ = Command::new("stty").arg(how).status();
        }
    };
    if typed {
        print!("Paste your key (from platform.claude.com, under API keys): ");
        let _ = std::io::stdout().flush();
    }
    echo("-echo");
    let mut line = String::new();
    let read = input.lock().read_line(&mut line);
    echo("echo");
    if typed {
        println!();
    }
    read.ok().map(|_| line)
}

/// `repx claude [on | off | key | forget]`.
pub fn run(args: &Args) -> ExitCode {
    let fail = |e: String| {
        eprintln!("{} {e}", design::paint_err("err", "error:"));
        ExitCode::FAILURE
    };
    let turned_on = |seen: bool| {
        println!("{NAME} answers from now on.\n{TERMS}\nWithout a connection, the model on this computer answers. `repx claude off` switches it off.");
        if !seen {
            println!("Anthropic couldn't be reached just now, so the sign-in is untested.");
        }
        ExitCode::SUCCESS
    };
    match args.at(1) {
        None => {
            let on = settings::Choices::now().claude;
            let way = credential().map(|c| c.0);
            match (on, way) {
                (true, Some(w)) => println!("Claude is on: {NAME}, with {w}."),
                (true, None) => println!("Claude is on, but nobody is signed in, so the model on this computer answers."),
                (false, Some(w)) => println!("Claude is off, so nothing leaves this computer. You could sign in with {w}."),
                (false, None) => println!("Claude is off, so nothing leaves this computer."),
            }
            println!("\n{TERMS}");
            if way.is_none() {
                println!("\nTo sign in, use Anthropic's tool:   ant auth login\nor give repX a key of your own:     repx claude key");
            }
            println!(
                "\n{}",
                if on {
                    "repx claude off      switches it off"
                } else {
                    "repx claude on       switches it on"
                }
            );
            ExitCode::SUCCESS
        }
        Some("on") => match switch_on() {
            Ok(seen) => turned_on(seen),
            Err(e) if credential().is_none() => fail(format!("{e}.\nRun `ant auth login` (Anthropic's own tool), or `repx claude key` to use a key.")),
            Err(e) => fail(e),
        },
        Some("off") => match choose(false) {
            Ok(()) => {
                println!("Claude is off. Nothing leaves this computer.");
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        Some("key") => {
            let Some(key) = ask_key() else {
                return fail("no key was given".into());
            };
            if let Err(e) = save_key(&key) {
                return fail(e);
            }
            match check() {
                Ok(_) => {
                    println!("Saved in {}, readable only by you. `repx claude forget` removes it.", key_file().display());
                    if !settings::Choices::now().claude {
                        println!("\n{TERMS}\n`repx claude on` switches it on.");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    let _ = forget_key();
                    fail(format!("{e}\nThe key wasn't saved."))
                }
            }
        }
        Some("forget") => match forget_key() {
            Ok(()) => {
                println!("The key is gone from this computer. To cancel it, use platform.claude.com.");
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        _ => fail("usage: repx claude [on | off | key | forget]".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prices_read_well() {
        for (d, want) in [
            (0.0004, "under 1 cent"),
            (0.0123, "about 1 cent"),
            (0.0251, "about 3 cents"),
            (1.5, "about $1.50"),
        ] {
            assert_eq!(price(d), want);
        }
    }

    #[test]
    fn only_what_fits_a_header_passes_for_a_key() {
        assert!(clean("sk-ant-api03-abc_DEF"));
        for bad in [
            "",
            "short",
            "sk-ant-\"\nurl = \"http://x",
            "two words here",
            "sk-ant-api03-é",
        ] {
            assert!(!clean(bad), "{bad:?}");
        }
    }
}
