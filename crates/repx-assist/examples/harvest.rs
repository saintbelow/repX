//! Make reverse-engineering sessions from programs whose function names are
//! known.
//!
//! ```sh
//! python3 tools/slm/questions.py questions.json
//! cargo run --release -p repx-assist --example harvest -- questions.json OUT.jsonl LIBRARY...
//! ```
//!
//! The names are hidden first, as they are in a stripped program. Each session
//! asks something, uses the tools for real, and answers from what they
//! returned; where a name is asked for, the true one is the answer. Every line
//! is a list of who spoke and what they said. An answer from `draft` holds only
//! the facts; `tools/slm/teach.py` has the model put it into words.

use repx_assist::desk::{Desk, Facts};
use repx_assist::talker::{system, use_tool};
use repx_assist::Mind;
use repx_core::{analysis::Analysis, image::Image, Json};
use std::collections::BTreeMap;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

struct Dice(u64);

impl Dice {
    fn roll(&mut self, n: usize) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) as usize) % n.max(1)
    }

    fn pick<'j>(&mut self, list: &'j Json) -> &'j str {
        let v = list.as_array().unwrap_or(&[]);
        v.get(self.roll(v.len()))
            .and_then(Json::as_str)
            .unwrap_or("")
    }
}

/// A plain C name of the kind people choose.
fn telling(name: &str) -> Option<String> {
    let n = name.strip_prefix('_').unwrap_or(name);
    let letters = n.bytes().filter(u8::is_ascii_alphabetic).count();
    let fine = n.len() >= 5
        && n.len() <= 46
        && letters * 10 >= n.len() * 6
        && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    (fine
        && !n.starts_with("_Z")
        && !n.starts_with('Z')
        && !n.starts_with("sub_")
        && !n.contains("block_invoke")
        && !n.contains("OUTLINED"))
    .then(|| n.to_string())
}

fn say(role: &str, text: impl Into<String>) -> Json {
    Json::Array(vec![Json::str(role), Json::str(text.into())])
}

fn call(name: &str, args: &[(&str, Json)]) -> (Json, String) {
    let args = Json::Object(
        args.iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect(),
    );
    // Spaced as the model writes it by itself.
    let each: Vec<String> = match &args {
        Json::Object(v) => v.iter().map(|(k, v)| format!("\"{k}\": {v}")).collect(),
        _ => vec![],
    };
    let text = format!(
        "<tool_call>\n{{\"name\": \"{name}\", \"arguments\": {{{}}}}}\n</tool_call>",
        each.join(", ")
    );
    (args, text)
}

fn list(names: &[String]) -> String {
    let q: Vec<String> = names.iter().map(|n| format!("`{n}`")).collect();
    match &q[..] {
        [] => String::new(),
        [one] => one.clone(),
        [most @ .., last] => format!("{} and {last}", most.join(", ")),
    }
}

/// What can be said of a function from the analysis alone.
fn account(d: &Desk, x: u64) -> (String, String) {
    let a = d.mind.a;
    let name = a.name_of(x).unwrap_or("it").to_string();
    let b = d.mind.beliefs(x);
    let Some((f, p)) = d.mind.function(x) else {
        return (String::new(), String::new());
    };
    let mut calls: Vec<String> = p
        .apis
        .iter()
        .map(|c| repx_assist::mind::api_name(&c.name).to_string())
        .collect();
    calls.dedup();
    calls.truncate(5);
    let text: Vec<&String> = p
        .strings
        .iter()
        .map(|s| &s.1)
        .filter(|s| s.len() > 3 && s.len() < 80)
        .take(2)
        .collect();
    let mut why = vec![];
    if !calls.is_empty() {
        why.push(format!("it calls {}", list(&calls)));
    }
    if let Some(t) = text.first() {
        why.push(format!("it uses the text {t:?}"));
    }
    let mut s = String::new();
    for (i, b) in b.iter().take(2).enumerate() {
        let e = b.evidence.first().map_or(String::new(), |e| {
            format!(" ({} at 0x{:x})", e.text, e.addr)
        });
        s += &if i == 0 {
            format!("`{name}` {} {}{e}.", b.certainty(), b.claim)
        } else {
            format!(" It also {} {}{e}.", b.certainty(), b.claim)
        };
    }
    if s.is_empty() {
        s = format!(
            "I don't see a known behaviour in `{name}`. It has {} instructions{}.",
            f.insn_count(),
            if p.loops > 0 { " and a loop" } else { "" }
        );
    }
    if !calls.is_empty() {
        s += &format!(" It calls {}.", list(&calls));
    }
    let up: Vec<String> = d
        .mind
        .callers(x)
        .into_iter()
        .take(3)
        .filter_map(|c| a.name_of(c).map(str::to_string))
        .collect();
    s += &if up.is_empty() {
        " Nothing calls it directly.".to_string()
    } else {
        format!(" It's called by {}.", list(&up))
    };
    (s, why.join(", and "))
}

fn sessions(path: &str, q: &Json, seed: u64) -> Vec<Json> {
    let Ok(bytes) = std::fs::read(path) else {
        return vec![];
    };
    let Some(image) = Image::load(&bytes) else {
        return vec![];
    };
    let mut a = Analysis::run(image);
    let mut dice = Dice(seed | 1);
    let mut names: BTreeMap<u64, String> = BTreeMap::new();
    let strip = seed % 4 != 0;
    for f in a.functions.values_mut().filter(|f| f.thunk.is_none()) {
        if let Some(n) = telling(&f.name) {
            names.insert(f.addr, n);
        }
        if strip {
            f.name = format!("sub_{:x}", f.addr);
            f.named = false;
        }
    }
    let mind = Mind::new(&a);
    let facts = Facts::learn(&bytes, &mind);
    let d = Desk {
        mind: &mind,
        facts: &facts,
    };
    let title = std::path::Path::new(path)
        .file_name()
        .map_or(String::new(), |n| n.to_string_lossy().into_owned());
    let first = say("system", system(&title, Some(&d)));
    let mut out = vec![];
    let good = |x: &u64| {
        a.functions
            .get(x)
            .is_some_and(|f| (14..170).contains(&f.insn_count()))
    };
    let mut known: Vec<u64> = names.keys().copied().filter(good).collect();
    for i in (1..known.len()).rev() {
        known.swap(i, dice.roll(i + 1));
    }
    let shown = |x: u64| a.name_of(x).unwrap_or("").to_string();
    let read = |x: u64| {
        let (args, text) = call("read_function", &[("function", Json::str(shown(x)))]);
        (text, use_tool(Some(&d), "read_function", &args).text)
    };
    // Naming, with the true name as the answer.
    if strip {
        for &x in known.iter().take(14) {
            let (ask, code) = read(x);
            if code.contains("cut here") && dice.roll(3) > 0 {
                continue;
            }
            let (_, why) = account(&d, x);
            let reason = if why.is_empty() {
                "the shape of its code".to_string()
            } else {
                why.replace('`', "")
            };
            let (args, suggest) = call(
                "suggest_name",
                &[
                    ("function", Json::str(shown(x))),
                    ("name", Json::str(names[&x].clone())),
                    ("reason", Json::str(reason.clone())),
                ],
            );
            let done = use_tool(Some(&d), "suggest_name", &args).text;
            let end = if why.is_empty() {
                "That is from the shape of its code alone, so check it.".to_string()
            } else {
                format!("The reason: {why}.")
            };
            out.push(Json::Array(vec![
                first.clone(),
                say(
                    "user",
                    dice.pick(q.get("naming").unwrap()).replace('X', &shown(x)),
                ),
                say("assistant", ask),
                say("tool", code),
                say("assistant", suggest),
                say("tool", done),
                say(
                    "assistant",
                    format!("I've suggested `{}` for `{}`. {end}", names[&x], shown(x)),
                ),
            ]));
        }
    }
    // Explaining.
    for &x in known.iter().rev().take(5) {
        let (ask, code) = read(x);
        let (words, _) = account(&d, x);
        let mut s = vec![
            first.clone(),
            say(
                "user",
                dice.pick(q.get("read").unwrap()).replace('X', &shown(x)),
            ),
            say("assistant", ask),
            say("tool", code),
            say("draft", words),
        ];
        if dice.roll(2) == 0 {
            // A second request that leans on the first.
            let (kind, tool, arg) = if dice.roll(2) == 0 {
                ("callers", "callers", shown(x))
            } else {
                ("callees", "callees", shown(x))
            };
            let (args, text) = call(tool, &[("function", Json::str(arg))]);
            let t = use_tool(Some(&d), tool, &args).text;
            let brief: Vec<&str> = t.lines().take(6).collect();
            s.push(say(
                "user",
                dice.pick(q.get(kind).unwrap()).replace('X', "it"),
            ));
            s.push(say("assistant", text));
            s.push(say("tool", t.clone()));
            s.push(say("draft", brief.join("\n")));
        }
        out.push(Json::Array(s));
    }
    // One tool, then what it found.
    let mut one = |ask: String, tool: &str, args: &[(&str, Json)]| {
        let (args, text) = call(tool, args);
        let t = use_tool(Some(&d), tool, &args).text;
        let short: Vec<&str> = t.lines().filter(|l| !l.trim().is_empty()).take(7).collect();
        let more = t
            .lines()
            .filter(|l| !l.trim().is_empty())
            .count()
            .saturating_sub(7);
        let end = if more > 0 {
            format!(
                "\nThere {} {more} more line{} in the full result.",
                if more == 1 { "is" } else { "are" },
                if more == 1 { "" } else { "s" }
            )
        } else {
            String::new()
        };
        if !ask.is_empty() && !t.is_empty() {
            out.push(Json::Array(vec![
                first.clone(),
                say("user", ask),
                say("assistant", text),
                say("tool", t.clone()),
                say("draft", short.join("\n") + &end),
            ]));
        }
    };
    let s = |t: &str| Json::str(t);
    let half = dice.roll(2);
    match dice.roll(4) {
        0 => one(
            dice.pick(q.get(["overview", "start"][half]).unwrap())
                .to_string(),
            "overview",
            &[],
        ),
        1 => one(
            dice.pick(q.get(["identify", "findings"][half]).unwrap())
                .to_string(),
            "identify",
            &[],
        ),
        2 => one(
            dice.pick(q.get("imports").unwrap()).to_string(),
            "imports",
            &[],
        ),
        _ => {
            let kinds = [
                "largest",
                "complex",
                "called",
                "uncalled",
                "recursive",
                "dispatchers",
            ];
            let k = kinds[dice.roll(6)];
            one(
                dice.pick(q.get("rank").unwrap().get(k).unwrap())
                    .to_string(),
                "list_functions",
                &[("order", s(k))],
            );
        }
    }
    let topics = [
        "network",
        "files",
        "processes",
        "memory",
        "crypto",
        "debug",
        "loading",
        "injection",
        "persistence",
        "input",
        "output",
        "errors",
        "threads",
        "structure",
    ];
    let t = topics[dice.roll(14)];
    one(
        dice.pick(q.get("find").unwrap().get(t).unwrap())
            .to_string(),
        "look_for",
        &[("behaviour", s(t))],
    );
    if let Some(&x) = known.first() {
        if let Some(i) = mind.function(x).and_then(|f| {
            f.1.apis
                .first()
                .map(|c| repx_assist::mind::api_name(&c.name).to_string())
        }) {
            one(
                dice.pick(q.get("callers").unwrap()).replace('X', &i),
                "callers",
                &[("function", s(&i))],
            );
            one(
                dice.pick(q.get("path").unwrap())
                    .replace('X', &shown(x))
                    .replace('Y', &i),
                "path",
                &[("from", s(&shown(x))), ("to", s(&i))],
            );
        }
        if let Some(t) = mind
            .function(x)
            .and_then(|f| f.1.strings.first().map(|s| s.1.clone()))
            .filter(|t| {
                t.len() > 3 && t.len() < 40 && t.is_ascii() && !t.contains(['"', '\\', '\n'])
            })
        {
            one(
                dice.pick(q.get("text").unwrap())
                    .replace("the text T", &format!("{t:?}"))
                    .replace('T', &format!("{t:?}")),
                "find_text",
                &[("text", s(&t))],
            );
        }
    }
    out
}

/// Sessions with no file: looking things up, and talk that needs no tool.
fn general(q: &Json) -> Vec<Json> {
    let first = say("system", system("", None));
    let mut dice = Dice(99);
    let mut out = vec![];
    for x in q
        .get("subjects")
        .and_then(Json::as_array)
        .unwrap_or(&[])
        .iter()
        .filter_map(Json::as_str)
    {
        let ask = dice.pick(q.get("what").unwrap()).replace('K', x);
        let (args, text) = call("look_up", &[("question", Json::str(x))]);
        let t = use_tool(None, "look_up", &args).text;
        if t.starts_with("Nothing found") {
            continue;
        }
        let brief: String = t.chars().take(420).collect();
        out.push(Json::Array(vec![
            first.clone(),
            say("user", ask),
            say("assistant", text),
            say("tool", t),
            say("draft", brief),
        ]));
    }
    for k in q.get("talk").and_then(Json::as_array).unwrap_or(&[]) {
        for a in k
            .at(0)
            .and_then(Json::as_array)
            .unwrap_or(&[])
            .iter()
            .filter_map(Json::as_str)
        {
            out.push(Json::Array(vec![
                first.clone(),
                say("user", a),
                say("assistant", dice.pick(k.at(1).unwrap())),
            ]));
        }
    }
    // It says truthfully what it is.
    let me = [
        "I'm repX's assistant. I'm Qwen3 4B, an open model by the Qwen team, fine-tuned for repX, and I run entirely on this computer.",
        "repX. Under the hood I'm an open model, Qwen3 4B, that was fine-tuned to use repX's analysis tools. Everything stays on this machine.",
        "I'm the larger of repX's two models: Qwen3 4B, fine-tuned on reverse-engineering sessions. I look at programs with repX's tools and tell you what they show, and I can be wrong.",
    ];
    for a in q
        .get("who")
        .and_then(Json::as_array)
        .unwrap_or(&[])
        .iter()
        .filter_map(Json::as_str)
    {
        out.push(Json::Array(vec![
            first.clone(),
            say("user", a),
            say("assistant", me[dice.roll(3)]),
        ]));
    }
    out
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let q = Json::parse(&std::fs::read_to_string(&args[0]).expect("questions")).expect("JSON");
    let out = Mutex::new(std::io::BufWriter::new(
        std::fs::File::create(&args[1]).expect("a file to write"),
    ));
    for l in general(&q) {
        let _ = writeln!(out.lock().unwrap(), "{l}");
    }
    let (next, made) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let files = &args[2..];
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                let Some(f) = files.get(i) else { return };
                for l in sessions(f, &q, i as u64 * 2_654_435_761 + 11) {
                    let _ = writeln!(out.lock().unwrap(), "{l}");
                    made.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
    });
    println!(
        "{} sessions from {} files",
        made.load(Ordering::Relaxed),
        files.len()
    );
}
