//! `chat` and `agent`: repX's own model at a prompt, and agents in a terminal.

use crate::{brain_cmd, claude_cmd, design, knowledge_cmd, Args};
use repx_assist::crew::Crew;
use repx_assist::Workbench;
use repx_core::Json;
use std::io::{BufRead, IsTerminal, Write};
use std::process::ExitCode;

fn text<'j>(j: &'j Json, k: &str) -> &'j str {
    j.get(k).and_then(Json::as_str).unwrap_or("")
}

fn list<'j>(j: &'j Json, k: &str) -> &'j [Json] {
    j.get(k).and_then(Json::as_array).unwrap_or(&[])
}

fn request(fields: &[(&str, &str)]) -> Json {
    let named = fields.iter().map(|(k, v)| (k.to_string(), Json::str(*v)));
    Json::Object(named.collect())
}

/// Words with the places in them coloured, and their addresses if asked for.
fn sentence(parts: &[Json], addresses: bool) -> String {
    parts
        .iter()
        .map(|p| {
            let t = text(p, "t");
            match p.get("a").and_then(Json::as_str) {
                Some(a) if addresses && t != a => {
                    let at = design::paint("muted", &format!(" @ {a}"));
                    format!("{}{at}", design::paint("accent2", t))
                }
                Some(_) => design::paint("accent2", t),
                None if p.get("agent").is_some() => design::paint("accent", t),
                None => t.to_string(),
            }
        })
        .collect()
}

fn step(s: &Json, indent: &str) {
    let result = text(s, "result");
    let result = if result.is_empty() {
        String::new()
    } else {
        format!(": {result}")
    };
    println!(
        "{indent}{}",
        design::paint("muted", &format!("· {}{result}", text(s, "what")))
    );
}

/// A file with its conversation, or a conversation about nothing in particular.
enum Bench {
    File(Box<Workbench>),
    None(Box<Crew>),
}

impl Bench {
    fn open(bytes: Option<&[u8]>, args: &Args) -> Result<Bench, ExitCode> {
        knowledge_cmd::remember();
        claude_cmd::refresh();
        if claude_cmd::on() {
            let who = format!(
                "{} answers; what you ask goes to Anthropic.",
                repx_assist::claude::NAME
            );
            eprintln!("{}", design::paint_err("muted", &who));
        } else {
            if std::io::stdin().is_terminal() && brain_cmd::path().is_file() {
                eprintln!("{}", design::paint_err("muted", "Waking the larger model…"));
            }
            brain_cmd::load();
        }
        crate::train_cmd::remember();
        let Some(bytes) = bytes else {
            return Ok(Bench::None(Box::default()));
        };
        match crate::gui::load(args.at(1).unwrap_or(""), bytes, Some(args)) {
            Ok(w) => Ok(Bench::File(Box::new(w))),
            Err(e) => {
                eprintln!("{} {e}", design::paint_err("err", "error:"));
                Err(ExitCode::FAILURE)
            }
        }
    }

    fn call(&mut self, r: &Json) -> Json {
        match self {
            Bench::File(w) => w.call(r),
            Bench::None(c) => c
                .request(r, None)
                .unwrap_or_else(|e| request(&[("error", &e)])),
        }
    }
}

/// Let the agents work until they have all reported, showing each step.
fn work(w: &mut Bench, quiet: bool) -> Json {
    let mut shown: std::collections::HashMap<u64, usize> = Default::default();
    let mut done: std::collections::HashSet<u64> = Default::default();
    // Agents that had already finished were shown before.
    for a in list(
        &w.call(&request(&[("do", "crew"), ("act", "list")])),
        "agents",
    ) {
        if matches!(text(a, "phase"), "done" | "stopped") {
            done.extend(a.get("id").and_then(Json::as_u64));
        }
    }
    loop {
        let j = w.call(&request(&[("do", "crew"), ("act", "tick")]));
        for a in list(&j, "agents").iter().filter(|_| !quiet) {
            let id = a.get("id").and_then(Json::as_u64).unwrap_or(0);
            if done.contains(&id) {
                continue;
            }
            let n = shown.entry(id).or_insert_with(|| {
                println!(
                    "{} {}",
                    design::paint("accent", text(a, "name")),
                    text(a, "goal")
                );
                0
            });
            for s in &list(a, "steps")[*n..] {
                step(
                    s,
                    &format!("  {} ", design::paint("muted", text(a, "name"))),
                );
                *n += 1;
            }
            if text(a, "phase") == "done" {
                println!(
                    "{} {}",
                    design::paint("ok", &format!("{}:", text(a, "name"))),
                    sentence(list(a, "report"), true)
                );
                signed(a);
                done.insert(id);
            }
        }
        if !matches!(j.get("busy"), Some(Json::Bool(true))) {
            return j;
        }
    }
}

/// Who gave an answer that cost something, and how much it cost.
fn signed(j: &Json) {
    let by = text(j, "by");
    if let (false, Some(Json::F64(c))) = (by.is_empty(), j.get("cost")) {
        let line = format!("{by}, {}", claude_cmd::price(*c));
        println!("{}", design::paint("muted", &line));
    }
}

/// Show an answer of the larger model as it is written.
fn follow(w: &mut Bench, mut r: Json) -> Json {
    let (mut steps, mut said, mut agents) = (0, 0usize, false);
    loop {
        for s in &list(&r, "steps")[steps.min(list(&r, "steps").len())..] {
            if said > 0 {
                println!();
                said = 0;
            }
            step(s, "");
            steps += 1;
        }
        let words: String = list(&r, "parts").iter().map(|p| text(p, "t")).collect();
        // A name still being written may yet turn into a link, so wait for it.
        let more = matches!(r.get("more"), Some(Json::Bool(true)));
        let words = if more && words.matches('`').count() % 2 == 1 {
            words[..words.rfind('`').unwrap_or(0)].to_string()
        } else {
            words
        };
        // Words before a tool call are replaced by those after it.
        if words.len() < said {
            println!();
            said = 0;
        }
        if let Some(new) = words.get(said..) {
            print!("{new}");
            let _ = std::io::stdout().flush();
            said = words.len();
        }
        agents |= matches!(r.get("agents"), Some(Json::Bool(true)));
        if !matches!(r.get("more"), Some(Json::Bool(true))) {
            println!();
            signed(&r);
            if let Json::Object(v) = &mut r {
                v.retain(|f| f.0 != "agents");
                v.push(("agents".into(), Json::Bool(agents)));
            }
            return r;
        }
        r = w.call(&request(&[("do", "chat"), ("act", "more")]));
    }
}

fn proposals(j: &Json) {
    let p = list(j, "proposals");
    if p.is_empty() {
        return;
    }
    println!(
        "\n{}",
        design::paint("accent", "Suggested names, waiting for you:")
    );
    for x in p {
        println!(
            "  {}  {} → {}  {}",
            text(x, "addr"),
            text(x, "old"),
            design::paint("ok", text(x, "name")),
            design::paint("muted", text(x, "why"))
        );
    }
}

fn no_model() -> ExitCode {
    eprintln!(
        "{} this build has no model",
        design::paint_err("err", "error:")
    );
    ExitCode::FAILURE
}

/// `repx agent <file> [goal…]`: work on the file unattended, then report.
pub fn run_agent(bytes: &[u8], args: &Args) -> ExitCode {
    if repx_slm::shared().is_none() {
        return no_model();
    }
    let mut w = match Bench::open(Some(bytes), args) {
        Ok(w) => w,
        Err(c) => return c,
    };
    let goal = args.positional[2..].join(" ");
    let started = match &args.role {
        Some(r) => w.call(&request(&[
            ("do", "crew"),
            ("act", "new"),
            ("role", r),
            ("goal", &goal),
        ])),
        // Claude needs no telling which kind of agent a goal calls for.
        None if goal.is_empty() || claude_cmd::on() => w.call(&request(&[
            ("do", "crew"),
            ("act", "new"),
            ("role", "lead"),
            ("goal", &goal),
        ])),
        None => {
            // Let the model decide which kind of agent the goal needs.
            let ask = format!("make an agent to {goal}");
            w.call(&request(&[("do", "chat"), ("text", &ask)]));
            w.call(&request(&[("do", "crew"), ("act", "list")]))
        }
    };
    if let Some(e) = started.get("error").and_then(Json::as_str) {
        eprintln!("{} {e}", design::paint_err("err", "error:"));
        return ExitCode::FAILURE;
    }
    if list(&started, "agents").is_empty() {
        eprintln!(
            "{} I couldn't tell what kind of agent that needs; try --role",
            design::paint_err("err", "error:")
        );
        return ExitCode::FAILURE;
    }
    let end = work(&mut w, args.json);
    if args.json {
        println!("{}", end.to_string_pretty(2));
    } else {
        proposals(&end);
        if !list(&end, "proposals").is_empty() {
            println!(
                "{}",
                design::paint(
                    "muted",
                    "Apply them in `repx gui`, or with `approve` in `repx chat`."
                )
            );
        }
    }
    ExitCode::SUCCESS
}

/// `repx learn <subject>`: read up on something. With files, read those.
pub fn run_learn(args: &Args) -> ExitCode {
    let subject = args.positional.get(1..).unwrap_or(&[]).join(" ");
    if subject.is_empty() {
        eprintln!(
            "{} usage: repx learn <subject, or files>",
            design::paint_err("err", "error:")
        );
        return ExitCode::FAILURE;
    }
    let named = &args.positional[1..];
    if named.iter().all(|p| std::path::Path::new(p).is_file()) {
        return knowledge_cmd::add(named);
    }
    if repx_slm::shared().is_none() {
        return no_model();
    }
    let mut w = match Bench::open(None, args) {
        Ok(w) => w,
        Err(c) => return c,
    };
    let goal = format!("learn about {subject}");
    w.call(&request(&[
        ("do", "crew"),
        ("act", "new"),
        ("role", "research"),
        ("goal", &goal),
    ]));
    let end = work(&mut w, args.json);
    if args.json {
        println!("{}", end.to_string_pretty(2));
    }
    ExitCode::SUCCESS
}

/// `repx chat [file]`: a conversation that can act, and start agents.
pub fn run_chat(bytes: Option<&[u8]>, args: &Args) -> ExitCode {
    if bytes.is_none() && repx_slm::shared().is_none() {
        return no_model();
    }
    let mut w = match Bench::open(bytes, args) {
        Ok(w) => w,
        Err(c) => return c,
    };
    let talk = std::io::stdin().is_terminal();
    if talk {
        println!(
            "{}",
            design::paint(
                "muted",
                if bytes.is_some() {
                    "Ask about the file or anything else, or say \"analyse everything\". Type exit to leave."
                } else {
                    "Ask me anything, or tell me to learn about something. Type exit to leave."
                }
            )
        );
    }
    let mut input = std::io::stdin().lock();
    loop {
        if talk {
            print!("{} ", design::paint("accent", "repx>"));
            let _ = std::io::stdout().flush();
        }
        let mut line = String::new();
        match input.read_line(&mut line) {
            Ok(0) | Err(_) => return ExitCode::SUCCESS,
            Ok(_) => {}
        }
        match line.trim() {
            "" => continue,
            "exit" | "quit" | "q" => return ExitCode::SUCCESS,
            act @ ("approve" | "reject") => {
                w.call(&request(&[("do", "crew"), ("act", act)]));
                let Bench::File(w) = &mut w else { continue };
                match w.project.save() {
                    Ok(()) => println!(
                        "{}",
                        if act == "approve" {
                            "Applied and saved."
                        } else {
                            "Dropped."
                        }
                    ),
                    Err(e) => eprintln!("{} not saved: {e}", design::paint_err("err", "error:")),
                }
                continue;
            }
            said => {
                let mut r = w.call(&request(&[("do", "chat"), ("text", said)]));
                if r.get("more").is_some() {
                    r = follow(&mut w, r);
                    crate::train_cmd::keep();
                    if matches!(r.get("agents"), Some(Json::Bool(true))) {
                        let end = work(&mut w, false);
                        proposals(&end);
                    }
                    continue;
                }
                if let Some(e) = r.get("error").and_then(Json::as_str) {
                    eprintln!("{} {e}", design::paint_err("err", "error:"));
                    continue;
                }
                let steps = list(&r, "steps");
                steps.iter().for_each(|s| step(s, ""));
                println!("{}", sentence(list(&r, "parts"), true));
                let from = |e: &&Json| e.get("url").and_then(Json::as_str).is_some();
                for e in list(&r, "entries").iter().filter(from).take(3) {
                    println!(
                        "  {}",
                        design::paint(
                            "muted",
                            &format!(
                                "{}, {}: {}",
                                text(e, "name"),
                                text(e, "site"),
                                text(e, "url")
                            )
                        )
                    );
                }
                for e in list(&r, "entries").iter().filter(|e| !from(e)).take(1) {
                    for p in list(e, "parts") {
                        if let Some([head, body]) = p.as_array().map(|p| [&p[0], &p[1]]) {
                            println!(
                                "  {} {}",
                                design::paint(
                                    "accent2",
                                    &format!("{}:", head.as_str().unwrap_or(""))
                                ),
                                body.as_str().unwrap_or("")
                            );
                        }
                    }
                }
                let code = list(&r, "code");
                code.iter()
                    .filter_map(Json::as_str)
                    .for_each(|l| println!("  {l}"));
                if let Some(s) = steps
                    .last()
                    .filter(|s| code.is_empty() && !matches!(text(s, "verb"), "library" | "dig"))
                {
                    for l in list(s, "lines").iter().take(12).filter_map(Json::as_str) {
                        println!("  {}", design::paint("muted", l));
                    }
                }
                if steps.iter().any(|s| text(s, "verb") == "spawn") {
                    let end = work(&mut w, false);
                    proposals(&end);
                }
            }
        }
    }
}
