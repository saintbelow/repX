//! `ask`, `chat`, `diff`, and the behaviour part of `explain`.

use crate::{design, native_cmd, Args};
use repx_assist::mind::{self, Belief, Mind};
use repx_assist::{Answer, Session};
use repx_core::analysis::Analysis;
use repx_core::image::Image;
use repx_core::{Inspection, Json};
use std::io::{BufRead, IsTerminal, Write};
use std::process::ExitCode;

/// A belief about a program, with the function that shows it best.
pub struct Shown {
    addr: u64,
    name: String,
    belief: Belief,
}

pub fn program_beliefs(bytes: &[u8], ins: &Inspection) -> Vec<Shown> {
    let image = ins
        .program
        .clone()
        .and_then(|p| Image::from_program(bytes, p));
    let Some(image) = image.filter(|i| repx_core::disasm::supported(i.arch())) else {
        return vec![];
    };
    let a = Analysis::run(image);
    let m = Mind::new(&a);
    m.program()
        .into_iter()
        .map(|(addr, belief)| Shown {
            addr,
            name: a.name_of(addr).unwrap_or("?").to_string(),
            belief,
        })
        .collect()
}

pub fn beliefs_json(b: &[Shown]) -> Json {
    Json::Array(
        b.iter()
            .map(|s| {
                Json::Object(vec![
                    ("function".into(), Json::str(s.name.clone())),
                    ("addr".into(), Json::str(format!("0x{:x}", s.addr))),
                    ("belief".into(), s.belief.to_json()),
                ])
            })
            .collect(),
    )
}

pub fn print_beliefs(shown: &[Shown]) {
    if shown.is_empty() {
        return;
    }
    println!(
        "{} what the code does, strongest evidence first",
        design::paint("accent", "behaviour:")
    );
    for s in shown {
        let b = &s.belief;
        println!(
            "  {:>3.0}% {}  {}",
            b.confidence * 100.0,
            b.claim,
            design::paint("muted", &format!("in {} @ 0x{:x}", s.name, s.addr))
        );
        for e in b.evidence.iter().take(3) {
            println!(
                "         {} 0x{:x}  {}",
                design::paint("muted", "·"),
                e.addr,
                e.text
            );
        }
    }
}

fn print_answer(a: &Answer) {
    if a.understood {
        println!("{}", design::paint("muted", &format!("[{}]", a.read_as)));
    }
    for l in &a.lines {
        println!("{l}");
    }
}

/// `repx ask <file> <question…>`.
pub fn run_ask(bytes: &[u8], args: &Args) -> ExitCode {
    let question = args.positional[2..].join(" ");
    if question.trim().is_empty() {
        eprintln!(
            "{} usage: repx ask <file> <question…>",
            design::paint_err("err", "error:")
        );
        return ExitCode::FAILURE;
    }
    let a = match native_cmd::open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let m = Mind::new(&a);
    let answer = Session::new(&m).ask(&question);
    if args.json {
        let out = Json::Object(vec![
            ("read_as".into(), Json::str(answer.read_as.clone())),
            ("understood".into(), Json::Bool(answer.understood)),
            (
                "lines".into(),
                Json::Array(answer.lines.iter().map(|l| Json::str(l.clone())).collect()),
            ),
            (
                "places".into(),
                Json::Array(
                    answer
                        .places
                        .iter()
                        .map(|p| Json::str(format!("0x{p:x}")))
                        .collect(),
                ),
            ),
        ]);
        println!("{}", out.to_string_pretty(2));
    } else {
        print_answer(&answer);
    }
    if answer.understood {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// `repx chat <file>`: the same questions, remembering what "it" is.
pub fn run_chat(bytes: &[u8], args: &Args) -> ExitCode {
    let a = match native_cmd::open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let m = Mind::new(&a);
    let mut s = Session::new(&m);
    let tty = std::io::stdin().is_terminal();
    if tty {
        println!(
            "{} functions read. Ask about them, or `exit`.",
            a.functions.len()
        );
    }
    let mut input = std::io::stdin().lock();
    loop {
        if tty {
            print!("{} ", design::paint("accent", "?"));
            let _ = std::io::stdout().flush();
        }
        let mut line = String::new();
        match input.read_line(&mut line) {
            Ok(0) | Err(_) => return ExitCode::SUCCESS,
            Ok(_) => {}
        }
        match line.trim() {
            "" => {}
            "exit" | "quit" | "q" => return ExitCode::SUCCESS,
            q => print_answer(&s.ask(q)),
        }
    }
}

/// `repx diff <old> <new>`: what changed between two builds.
pub fn run_diff(args: &Args) -> ExitCode {
    let (Some(old), Some(new)) = (args.at(1), args.at(2)) else {
        eprintln!(
            "{} usage: repx diff <old> <new>",
            design::paint_err("err", "error:")
        );
        return ExitCode::FAILURE;
    };
    let mut loaded = Vec::new();
    for p in [old, new] {
        match std::fs::read(p) {
            Ok(b) => match native_cmd::open(&b, args) {
                Ok(a) => loaded.push(a),
                Err(c) => return c,
            },
            Err(e) => {
                eprintln!(
                    "{} cannot read {p}: {e}",
                    design::paint_err("err", "error:")
                );
                return ExitCode::FAILURE;
            }
        }
    }
    let (a, b) = (&loaded[0], &loaded[1]);
    if a.image.arch() != b.image.arch() {
        eprintln!(
            "{} {} and {} are different architectures; only names can match",
            design::paint_err("warn", "note:"),
            a.image.arch(),
            b.image.arch()
        );
    }
    let matches = mind::diff(&Mind::new(a), &Mind::new(b));
    let name =
        |x: &Analysis, v: Option<u64>| v.and_then(|v| x.name_of(v)).unwrap_or("-").to_string();
    if args.json {
        let hex = |v: Option<u64>| v.map_or(Json::Null, |v| Json::str(format!("0x{v:x}")));
        let rows = matches
            .iter()
            .map(|m| {
                Json::Object(vec![
                    ("old".into(), hex(m.old)),
                    ("old_name".into(), Json::str(name(a, m.old))),
                    ("new".into(), hex(m.new)),
                    ("new_name".into(), Json::str(name(b, m.new))),
                    (
                        "similarity".into(),
                        Json::F64((m.similarity as f64 * 1000.0).round() / 1000.0),
                    ),
                ])
            })
            .collect();
        println!("{}", Json::Array(rows).to_string_pretty(2));
        return ExitCode::SUCCESS;
    }
    let same = matches.iter().filter(|m| m.similarity >= 1.0).count();
    let (gone, added): (Vec<_>, Vec<_>) = matches
        .iter()
        .filter(|m| m.old.is_none() || m.new.is_none())
        .partition(|m| m.new.is_none());
    let changed: Vec<_> = matches
        .iter()
        .filter(|m| m.old.is_some() && m.new.is_some() && m.similarity < 1.0)
        .collect();
    println!(
        "{} {same} identical, {} changed, {} removed, {} added",
        design::paint("accent", "diff    :"),
        changed.len(),
        gone.len(),
        added.len()
    );
    let limit = args.len.unwrap_or(60);
    for m in changed.iter().take(limit) {
        println!(
            "  {} {:>5.1}%  {} → {}",
            design::paint("warn", "~"),
            m.similarity * 100.0,
            name(a, m.old),
            name(b, m.new)
        );
    }
    for m in gone.iter().take(limit) {
        println!("  {} {}", design::paint("err", "-"), name(a, m.old));
    }
    for m in added.iter().take(limit) {
        println!("  {} {}", design::paint("ok", "+"), name(b, m.new));
    }
    ExitCode::SUCCESS
}
