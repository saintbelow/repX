//! `repx languages`: Ghidra's language variants and their compilers, one
//! language's specification, and the language Ghidra would load a file as.

use crate::{design, Args};
use repx_core::spec;
use std::process::ExitCode;

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("{} {msg}", design::paint_err("err", "error:"));
    ExitCode::FAILURE
}

/// `repx languages [FILTER]`, `repx languages ID [COMPILER]`,
/// `repx languages --file FILE`.
pub fn run(args: &Args) -> ExitCode {
    if let Some(path) = args.file.as_deref() {
        return for_file(path, args);
    }
    let first = args.at(1);
    if let Some(l) = first.and_then(spec::language) {
        return show(l, args.at(2), args);
    }
    let filter = first.map(str::to_ascii_lowercase);
    let keep = |l: &spec::Language| {
        filter.as_ref().map_or(true, |f| {
            l.id.to_ascii_lowercase().contains(f)
                || l.description.to_ascii_lowercase().contains(f)
                || l.compilers
                    .iter()
                    .any(|c| c.id.to_ascii_lowercase().contains(f))
        })
    };
    let rows: Vec<&spec::Language> = spec::languages().iter().filter(|l| keep(l)).collect();
    if args.json {
        let list = rows.iter().map(|l| spec::report::summary(l)).collect();
        println!("{}", repx_core::Json::Array(list));
        return ExitCode::SUCCESS;
    }
    for l in &rows {
        let compilers: Vec<&str> = l.compilers.iter().map(|c| c.id.as_str()).collect();
        let note = if l.deprecated { " (deprecated)" } else { "" };
        println!(
            "  {:<34} {:<28} {}{note}",
            l.id,
            compilers.join(" "),
            l.description
        );
    }
    println!(
        "{}",
        design::paint(
            "muted",
            &format!(
                "{} language variants, from Ghidra's .ldefs; `repx languages ID [COMPILER]` shows one",
                rows.len()
            )
        )
    );
    ExitCode::SUCCESS
}

fn show(l: &'static spec::Language, compiler: Option<&str>, args: &Args) -> ExitCode {
    let compiler = match compiler {
        Some(c) => c.to_string(),
        None => match l.compilers.first() {
            Some(c) => c.id.clone(),
            None => return fail(format!("{} has no compiler", l.id)),
        },
    };
    let p = match l.pspec() {
        Ok(p) => p,
        Err(e) => return fail(format!("{}: {e}", l.processorspec)),
    };
    let c = match l.cspec(&compiler) {
        Ok(c) => c,
        Err(e) => return fail(e),
    };
    if args.json {
        println!("{}", spec::report::language(l, &compiler, &p, &c));
        return ExitCode::SUCCESS;
    }
    print!("{}", spec::dump::language(l));
    if let Some(pc) = &p.program_counter {
        println!(" programcounter {pc}");
    }
    for r in &p.registers {
        let mut what = Vec::new();
        if let Some(g) = &r.group {
            what.push(format!("group={g}"));
        }
        if r.hidden {
            what.push("hidden".into());
        }
        if let Some(a) = &r.alias {
            what.push(format!("alias={a}"));
        }
        if !what.is_empty() {
            println!(" register {} {}", r.name, what.join(" "));
        }
    }
    for s in &p.default_symbols {
        println!(" symbol {} {}", s.name, s.address);
    }
    let space = p.data_space.as_deref().unwrap_or("ram");
    print!("{}", spec::dump::spec(l, &compiler, &p, &c, space, &[]));
    ExitCode::SUCCESS
}

fn for_file(path: &str, args: &Args) -> ExitCode {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => return fail(format!("{path}: {e}")),
    };
    let Some(p) = repx_core::parse::parse(&bytes) else {
        return fail(format!("{path}: not a program repX reads"));
    };
    match spec::for_file(&bytes, &p) {
        Some((l, c)) => {
            if args.json {
                println!(
                    "{}",
                    repx_core::Json::Object(vec![
                        ("language".into(), repx_core::Json::str(l)),
                        ("compiler".into(), repx_core::Json::str(c)),
                    ])
                );
            } else {
                println!("{l} {c}");
            }
            ExitCode::SUCCESS
        }
        None => fail(format!(
            "{path}: no Ghidra loader opinion names a language for it"
        )),
    }
}
