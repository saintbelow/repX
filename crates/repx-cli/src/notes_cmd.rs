//! `repx note` / `repx notes`: the analyst's notebook.

use crate::{design, Args};
use repx_assist::{Note, Notebook};
use repx_core::Json;
use std::process::ExitCode;

fn fail(msg: &str) -> ExitCode {
    eprintln!("{} {msg}", design::paint_err("err", "error:"));
    ExitCode::FAILURE
}

/// `repx note <text…> [--file F]`.
pub fn run_note(args: &Args) -> ExitCode {
    let text = args.positional[1..].join(" ");
    if text.trim().is_empty() {
        return fail("usage: repx note <text…> [--file F]");
    }
    let hash = match &args.file {
        None => None,
        Some(f) => match std::fs::read(f) {
            Ok(b) => Some(format!("0x{:016x}", repx_core::triage(&b).content_hash)),
            Err(e) => return fail(&format!("cannot read {f}: {e}")),
        },
    };
    let mut book = Notebook::open_default();
    match book.add(Note {
        id: 0,
        at: 0,
        text,
        file: args.file.clone(),
        hash,
    }) {
        Ok(id) => {
            println!("note #{id} saved in {}", book.path().display());
            ExitCode::SUCCESS
        }
        Err(e) => fail(&format!("cannot write {}: {e}", book.path().display())),
    }
}

/// `repx notes [query…] [--forget N] [--json]`.
pub fn run_notes(args: &Args) -> ExitCode {
    let mut book = Notebook::open_default();
    if let Some(id) = args.forget {
        return match book.forget(id) {
            Ok(true) => {
                println!("note #{id} deleted");
                ExitCode::SUCCESS
            }
            Ok(false) => fail(&format!("no note #{id}")),
            Err(e) => fail(&format!("cannot write {}: {e}", book.path().display())),
        };
    }
    let query = args.positional[1..].join(" ");
    let hits: Vec<&Note> = if query.trim().is_empty() {
        book.notes.iter().collect()
    } else {
        book.recall(&query, None, 20)
    };
    if args.json {
        let rows = Json::Array(hits.iter().map(|n| n.to_json()).collect());
        println!("{}", rows.to_string_pretty(2));
        return ExitCode::SUCCESS;
    }
    for n in &hits {
        let about = n
            .file
            .as_deref()
            .map(|f| format!("  ({f})"))
            .unwrap_or_default();
        println!(
            "{} {}{}",
            design::paint("accent", &format!("#{}", n.id)),
            n.text,
            design::paint("muted", &about)
        );
    }
    println!(
        "{} {} of {} in {}",
        design::paint("muted", "notes   :"),
        hits.len(),
        book.notes.len(),
        book.path().display()
    );
    ExitCode::SUCCESS
}
