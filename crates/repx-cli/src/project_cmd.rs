//! `repx project`: folders that keep several files and their work.

use crate::{design, Args};
use repx_assist::workspace::{root, Workspace};
use std::process::ExitCode;

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("{} {msg}", design::paint_err("err", "error:"));
    ExitCode::FAILURE
}

fn show(w: &Workspace) {
    println!(
        "{}  {}",
        design::paint("accent", &w.name),
        design::paint("muted", &w.dir.display().to_string())
    );
    for f in &w.files {
        let mark = if w.active == Some(f.hash) { "▸" } else { " " };
        println!("  {mark} {:016x}  {}", f.hash, f.title);
    }
    if w.files.is_empty() {
        println!("  no files yet: repx project add \"{}\" <file>...", w.name);
    }
}

/// `repx project new NAME [FILE...]`, `list`, `add NAME FILE...`,
/// `remove NAME HASH`, `show NAME`.
pub fn run(args: &Args) -> ExitCode {
    let rest: Vec<&str> = args.positional.iter().skip(2).map(String::as_str).collect();
    let add = |w: &mut Workspace, files: &[&str]| -> Result<(), String> {
        for p in files {
            let bytes = crate::archive_cmd::read(p)?;
            let name = p.rsplit(['/', '\\', '!']).next().unwrap_or(p);
            let h = w.add(name, &bytes)?;
            if w.active.is_none() {
                w.set_active(h)?;
            }
        }
        Ok(())
    };
    let r = match (args.at(1), rest.as_slice()) {
        (Some("new"), [name, files @ ..]) => Workspace::create(name).and_then(|mut w| {
            add(&mut w, files)?;
            show(&w);
            println!("open it with: repx gui --project \"{}\"", w.name);
            Ok(())
        }),
        (Some("list") | None, []) => {
            let all = Workspace::list();
            if all.is_empty() {
                println!("no projects in {}; make one with `repx project new NAME`", root().display());
            }
            for w in all {
                println!("{:<32} {:>3} files  {}", w.name, w.files.len(), design::paint("muted", &w.dir.display().to_string()));
            }
            Ok(())
        }
        (Some("add"), [q, files @ ..]) if !files.is_empty() => Workspace::find(q).and_then(|mut w| {
            add(&mut w, files)?;
            show(&w);
            Ok(())
        }),
        (Some("remove"), [q, hash]) => Workspace::find(q).and_then(|mut w| {
            let h = u64::from_str_radix(hash.trim_start_matches("0x"), 16).map_err(|_| format!("{hash} isn't a file's hash"))?;
            w.remove(h)?;
            show(&w);
            Ok(())
        }),
        (Some("show"), [q]) => Workspace::find(q).map(|w| show(&w)),
        _ => Err("usage: repx project new NAME [FILE...] | list | add NAME FILE... | remove NAME HASH | show NAME".into()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(e),
    }
}
