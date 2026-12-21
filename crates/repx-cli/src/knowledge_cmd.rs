//! `knowledge`, and `learn` with files: a person's own documents, which
//! conversations and agents read beside the library.

use crate::{design, Args};
use repx_assist::knowledge;
use repx_core::Json;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::OnceLock;

fn path() -> PathBuf {
    std::env::var_os("REPX_KNOWLEDGE").map_or_else(
        || {
            let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
            home.map_or_else(|| PathBuf::from("."), PathBuf::from)
                .join(".repx")
                .join("knowledge.jsonl")
        },
        PathBuf::from,
    )
}

/// Bring back the documents given to earlier runs, once.
pub fn remember() {
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| {
        knowledge::import(&std::fs::read_to_string(path()).unwrap_or_default());
        knowledge::take_unsaved();
    });
}

/// Save what is new. Another repX may have added something meanwhile, so that
/// is read again first.
pub fn keep() {
    if knowledge::take_unsaved() {
        knowledge::import(&std::fs::read_to_string(path()).unwrap_or_default());
        write();
        knowledge::take_unsaved();
    }
}

fn write() {
    let p = path();
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let new = p.with_extension("new");
    let done = std::fs::write(&new, knowledge::export()).and_then(|()| std::fs::rename(&new, &p));
    if let Err(e) = done {
        eprintln!(
            "{} your documents could not be saved to {}: {e}",
            design::paint_err("warn", "note:"),
            p.display()
        );
    }
}

/// Forget one subject, or all of them, for good.
pub fn forget(name: Option<&str>) -> usize {
    let n = knowledge::forget(name);
    write();
    knowledge::take_unsaved();
    n
}

/// Take in documents: text, Markdown or source code.
pub fn add(paths: &[String]) -> ExitCode {
    remember();
    let mut code = ExitCode::SUCCESS;
    for p in paths {
        match std::fs::read(p).map(String::from_utf8) {
            Ok(Ok(text)) => {
                let name = std::path::Path::new(p)
                    .file_name()
                    .map_or(p.clone(), |n| n.to_string_lossy().into_owned());
                let n = knowledge::add_document(&name, &text);
                println!("Read {name}: {n} section{}.", if n == 1 { "" } else { "s" });
            }
            Ok(Err(_)) => {
                eprintln!("{} {p} is not text", design::paint_err("err", "error:"));
                code = ExitCode::FAILURE;
            }
            Err(e) => {
                eprintln!("{} {p}: {e}", design::paint_err("err", "error:"));
                code = ExitCode::FAILURE;
            }
        }
    }
    keep();
    code
}

/// `repx knowledge [forget NAME | forget --all]`.
pub fn run_knowledge(args: &Args) -> ExitCode {
    remember();
    match (
        args.at(1),
        args.positional.get(2..).unwrap_or(&[]).join(" "),
    ) {
        (Some("forget"), name) if !name.is_empty() || args.all => {
            let n = forget(Some(name.as_str()).filter(|n| !n.is_empty()));
            println!("Forgot {n} section{}.", if n == 1 { "" } else { "s" });
            ExitCode::SUCCESS
        }
        (None, _) => {
            let known = knowledge::learned();
            if args.json {
                println!(
                    "{}",
                    Json::Array(
                        known
                            .iter()
                            .filter_map(|(_, e)| e.page.as_ref())
                            .map(|p| Json::Object(vec![
                                ("name".into(), Json::str(p.names[0].clone())),
                                ("url".into(), Json::str(p.url.clone())),
                                ("text".into(), Json::str(p.text.clone())),
                            ]))
                            .collect()
                    )
                    .to_string_pretty(2)
                );
                return ExitCode::SUCCESS;
            }
            for (_, e) in &known {
                println!(
                    "{}  {}",
                    design::paint("accent", e.name),
                    design::paint("muted", e.page.as_ref().map_or("", |p| &p.url))
                );
                println!("  {}", e.summary);
            }
            println!("{}", design::paint("muted", &format!("{} written entries, the library, and {} sections of your documents, kept in {}", knowledge::all().len(), known.len(), path().display())));
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!(
                "{} usage: repx knowledge [forget NAME | forget --all]",
                design::paint_err("err", "error:")
            );
            ExitCode::FAILURE
        }
    }
}
