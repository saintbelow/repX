//! `repx brain`: the larger model, a separate file because of its size.

use crate::{design, settings, Args};
use repx_slm::brain::{self, Brain};
use std::path::PathBuf;
use std::process::ExitCode;

pub fn path() -> PathBuf {
    std::env::var_os("REPX_BRAIN").map_or_else(
        || {
            let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
            home.map_or_else(|| PathBuf::from("."), PathBuf::from)
                .join(".repx")
                .join("brain.bin")
        },
        PathBuf::from,
    )
}

/// Threads worth using. Chips with slow and fast cores do best on the fast.
fn threads() -> usize {
    std::thread::available_parallelism().map_or(4, |n| (n.get() * 2).div_ceil(3))
}

/// Load the larger model if it is installed and wanted. It takes a second or
/// two, so an interface does this in the background.
pub fn load() -> bool {
    // One at a time: a second copy would take gigabytes for nothing.
    static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    if brain::shared().is_some() {
        return true;
    }
    let p = path();
    if !settings::Choices::now().brain || !p.is_file() {
        return false;
    }
    match std::fs::read(&p)
        .map_err(|e| e.to_string())
        .and_then(|b| Brain::read(b, threads()))
    {
        Ok(b) => brain::provide(b),
        Err(e) => {
            eprintln!(
                "{} the larger model at {} can't be used: {e}",
                design::paint_err("warn", "note:"),
                p.display()
            );
            false
        }
    }
}

/// `repx brain [install FILE | on | off | remove]`.
pub fn run(args: &Args) -> ExitCode {
    let p = path();
    let fail = |e: String| {
        eprintln!("{} {e}", design::paint_err("err", "error:"));
        ExitCode::FAILURE
    };
    match (args.at(1), args.at(2)) {
        (None, _) => {
            let on = settings::Choices::now().brain;
            match std::fs::metadata(&p) {
                Ok(m) => println!("The larger model is installed ({:.1} GB at {}) and {}.", m.len() as f64 / 1e9, p.display(), if on { "on" } else { "off" }),
                Err(_) => println!("The larger model isn't installed. repX uses its small built-in one.\n`repx brain install FILE` adds it."),
            }
            ExitCode::SUCCESS
        }
        (Some("install"), Some(from)) => {
            let bytes = match std::fs::read(from) {
                Ok(b) => b,
                Err(e) => return fail(format!("{from}: {e}")),
            };
            // Look before putting it where every start would read it.
            let name = match Brain::read(bytes, 1) {
                Ok(b) => b.name.clone(),
                Err(e) => return fail(format!("{from}: {e}")),
            };
            let new = p.with_extension("new");
            let put = || {
                std::fs::create_dir_all(p.parent().unwrap_or(&p))?;
                // On a Mac this shares the space until one of them changes.
                std::fs::copy(from, &new)?;
                std::fs::rename(&new, &p)
            };
            match put() {
                Ok(()) => {
                    println!("Installed {name}. Conversations use it from now on.");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("{}: {e}", p.display())),
            }
        }
        (Some("remove"), None) => match std::fs::remove_file(&p) {
            Ok(()) => {
                println!("Removed. repX uses its small built-in model.");
                ExitCode::SUCCESS
            }
            Err(e) => fail(format!("{}: {e}", p.display())),
        },
        (Some(w @ ("on" | "off")), None) => match (settings::Choices {
            brain: w == "on",
            ..settings::Choices::now()
        })
        .save()
        {
            Ok(()) => {
                println!("The larger model is {w}.");
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        _ => fail("usage: repx brain [install FILE | on | off | remove]".into()),
    }
}
