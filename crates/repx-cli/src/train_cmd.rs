//! `repx train`, and learning by itself while nobody is using it.
//!
//! What it learns from is in `~/.repx/lessons.jsonl`, and what it learned in
//! `~/.repx/learned.bin`. Neither leaves this computer, and deleting the second
//! gives back the model as it came.

use crate::{brain_cmd, design, knowledge_cmd, settings, Args};
use repx_assist::lessons;
use repx_slm::brain;
use repx_slm::train::Learned;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// New lessons worth starting for.
const ENOUGH: usize = 6;
/// How long nobody must have asked for anything.
const QUIET: Duration = Duration::from_secs(600);

fn beside(name: &str) -> PathBuf {
    brain_cmd::path().with_file_name(name)
}

fn put(name: &str, bytes: &[u8]) -> std::io::Result<()> {
    let p = beside(name);
    std::fs::create_dir_all(p.parent().unwrap_or(&p))?;
    let new = p.with_extension("new");
    std::fs::write(&new, bytes)?;
    std::fs::rename(new, p)
}

/// Bring back lessons, and what was learned from them.
pub fn remember() {
    static DONE: OnceLock<()> = OnceLock::new();
    DONE.get_or_init(|| {
        lessons::import(&std::fs::read_to_string(beside("lessons.jsonl")).unwrap_or_default());
        lessons::take_unsaved();
        if let (Some(b), Ok(bytes)) = (brain::shared(), std::fs::read(beside("learned.bin"))) {
            match Learned::read(&bytes, &b) {
                Some(l) => b.set_learned(Some(Arc::new(l))),
                None => eprintln!(
                    "{} what was learned belongs to another model, so it isn't used",
                    design::paint_err("warn", "note:")
                ),
            }
        }
    });
}

/// Save lessons if there are new ones.
pub fn keep() {
    if lessons::take_unsaved() {
        if let Err(e) = put("lessons.jsonl", lessons::export().as_bytes()) {
            eprintln!(
                "{} lessons could not be saved: {e}",
                design::paint_err("warn", "note:")
            );
        }
    }
}

fn learn(tell: &mut dyn FnMut(f32) -> bool) -> Option<lessons::Outcome> {
    let b = brain::shared()?;
    let o = lessons::learn(&b, tell);
    keep();
    if let (Some(o), Some(l)) = (&o, b.learned()) {
        if o.accepted {
            if let Err(e) = put("learned.bin", &l.write()) {
                eprintln!(
                    "{} what was learned could not be saved: {e}",
                    design::paint_err("warn", "note:")
                );
            }
        }
    }
    o
}

/// `repx train [forget]`.
pub fn run(args: &Args) -> ExitCode {
    let fail = |e: &str| {
        eprintln!("{} {e}", design::paint_err("err", "error:"));
        ExitCode::FAILURE
    };
    if args.at(1) == Some("forget") {
        lessons::clear();
        keep();
        let _ = std::fs::remove_file(beside("learned.bin"));
        println!("Forgotten. The model is as it came.");
        return ExitCode::SUCCESS;
    }
    if args.at(1).is_some() {
        return fail("usage: repx train [forget]");
    }
    knowledge_cmd::remember();
    if !brain_cmd::load() {
        return fail("this needs the larger model; see `repx brain`");
    }
    remember();
    let (new, all) = lessons::count();
    println!(
        "{new} new lesson{} of {all}. Ctrl-C stops without changing anything.",
        if new == 1 { "" } else { "s" }
    );
    let (start, talk) = (Instant::now(), std::io::stdout().is_terminal());
    let mut shown = -1;
    let o = learn(&mut |p| {
        let now = (p * 100.0) as i32;
        if talk && now != shown {
            shown = now;
            let left = start.elapsed().as_secs_f32() / p.max(0.01) * (1.0 - p);
            print!("\r{now:>3}%  about {:.0} min left   ", (left / 60.0).ceil());
            let _ = std::io::stdout().flush();
        }
        true
    });
    if talk {
        println!();
    }
    match o {
        None => println!("There is nothing new to learn yet. Rename functions, rate answers, or add documents with `repx learn FILE`."),
        Some(o) => {
            println!("Its surprise at {} lessons went from {:.2} to {:.2}.", o.lessons, o.before, o.after);
            println!("At what it must not forget it went from {:.2} to {:.2}.", o.kept_before, o.kept_after);
            println!("{}", if o.accepted { "It keeps what it learned." } else { "It got worse, so it keeps nothing of this." });
        }
    }
    ExitCode::SUCCESS
}

/// When something was last asked for, in seconds since the program started.
static LAST: AtomicU64 = AtomicU64::new(0);
/// How far learning is, in percent, plus one; 0 when it isn't.
static AT: AtomicU64 = AtomicU64::new(0);

fn now() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    START.get_or_init(Instant::now).elapsed().as_secs()
}

/// Somebody is using repX.
pub fn touched() {
    LAST.store(now(), Ordering::Relaxed);
}

/// Percent done, while it is learning.
pub fn progress() -> Option<u64> {
    AT.load(Ordering::Relaxed).checked_sub(1)
}

/// Learn in the background whenever there is enough that is new and nobody has
/// asked for anything in a while. It stops as soon as somebody does.
pub fn by_itself() {
    let quiet = || Duration::from_secs(now().saturating_sub(LAST.load(Ordering::Relaxed))) > QUIET;
    loop {
        std::thread::sleep(Duration::from_secs(20));
        if settings::Choices::now().learn
            && quiet()
            && brain::shared().is_some()
            && lessons::count().0 >= ENOUGH
        {
            learn(&mut |p| {
                AT.store((p * 100.0) as u64 + 1, Ordering::Relaxed);
                quiet()
            });
            AT.store(0, Ordering::Relaxed);
        }
    }
}
