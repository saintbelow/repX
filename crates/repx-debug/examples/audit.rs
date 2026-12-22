//! Check the steps repX works out itself against the CPU, one by one.
//!
//! ```sh
//! cargo run --release -p repx-debug --example audit -- PROGRAM [STEPS] [SKIP]
//! ```
//!
//! Each step is computed, then taken for real, and registers, flags and
//! written memory are compared. SKIP runs that many calls of `stage` first.
//! On Windows the session's threads, modules, memory map, SEH chain and
//! handles are checked too, and the debugger is hidden from the program.
//!
//! `audit PROGRAM features` instead checks the debugger's features against
//! `tools/audit.c` run as `audit features`: breakpoints with conditions and
//! logs, hardware, watch and library breakpoints, signals, threads, handles,
//! the memory map, snapshots, search, allocation, restarting and attaching.

use repx_core::{analysis::Analysis, image::Image};
use repx_debug::{Session, Status};

include!("../tests/common/live.rs");

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.get(1).map(String::as_str) == Some("features") {
        match live_features(&a[0]) {
            Ok(done) => println!("{} features work on the real CPU", done.len()),
            Err(e) => {
                println!("FAIL  {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    let number = |n: usize, d: u64| a.get(n).map_or(d, |v| v.parse().expect("number"));
    let an = Analysis::run(Image::load(&std::fs::read(&a[0]).expect("read")).expect("image"));
    let mut s = Session::launch(&an, &a[0], &[]).expect("launch");
    let skip = number(2, 0);
    if skip > 0 {
        s.toggle_breakpoint(an.find("stage").expect("stage").addr)
            .expect("break");
        for _ in 0..skip {
            s.go().expect("go");
            while s.status == Status::Running {
                s.poll().expect("poll");
            }
        }
        let here = s.pc();
        s.toggle_breakpoint(here).expect("clear");
    }
    #[cfg(windows)]
    windows::views(&an, &mut s);
    let (mut same, mut cpu, mut wrong) = (0u64, 0u64, 0u64);
    for _ in 0..number(1, 10_000) {
        if s.status != Status::Stopped {
            break;
        }
        match s.audit_step().expect("step") {
            None => cpu += 1,
            Some(Ok(())) => same += 1,
            Some(Err(e)) => {
                wrong += 1;
                if wrong <= 10 {
                    println!("DIFFERS {e}");
                }
            }
        }
    }
    println!(
        "{same} steps worked out here match the CPU, {wrong} differ, {cpu} left to the CPU; {}",
        s.reason
    );
    std::process::exit((wrong > 0) as i32);
}

#[cfg(windows)]
mod windows {
    use repx_core::{analysis::Analysis, Json};
    use repx_debug::Session;

    fn ask(a: &Analysis, s: &mut Session, act: &str) -> Json {
        let r = Json::Object(vec![("act".into(), Json::str(act))]);
        s.request(a, &r).unwrap_or_else(|e| panic!("{act}: {e}"))
    }

    fn rows(j: &Json) -> &[Json] {
        j.get("rows").and_then(Json::as_array).unwrap_or(&[])
    }

    /// What only Windows shows, through the same requests the GUI makes.
    pub fn views(a: &Analysis, s: &mut Session) {
        let threads = ask(a, s, "threads");
        assert!(!rows(&threads).is_empty(), "threads: {threads}");
        let modules = ask(a, s, "modules");
        let text = modules.to_string().to_lowercase();
        assert!(
            text.contains("ntdll.dll") && text.contains("audit"),
            "modules: {modules}"
        );
        let map = ask(a, s, "regions");
        let labelled = |want: &str| {
            rows(&map).iter().any(|r| {
                r.get("label")
                    .and_then(Json::as_str)
                    .is_some_and(|l| l.contains(want))
            })
        };
        assert!(
            labelled(".text") && labelled("stack of thread"),
            "memory map: {map}"
        );
        let seh = ask(a, s, "seh");
        let entries = rows(&seh);
        if seh.get("kind").and_then(Json::as_str) == Some("x86") {
            // From FS:[0] to the record that ends every chain.
            assert!(!entries.is_empty(), "SEH: {seh}");
            assert_eq!(
                seh.get("end").and_then(Json::as_str),
                Some("the end of the chain")
            );
        } else {
            assert!(entries.len() >= 2, "unwound: {seh}");
            assert!(
                entries
                    .iter()
                    .any(|r| !matches!(r.get("handler"), None | Some(Json::Null))),
                "a frame with a handler: {seh}"
            );
        }
        let handles = ask(a, s, "handles");
        assert!(
            handles.get("count").and_then(Json::as_u64).unwrap_or(0) > 0,
            "{handles}"
        );
        let hidden = ask(a, s, "hide");
        assert!(!rows(&hidden).is_empty(), "{hidden}");
        println!(
            "windows: {} threads, {} modules, {} regions, {} {} SEH entries, {} handles, hidden in {} PEB(s)",
            rows(&threads).len(),
            rows(&modules).len(),
            rows(&map).len(),
            entries.len(),
            seh.get("kind").and_then(Json::as_str).unwrap_or(""),
            handles.get("count").and_then(Json::as_u64).unwrap_or(0),
            rows(&hidden).len()
        );
    }
}
