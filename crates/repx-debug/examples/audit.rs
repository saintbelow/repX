//! Check the steps repX works out itself against the CPU, one by one.
//!
//! ```sh
//! cargo run --release -p repx-debug --example audit -- PROGRAM [STEPS] [SKIP]
//! ```
//!
//! Each step is computed, then taken for real, and registers, flags and
//! written memory are compared. SKIP runs that many calls of `stage` first.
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
            Ok(done) => {
                for d in &done {
                    println!("ok    {d}");
                }
                println!("{} features work on the real CPU", done.len());
            }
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
