//! Step a real process and the emulator together and compare every register.
//!
//! ```sh
//! cargo run --release -p repx-debug --example lockstep -- PROGRAM FUNCTION [STEPS]
//! ```
//!
//! Runs PROGRAM to FUNCTION, forks it into the emulator, then steps both. Also
//! times the two engines.

use repx_core::{analysis::Analysis, emulate::Stop, image::Image};
use repx_debug::{Session, Status};
use std::time::Instant;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let steps: usize = a.get(2).map_or(3000, |n| n.parse().expect("steps"));
    let an = Analysis::run(Image::load(&std::fs::read(&a[0]).expect("read")).expect("image"));
    let f = an.find(&a[1]).expect("function").addr;
    let t = Instant::now();
    let mut live = Session::launch(&an, &a[0], &["one".into()]).expect("launch");
    println!(
        "launched to the entry point in {:.0?}: {}",
        t.elapsed(),
        live.reason
    );
    live.run_to(f).expect("run");
    while live.status == Status::Running {
        live.poll().expect("poll");
    }
    assert_eq!(live.pc(), f, "{}", live.reason);

    // Record the emulator's path first, then make the process follow it.
    let mut path = vec![];
    live.fork().expect("fork");
    let t = Instant::now();
    let mut stopped = None;
    for _ in 0..steps {
        path.push(live.registers());
        live.step().expect("step");
        if live.status != Status::Stopped || live.reason != "stepped" {
            stopped = Some(live.reason.clone());
            break;
        }
    }
    let emulated = t.elapsed() / path.len() as u32;
    let mut undone = 0;
    while live.registers() != path[0] {
        live.back().expect("back");
        undone += 1;
    }
    live.rejoin().expect("rejoin");
    assert_eq!(live.registers(), path[0], "the process did not move");

    let t = Instant::now();
    for (n, want) in path.iter().enumerate() {
        let got = live.registers();
        if got != *want {
            let d: Vec<String> = (0..32)
                .filter(|&k| got.0[k] != want.0[k])
                .map(|k| format!("r{k}: live {:#x} emulated {:#x}", got.0[k], want.0[k]))
                .collect();
            println!(
                "MISMATCH after {n} steps at live {:#x}, emulated {:#x}: {}",
                got.1,
                want.1,
                d.join(", ")
            );
            std::process::exit(1);
        }
        live.step().expect("live step");
    }
    println!(
        "{} steps agree on every register; {undone} undone exactly",
        path.len()
    );
    println!(
        "per step: live {:.0?}, emulated {:.2?}",
        t.elapsed() / path.len() as u32,
        emulated
    );
    if let Some(s) = stopped {
        println!("the emulator stopped first: {s}");
    }
    let _ = Stop::Step;
}
