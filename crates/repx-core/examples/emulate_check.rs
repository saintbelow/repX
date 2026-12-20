//! Emulate functions of an object file and compare with known results.
//!
//! Reads `name arg… = expected` lines from standard input (decimal, signed).
//! `tools/emulate_check.py` produces them by running the same C natively.
//! Also checks that undoing every step restores the starting state exactly.

use repx_core::emulate::{Machine, Stop};
use repx_core::{analysis::Analysis, image::Image};
use std::collections::BTreeMap;

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: emulate_check OBJECT < cases");
    let a = Analysis::run(Image::load(&std::fs::read(&path).expect("read")).expect("image"));
    let (mut ok, mut steps, mut spent) = (0u64, 0u64, std::time::Duration::ZERO);
    let mut wrong: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let mut skipped: BTreeMap<String, u64> = BTreeMap::new();
    for line in std::io::stdin().lines().map_while(Result::ok) {
        let (call, want) = line.split_once(" = ").expect("case");
        let mut w = call.split(' ');
        let name = w.next().unwrap_or("");
        let args: Vec<u64> = w
            .map(|v| v.parse::<i128>().expect("number") as u64)
            .collect();
        let (want, bits) = want.split_once(" : ").expect("width");
        let mask = if bits == "64" {
            u64::MAX
        } else {
            u32::MAX as u64
        };
        let want = want.parse::<i128>().expect("number") as u64 & mask;
        let Some(f) = a.find(name) else { continue };
        let mut m = Machine::call(&a.image, f.addr, &args);
        let before = (m.pc, m.regs);
        let t = std::time::Instant::now();
        let stop = m.run(2_000_000);
        spent += t.elapsed();
        steps += m.count;
        match stop {
            Stop::Returned(v) if v & mask == want => ok += 1,
            Stop::Unsupported(i) => {
                *skipped.entry(format!("{name} ({i})")).or_default() += 1;
                continue;
            }
            s => {
                let e = wrong
                    .entry(name.into())
                    .or_insert((0, format!("{call}: want {want:#x}, {s:x?} at {:#x}", m.pc)));
                e.0 += 1;
            }
        }
        while m.back() {}
        if (m.pc, m.regs) != before || m.count != 0 {
            wrong
                .entry(name.into())
                .or_insert((0, "undo did not restore the start".into()))
                .0 += 1;
        }
    }
    println!(
        "{path}: {ok} ok, {} wrong, {} not emulated; {:.1} million instructions/s",
        wrong.values().map(|w| w.0).sum::<u64>(),
        skipped.values().sum::<u64>(),
        steps as f64 / spent.as_secs_f64() / 1e6
    );
    for (n, (c, ex)) in &wrong {
        println!("  WRONG {n} ×{c}: {ex}");
    }
    for (n, c) in &skipped {
        println!("  not emulated: {n} ×{c}");
    }
    std::process::exit(!wrong.is_empty() as i32);
}
