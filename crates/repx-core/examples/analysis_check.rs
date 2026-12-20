//! Sanity-check function discovery on a real binary.
//!
//! ```sh
//! cargo run --release -p repx-core --example analysis_check -- FILE [REF.dis]
//! ```
//!
//! Prints how much of each code region the discovered functions cover, and
//! with an `llvm-objdump -d` listing, how many instruction starts agree.

use repx_core::{analysis::Analysis, image::Image};
use std::collections::HashSet;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let bytes = std::fs::read(&args[0]).expect("read file");
    let Some(image) = Image::load(&bytes) else {
        println!("{}: no native image", args[0]);
        return;
    };
    let (seeds, imports) = (image.seeds.len(), image.imports.len());
    let a = Analysis::run(image);
    let fs = a.functions.values();
    let insns: usize = fs.clone().map(|f| f.insn_count()).sum();
    let bad: Vec<_> = fs.clone().filter(|f| f.bad.is_some()).collect();
    println!(
        "{}: {} {} | {} functions from {seeds} seeds, {insns} insns, {imports} import slots, {} thunks, {} noreturn, {} unresolved jumps, {} incomplete",
        args[0], a.image.program.format, a.image.arch(), a.functions.len(),
        fs.clone().filter(|f| f.thunk.is_some()).count(),
        fs.clone().filter(|f| f.noreturn).count(),
        fs.clone().map(|f| f.unresolved_jumps).sum::<u32>(),
        bad.len()
    );
    for r in a.image.regions.iter().filter(|r| r.code) {
        let mut spans: Vec<(u64, u64)> = fs
            .clone()
            .flat_map(|f| &f.blocks)
            .filter(|b| r.contains(b.start))
            .map(|b| (b.start, b.end))
            .collect();
        spans.sort_unstable();
        let (mut covered, mut at, mut gaps) = (0u64, r.va, Vec::new());
        for (s, e) in spans {
            if s > at {
                gaps.push((at, s - at));
            }
            covered += e.max(at) - s.max(at);
            at = at.max(e);
        }
        gaps.push((at, (r.va + r.size).saturating_sub(at)));
        gaps.sort_by_key(|g| std::cmp::Reverse(g.1));
        let top: Vec<String> = gaps
            .iter()
            .take(4)
            .map(|(a, n)| format!("{a:x}+{n}"))
            .collect();
        println!(
            "  {:<24} {:>9} bytes, {:>6.2}% covered; largest gaps {}",
            r.name,
            r.size,
            100.0 * covered as f64 / r.size as f64,
            top.join(" ")
        );
    }
    for f in bad.iter().take(5) {
        println!("  incomplete: {} at {:x}", f.name, f.bad.unwrap());
    }
    // SHOW_JUMPS=n: the code leading up to the first n unresolved jumps.
    let show = std::env::var("SHOW_JUMPS")
        .ok()
        .and_then(|n| n.parse().ok())
        .unwrap_or(0);
    let open = fs
        .clone()
        .filter(|f| f.unresolved_jumps > 0)
        .flat_map(|f| f.blocks.iter().map(move |b| (f, b)));
    let open = open.filter(|(f, b)| {
        b.succ.is_empty()
            && a.insns(b).last().is_some_and(|i| {
                i.flow == repx_core::disasm::Flow::Jump
                    && i.target.is_none()
                    && !f.refs.iter().any(|r| r.from == i.addr)
            })
    });
    for (f, b) in open.take(show) {
        println!("  -- {}", f.name);
        let before = f
            .blocks
            .iter()
            .filter(|p| p.succ.iter().any(|s| s.0 == b.start))
            .take(1);
        for i in before
            .chain([b])
            .flat_map(|b| a.insns(b))
            .collect::<Vec<_>>()
            .iter()
            .rev()
            .take(13)
            .rev()
        {
            println!("     {:x}  {i}", i.addr);
        }
    }
    if let Some(r) = args.get(1) {
        let text = std::fs::read_to_string(r).expect("read reference");
        let want: HashSet<u64> = text
            .lines()
            .filter_map(|l| u64::from_str_radix(l.trim_start().split_once(": ")?.0, 16).ok())
            .collect();
        let mine: Vec<u64> = fs
            .flat_map(|f| &f.blocks)
            .flat_map(|b| a.insns(b))
            .map(|i| i.addr)
            .collect();
        let miss: Vec<String> = mine
            .iter()
            .filter(|a| !want.contains(a))
            .take(6)
            .map(|a| format!("{a:x}"))
            .collect();
        let n = mine.iter().filter(|a| !want.contains(a)).count();
        println!(
            "  instruction starts unknown to LLVM: {n} of {} {}",
            mine.len(),
            miss.join(" ")
        );
    }
}
