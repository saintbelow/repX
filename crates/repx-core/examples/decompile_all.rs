//! Decompile every function of a binary, to find crashes and slow cases.
//!
//! ```sh
//! cargo run --release -p repx-core --example decompile_all -- FILE
//! ```

use repx_core::{analysis::Analysis, decompile::decompile, image::Image};
use std::time::{Duration, Instant};

fn main() {
    let path = std::env::args().nth(1).expect("usage: decompile_all FILE");
    let bytes = std::fs::read(&path).expect("read file");
    let a = Analysis::run(Image::load(&bytes).expect("no native image"));
    std::panic::set_hook(Box::new(|_| {}));
    let start = Instant::now();
    let (mut lines, mut gotos, mut opaque, mut noted) = (0usize, 0usize, 0usize, 0usize);
    let mut slow: Vec<(Duration, String)> = Vec::new();
    let mut failed = Vec::new();
    for f in a.functions.values() {
        let t = Instant::now();
        // Only effective when built with `panic = "unwind"`.
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| decompile(&a, f))) {
            Ok(d) => {
                lines += d.lines.len();
                gotos += d
                    .lines
                    .iter()
                    .filter(|l| l.text.starts_with("goto "))
                    .count();
                opaque += d.lines.iter().filter(|l| l.text.contains("__")).count();
                noted += !d.notes.is_empty() as usize;
                let labels: Vec<&str> = d
                    .lines
                    .iter()
                    .filter_map(|l| l.text.strip_suffix(':'))
                    .collect();
                if let Some(l) = d
                    .lines
                    .iter()
                    .filter_map(|l| l.text.strip_prefix("goto "))
                    .find(|g| !labels.contains(&g.trim_end_matches(';')))
                {
                    failed.push(format!("{} (goto {l} has no label)", f.name));
                }
            }
            Err(e) => {
                let why = e
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()));
                failed.push(format!("{} ({})", f.name, why.unwrap_or_default()));
            }
        }
        slow.push((
            t.elapsed(),
            format!("{} ({} blocks)", f.name, f.blocks.len()),
        ));
    }
    slow.sort_by_key(|s| std::cmp::Reverse(s.0));
    println!(
        "{path}: {} functions, {lines} lines in {:.2?}; {gotos} gotos, {opaque} lines with intrinsics, {noted} with notes, {} failed",
        a.functions.len(), start.elapsed(), failed.len()
    );
    println!(
        "  slowest: {}",
        slow.iter()
            .take(3)
            .map(|s| format!("{} {:.0?}", s.1, s.0))
            .collect::<Vec<_>>()
            .join(", ")
    );
    for f in failed.iter().take(8) {
        println!("  FAILED {f}");
    }
    if !failed.is_empty() {
        std::process::exit(1);
    }
}
