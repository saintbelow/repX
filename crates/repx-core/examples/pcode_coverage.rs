//! How much of each language's constructors the p-code corpora under
//! tests/fixtures/pcode reach (development only).
//!
//!     cargo run -p repx-core --example pcode_coverage

use repx_core::sleigh::{languages, Language};
use std::collections::HashSet;

fn main() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pcode/");
    let stem = |id: &str| -> String {
        id.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    let (mut all, mut hit) = (0usize, 0usize);
    for (i, d) in languages().iter().enumerate() {
        let l = Language::by_index(i).unwrap();
        let mut seen = HashSet::new();
        let prefix = format!("{}.", stem(d.id));
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        let mut any = false;
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if !n.starts_with(&prefix) || !n.ends_with(".bin") {
                continue;
            }
            any = true;
            let b = std::fs::read(e.path()).unwrap();
            let ctx = l.default_context();
            for at in (0..b.len()).step_by(l.alignment() as usize) {
                for c in l.constructors(&b[at..], 0x1000 + at as u64, ctx) {
                    seen.insert(c);
                }
            }
        }
        if !any {
            continue;
        }
        let n = l
            .sla()
            .ctors
            .iter()
            .filter(|c| c.tpl.is_some() || c.tpl.is_none())
            .count();
        all += n;
        hit += seen.len();
        println!(
            "{:40} {:5} of {:5} constructors ({:.0}%)",
            d.id,
            seen.len(),
            n,
            100.0 * seen.len() as f64 / n as f64
        );
    }
    println!(
        "all: {hit} of {all} ({:.0}%)",
        100.0 * hit as f64 / all as f64
    );
}
