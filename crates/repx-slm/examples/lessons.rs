//! How well the shipped engine predicts lessons it has not seen.
//!
//! ```sh
//! python3 tools/slm/generate.py 300 12345 lessons.jsonl
//! cargo run --release -p repx-slm --example lessons -- MODEL lessons.jsonl
//! ```
//!
//! The trainer prints its own loss, computed by different code on full-size
//! weights. If this engine, its tokenizer or the rounding of the weights were
//! wrong, the number here would be much worse than that one.

use repx_core::Json;
use repx_slm::{Mind, Slm};
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let slm = Slm::read(&std::fs::read(&args[0]).expect("model")).expect("a repX model");
    let slm = Arc::new(slm);
    let (mut loss, mut right, mut n) = (0f64, 0usize, 0usize);
    for line in std::fs::read_to_string(&args[1]).expect("lessons").lines() {
        let lesson = Json::parse(line).expect("JSON");
        let mut m = Mind::new(slm.clone());
        for part in lesson.as_array().expect("a list") {
            let part = part.as_array().expect("text and whether it is learned");
            let seen = m.follow(part[0].as_str().expect("text"));
            // Only what repX's side says is learned; the rest is given.
            if matches!(part[1], Json::Bool(true)) {
                for (chance, first) in seen {
                    loss -= f64::from(chance.ln());
                    right += first as usize;
                    n += 1;
                }
            }
        }
    }
    println!(
        "{n} tokens: loss {:.4}, first choice right {:.1}%",
        loss / n as f64,
        right as f64 / n as f64 * 100.0
    );
}
