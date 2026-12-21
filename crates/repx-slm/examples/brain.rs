//! Try the larger model, and time it.
//!
//! ```sh
//! cargo run --release -p repx-slm --example brain -- FILE "a question" [THREADS]
//! cargo run --release -p repx-slm --example brain -- FILE --ids IDS.json    # for comparing
//! ```

use repx_slm::brain::{Brain, Memory};
use std::io::Write;
use std::time::Instant;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let cores = std::thread::available_parallelism().map_or(4, |n| n.get());
    let threads = a
        .get(2)
        .and_then(|n| n.parse().ok())
        .unwrap_or(cores * 2 / 3);
    let t = Instant::now();
    let b = Brain::read(std::fs::read(&a[0]).expect("file"), threads).expect("a model");
    println!("{} read in {:.1?}, {threads} threads", b.name, t.elapsed());
    let mut mem = Memory::default();
    let best = |s: &[f32]| {
        s.iter()
            .enumerate()
            .max_by(|a, b| a.1.total_cmp(b.1))
            .map_or(0, |x| x.0 as u32)
    };
    if a[1] == "--ids" {
        let ids: Vec<u32> = std::fs::read_to_string(&a[2])
            .unwrap()
            .trim_matches(['[', ']', '\n'])
            .split(',')
            .map(|n| n.trim().parse().unwrap())
            .collect();
        let s = b.hear(&mut mem, &ids, &|| true).unwrap();
        let mut order: Vec<usize> = (0..s.len()).collect();
        order.sort_by(|x, y| s[*y].total_cmp(&s[*x]));
        println!(
            "{:?}",
            order[..8]
                .iter()
                .map(|i| (*i, (s[*i] * 100.0).round() / 100.0))
                .collect::<Vec<_>>()
        );
        return;
    }
    let text = format!(
        "<|im_start|>user\n{}<|im_end|>\n<|im_start|>assistant\n<think>\n\n</think>\n\n",
        a[1]
    );
    let ids = b.vocab.encode(&text, true);
    let t = Instant::now();
    let mut s = b.hear(&mut mem, &ids, &|| true).expect("a short question");
    let read = t.elapsed();
    let (t, mut n, end) = (Instant::now(), 0, b.vocab.mark("<|im_end|>"));
    loop {
        let id = best(&s);
        if Some(id) == end || n > 300 {
            break;
        }
        let _ = std::io::stdout().write_all(b.vocab.bytes(id));
        let _ = std::io::stdout().flush();
        n += 1;
        s = b.next(&mut mem, id).expect("room");
    }
    println!(
        "\n{} tokens read at {:.0} a second; {n} written at {:.1} a second",
        ids.len(),
        ids.len() as f64 / read.as_secs_f64(),
        n as f64 / t.elapsed().as_secs_f64()
    );
}
