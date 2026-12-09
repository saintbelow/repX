//! Dev harness: time one forward pass at several batch sizes.
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let threads: usize = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(8);
    let rx = remx::Remx::open(std::path::Path::new(&a[1]), threads).unwrap();
    for nb in [1usize, 8, 32, 64, 128] {
        let mut s = rx.model.session(1024, nb);
        let toks: Vec<u32> = (0..nb as u32).map(|i| 1000 + i).collect();
        rx.model.forward(&mut s, &toks, 0, false).unwrap(); // warm
        let before: Vec<u64> = remx::model::PROFILE
            .iter()
            .map(|a| a.load(std::sync::atomic::Ordering::Relaxed))
            .collect();
        let t = std::time::Instant::now();
        rx.model.forward(&mut s, &toks, nb, false).unwrap();
        let dt = t.elapsed().as_secs_f64();
        let ph: Vec<String> = remx::model::PROFILE
            .iter()
            .zip(&before)
            .map(|(a, b)| {
                format!(
                    "{:.0}",
                    (a.load(std::sync::atomic::Ordering::Relaxed) - b) as f64 / 1e6
                )
            })
            .collect();
        println!(
            "batch {nb:4}: {:8.1} ms  {:8.1} tok/s   [qkv/att/out/ffn/logits ms: {}]",
            dt * 1e3,
            nb as f64 / dt,
            ph.join(" ")
        );
    }
}
