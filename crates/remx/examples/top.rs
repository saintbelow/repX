//! Dev harness: greedy steps with the top candidates and their logits.
//! `cargo run --release -p remx --example top -- <model.gguf> "raw prompt" [steps]`
fn main() {
    let a: Vec<String> = std::env::args().collect();
    remx::quant::set_precise(std::env::var_os("REMX_PRECISE").is_some());
    let rx = remx::Remx::open(std::path::Path::new(&a[1]), 8).unwrap();
    let steps: usize = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(16);
    let ids = rx.tok.encode(&a[2]);
    println!("prompt tokens ({}): {:?}", ids.len(), ids);
    let mut s = rx.session(2048);
    let mut pos = 0;
    for c in ids.chunks(s.max_batch) {
        rx.model
            .forward(&mut s, c, pos, pos + c.len() == ids.len())
            .unwrap();
        pos += c.len();
    }
    for _ in 0..steps {
        let mut idx: Vec<usize> = (0..s.logits.len()).collect();
        idx.sort_by(|&x, &y| s.logits[y].total_cmp(&s.logits[x]));
        let top: Vec<String> = idx[..4]
            .iter()
            .map(|&i| format!("{:?} {:.3}", rx.tok.decode(&[i as u32]), s.logits[i]))
            .collect();
        println!("{}", top.join("  |  "));
        let t = idx[0] as u32;
        rx.model.forward(&mut s, &[t], pos, true).unwrap();
        pos += 1;
    }
}
