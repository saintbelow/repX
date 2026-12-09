//! Dev harness: `cargo run --release -p remx --example run -- <model.gguf> "prompt" [max] [threads] [raw]`
use remx::chat::{GenParams, Message, Role};
use remx::sample::SamplerCfg;
use std::io::Write;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let path = std::path::Path::new(&a[1]);
    let max: usize = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(64);
    let threads: usize = a.get(4).and_then(|s| s.parse().ok()).unwrap_or(8);
    let raw = a.get(5).is_some_and(|s| s == "raw");
    remx::quant::set_precise(std::env::var_os("REMX_PRECISE").is_some());
    let t = std::time::Instant::now();
    let rx = remx::Remx::open(path, threads).unwrap();
    eprintln!(
        "loaded in {:.2}s: {} [{}]",
        t.elapsed().as_secs_f64(),
        rx.describe(),
        rx.template.name()
    );
    let mut s = rx.session(4096);
    let params = GenParams {
        max_tokens: max,
        sampler: SamplerCfg::greedy(),
    };
    let mut out = |x: &str| {
        print!("{x}");
        std::io::stdout().flush().ok();
        true
    };
    let st = if raw {
        let ids = rx.tok.encode(&a[2]);
        eprintln!("tokens: {ids:?}");
        rx.complete(&mut s, &a[2], &params, &mut out).unwrap()
    } else {
        rx.chat(
            &mut s,
            &[Message::new(Role::User, a[2].clone())],
            &params,
            &mut out,
        )
        .unwrap()
    };
    println!();
    let names = ["qkv", "attention", "out-proj", "ffn/moe", "logits"];
    let p: Vec<String> = remx::model::PROFILE
        .iter()
        .zip(names)
        .map(|(a, n)| {
            format!(
                "{n} {:.1}s",
                a.load(std::sync::atomic::Ordering::Relaxed) as f64 / 1e9
            )
        })
        .collect();
    eprintln!("profile: {}", p.join(" · "));
    eprintln!(
        "{} prompt tok @ {:.1} tok/s · {} gen tok @ {:.1} tok/s · stop: {}",
        st.prompt_tokens,
        st.prefill_tps(),
        st.gen_tokens,
        st.decode_tps(),
        st.stop
    );
}
