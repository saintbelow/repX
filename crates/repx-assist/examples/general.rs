//! Ask general questions of the library and check the answers.
//!
//! ```sh
//! cargo run --release -p repx-assist --example general -- [verbose]
//! ```
//!
//! `tools/slm/general.txt` holds the questions, and words one of which a right
//! answer must contain.

use repx_assist::library;

fn main() {
    let verbose = std::env::args().nth(1);
    let list = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/slm/general.txt");
    let list = std::fs::read_to_string(list).expect("questions");
    let (mut n, mut right, mut none) = (0, 0, 0);
    let mut part = "development";
    for l in list.lines() {
        if l.starts_with("# ---- held out") {
            println!("{part}: {right} of {n} answered correctly; {none} had no answer");
            (n, right, none, part) = (0, 0, 0, "held out");
        }
        let Some((q, want)) = l.split_once(" | ").filter(|_| !l.starts_with('#')) else {
            continue;
        };
        let t = std::time::Instant::now();
        let found = library::find(q);
        let took = t.elapsed();
        n += 1;
        let said = found.as_ref().map_or(String::new(), |(a, p)| {
            format!("{} {}", a.text, p[a.page].code)
        });
        let ok = want
            .split("; ")
            .any(|w| said.to_lowercase().contains(&w.to_lowercase()));
        right += ok as usize;
        none += found.is_none() as usize;
        // The held-out part is only ever scored as a whole.
        if part == "development" && (verbose.is_some() || !ok) {
            let from = found.as_ref().map_or("-".into(), |(a, p)| {
                format!("{} {:.2}", p[a.page].names[0], a.sure)
            });
            println!(
                "{} {q}  ({took:.0?})\n     [{from}] {}",
                if ok { "ok  " } else { "MISS" },
                said.chars()
                    .take(230)
                    .collect::<String>()
                    .replace('\n', " ")
            );
        }
    }
    println!("{part}: {right} of {n} answered correctly; {none} had no answer");
}
