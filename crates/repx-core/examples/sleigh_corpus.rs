//! Byte streams that exercise a SLEIGH language's constructors, for the
//! p-code corpora under tests/fixtures/pcode (development only; the
//! reference's dump of each stream is what the tests compare with).
//!
//!     cargo run -p repx-core --example sleigh_corpus -- <language id> <out> [count] [skip,...]
//!     cargo run -p repx-core --example sleigh_corpus -- --list
//!
//! For each pattern of the instruction table (Ghidra's compiler expands a
//! constructor's subtables into one pattern per combination it can tell
//! apart), one instance: the pattern's fixed bits, the rest random. Context
//! a pattern needs is usually set by the instruction's own first
//! constructor, so patterns aren't filtered by the default context. `count` keeps an evenly spread
//! subset, `skip` leaves patterns out. Each instance's random bits are
//! seeded from the language id and the pattern's index, so the same tables
//! always give the same stream. `<out>.map` lists each instance's offset
//! and pattern.

use repx_core::sleigh::Language;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--list") {
        // Each language, its specification, its code space's bytes per
        // address, and Ghidra's description of it.
        for (i, l) in repx_core::sleigh::languages().iter().enumerate() {
            let lang = Language::by_index(i).expect("embedded");
            println!("{}\t{}\t{}\t{}", l.id, lang.sla().name, lang.word(), l.desc);
        }
        return;
    }
    if args.len() < 3 {
        eprintln!("usage: sleigh_corpus <language id> <out> [count] [skip,...] | --list");
        std::process::exit(2);
    }
    let Some(lang) = Language::get(&args[1]) else {
        eprintln!("{} isn't embedded", args[1]);
        std::process::exit(1);
    };
    let count: Option<usize> = args.get(3).and_then(|c| c.parse().ok());
    // Patterns whose instance Ghidra crashes on, left out.
    let skip: Vec<usize> = args
        .get(4)
        .map(|s| s.split(',').filter_map(|x| x.parse().ok()).collect())
        .unwrap_or_default();
    let seed = args[1].bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ b as u64).wrapping_mul(0x100_0000_01b3)
    });
    let sla = lang.sla();
    let align = lang.alignment() as usize;
    let root = &sla.tables[sla.root as usize];
    let n = root.patterns.len();
    let keep: Vec<usize> = match count {
        Some(c) if c < n => (0..c).map(|k| k * n / c).collect(),
        _ => (0..n).collect(),
    };
    let mut out = Vec::new();
    let mut map = String::new();
    for k in keep.into_iter().filter(|k| !skip.contains(k)) {
        // Each instance from its own seed, so leaving one out changes no
        // other.
        let mut r = Rng((seed ^ (k as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15)) | 1);
        for _ in 0..4 {
            r.next();
        }
        let d = &root.patterns[k];
        let ct = &sla.ctors[d.ctor as usize];
        let mut len = d.imask.len().max(ct.min_len as usize).max(1);
        len = len.div_ceil(align) * align;
        map.push_str(&format!("{} {k}\n", out.len()));
        for j in 0..len {
            let mut b = r.next() as u8;
            if let (Some(m), Some(v)) = (d.imask.get(j), d.ival.get(j)) {
                b = (b & !m) | (v & m);
            }
            out.push(b);
        }
    }
    std::fs::write(&args[2], out).expect("write the corpus");
    std::fs::write(format!("{}.map", args[2]), map).expect("write the map");
}
