//! Byte streams that exercise a SLEIGH language's constructors, for the
//! p-code corpora under tests/fixtures/pcode (development only; the
//! reference's dump of each stream is what the tests compare with).
//!
//!     cargo run -p repx-core --example sleigh_corpus -- <language id> <out> [count] [skip,...]
//!     cargo run -p repx-core --example sleigh_corpus -- --list
//!
//! Candidates are instances of the instruction table's patterns (Ghidra's
//! compiler expands a constructor's subtables into one pattern per
//! combination it can tell apart): the pattern's fixed bits, the rest
//! random, round after round over every pattern. A candidate is kept when,
//! decoded in the default context, it reaches a constructor of any table no
//! kept one reached, so the stream covers as many constructors as it can in
//! few instructions; each is cut to its decoded length, so the stream reads
//! one instruction after another. At most `count` are kept; `skip` leaves
//! candidates out by number. Each candidate's random bits are seeded from
//! the language id and its number, so the same tables always give the same
//! stream. `<out>.map` lists each kept instance's offset and number.

use repx_core::sleigh::Language;

/// Rounds of candidates over the instruction table's patterns.
const ROUNDS: u64 = 48;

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
    let count: usize = args
        .get(3)
        .and_then(|c| c.parse().ok())
        .unwrap_or(usize::MAX);
    // Candidates whose instance Ghidra crashes on, left out.
    let skip: Vec<u64> = args
        .get(4)
        .map(|s| s.split(',').filter_map(|x| x.parse().ok()).collect())
        .unwrap_or_default();
    let seed = args[1].bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| {
        (h ^ b as u64).wrapping_mul(0x100_0000_01b3)
    });
    let sla = lang.sla();
    let align = lang.alignment() as usize;
    let ctx = lang.default_context();
    let root = &sla.tables[sla.root as usize];
    let n = root.patterns.len() as u64;
    let mut covered = std::collections::HashSet::new();
    let mut out = Vec::new();
    let mut map = String::new();
    let mut kept = 0usize;
    // Rounds over every pattern; an instance is kept when it reaches a
    // constructor (of any table) no instance kept before reached.
    'rounds: for round in 0..ROUNDS {
        for k in 0..n {
            if kept >= count {
                break 'rounds;
            }
            let id = round * n + k;
            if skip.contains(&id) {
                continue;
            }
            // Each candidate from its own seed, so leaving one out changes
            // no other.
            let mut r = Rng((seed ^ id.wrapping_mul(0x9e37_79b9_7f4a_7c15)) | 1);
            for _ in 0..4 {
                r.next();
            }
            let d = &root.patterns[k as usize];
            let mut b: Vec<u8> = (0..d.imask.len() + 24).map(|_| r.next() as u8).collect();
            for (j, (m, v)) in d.imask.iter().zip(&d.ival).enumerate() {
                b[j] = (b[j] & !m) | (v & m);
            }
            let addr = 0x1000 + out.len() as u64;
            if addr % lang.word() != 0 {
                continue;
            }
            let Some((insn, _)) = lang.decode_in(&b, addr, ctx) else {
                continue;
            };
            let len = (insn.len as usize).div_ceil(align) * align;
            let ctors = lang.constructors(&b, addr, ctx);
            if ctors.iter().all(|c| covered.contains(c)) {
                continue;
            }
            covered.extend(ctors);
            map.push_str(&format!("{} {id}\n", out.len()));
            out.extend_from_slice(&b[..len.min(b.len())]);
            kept += 1;
        }
    }
    // A language that decodes next to nothing (Ghidra's DATA) still gets
    // its patterns' instances, for Ghidra to call bad.
    if kept == 0 {
        for k in 0..n.min(count as u64) {
            let d = &root.patterns[k as usize];
            map.push_str(&format!("{} {k}\n", out.len()));
            let len = d.imask.len().max(1).div_ceil(align) * align;
            out.extend((0..len).map(|j| d.ival.get(j).copied().unwrap_or(0)));
        }
    }
    std::fs::write(&args[2], out).expect("write the corpus");
    std::fs::write(format!("{}.map", args[2]), map).expect("write the map");
}
