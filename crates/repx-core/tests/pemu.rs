//! The p-code emulator against Ghidra itself.
//!
//! - `fixtures/pemu/opbehavior_cpp.txt.xz`: what Ghidra 12.0.3's C++
//!   `OpBehavior` objects compute for every operation and size they handle,
//!   on edge cases and seeded random inputs
//!   (`tools/ghidra_oracle/opbehavior_dump.cc`).
//! - `fixtures/pemu/opbehavior_java.txt.xz`: what Ghidra's Java emulator
//!   computes (`BytesPcodeArithmetic`) for values wider than 8 bytes and for
//!   half, x87 extended and quad floats (`tools/ghidra_oracle/OpBehaviorDump.java`).
//!
//! `tools/make_pemu_fixtures.sh` rebuilds both from a Ghidra release.

use repx_core::pcode::Opcode;
use repx_core::pemu::{arith, behavior};
use std::collections::BTreeMap;

fn fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/pemu/{name}", env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let text = repx_core::compress::xz::decompress(&raw, 64 << 20).expect("xz");
    String::from_utf8(text).expect("utf-8")
}

struct Block {
    op: Opcode,
    sizes: Vec<usize>,
    rows: Vec<Vec<String>>,
}

fn blocks(text: &str) -> Vec<Block> {
    let mut out: Vec<Block> = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if let Some(h) = line.strip_prefix("@ ") {
            let mut w = h.split(' ');
            let name = w.next().unwrap();
            let op = Opcode::from_name(name).unwrap_or_else(|| panic!("opcode {name}"));
            let sizes = w.map(|s| s.parse().unwrap()).collect();
            out.push(Block {
                op,
                sizes,
                rows: Vec::new(),
            });
            continue;
        }
        let row = line.split(' ').map(str::to_string).collect();
        out.last_mut().expect("a header first").rows.push(row);
    }
    out
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s, 16).unwrap()
}

/// Agreement counts per operation, and the first few disagreements.
#[derive(Default)]
struct Tally {
    rows: usize,
    by_op: BTreeMap<&'static str, (usize, usize)>,
    wrong: Vec<String>,
}

impl Tally {
    fn add(&mut self, op: Opcode, ok: bool, what: impl FnOnce() -> String) {
        self.rows += 1;
        let e = self.by_op.entry(op.name()).or_default();
        e.0 += 1;
        if !ok {
            e.1 += 1;
            if self.wrong.len() < 40 {
                self.wrong.push(what());
            }
        }
    }

    fn check(self, min_rows: usize) {
        let bad: usize = self.by_op.values().map(|v| v.1).sum();
        for (op, (n, w)) in &self.by_op {
            if *w > 0 {
                eprintln!("{op}: {w} of {n} differ");
            }
        }
        assert!(
            bad == 0,
            "{bad} of {} rows differ from Ghidra:\n{}",
            self.rows,
            self.wrong.join("\n")
        );
        assert!(self.rows >= min_rows, "only {} rows", self.rows);
    }
}

#[test]
fn every_opcode_agrees_with_ghidras_cpp_opbehavior() {
    let text = fixture("opbehavior_cpp.txt.xz");
    let mut t = Tally::default();
    for b in blocks(&text) {
        let (out, inp) = (b.sizes[0], b.sizes[1]);
        let unary = behavior::kind(b.op) == behavior::Kind::Unary;
        for r in &b.rows {
            let got = if unary {
                behavior::evaluate_unary(b.op, out, inp, hex(&r[0]))
            } else {
                behavior::evaluate_binary(b.op, out, inp, hex(&r[0]), hex(&r[1]))
            };
            let got = got.map_or("e".to_string(), |v| format!("{v:x}"));
            let want = r.last().unwrap();
            t.add(b.op, &got == want, || {
                format!("{} {out} {inp} {:?}: Ghidra {want}, repX {got}", b.op, r)
            });
        }
    }
    eprintln!("{} rows from Ghidra's C++, all agree", t.rows);
    t.check(100_000);
}

/// A hex number as `size` little-endian bytes.
fn le_bytes(s: &str, size: usize) -> Vec<u8> {
    let mut out = vec![0u8; size];
    let digits: Vec<u8> = s.bytes().rev().collect();
    for (k, pair) in digits.chunks(2).enumerate() {
        let v = pair.iter().rev().fold(0u8, |acc, d| {
            acc * 16 + (*d as char).to_digit(16).unwrap() as u8
        });
        if k < size {
            out[k] = v;
        }
    }
    out
}

fn le_hex(b: &[u8]) -> String {
    let s: String = b.iter().rev().map(|x| format!("{x:02x}")).collect();
    let t = s.trim_start_matches('0');
    if t.is_empty() {
        "0".into()
    } else {
        t.into()
    }
}

#[test]
fn wide_values_and_other_floats_agree_with_ghidras_java_emulator() {
    let text = fixture("opbehavior_java.txt.xz");
    let mut t = Tally::default();
    for b in blocks(&text) {
        let unary = b.sizes.len() == 2;
        for r in &b.rows {
            let got = if unary {
                let (so, si) = (b.sizes[0], b.sizes[1]);
                arith::unary(b.op, so, si, &le_bytes(&r[0], si))
            } else {
                let (so, s1, s2) = (b.sizes[0], b.sizes[1], b.sizes[2]);
                arith::binary(b.op, so, s1, &le_bytes(&r[0], s1), s2, &le_bytes(&r[1], s2))
            };
            let got = got.map_or("e".to_string(), |v| le_hex(&v));
            let want = r.last().unwrap();
            t.add(b.op, &got == want, || {
                format!("{} {:?} {:?}: Ghidra {want}, repX {got}", b.op, b.sizes, r)
            });
        }
    }
    eprintln!("{} rows from Ghidra's Java, all agree", t.rows);
    t.check(100_000);
}
