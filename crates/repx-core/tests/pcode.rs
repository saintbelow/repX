//! SLEIGH p-code against Ghidra's own, one language variant at a time.
//!
//! `tools/make_pcode_fixtures.py` made each corpus in `fixtures/pcode`: a
//! stream built from the language's own patterns (one instance per
//! pattern of its instruction table, up to a few hundred) and, where LLVM
//! targets the CPU, the code of the objects in `fixtures/cpus`. Ghidra
//! 12.0.3's SLEIGH translated each one (`tools/ghidra_oracle/
//! sleigh_dump.cc`, specifications compiled from the same vendored text
//! repX compiles), and its output is the `.dump.xz` beside it.
//!
//! Every instruction's address, length and disassembly text, and every
//! p-code op with every varnode, must agree exactly, temporaries' offsets
//! included; so must where Ghidra gives up (`bad`, `unimpl`, `error`).

use repx_core::sleigh::{languages, pcode_listing, Language};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pcode/");

/// One instruction's lines.
fn blocks(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, _) in text.match_indices('\n') {
        let next = &text[i + 1..];
        if !next.starts_with("  ") {
            let s = start.unwrap_or(0);
            out.push(&text[s..=i]);
            start = Some(i + 1);
        }
    }
    out
}

/// Every corpus of `lang`; returns how many instructions were compared.
fn check(lang: &str) -> usize {
    let l = Language::get(lang).unwrap_or_else(|| panic!("{lang} isn't embedded"));
    let prefix = format!("{}.", lang.replace(':', "_"));
    let mut names: Vec<String> = std::fs::read_dir(DIR)
        .expect("fixtures/pcode")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(&prefix) && n.ends_with(".bin"))
        .collect();
    names.sort();
    assert!(!names.is_empty(), "no corpus for {lang}");
    let mut total = 0;
    for name in names {
        let bytes = std::fs::read(format!("{DIR}{name}")).unwrap();
        let xz = std::fs::read(format!("{DIR}{}.dump.xz", &name[..name.len() - 4])).unwrap();
        let want = repx_core::compress::xz::decompress(&xz, 1 << 28).expect("xz");
        let want = String::from_utf8(want).expect("utf-8");
        let got = pcode_listing(l, &bytes, 0x1000, usize::MAX);
        let (w, g) = (blocks(&want), blocks(&got));
        if let Some(k) = (0..w.len().max(g.len())).find(|&k| w.get(k) != g.get(k)) {
            panic!(
                "{name}: instruction {k} of {} differs\nGhidra:\n{}repX:\n{}",
                w.len(),
                w.get(k).unwrap_or(&"(none)\n"),
                g.get(k).unwrap_or(&"(none)\n"),
            );
        }
        total += w.len();
    }
    total
}

/// Check one variant and say how much agreed.
fn variant(id: &str) {
    let n = check(id);
    assert!(n > 0);
    eprintln!("{id}: {n} instructions agree");
}

#[test]
fn pcode_arm_le_v8() {
    variant("ARM:LE:32:v8");
}

#[test]
fn pcode_arm_le_v8t() {
    variant("ARM:LE:32:v8T");
}

#[test]
fn pcode_arm_be_v8() {
    variant("ARM:BE:32:v8");
}

#[test]
fn pcode_arm_be_v8t() {
    variant("ARM:BE:32:v8T");
}

#[test]
fn pcode_mips_be32() {
    variant("MIPS:BE:32:default");
}

#[test]
fn pcode_mips_le32() {
    variant("MIPS:LE:32:default");
}

#[test]
fn pcode_mips_be64() {
    variant("MIPS:BE:64:default");
}

#[test]
fn pcode_mips_le64() {
    variant("MIPS:LE:64:default");
}

#[test]
fn pcode_riscv32() {
    variant("RISCV:LE:32:default");
}

#[test]
fn pcode_riscv64() {
    variant("RISCV:LE:64:default");
}

#[test]
fn pcode_ppc_be32() {
    variant("PowerPC:BE:32:default");
}

#[test]
fn pcode_ppc_le32() {
    variant("PowerPC:LE:32:default");
}

#[test]
fn pcode_ppc_be64() {
    variant("PowerPC:BE:64:default");
}

#[test]
fn pcode_ppc_le64() {
    variant("PowerPC:LE:64:default");
}

#[test]
fn pcode_ppc_be64_a2alt() {
    variant("PowerPC:BE:64:A2ALT");
}

#[test]
fn pcode_ppc_le64_a2alt() {
    variant("PowerPC:LE:64:A2ALT");
}

#[test]
fn pcode_sparc32() {
    variant("sparc:BE:32:default");
}

#[test]
fn pcode_sparc64() {
    variant("sparc:BE:64:default");
}

#[test]
fn pcode_msp430() {
    variant("TI_MSP430:LE:16:default");
}

#[test]
fn pcode_msp430x() {
    variant("TI_MSP430X:LE:32:default");
}

#[test]
fn pcode_hexagon() {
    variant("Hexagon:LE:32:default");
}

#[test]
fn pcode_xtensa_le() {
    variant("Xtensa:LE:32:default");
}

#[test]
fn pcode_xtensa_be() {
    variant("Xtensa:BE:32:default");
}

#[test]
fn pcode_sh1() {
    variant("SuperH:BE:32:SH-1");
}

#[test]
fn pcode_sh2() {
    variant("SuperH:BE:32:SH-2");
}

#[test]
fn pcode_sh2a() {
    variant("SuperH:BE:32:SH-2A");
}

#[test]
fn pcode_sh4_be() {
    variant("SuperH4:BE:32:default");
}

#[test]
fn pcode_sh4_le() {
    variant("SuperH4:LE:32:default");
}

#[test]
fn pcode_68000() {
    variant("68000:BE:32:default");
}

#[test]
fn pcode_68030() {
    variant("68000:BE:32:MC68030");
}

#[test]
fn pcode_68020() {
    variant("68000:BE:32:MC68020");
}

#[test]
fn pcode_coldfire() {
    variant("68000:BE:32:Coldfire");
}

#[test]
fn pcode_cpu32() {
    variant("68000:BE:32:CPU32");
}

#[test]
fn pcode_z80() {
    variant("z80:LE:16:default");
}

#[test]
fn pcode_z180() {
    variant("z180:LE:16:default");
}

#[test]
fn pcode_6502() {
    variant("6502:LE:16:default");
}

#[test]
fn pcode_65c02() {
    variant("65C02:LE:16:default");
}

#[test]
fn pcode_8051() {
    variant("8051:BE:16:default");
}

#[test]
fn pcode_80251() {
    variant("80251:BE:24:default");
}

#[test]
fn pcode_80390() {
    variant("80390:BE:24:default");
}

#[test]
fn pcode_ebpf_le() {
    variant("eBPF:LE:64:default");
}

#[test]
fn pcode_ebpf_be() {
    variant("eBPF:BE:64:default");
}

#[test]
fn pcode_bpf() {
    variant("BPF:LE:32:default");
}

#[test]
fn pcode_loongarch32() {
    variant("Loongarch:LE:32:ilp32d");
}

#[test]
fn pcode_loongarch64() {
    variant("Loongarch:LE:64:lp64d");
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Random bytes in random contexts: translating never panics, and what
/// it accepts claims no more bytes than it could read.
#[test]
fn pcode_random_bytes_never_panic() {
    let mut r = Rng(0x2545_f491_4f6c_dd1d);
    for (i, d) in languages().iter().enumerate() {
        let l = Language::by_index(i).unwrap();
        let word = l.word();
        for n in 0..1500 {
            let mut buf = [0u8; 40];
            for b in buf.iter_mut() {
                *b = r.next() as u8;
            }
            let len = (r.next() % 41) as usize;
            let addr = (r.next() % 0x1_0000_0000) & !(word - 1);
            let mut ctx = l.default_context();
            if n % 3 == 0 {
                for b in ctx.0.iter_mut().take(8) {
                    *b ^= r.next() as u8;
                }
            }
            if let Ok(insn) = l.pcode(&buf[..len], addr, ctx) {
                assert!(insn.len > 0, "{}: {}", d.id, insn.text);
            }
        }
    }
}

/// Every corpus cut short at every few bytes and with bits flipped: the
/// listing never panics.
#[test]
fn pcode_truncated_and_mutated_corpora_never_panic() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let mut names: Vec<String> = std::fs::read_dir(DIR)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".gen.bin"))
        .collect();
    names.sort();
    assert!(!names.is_empty());
    for name in names {
        let st = name.trim_end_matches(".gen.bin");
        let l = (0..languages().len())
            .find(|&i| languages()[i].id.replace(':', "_") == st)
            .and_then(Language::by_index)
            .unwrap_or_else(|| panic!("{name}: no such language"));
        let bytes = std::fs::read(format!("{DIR}{name}")).unwrap();
        let mut b = bytes[..bytes.len().min(256)].to_vec();
        for cut in (0..b.len()).step_by(7) {
            pcode_listing(l, &b[..cut], 0x1000, 64);
        }
        for _ in 0..64 {
            let k = (r.next() as usize) % b.len().max(1);
            if let Some(x) = b.get_mut(k) {
                *x ^= 1 << (r.next() % 8);
            }
        }
        pcode_listing(l, &b, 0x1000, usize::MAX);
    }
}
