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

// ---- whole programs ----

use repx_core::image::Image;
use repx_core::pemu::{call, Convention, DumpSource, Lang, Machine, Stop};
use std::sync::Arc;

struct Sig {
    ret_bits: u32,
    params: Vec<(u32, bool)>,
}

/// The functions' signatures and every case, computed on a real CPU.
/// A call: function, arguments, and the real CPU's result.
type Case = (String, Vec<i64>, i64);

fn cases() -> (BTreeMap<String, Sig>, Vec<Case>) {
    let text = fixture("cases.txt.xz");
    let (mut sigs, mut out) = (BTreeMap::new(), Vec::new());
    let ty = |t: &str| (if t.contains("64") { 64 } else { 32 }, t.starts_with('i'));
    for line in text.lines() {
        if let Some(s) = line.strip_prefix("sig ") {
            let w: Vec<&str> = s.split(' ').collect();
            sigs.insert(
                w[0].to_string(),
                Sig {
                    ret_bits: ty(w[1]).0,
                    params: w[2..].iter().map(|t| ty(t)).collect(),
                },
            );
            continue;
        }
        let (call, want) = line.split_once(" = ").expect("case");
        let mut w = call.split(' ');
        let name = w.next().unwrap().to_string();
        let args = w.map(|v| v.parse().unwrap()).collect();
        let want = want.split(" : ").next().unwrap().parse().unwrap();
        out.push((name, args, want));
    }
    (sigs, out)
}

/// Run every function of `tests/fixtures/pemu/<prog>.elf` on every case
/// through Ghidra's p-code for it, and compare with the real CPU. On 32-bit
/// CPUs only functions without 64-bit values are called, as
/// tools/emulate_check.py does.
fn program(prog: &str, lang_id: &str) {
    program_except(prog, lang_id, &[]);
}

/// As [`program`], where Ghidra's own specification gets `ghidra_wrong`
/// wrong: those functions must still differ from the real CPU (so a fixed
/// specification is noticed).
fn program_except(prog: &str, lang_id: &str, ghidra_wrong: &[&str]) {
    let dir = format!("{}/tests/fixtures/pemu", env!("CARGO_MANIFEST_DIR"));
    let elf = std::fs::read(format!("{dir}/{prog}.elf")).unwrap();
    let image = Arc::new(Image::load(&elf).expect("image"));
    // The language as the same Ghidra that produced the p-code loads it.
    let desc = fixture(&format!("lang/{}.txt.xz", lang_id.replace(':', "_")));
    let lang = Arc::new(Lang::parse(&desc).unwrap_or_else(|e| panic!("{lang_id}: {e}")));
    let pcode = fixture(&format!("{prog}.pcode.xz"));
    let src = Arc::new(DumpSource::parse(&pcode, &lang.spaces).expect("p-code"));
    let conv = Convention::for_lang(lang_id, false).expect("convention");
    assert!(conv.fits(&lang), "{} registers in {lang_id}", conv.name);
    let narrow = lang.pointer_size() < 8;
    let (sigs, all) = cases();
    let (mut ok, mut insns, mut spec_wrong) = (0u64, 0u64, 0u64);
    let mut wrong: BTreeMap<String, (u64, String)> = BTreeMap::new();
    let mut functions = std::collections::BTreeSet::new();
    let t = std::time::Instant::now();
    for (name, args, want) in &all {
        let sig = &sigs[name];
        if narrow && (sig.ret_bits == 64 || sig.params.iter().any(|p| p.0 == 64)) {
            continue;
        }
        let addr = *image
            .names
            .iter()
            .find(|(_, n)| *n == name)
            .unwrap_or_else(|| panic!("{name} in {prog}"))
            .0;
        functions.insert(name.clone());
        let regs: Vec<u64> = args
            .iter()
            .zip(&sig.params)
            .map(|(v, (bits, signed))| conv.arg(*v as u64, *bits, *signed))
            .collect();
        let mut m = Machine::new(lang.clone(), Box::new(src.clone()));
        m.load(image.clone());
        let r = call::call(&mut m, &conv, addr, &regs, 1_000_000);
        insns += m.count;
        let mask = if sig.ret_bits == 64 {
            u64::MAX
        } else {
            u32::MAX as u64
        };
        if ghidra_wrong.contains(&name.as_str()) {
            if matches!(r, Ok(v) if v & mask != *want as u64 & mask) {
                spec_wrong += 1;
            } else if r.is_ok() {
                ok += 1;
            }
            continue;
        }
        match r {
            Ok(v) if v & mask == *want as u64 & mask => ok += 1,
            r => {
                let e = wrong.entry(name.clone()).or_insert((0, String::new()));
                if e.0 == 0 {
                    e.1 = match r {
                        Ok(v) => format!("{args:?}: want {want:#x}, got {:#x}", v & mask),
                        Err(Stop::Error(f)) => format!("{args:?}: {f}"),
                        Err(s) => format!("{args:?}: {s:?} at 0x{:x}", m.pc),
                    };
                }
                e.0 += 1;
            }
        }
    }
    let bad: u64 = wrong.values().map(|w| w.0).sum();
    eprintln!(
        "{prog} ({lang_id}): {} functions, {ok} calls agree with the real CPU, {bad} don't; {insns} instructions in {:.1}s",
        functions.len(),
        t.elapsed().as_secs_f64()
    );
    for (n, (c, ex)) in &wrong {
        eprintln!("  {n} x{c}: {ex}");
    }
    if !ghidra_wrong.is_empty() {
        eprintln!("  {spec_wrong} calls of {ghidra_wrong:?} differ as Ghidra's p-code says");
        assert!(spec_wrong > 0, "{prog}: {ghidra_wrong:?} no longer differ");
    }
    assert!(
        bad == 0 && ok > 0,
        "{prog}: {bad} calls differ from the real CPU"
    );
}

#[test]
fn x86_64_programs_run_as_on_the_real_cpu() {
    program("x64-O2", "x86:LE:64:default");
    program("x64-O0", "x86:LE:64:default");
}

/// Ghidra 12.0.3's AArch64 SLEIGH gets `addv b0, v0.8B` wrong: it writes
/// the byte and clears bytes 16 to 31 of the register, but leaves bytes 1
/// to 15, which the processor zeroes. `t_bits` (cnt, addv, fmov) then reads
/// stale counts, in Ghidra's emulator as here.
#[test]
fn aarch64_programs_run_as_on_the_real_cpu() {
    program_except("a64-O2", "AARCH64:LE:64:v8A", &["t_bits"]);
    program("a64-O0", "AARCH64:LE:64:v8A");
}

#[test]
fn x86_programs_run_as_on_the_real_cpu() {
    program("x86-O2", "x86:LE:32:default");
}

#[test]
fn arm_programs_run_as_on_the_real_cpu() {
    program("arm-O2", "ARM:LE:32:v8");
}

#[test]
fn thumb_programs_run_as_on_the_real_cpu() {
    program("thumb-O2", "ARM:LE:32:v8T");
}

#[test]
fn mips_programs_run_as_on_the_real_cpu() {
    program("mips-O2", "MIPS:BE:32:default");
    program("mips64el-O2", "MIPS:LE:64:default");
}

#[test]
fn riscv64_programs_run_as_on_the_real_cpu() {
    program("rv64-O2", "RISCV:LE:64:default");
}

#[test]
fn powerpc_programs_run_as_on_the_real_cpu() {
    program("ppc-O2", "PowerPC:BE:32:default");
    program("ppc64le-O2", "PowerPC:LE:64:A2ALT");
}

/// repX's own SLEIGH tables give each language the registers and program
/// counter Ghidra gives it (tools/ghidra_oracle/lang_dump.cc). repX's tables
/// are built from Ghidra 12.2's specifications and the reference is 12.0.3,
/// so the differences between those releases are listed and nothing else
/// may differ. User-defined operations are numbered differently where 12.2
/// added or renamed some, which is why p-code always runs with the language
/// of the Ghidra that produced it.
#[test]
fn sleigh_languages_have_ghidras_registers_and_userops() {
    // (language, registers 12.2 dropped, user-defined operations that agree
    // from the first, and 12.0.3's count)
    let known: &[(&str, &[&str], usize, usize)] = &[
        ("ARM:LE:32:v8", &["ISAModeSwitch"], 168, 308),
        ("ARM:LE:32:v8T", &["ISAModeSwitch"], 168, 308),
        // 12.2 put setISAMode first.
        ("MIPS:BE:32:default", &[], 0, 154),
        ("MIPS:LE:64:default", &[], 0, 136),
        ("RISCV:LE:64:default", &[], 33, 33),
        ("PowerPC:BE:32:default", &[], 414, 414),
        // 12.2 fixed the name DataCaseBlockSetToZero.
        ("PowerPC:LE:64:A2ALT", &[], 123, 876),
    ];
    for &(id, dropped, same_ops, n_ops) in known {
        let ghidra =
            Lang::parse(&fixture(&format!("lang/{}.txt.xz", id.replace(':', "_")))).unwrap();
        let ours = Lang::get(id).unwrap();
        let mut missing = Vec::new();
        for (name, v) in &ghidra.registers {
            let g = (
                ghidra.spaces.get(v.space).unwrap().name.as_str(),
                v.offset,
                v.size,
            );
            match ours.register(name) {
                Some(o) => {
                    let w = (
                        ours.spaces.get(o.space).unwrap().name.as_str(),
                        o.offset,
                        o.size,
                    );
                    assert_eq!(w, g, "{id} {name}");
                }
                None => missing.push(name.as_str()),
            }
        }
        assert_eq!(missing, dropped, "{id}: registers repX lacks");
        let same = ours
            .userops
            .iter()
            .zip(&ghidra.userops)
            .take_while(|(a, b)| a == b)
            .count();
        assert_eq!(
            (same, ghidra.userops.len()),
            (same_ops, n_ops),
            "{id} userops"
        );
        assert_eq!(
            ours.pc.map(|p| p.offset),
            ghidra.pc.map(|p| p.offset),
            "{id} pc"
        );
        eprintln!(
            "{id}: {} of Ghidra's {} registers agree; user-defined operations agree up to {same} of {n_ops}",
            ghidra.registers.len() - missing.len(),
            ghidra.registers.len(),
        );
    }
}
