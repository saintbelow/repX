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
    let rows = t.rows;
    t.check(100_000);
    eprintln!("{rows} rows from Ghidra's C++, all agree");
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
    let rows = t.rows;
    t.check(100_000);
    eprintln!("{rows} rows from Ghidra's Java, all agree");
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
/// A call: function, arguments, the real CPU's result, and the call as
/// the fixtures write it.
type Case = (String, Vec<i64>, i64, String);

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
        out.push((name, args, want, call.to_string()));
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
    // Each call's result in Ghidra's own C++ emulator, set up the same way.
    let ghidra: BTreeMap<String, String> = fixture(&format!("{prog}.ghidra.xz"))
        .lines()
        .filter_map(|l| l.split_once(" = "))
        .map(|(c, r)| (c.to_string(), r.to_string()))
        .collect();
    let (mut same, mut cpp_cannot) = (0u64, 0u64);
    let mut differ: Vec<String> = Vec::new();
    for (name, args, want, text) in &all {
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
        let g = ghidra
            .get(text)
            .unwrap_or_else(|| panic!("{prog}: Ghidra didn't run {text}"));
        let ours = r.as_ref().map(|v| format!("{v:x}"));
        if g.starts_with("error") {
            // The C++ holds values of at most 8 bytes; repX computes wider
            // ones as Ghidra's Java does. Those calls are checked against
            // the real CPU only.
            cpp_cannot += 1;
        } else if ours.as_deref() == Ok(g.as_str()) {
            same += 1;
        } else if differ.len() < 8 {
            differ.push(format!("{text}: Ghidra's emulator {g}, repX {ours:?}"));
        } else {
            differ.push(String::new());
        }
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
    eprintln!(
        "{prog}: {same} calls give exactly Ghidra's emulator's result; {} don't; {cpp_cannot} it can't run",
        differ.len()
    );
    for d in differ.iter().filter(|d| !d.is_empty()) {
        eprintln!("  {d}");
    }
    assert!(
        differ.is_empty(),
        "{prog}: {} calls differ from Ghidra's emulator",
        differ.len()
    );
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

// ---- the machine's controls, and hostile input ----

use repx_core::pcode::{Insn, Op, Varnode};
use repx_core::pemu::source::{CodeBytes, PcodeSource};
use repx_core::pemu::{Hook, Userop};

fn x64() -> (Arc<Image>, Arc<Lang>, Arc<DumpSource>) {
    let dir = format!("{}/tests/fixtures/pemu", env!("CARGO_MANIFEST_DIR"));
    let image =
        Arc::new(Image::load(&std::fs::read(format!("{dir}/x64-O2.elf")).unwrap()).unwrap());
    let lang = Arc::new(Lang::get("x86:LE:64:default").unwrap());
    let src = Arc::new(DumpSource::parse(&fixture("x64-O2.pcode.xz"), &lang.spaces).unwrap());
    (image, lang, src)
}

fn entry(image: &Image, name: &str) -> u64 {
    *image.names.iter().find(|(_, n)| *n == name).unwrap().0
}

#[test]
fn breakpoints_hooks_userops_and_steps() {
    let (image, lang, src) = x64();
    let conv = Convention::for_lang("x86:LE:64:default", false).unwrap();
    let fib = entry(&image, "t_fib");
    // A breakpoint stops before the instruction, every time it's reached;
    // continuing runs it.
    let mut m = Machine::new(lang.clone(), Box::new(src.clone()));
    m.load(image.clone());
    let exit = call::prepare(&mut m, &conv, fib, &[6]).unwrap();
    m.breakpoint(fib, true);
    let mut hits = 0;
    loop {
        match m.run(1_000_000) {
            Stop::Breakpoint(a) => {
                assert_eq!(a, fib);
                assert_eq!(m.pc, fib);
                hits += 1;
            }
            Stop::Reached(a) => {
                assert_eq!(a, exit);
                break;
            }
            s => panic!("{s:?}"),
        }
    }
    // As many arrivals as repX's native emulator makes (clang turned one
    // of the two recursive calls into a loop).
    let mut native = repx_core::emulate::Machine::call(&image, fib, &[6]);
    let mut arrivals = 0;
    loop {
        if native.pc == fib {
            arrivals += 1;
        }
        match native.step() {
            repx_core::emulate::Stop::Step => {}
            repx_core::emulate::Stop::Returned(v) => {
                assert_eq!(v, 8);
                break;
            }
            s => panic!("{s:?}"),
        }
    }
    assert_eq!(hits, arrivals);
    assert_eq!(m.reg("RAX"), Some(8));
    // A hook that replaces the function: return 1234 at once.
    let mut m = Machine::new(lang.clone(), Box::new(src.clone()));
    m.load(image.clone());
    call::prepare(&mut m, &conv, fib, &[6]).unwrap();
    m.hook(fib, move |m| {
        let sp = m.reg("RSP").unwrap();
        let mut b = [0u8; 8];
        m.peek(sp, &mut b);
        m.set_reg("RSP", sp + 8);
        m.set_reg("RAX", 1234);
        m.jump(u64::from_le_bytes(b));
        Hook::Replace
    });
    assert!(matches!(m.run(100), Stop::Reached(_)));
    assert_eq!(m.reg("RAX"), Some(1234));
    // A hook that stops, then lets the instruction run when continued.
    let mut m = Machine::new(lang.clone(), Box::new(src.clone()));
    m.load(image.clone());
    call::prepare(&mut m, &conv, fib, &[1]).unwrap();
    m.hook(fib, |_| Hook::Stop);
    assert_eq!(m.run(100), Stop::Hook(fib));
    assert!(matches!(m.run(100), Stop::Reached(_)));
    assert_eq!(m.reg("RAX"), Some(1));
    // Single p-code operations: an instruction's ops one at a time.
    let mut m = Machine::new(lang.clone(), Box::new(src.clone()));
    m.load(image.clone());
    call::prepare(&mut m, &conv, fib, &[3]).unwrap();
    let first = m.current().unwrap();
    for k in 0..first.ops.len() {
        assert_eq!(m.op_index(), k);
        assert_eq!(m.step_op(), Stop::Step);
    }
    assert_eq!(m.count, 1);
    assert_ne!(m.pc, fib);
    // Run limits: stop after the budget, then continue to the end.
    let mut m = Machine::new(lang.clone(), Box::new(src.clone()));
    m.load(image.clone());
    call::prepare(&mut m, &conv, fib, &[10]).unwrap();
    assert_eq!(m.run(100), Stop::Limit);
    assert_eq!(m.count, 100);
    assert!(matches!(m.run(1_000_000), Stop::Reached(_)));
    assert_eq!(m.reg("RAX"), Some(55));
}

/// A source of hand-made p-code, one instruction at 0x1000.
struct One(Arc<Insn>);

impl PcodeSource for One {
    fn insn(&mut self, addr: u64, _: &dyn CodeBytes) -> Result<Arc<Insn>, String> {
        if addr == self.0.addr {
            Ok(self.0.clone())
        } else {
            Err(format!("no p-code for 0x{addr:x}"))
        }
    }
}

fn machine_with(lang: &Arc<Lang>, ops: Vec<Op>) -> Machine {
    let insn = Insn {
        addr: 0x1000,
        len: 4,
        text: "test".into(),
        ops,
    };
    let mut m = Machine::new(lang.clone(), Box::new(One(Arc::new(insn))));
    m.jump(0x1000);
    m
}

#[test]
fn intra_instruction_branches_and_userops() {
    let lang = Arc::new(Lang::get("x86:LE:64:default").unwrap());
    let rax = lang.register("RAX").unwrap();
    let rcx = lang.register("RCX").unwrap();
    let k = |v| Varnode::constant(v, 8);
    let op = |code, out, ins| Op { code, out, ins };
    // RAX = 0; loop: RAX += 3; RCX -= 1; if RCX != 0 goto loop (back 2).
    let ops = vec![
        op(Opcode::Copy, Some(rax), vec![k(0)]),
        op(Opcode::IntAdd, Some(rax), vec![rax, k(3)]),
        op(Opcode::IntSub, Some(rcx), vec![rcx, k(1)]),
        op(
            Opcode::CBranch,
            None,
            vec![Varnode::constant((-2i64) as u64, 4), rcx],
        ),
    ];
    let mut m = machine_with(&lang, ops);
    m.set_reg("RCX", 5);
    assert_eq!(m.step(), Stop::Step);
    assert_eq!((m.reg("RAX"), m.pc, m.count), (Some(15), 0x1004, 1));
    // CALLOTHER runs its hook by name; an unhooked one stops the machine.
    let segment = lang.userops.iter().position(|u| u == "segment").unwrap() as u64;
    let ops = vec![op(Opcode::CallOther, Some(rax), vec![k(segment), rcx])];
    let mut m = machine_with(&lang, ops.clone());
    match m.step() {
        Stop::Error(f) => assert!(f.what.contains("segment"), "{f}"),
        s => panic!("{s:?}"),
    }
    let mut m = machine_with(&lang, ops);
    m.set_reg("RCX", 7);
    m.userop("segment", |m, op| {
        let v = m.read(&op.ins[1]) * 2;
        m.write(&op.out.unwrap(), v);
        Ok(Userop::Continue)
    });
    assert_eq!(m.step(), Stop::Step);
    assert_eq!(m.reg("RAX"), Some(14));
    // emu_swi, from Java's PcodeEmulationLibrary, interrupts; continuing
    // goes on after it.
    let mut lang2 = (*lang).clone();
    lang2.userops.push("emu_swi".into());
    let swi = (lang2.userops.len() - 1) as u64;
    let lang2 = Arc::new(lang2);
    let mut m = machine_with(
        &lang2,
        vec![
            op(Opcode::CallOther, None, vec![k(swi)]),
            op(Opcode::Copy, Some(rax), vec![k(9)]),
        ],
    );
    assert_eq!(m.step(), Stop::Hook(0x1000));
    assert_eq!(m.step(), Stop::Step);
    assert_eq!(m.reg("RAX"), Some(9));
}

#[test]
fn hostile_pcode_stops_the_machine_without_panicking() {
    let lang = Arc::new(Lang::get("x86:LE:64:default").unwrap());
    let rax = lang.register("RAX").unwrap();
    let k = |v, s| Varnode::constant(v, s);
    let op = |code, out, ins| Op { code, out, ins };
    let huge = Varnode {
        space: 2,
        offset: 0,
        size: u32::MAX,
    };
    let cases: Vec<Vec<Op>> = vec![
        vec![op(Opcode::Copy, Some(huge), vec![k(1, 8)])],
        vec![op(Opcode::Branch, None, vec![k(99, 4)])],
        vec![op(Opcode::Load, Some(rax), vec![k(77, 8), rax])],
        vec![op(Opcode::Store, None, vec![k(0, 8), rax, rax])],
        vec![op(Opcode::IntAdd, Some(rax), vec![rax])],
        vec![op(Opcode::IntAdd, None, vec![rax, rax])],
        vec![op(Opcode::IntDiv, Some(rax), vec![rax, k(0, 8)])],
        vec![op(Opcode::MultiEqual, Some(rax), vec![rax, rax])],
        vec![op(Opcode::CallOther, None, vec![])],
        vec![op(
            Opcode::Copy,
            Some(Varnode {
                space: 999,
                offset: 0,
                size: 8,
            }),
            vec![rax],
        )],
        // A loop within one instruction that never ends.
        vec![op(Opcode::Branch, None, vec![k(0, 4)])],
    ];
    for ops in cases {
        let mut m = machine_with(&lang, ops.clone());
        match m.run(10) {
            Stop::Error(_) => {}
            s => panic!("{ops:?}: {s:?}"),
        }
    }
    // Every opcode at odd sizes, with random inputs: results or errors.
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut rnd = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for n in 1..=73u8 {
        let Some(code) = Opcode::from_number(n) else {
            continue;
        };
        for _ in 0..40 {
            let size = [0u32, 1, 2, 3, 4, 7, 8, 9, 10, 16, 17, 32, 64][rnd() as usize % 13];
            let v = |o: u64| Varnode {
                space: lang.register("RAX").unwrap().space,
                offset: o,
                size,
            };
            let ins = (0..rnd() % 4)
                .map(|_| {
                    if rnd() & 1 == 0 {
                        v(rnd() % 0x400)
                    } else {
                        k(rnd(), size)
                    }
                })
                .collect();
            let out = (rnd() & 3 != 0).then(|| v(rnd() % 0x400));
            let mut m = machine_with(&lang, vec![op(code, out, ins)]);
            m.set_reg("RAX", rnd());
            let _ = m.run(4);
        }
    }
}

#[test]
fn pcode_and_language_text_is_read_without_panicking() {
    let lang = Lang::get("x86:LE:64:default").unwrap();
    let dump = fixture("a64-O2.pcode.xz");
    let desc = fixture("lang/ARM_LE_32_v8.txt.xz");
    // Truncated anywhere: an error or a shorter result, never a panic.
    for cut in (0..dump.len().min(20_000)).step_by(97) {
        if dump.is_char_boundary(cut) {
            let _ = DumpSource::parse(&dump[..cut], &lang.spaces);
        }
    }
    for cut in (0..desc.len()).step_by(61) {
        if desc.is_char_boundary(cut) {
            let _ = Lang::parse(&desc[..cut]);
        }
    }
    // Mutated: bytes replaced throughout.
    let mut seed = 0xdead_beef_u64;
    for _ in 0..300 {
        let mut d: Vec<u8> = dump.as_bytes()[..dump.len().min(6000)].to_vec();
        let mut l: Vec<u8> = desc.as_bytes()[..desc.len().min(6000)].to_vec();
        for _ in 0..8 {
            seed = seed
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let (i, b) = ((seed >> 33) as usize, (seed >> 13) as u8);
            let n = d.len();
            d[i % n] = b" (,)=x0123456789abcdef[]LOADram\n"[b as usize % 32];
            let n = l.len();
            l[i % n] = b" 0x123 reg space userop pc\n"[b as usize % 27];
        }
        let _ = DumpSource::parse(&String::from_utf8_lossy(&d), &lang.spaces);
        let _ = Lang::parse(&String::from_utf8_lossy(&l));
    }
}

/// Every function of `<prog>.elf` on every case, as [`program_except`]
/// runs them, but with p-code from repX's own SLEIGH as the machine
/// reaches each instruction, rather than Ghidra's dumps: the results must
/// be the real CPU's.
fn live_program(prog: &str, lang_id: &str, ghidra_wrong: &[&str]) {
    let dir = format!("{}/tests/fixtures/pemu", env!("CARGO_MANIFEST_DIR"));
    let elf = std::fs::read(format!("{dir}/{prog}.elf")).unwrap();
    let image = Arc::new(Image::load(&elf).expect("image"));
    let sl = repx_core::sleigh::Language::get(lang_id)
        .unwrap_or_else(|| panic!("{lang_id} isn't embedded"));
    let (lang, src) = repx_core::pemu::SleighSource::new(sl);
    let lang = Arc::new(lang);
    let conv = Convention::for_lang(lang_id, false).expect("convention");
    assert!(conv.fits(&lang), "{} registers in {lang_id}", conv.name);
    let narrow = lang.pointer_size() < 8;
    let (sigs, all) = cases();
    let (mut ok, mut spec_wrong) = (0u64, 0u64);
    let mut wrong: BTreeMap<String, (u64, String)> = BTreeMap::new();
    for (name, args, want, _) in &all {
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
        let regs: Vec<u64> = args
            .iter()
            .zip(&sig.params)
            .map(|(v, (bits, signed))| conv.arg(*v as u64, *bits, *signed))
            .collect();
        let mut m = Machine::new(lang.clone(), Box::new(src.clone()));
        m.load(image.clone());
        let r = call::call(&mut m, &conv, addr, &regs, 1_000_000);
        let mask = if sig.ret_bits == 64 {
            u64::MAX
        } else {
            u32::MAX as u64
        };
        let right = matches!(r, Ok(v) if v & mask == *want as u64 & mask);
        if ghidra_wrong.contains(&name.as_str()) {
            if !right && r.is_ok() {
                spec_wrong += 1;
            }
            continue;
        }
        if right {
            ok += 1;
        } else {
            let e = wrong.entry(name.clone()).or_insert((0, String::new()));
            if e.0 == 0 {
                e.1 = format!("{args:?}: want {want:#x}, got {r:x?}");
            }
            e.0 += 1;
        }
    }
    let bad: u64 = wrong.values().map(|w| w.0).sum();
    eprintln!(
        "{prog} ({lang_id}) on repX's SLEIGH: {ok} calls agree with the real CPU, {bad} don't"
    );
    for (n, (c, ex)) in &wrong {
        eprintln!("  {n} x{c}: {ex}");
    }
    if !ghidra_wrong.is_empty() {
        assert!(spec_wrong > 0, "{prog}: {ghidra_wrong:?} no longer differ");
    }
    assert!(
        bad == 0 && ok > 0,
        "{prog}: {bad} calls differ from the real CPU"
    );
}

#[test]
fn programs_run_on_repxs_own_sleigh_pcode_as_on_the_real_cpu() {
    live_program("x64-O2", "x86:LE:64:default", &[]);
    live_program("x64-O0", "x86:LE:64:default", &[]);
    live_program("a64-O2", "AARCH64:LE:64:v8A", &["t_bits"]);
    live_program("a64-O0", "AARCH64:LE:64:v8A", &[]);
    live_program("x86-O2", "x86:LE:32:default", &[]);
    live_program("arm-O2", "ARM:LE:32:v8", &[]);
    live_program("thumb-O2", "ARM:LE:32:v8T", &[]);
    live_program("mips-O2", "MIPS:BE:32:default", &[]);
    live_program("mips64el-O2", "MIPS:LE:64:default", &[]);
    live_program("rv64-O2", "RISCV:LE:64:default", &[]);
    live_program("ppc-O2", "PowerPC:BE:32:default", &[]);
    live_program("ppc64le-O2", "PowerPC:LE:64:A2ALT", &[]);
}
