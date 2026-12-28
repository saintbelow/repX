//! NaNs, infinities and zeros in the emulator against real CPUs. Which NaN
//! an operation gives differs between x86 and AArch64, and must be the
//! emulated CPU's wherever repX itself runs. `tools/nan_table.c` made the
//! table on both.

use repx_core::emulate::{Machine, Stop};
use repx_core::image::Image;
use repx_core::Arch;

/// Code that moves the integer arguments to float registers, runs `op`, and
/// returns the result's bits.
fn code(cpu: &str, op: &str) -> Vec<u8> {
    let (op, single) = (&op[..op.len() - 1], op.ends_with('s'));
    if cpu == "x64" {
        let opcode = match op {
            "add" => 0x58,
            "sub" => 0x5c,
            "mul" => 0x59,
            "div" => 0x5e,
            "min" => 0x5d,
            "max" => 0x5f,
            "sqrt" => 0x51,
            _ => panic!("{op}"),
        };
        // movd/movq xmm0, edi/rdi; the same of xmm1 and esi/rsi; op xmm0,
        // xmm1; movd/movq eax/rax, xmm0; ret
        let mut b = Vec::new();
        for (kind, reg) in [(0x6e, 0xc7), (0x6e, 0xce), (0, 0), (0x7e, 0xc0)] {
            match (kind, single) {
                (0, true) => b.extend([0xf3, 0x0f, opcode, 0xc1]),
                (0, false) => b.extend([0xf2, 0x0f, opcode, 0xc1]),
                (k, true) => b.extend([0x66, 0x0f, k, reg]),
                (k, false) => b.extend([0x66, 0x48, 0x0f, k, reg]),
            }
        }
        b.push(0xc3);
        return b;
    }
    let insn: u32 = match op {
        "sqrt" => 0x1e61_c000,
        "neg" => 0x1e61_4000,
        "abs" => 0x1e60_c000,
        "rintz" => 0x1e65_c000,
        "rintm" => 0x1e65_4000,
        "rintp" => 0x1e64_c000,
        "add" => 0x1e61_2800,
        "sub" => 0x1e61_3800,
        "mul" => 0x1e61_0800,
        "div" => 0x1e61_1800,
        "madd" => 0x1f41_0800,
        "msub" => 0x1f41_8800,
        "nmadd" => 0x1f61_0800,
        "nmsub" => 0x1f61_8800,
        _ => panic!("{op}"),
    };
    // fmov d0..d2, x0..x2; op d0, ...; fmov x0, d0; ret (or their s and w).
    let words = if single {
        [
            0x1e27_0000,
            0x1e27_0021,
            0x1e27_0042,
            insn & !(1 << 22),
            0x1e26_0000,
        ]
    } else {
        [0x9e67_0000, 0x9e67_0021, 0x9e67_0042, insn, 0x9e66_0000]
    };
    words
        .into_iter()
        .chain([0xd65f_03c0u32])
        .flat_map(u32::to_le_bytes)
        .collect()
}

#[test]
fn nans_are_the_emulated_cpus_whatever_the_host() {
    let path = format!("{}/tests/fixtures/nans.txt.xz", env!("CARGO_MANIFEST_DIR"));
    let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let text = repx_core::compress::xz::decompress(&raw, 16 << 20).expect("xz");
    let text = String::from_utf8(text).expect("utf-8");
    let hex = |s: &str| u64::from_str_radix(s, 16).unwrap_or_else(|e| panic!("{s}: {e}"));
    let (mut rows, mut wrong) = (0, Vec::new());
    let mut images = std::collections::BTreeMap::new();
    for line in text.lines() {
        let (call, want) = line.split_once(" = ").expect("a result");
        let mut w = call.split(' ');
        let (cpu, op) = (w.next().unwrap(), w.next().unwrap());
        let args: Vec<u64> = w.map(hex).collect();
        let arch = if cpu == "x64" {
            Arch::X86_64
        } else {
            Arch::AArch64
        };
        let image = images
            .entry((cpu, op))
            .or_insert_with(|| Image::raw(&code(cpu, op), arch, 0x1000));
        let mut m = Machine::call(image, 0x1000, &args);
        let got = match m.run(20) {
            Stop::Returned(v) => v,
            other => panic!("{call}: {other:?}"),
        };
        rows += 1;
        if got != hex(want) && wrong.len() < 20 {
            wrong.push(format!("{call}: the CPU gives {want}, repX {got:x}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    assert!(rows > 9000, "only {rows} rows");
}
