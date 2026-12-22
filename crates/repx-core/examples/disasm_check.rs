//! Check repX's decoders against `llvm-objdump` output.
//!
//! ```sh
//! llvm-objdump -d --x86-asm-syntax=intel --print-imm-hex FILE > ref.dis
//! cargo run --release -p repx-core --example disasm_check -- x86-64 ref.dis
//! ```
//!
//! Any `--arch` name works (`mipsel`, `thumb`, `riscv64`, a Ghidra language
//! id); words LLVM prints as numbers (ARM, Thumb halfwords) are read in that
//! CPU's byte order. The per-CPU fixtures in `tests/cpus.rs` do the same
//! with mnemonic aliases.
//!
//! Every reference line is decoded from its own bytes. Reports how many agree
//! on length, on mnemonic, and on the full text, then the commonest
//! differences. Exits non-zero if any instruction LLVM accepts has the wrong
//! length, because that is the error that derails everything after it.

use repx_core::{disasm, Arch};
use std::collections::HashMap;

fn norm(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let arch = a
        .first()
        .and_then(|n| Arch::from_name(n))
        .expect("usage: disasm_check ARCH FILE.dis (x86-64, aarch64, mipsel, thumb, ...)");
    let big = arch.endianness() == repx_core::Endianness::Big;
    let text = std::fs::read_to_string(&a[1]).expect("read reference");
    let (mut n, mut len_ok, mut mn_ok, mut full) = (0u64, 0u64, 0u64, 0u64);
    let mut diffs: HashMap<String, (u64, String)> = HashMap::new();
    let mut extra: HashMap<String, (u64, String)> = HashMap::new();
    let mut over = 0u64;
    for line in text.lines() {
        let Some((addr, rest)) = line.trim_start().split_once(": ") else {
            continue;
        };
        let Ok(addr) = u64::from_str_radix(addr, 16) else {
            continue;
        };
        let mut cols = rest.splitn(2, '\t');
        let raw = cols.next().unwrap_or("").trim();
        // Bytes, or 32-bit words and 16-bit halfwords printed as numbers.
        let mut bytes: Vec<u8> = Vec::new();
        for g in raw.split_whitespace() {
            match (g.len(), u32::from_str_radix(g, 16)) {
                (8, Ok(w)) if big => bytes.extend(w.to_be_bytes()),
                (8, Ok(w)) => bytes.extend(w.to_le_bytes()),
                (4, Ok(h)) if big => bytes.extend((h as u16).to_be_bytes()),
                (4, Ok(h)) => bytes.extend((h as u16).to_le_bytes()),
                (2, Ok(b)) => bytes.push(b as u8),
                _ => break,
            }
        }
        let Some(want) = cols.next() else { continue };
        if bytes.is_empty() {
            continue;
        }
        if want.contains("<unknown>") {
            // LLVM resynchronizes here, so only whole-window accepts count.
            if let Some(i) = disasm::decode(arch, &bytes, addr) {
                over += 1;
                let e = extra
                    .entry(i.mnemonic.to_string())
                    .or_insert((0, format!("{bytes:02x?} `{i}`")));
                e.0 += 1;
            }
            continue;
        }
        let want = want.split(" <").next().unwrap();
        // Comments: `#` for x86, `;` for AArch64, `@` for 32-bit ARM.
        let comment = match arch {
            Arch::X86 | Arch::X86_64 => "#",
            Arch::AArch64 => ";",
            Arch::Arm | Arch::ArmBe | Arch::Thumb | Arch::ThumbBe => "@",
            _ => "\u{0}",
        };
        let want = want.split(comment).next().unwrap();
        // Data LLVM shows among the code.
        if want.starts_with(".word") || want.starts_with(".short") || want.starts_with(".byte") {
            continue;
        }
        let want = want.split("//").next().unwrap();
        let want = norm(want);
        // Mach-O dumps print NEON in Apple's dialect (`add.4s v0, v1, v2`),
        // which can only be compared by mnemonic stem and length.
        let apple = arch == Arch::AArch64
            && want
                .split(' ')
                .next()
                .is_some_and(|m| m.contains('.') && !m.starts_with("b."));
        let want = if apple {
            want.split('.').next().unwrap().to_string()
        } else {
            want
        };
        n += 1;
        let got = disasm::decode(arch, &bytes, addr);
        let (ok_len, text) = match &got {
            Some(i) if apple => (i.len as usize == bytes.len(), i.mnemonic.to_string()),
            Some(i) => (i.len as usize == bytes.len(), i.to_string()),
            None => (false, "(none)".into()),
        };
        len_ok += ok_len as u64;
        let m = |s: &str| s.split(' ').next().unwrap_or("").to_string();
        mn_ok += (m(&want) == m(&text)) as u64;
        if want == text {
            full += 1;
        }
        if want != text || !ok_len {
            let key = format!(
                "{}{} -> {}",
                if ok_len { "" } else { "LEN " },
                m(&want),
                m(&text)
            );
            let e = diffs
                .entry(key)
                .or_insert((0, format!("{bytes:02x?} want `{want}` got `{text}`")));
            e.0 += 1;
        }
    }
    let pct = |x: u64| 100.0 * x as f64 / n.max(1) as f64;
    println!(
        "{}: {n} insns | length {:.4}% | mnemonic {:.4}% | text {:.4}%",
        a[1],
        pct(len_ok),
        pct(mn_ok),
        pct(full)
    );
    let mut d: Vec<_> = diffs.into_iter().collect();
    d.sort_by_key(|x| std::cmp::Reverse(x.1 .0));
    for (k, (c, ex)) in d
        .iter()
        .take(a.get(2).and_then(|s| s.parse().ok()).unwrap_or(12))
    {
        println!("  {c:>7}  {k:<28} {ex}");
    }
    println!("  accepted but undefined to LLVM: {over}");
    let mut d: Vec<_> = extra.into_iter().collect();
    d.sort_by_key(|x| std::cmp::Reverse(x.1 .0));
    for (k, (c, ex)) in d.iter().take(10) {
        println!("  {c:>7}  {k:<28} {ex}");
    }
    if len_ok != n {
        std::process::exit(1);
    }
}
