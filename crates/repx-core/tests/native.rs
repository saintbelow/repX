//! Native code: decoding, analysis, and decompilation.
//!
//! Wider checks against LLVM and a C compiler live in `examples/disasm_check.rs`
//! and `tools/decompile_check.py`; these run everywhere, with no toolchain.

use repx_core::analysis::Analysis;
use repx_core::decompile::decompile;
use repx_core::disasm::{decode, Flow};
use repx_core::image::Image;
use repx_core::Arch;

fn text(arch: Arch, bytes: &[u8]) -> String {
    match decode(arch, bytes, 0x1000) {
        Some(i) => {
            assert_eq!(i.len as usize, bytes.len(), "length of {i}");
            i.to_string()
        }
        None => "(undefined)".into(),
    }
}

#[test]
fn x86_encodings() {
    // Expected text is llvm-objdump's.
    for (bytes, want) in [
        (&[0x48, 0x89, 0xe5][..], "mov rbp, rsp"),
        (&[0x48, 0x8d, 0x46, 0x68], "lea rax, [rsi + 0x68]"),
        (
            &[0x48, 0x8b, 0x05, 0x10, 0, 0, 0],
            "mov rax, qword ptr [rip + 0x10]",
        ),
        (
            &[0x65, 0x48, 0x8b, 0x04, 0x25, 0x28, 0, 0, 0],
            "mov rax, qword ptr gs:[0x28]",
        ),
        (&[0xf3, 0x48, 0xab], "rep stosq qword ptr es:[rdi], rax"),
        (&[0x0f, 0xb6, 0xc5], "movzx eax, ch"),
        (&[0x40, 0x0f, 0xb6, 0xc5], "movzx eax, bpl"),
        (&[0x66, 0x0f, 0x70, 0xc3, 0xa0], "pshufd xmm0, xmm3, 0xa0"),
        (&[0xc5, 0xf8, 0x77], "vzeroupper"),
        (
            &[0x8e, 0x93, 0xff, 0xff, 0x6a, 0x81],
            "mov ss, word ptr [rbx - 0x7e950001]",
        ),
        (&[0xf3, 0x0f, 0x1e, 0xfa], "endbr64"),
        (&[0x0f, 0xff], "(undefined)"),
    ] {
        assert_eq!(text(Arch::X86_64, bytes), want, "{bytes:02x?}");
    }
    // The same byte means different things in 32-bit mode.
    assert_eq!(text(Arch::X86, &[0x40]), "inc eax");
}

#[test]
fn aarch64_encodings() {
    for (word, want) in [
        (0x9101_a021u32, "add x1, x1, #0x68"),
        (0xaa00_03e8, "mov x8, x0"),
        (0xa9bf_7bfd, "stp x29, x30, [sp, #-0x10]!"),
        (0xd65f_0fff, "retab"),
        (0x927a_e521, "and x1, x9, #0xffffffffffffffc0"),
        (0x1a9f_17e0, "cset w0, eq"),
        (0xd503_237f, "pacibsp"),
        (0x4ea0_8440, "add v0.4s, v2.4s, v0.4s"),
        (0x885f_7c41, "ldxr w1, [x2]"),
    ] {
        assert_eq!(text(Arch::AArch64, &word.to_le_bytes()), want, "{word:08x}");
    }
    let b = decode(Arch::AArch64, &0x1400_0ffcu32.to_le_bytes(), 0x1_0000_0708).unwrap();
    assert_eq!((b.flow, b.target), (Flow::Jump, Some(0x1_0000_46f8)));
}

const OBJECTS: [(&str, &[u8]); 3] = [
    ("x86-64", include_bytes!("fixtures/hello_x64.o")),
    ("x86", include_bytes!("fixtures/hello_x86.o")),
    ("aarch64", include_bytes!("fixtures/hello_a64.o")),
];

#[test]
fn object_files_are_linked_enough_to_read() {
    for (arch, bytes) in OBJECTS {
        let a = Analysis::run(Image::load(bytes).expect(arch));
        let main = a.find("main").expect("main");
        assert!(main.named && main.bad.is_none(), "{arch}");
        let (slot, _) = a
            .image
            .imports
            .iter()
            .find(|(_, n)| *n == "printf")
            .expect("printf");
        assert!(
            a.xrefs_to(*slot).iter().any(|x| x.func == main.addr),
            "{arch}: main calls printf"
        );
        let d = decompile(&a, main).text();
        assert!(
            d.contains("printf(\""),
            "{arch}: the format string is shown\n{d}"
        );
        assert!(!d.contains("__missing"), "{arch}\n{d}");
    }
}

/// Every `goto` must have exactly one place to go.
fn labels_resolve(text: &str) {
    for l in text.lines().filter_map(|l| l.trim().strip_prefix("goto ")) {
        let want = l.replace(';', ":");
        let n = text.lines().filter(|x| x.trim() == want).count();
        assert_eq!(n, 1, "{n} labels for `goto {l}` in\n{text}");
    }
}

#[test]
fn a_loop_with_two_entries_keeps_its_label() {
    // test edi,edi; je A; mov eax,1; jmp B; A: add eax,edi; B: dec edi; jne A; ret
    let code = [
        0x85, 0xff, 0x74, 0x07, 0xb8, 1, 0, 0, 0, 0xeb, 0x02, 0x01, 0xf8, 0xff, 0xcf, 0x75, 0xfa,
        0xc3,
    ];
    let a = Analysis::run(Image::raw(&code, Arch::X86_64, 0x40_0000));
    let text = decompile(&a, &a.functions[&0x40_0000]).text();
    assert!(text.contains("goto "), "{text}");
    labels_resolve(&text);
}

/// xorshift; the point is coverage, not quality.
fn noise(seed: u64, n: usize) -> Vec<u8> {
    let mut s = seed | 1;
    (0..n)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            (s >> 24) as u8
        })
        .collect()
}

#[test]
fn decoders_survive_random_bytes() {
    let b = noise(7, 200_000);
    for at in 0..b.len() {
        // Short windows exercise truncation at every point.
        let window = &b[at..(at + 1 + at % 16).min(b.len())];
        for arch in [Arch::X86, Arch::X86_64, Arch::AArch64] {
            if let Some(i) = decode(arch, window, u64::MAX - 4) {
                assert!(i.len as usize <= window.len() && i.len <= 15);
                let _ = i.to_string();
            }
        }
    }
}

#[test]
fn analysis_and_decompiler_survive_random_code() {
    for seed in 1..60u64 {
        for arch in [Arch::X86, Arch::X86_64, Arch::AArch64] {
            let a = Analysis::run(Image::raw(&noise(seed * 977, 3000), arch, 0x40_0000));
            for f in a.functions.values() {
                labels_resolve(&decompile(&a, f).text());
            }
        }
    }
}

#[test]
fn damaged_files_never_panic() {
    for (_, good) in OBJECTS {
        for k in (0..good.len()).step_by(7) {
            let mut bad = good.to_vec();
            bad[k] ^= 0xff;
            for bytes in [&bad[..], &good[..k]] {
                if let Some(im) = Image::load(bytes) {
                    let a = Analysis::run(im);
                    for f in a.functions.values().take(4) {
                        let _ = decompile(&a, f);
                    }
                }
            }
        }
    }
}
