//! Regression tests against real, compiler-produced ELF objects.
//!
//! The fixtures in `tests/fixtures/` were built from `hello.c` with clang, e.g.
//! `clang -target aarch64_be-unknown-linux-gnu -c hello.c -o hello_a64be.o`,
//! covering 32/64-bit and little/big-endian. Unlike the hand-assembled unit
//! fixtures, these pin repX's behavior on what a real toolchain emits.

use repx_core::parse::{self, SymKind};
use repx_core::{Arch, Endianness, Format, WordSize};

struct Case {
    bytes: &'static [u8],
    arch: Arch,
    word: WordSize,
    end: Endianness,
}

const CASES: &[Case] = &[
    Case {
        bytes: include_bytes!("fixtures/hello_x64.o"),
        arch: Arch::X86_64,
        word: WordSize::Bits64,
        end: Endianness::Little,
    },
    Case {
        bytes: include_bytes!("fixtures/hello_x86.o"),
        arch: Arch::X86,
        word: WordSize::Bits32,
        end: Endianness::Little,
    },
    Case {
        bytes: include_bytes!("fixtures/hello_a64.o"),
        arch: Arch::AArch64,
        word: WordSize::Bits64,
        end: Endianness::Little,
    },
    Case {
        bytes: include_bytes!("fixtures/hello_a64be.o"),
        arch: Arch::AArch64,
        word: WordSize::Bits64,
        end: Endianness::Big,
    },
    Case {
        bytes: include_bytes!("fixtures/hello_armeb.o"),
        arch: Arch::ArmBe,
        word: WordSize::Bits32,
        end: Endianness::Big,
    },
];

#[test]
fn layout_matches_toolchain_target() {
    for c in CASES {
        let p = parse::parse(c.bytes).expect("ELF should parse");
        assert_eq!(p.format, Format::Elf);
        assert_eq!(p.arch, c.arch);
        assert_eq!(p.word_size, c.word, "{:?}", c.arch);
        assert_eq!(p.endianness, c.end, "{:?}", c.arch);
        // Relocatable objects have no entry point.
        assert_eq!(p.entry, None, "{:?}", c.arch);
    }
}

#[test]
fn sections_are_named_from_shstrtab() {
    for c in CASES {
        let p = parse::parse(c.bytes).unwrap();
        let text = p
            .sections
            .iter()
            .find(|s| s.name == ".text")
            .unwrap_or_else(|| panic!("{:?}: no .text", c.arch));
        assert!(text.perms.x, "{:?}: .text not executable", c.arch);
        assert!(text.size > 0);
        let data = p.sections.iter().find(|s| s.name == ".data").unwrap();
        assert!(data.perms.w && !data.perms.x, "{:?}: .data perms", c.arch);
        assert!(p.sections.iter().any(|s| s.kind == "SYMTAB"));
    }
}

#[test]
fn symbols_classified_by_binding_and_definition() {
    for c in CASES {
        let p = parse::parse(c.bytes).unwrap();
        let get = |n: &str| {
            p.symbols
                .iter()
                .find(|s| s.name == n)
                .unwrap_or_else(|| panic!("{:?}: missing symbol {n}", c.arch))
        };
        let main = get("main");
        assert_eq!(main.kind, SymKind::Function);
        assert!(main.global && main.defined);

        let helper = get("helper"); // `static` in C
        assert_eq!(helper.kind, SymKind::Function);
        assert!(!helper.global && helper.defined);

        let counter = get("global_counter");
        assert_eq!(counter.kind, SymKind::Object);
        assert!(counter.global && counter.defined);

        let printf = get("printf"); // external -> undefined import
        assert!(!printf.defined);
    }
}

#[test]
fn truncation_never_panics() {
    // Every prefix of a real ELF must parse (possibly partially) without panic.
    let b = CASES[0].bytes;
    for len in 0..b.len() {
        let _ = parse::parse(&b[..len]);
    }
    // And single-byte corruption anywhere in the header region.
    for i in 0..b.len().min(0x40) {
        let mut m = b.to_vec();
        m[i] ^= 0xff;
        let _ = parse::parse(&m);
    }
}
