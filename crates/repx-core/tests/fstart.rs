//! Ghidra's function-start patterns, on tests/fixtures/fstart.c built by
//! tools/make_fstart_fixtures.sh: programs with no symbols and no unwind
//! tables, whose functions nothing calls. The truth is the symbol table of
//! the same build before stripping (`.syms`); the reference is what Ghidra
//! 12.0.3 finds in the stripped program (`.ghidra`: every function, and
//! those its pattern search made).

use repx_core::analysis::{Analysis, Hints};
use repx_core::image::Image;
use std::collections::BTreeSet;

const ALL: [&str; 8] = [
    "fstart_x64",
    "fstart_x86",
    "fstart_a64",
    "fstart_thumb",
    "fstart_mips",
    "fstart_ppc",
    "fstart_x86.exe",
    "fstart_x64.exe",
];

fn read(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/fstart/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn text(name: &str) -> String {
    String::from_utf8(read(name)).unwrap()
}

/// Function addresses from a `.syms` file (Thumb's low bit dropped).
fn truth(f: &str) -> BTreeSet<u64> {
    let thumb = f.contains("thumb");
    text(&format!("{f}.syms"))
        .lines()
        .filter_map(|l| u64::from_str_radix(l.split(' ').next()?, 16).ok())
        .map(|a| if thumb { a & !1 } else { a })
        .collect()
}

/// Ghidra's functions and those its patterns made.
fn ghidra(f: &str) -> (BTreeSet<u64>, BTreeSet<u64>) {
    let (mut all, mut pat) = (BTreeSet::new(), BTreeSet::new());
    for l in text(&format!("{f}.ghidra")).lines() {
        let mut w = l.split(' ');
        match (
            w.next(),
            w.next().and_then(|a| u64::from_str_radix(a, 16).ok()),
        ) {
            (Some("function"), Some(a)) => {
                all.insert(a);
            }
            (Some("pattern"), Some(a)) => {
                pat.insert(a);
            }
            _ => {}
        }
    }
    (all, pat)
}

fn run(f: &str, patterns: bool) -> Analysis {
    let hints = Hints {
        no_patterns: !patterns,
        ..Hints::default()
    };
    Analysis::run_with(Image::load(&read(f)).unwrap(), &hints)
}

/// The functions repX's analysis has with and without the patterns, and
/// those the patterns made.
fn found(f: &str) -> (BTreeSet<u64>, BTreeSet<u64>, BTreeSet<u64>) {
    let with: BTreeSet<u64> = run(f, true).functions.keys().copied().collect();
    let without: BTreeSet<u64> = run(f, false).functions.keys().copied().collect();
    let made = with.difference(&without).copied().collect();
    (with, without, made)
}

/// What every fixture must show: the patterns make only functions Ghidra
/// has, and only true ones unless Ghidra's patterns make the same mistake;
/// and repX finds every function Ghidra's patterns made.
fn check(f: &str) -> (usize, usize) {
    let t = truth(f);
    let (g, gp) = ghidra(f);
    let (with, without, made) = found(f);
    for m in &made {
        assert!(g.contains(m), "{f}: 0x{m:x} isn't a function in Ghidra");
        assert!(
            t.contains(m) || gp.contains(m),
            "{f}: 0x{m:x} isn't a function, and Ghidra's patterns don't say it is"
        );
    }
    for p in &gp {
        assert!(with.contains(p), "{f}: Ghidra's patterns make 0x{p:x}");
    }
    (
        with.intersection(&t).count(),
        without.intersection(&t).count(),
    )
}

#[test]
fn function_start_patterns_x86_64() {
    let (with, without) = check("fstart_x64");
    // Every function, where exploration alone finds only the entry point.
    assert_eq!((with, without), (truth("fstart_x64").len(), 1));
}

#[test]
fn function_start_patterns_x86() {
    let (with, without) = check("fstart_x86");
    // All but sum, which walk reaches by a tail jump repX explores as its own
    // code; Ghidra's patterns don't make it either.
    assert_eq!((with, without), (truth("fstart_x86").len() - 1, 1));
}

#[test]
fn function_start_patterns_aarch64() {
    let (with, without) = check("fstart_a64");
    // All but sum, reached the same way.
    assert_eq!((with, without), (truth("fstart_a64").len() - 1, 1));
}

#[test]
fn function_start_patterns_mips() {
    let (with, without) = check("fstart_mips");
    assert_eq!((with, without), (truth("fstart_mips").len(), 1));
}

#[test]
fn function_start_patterns_powerpc() {
    let (with, without) = check("fstart_ppc");
    assert_eq!((with, without), (truth("fstart_ppc").len(), 1));
}

#[test]
fn function_start_patterns_where_ghidra_has_none() {
    // Ghidra reads clang's DOS stub as clang's and has no patterns for
    // clangwindows on x86, so neither finds more than the entry point; a
    // PE for x86-64 has its functions in .pdata, and patterns add nothing.
    for f in ["fstart_x86.exe", "fstart_x64.exe"] {
        let (_, _, made) = found(f);
        assert!(made.is_empty(), "{f}: {made:x?}");
        assert!(ghidra(f).1.is_empty());
    }
}

#[test]
fn function_start_patterns_thumb_in_part() {
    // Thumb: the patterns that need nothing before them agree with Ghidra's,
    // even on the start Ghidra makes inside sum (after its early return).
    // Ghidra then finds seven more with patterns that need a function right
    // before: repX's Thumb disassembly ends a function at a return inside an
    // IT block, so it doesn't know where those functions end.
    let t = truth("fstart_thumb");
    let (g, gp) = ghidra("fstart_thumb");
    let (_, _, made) = found("fstart_thumb");
    assert!(made.len() >= 4, "{made:x?}");
    for m in &made {
        assert!(gp.contains(m) && g.contains(m), "0x{m:x}");
    }
    let false_starts: Vec<&u64> = made.difference(&t).collect();
    assert_eq!(false_starts, gp.difference(&t).collect::<Vec<_>>());
}
