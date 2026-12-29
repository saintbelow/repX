//! Ghidra's lists of functions that never return, on tests/fixtures/
//! noreturn.c built by tools/make_noreturn_fixtures.sh: an x86-64 and an
//! AArch64 ELF object and an x86-64 DLL, each with wrappers around calls to
//! functions the lists name and one that returns. The reference is which
//! functions Ghidra 12.0.3's analysis of each file marks as never
//! returning (`.ghidra`).

use repx_core::analysis::{Analysis, RefKind};
use repx_core::image::Image;
use std::collections::BTreeSet;

fn dir() -> String {
    format!("{}/tests/fixtures/noreturn", env!("CARGO_MANIFEST_DIR"))
}

/// Ghidra's non-returning functions, by name.
fn ghidra(f: &str) -> BTreeSet<String> {
    std::fs::read_to_string(format!("{}/{f}.ghidra", dir()))
        .unwrap()
        .lines()
        .filter_map(|l| l.strip_prefix("noreturn "))
        .map(str::to_string)
        .collect()
}

/// Each wrapper's callee, and whether repX ends the wrapper at the call.
fn wrappers(f: &str) -> Vec<(String, bool)> {
    let b = std::fs::read(format!("{}/{f}", dir())).unwrap();
    let a = Analysis::run(Image::load(&b).unwrap());
    let mut out = Vec::new();
    for w in a.functions.values().filter(|w| w.name.starts_with("via_")) {
        let call = w.refs.iter().find(|r| r.kind == RefKind::Call).unwrap();
        let name = a
            .image
            .imports
            .get(&call.to)
            .or_else(|| a.image.names.get(&call.to))
            .cloned()
            .unwrap_or_default();
        out.push((name, w.noreturn));
    }
    assert!(out.len() >= 4, "{f}: {out:?}");
    out
}

fn check(f: &str) {
    let g = ghidra(f);
    for (callee, never) in wrappers(f) {
        // Ghidra names a C++ function by its demangled name's last part.
        let short = callee
            .rsplit("::")
            .next()
            .unwrap_or(&callee)
            .trim_end_matches("()");
        let ghidra_says = g.contains(&callee) || g.contains(short);
        assert_eq!(never, ghidra_says, "{f}: a call to {callee}");
    }
}

#[test]
fn ghidras_noreturn_names_elf() {
    check("noreturn_x64.o");
    check("noreturn_a64.o");
}

#[test]
fn ghidras_noreturn_names_pe() {
    check("noreturn_x64.dll");
}
