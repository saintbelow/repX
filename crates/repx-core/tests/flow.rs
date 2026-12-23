//! Control flow across CPUs and compilers, on tests/fixtures/flow.c built by
//! tools/make_flow_fixtures.sh: clang for x86-64, x86 and AArch64 objects
//! and stripped libraries, clang-cl for 64- and 32-bit Windows DLLs.

use repx_core::analysis::{Analysis, Function, RefKind};
use repx_core::image::Image;

const ALL: [&str; 7] = [
    "flow_x64.o",
    "flow_x86.o",
    "flow_a64.o",
    "libflow_x64.so",
    "libflow_a64.so",
    "flow_x64.dll",
    "flow_x86.dll",
];

fn analysis(file: &str) -> Analysis {
    let b = std::fs::read(format!(
        "{}/tests/fixtures/{file}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    Analysis::run(Image::load(&b).unwrap())
}

fn by_name<'a>(a: &'a Analysis, n: &str) -> &'a Function {
    a.functions
        .values()
        .find(|f| f.name == n)
        .unwrap_or_else(|| panic!("no {n}"))
}

#[test]
fn jump_tables_of_every_compiler_and_cpu() {
    // A 16-case switch: an absolute table (x86, x86-64 objects, MSVC x86),
    // a relative one (x86-64 PIC, MSVC x64's image-relative), and AArch64's
    // byte offsets from an anchor.
    for f in ALL {
        let a = analysis(f);
        let d = by_name(&a, "dispatch");
        assert_eq!(d.switches.len(), 1, "{f}");
        let targets = &d.switches[0].1;
        assert_eq!(targets.len(), 16, "{f}");
        assert!(
            targets.iter().all(|&t| d.contains(t)),
            "{f}: every case is in dispatch"
        );
    }
}

#[test]
fn never_returning_functions_and_their_callers() {
    for f in ALL {
        let a = analysis(f);
        // fail() calls abort; die() only calls fail(), here as a tail jump.
        let never: Vec<&Function> = a
            .functions
            .values()
            .filter(|x| x.noreturn && x.thunk.is_none())
            .collect();
        assert_eq!(
            never.len(),
            2,
            "{f}: {:?}",
            never.iter().map(|x| &x.name).collect::<Vec<_>>()
        );
        if f.ends_with(".o") {
            assert!(
                by_name(&a, "fail").noreturn && by_name(&a, "die").noreturn,
                "{f}"
            );
        }
        // check() returns, though one path calls die().
        assert!(!by_name(&a, "check").noreturn, "{f}");
    }
}

#[test]
fn stubs_for_imports_are_thunks_and_never_return_where_their_import_doesnt() {
    for f in ["libflow_x64.so", "libflow_a64.so"] {
        let a = analysis(f);
        let abort = by_name(&a, "abort");
        assert_eq!(abort.thunk.as_deref(), Some("abort"), "{f}");
        assert!(abort.noreturn, "{f}");
        let report = by_name(&a, "report");
        assert_eq!(report.thunk.as_deref(), Some("report"), "{f}");
        assert!(!report.noreturn, "{f}");
    }
}

#[test]
fn tail_calls_are_calls_not_jumps() {
    // forward(x) ends by jumping to work(); MSVC x86 calls it instead.
    for f in ALL.iter().filter(|f| **f != "flow_x86.dll") {
        let a = analysis(f);
        let fw = by_name(&a, "forward");
        let tails: Vec<u64> = fw
            .refs
            .iter()
            .filter(|r| r.kind == RefKind::TailCall)
            .map(|r| r.to)
            .collect();
        assert_eq!(tails.len(), 1, "{f}");
        let work = &a.functions[&tails[0]];
        assert_ne!(work.addr, fw.addr);
        assert_eq!(
            fw.blocks.len(),
            1,
            "{f}: the jump ends forward, it doesn't continue into work"
        );
        if f.ends_with(".o") {
            assert_eq!(work.name, "work", "{f}");
        }
    }
}

#[test]
fn functions_only_a_table_in_data_reaches() {
    // more() returns a table of three handlers nothing calls directly.
    for f in ALL {
        let a = analysis(f);
        let more = by_name(&a, "more");
        let table = more
            .refs
            .iter()
            .find(|r| r.kind == RefKind::Address && !a.image.is_code(r.to))
            .unwrap_or_else(|| panic!("{f}: more() doesn't refer to its table"))
            .to;
        let w = a.image.ptr_size() as u64;
        for k in 0..3 {
            let t = a.image.ptr(table + k * w).unwrap();
            assert!(
                a.functions.contains_key(&t),
                "{f}: handler {k} at 0x{t:x} is a function"
            );
        }
    }
    // Lazy-binding GOT entries, which point into the PLT, are no such table.
    // (Without Ghidra's function-start patterns, which also find
    // libflow_a64's PLT header, as Ghidra 12.0.3's do.)
    for f in ["libflow_x64.so", "libflow_a64.so"] {
        let b =
            std::fs::read(format!("{}/tests/fixtures/{f}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let hints = repx_core::analysis::Hints {
            no_patterns: true,
            ..Default::default()
        };
        let a = Analysis::run_with(Image::load(&b).unwrap(), &hints);
        assert_eq!(a.functions.len(), 19, "{f}");
    }
}
