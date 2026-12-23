//! C++ exception data, against what tests/fixtures/classes.cpp says:
//! safe_find catches NotFound, then Error, then anything; run() catches
//! Error around its cage's adds and a lookup.

use repx_core::analysis::Analysis;
use repx_core::image::Image;

fn analysis(file: &str) -> Analysis {
    let b = std::fs::read(format!(
        "{}/tests/fixtures/{file}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    Analysis::run(Image::load(&b).unwrap())
}

fn catches(t: &repx_core::eh::Try) -> Vec<String> {
    t.catches
        .iter()
        .map(|c| c.ty.clone().unwrap_or_else(|| "...".into()))
        .collect()
}

#[test]
fn itanium_try_blocks_and_their_catches() {
    for f in ["cxx_x64.o", "libzoo_x86_64.so", "libzoo_aarch64.so"] {
        let a = analysis(f);
        let tries: Vec<Vec<String>> = a.tries.iter().map(catches).collect();
        assert_eq!(
            tries,
            [
                vec!["zoo::NotFound", "zoo::Error", "..."],
                vec!["zoo::Error"]
            ],
            "{f}"
        );
        for t in &a.tries {
            // Every covered range and the landing pad are in the function.
            let func = &a.functions[&t.function];
            assert!(
                t.ranges.iter().all(|r| func.contains(r.0)),
                "{f}: {:x?}",
                t.ranges
            );
            assert!(
                func.contains(t.landing),
                "{f}: the landing pad 0x{:x} is part of {}",
                t.landing,
                func.name
            );
            assert!(!t.cleanup);
        }
        let first = &a.tries[0];
        assert_eq!(a.functions[&first.function].name, "zoo::safe_find", "{f}");
        assert_eq!(
            a.image.names.get(&first.landing).map(String::as_str),
            Some("catch (zoo::NotFound, zoo::Error, ...)"),
            "{f}"
        );
    }
}

#[test]
fn microsoft_try_blocks_and_catch_funclets() {
    let a = analysis("zoo_x64.dll");
    let tries: Vec<Vec<String>> = a.tries.iter().map(catches).collect();
    assert_eq!(
        tries,
        [
            vec!["zoo::NotFound", "zoo::Error", "..."],
            vec!["zoo::Error"]
        ]
    );
    let first = &a.tries[0];
    assert_eq!(a.functions[&first.function].name, "zoo::safe_find");
    // Each catch is its own funclet, named for what it catches.
    let funclets: Vec<&str> = first
        .catches
        .iter()
        .map(|c| a.functions[&c.handler].name.as_str())
        .collect();
    assert_eq!(
        funclets,
        [
            "zoo::safe_find::catch (zoo::NotFound)",
            "zoo::safe_find::catch (zoo::Error)",
            "zoo::safe_find::catch (...)"
        ]
    );
    assert!(first
        .ranges
        .iter()
        .all(|r| a.functions[&first.function].contains(r.0)));
}

#[test]
fn unwind_entries_start_functions() {
    // libzoo was linked without .eh_frame_hdr: run() is reached only by a
    // tail jump, and its .eh_frame entry is what makes it a function.
    let a = analysis("libzoo_x86_64.so");
    let run = &a.tries[1];
    assert!(a.functions.contains_key(&run.function));
    assert_ne!(a.functions[&run.function].name, "entry");
}

#[test]
fn c_files_have_no_try_blocks() {
    for f in ["hello_x64.o", "types_x64.o", "mind_a64.o"] {
        assert!(analysis(f).tries.is_empty(), "{f}");
    }
}

/// Windows structured exception handling, against tests/fixtures/seh.c and
/// what its PDB calls the funclets clang made (`?filt$0@0@f@@`,
/// `?fin$0@0@f@@`).
#[test]
fn windows_try_except_and_finally() {
    use repx_core::eh::Seh;
    let fix = |f: &str| {
        std::fs::read(format!("{}/tests/fixtures/{f}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    };
    let a = analysis("seh_x64.dll");
    let pdb = repx_core::pdb::read(&fix("seh_x64.pdb"), &a.image).unwrap();
    let at = |n: &str| {
        pdb.functions
            .iter()
            .find(|f| f.name == n || f.linkage.as_deref() == Some(n))
            .unwrap_or_else(|| panic!("{n} not in the PDB"))
            .addr
    };
    let of = |f: &str| {
        a.tries
            .iter()
            .filter(|t| t.function == at(f))
            .collect::<Vec<_>>()
    };
    // guarded_read: __except (only_access(GetLastError())), a filter funclet.
    let g = of("guarded_read");
    assert_eq!(g.len(), 1);
    let Some(Seh::Except {
        filter,
        constant: None,
        block,
    }) = g[0].seh
    else {
        panic!("{g:?}")
    };
    assert_eq!(filter, at("?filt$0@0@guarded_read@@"));
    assert_eq!(a.functions[&filter].name, "guarded_read::__except filter");
    // The block is in guarded_read, outside the code the __try covers.
    let func = &a.functions[&at("guarded_read")];
    assert!(func
        .blocks
        .iter()
        .any(|b| b.start <= block && block < b.end));
    assert!(g[0].ranges.iter().all(|r| !(r.0 <= block && block < r.1)));
    assert_eq!(
        a.image.names.get(&block).map(String::as_str),
        Some("__except")
    );
    // catch_all: __except (1), a constant filter.
    let c = of("catch_all");
    assert!(
        matches!(c[..], [t] if matches!(t.seh, Some(Seh::Except { constant: Some(1), .. }))),
        "{c:?}"
    );
    // always_cleans: __finally.
    let f = of("always_cleans");
    assert!(
        matches!(f[..], [t] if matches!(t.seh, Some(Seh::Finally { .. })) && t.cleanup),
        "{f:?}"
    );
    // nested: a __finally inside an __except, whose two scope records are
    // one __try; the termination handler calls the outlined ?fin$0.
    let n = of("nested");
    assert_eq!(n.len(), 2, "{n:?}");
    let fin = n
        .iter()
        .find_map(|t| match t.seh {
            Some(Seh::Finally { handler }) => Some(handler),
            _ => None,
        })
        .unwrap();
    assert_eq!(a.functions[&fin].name, "nested::__finally");
    assert!(
        a.xrefs_to(at("?fin$0@0@nested@@"))
            .iter()
            .any(|x| a.function_at(x.from).map(|f| f.addr) == Some(fin)),
        "the handler calls the __finally body"
    );
    let ex = n
        .iter()
        .find(|t| matches!(t.seh, Some(Seh::Except { .. })))
        .unwrap();
    assert!(
        matches!(ex.seh, Some(Seh::Except { filter, .. }) if filter == at("?filt$0@0@nested@@"))
    );
    assert_eq!(ex.ranges.len(), 2, "two records, one __try");
    let inner = n.iter().find(|t| t.cleanup).unwrap().ranges[0];
    assert!(
        ex.ranges.iter().any(|r| r.0 <= inner.0 && inner.1 <= r.1),
        "the __finally is inside the __except's __try"
    );
    // No C++ in this file: nothing has catches.
    assert!(a.tries.iter().all(|t| t.catches.is_empty()));
}
