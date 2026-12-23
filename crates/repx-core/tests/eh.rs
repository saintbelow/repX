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
