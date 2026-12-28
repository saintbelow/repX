//! Rust panic locations, against tests/fixtures/panics.rs: each line marked
//! "// panic: f" is where f can panic.

use repx_core::analysis::Analysis;
use repx_core::image::Image;

fn file(f: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/fixtures/{f}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

/// f -> (line, the line's text) from the markers.
fn marked() -> Vec<(String, u32, String)> {
    String::from_utf8(file("panics.rs"))
        .unwrap()
        .lines()
        .enumerate()
        .filter_map(|(k, l)| {
            l.split_once("// panic: ")
                .map(|(code, f)| (f.trim().to_string(), k as u32 + 1, code.to_string()))
        })
        .collect()
}

#[test]
fn panic_locations_say_where_each_function_is_in_the_source() {
    for f in ["libpanics_a64.dylib", "panics_x64.obj"] {
        let a = Analysis::run(Image::load(&file(f)).unwrap());
        let locs = repx_core::panics::locations(&a.image);
        assert!(
            locs.iter().all(|l| l.file.ends_with("panics.rs")),
            "{f}: {locs:?}"
        );
        let uses = repx_core::panics::uses(&a, &locs);
        for (name, line, code) in marked() {
            let at = a
                .functions
                .values()
                .find(|x| x.name == name)
                .unwrap_or_else(|| panic!("{f}: {name}"))
                .addr;
            let mine: Vec<_> = uses.iter().filter(|u| u.1 == at).map(|u| u.2).collect();
            assert!(!mine.is_empty(), "{f}: {name} uses no location: {uses:?}");
            for l in mine {
                assert_eq!(l.line, line, "{f}: {name}");
                // The column is on the line, at code rather than space.
                let c = code.as_bytes().get(l.col as usize - 1).copied();
                assert!(
                    c.is_some_and(|c| c != b' '),
                    "{f}: {name} column {} of {code:?}",
                    l.col
                );
            }
        }
    }
}

#[test]
fn c_programs_have_no_panic_locations() {
    for f in [
        "hello_x64.o",
        "libflow_x64.so",
        "libzoo_x86_64.so",
        "sigprog_x64.so",
        "debug_x64.dll",
    ] {
        let a = Analysis::run(Image::load(&file(f)).unwrap());
        assert!(repx_core::panics::locations(&a.image).is_empty(), "{f}");
    }
}

/// Rust keeps its literals end to end, with no zero between them. Each is as
/// long as the word beside its address says, and no longer.
#[test]
fn literals_end_where_the_program_says() {
    let a = Analysis::run(Image::load(&file("libpanics_a64.dylib")).unwrap());
    let im = &a.image;
    // One that a zero happens to follow is read as C's are.
    let mut all: Vec<String> = a.xrefs.keys().filter_map(|&t| im.string(t)).collect();
    all.sort();
    for s in [
        "panics.rs",
        "too big",
        "range end index ",
        "slice index starts at ",
        " but ends at ",
        "range start index ",
        " out of range for slice of length ",
        "called `Option::unwrap()` on a `None` value",
        "attempt to divide by zero",
    ] {
        assert!(all.iter().any(|t| t == s), "{s:?} is missing: {all:?}");
    }
    // One ends before another begins, or they share their beginning.
    let mut end = 0;
    for (&t, x) in im.texts.iter().filter(|t| t.1.sure) {
        assert!(t >= end, "0x{t:x} is inside the one before it");
        end = t + u64::from(x.len);
    }
    // C's strings are read as before.
    let c = Analysis::run(Image::load(&file("hello_x64.o")).unwrap());
    assert!(c.image.texts.is_empty());
}
