//! Library signatures: made from libsig.a, applied to a stripped program
//! linked with it (tools/make_sig_fixtures.sh); sigprog_x64.syms is where an
//! unstripped copy of the same link has each function.

use repx_core::analysis::Analysis;
use repx_core::image::Image;

fn file(f: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/fixtures/{f}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}
fn library() -> repx_core::sigs::Library {
    let ar = file("libsig.a");
    let members: Vec<(String, Vec<u8>)> = repx_core::container::members(&ar)
        .unwrap()
        .iter()
        .map(|m| {
            (
                m.name.clone(),
                repx_core::container::extract(&ar, m).unwrap(),
            )
        })
        .collect();
    repx_core::sigs::make("libsig", &members)
}
fn truth() -> Vec<(u64, String)> {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/sigprog_x64.syms",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
    .lines()
    .map(|l| {
        let (a, n) = l.split_once(' ').unwrap();
        (u64::from_str_radix(a, 16).unwrap(), n.to_string())
    })
    .collect()
}

#[test]
fn signatures_name_a_statically_linked_library_in_a_stripped_program() {
    let lib = library();
    assert_eq!(lib.arch, "x86-64");
    let names: Vec<&str> = lib.sigs.iter().map(|s| s.name.as_str()).collect();
    for n in ["sig_strlen", "sig_crc32", "sig_sort", "sig_check"] {
        assert!(names.contains(&n), "{names:?}");
    }
    // sig_check calls sig_log, which the linker fills in: a hole.
    let check = lib.sigs.iter().find(|s| s.name == "sig_check").unwrap();
    assert!(check.head.iter().any(Option::is_none), "{check:?}");
    let a = Analysis::run(Image::load(&file("sigprog_x64.so")).unwrap());
    let found = repx_core::sigs::apply(&a, &[lib]);
    let truth = truth();
    // Every library function the program has is named, and named rightly.
    for (addr, name) in &found {
        assert!(
            truth.iter().any(|t| t.0 == *addr && &t.1 == name),
            "0x{addr:x} named {name}, but it's {:?}",
            truth.iter().find(|t| t.0 == *addr)
        );
    }
    let named: Vec<&str> = found.iter().map(|f| f.1.as_str()).collect();
    for (_, n) in truth.iter().filter(|t| t.1.starts_with("sig_")) {
        assert!(named.contains(&n.as_str()), "{n} wasn't found: {named:?}");
    }
}

#[test]
fn signature_files_round_trip_and_refuse_damage() {
    let lib = library();
    let text = repx_core::sigs::to_text(&lib);
    assert!(text.starts_with("repX signatures 1\nlibrary libsig\narch x86-64\n"));
    assert_eq!(repx_core::sigs::from_text(&text).unwrap(), lib);
    assert!(repx_core::sigs::from_text("not signatures").is_err());
    assert!(repx_core::sigs::from_text("repX signatures 1\nf 10 zz 00000000 -\n").is_err());
    assert!(repx_core::sigs::from_text("repX signatures 1\nf ten 55 00000000 -\n").is_err());
}

#[test]
fn signatures_leave_other_code_alone() {
    // The library's own signatures name nothing in unrelated programs.
    let lib = library();
    for f in ["libflow_x64.so", "libzoo_x86_64.so", "libdebug_x64.so"] {
        let a = Analysis::run(Image::load(&file(f)).unwrap());
        assert!(
            repx_core::sigs::apply(&a, std::slice::from_ref(&lib)).is_empty(),
            "{f}"
        );
    }
}
