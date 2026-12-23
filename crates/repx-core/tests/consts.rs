//! Known constants in code: libsig's CRC-32 and FNV-1a, linked into
//! sigprog_x64.so, use their polynomial, basis and prime.

use repx_core::analysis::Analysis;
use repx_core::image::Image;

fn analysis(f: &str) -> Analysis {
    let b = std::fs::read(format!("{}/tests/fixtures/{f}", env!("CARGO_MANIFEST_DIR"))).unwrap();
    Analysis::run(Image::load(&b).unwrap())
}

#[test]
fn hash_and_checksum_constants_are_found_in_code() {
    let a = analysis("sigprog_x64.so");
    let found: Vec<&str> = repx_core::consts::find(&a).iter().map(|x| x.2).collect();
    for want in ["FNV-1a 32-bit offset basis", "FNV 32-bit prime"] {
        assert!(found.contains(&want), "{want} not in {found:?}");
    }
    // Each is inside the function that uses it.
    let syms = std::fs::read_to_string(format!(
        "{}/tests/fixtures/sigprog_x64.syms",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let at = |n: &str| {
        u64::from_str_radix(
            syms.lines()
                .find(|l| l.ends_with(n))
                .unwrap()
                .split(' ')
                .next()
                .unwrap(),
            16,
        )
        .unwrap()
    };
    let fnv = repx_core::consts::find(&a)
        .into_iter()
        .find(|x| x.1 == 0x0100_0193)
        .unwrap()
        .0;
    assert_eq!(a.function_at(fnv).map(|f| f.addr), Some(at("sig_fnv1a")));
    // clang made sig_crc32's loop a table lookup: the table is in data, and
    // sig_crc32 is what reads it.
    let t = repx_core::consts::tables(&a);
    let crc = t
        .iter()
        .find(|x| x.1 == "CRC-32 table")
        .unwrap_or_else(|| panic!("{t:?}"))
        .0;
    assert!(
        a.xrefs_to(crc)
            .iter()
            .any(|x| a.function_at(x.from).map(|f| f.addr) == Some(at("sig_crc32"))),
        "sig_crc32 reads the table"
    );
}

#[test]
fn constants_built_in_pieces_and_tables_on_both_cpus() {
    // mind.c's hash_name is a 64-bit FNV-1a; its checksum a CRC-32 that
    // clang turns into a table lookup. AArch64 builds the 64-bit constants
    // with mov and three movk; x86-64 has them whole.
    for f in ["mind_x64.o", "mind_a64.o"] {
        let a = analysis(f);
        let found = repx_core::consts::find(&a);
        for want in [0xcbf2_9ce4_8422_2325, 0x0000_0100_0000_01b3] {
            let at = found
                .iter()
                .find(|x| x.1 == want)
                .unwrap_or_else(|| panic!("{f}: {want:x} in {found:x?}"))
                .0;
            assert_eq!(
                a.function_at(at).map(|x| x.name.as_str()),
                Some("hash_name"),
                "{f}"
            );
        }
        let t = repx_core::consts::tables(&a);
        assert!(t.iter().any(|x| x.1 == "CRC-32 table"), "{f}: {t:?}");
    }
}

#[test]
fn ordinary_code_has_none() {
    for f in [
        "hello_x64.o",
        "types_x64.o",
        "libflow_x64.so",
        "libflow_a64.so",
        "libzoo_x86_64.so",
        "libzoo_aarch64.so",
    ] {
        let a = analysis(f);
        assert!(
            repx_core::consts::find(&a).is_empty() && repx_core::consts::tables(&a).is_empty(),
            "{f}: {:x?} {:?}",
            repx_core::consts::find(&a),
            repx_core::consts::tables(&a)
        );
    }
}
