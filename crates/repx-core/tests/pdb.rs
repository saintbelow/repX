//! PDB, against tests/fixtures/debug.c — the source the DWARF tests read, so
//! the two must agree — and what llvm-pdbutil dumps from the same file
//! (tools/make_pdb_fixtures.sh).

use repx_core::image::Image;

fn file(f: &str) -> Vec<u8> {
    std::fs::read(format!("{}/tests/fixtures/{f}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}
fn pdb() -> repx_core::dwarf::Debug {
    repx_core::pdb::read(
        &file("debug_x64.pdb"),
        &Image::load(&file("debug_x64.dll")).unwrap(),
    )
    .unwrap()
}
fn dwarf() -> repx_core::dwarf::Debug {
    repx_core::dwarf::read(&Image::load(&file("libdebug_x64.so")).unwrap()).unwrap()
}

#[test]
fn a_pdb_matches_its_program_only() {
    let (dll, pdb) = (file("debug_x64.dll"), file("debug_x64.pdb"));
    assert!(repx_core::pdb::matches(&dll, &pdb));
    assert_eq!(
        repx_core::pdb::wanted(&dll).map(|w| w.2).as_deref(),
        Some("debug_x64.pdb")
    );
    // A program built without it, or the PDB with another GUID, don't match.
    assert!(!repx_core::pdb::matches(
        &file("formats/pe_full_x64.dll"),
        &pdb
    ));
    let mut other = dll.clone();
    let at = other.windows(4).position(|w| w == b"RSDS").unwrap();
    other[at + 4] ^= 0xff;
    assert!(!repx_core::pdb::matches(&other, &pdb));
    assert!(repx_core::pdb::read(b"not a pdb at all", &Image::load(&dll).unwrap()).is_err());
}

#[test]
fn functions_agree_with_the_dwarf_of_the_same_source() {
    let (p, d) = (pdb(), dwarf());
    let pp: Vec<String> = p.functions.iter().map(|f| p.prototype(f)).collect();
    let dp: Vec<String> = d.functions.iter().map(|f| d.prototype(f)).collect();
    assert_eq!(pp, dp);
    // Where and how long, as llvm-pdbutil's S_GPROC32 records say
    // (0001:0000 64 bytes, 0001:0064, 0001:0101, 0001:0132).
    let at: Vec<(u64, u64)> = p
        .functions
        .iter()
        .map(|f| (f.addr - 0x1_8000_1000, f.end - f.addr))
        .collect();
    assert_eq!(at, [(0, 64), (64, 37), (101, 31), (132, 30)]);
}

#[test]
fn globals_typedefs_and_types_agree_with_dwarf() {
    let (p, d) = (pdb(), dwarf());
    let pg: Vec<String> = p.globals.iter().map(|g| p.c_type(g.ty, &g.name)).collect();
    let dg: Vec<String> = d.globals.iter().map(|g| d.c_type(g.ty, &g.name)).collect();
    assert_eq!(pg, dg);
    let c = p.declarations();
    for want in [
        "enum mode { MODE_OFF = 0, MODE_READ = 2, MODE_WRITE = 4, MODE_ALL = 6 };",
        "    unsigned int mode : 3;",
        "union value {",
        "typedef unsigned char u8;",
        "typedef int (*handler_fn)(int, void *);",
        "    long history[3];",
    ] {
        assert!(c.contains(want), "no {want:?} in\n{c}");
    }
    // repX's C reader takes it, and lays struct packet out as MSVC does:
    // 56 bytes, where long is 4 (the PDB's LF_STRUCTURE says the same).
    let im = Image::load(&file("debug_x64.dll")).unwrap();
    let mut t =
        repx_core::types::Types::new(repx_core::types::Target::of(im.arch(), im.program.format));
    assert!(t.declare(&c).problems.is_empty());
    let ty = t.parse_type("struct packet").unwrap();
    let recorded = p.types.iter().find_map(|x| match x {
        repx_core::dwarf::Ty::Record { name, size, .. } if name == "packet" => Some(*size),
        _ => None,
    });
    assert_eq!(recorded, Some(56));
    assert_eq!(t.size_of(&ty), Some(56));
}

#[test]
fn damaged_pdbs_never_panic() {
    let (dll, good) = (file("debug_x64.dll"), file("debug_x64.pdb"));
    let im = Image::load(&dll).unwrap();
    let mut seed = 0x9e37_79b9u64;
    for k in 0..400 {
        let mut m = good.clone();
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let at = (seed as usize) % m.len();
        m[at] = (seed >> 24) as u8;
        if k % 4 == 0 {
            m.truncate((seed as usize >> 4) % good.len());
        }
        if let Ok(d) = repx_core::pdb::read(&m, &im) {
            let _ = d.declarations();
            for f in &d.functions {
                let _ = d.prototype(f);
            }
        }
    }
}
