//! Mach-O structure, against programs Apple's clang, ld and codesign build
//! (tools/make_fixtures_formats.sh), compared where it can be with what
//! Apple's dyld_info says about the same files.

mod common;

use common::{hostile_with, node_with};
use repx_core::image::Image;
use repx_core::structure::{self, Node};

const OBJC: &[u8] = include_bytes!("fixtures/formats/macho_objc_arm64");
const OBJC_FIXUPS: &str = include_str!("fixtures/formats/macho_objc_arm64.fixups.txt");
const DYLD: &[u8] = include_bytes!("fixtures/formats/macho_dyld_x86_64");
const DYLD_FIXUPS: &str = include_str!("fixtures/formats/macho_dyld_x86_64.fixups.txt");
const SWIFT: &[u8] = include_bytes!("fixtures/formats/macho_swift_arm64");
const CACHE: &[u8] = include_bytes!("fixtures/formats/dyld_cache_x86_64");
const ONE: &[u8] = include_bytes!("fixtures/formats/cache_libRXOne.dylib");

fn tree(b: &[u8]) -> Node {
    structure::of(b)
}

/// dyld_info's "-fixups" lines: (address, kind, target), lower-cased.
fn reference(text: &str) -> Vec<(String, String, String)> {
    text.lines()
        .map(str::split_whitespace)
        .filter_map(|mut w| {
            let (_, _, a, k, t) = (w.next()?, w.next()?, w.next()?, w.next()?, w.next()?);
            a.starts_with("0x")
                .then(|| (a.to_lowercase(), k.to_string(), t.to_lowercase()))
        })
        .collect()
}

#[test]
fn macho_chained_fixups() {
    let t = tree(OBJC);
    let c = t.get("Chained fixups").unwrap();
    assert_eq!(c.value, "17 imports, 147 fixups");
    assert_eq!(c.value_of("imports_format"), "1 (DYLD_CHAINED_IMPORT)");
    assert_eq!(
        c.value_of("Imports/[0]"),
        "CoreFoundation/___CFConstantStringClassReference"
    );
    assert!(c
        .value_of("Starts/__DATA_CONST")
        .starts_with("pointer format 6 (64_OFFSET)"));
    // Every fixup, as dyld_info reports it.
    let mine: Vec<(String, String, String)> = c
        .get("Fixups")
        .unwrap()
        .children
        .iter()
        .map(|f| {
            let what = f.value.split(": ").nth(1).unwrap_or("");
            let (k, t) = what.split_once(' ').unwrap();
            (f.name.clone(), k.to_string(), t.to_lowercase())
        })
        .collect();
    assert_eq!(mine, reference(OBJC_FIXUPS));
}

/// Two-level names say which library an import comes from: the same one
/// dyld_info binds each slot to.
#[test]
fn macho_imports_know_their_library() {
    let mut checked = 0;
    for (b, said) in [(OBJC, OBJC_FIXUPS), (DYLD, DYLD_FIXUPS)] {
        let im = Image::load(b).unwrap();
        let mine = im.import_libraries();
        // Stubs come from where the slots they jump through do.
        assert_eq!(mine.len(), im.imports.len());
        for (at, kind, target) in reference(said) {
            let at = u64::from_str_radix(at.trim_start_matches("0x"), 16).unwrap();
            let (Some(l), true) = (mine.get(&at), kind.ends_with("bind")) else {
                continue;
            };
            let leaf = l.rsplit('/').next().unwrap().to_lowercase();
            let leaf = leaf.split('.').next().unwrap();
            assert_eq!(Some(leaf), target.split('/').next(), "{at:#x} {target}");
            checked += 1;
        }
    }
    assert!(checked >= 15, "only {checked} imports compared");
}

/// The mapped image holds what dyld writes: the address each rebase gives, and
/// an import wherever it binds a symbol of another image.
#[test]
fn macho_pointers_read_as_in_memory() {
    let mut checked = (0, 0);
    for (b, said) in [(OBJC, OBJC_FIXUPS), (DYLD, DYLD_FIXUPS)] {
        let im = Image::load(b).unwrap();
        for (at, kind, target) in reference(said) {
            let at = u64::from_str_radix(at.trim_start_matches("0x"), 16).unwrap();
            if kind == "rebase" {
                let to = u64::from_str_radix(target.trim_start_matches("0x"), 16).unwrap();
                assert_eq!(im.ptr(at), Some(to), "{at:#x}");
                checked.0 += 1;
            } else if let Some(n) = im.imports.get(&at) {
                let symbol = target.split('/').nth(1).unwrap();
                let symbol = symbol.strip_prefix('_').unwrap_or(symbol);
                assert_eq!(n.to_lowercase(), symbol, "{at:#x}");
                checked.1 += 1;
            }
        }
    }
    assert_eq!(checked, (128, 30));
}

#[test]
fn macho_dyld_info_opcodes() {
    let t = tree(DYLD);
    let d = t.get("Dyld info").unwrap();
    assert_eq!(d.value_of("Rebase"), "7 pointers");
    assert_eq!(
        d.value_of("Bind/0x100001050"),
        "__DATA,__got: libSystem/dyld_stub_binder"
    );
    assert_eq!(
        d.value_of("Lazy bind/0x100001010"),
        "__DATA,__la_symbol_ptr: libSystem/_printf"
    );
    // Weak binding, as llvm-objdump --weak-bind lists it.
    let w = d.get("Weak bind").unwrap();
    assert_eq!(
        w.value_of("0x100001020"),
        "__DATA,__data: __Z13shared_inlinei"
    );
    assert!(node_with(w, "strong", "__Znwm").is_some());
    // Rebases and binds match dyld_info.
    for (addr, kind, target) in reference(DYLD_FIXUPS) {
        let table = match kind.as_str() {
            "rebase" => "Rebase",
            "lazy-bind" => "Lazy bind",
            _ if addr == "0x100001020" => continue, // dyld_info names the weak bind oddly
            _ => "Bind",
        };
        let v = d.get(table).unwrap().value_of(&addr).to_lowercase();
        assert!(
            v.contains(&target.replace("0x", "")),
            "{addr} {kind} {target}: {v}"
        );
    }
}

#[test]
fn macho_export_trie() {
    let t = tree(OBJC);
    let e = t.get("Exports").unwrap();
    assert_eq!(e.value, "9 symbols");
    assert_eq!(e.value_of("_rx_exported_function"), "0x100000ba4");
    assert_eq!(e.value_of("_OBJC_CLASS_$_RXDog"), "0x100008480");
    let d = tree(DYLD);
    assert_eq!(
        d.value_of("Exports/__Z13shared_inlinei"),
        "0x1000005d0 [weak definition]"
    );
}

#[test]
fn macho_function_starts() {
    let t = tree(OBJC);
    let f = t.get("Function starts").unwrap();
    // As dyld_info -function_starts lists them.
    assert_eq!(f.value, "12 functions");
    assert_eq!(f.value_of("0x100000a68"), "+[RXAnimal animalNamed:]");
    assert_eq!(f.value_of("0x100000c80"), "_rx_switch");
}

#[test]
fn macho_data_in_code() {
    assert_eq!(
        tree(OBJC).value_of("Data in code/0xc90"),
        "8 bytes, JUMP_TABLE32"
    );
    assert_eq!(
        tree(DYLD).value_of("Data in code/0x698"),
        "8 bytes, JUMP_TABLE32"
    );
}

#[test]
fn macho_entitlements() {
    let t = tree(OBJC);
    let s = t.get("Code signature").unwrap();
    let xml = s.get("Blob 5").unwrap();
    assert_eq!(
        xml.value_of("Keys"),
        "com.apple.security.get-task-allow, com.example.repx.fixture"
    );
    assert!(xml.text.as_ref().unwrap().contains("<string>repX</string>"));
    assert_eq!(
        s.value_of("Blob 7/Keys"),
        "com.apple.security.get-task-allow, com.example.repx.fixture"
    );
}

#[test]
fn macho_code_directory_hashes() {
    let t = tree(OBJC);
    let cd = t.get("Code signature/Blob 0").unwrap();
    assert_eq!(cd.value_of("Flags"), "0x2 (ADHOC)");
    assert_eq!(cd.value_of("Hash"), "SHA-256, 32 bytes");
    // As codesign -dvvv says.
    assert_eq!(
        cd.value_of("CDHash"),
        "7465457cbbaff315e13f21774a2ca82f4424a246"
    );
    assert_eq!(cd.value_of("Page hashes"), "all 4 match the file");
    assert_eq!(cd.value_of("Slot -5"), "entitlements hash matches");
    // A changed byte of code shows.
    let mut b = OBJC.to_vec();
    b[0x0bb4] ^= 1;
    let t = tree(&b);
    let ph = t.get("Code signature/Blob 0/Page hashes").unwrap();
    assert!(
        ph.warn && ph.value.starts_with("1 of 4 differ"),
        "{}",
        ph.value
    );
}

#[test]
fn macho_objc_classes_and_methods() {
    let t = tree(OBJC);
    let o = t.get("Objective-C").unwrap();
    assert_eq!(o.value, "2 classes, 2 protocols");
    let a = o.get("Classes/RXAnimal").unwrap();
    assert_eq!(a.value, "superclass NSObject");
    assert_eq!(
        a.value_of("Instance methods/-greet:"),
        "0x100000ab0, @24@0:8@16"
    );
    // The category's method, merged into its class by the linker.
    assert!(a.get("Instance methods/-rollOver").is_some());
    assert_eq!(
        a.value_of("Class methods/+animalNamed:"),
        "0x100000a68, @24@0:8@16"
    );
    assert_eq!(
        a.value_of("Instance variables/_name"),
        "@\"NSString\" at offset 16"
    );
    assert_eq!(a.value_of("Properties/legs"), "Ti,N,V_legs");
    let d = o.get("Classes/RXDog").unwrap();
    assert_eq!(d.value, "superclass RXAnimal");
    assert_eq!(d.value_of("Instance methods/-bark"), "0x100000b5c, v16@0:8");
}

#[test]
fn macho_objc_selectors_and_protocols() {
    let t = tree(OBJC);
    let o = t.get("Objective-C").unwrap();
    let g = o.get("Protocols/RXGreeter").unwrap();
    assert_eq!(g.value, "adopts NSObject");
    assert_eq!(
        g.value_of("Required instance methods/-greet:"),
        "@24@0:8@16"
    );
    assert_eq!(g.value_of("Optional instance methods/-wave"), "v16@0:8");
    assert_eq!(o.value_of("Classes/RXAnimal/Protocols"), "RXGreeter");
    let sels = o.get("Selectors").unwrap();
    for s in [
        "animalNamed:",
        "bark",
        "greet:",
        "rollOver",
        "wave",
        "respondsToSelector:",
    ] {
        assert!(sels.get(s).is_some(), "{s}");
    }
}

#[test]
fn macho_swift_types() {
    let t = tree(SWIFT);
    let s = t.get("Swift").unwrap();
    assert_eq!(s.value, "3 types");
    assert_eq!(s.value_of("Types/RXShapes.Square"), "struct");
    assert_eq!(s.value_of("Types/RXShapes.Circle"), "class");
    assert_eq!(s.value_of("Types/RXShapes.Kind"), "enum");
    assert!(s.get("Types/RXShapes.Circle/Fields/radius").is_some());
    let cases: Vec<&str> = s
        .get("Types/RXShapes.Kind/Cases")
        .unwrap()
        .children
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(cases, ["other", "square", "circle"]);
    assert_eq!(s.value_of("Protocols/RXShapes.Shape"), "protocol");
}

#[test]
fn macho_load_commands() {
    let t = tree(OBJC);
    let l = t.get("Load commands").unwrap();
    assert_eq!(
        l.value_of("LC_UUID"),
        "09227493-4517-351E-9DA5-AB92714FD555"
    );
    assert_eq!(l.value_of("LC_BUILD_VERSION"), "macOS 13.0.0, SDK 27.3.0");
    assert_eq!(l.value_of("LC_MAIN"), "entry at file offset 0xbb4");
    assert_eq!(
        t.value_of("Header/flags"),
        "0x200085 (NOUNDEFS | DYLDLINK | TWOLEVEL | PIE)"
    );
}

#[test]
fn dyld_shared_cache_images() {
    let t = tree(CACHE);
    let c = t;
    assert_eq!(c.value, "dyld_v1  x86_64");
    assert_eq!(c.value_of("Mappings"), "3");
    assert_eq!(
        c.value_of("Mappings/0x7ff800000000"),
        "8192 bytes, r-x (max r-x)"
    );
    let images: Vec<&str> = c
        .get("Images")
        .unwrap()
        .children
        .iter()
        .map(|i| i.name.as_str())
        .collect();
    assert_eq!(
        images,
        ["/usr/lib/libRXOne.dylib", "/usr/lib/libRXTwo.dylib"]
    );
    let m = repx_core::container::members(CACHE).unwrap();
    assert_eq!(
        m.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(),
        images
    );
}

#[test]
fn dyld_shared_cache_extracts_an_image() {
    let m = repx_core::container::members(CACHE).unwrap();
    let one = repx_core::container::extract(CACHE, &m[0]).unwrap();
    let t = tree(&one);
    assert_eq!(t.value, "64-bit x86-64 dynamic library");
    assert!(!t.value_of("Header/flags").contains("DYLIB_IN_CACHE"));
    // Its own code, data and symbols, at the cache's addresses.
    let orig = tree(ONE);
    let names = |n: &Node| -> Vec<String> {
        n.get("Exports")
            .unwrap()
            .children
            .iter()
            .map(|c| c.name.clone())
            .collect()
    };
    assert_eq!(names(&t), names(&orig));
    assert_eq!(t.value_of("Exports/_rx_one"), "0x7ff8000003e0");
    let syms = t.get("Symbol table").unwrap();
    assert!(syms.value_of("_rx_one").starts_with("0x7ff8000003e0"));
    // The code bytes are the library's own.
    let p = repx_core::parse::parse(&one).unwrap();
    let s = p
        .sections
        .iter()
        .find(|s| s.name.ends_with("__text"))
        .unwrap();
    let q = repx_core::parse::parse(ONE).unwrap();
    let o = q
        .sections
        .iter()
        .find(|s| s.name.ends_with("__text"))
        .unwrap();
    assert_eq!(
        &one[s.offset as usize..(s.offset + s.size) as usize],
        &ONE[o.offset as usize..(o.offset + o.size) as usize]
    );
}

#[test]
fn macho_hostile_input_never_panics() {
    for b in [OBJC, DYLD, ONE] {
        hostile_with(b, 1500, |m| {
            let _ = structure::of(m).to_json().to_string();
        });
    }
}

#[test]
fn macho_swift_and_cache_hostile_input_never_panics() {
    for b in [SWIFT, CACHE] {
        hostile_with(b, 1500, |m| {
            let _ = structure::of(m).to_json().to_string();
            if let Ok(list) = repx_core::container::members(m) {
                for x in list.iter().take(4) {
                    let _ = repx_core::container::extract(m, x);
                }
            }
        });
    }
}
