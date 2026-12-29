//! PE structure, against DLLs built by tools/make_fixtures_formats.sh with
//! clang-cl, lld-link and llvm-rc (sources in fixtures/formats/src).

mod common;

use common::{hostile, node_with, read_png};
use repx_core::image::Image;
use repx_core::structure::{self, Node};

const X64: &[u8] = include_bytes!("fixtures/formats/pe_full_x64.dll");
const X86: &[u8] = include_bytes!("fixtures/formats/pe_full_x86.dll");

fn tree(b: &[u8]) -> Node {
    structure::of(b)
}

fn names(n: &Node) -> Vec<&str> {
    n.children.iter().map(|c| c.name.as_str()).collect()
}

#[test]
fn pe_imports_by_name_and_ordinal() {
    for b in [X64, X86] {
        let t = tree(b);
        let k32 = t.get("Imports/KERNEL32.dll").expect("KERNEL32 imported");
        assert_eq!(k32.value, "2 functions");
        assert!(k32.get("Sleep").is_some() && k32.get("GetTickCount").is_some());
        assert!(k32.value_of("Sleep").starts_with("hint "));
        let ord = t
            .get("Imports/ORDLIB.dll/#7")
            .expect("ORDLIB imported by ordinal");
        assert!(ord.value.starts_with("by ordinal 7 of ORDLIB.dll"));
    }
    // The program view names the ordinal slot too.
    let p = repx_core::parse::parse(X64).unwrap();
    assert!(p.slots.iter().any(|(_, n)| n == "ORDLIB.dll#7"));
}

#[test]
fn pe_imports_know_their_library() {
    for b in [X64, X86] {
        let im = Image::load(b).unwrap();
        let of = im.import_libraries();
        let mut v: Vec<(&str, &str)> = im
            .imports
            .iter()
            .map(|(a, n)| (n.as_str(), of.get(a).copied().unwrap_or("none")))
            .collect();
        v.sort_unstable();
        // USER32 is loaded late, and ORDLIB's export has only a number.
        assert_eq!(
            v,
            [
                ("GetTickCount", "KERNEL32.dll"),
                ("MessageBeep", "USER32.dll"),
                ("ORDLIB.dll#7", "ORDLIB.dll"),
                ("Sleep", "KERNEL32.dll"),
            ]
        );
    }
}

#[test]
fn pe_delay_load_imports() {
    let t = tree(X64);
    let u = t
        .get("Delay-load imports/USER32.dll")
        .expect("USER32 delay-loaded");
    assert_eq!(u.value_of("Attributes"), "1 (RVAs)");
    assert!(u.value_of("MessageBeep").ends_with("slot 0x180003028"));
    // Delay-load slots name their functions for analysis too.
    let p = repx_core::parse::parse(X64).unwrap();
    assert!(p
        .slots
        .iter()
        .any(|&(a, ref n)| a == 0x1_8000_3028 && n == "MessageBeep"));
}

#[test]
fn pe_bound_imports() {
    let t = tree(X64);
    let b = t.get("Bound imports").unwrap();
    assert_eq!(b.value, "2 libraries");
    let k = b.get("KERNEL32.dll").unwrap();
    assert!(k.value.contains("0x5f3e2b1c"));
    assert!(k
        .get("forwards to NTDLL.DLL")
        .unwrap()
        .value
        .contains("0x5f3e2b1d"));
    assert!(b.get("ORDLIB.dll").unwrap().value.contains("0x12345678"));
}

#[test]
fn pe_exports_with_forwarders() {
    let t = tree(X64);
    let e = t.get("Exports").unwrap();
    assert_eq!(e.value_of("OrdinalBase"), "5");
    assert_eq!(e.value_of("mul_numbers"), "ordinal 5, 0x1040 (.text)");
    assert!(e.value_of("#9").starts_with("ordinal 9 only"));
    assert_eq!(
        e.value_of("fwd_sleep"),
        "ordinal 12, forwarded to KERNEL32.Sleep"
    );
    assert_eq!(
        e.value_of("fwd_beep"),
        "ordinal 11, forwarded to USER32.MessageBeep"
    );
    assert!(e.value_of("shared_value").ends_with("(.data)"));
}

#[test]
fn pe_base_relocations() {
    let t = tree(X64);
    let r = t.get("Base relocations").unwrap();
    assert_eq!(r.value, "16 entries in 3 pages");
    let page = r.get("Page 0x2000").unwrap();
    assert_eq!(page.value, "DIR64 ×10");
    // Each entry shows the pointer it fixes.
    assert_eq!(page.value_of("0x2000"), "DIR64, holds 0x180001030");
    let r32 = tree(X86);
    assert!(r32
        .get("Base relocations")
        .unwrap()
        .children
        .iter()
        .any(|p| p.value.contains("HIGHLOW")));
}

/// Each word a base relocation adjusts holds an address, and so does each slot
/// of an import: the image knows them all, as `llvm-readobj` lists them.
#[test]
fn pe_words_the_loader_writes_are_pointers() {
    use repx_core::image::Image;
    for b in [X64, X86] {
        let im = Image::load(b).unwrap();
        let fixed = &im.program.pointers;
        assert!(fixed.len() > 10, "{} base relocations", fixed.len());
        let data = |a: &&u64| im.region(**a).is_some_and(|r| !r.code);
        for a in fixed.iter().filter(data) {
            assert!(im.pointers.binary_search(a).is_ok(), "0x{a:x}");
            let to = im.ptr(*a).unwrap();
            assert!(im.region(to).is_some(), "0x{a:x} holds 0x{to:x}");
        }
        for a in im.imports.keys().filter(data) {
            assert!(im.pointers.binary_search(a).is_ok(), "import at 0x{a:x}");
        }
        assert_eq!(im.pointer_in(0, u64::MAX), im.pointers.first().copied());
    }
}

#[test]
fn pe_tls_directory_and_callbacks() {
    for (b, cb) in [(X64, "0x180001020"), (X86, "0x10001020")] {
        let t = tree(b);
        let tls = t.get("TLS directory").unwrap();
        assert_eq!(tls.value, "1 callbacks");
        assert!(
            tls.value_of("Callbacks/Callback 0").starts_with(cb),
            "{}",
            tls.to_text()
        );
    }
}

#[test]
fn pe_load_config_and_cfg_tables() {
    let t = tree(X64);
    let lc = t.get("Load configuration").unwrap();
    assert_eq!(lc.value_of("Size"), "192");
    assert_eq!(lc.value_of("SecurityCookie"), "0x180003000");
    assert!(lc
        .value_of("GuardFlags")
        .contains("CF_INSTRUMENTED | CF_FUNCTION_TABLE_PRESENT"));
    let cfg = lc.get("CFG function table").unwrap();
    assert_eq!(cfg.value, "5 entries");
    assert!(
        cfg.get("0x1040").is_some(),
        "mul_numbers is a valid call target"
    );
    // The 32-bit layout puts ProcessHeapFlags before ProcessAffinityMask.
    let lc32 = tree(X86);
    let lc32 = lc32.get("Load configuration").unwrap();
    assert_eq!(lc32.value_of("Size"), "120");
    assert_eq!(lc32.get("ProcessHeapFlags").unwrap().off, Some(0x634));
    assert_eq!(lc32.get("CFG function table").unwrap().value, "5 entries");
}

#[test]
fn pe_exception_directory_unwind_codes() {
    let t = tree(X64);
    let ex = t.get("Exception directory").unwrap();
    assert_eq!(ex.value, "4 functions");
    let mul = ex.get("0x1040/Unwind info").unwrap();
    assert_eq!(mul.value, "version 1, prolog 15 bytes, 4 code slots");
    assert_eq!(mul.value_of("+0xf"), "sub rsp, 0x1028");
    assert_eq!(mul.value_of("+0x2"), "push rdi");
    let framed = ex.get("0x1080/Unwind info").unwrap();
    assert_eq!(framed.value_of("Frame register"), "rbp at rsp+0x0");
    assert_eq!(
        framed.value_of("+0x6"),
        "lea rbp, [rsp+0x0] (frame pointer)"
    );
}

#[test]
fn pe_debug_directory_codeview_pdb() {
    let t = tree(X64);
    let d = t.get("Debug directory").unwrap();
    let cv = d.get("CODEVIEW/CodeView").unwrap();
    assert_eq!(cv.value_of("PDB"), "pe_full.pdb");
    assert_eq!(cv.value_of("GUID"), "A9071068-9ABB-3618-4C4C-44205044422E");
    assert_eq!(cv.value_of("Age"), "1");
    assert_eq!(
        cv.value_of("Symbol server key"),
        "A90710689ABB36184C4C44205044422E1"
    );
    assert!(d.get("REPRO").is_some());
}

#[test]
fn pe_authenticode_signers_and_digest() {
    let t = tree(X64);
    let c = t.get("Certificates/WIN_CERTIFICATE").unwrap();
    assert!(c.value.contains("Authenticode"));
    assert!(c.value_of("Image digest").ends_with("(matches the file)"));
    let sd = c.get("PKCS #7 SignedData").unwrap();
    assert_eq!(sd.value_of("Content type"), "Authenticode indirect data");
    let signer = sd.get("Signers/Signer").unwrap();
    assert_eq!(
        signer.value,
        "C=US, O=repX fixtures, CN=repX Fixture Code Signing"
    );
    assert_eq!(
        signer.value_of("Issuer"),
        "CN=repX Fixture Root CA, O=repX fixtures"
    );
    assert_eq!(signer.value_of("Serial number"), "1234abcd");
    assert_eq!(signer.value_of("Digest algorithm"), "SHA-256");
    let certs = sd.get("Certificates").unwrap();
    assert_eq!(certs.value, "2");
    let leaf = node_with(certs, "Certificate", "Code Signing").unwrap();
    assert_eq!(leaf.value_of("Public key"), "RSA 2048 bits");
    assert_eq!(
        leaf.value_of("Extensions/extended key usage"),
        "code signing"
    );
    let root = node_with(certs, "Certificate", "Root CA").unwrap();
    assert_eq!(root.value_of("Public key"), "EC P-256");
    assert_eq!(
        root.value_of("Extensions/basic constraints"),
        "CA: true (critical)"
    );
}

#[test]
fn pe_authenticode_digest_detects_tampering() {
    let mut b = X64.to_vec();
    b[0x400] ^= 1; // a byte of .text
    let t = tree(&b);
    let d = t.get("Certificates/WIN_CERTIFICATE/Image digest").unwrap();
    assert!(
        d.warn && d.value.contains("changed after signing"),
        "{}",
        d.value
    );
}

#[test]
fn pe_rich_header_entries_and_checksum() {
    let t = tree(X64);
    let r = t.get("Rich header").unwrap();
    assert_eq!(r.value, "key 0x45fd3298");
    assert_eq!(r.value_of("Checksum"), "0x45fd3298 (matches the key)");
    assert_eq!(
        r.value_of("0x0104"),
        "C compiler 19.x (Utc1900_C), build 30148, used 20 times"
    );
    let mut edited = X64.to_vec();
    edited[0x98 + 4] ^= 1; // a count
    let t = tree(&edited);
    assert!(t.get("Rich header/Checksum").unwrap().warn);
}

#[test]
fn pe_resource_tree() {
    let t = tree(X64);
    let r = t.get("Resources").unwrap();
    assert_eq!(r.value, "15 resources");
    assert_eq!(
        names(r),
        [
            "BITMAP",
            "ICON",
            "MENU",
            "DIALOG",
            "STRING",
            "RCDATA",
            "GROUP_ICON",
            "VERSION",
            "MANIFEST"
        ]
    );
    let data = r.get("RCDATA/300/1033/Data").unwrap();
    assert_eq!(data.value, "19 bytes at RVA 0x8300");
    assert_eq!(data.off, Some(0x2700));
    assert_eq!(
        r.get("RCDATA/300/1033/Contents").unwrap().text.as_deref(),
        Some("raw resource bytes")
    );
    // Two languages of one string block.
    assert_eq!(names(r.get("STRING/1").unwrap()), ["1031", "1033"]);
}

#[test]
fn pe_resource_version_info() {
    let t = tree(X64);
    let v = t
        .get("Resources/VERSION/1/1033/Version information")
        .unwrap();
    assert_eq!(v.value, "1.2.3.4");
    assert_eq!(
        v.value_of("Fixed file information/ProductVersion"),
        "1.2.0.0"
    );
    assert_eq!(v.value_of("Fixed file information/FileType"), "2 (DLL)");
    let s = v.get("Strings 040904b0").unwrap();
    assert_eq!(s.value_of("CompanyName"), "repX fixtures");
    assert_eq!(s.value_of("OriginalFilename"), "pe_full.dll");
    assert_eq!(
        v.value_of("Translation"),
        "English (US) (0x0409), code page 1200"
    );
}

#[test]
fn pe_resource_manifest() {
    let t = tree(X64);
    let m = t.get("Resources/MANIFEST/2/1033/Manifest").unwrap();
    assert_eq!(m.value_of("Requested execution level"), "asInvoker");
    assert!(m.text.as_ref().unwrap().contains("repX.fixture.pe_full"));
}

#[test]
fn pe_resource_icons_as_png() {
    let t = tree(X64);
    let icon = |id: &str| {
        let n = t.get(&format!("Resources/ICON/{id}/1033/Icon")).unwrap();
        (n.value.clone(), read_png(n.png.as_ref().unwrap()))
    };
    // 32 bits with alpha: the top-left corner is see-through.
    let (v, (w, h, px)) = icon("1");
    assert_eq!((v.as_str(), w, h), ("16×16, 32 bits a pixel", 16, 16));
    assert_eq!(px[3], 0);
    // Stored blue, green, red: (x*16, y*16, 200).
    assert_eq!(&px[(15 * 16 + 15) * 4..][..4], [200, 240, 240, 255]);
    // 4 bits, a palette and an AND mask: the border is see-through.
    let (_, (w, _, px)) = icon("2");
    assert_eq!(w, 32);
    assert_eq!(px[3], 0);
    let inside = &px[(5 * 32 + 5) * 4..][..4];
    assert_eq!(inside[3], 255);
    // A PNG icon passes through as it is.
    let (v, (w, _, px)) = icon("3");
    assert_eq!((v.as_str(), w), ("48×48, PNG", 48));
    assert_eq!(&px[(24 * 48 + 24) * 4..][..4], [255, 120, 0, 255]);
    let g = t.get("Resources/GROUP_ICON/1/1033/Icon group").unwrap();
    assert_eq!(g.value, "3 images");
    assert_eq!(g.value_of("ICON 2"), "32×32, 4 bits, 744 bytes");
}

#[test]
fn pe_resource_bitmaps_as_png() {
    let t = tree(X64);
    let b = t.get("Resources/BITMAP/7/1033/Bitmap").unwrap();
    assert_eq!(b.value, "8×8, 24 bits a pixel");
    let (w, h, px) = read_png(b.png.as_ref().unwrap());
    assert_eq!((w, h), (8, 8));
    // Top-left red, top-right green, bottom-left blue: the rows flipped.
    assert_eq!(&px[..4], [255, 0, 0, 255]);
    assert_eq!(&px[7 * 4..8 * 4], [0, 255, 0, 255]);
    assert_eq!(&px[7 * 32..7 * 32 + 4], [0, 0, 255, 255]);
}

#[test]
fn pe_resource_string_tables() {
    let t = tree(X64);
    let en = t.get("Resources/STRING/1/1033/String table").unwrap();
    assert_eq!(en.value_of("1"), "First string");
    assert_eq!(en.value_of("2"), "Second string");
    let de = t.get("Resources/STRING/1/1031/String table").unwrap();
    assert_eq!(de.value_of("1"), "Erste Zeichenkette");
    let second = t.get("Resources/STRING/2/1033/String table").unwrap();
    assert_eq!(second.value, "IDs 16 to 31");
    assert_eq!(second.value_of("17"), "Seventeen");
}

#[test]
fn pe_resource_dialogs() {
    let t = tree(X64);
    let ex = t
        .get("Resources/DIALOG/100/1033/Dialog (extended)")
        .unwrap();
    assert_eq!(ex.value, "\"About repX\", 3 controls");
    assert_eq!(ex.value_of("Font"), "8 pt MS Shell Dlg");
    assert_eq!(ex.value_of("Button"), "\"OK\", id 1");
    assert_eq!(ex.value_of("Static"), "\"repX fixture dialog\", id -1");
    assert_eq!(ex.value_of("Edit"), "\"\", id 101");
    let plain = t.get("Resources/DIALOG/101/1033/Dialog").unwrap();
    assert_eq!(plain.value, "\"Plain\", 2 controls");
    assert!(node_with(plain, "Button", "Check me").is_some());
}

#[test]
fn pe_resource_menus() {
    let t = tree(X64);
    let m = t.get("Resources/MENU/200/1033/Menu").unwrap();
    assert_eq!(m.value, "5 items");
    assert_eq!(m.value_of("&File/E&xit"), "id 1002");
    assert_eq!(m.value_of("&Help"), "id 1003");
    let ex = t.get("Resources/MENU/201/1033/Menu (extended)").unwrap();
    assert_eq!(ex.value_of("&Edit"), "id 300");
    assert_eq!(ex.value_of("&Edit/&Paste"), "id 2002");
}

#[test]
fn pe_overlay_data() {
    let t = tree(X64);
    let o = t.get("Overlay").unwrap();
    // The overlay ends where the certificates start; they aren't overlay.
    assert_eq!((o.off, o.size), (Some(0x2a00), Some(0x70)));
    assert!(o
        .value_of("Starts")
        .starts_with("72 65 70 58 20 6f 76 65 72 6c 61 79"));
    let unsigned = tree(X86);
    assert_eq!(
        unsigned.get("Overlay").unwrap().value,
        "107 bytes after the last section"
    );
}

#[test]
fn pe_checksum_verification() {
    for b in [X64, X86] {
        let t = tree(b);
        assert!(t.value_of("Checksum").ends_with("(matches the file)"));
    }
    let mut b = X86.to_vec();
    b[0x600] ^= 0x10;
    let c = tree(&b);
    let c = c.get("Checksum").unwrap();
    assert!(c.warn && c.value.contains("changed after linking"));
    assert_eq!(repx_core::structure::pe::checksum(X64, 0x120), 0xb3dc);
}

#[test]
fn pe32_headers_and_directories() {
    let t = tree(X86);
    assert_eq!(t.value, "PE32 i386 DLL");
    assert_eq!(t.value_of("Optional header/ImageBase"), "0x10000000");
    assert!(t.get("Optional header/BaseOfData").is_some());
    assert_eq!(t.value_of("File header/Machine"), "0x014c (i386)");
}

#[test]
fn pe_hostile_input_never_panics() {
    for b in [X64, X86] {
        hostile(b, |m| {
            let t = structure::of(m);
            let _ = t.to_json().to_string();
            let _ = repx_core::parse::parse(m);
        });
    }
}
