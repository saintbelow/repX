//! File systems and images from Ghidra's FileFormats, against images the
//! tools that make them made (tools/make_fs_fixtures.sh). Each image holds
//! the files in fixtures/fs/tree; each tool's own listing is kept beside its
//! image, and repX must list the same members with the same sizes and
//! unpack the same bytes.

mod common;

use common::hostile_with;
use repx_core::container::{self, Member};
use repx_core::structure;

macro_rules! fs {
    ($name:literal) => {
        include_bytes!(concat!("fixtures/fs/", $name)).as_slice()
    };
}

/// A file of the tree every image was made from, by its path in the image.
fn tree_file(path: &str) -> &'static [u8] {
    let rel = path.trim_start_matches("tree/");
    match rel.to_ascii_lowercase().as_str() {
        "hello.txt" | "docs/hard.txt" => fs!("tree/hello.txt"),
        "lines.txt" => fs!("tree/lines.txt"),
        "empty" => fs!("tree/empty"),
        "bin/libtest.so" => fs!("tree/bin/libtest.so"),
        "sparse.bin" => fs!("sparse.bin"),
        // The ext images' big directory holds empty files.
        p if p.starts_with("many/") => fs!("tree/empty"),
        "docs/deep/er/still/notes.md" => fs!("tree/docs/deep/er/still/notes.md"),
        "docs/a long file name with spaces.txt" | "docs/a_long_file_name_with_space.txt" => {
            fs!("tree/docs/A long file name with spaces.txt")
        }
        _ => panic!("{path} isn't in the tree"),
    }
}

/// A tool's listing: "SIZE PATH" a line.
fn listing(text: &[u8]) -> Vec<(u64, String)> {
    std::str::from_utf8(text)
        .unwrap()
        .lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let (size, path) = l.split_once(' ').unwrap();
            (size.parse().unwrap(), path.to_string())
        })
        .collect()
}

fn gunzip(b: &[u8]) -> Vec<u8> {
    container::open_path(b.to_vec(), ["data"].into_iter()).unwrap()
}

fn names(m: &[Member]) -> Vec<String> {
    let mut n: Vec<String> = m.iter().map(|m| m.name.clone()).collect();
    n.sort();
    n
}

/// Members, sizes and bytes as the tool's listing has them. A hard link
/// the tool lists as empty (cpio keeps the data with one link) opens to the
/// file it links to.
fn same_as_listing(img: &[u8], list: &[u8], skip: &[&str]) {
    let m = container::members(img).unwrap();
    let want: Vec<(u64, String)> = listing(list)
        .into_iter()
        .filter(|(_, p)| !skip.iter().any(|s| p.starts_with(s)))
        .collect();
    let mut want_names: Vec<String> = want.iter().map(|w| w.1.clone()).collect();
    want_names.sort();
    let got: Vec<String> = names(&m)
        .into_iter()
        .filter(|p| !skip.iter().any(|s| p.starts_with(s)))
        .collect();
    assert_eq!(got, want_names);
    for (size, path) in &want {
        let x = m.iter().find(|x| &x.name == path).unwrap();
        let data = container::extract(img, x).unwrap();
        if *size > 0 || !path.ends_with("hard.txt") {
            assert_eq!(x.size, *size, "{path}");
            assert_eq!(data.len() as u64, *size, "{path}");
        }
        assert_eq!(data, tree_file(path), "{path}");
    }
}

#[test]
fn cpio_new_portable_and_binary_forms() {
    for (img, list, form) in [
        (
            fs!("tree_newc.cpio"),
            fs!("tree_newc.cpio.list"),
            "new ASCII (070701)",
        ),
        (
            fs!("tree_odc.cpio"),
            fs!("tree_odc.cpio.list"),
            "portable ASCII (070707)",
        ),
        (
            fs!("tree_bin.cpio"),
            fs!("tree_bin.cpio.list"),
            "old binary, little-endian",
        ),
    ] {
        same_as_listing(img, list, &[]);
        let s = structure::of(img);
        assert_eq!(s.name, "cpio archive");
        assert_eq!(s.value_of("cpio"), form);
        assert!(!s.any_warn(), "{}", s.to_text());
    }
    // A program inside opens by its path, as `repx members` names it.
    let so = container::open_path(fs!("tree_newc.cpio").to_vec(), ["libtest.so"].into_iter());
    assert_eq!(so.unwrap(), fs!("tree/bin/libtest.so"));
}

#[test]
fn cpio_checksums_are_checked() {
    let img = fs!("tree_crc.cpio");
    same_as_listing(img, fs!("tree_crc.cpio.list"), &[]);
    let s = structure::of(img);
    assert_eq!(s.value_of("cpio"), "new ASCII with checksums (070702)");
    assert!(!s.any_warn());
    let at = img.windows(10).position(|w| w == b"line 00000").unwrap();
    let mut bad = img.to_vec();
    bad[at] ^= 1;
    let s = structure::of(&bad);
    assert!(
        s.value_of("cpio/Checksums").contains("1 don't match"),
        "{}",
        s.to_text()
    );
}

#[test]
fn iso9660_rock_ridge_joliet_and_plain_names() {
    for (img, list, names, volume) in [
        (
            fs!("tree_rr.iso.gz"),
            fs!("tree_rr.iso.list"),
            "Rock Ridge",
            "Primary volume",
        ),
        (
            fs!("tree_joliet.iso.gz"),
            fs!("tree_joliet.iso.list"),
            "Joliet",
            "Joliet volume",
        ),
        (
            fs!("tree_plain.iso.gz"),
            fs!("tree_plain.iso.list"),
            "ISO 9660",
            "Primary volume",
        ),
    ] {
        let img = gunzip(img);
        same_as_listing(&img, list, &["[BOOT]", "boot/"]);
        let s = structure::of(&img);
        assert_eq!(s.name, "ISO 9660 image");
        assert_eq!(s.value_of("ISO 9660/Names"), names, "{}", s.to_text());
        assert!(s
            .value_of(&format!("ISO 9660/{volume}"))
            .starts_with("REPX_"));
        assert!(!s.any_warn(), "{}", s.to_text());
    }
}

#[test]
fn iso9660_el_torito_boot_entries() {
    let img = gunzip(fs!("tree_rr.iso.gz"));
    let want = listing(fs!("tree_rr.iso.list"));
    let m = container::members(&img).unwrap();
    // 7-Zip's names and sizes for the boot image and the catalog.
    for (size, path) in want
        .iter()
        .filter(|w| w.1.starts_with("[BOOT]") || w.1.starts_with("boot/"))
    {
        let x = container::find(&m, path).unwrap();
        assert_eq!(x.size, *size, "{path}");
    }
    let boot = container::find(&m, "[BOOT]/Boot-NoEmul.img").unwrap();
    let data = container::extract(&img, boot).unwrap();
    assert!(data.starts_with(b"repX boot sector\n"));
    let s = structure::of(&img);
    let rec = s.get("ISO 9660/Boot record").unwrap();
    assert_eq!(rec.value, "EL TORITO SPECIFICATION");
    assert_eq!(rec.value_of("Boot catalog/Bootable"), "x86, no emulation");
    assert_eq!(rec.value_of("Boot catalog/Bootable/Sectors"), "4");
}

#[test]
fn android_sparse_image_expands_as_simg2img_does() {
    let simg = gunzip(fs!("ext4.simg.gz"));
    let raw = gunzip(fs!("ext4.simg.raw.gz"));
    let m = container::members(&simg).unwrap();
    assert_eq!(names(&m), ["image.raw"]);
    assert_eq!(m[0].size, raw.len() as u64);
    assert_eq!(container::extract(&simg, &m[0]).unwrap(), raw);
    let s = structure::of(&simg);
    assert_eq!(s.name, "Android sparse image");
    let chunks = s.find("Chunks").unwrap();
    // img2simg writes zeros and other uniform blocks as fill chunks.
    for kind in ["raw", "fill"] {
        assert!(
            chunks.children.iter().any(|c| c.name == kind),
            "{kind}: {}",
            s.to_text()
        );
    }
    assert!(!s.any_warn());
}

/// AOSP's unpack_bootimg names a part as the file it writes; Ghidra names
/// some differently.
fn ghidra_name(part: &str) -> String {
    match part {
        "second" => "second stage".into(),
        "recovery_dtbo" => "recovery dtbo".into(),
        "vendor_ramdisk" => "ramdisk".into(),
        p if p.starts_with("vendor_ramdisk") => {
            format!("ramdisk_{}", p[14..].parse::<u32>().unwrap())
        }
        p => p.into(),
    }
}

fn boot_input(part: &str) -> &'static [u8] {
    match part {
        "kernel" => fs!("boot/kernel.gz"),
        "ramdisk" => fs!("boot/ramdisk.cpio.gz"),
        "second stage" => fs!("boot/second.bin"),
        "dtb" | "recovery dtbo" => fs!("boot/board.dtb"),
        "ramdisk_0" => fs!("boot/vendor_ramdisk.cpio.gz"),
        "ramdisk_1" => fs!("boot/dlkm.bin"),
        "bootconfig" => fs!("boot/bootconfig.txt"),
        p => panic!("no input for {p}"),
    }
}

#[test]
fn android_boot_and_vendor_boot_parts() {
    for (img, parts, vendor) in [
        (fs!("boot/boot_v0.img"), fs!("boot/boot_v0.parts"), false),
        (fs!("boot/boot_v2.img"), fs!("boot/boot_v2.parts"), false),
        (fs!("boot/boot_v4.img"), fs!("boot/boot_v4.parts"), false),
        (
            fs!("boot/vendor_boot_v3.img"),
            fs!("boot/vendor_boot_v3.parts"),
            true,
        ),
        (
            fs!("boot/vendor_boot_v4.img"),
            fs!("boot/vendor_boot_v4.parts"),
            true,
        ),
    ] {
        let m = container::members(img).unwrap();
        let want = listing(parts);
        let mut want_names: Vec<String> = want.iter().map(|w| ghidra_name(&w.1)).collect();
        want_names.sort();
        assert_eq!(names(&m), want_names);
        for (size, part) in &want {
            let name = ghidra_name(part);
            let x = container::find(&m, &name).unwrap();
            assert_eq!(x.size, *size, "{name}");
            let data = container::extract(img, x).unwrap();
            let input = if vendor && name == "ramdisk" {
                fs!("boot/vendor_ramdisk.cpio.gz")
            } else {
                boot_input(&name)
            };
            assert_eq!(data, input, "{name}");
        }
        let s = structure::of(img);
        assert!(!s.any_warn(), "{}", s.to_text());
    }
    // The ramdisk is a gzip'd cpio archive: open a file three levels in.
    let init = container::open_path(
        fs!("boot/boot_v2.img").to_vec(),
        ["ramdisk", "data", "init"].into_iter(),
    );
    assert_eq!(init.unwrap(), b"#!/bin/sh\necho repX\n");
    let s = structure::of(fs!("boot/vendor_boot_v4.img"));
    assert_eq!(
        s.value_of("Android vendor boot image/Header/Board"),
        "repx_vb4"
    );
}

#[test]
fn squashfs_with_every_compressor() {
    for (img, codec) in [
        (fs!("tree_gzip.sqfs"), "gzip"),
        (fs!("tree_lzma.sqfs"), "LZMA"),
        (fs!("tree_lzo.sqfs"), "LZO"),
        (fs!("tree_xz.sqfs"), "xz"),
        (fs!("tree_lz4.sqfs"), "LZ4"),
        (fs!("tree_zstd.sqfs"), "Zstandard"),
    ] {
        same_as_listing(img, fs!("tree.sqfs.list"), &[]);
        let s = structure::of(img);
        assert_eq!(s.name, "SquashFS image");
        assert!(
            s.value_of("SquashFS")
                .contains(&format!(", {codec}, 4096 byte blocks")),
            "{}",
            s.to_text()
        );
        assert!(!s.any_warn(), "{}", s.to_text());
    }
}

#[test]
fn squashfs_stored_blocks_fragments_sparse_files_and_hard_links() {
    let img = fs!("tree_stored.sqfs");
    same_as_listing(img, fs!("tree.sqfs.list"), &[]);
    let s = structure::of(img);
    assert!(s
        .value_of("SquashFS/Superblock/Flags")
        .contains("inodes stored"));
    // mksquashfs packs small files into fragments; a larger file's last
    // partial block stays a block of its own (its -tailends is off).
    let lines = s.find("lines.txt").unwrap();
    assert_eq!(lines.value_of("Blocks"), "5");
    assert!(lines.get("Tail").is_none());
    let hello = s.find("hello.txt").unwrap();
    assert_eq!(hello.value_of("Blocks"), "0");
    assert!(hello.value_of("Tail").starts_with("fragment "));
    // sparse.bin's zero blocks are stored nowhere.
    let sparse = container::open_path(img.to_vec(), ["sparse.bin"].into_iter()).unwrap();
    assert_eq!(sparse, fs!("sparse.bin"));
    // Both names of a hard-linked file are one inode.
    let a = s.find("hello.txt").unwrap().value_of("Inode").to_string();
    let b = s
        .find("docs/hard.txt")
        .unwrap()
        .value_of("Inode")
        .to_string();
    assert_eq!(a, b);
    assert_eq!(s.find("docs/hard.txt").unwrap().value_of("Links"), "2");
}

#[test]
fn ext2_ext3_and_ext4_images() {
    for (img, list, flavour) in [
        (fs!("ext2.img.gz"), fs!("ext2.img.list"), "ext2"),
        (fs!("ext3.img.gz"), fs!("ext3.img.list"), "ext3"),
        (fs!("ext4.img.gz"), fs!("ext4.img.list"), "ext4"),
        (fs!("ext4_64.img.gz"), fs!("ext4_64.img.list"), "ext4"),
    ] {
        let img = gunzip(img);
        same_as_listing(&img, list, &[]);
        let s = structure::of(&img);
        assert_eq!(s.name, "ext2/3/4 image");
        assert_eq!(s.value_of("ext"), flavour);
        assert!(!s.any_warn(), "{}", s.to_text());
        let data = s.find("lines.txt").unwrap().value_of("Data").to_string();
        if flavour == "ext4" {
            assert!(data.ends_with("extents"), "{data}");
        } else {
            assert_eq!(data, "block map");
        }
    }
    let s = structure::of(&gunzip(fs!("ext4_64.img.gz")));
    assert!(s
        .value_of("ext/Superblock/Incompatible features")
        .contains("64bit"));
    assert!(s
        .value_of("ext/Superblock/Read-only features")
        .contains("metadata_csum"));
    assert_eq!(s.value_of("ext/Superblock/Volume name"), "repx-ext4_64");
    // e2fsck -D hashed the big directory; its 120 entries are all found.
    let s = structure::of(&gunzip(fs!("ext3.img.gz")));
    assert!(s
        .value_of("ext/Superblock/Compatible features")
        .contains("dir_index"));
    assert!(s
        .value_of("ext/Superblock/Compatible features")
        .contains("has_journal"));
}

#[test]
fn ext4_inline_data() {
    let img = gunzip(fs!("ext4_inline.img.gz"));
    same_as_listing(&img, fs!("ext4_inline.img.list"), &[]);
    let s = structure::of(&img);
    assert!(s
        .value_of("ext/Superblock/Incompatible features")
        .contains("inline_data"));
    assert_eq!(s.find("hello.txt").unwrap().value_of("Data"), "inline");
    // Too big for the inode, so in blocks.
    assert!(s
        .find("lines.txt")
        .unwrap()
        .value_of("Data")
        .ends_with("extents"));
}

#[test]
fn ext_hostile_input_never_panics() {
    for (b, keep) in [
        (fs!("ext2.img.gz"), 256 << 10),
        (fs!("ext4_inline.img.gz"), 256 << 10),
        (fs!("ext4_64.img.gz"), 512 << 10),
    ] {
        // Where the superblock, group descriptors, inode tables and
        // directories are, so mutations land on them.
        let img = gunzip(b);
        hostile_with(&img[..keep], 600, every_member);
    }
}

// ---- Apple firmware (tools/make_apple_fixtures.py) ----

const SO: &[u8] = fs!("tree/bin/libtest.so");

#[test]
fn image4_payloads_plain_and_lzss() {
    let plain = fs!("apple/plain.im4p");
    assert_eq!(only_member(plain), ("im4p_data".to_string(), SO.to_vec()));
    let s = structure::of(plain);
    assert_eq!(s.name, "Image4 payload");
    assert_eq!(s.value_of("Image4/Type"), "krnl");
    assert_eq!(s.value_of("Image4/Description"), "repX test kernel");
    assert!(
        s.value_of("Image4/Payload").ends_with("ELF"),
        "{}",
        s.to_text()
    );
    // pyimg4 --lzss: the payload is a complzss file, opened in turn.
    let k = fs!("apple/kernel.im4p");
    let s = structure::of(k);
    assert!(s.value_of("Image4/Payload").ends_with("LZSS (complzss)"));
    let out = container::open_path(k.to_vec(), ["im4p_data", "data"].into_iter());
    assert_eq!(out.unwrap(), SO);
}

#[test]
fn complzss_kernelcache_lzss() {
    let b = fs!("apple/kernel.complzss");
    assert_eq!(only_member(b), ("data".to_string(), SO.to_vec()));
    assert_eq!(container::members(b).unwrap()[0].size, SO.len() as u64);
    let s = structure::of(b);
    assert_eq!(s.value_of("LZSS/Unpacked size"), SO.len().to_string());
    // The Adler-32 in the header is checked.
    let mut bad = b.to_vec();
    bad[11] ^= 1;
    let m = container::members(&bad).unwrap();
    assert!(container::extract(&bad, &m[0])
        .unwrap_err()
        .contains("Adler-32"));
}

#[test]
fn img3_tags_and_data() {
    let b = fs!("apple/iboot.img3");
    assert_eq!(only_member(b), ("DATA".to_string(), SO.to_vec()));
    let s = structure::of(b);
    assert_eq!(s.name, "img3 file");
    assert_eq!(s.value_of("img3"), "ibot");
    assert_eq!(s.value_of("img3/Tags/TYPE"), "ibot");
    assert_eq!(s.value_of("img3/Tags/VERS"), "iBoot-repX.1");
    assert_eq!(s.value_of("img3/Tags/SEPO"), "0x3");
    assert!(!s.any_warn(), "{}", s.to_text());
}

#[test]
fn apple_8900_plain_and_decrypted() {
    for (b, how) in [
        (fs!("apple/plain.8900"), "plain"),
        (fs!("apple/encrypted.8900"), "encrypted with the 0x837 key"),
    ] {
        assert_eq!(only_member(b), ("DATA".to_string(), SO.to_vec()), "{how}");
        assert_eq!(structure::of(b).value_of("Apple 8900"), how);
    }
}

#[test]
fn iboot_image_becomes_a_png() {
    let b = fs!("apple/logo.ibootim");
    let (name, png) = only_member(b);
    assert_eq!(name, "argb_image.png");
    let (w, h, rgba) = common::read_png(&png);
    assert_eq!((w, h), (16, 8));
    // The file stores blue, green, red, alpha.
    let want: Vec<u8> = fs!("apple/logo.bgra")
        .chunks(4)
        .flat_map(|p| [p[2], p[1], p[0], p[3]])
        .collect();
    assert_eq!(rgba, want);
    let s = structure::of(b);
    assert_eq!(s.value_of("iBoot image"), "16 × 8");
    assert!(s.find("Picture").unwrap().png.is_some());
}

#[test]
fn apple_firmware_hostile_input_never_panics() {
    for b in [
        fs!("apple/plain.im4p"),
        fs!("apple/kernel.im4p"),
        fs!("apple/kernel.complzss"),
        fs!("apple/iboot.img3"),
        fs!("apple/encrypted.8900"),
        fs!("apple/logo.ibootim"),
    ] {
        hostile_with(b, 600, every_member);
    }
}

#[test]
fn xar_archives_gzip_bzip2_and_stored() {
    for (img, enc) in [
        (fs!("tree_gzip.xar"), Some("x-gzip")),
        (fs!("tree_bzip2.xar"), Some("x-bzip2")),
        (fs!("tree_none.xar"), None),
    ] {
        same_as_listing(img, fs!("tree.xar.list"), &[]);
        let s = structure::of(img);
        assert_eq!(s.name, "xar archive");
        assert!(
            s.value_of("xar/TOC checksum").ends_with("(matches)"),
            "{}",
            s.to_text()
        );
        if let Some(e) = enc {
            assert_eq!(s.find("tree/lines.txt").unwrap().value_of("Encoding"), e);
        }
        assert!(!s.any_warn(), "{}", s.to_text());
    }
    // Each file's extracted checksum is checked.
    let img = fs!("tree_none.xar");
    let at = img.windows(10).position(|w| w == b"line 00100").unwrap();
    let mut bad = img.to_vec();
    bad[at] ^= 1;
    let m = container::members(&bad).unwrap();
    let lines = container::find(&m, "tree/lines.txt").unwrap();
    assert!(container::extract(&bad, lines)
        .unwrap_err()
        .contains("damaged"));
}

/// Check a decoded property list node against the XML plist plutil was
/// given, value by value: the tests' own reading of that XML. plutil
/// orders a dictionary's keys as it likes, so keys are found by name.
fn same_as_plist(n: &repx_core::structure::Node, e: &repx_core::xml::Element) {
    let kids: Vec<&repx_core::xml::Element> = e.elements().collect();
    let want = match e.name.as_str() {
        "dict" => {
            for pair in kids.chunks(2) {
                let key = pair[0].text();
                let child = n.children.iter().find(|c| c.name == key);
                same_as_plist(child.unwrap_or_else(|| panic!("no key {key}")), pair[1]);
            }
            format!("{} keys", kids.len() / 2)
        }
        "array" => {
            for (i, k) in kids.iter().enumerate() {
                same_as_plist(&n.children[i], k);
            }
            format!("{} items", kids.len())
        }
        "string" => format!("\"{}\"", e.text()),
        "integer" | "date" => e.text(),
        "real" => format!("{:?}", e.text().parse::<f64>().unwrap()),
        "true" | "false" => e.name.clone(),
        "data" => {
            let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let (mut bits, mut n, mut hex) = (0u32, 0, String::new());
            for c in e.text().bytes().filter(|c| alphabet.contains(c)) {
                bits = bits << 6 | alphabet.iter().position(|&a| a == c).unwrap() as u32;
                n += 6;
                if n >= 8 {
                    n -= 8;
                    hex.push_str(&format!("{:02x}", bits >> n & 0xff));
                }
            }
            format!("<{hex}>")
        }
        other => panic!("{other} isn't in the sample"),
    };
    assert_eq!(n.value, want, "{}", n.name);
}

#[test]
fn binary_property_lists_read_as_plutil_wrote_them() {
    let xml = std::str::from_utf8(fs!("src/sample.plist")).unwrap();
    let root = repx_core::xml::parse(xml).unwrap();
    let s = structure::of(fs!("sample.bplist"));
    assert_eq!(s.name, "Property list");
    same_as_plist(&s, root.elements().next().unwrap());
    let text = s.text.as_deref().unwrap();
    assert!(
        text.contains("  \"Unicode\" = \"naïve café ☕\"\n"),
        "{text}"
    );
    assert_eq!(
        structure::kind(fs!("sample.bplist")),
        Some("binary property list")
    );
}

#[test]
fn device_trees_read_back_as_dtc_writes_them() {
    let s = structure::of(fs!("board.dtb"));
    assert_eq!(s.name, "Device tree");
    let want = std::str::from_utf8(fs!("board.dtb.dts")).unwrap();
    assert_eq!(s.get("Source").unwrap().text.as_deref(), Some(want));
    assert_eq!(s.value_of("Source"), "5 nodes");
    // The DTB a boot image carries is one too.
    assert_eq!(
        repx_core::fs::dtb::source(fs!("boot/board.dtb"))
            .unwrap()
            .lines()
            .nth(3),
        Some("\tmodel = \"repX test board\";")
    );
}

#[test]
fn android_dtbo_tables_list_their_blobs() {
    let img = fs!("dtbo.img");
    let dump = std::str::from_utf8(fs!("dtbo.img.dump")).unwrap();
    // mkdtboimg's dump: each entry's size, offset, id and revision.
    let field = |entry: usize, name: &str| -> String {
        let at = dump.find(&format!("dt_table_entry[{entry}]:")).unwrap();
        let line = dump[at..]
            .lines()
            .find(|l| l.trim_start().starts_with(name))
            .unwrap();
        line.split(" = ").nth(1).unwrap().trim().to_string()
    };
    let m = container::members(img).unwrap();
    assert_eq!(names(&m), ["dt0.dtb", "dt1.dtb"]);
    for (i, x) in m.iter().enumerate() {
        assert_eq!(x.size.to_string(), field(i, "dt_size"));
        assert_eq!(x.offset.to_string(), field(i, "dt_offset"));
    }
    assert_eq!(container::extract(img, &m[0]).unwrap(), fs!("board.dtb"));
    assert_eq!(
        container::extract(img, &m[1]).unwrap(),
        fs!("boot/board.dtb")
    );
    let s = structure::of(img);
    let first = s.find("dt0.dtb").unwrap();
    assert_eq!(
        first.value,
        format!(
            "{} bytes, id 0x{:x}, revision 0x{:x}",
            field(0, "dt_size"),
            u32::from_str_radix(&field(0, "id"), 16).unwrap(),
            u32::from_str_radix(&field(0, "rev"), 16).unwrap()
        )
    );
    assert!(!s.any_warn(), "{}", s.to_text());
}

#[test]
fn xar_plist_and_device_tree_hostile_input_never_panics() {
    for b in [
        fs!("tree_gzip.xar"),
        fs!("tree_bzip2.xar"),
        fs!("sample.bplist"),
        fs!("board.dtb"),
        fs!("dtbo.img"),
    ] {
        hostile_with(b, 800, every_member);
    }
}

#[test]
fn cart_files_unpack_with_their_hashes_checked() {
    let b = fs!("libtest.so.cart");
    assert_eq!(only_member(b), ("libtest.so".to_string(), SO.to_vec()));
    // The cart tool's own reading of the metadata.
    let meta =
        repx_core::Json::parse(std::str::from_utf8(fs!("libtest.so.cart.meta")).unwrap()).unwrap();
    let s = structure::of(b);
    assert_eq!(s.name, "CaRT file");
    assert_eq!(s.value_of("CaRT/Key"), "the default key");
    assert_eq!(s.value_of("CaRT/Header metadata/origin"), "repX fixture");
    for k in ["md5", "sha1", "sha256", "length"] {
        assert_eq!(
            s.value_of(&format!("CaRT/Footer metadata/{k}")),
            meta.get(k).and_then(|v| v.as_str()).unwrap(),
            "{k}"
        );
    }
    assert_eq!(container::members(b).unwrap()[0].size, SO.len() as u64);
    // A private key isn't in the file: listed, but encrypted.
    let p = fs!("private.cart");
    let m = container::members(p).unwrap();
    assert!(m[0].encrypted);
    assert!(container::extract(p, &m[0])
        .unwrap_err()
        .contains("encrypted"));
    assert_eq!(
        structure::of(p).value_of("CaRT/Key"),
        "a private key, not in the file"
    );
    hostile_with(b, 1500, every_member);
}

#[test]
fn lzfse_and_lzvn_as_compression_tool_writes_them() {
    let lines = fs!("tree/lines.txt");
    for (b, want, kind) in [
        (fs!("lines.txt.lzfse"), lines, "LZFSE blocks"),
        (fs!("libtest.so.lzfse"), SO, "LZFSE blocks"),
        (fs!("small.txt.lzfse"), &lines[..3000], "LZVN blocks"),
        (
            fs!("hello.txt.lzfse"),
            fs!("tree/hello.txt"),
            "stored blocks",
        ),
    ] {
        assert_eq!(
            only_member(b),
            ("data".to_string(), want.to_vec()),
            "{kind}"
        );
        let s = structure::of(b);
        assert_eq!(s.name, "LZFSE stream");
        assert_eq!(s.value_of("LZFSE"), kind);
        hostile_with(b, 1500, every_member);
    }
    assert!(
        repx_core::compress::lzfse::decompress(fs!("libtest.so.lzfse"), 100)
            .unwrap_err()
            .contains("more than 100")
    );
}

#[test]
fn cramfs_little_and_big_endian() {
    for (img, order) in [
        (fs!("tree_le.cramfs"), "little-endian"),
        (fs!("tree_be.cramfs"), "big-endian"),
    ] {
        same_as_listing(img, fs!("tree.cramfs.list"), &[]);
        let s = structure::of(img);
        assert_eq!(s.name, "cramfs image");
        assert_eq!(s.value_of("cramfs"), order);
        assert!(s.value_of("cramfs/Superblock/CRC").ends_with("(matches)"));
        assert!(!s.any_warn(), "{}", s.to_text());
        hostile_with(img, 1500, every_member);
    }
    let mut bad = fs!("tree_le.cramfs").to_vec();
    bad[200] ^= 1;
    assert!(structure::of(&bad).any_warn());
}

/// What the LZ4 and lzop fixtures pack: lines.txt six times, then
/// libtest.so (tools/make_fs_fixtures.sh, "lz").
fn packed() -> Vec<u8> {
    let mut v = fs!("tree/lines.txt").repeat(6);
    v.extend_from_slice(fs!("tree/bin/libtest.so"));
    v
}

fn only_member(b: &[u8]) -> (String, Vec<u8>) {
    let m = container::members(b).unwrap();
    assert_eq!(m.len(), 1);
    (m[0].name.clone(), container::extract(b, &m[0]).unwrap())
}

#[test]
fn lz4_frames_linked_blocks_checksums_and_legacy() {
    use repx_core::compress::lz4;
    let want = packed();
    for b in [
        fs!("packed.lz4"),
        fs!("packed_linked.lz4"),
        fs!("packed_legacy.lz4"),
    ] {
        assert_eq!(only_member(b), ("data".to_string(), want.clone()));
    }
    let (_, frames) = lz4::decompress_frames(fs!("packed_linked.lz4"), 1 << 24).unwrap();
    assert_eq!(frames.len(), 1);
    let f = &frames[0];
    assert!(!f.independent && f.block_checksums && f.content_checksum);
    assert_eq!(f.content_size, Some(want.len() as u64));
    assert_eq!(f.block_max, 64 << 10);
    assert_eq!(f.blocks, 2);
    assert_eq!(
        container::members(fs!("packed_linked.lz4")).unwrap()[0].size,
        want.len() as u64
    );
    let s = structure::of(fs!("packed_linked.lz4"));
    assert_eq!(s.name, "LZ4 frame");
    assert_eq!(s.value_of("LZ4/Frame 1/Checksums"), "blocks and content");
    // A changed byte is caught by a checksum.
    let mut bad = fs!("packed_linked.lz4").to_vec();
    let n = bad.len();
    bad[n / 2] ^= 4;
    assert!(lz4::decompress_frames(&bad, 1 << 24).is_err());
}

#[test]
fn lzop_files_lzo1x_999_and_1_15() {
    use repx_core::compress::lzo;
    let want = packed();
    for (b, method) in [
        (fs!("packed_999.lzo"), "LZO1X-999"),
        (fs!("packed_1.lzo"), "LZO1X-1(15)"),
    ] {
        assert_eq!(only_member(b), ("packed.bin".to_string(), want.clone()));
        let s = structure::of(b);
        assert_eq!(s.name, "lzop file");
        assert_eq!(s.value_of("lzop/Method"), method);
        let mut bad = b.to_vec();
        let n = bad.len();
        bad[n - 40] ^= 1;
        assert!(lzo::decompress_lzop(&bad, 1 << 24).is_err());
    }
}

#[test]
fn squashfs_lz4_and_lzop_hostile_input_never_panics() {
    for b in [
        fs!("tree_gzip.sqfs"),
        fs!("tree_lzo.sqfs"),
        fs!("tree_lz4.sqfs"),
        fs!("tree_zstd.sqfs"),
        fs!("tree_stored.sqfs"),
    ] {
        hostile_with(b, 600, every_member);
    }
    for b in [
        fs!("packed.lz4"),
        fs!("packed_linked.lz4"),
        fs!("packed_legacy.lz4"),
        fs!("packed_999.lzo"),
        fs!("packed_1.lzo"),
    ] {
        hostile_with(b, 600, every_member);
    }
}

fn every_member(b: &[u8]) {
    if let Ok(list) = container::members(b) {
        for m in list.iter().take(64) {
            let _ = container::extract(b, m);
        }
    }
    let _ = structure::of(b).to_json().to_string();
}

#[test]
fn cpio_iso_sparse_and_boot_hostile_input_never_panics() {
    for b in [
        fs!("tree_newc.cpio"),
        fs!("tree_odc.cpio"),
        fs!("tree_bin.cpio"),
        fs!("boot/boot_v2.img"),
        fs!("boot/vendor_boot_v4.img"),
    ] {
        hostile_with(b, 400, every_member);
    }
    hostile_with(&gunzip(fs!("tree_rr.iso.gz")), 400, every_member);
    hostile_with(&gunzip(fs!("ext4.simg.gz")), 400, every_member);
}
