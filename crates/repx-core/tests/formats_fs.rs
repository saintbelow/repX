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
