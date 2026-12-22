//! The decompressors and the containers they open, against files xz,
//! bzip2, zstd and 7z made (tools/make_fixtures_formats.sh, "packed").

mod common;

use common::hostile_with;
use repx_core::compress::{bzip2, lzma, sevenz, xz, zstd};
use repx_core::container;

macro_rules! packed {
    ($name:literal) => {
        include_bytes!(concat!("fixtures/formats/packed/", $name)).as_slice()
    };
}

const TEXT: &[u8] = packed!("sample.txt");
const PE: &[u8] = include_bytes!("fixtures/formats/pe_full_x86.dll");
const MAX: usize = 1 << 24;

/// Through the container interface, as repx members and extract use it.
fn only_member(b: &[u8]) -> Vec<u8> {
    let m = container::members(b).unwrap();
    assert_eq!(m.len(), 1);
    container::extract(b, &m[0]).unwrap()
}

#[test]
fn xz_stream_checks_and_blocks() {
    for b in [
        packed!("sample.txt.xz"),
        packed!("sample_crc32.xz"),
        packed!("sample_sha256.xz"),
    ] {
        assert_eq!(xz::decompress(b, MAX).unwrap(), TEXT);
        assert_eq!(only_member(b), TEXT);
        assert_eq!(container::members(b).unwrap()[0].size, TEXT.len() as u64);
    }
    let (_, info) = xz::decompress_info(packed!("sample_sha256.xz"), MAX).unwrap();
    assert_eq!(info.value_of("Stream 1/Check"), "SHA-256");
    assert_eq!(
        info.value_of("Stream 1/Block 1"),
        "19999 bytes, filters LZMA2"
    );
    // A changed byte of compressed data is caught by a check.
    let mut b = packed!("sample.txt.xz").to_vec();
    b[2000] ^= 0x40;
    assert!(xz::decompress(&b, MAX).is_err());
}

#[test]
fn xz_branch_and_delta_filters() {
    assert_eq!(xz::decompress(packed!("pe_x86_bcj.xz"), MAX).unwrap(), PE);
    assert_eq!(xz::decompress(packed!("pe_delta.xz"), MAX).unwrap(), PE);
    let (_, info) = xz::decompress_info(packed!("pe_x86_bcj.xz"), MAX).unwrap();
    assert_eq!(
        info.value_of("Stream 1/Block 1"),
        "9835 bytes, filters x86 + LZMA2"
    );
}

#[test]
fn xz_concatenated_streams() {
    let out = xz::decompress(packed!("two_streams.xz"), MAX).unwrap();
    assert_eq!(&out[..TEXT.len()], TEXT);
    assert_eq!(&out[TEXT.len()..], b"second stream\n");
    let (_, info) = xz::decompress_info(packed!("two_streams.xz"), MAX).unwrap();
    assert!(info.value.starts_with("2 streams"));
    assert_eq!(xz::crc64(b"123456789"), 0x995d_c9bb_df19_39fa);
}

#[test]
fn lzma_alone_streams() {
    assert_eq!(
        lzma::decompress_alone(packed!("sample.txt.lzma"), MAX).unwrap(),
        TEXT
    );
    assert_eq!(only_member(packed!("sample.txt.lzma")), TEXT);
    assert!(lzma::decompress_alone(packed!("sample.txt.lzma"), 1000)
        .unwrap_err()
        .contains("more than 1000"));
}

#[test]
fn sevenz_lzma2_with_a_packed_header() {
    let b = packed!("tree_lzma2.7z");
    let a = sevenz::open(b).unwrap();
    assert!(a.header_encoded);
    let names: Vec<&str> = a.entries.iter().map(|e| e.name.as_str()).collect();
    for n in [
        "tree/a.txt",
        "tree/b.txt",
        "tree/empty.txt",
        "tree/sub/c.txt",
        "tree",
        "tree/sub",
    ] {
        assert!(names.contains(&n), "{n} in {names:?}");
    }
    assert!(a.entries.iter().any(|e| e.name == "tree/sub" && e.dir));
    let m = container::members(b).unwrap();
    let get = |n: &str| container::extract(b, container::find(&m, n).unwrap()).unwrap();
    assert_eq!(get("tree/a.txt"), TEXT);
    assert_eq!(get("tree/b.txt"), b"a short file\n");
    assert_eq!(get("tree/sub/c.txt"), b"in a directory\n");
    assert_eq!(get("tree/empty.txt"), b"");
    let s = repx_core::structure::of(b);
    assert_eq!(s.value_of("7z/Header"), "packed");
    assert!(s.value_of("7z/Folders/Folder 0").ends_with("LZMA2"));
}

#[test]
fn sevenz_methods_lzma_copy_bzip2_deflate() {
    for (b, method) in [
        (packed!("tree_lzma.7z"), "LZMA"),
        (packed!("tree_copy.7z"), "copy"),
        (packed!("tree_bzip2.7z"), "bzip2"),
        (packed!("tree_deflate.7z"), "deflate"),
        (packed!("tree_plain_header.7z"), "LZMA2"),
    ] {
        let m = container::members(b).unwrap();
        let a = container::extract(b, container::find(&m, "tree/a.txt").unwrap()).unwrap();
        assert_eq!(a, TEXT, "{method}");
        let s = repx_core::structure::of(b);
        assert!(
            s.value_of("7z/Folders/Folder 0").ends_with(method),
            "{method}: {}",
            s.to_text()
        );
    }
    assert_eq!(
        repx_core::structure::of(packed!("tree_plain_header.7z")).value_of("7z/Header"),
        "plain"
    );
}

#[test]
fn sevenz_branch_filter_chain() {
    let b = packed!("pe_bcj.7z");
    assert_eq!(only_member(b), PE);
    let s = repx_core::structure::of(b);
    assert!(
        s.value_of("7z/Folders/Folder 0")
            .ends_with("LZMA + BCJ (x86)"),
        "{}",
        s.to_text()
    );
}

#[test]
fn bzip2_streams_and_crcs() {
    assert_eq!(
        bzip2::decompress(packed!("sample.txt.bz2"), MAX).unwrap(),
        TEXT
    );
    let two = bzip2::decompress(packed!("two_streams.bz2"), MAX).unwrap();
    assert_eq!(&two[TEXT.len()..], b"second stream\n");
    assert_eq!(only_member(packed!("sample.txt.bz2")), TEXT);
    let mut b = packed!("sample.txt.bz2").to_vec();
    let at = b.len() / 2;
    b[at] ^= 1;
    assert!(bzip2::decompress(&b, MAX).is_err());
}

#[test]
fn zstd_compressed_frames() {
    for b in [packed!("sample.txt.zst"), packed!("sample_19.zst")] {
        assert_eq!(zstd::decompress(b, MAX).unwrap(), TEXT);
        assert_eq!(only_member(b), TEXT);
    }
    // The content checksum is checked.
    let b = packed!("sample.txt.zst");
    let mut bad = b.to_vec();
    let n = bad.len();
    bad[n - 1] ^= 1;
    assert!(zstd::decompress(&bad, MAX)
        .unwrap_err()
        .contains("checksum"));
    assert_eq!(zstd::xxh64(b"abc", 0), 0x44bc_2cf5_ad77_0999);
}

#[test]
fn zstd_raw_and_rle_blocks() {
    assert_eq!(
        zstd::decompress(packed!("zeros.zst"), MAX).unwrap(),
        vec![0u8; 65536]
    );
    let raw = zstd::decompress(packed!("raw_literals.zst"), MAX).unwrap();
    assert_eq!(
        raw,
        &include_bytes!("fixtures/formats/pe_full_x64.dll")[..4096]
    );
}

#[test]
fn packed_hostile_input_never_panics() {
    let xzs = [
        packed!("sample.txt.xz"),
        packed!("pe_x86_bcj.xz"),
        packed!("two_streams.xz"),
    ];
    for b in xzs {
        hostile_with(b, 600, |m| {
            let _ = xz::decompress(m, MAX);
        });
    }
    hostile_with(packed!("sample.txt.lzma"), 600, |m| {
        let _ = lzma::decompress_alone(m, MAX);
    });
    for b in [packed!("sample.txt.bz2"), packed!("two_streams.bz2")] {
        hostile_with(b, 600, |m| {
            let _ = bzip2::decompress(m, MAX);
        });
    }
}

#[test]
fn zstd_and_7z_hostile_input_never_panics() {
    for b in [
        packed!("sample.txt.zst"),
        packed!("sample_19.zst"),
        packed!("zeros.zst"),
        packed!("raw_literals.zst"),
    ] {
        hostile_with(b, 600, |m| {
            let _ = zstd::decompress(m, MAX);
        });
    }
    for b in [
        packed!("tree_lzma2.7z"),
        packed!("tree_bzip2.7z"),
        packed!("pe_bcj.7z"),
    ] {
        hostile_with(b, 600, |m| {
            if let Ok(a) = sevenz::open(m) {
                for f in 0..2 {
                    let _ = sevenz::decode_folder(m, &a, f, MAX);
                }
            }
            let _ = repx_core::structure::of(m).to_json().to_string();
        });
    }
}
