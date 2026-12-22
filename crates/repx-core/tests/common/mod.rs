//! Shared by the format tests: hostile-input runs and a PNG reader.
#![allow(dead_code)]

use repx_core::structure::Node;
use std::time::{Duration, Instant};

/// Feed `f` every truncation of `bytes`, then a few thousand deterministic
/// mutations of it (a xorshift picks bytes and values). Nothing may panic,
/// and no single call may take long.
pub fn hostile(bytes: &[u8], f: impl Fn(&[u8])) {
    hostile_with(bytes, 3000, f)
}

pub fn hostile_with(bytes: &[u8], rounds: usize, f: impl Fn(&[u8])) {
    let all = Instant::now();
    let slow = Duration::from_secs(3);
    let step = (bytes.len() / 20_000).max(1);
    for cut in (0..bytes.len()).step_by(step) {
        let t = Instant::now();
        f(&bytes[..cut]);
        assert!(t.elapsed() < slow, "cut at {cut} took {:?}", t.elapsed());
    }
    let mut s = 0x2545_f491u32;
    let mut next = move || {
        s ^= s << 13;
        s ^= s >> 17;
        s ^= s << 5;
        s
    };
    let mut b = bytes.to_vec();
    for round in 0..rounds {
        b.copy_from_slice(bytes);
        for _ in 0..1 + round % 8 {
            if b.is_empty() {
                break;
            }
            let at = next() as usize % b.len();
            b[at] = match next() % 6 {
                0 => 0,
                1 => 0xff,
                2 => 0x80,
                3 => 0x7f,
                4 => b[at] ^ (1 << (next() % 8)),
                _ => next() as u8,
            };
        }
        let t = Instant::now();
        f(&b);
        assert!(
            t.elapsed() < slow,
            "mutation {round} took {:?}",
            t.elapsed()
        );
    }
    assert!(
        all.elapsed() < Duration::from_secs(240),
        "took {:?}",
        all.elapsed()
    );
}

/// Every node of a tree, depth first.
pub fn walk<'a>(n: &'a Node, out: &mut Vec<&'a Node>) {
    out.push(n);
    for c in &n.children {
        walk(c, out);
    }
}

/// The first node whose name is `name` and whose value contains `has`.
pub fn node_with<'a>(root: &'a Node, name: &str, has: &str) -> Option<&'a Node> {
    let mut all = Vec::new();
    walk(root, &mut all);
    all.into_iter()
        .find(|n| n.name == name && n.value.contains(has))
}

/// Decode a PNG with unfiltered (filter 0) rows, as repX and zlib write them
/// for these fixtures: (width, height, RGBA).
pub fn read_png(p: &[u8]) -> (u32, u32, Vec<u8>) {
    assert_eq!(&p[1..4], b"PNG");
    let be = |o: usize| u32::from_be_bytes(p[o..o + 4].try_into().unwrap());
    let (w, h) = (be(16), be(20));
    assert_eq!((p[24], p[25]), (8, 6), "8-bit RGBA");
    let mut at = 8;
    let mut z = Vec::new();
    while at + 8 <= p.len() {
        let len = be(at) as usize;
        let kind = &p[at + 4..at + 8];
        let crc = be(at + 8 + len);
        assert_eq!(
            crc,
            repx_core::container::crc32(&p[at + 4..at + 8 + len]),
            "chunk CRC"
        );
        if kind == b"IDAT" {
            z.extend_from_slice(&p[at + 8..at + 8 + len]);
        }
        at += 12 + len;
    }
    let raw = repx_core::container::inflate(&z[2..], 1 << 24).expect("IDAT inflates");
    let stride = w as usize * 4 + 1;
    let mut out = Vec::new();
    for row in raw.chunks(stride).take(h as usize) {
        assert_eq!(row[0], 0, "unfiltered rows");
        out.extend_from_slice(&row[1..]);
    }
    (w, h, out)
}
