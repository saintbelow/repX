//! Files that hold other files: static libraries, APK/JAR/ZIP, gzip, tar,
//! and the file systems and images [`crate::fs`] reads.
//!
//! [`open_path`] resolves `outer!inner!…` so every command can reach a program
//! inside an archive, e.g. `app.apk!lib/arm64-v8a/libfoo.so` or
//! `libc.a!printf.o`.
//!
//! Sizes in headers are claims, not facts. Every read is bounds-checked and
//! decompression stops at [`MAX_OUTPUT`], so a small archive can't expand
//! without limit.

use crate::arch::Endianness::{Big, Little};
use crate::read::{u16_at, u32_at, u64_at};

/// Largest decompressed member.
pub const MAX_OUTPUT: usize = 1 << 30;
const MAX_MEMBERS: usize = 1_000_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Ar,
    Zip,
    Gzip,
    Tar,
    Xz,
    /// The older `.lzma` ("LZMA alone") stream.
    Lzma,
    SevenZip,
    Bzip2,
    Zstd,
    /// Apple's dyld shared cache: its images are the members.
    DyldCache,
    /// Firmware files: the memory regions they load are the members.
    IntelHex,
    SRecord,
    /// A U-Boot image: its parts.
    UImage,
    /// cpio, in its newc, CRC, portable ASCII and old binary forms.
    Cpio,
    /// An ISO 9660 image, with Rock Ridge or Joliet names.
    Iso9660,
    /// An Android sparse image: the image it expands to.
    AndroidSparse,
    /// An Android boot image: kernel, ramdisk and the other parts.
    AndroidBoot,
    /// An Android vendor boot image: its ramdisks and device tree.
    AndroidVendorBoot,
    /// SquashFS 4, with any of its compressors.
    SquashFs,
    /// ext2, ext3 or ext4.
    Ext,
    /// cramfs, in either byte order.
    Cramfs,
    /// An LZ4 frame (`.lz4`), or LZ4's legacy format (packed kernels).
    Lz4,
    Lz4Legacy,
    /// A file `lzop` packed (LZO1X).
    Lzop,
    /// Apple's LZSS with its `complzss` header (kernelcaches).
    CompLzss,
    /// An Image4 payload (IM4P), alone or in an IMG4.
    Img4,
    /// An img3 file: its DATA tags.
    Img3,
    /// An S5L8900 file.
    Apple8900,
    /// An iBoot image: its picture.
    IBootIm,
    /// A xar archive (`.pkg`, `.xip`).
    Xar,
    /// Android's table of device trees (`dtb.img`, `dtbo.img`).
    DtTable,
    /// CaRT, the neutered form malware is shared in.
    Cart,
    /// Apple's LZFSE (and LZVN) stream.
    Lzfse,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Packing {
    Stored,
    Deflate,
    /// A method repX can't undo, by its ZIP number.
    Other(u16),
    /// One of the streams [`crate::compress`] undoes, whole.
    Stream(Kind),
    /// A file in a 7z folder: the folder's index, and where the file starts
    /// in the folder once unpacked.
    SevenZip {
        folder: usize,
        start: u64,
    },
    /// An image of a dyld shared cache, by its index.
    DyldImage(usize),
    /// A memory region of a HEX or S-record file, by its index.
    Region(usize),
    /// A file in one of the file systems [`crate::fs`] reads, by a handle
    /// its reader gives it (an inode, for most).
    Fs(u64),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Member {
    pub name: String,
    /// Where its (possibly compressed) bytes are in the container.
    pub offset: usize,
    pub packed: usize,
    /// Size once unpacked, as the container states it.
    pub size: u64,
    pub encrypted: bool,
    pub(crate) packing: Packing,
    /// CRC-32 of the unpacked bytes, when the container records one.
    pub(crate) crc: Option<u32>,
}

impl Member {
    pub(crate) fn plain(name: String, offset: usize, size: usize) -> Member {
        Member {
            name,
            offset,
            packed: size,
            size: size as u64,
            encrypted: false,
            packing: Packing::Stored,
            crc: None,
        }
    }

    pub fn compressed(&self) -> bool {
        self.packing != Packing::Stored
    }
}

/// Which container `b` is, if any.
pub fn detect(b: &[u8]) -> Option<Kind> {
    if b.starts_with(b"!<arch>\n") || b.starts_with(b"!<thin>\n") {
        Some(Kind::Ar)
    } else if b.starts_with(b"PK\x03\x04") || b.starts_with(b"PK\x05\x06") {
        Some(Kind::Zip)
    } else if b.starts_with(&[0x1f, 0x8b, 8]) {
        Some(Kind::Gzip)
    } else if b.get(257..262) == Some(b"ustar") {
        Some(Kind::Tar)
    } else {
        crate::compress::detect(b).or_else(|| crate::fs::detect(b))
    }
}

/// List the members of a container.
pub fn members(b: &[u8]) -> Result<Vec<Member>, String> {
    match detect(b) {
        Some(Kind::Ar) => Ok(ar(b)),
        Some(Kind::Zip) => zip(b),
        Some(Kind::Gzip) => gzip(b).map(|m| vec![m]),
        Some(Kind::Tar) => Ok(tar(b)),
        Some(k) if crate::fs::detect(b) == Some(k) => crate::fs::members(b, k),
        Some(k) => crate::compress::members(b, k),
        None => Err(
            "not an archive repX can open (ar, zip, gzip, tar, xz, lzma, 7z, bzip2, zstd, lz4, lzop, lzfse, a dyld shared cache, cpio, ISO 9660, SquashFS, ext2/3/4, cramfs, xar, CaRT, Apple firmware images, or an Android sparse or boot image)"
                .into(),
        ),
    }
}

/// Unpack one member.
pub fn extract(b: &[u8], m: &Member) -> Result<Vec<u8>, String> {
    if m.encrypted {
        return Err(format!("{} is encrypted", m.name));
    }
    let end = m.offset.checked_add(m.packed).ok_or("bad member size")?;
    let data = b
        .get(m.offset..end)
        .ok_or_else(|| format!("{} runs past the end of the file", m.name))?;
    let out = match m.packing {
        Packing::Stored => data.to_vec(),
        Packing::Deflate => inflate(data, MAX_OUTPUT)?,
        Packing::Stream(_)
        | Packing::SevenZip { .. }
        | Packing::DyldImage(_)
        | Packing::Region(_) => crate::compress::extract(b, m)?,
        Packing::Fs(_) => crate::fs::extract(b, m)?,
        Packing::Other(n) => {
            return Err(format!(
                "{} uses compression method {n}, which repX can't undo",
                m.name
            ))
        }
    };
    match m.crc {
        Some(c) if c != crc32(&out) => {
            Err(format!("{} is damaged: its checksum doesn't match", m.name))
        }
        _ => Ok(out),
    }
}

/// The container's own headers, for the structure view.
pub fn header_structure(b: &[u8]) -> Option<crate::structure::Node> {
    crate::compress::header_structure(b).or_else(|| crate::fs::header_structure(b))
}

/// Find a member by exact name, else by a unique trailing path.
pub fn find<'m>(list: &'m [Member], name: &str) -> Result<&'m Member, String> {
    if let Some(m) = list.iter().find(|m| m.name == name) {
        return Ok(m);
    }
    let tail = format!("/{name}");
    let hits: Vec<&Member> = list.iter().filter(|m| m.name.ends_with(&tail)).collect();
    match hits[..] {
        [m] => Ok(m),
        [] => Err(format!(
            "there is no member {name:?} ({} members; see `repx members`)",
            list.len()
        )),
        _ => Err(format!(
            "{name:?} matches {} members; give more of the path",
            hits.len()
        )),
    }
}

/// Follow `!`-separated member names inward from an outer file's bytes.
pub fn open_path<'p>(
    mut bytes: Vec<u8>,
    inner: impl Iterator<Item = &'p str>,
) -> Result<Vec<u8>, String> {
    for name in inner {
        let list = members(&bytes)?;
        bytes = extract(&bytes, find(&list, name)?)?;
    }
    Ok(bytes)
}

pub fn crc32(b: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (i, t) in table.iter_mut().enumerate() {
        *t = (0..8).fold(i as u32, |c, _| {
            if c & 1 == 1 {
                c >> 1 ^ 0xedb8_8320
            } else {
                c >> 1
            }
        });
    }
    !b.iter().fold(!0u32, |c, &x| {
        table[((c ^ x as u32) & 0xff) as usize] ^ c >> 8
    })
}

fn text(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim_end().to_string()
}

/// Unix `ar`, in its System V (`name/`, `//` table) and BSD (`#1/len`) forms.
/// Windows import libraries use the first.
fn ar(b: &[u8]) -> Vec<Member> {
    let thin = b.starts_with(b"!<thin>\n");
    let mut out = Vec::new();
    let mut long: &[u8] = &[];
    let mut at = 8usize;
    while let Some(h) = b.get(at..at.saturating_add(60)) {
        if &h[58..60] != b"`\n" || out.len() >= MAX_MEMBERS {
            break;
        }
        let Ok(size) = text(&h[48..58]).trim().parse::<usize>() else {
            break;
        };
        let raw = text(&h[..16]);
        let mut data = at + 60;
        let mut len = size;
        let name = if raw == "//" {
            long = b.get(data..data.saturating_add(size)).unwrap_or(&[]);
            None
        } else if raw == "/" || raw == "/SYM64/" || raw.starts_with("__.SYMDEF") {
            None // symbol index
        } else if let Some(n) = raw
            .strip_prefix("#1/")
            .and_then(|n| n.parse::<usize>().ok())
        {
            let name = b.get(data..data.saturating_add(n)).map(text);
            data = data.saturating_add(n);
            len = size.saturating_sub(n);
            name.filter(|n| !n.starts_with("__.SYMDEF"))
        } else if let Some(o) = raw.strip_prefix('/').and_then(|n| n.parse::<usize>().ok()) {
            // Names in the table end in "/\n", or in NUL on Windows.
            long.get(o..).map(|s| {
                let end = s
                    .iter()
                    .position(|&c| c == b'\n' || c == 0)
                    .unwrap_or(s.len());
                String::from_utf8_lossy(&s[..end])
                    .trim_end_matches('/')
                    .to_string()
            })
        } else {
            Some(raw.trim_end_matches('/').to_string())
        };
        if let Some(n) = name {
            out.push(Member::plain(n, data, if thin { 0 } else { len }));
        }
        // A thin archive stores headers only, except for its name table.
        let body = if thin && raw != "//" && raw != "/" {
            0
        } else {
            size
        };
        let Some(next) = (at + 60).checked_add(body) else {
            break;
        };
        at = next + (next & 1);
    }
    out
}

/// ZIP, from the central directory: local headers can lie or be incomplete.
fn zip(b: &[u8]) -> Result<Vec<Member>, String> {
    // The end record is last, before a comment of at most 64 KiB.
    let from = b.len().saturating_sub(22 + 0xffff);
    let end = (from..b.len().saturating_sub(21))
        .rev()
        .find(|&i| b[i..].starts_with(b"PK\x05\x06"));
    let end = end.ok_or("this ZIP has no central directory; it is truncated or damaged")?;
    let mut count = u16_at(b, end + 10, Little).unwrap_or(0) as u64;
    let mut dir = u32_at(b, end + 16, Little).unwrap_or(0) as u64;
    if dir == u32::MAX as u64 || count == u16::MAX as u64 {
        // ZIP64: a locator just before the end record points at the real one.
        let real = end
            .checked_sub(20)
            .filter(|&l| b[l..].starts_with(b"PK\x06\x07"))
            .and_then(|l| u64_at(b, l + 8, Little));
        if let Some(r) = real
            .and_then(|r| usize::try_from(r).ok())
            .filter(|&r| b.get(r..).is_some_and(|s| s.starts_with(b"PK\x06\x06")))
        {
            count = u64_at(b, r + 32, Little).unwrap_or(count);
            dir = u64_at(b, r + 48, Little).unwrap_or(dir);
        }
    }
    let mut at = usize::try_from(dir).map_err(|_| "bad directory offset")?;
    let mut out = Vec::new();
    for _ in 0..count.min(MAX_MEMBERS as u64) {
        if !b.get(at..).is_some_and(|s| s.starts_with(b"PK\x01\x02")) {
            break;
        }
        let half = |o: usize| u16_at(b, at + o, Little).unwrap_or(0);
        let word = |o: usize| u32_at(b, at + o, Little).unwrap_or(0) as u64;
        let (flags, method) = (half(8), half(10));
        let (mut packed, mut size) = (word(20), word(24));
        let (n, extra, comment) = (half(28) as usize, half(30) as usize, half(32) as usize);
        let mut local = word(42);
        let crc = word(16) as u32;
        let Some(name) = b.get(at + 46..at + 46 + n) else {
            break;
        };
        // ZIP64 sizes live in an extra field, only for values that overflowed.
        let mut x = at + 46 + n;
        let stop = x + extra;
        while x + 4 <= stop {
            let (id, len) = (
                u16_at(b, x, Little),
                u16_at(b, x + 2, Little).unwrap_or(0) as usize,
            );
            if id == Some(1) {
                let mut p = x + 4;
                for v in [&mut size, &mut packed, &mut local] {
                    if *v == u32::MAX as u64 {
                        *v = u64_at(b, p, Little).unwrap_or(*v);
                        p += 8;
                    }
                }
            }
            x += 4 + len;
        }
        at = at + 46 + n + extra + comment;
        let name = String::from_utf8_lossy(name).into_owned();
        let Ok(l) = usize::try_from(local) else {
            continue;
        };
        if name.ends_with('/') || !b.get(l..).is_some_and(|s| s.starts_with(b"PK\x03\x04")) {
            continue;
        }
        // The local header's own name and extra lengths say where data starts.
        let skip = 30
            + u16_at(b, l + 26, Little).unwrap_or(0) as usize
            + u16_at(b, l + 28, Little).unwrap_or(0) as usize;
        out.push(Member {
            name,
            offset: l + skip,
            packed: usize::try_from(packed).unwrap_or(usize::MAX),
            size,
            encrypted: flags & 1 != 0,
            packing: match method {
                0 => Packing::Stored,
                8 => Packing::Deflate,
                n => Packing::Other(n),
            },
            crc: Some(crc),
        });
    }
    Ok(out)
}

fn gzip(b: &[u8]) -> Result<Member, String> {
    let flags = *b.get(3).ok_or("truncated gzip header")?;
    let mut at = 10usize;
    if flags & 4 != 0 {
        at += 2 + u16_at(b, at, Little).ok_or("truncated gzip header")? as usize;
    }
    let mut string = |present: bool| -> Option<String> {
        if !present {
            return None;
        }
        let s = b.get(at..)?;
        let n = s.iter().position(|&c| c == 0)?;
        at += n + 1;
        Some(String::from_utf8_lossy(&s[..n]).into_owned())
    };
    let name = string(flags & 8 != 0).unwrap_or_else(|| "data".into());
    string(flags & 16 != 0);
    if flags & 2 != 0 {
        at += 2;
    }
    let packed = b.len().checked_sub(at + 8).ok_or("truncated gzip data")?;
    // The trailer holds the size modulo 2^32.
    let size = u32_at(b, b.len() - 4, Little).unwrap_or(0) as u64;
    Ok(Member {
        name,
        offset: at,
        packed,
        size,
        encrypted: false,
        packing: Packing::Deflate,
        crc: u32_at(b, b.len() - 8, Little),
    })
}

fn tar(b: &[u8]) -> Vec<Member> {
    let mut out = Vec::new();
    let mut at = 0usize;
    // Values from an extension header, for the next member only.
    let mut long: Option<String> = None;
    let mut real_size: Option<usize> = None;
    while let Some(h) = b.get(at..at.saturating_add(512)) {
        if h[0] == 0 || out.len() >= MAX_MEMBERS {
            break;
        }
        let size = if h[124] & 0x80 != 0 {
            u64_at(h, 128, Big) // GNU base-256 for large files
        } else {
            u64::from_str_radix(text(&h[124..136]).trim(), 8).ok()
        };
        let Some(mut size) = size.and_then(|s| usize::try_from(s).ok()) else {
            break;
        };
        let data = at + 512;
        match h[156] {
            b'L' => long = b.get(data..data.saturating_add(size)).map(text),
            b'x' => {
                let records = b.get(data..data.saturating_add(size)).unwrap_or(&[]);
                for (k, v) in pax(records) {
                    match k {
                        "path" => long = Some(v.to_string()),
                        "size" => real_size = v.parse().ok(),
                        _ => {}
                    }
                }
            }
            b'0' | 0 | b'7' => {
                size = real_size.take().unwrap_or(size);
                let prefix = if &h[257..263] == b"ustar\0" {
                    text(&h[345..500])
                } else {
                    String::new()
                };
                let short = text(&h[..100]);
                let joined = if prefix.is_empty() {
                    short
                } else {
                    format!("{prefix}/{short}")
                };
                out.push(Member::plain(long.take().unwrap_or(joined), data, size));
            }
            b'g' => {} // applies to every member; names and sizes don't
            _ => (long, real_size) = (None, None),
        }
        let Some(next) = size
            .checked_add(511)
            .and_then(|s| data.checked_add(s & !511))
        else {
            break;
        };
        at = next;
    }
    out
}

/// PAX records: `LENGTH KEY=VALUE\n`, where the length counts itself.
fn pax(mut b: &[u8]) -> Vec<(&str, &str)> {
    let mut out = Vec::new();
    while let Some(space) = b.iter().position(|&c| c == b' ') {
        let len = std::str::from_utf8(&b[..space])
            .ok()
            .and_then(|n| n.parse::<usize>().ok());
        let Some(record) = len
            .filter(|&n| n > space + 1)
            .and_then(|n| b.get(space + 1..n - 1))
        else {
            break;
        };
        if let Some(kv) = std::str::from_utf8(record)
            .ok()
            .and_then(|r| r.split_once('='))
        {
            out.push(kv);
        }
        // The newline itself may be missing from a truncated file.
        b = b.get(space + 1 + record.len() + 1..).unwrap_or(&[]);
    }
    out
}

// ---- DEFLATE (RFC 1951) ----

struct Bits<'a> {
    b: &'a [u8],
    at: usize,
    hold: u64,
    n: u32,
}

impl Bits<'_> {
    fn fill(&mut self) {
        while self.n <= 56 {
            let Some(&c) = self.b.get(self.at) else {
                return;
            };
            self.hold |= (c as u64) << self.n;
            self.at += 1;
            self.n += 8;
        }
    }

    fn take(&mut self, n: u32) -> Result<u32, String> {
        self.fill();
        if self.n < n {
            return Err("compressed data ends early".into());
        }
        let v = self.hold & ((1u64 << n) - 1);
        self.hold >>= n;
        self.n -= n;
        Ok(v as u32)
    }
}

/// Canonical Huffman decoding by code length.
struct Huffman {
    count: [u16; 16],
    symbol: Vec<u16>,
}

impl Huffman {
    fn new(lengths: &[u8]) -> Result<Huffman, String> {
        let mut count = [0u16; 16];
        for &l in lengths {
            count[l as usize] += 1;
        }
        count[0] = 0;
        // More codes than a length allows would make decoding ambiguous.
        let mut left = 1i32;
        for &c in &count[1..] {
            left = (left << 1) - c as i32;
            if left < 0 {
                return Err("invalid Huffman code in compressed data".into());
            }
        }
        let mut offset = [0u16; 16];
        for i in 1..15 {
            offset[i + 1] = offset[i] + count[i];
        }
        let mut symbol = vec![0u16; lengths.len()];
        for (s, &l) in lengths.iter().enumerate().filter(|(_, l)| **l != 0) {
            symbol[offset[l as usize] as usize] = s as u16;
            offset[l as usize] += 1;
        }
        Ok(Huffman { count, symbol })
    }

    fn decode(&self, b: &mut Bits) -> Result<u16, String> {
        b.fill();
        let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
        for len in 1..=15u32 {
            if b.n < len {
                return Err("compressed data ends early".into());
            }
            code |= (b.hold >> (len - 1) & 1) as i32;
            let count = self.count[len as usize] as i32;
            if code - count < first {
                b.hold >>= len;
                b.n -= len;
                return Ok(self.symbol[(index + code - first) as usize]);
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        Err("invalid code in compressed data".into())
    }
}

const LENGTH: [(u16, u8); 29] = [
    (3, 0),
    (4, 0),
    (5, 0),
    (6, 0),
    (7, 0),
    (8, 0),
    (9, 0),
    (10, 0),
    (11, 1),
    (13, 1),
    (15, 1),
    (17, 1),
    (19, 2),
    (23, 2),
    (27, 2),
    (31, 2),
    (35, 3),
    (43, 3),
    (51, 3),
    (59, 3),
    (67, 4),
    (83, 4),
    (99, 4),
    (115, 4),
    (131, 5),
    (163, 5),
    (195, 5),
    (227, 5),
    (258, 0),
];
const DISTANCE: [(u16, u8); 30] = [
    (1, 0),
    (2, 0),
    (3, 0),
    (4, 0),
    (5, 1),
    (7, 1),
    (9, 2),
    (13, 2),
    (17, 3),
    (25, 3),
    (33, 4),
    (49, 4),
    (65, 5),
    (97, 5),
    (129, 6),
    (193, 6),
    (257, 7),
    (385, 7),
    (513, 8),
    (769, 8),
    (1025, 9),
    (1537, 9),
    (2049, 10),
    (3073, 10),
    (4097, 11),
    (6145, 11),
    (8193, 12),
    (12289, 12),
    (16385, 13),
    (24577, 13),
];

/// Decompress raw DEFLATE data, refusing to produce more than `max` bytes.
pub fn inflate(data: &[u8], max: usize) -> Result<Vec<u8>, String> {
    let mut b = Bits {
        b: data,
        at: 0,
        hold: 0,
        n: 0,
    };
    let mut out: Vec<u8> = Vec::new();
    loop {
        let last = b.take(1)? == 1;
        match b.take(2)? {
            0 => {
                b.take(b.n % 8)?;
                let (len, check) = (b.take(16)?, b.take(16)?);
                if len != !check & 0xffff {
                    return Err("damaged stored block in compressed data".into());
                }
                if out.len() + len as usize > max {
                    return Err(format!("unpacks to more than {max} bytes"));
                }
                for _ in 0..len {
                    out.push(b.take(8)? as u8);
                }
            }
            kind @ (1 | 2) => {
                let (lit, dist) = if kind == 1 {
                    fixed()?
                } else {
                    dynamic(&mut b)?
                };
                loop {
                    let s = lit.decode(&mut b)?;
                    if out.len() >= max && s != 256 {
                        return Err(format!("unpacks to more than {max} bytes"));
                    }
                    match s {
                        0..=255 => out.push(s as u8),
                        256 => break,
                        _ => {
                            let &(base, extra) = LENGTH
                                .get(s as usize - 257)
                                .ok_or("invalid length in compressed data")?;
                            let len = base as usize + b.take(extra as u32)? as usize;
                            let &(base, extra) = DISTANCE
                                .get(dist.decode(&mut b)? as usize)
                                .ok_or("invalid distance in compressed data")?;
                            let back = base as usize + b.take(extra as u32)? as usize;
                            let from = out
                                .len()
                                .checked_sub(back)
                                .ok_or("compressed data refers before its start")?;
                            if out.len() + len > max {
                                return Err(format!("unpacks to more than {max} bytes"));
                            }
                            // Source and destination may overlap: copy forward.
                            for k in 0..len {
                                out.push(out[from + k]);
                            }
                        }
                    }
                }
            }
            _ => return Err("invalid block in compressed data".into()),
        }
        if last {
            return Ok(out);
        }
    }
}

fn fixed() -> Result<(Huffman, Huffman), String> {
    let mut l = [8u8; 288];
    l[144..256].fill(9);
    l[256..280].fill(7);
    Ok((Huffman::new(&l)?, Huffman::new(&[5u8; 30])?))
}

fn dynamic(b: &mut Bits) -> Result<(Huffman, Huffman), String> {
    const ORDER: [usize; 19] = [
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    ];
    let (nlit, ndist, ncode) = (
        b.take(5)? as usize + 257,
        b.take(5)? as usize + 1,
        b.take(4)? as usize + 4,
    );
    let mut l = [0u8; 19];
    for &i in &ORDER[..ncode] {
        l[i] = b.take(3)? as u8;
    }
    let codes = Huffman::new(&l)?;
    let mut lengths: Vec<u8> = Vec::with_capacity(nlit + ndist);
    while lengths.len() < nlit + ndist {
        let (value, repeat) = match codes.decode(b)? {
            s @ 0..=15 => (s as u8, 1),
            16 => (
                *lengths
                    .last()
                    .ok_or("invalid code lengths in compressed data")?,
                3 + b.take(2)?,
            ),
            17 => (0, 3 + b.take(3)?),
            _ => (0, 11 + b.take(7)?),
        };
        lengths.extend(std::iter::repeat(value).take(repeat as usize));
    }
    if lengths.len() > nlit + ndist || nlit > 286 || ndist > 30 {
        return Err("invalid code lengths in compressed data".into());
    }
    Ok((
        Huffman::new(&lengths[..nlit])?,
        Huffman::new(&lengths[nlit..])?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inflate_stored_fixed_and_overlapping() {
        assert_eq!(
            inflate(&[1, 3, 0, 0xfc, 0xff, b'a', b'b', b'c'], 10).unwrap(),
            b"abc"
        );
        // Fixed codes: literal 'a', then a run copied from one byte back.
        let run = [0x4b, 0x4c, 0x84, 0x01, 0x00]; // zlib, "a" * 10
        assert_eq!(inflate(&run, 100).unwrap(), b"aaaaaaaaaa");
        assert!(inflate(&run, 5).unwrap_err().contains("more than 5"));
        // zlib level 9, which chose its own (dynamic) codes.
        let squares: String = (0..80).map(|i| format!("{} ", i * i)).collect();
        let packed = [
            0x15, 0x8f, 0xd1, 0x01, 0x00, 0x31, 0x04, 0x43, 0x57, 0x31, 0x42, 0x91, 0xea, 0xd9,
            0x7f, 0xb1, 0x7b, 0xf9, 0xd2, 0x12, 0xf1, 0x72, 0x22, 0x43, 0xb1, 0x91, 0x13, 0x75,
            0xa3, 0x27, 0xb4, 0x31, 0x8a, 0x2f, 0x23, 0xcf, 0x89, 0x2c, 0xaa, 0xc4, 0x14, 0xc5,
            0x22, 0x41, 0x53, 0x97, 0xfa, 0x6d, 0x74, 0x09, 0x3d, 0xdb, 0xe8, 0x24, 0xea, 0xa7,
            0xb8, 0xb5, 0x71, 0xdf, 0xc4, 0xa0, 0x1b, 0xea, 0xe3, 0xff, 0xe8, 0x7f, 0xcc, 0x17,
            0xdd, 0x8e, 0x7d, 0x59, 0xcc, 0x83, 0x43, 0x26, 0x56, 0x69, 0xcf, 0x2c, 0xcc, 0xb3,
            0x7d, 0x45, 0x3e, 0x77, 0x7d, 0x77, 0x0c, 0x30, 0x26, 0x79, 0x10, 0xe5, 0x27, 0x33,
            0x40, 0x58, 0xc7, 0x14, 0x69, 0xe2, 0x3a, 0x1b, 0xd5, 0x47, 0x51, 0x3a, 0x09, 0x19,
            0x1b, 0x35, 0x7e, 0x3d, 0xf7, 0x3e, 0x4f, 0x17, 0x5d, 0x7b, 0xa3, 0xf1, 0x37, 0x34,
            0xe4, 0x8d, 0x5f, 0x0b, 0xe7, 0xf6, 0x8d, 0x7e, 0x5c, 0xeb, 0x8f, 0xbb, 0xbd, 0x10,
            0xe8, 0xc0, 0x22, 0x53, 0xa9, 0xe1, 0x93, 0x20, 0xd5, 0xc0, 0xac, 0xe7, 0xb4, 0x8e,
            0x71, 0x0f, 0x79, 0x6e, 0x3a, 0x70, 0x3b, 0x31, 0x93, 0xb8, 0xce, 0x7c, 0x9f, 0x5f,
            0x4b, 0x6f, 0x0e, 0x53, 0xb6, 0x32, 0x7e,
        ];
        assert_eq!(inflate(&packed, 1000).unwrap(), squares.as_bytes());
        for cut in 0..packed.len() {
            assert!(inflate(&packed[..cut], 1000).is_err(), "cut at {cut}");
        }
    }

    #[test]
    fn inflate_never_panics_on_noise() {
        let mut s = 0x9e37_79b9u32;
        for n in 0..3000usize {
            let b: Vec<u8> = (0..n % 64)
                .map(|_| {
                    s ^= s << 13;
                    s ^= s >> 17;
                    s ^= s << 5;
                    s as u8
                })
                .collect();
            let _ = inflate(&b, 1 << 16);
        }
    }

    #[test]
    fn crc32_matches_the_standard_check_value() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
    }

    fn ar_file(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut b = b"!<arch>\n".to_vec();
        for (n, d) in entries {
            b.extend(
                format!(
                    "{n:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                    0,
                    0,
                    0,
                    644,
                    d.len()
                )
                .bytes(),
            );
            b.extend(*d);
            if d.len() % 2 == 1 {
                b.push(b'\n');
            }
        }
        b
    }

    #[test]
    fn ar_names_in_every_dialect() {
        let b = ar_file(&[
            ("/", b"index"),
            ("//", b"a_rather_long_name.o/\n"),
            ("short.o/", b"one"),
            ("/0", b"two!"),
            ("#1/8", b"bsd.o\0\0\0three"),
        ]);
        let m = members(&b).unwrap();
        assert_eq!(
            m.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(),
            ["short.o", "a_rather_long_name.o", "bsd.o"]
        );
        assert_eq!(extract(&b, &m[1]).unwrap(), b"two!");
        assert_eq!(extract(&b, &m[2]).unwrap(), b"three");
        assert_eq!(open_path(b, ["short.o"].into_iter()).unwrap(), b"one");
    }

    #[test]
    fn pax_records() {
        assert_eq!(
            pax(b"16 path=a/b=c.o\n9 size=7\n"),
            [("path", "a/b=c.o"), ("size", "7")]
        );
        // Lengths that lie must not panic or loop.
        for bad in [
            &b"0 a=b\n"[..],
            b"99 a=b\n",
            b"2 ",
            b" ",
            b"x y=z\n",
            b"18446744073709551615 a=b\n",
        ] {
            assert!(pax(bad).is_empty(), "{bad:?}");
        }
    }

    #[test]
    fn lying_headers_are_errors() {
        let mut b = ar_file(&[("x.o/", b"data")]);
        let at = 8 + 48;
        b[at..at + 10].copy_from_slice(b"9999999999");
        let m = members(&b).unwrap();
        assert!(extract(&b, &m[0]).unwrap_err().contains("past the end"));
        assert!(members(b"PK\x03\x04 cut short")
            .unwrap_err()
            .contains("central directory"));
        assert!(members(b"plain").is_err());
        assert!(members(&[0x1f, 0x8b, 8, 0xff]).is_err());
    }
}
