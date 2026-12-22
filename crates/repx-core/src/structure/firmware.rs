//! Firmware formats: Intel HEX and Motorola S-records (records, checksums
//! and the memory they load), U-Boot legacy images (header and data CRCs,
//! multi-file images), UEFI firmware volumes (FFS files and their sections,
//! nested and compressed ones opened) and TE images.

use super::{be32, cstr, guid, hex, le16, le32, le64, printable, Node, MAX_ITEMS};

const MAX_DEPTH: usize = 6;

/// What kind of firmware file `b` is, if one.
pub fn kind(b: &[u8]) -> Option<&'static str> {
    if is_ihex(b) {
        Some("Intel HEX")
    } else if is_srec(b) {
        Some("Motorola S-record")
    } else if is_uimage(b) {
        Some("U-Boot image")
    } else if is_volume(b) {
        Some("UEFI firmware volume")
    } else if is_te(b) {
        Some("UEFI TE image")
    } else {
        None
    }
}

pub fn structure(b: &[u8]) -> Option<Node> {
    if is_ihex(b) {
        Some(ihex(b))
    } else if is_srec(b) {
        Some(srec(b))
    } else if is_uimage(b) {
        Some(uimage(b))
    } else if is_volume(b) {
        Some(volume(b, 0, 0))
    } else if is_te(b) {
        Some(te(b, 0))
    } else {
        None
    }
}

fn hex_line(l: &[u8]) -> bool {
    !l.is_empty() && l.iter().all(|c| c.is_ascii_hexdigit())
}

pub fn is_ihex(b: &[u8]) -> bool {
    let first = b.split(|&c| c == b'\n').next().unwrap_or(&[]);
    let first = first.strip_suffix(b"\r").unwrap_or(first);
    first.len() >= 11 && first[0] == b':' && hex_line(&first[1..]) && first.len() % 2 == 1
}

pub fn is_srec(b: &[u8]) -> bool {
    let first = b.split(|&c| c == b'\n').next().unwrap_or(&[]);
    let first = first.strip_suffix(b"\r").unwrap_or(first);
    first.len() >= 10
        && first[0] == b'S'
        && matches!(first[1], b'0'..=b'3')
        && hex_line(&first[2..])
}

fn hex_bytes(l: &[u8]) -> Option<Vec<u8>> {
    if l.len() % 2 != 0 {
        return None;
    }
    l.chunks(2)
        .map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok())
        .collect()
}

/// Loaded memory: (address, bytes), contiguous runs merged.
pub type Image = Vec<(u64, Vec<u8>)>;

fn add_data(img: &mut Image, addr: u64, data: &[u8]) {
    if let Some(last) = img.last_mut() {
        if last.0.wrapping_add(last.1.len() as u64) == addr && last.1.len() < 1 << 28 {
            last.1.extend_from_slice(data);
            return;
        }
    }
    if img.len() < 100_000 {
        img.push((addr, data.to_vec()));
    }
}

/// Read Intel HEX: the memory image, the start address, and problems.
pub fn read_ihex(b: &[u8]) -> (Image, Option<u64>, Vec<String>, [usize; 6]) {
    let (mut img, mut start, mut bad, mut counts) = (Image::new(), None, Vec::new(), [0usize; 6]);
    let mut base = 0u64;
    let mut total = 0usize;
    for (n, raw) in b.split(|&c| c == b'\n').enumerate().take(4_000_000) {
        let l = raw.strip_suffix(b"\r").unwrap_or(raw);
        if l.is_empty() {
            continue;
        }
        let Some(rec) = l
            .strip_prefix(b":")
            .and_then(hex_bytes)
            .filter(|r| r.len() >= 5)
        else {
            bad.push(format!("line {}: not a record", n + 1));
            continue;
        };
        let len = rec[0] as usize;
        if rec.len() != len + 5 {
            bad.push(format!(
                "line {}: says {len} bytes but holds {}",
                n + 1,
                rec.len() - 5
            ));
            continue;
        }
        if rec.iter().fold(0u8, |a, &x| a.wrapping_add(x)) != 0 {
            bad.push(format!("line {}: checksum is wrong", n + 1));
        }
        let addr = u16::from_be_bytes([rec[1], rec[2]]) as u64;
        let data = &rec[4..4 + len];
        let ty = rec[3];
        if let Some(c) = counts.get_mut(ty as usize) {
            *c += 1;
        }
        match ty {
            0 => {
                total += len;
                if total <= crate::container::MAX_OUTPUT {
                    add_data(&mut img, base.wrapping_add(addr), data);
                }
            }
            1 => break,
            2 if len == 2 => base = (u16::from_be_bytes([data[0], data[1]]) as u64) << 4,
            4 if len == 2 => base = (u16::from_be_bytes([data[0], data[1]]) as u64) << 16,
            3 if len == 4 => {
                start = Some(
                    ((u16::from_be_bytes([data[0], data[1]]) as u64) << 4)
                        + u16::from_be_bytes([data[2], data[3]]) as u64,
                )
            }
            5 if len == 4 => {
                start = Some(u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as u64)
            }
            _ => bad.push(format!("line {}: record type {ty} with {len} bytes", n + 1)),
        }
    }
    (img, start, bad, counts)
}

/// Read S-records: the memory image, the start address, the header, problems.
pub fn read_srec(b: &[u8]) -> (Image, Option<u64>, String, Vec<String>, [usize; 10]) {
    let (mut img, mut start, mut head, mut bad, mut counts) =
        (Image::new(), None, String::new(), Vec::new(), [0usize; 10]);
    let mut total = 0usize;
    let mut data_records = 0usize;
    for (n, raw) in b.split(|&c| c == b'\n').enumerate().take(4_000_000) {
        let l = raw.strip_suffix(b"\r").unwrap_or(raw);
        if l.is_empty() {
            continue;
        }
        let (Some(&b'S'), Some(&t)) = (l.first(), l.get(1)) else {
            bad.push(format!("line {}: not a record", n + 1));
            continue;
        };
        let Some(rec) = hex_bytes(&l[2..]).filter(|r| !r.is_empty()) else {
            bad.push(format!("line {}: not hex", n + 1));
            continue;
        };
        let count = rec[0] as usize;
        if rec.len() != count + 1 {
            bad.push(format!(
                "line {}: says {count} bytes but holds {}",
                n + 1,
                rec.len() - 1
            ));
            continue;
        }
        if rec.iter().fold(0u8, |a, &x| a.wrapping_add(x)) != 0xff {
            bad.push(format!("line {}: checksum is wrong", n + 1));
        }
        let t = t.wrapping_sub(b'0');
        if let Some(c) = counts.get_mut(t as usize) {
            *c += 1;
        }
        let alen = match t {
            0 | 1 | 5 | 9 => 2,
            2 | 6 | 8 => 3,
            3 | 7 => 4,
            _ => {
                bad.push(format!("line {}: record type S{t}", n + 1));
                continue;
            }
        };
        if count < alen + 1 {
            bad.push(format!("line {}: too short", n + 1));
            continue;
        }
        let addr = rec[1..1 + alen]
            .iter()
            .fold(0u64, |a, &x| a << 8 | x as u64);
        let data = &rec[1 + alen..rec.len() - 1];
        match t {
            0 => head = String::from_utf8_lossy(data).into_owned(),
            1..=3 => {
                data_records += 1;
                total += data.len();
                if total <= crate::container::MAX_OUTPUT {
                    add_data(&mut img, addr, data);
                }
            }
            5 | 6 => {
                if addr as usize != data_records {
                    bad.push(format!(
                        "line {}: counts {addr} data records, the file has {data_records}",
                        n + 1
                    ));
                }
            }
            _ => start = Some(addr),
        }
    }
    (img, start, head, bad, counts)
}

fn regions(img: &Image) -> Node {
    let total: usize = img.iter().map(|r| r.1.len()).sum();
    let mut n = Node::field("Memory", format!("{total} bytes in {} regions", img.len()));
    for (a, d) in img.iter().take(MAX_ITEMS) {
        n.add(
            format!("0x{a:08x}"),
            format!(
                "{} bytes, to 0x{:08x}",
                d.len(),
                a.wrapping_add(d.len() as u64)
            ),
        );
    }
    n
}

fn ihex(b: &[u8]) -> Node {
    let (img, start, bad, counts) = read_ihex(b);
    let mut root = Node::field("Intel HEX", "").at(0, b.len());
    let names = [
        "data",
        "end of file",
        "extended segment address",
        "start segment address",
        "extended linear address",
        "start linear address",
    ];
    let mut r = Node::field("Records", counts.iter().sum::<usize>().to_string());
    for (k, name) in names.iter().enumerate() {
        if counts[k] > 0 {
            r.add(*name, counts[k].to_string());
        }
    }
    root.push(r);
    root.push(regions(&img));
    if let Some(s) = start {
        root.add("Start address", hex(s));
    }
    for p in bad.iter().take(64) {
        root.warn("Problem", p.clone());
    }
    root.value = format!(
        "{} bytes{}",
        img.iter().map(|r| r.1.len()).sum::<usize>(),
        if bad.is_empty() {
            ", every checksum right".to_string()
        } else {
            format!(", {} problems", bad.len())
        }
    );
    root
}

fn srec(b: &[u8]) -> Node {
    let (img, start, head, bad, counts) = read_srec(b);
    let mut root = Node::field("Motorola S-record", "").at(0, b.len());
    if !head.is_empty() {
        root.add("Header", printable(&head));
    }
    let mut r = Node::field("Records", counts.iter().sum::<usize>().to_string());
    for (k, c) in counts.iter().enumerate() {
        if *c > 0 {
            r.add(format!("S{k}"), c.to_string());
        }
    }
    root.push(r);
    root.push(regions(&img));
    if let Some(s) = start {
        root.add("Start address", hex(s));
    }
    for p in bad.iter().take(64) {
        root.warn("Problem", p.clone());
    }
    root.value = format!(
        "{} bytes{}",
        img.iter().map(|r| r.1.len()).sum::<usize>(),
        if bad.is_empty() {
            ", every checksum right".to_string()
        } else {
            format!(", {} problems", bad.len())
        }
    );
    root
}

/// The flat image a HEX or S-record file loads, from its lowest address.
pub fn flatten(img: &Image) -> Result<(u64, Vec<u8>), String> {
    let lo = img.iter().map(|r| r.0).min().ok_or("it loads nothing")?;
    let hi = img
        .iter()
        .map(|r| r.0.saturating_add(r.1.len() as u64))
        .max()
        .unwrap_or(lo);
    let span = usize::try_from(hi - lo).map_err(|_| "too large")?;
    if span > 64 << 20 {
        return Err(format!(
            "its regions span {span} bytes; extract them one at a time instead"
        ));
    }
    let mut out = vec![0xffu8; span];
    for (a, d) in img {
        let o = (a - lo) as usize;
        out[o..o + d.len()].copy_from_slice(d);
    }
    Ok((lo, out))
}

// ---- U-Boot ----

const UIMAGE: u64 = super::masked(&[0x27, 0x05, 0x19, 0x56]);

pub fn is_uimage(b: &[u8]) -> bool {
    super::has_magic(b, 0, UIMAGE, 4) && b.len() >= 64
}

fn uboot_os(v: u8) -> &'static str {
    match v {
        1 => "OpenBSD",
        2 => "NetBSD",
        3 => "FreeBSD",
        4 => "4.4BSD",
        5 => "Linux",
        6 => "SVR4",
        8 => "Solaris",
        9 => "Irix",
        14 => "VxWorks",
        16 => "QNX",
        17 => "U-Boot",
        18 => "RTEMS",
        21 => "INTEGRITY",
        23 => "Plan 9",
        25 => "ARM Trusted Firmware",
        26 => "Trusted Execution Environment",
        27 => "OpenSBI",
        28 => "EFI",
        _ => "other",
    }
}

fn uboot_arch(v: u8) -> &'static str {
    match v {
        1 => "Alpha",
        2 => "ARM",
        3 => "x86",
        4 => "IA-64",
        5 => "MIPS",
        6 => "MIPS64",
        7 => "PowerPC",
        8 => "S/390",
        9 => "SuperH",
        10 => "SPARC",
        11 => "SPARC64",
        12 => "m68k",
        14 => "MicroBlaze",
        15 => "Nios II",
        16 => "Blackfin",
        17 => "AVR32",
        19 => "sandbox",
        20 => "NDS32",
        21 => "OpenRISC",
        22 => "ARM64",
        23 => "ARC",
        24 => "x86-64",
        25 => "Xtensa",
        26 => "RISC-V",
        _ => "other",
    }
}

fn uboot_type(v: u8) -> &'static str {
    match v {
        1 => "standalone program",
        2 => "kernel",
        3 => "ramdisk",
        4 => "multi-file",
        5 => "firmware",
        6 => "script",
        7 => "filesystem",
        8 => "flat device tree",
        9 => "Kirkwood boot image",
        14 => "kernel (no load address)",
        _ => "other",
    }
}

/// The parts of a multi-file image, or the one payload: (offset, size).
pub fn uimage_parts(b: &[u8]) -> Vec<(usize, usize)> {
    let size = be32(b, 12).unwrap_or(0) as usize;
    if b.get(30) != Some(&4) {
        return vec![(64, size.min(b.len().saturating_sub(64)))];
    }
    let mut sizes = Vec::new();
    let mut at = 64;
    while let Some(s) = be32(b, at) {
        at += 4;
        if s == 0 || sizes.len() >= 256 {
            break;
        }
        sizes.push(s as usize);
    }
    let mut out = Vec::new();
    for s in sizes {
        out.push((at, s.min(b.len().saturating_sub(at))));
        at = at.saturating_add(s.div_ceil(4) * 4);
    }
    out
}

fn uimage(b: &[u8]) -> Node {
    let g = |o: usize| be32(b, o).unwrap_or(0);
    let name = cstr(b, 32, 32).unwrap_or_default();
    let mut root = Node::field("U-Boot image", printable(&name)).at(0, b.len());
    let mut h = Node::new("Header").at(0, 64);
    let mut head = b[..64].to_vec();
    head[4..8].fill(0);
    let hcrc = crate::container::crc32(&head);
    if hcrc == g(4) {
        h.add_at("Header CRC", format!("0x{:08x} (matches)", g(4)), 4, 4);
    } else {
        h.push(
            Node::problem(
                "Header CRC",
                format!("0x{:08x}, but the header's is 0x{hcrc:08x}", g(4)),
            )
            .at(4, 4),
        );
    }
    h.add_at("Created", super::date(g(8) as u64), 8, 4);
    h.add_at("Data size", g(12).to_string(), 12, 4);
    h.add_at("Load address", hex(g(16)), 16, 4);
    h.add_at("Entry point", hex(g(20)), 20, 4);
    let (os, arch, ty, comp) = (b[28], b[29], b[30], b[31]);
    h.add_at("OS", format!("{os} ({})", uboot_os(os)), 28, 1);
    h.add_at(
        "Architecture",
        format!("{arch} ({})", uboot_arch(arch)),
        29,
        1,
    );
    h.add_at("Type", format!("{ty} ({})", uboot_type(ty)), 30, 1);
    h.add_at(
        "Compression",
        match comp {
            0 => "none".into(),
            1 => "gzip".into(),
            2 => "bzip2".into(),
            3 => "LZMA".into(),
            4 => "LZO".into(),
            5 => "LZ4".into(),
            6 => "Zstandard".into(),
            c => c.to_string(),
        },
        31,
        1,
    );
    h.add_at("Name", printable(&name), 32, 32);
    root.push(h);
    let size = g(12) as usize;
    match b.get(64..64usize.saturating_add(size)) {
        Some(d) => {
            let dcrc = crate::container::crc32(d);
            if dcrc == g(24) {
                root.add("Data CRC", format!("0x{:08x} (matches)", g(24)));
            } else {
                root.warn(
                    "Data CRC",
                    format!("0x{:08x}, but the data's is 0x{dcrc:08x}", g(24)),
                );
            }
        }
        None => root.warn("Data", "runs past the end of the file"),
    }
    let parts = uimage_parts(b);
    let mut p = Node::field("Parts", parts.len().to_string());
    for (k, (o, s)) in parts.iter().enumerate() {
        let what = b.get(*o..o + s).and_then(super::kind).unwrap_or("data");
        p.push(Node::field(format!("Part {k}"), format!("{s} bytes, {what}")).at(*o, *s));
    }
    root.push(p);
    root
}

// ---- UEFI ----

const FVH: u64 = super::masked(b"_FVH");

pub fn is_volume(b: &[u8]) -> bool {
    super::has_magic(b, 0x28, FVH, 4)
}

pub fn is_te(b: &[u8]) -> bool {
    b.starts_with(b"VZ") && b.len() >= 40 && le16(b, 2).is_some_and(|m| m != 0)
}

fn guid_name(g: &str) -> Option<&'static str> {
    Some(match g {
        "8C8CE578-8A3D-4F1C-9935-896185C32DD3" => "firmware file system 2",
        "5473C07A-3DCB-4DCA-BD6F-1E9689E7349A" => "firmware file system 3",
        "7A9354D9-0468-444A-81CE-0BF617D890DF" => "firmware file system",
        "EE4E5898-3914-4259-9D6E-DC7BD79403CF" => "LZMA compressed",
        "D42AE6BD-1352-4BFB-909A-CA72A6EAE889" => "LZMA F86 compressed",
        "A31280AD-481E-41B6-95E8-127F4C984779" => "Tiano compressed",
        "FC1BCDB0-7D31-49AA-936A-A4600D9DD083" => "CRC32 guided",
        "0F9D89E8-9259-4F76-A5AF-0C89E34023DF" => "signed (PKCS #7)",
        _ => return None,
    })
}

fn guid_text(b: &[u8], o: usize) -> String {
    let g = guid(b, o).unwrap_or_default();
    match guid_name(&g) {
        Some(n) => format!("{g} ({n})"),
        None => g,
    }
}

fn file_type(t: u8) -> &'static str {
    match t {
        0x01 => "raw",
        0x02 => "freeform",
        0x03 => "SEC core",
        0x04 => "PEI core",
        0x05 => "DXE core",
        0x06 => "PEIM",
        0x07 => "DXE driver",
        0x08 => "combined PEIM and driver",
        0x09 => "application",
        0x0a => "SMM driver",
        0x0b => "firmware volume image",
        0x0c => "combined SMM and DXE driver",
        0x0d => "SMM core",
        0x0e => "standalone MM driver",
        0x0f => "standalone MM core",
        0xf0 => "pad",
        _ => "other",
    }
}

fn section_type(t: u8) -> &'static str {
    match t {
        0x01 => "compression",
        0x02 => "GUID defined",
        0x03 => "disposable",
        0x10 => "PE32",
        0x11 => "PIC",
        0x12 => "TE",
        0x13 => "DXE dependency",
        0x14 => "version",
        0x15 => "user interface",
        0x16 => "16-bit compatibility",
        0x17 => "firmware volume image",
        0x18 => "freeform subtype GUID",
        0x19 => "raw",
        0x1b => "PEI dependency",
        0x1c => "MM dependency",
        _ => "other",
    }
}

/// A firmware volume at `base` in the file.
fn volume(b: &[u8], base: usize, depth: usize) -> Node {
    let len = le64(b, base + 0x20).unwrap_or(0);
    let hlen = le16(b, base + 0x30).unwrap_or(0) as usize;
    let size = usize::try_from(len)
        .unwrap_or(usize::MAX)
        .min(b.len() - base.min(b.len()));
    let mut n = Node::field("Firmware volume", guid_text(b, base + 0x10)).at(base, size);
    n.add_at("Length", len.to_string(), base + 0x20, 8);
    n.add_at(
        "Attributes",
        hex(le32(b, base + 0x2c).unwrap_or(0)),
        base + 0x2c,
        4,
    );
    n.add_at("Header length", hlen.to_string(), base + 0x30, 2);
    let words: u32 = (0..hlen / 2)
        .map(|k| le16(b, base + 2 * k).unwrap_or(0) as u32)
        .fold(0u32, |a, w| a.wrapping_add(w));
    if words & 0xffff == 0 && hlen > 0 {
        n.add_at("Checksum", "the header sums to zero", base + 0x32, 2);
    } else {
        n.push(Node::problem("Checksum", "the header doesn't sum to zero").at(base + 0x32, 2));
    }
    n.add(
        "Revision",
        b.get(base + 0x37).copied().unwrap_or(0).to_string(),
    );
    let erase = le32(b, base + 0x2c).unwrap_or(0) & 0x800 != 0;
    let mut at = base + hlen;
    let ext = le16(b, base + 0x34).unwrap_or(0) as usize;
    if ext != 0 {
        n.add(
            "Extended header",
            format!("name {}", guid_text(b, base + ext)),
        );
        at = at.max(base + ext + le32(b, base + ext + 16).unwrap_or(0) as usize);
    }
    let end = base.saturating_add(size);
    let mut files = Node::new("Files");
    while at + 24 <= end && files.children.len() < MAX_ITEMS {
        at = (at - base).div_ceil(8) * 8 + base;
        if at + 24 > end {
            break;
        }
        // Free space is erased flash.
        if b[at..at + 24]
            .iter()
            .all(|&c| c == if erase { 0xff } else { 0 })
        {
            files.add("Free space", format!("{} bytes", end - at));
            break;
        }
        let ty = b[at + 18];
        let attrs = b[at + 19];
        let mut fsize = (le32(b, at + 20).unwrap_or(0) & 0xff_ffff) as usize;
        let mut hsize = 24;
        if attrs & 1 != 0 {
            fsize = le64(b, at + 24).unwrap_or(0) as usize;
            hsize = 32;
        }
        if fsize < hsize || at + fsize > end {
            files.warn("File", format!("at 0x{at:x} has a bad size {fsize}"));
            break;
        }
        let mut f = Node::field(
            guid(b, at).unwrap_or_default(),
            format!("{}, {fsize} bytes", file_type(ty)),
        )
        .at(at, fsize);
        let mut sum = b[at..at + hsize]
            .iter()
            .fold(0u8, |a, &c| a.wrapping_add(c));
        sum = sum.wrapping_sub(b[at + 17]).wrapping_sub(b[at + 23]);
        if sum == 0 {
            f.add("Header checksum", "right");
        } else {
            f.warn("Header checksum", format!("off by 0x{sum:02x}"));
        }
        if ty != 0xf0 {
            let mut secs = Node::new("Sections");
            sections(b, at + hsize, at + fsize, depth, &mut secs);
            if let Some(name) = secs.find("user interface").map(|s| s.value.clone()) {
                f.value = format!("{name}: {}", f.value);
            }
            f.push(secs);
        }
        files.push(f);
        at += fsize;
    }
    files.value = files.children.len().to_string();
    n.push(files);
    n
}

fn sections(b: &[u8], mut at: usize, end: usize, depth: usize, out: &mut Node) {
    while at + 4 <= end && out.children.len() < 1024 {
        at = at.div_ceil(4) * 4;
        if at + 4 > end {
            break;
        }
        let mut size = (le32(b, at).unwrap_or(0) & 0xff_ffff) as usize;
        let ty = b[at + 3];
        let mut h = 4;
        if size == 0xff_ffff {
            size = le32(b, at + 4).unwrap_or(0) as usize;
            h = 8;
        }
        if size < h || at + size > end {
            out.warn("Section", format!("at 0x{at:x} has a bad size {size}"));
            return;
        }
        let body = &b[at + h..at + size];
        let mut s = Node::field(section_type(ty), format!("{size} bytes")).at(at, size);
        match ty {
            0x15 => s.value = printable(&super::utf16z(body, 0, 256).0),
            0x14 => {
                s.value = format!(
                    "{} (build {})",
                    printable(&super::utf16z(body, 2, 256).0),
                    le16(body, 0).unwrap_or(0)
                )
            }
            0x10 => {
                let pe = super::pe::structure(body);
                s.value = format!("{size} bytes, {}", pe.value);
                if depth < MAX_DEPTH {
                    s.push(summary(pe, at + h));
                }
            }
            0x12 => {
                let t = te(body, at + h);
                s.value = format!("{size} bytes, {}", t.value);
                s.push(t);
            }
            0x17 if depth < MAX_DEPTH => {
                if is_volume(body) {
                    s.push(shift(volume(body, 0, depth + 1), at + h));
                }
            }
            0x01 if depth < MAX_DEPTH => {
                let kind = body.get(4).copied().unwrap_or(0);
                s.value = format!(
                    "{} bytes unpacked, {}",
                    le32(body, 0).unwrap_or(0),
                    match kind {
                        0 => "not compressed",
                        1 => "EFI (Tiano) compressed; not opened",
                        _ => "unknown compression",
                    }
                );
                if kind == 0 {
                    sections(b, at + h + 5, at + size, depth + 1, &mut s);
                }
            }
            0x02 if depth < MAX_DEPTH => {
                let g = guid(body, 0).unwrap_or_default();
                let off = le16(body, 16).unwrap_or(0) as usize;
                s.value = guid_text(body, 0);
                let data = body.get(off.saturating_sub(h)..).unwrap_or(&[]);
                if g == "EE4E5898-3914-4259-9D6E-DC7BD79403CF" {
                    match crate::compress::lzma::decompress_alone(data, 64 << 20) {
                        Ok(inner) => {
                            let mut nested =
                                Node::field("Decompressed", format!("{} bytes", inner.len()));
                            sections(&inner, 0, inner.len(), depth + 1, &mut nested);
                            // Offsets into the unpacked bytes aren't file offsets.
                            s.push(unplace(nested));
                        }
                        Err(e) => s.warn("Decompressed", e),
                    }
                } else if guid_name(&g).is_none() || g.starts_with("FC1BCDB0") {
                    sections(b, at + off, at + size, depth + 1, &mut s);
                }
            }
            0x19 => s.add("Contents", super::hexdump(body, 24)),
            _ => {}
        }
        out.push(s);
        at += size;
    }
}

/// A PE section's headline facts, not its whole tree.
fn summary(pe: Node, base: usize) -> Node {
    let mut n = Node::field("PE image", pe.value.clone());
    for k in [
        "File header",
        "Optional header",
        "Section table",
        "Debug directory",
    ] {
        if let Some(c) = pe.get(k) {
            n.push(shift(c.clone(), base));
        }
    }
    n
}

/// Drop a tree's offsets: it was read from bytes that aren't in the file.
fn unplace(mut n: Node) -> Node {
    n.off = None;
    n.size = None;
    n.children = n.children.into_iter().map(unplace).collect();
    n
}

/// Move a tree's offsets by `by`, for one read out of a nested buffer.
fn shift(mut n: Node, by: usize) -> Node {
    if let Some(o) = n.off.as_mut() {
        *o = o.saturating_add(by as u64);
    }
    n.children = n.children.into_iter().map(|c| shift(c, by)).collect();
    n
}

/// A TE image: the PE that EDK2 strips to a small header.
pub fn te(b: &[u8], base: usize) -> Node {
    let g16 = |o: usize| le16(b, o).unwrap_or(0);
    let g32 = |o: usize| le32(b, o).unwrap_or(0);
    let machine = g16(2);
    let nsect = b.get(4).copied().unwrap_or(0) as usize;
    let stripped = g16(6) as usize;
    let mut n = Node::field(
        "TE image",
        format!("{}, {nsect} sections", super::pe::machine_name(machine)),
    )
    .at(base, b.len());
    let mut h = Node::new("Header").at(base, 40);
    h.add(
        "Machine",
        format!("0x{machine:04x} ({})", super::pe::machine_name(machine)),
    );
    h.add("Subsystem", b.get(5).copied().unwrap_or(0).to_string());
    h.add("StrippedSize", hex(stripped as u64));
    h.add("AddressOfEntryPoint", hex(g32(8)));
    h.add("BaseOfCode", hex(g32(12)));
    h.add("ImageBase", hex(le64(b, 16).unwrap_or(0)));
    h.add("Relocations", format!("0x{:x}, {} bytes", g32(24), g32(28)));
    h.add("Debug", format!("0x{:x}, {} bytes", g32(32), g32(36)));
    n.push(h);
    // A file offset in the original PE is here minus what was stripped.
    let adjust = |o: u32| (o as usize + 40).checked_sub(stripped);
    let mut secs = Vec::new();
    let mut st = Node::field("Sections", nsect.to_string());
    for k in 0..nsect.min(96) {
        let o = 40 + 40 * k;
        let (Some(name), Some(vs), Some(va), Some(rs), Some(rp)) = (
            super::cstr(b, o, 8),
            le32(b, o + 8),
            le32(b, o + 12),
            le32(b, o + 16),
            le32(b, o + 20),
        ) else {
            st.warn("Section", "cut short");
            break;
        };
        st.push(
            Node::field(name.clone(), format!("RVA 0x{va:x}, {vs} bytes"))
                .at(base + o, 40)
                .with(Node::field(
                    "Data",
                    format!("{rs} bytes at 0x{:x}", adjust(rp).unwrap_or(0)),
                )),
        );
        secs.push((va, vs.max(rs), rp));
    }
    n.push(st);
    let at = |rva: u32| -> Option<usize> {
        secs.iter()
            .find(|s| rva >= s.0 && rva - s.0 < s.1)
            .and_then(|s| adjust(s.2.checked_add(rva - s.0)?))
    };
    if g32(24) != 0 {
        if let Some(o) = at(g32(24)) {
            let end = (o + g32(28) as usize).min(b.len());
            let mut r = Node::field("Base relocations", "").at(base + o, end.saturating_sub(o));
            let mut p = o;
            let mut count = 0;
            while p + 8 <= end && count < 100_000 {
                let bs = le32(b, p + 4).unwrap_or(0) as usize;
                if bs < 8 {
                    break;
                }
                count += (bs - 8) / 2;
                r.add(
                    format!("Page 0x{:x}", le32(b, p).unwrap_or(0)),
                    format!("{} entries", (bs - 8) / 2),
                );
                p += bs;
            }
            r.value = format!("{count} entries");
            n.push(r);
        }
    }
    if g32(32) != 0 {
        if let Some(o) = at(g32(32)) {
            let mut d = Node::field("Debug directory", "").at(base + o, g32(36));
            for k in 0..(g32(36) as usize / 28).min(16) {
                let e = o + 28 * k;
                let (ty, size, ptr) = (g32(e + 12), g32(e + 16) as usize, g32(e + 24));
                if ty == 2 {
                    if let Some(p) = adjust(ptr) {
                        let cv = super::pe::codeview(b, p, size);
                        d.value = cv.value.clone();
                        d.push(shift(cv, base));
                    }
                }
            }
            n.push(d);
        }
    }
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_records_checksums_and_bases() {
        let f = b":020000040800F2\n:0400000001020304F2\n:0400000508000015DA\n:00000001FF\n";
        let (img, start, bad, counts) = read_ihex(f);
        assert!(bad.is_empty(), "{bad:?}");
        assert_eq!(img, vec![(0x0800_0000, vec![1, 2, 3, 4])]);
        assert_eq!(start, Some(0x0800_0015));
        assert_eq!(counts[4], 1);
        let (_, _, bad, _) = read_ihex(b":0400000001020304F3\n");
        assert_eq!(bad, ["line 1: checksum is wrong"]);
        let (img, start, head, bad, _) =
            read_srec(b"S00600004844521B\nS107000001020304EE\nS5030001FB\nS9030000FC\n");
        assert!(bad.is_empty(), "{bad:?}");
        assert_eq!(
            (img, start, head.as_str()),
            (vec![(0, vec![1, 2, 3, 4])], Some(0), "HDR")
        );
    }
}
