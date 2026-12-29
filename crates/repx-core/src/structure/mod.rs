//! File structure: every header, table and record a format defines, as a tree.
//!
//! [`parse`](crate::parse) normalizes a program into sections, symbols and
//! imports. This module keeps what that throws away: each structure as the
//! format lays it out, with its file offset and size, so an analyst can see
//! the Rich header of a PE, the chained fixups of a Mach-O or the CFA rules of
//! an ELF, and so the GUI can draw a "File structure" panel.
//!
//! Everything here reads untrusted bytes. Reads are bounds-checked, counts are
//! capped ([`MAX_ITEMS`] per list) and recursion is bounded, so hostile input
//! gives a partial tree whose problems are marked, never a panic.

use crate::Json;
use core::fmt::Write as _;

pub mod android;
pub mod axml;
pub mod cfi;
pub mod coff;
pub mod der;
pub mod dex;
pub mod dotnet;
pub mod dyld_cache;
pub mod elf;
pub mod elf_reloc;
pub mod firmware;
pub mod java;
pub mod macho;
pub mod minidump;
pub mod objc;
pub mod pe;
pub mod png;
pub mod resources;

/// The most entries any one list shows; the rest are counted.
pub const MAX_ITEMS: usize = 5000;

/// One structure, field or record of a file.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Node {
    pub name: String,
    /// The value, or a one-line summary of what is below.
    pub value: String,
    /// Where it is in the file, when it is in the file.
    pub off: Option<u64>,
    pub size: Option<u64>,
    /// A block of text: a manifest, version strings, disassembly.
    pub text: Option<String>,
    /// An image, as PNG: an icon or a bitmap.
    pub png: Option<Vec<u8>>,
    /// Something is wrong here: a bad checksum, a table cut short.
    pub warn: bool,
    pub children: Vec<Node>,
}

impl Node {
    pub fn new(name: impl Into<String>) -> Node {
        Node {
            name: name.into(),
            ..Node::default()
        }
    }

    /// A named value.
    pub fn field(name: impl Into<String>, value: impl Into<String>) -> Node {
        Node {
            name: name.into(),
            value: value.into(),
            ..Node::default()
        }
    }

    /// A problem, marked so the reader sees it.
    pub fn problem(name: impl Into<String>, value: impl Into<String>) -> Node {
        Node {
            warn: true,
            ..Node::field(name, value)
        }
    }

    /// Place it in the file.
    pub fn at(mut self, off: impl TryInto<u64>, size: impl TryInto<u64>) -> Node {
        self.off = off.try_into().ok();
        self.size = size.try_into().ok();
        self
    }

    pub fn val(mut self, v: impl Into<String>) -> Node {
        self.value = v.into();
        self
    }

    pub fn with(mut self, child: Node) -> Node {
        self.children.push(child);
        self
    }

    pub fn text(mut self, t: impl Into<String>) -> Node {
        self.text = Some(t.into());
        self
    }

    pub fn push(&mut self, child: Node) {
        self.children.push(child);
    }

    /// Add a named value.
    pub fn add(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.children.push(Node::field(name, value));
    }

    /// Add a named value at a place in the file.
    pub fn add_at(&mut self, name: &str, value: impl Into<String>, off: usize, size: usize) {
        self.children.push(Node::field(name, value).at(off, size));
    }

    /// Mark a problem.
    pub fn warn(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.children.push(Node::problem(name, value));
    }

    /// Say a list was cut at [`MAX_ITEMS`] when it was.
    pub fn capped(&mut self, total: usize) {
        if total > MAX_ITEMS {
            self.warn("…", format!("{} more not shown", total - MAX_ITEMS));
        }
    }

    /// The child at a `/`-separated path of names.
    pub fn get(&self, path: &str) -> Option<&Node> {
        let mut n = self;
        for part in path.split('/') {
            n = n.children.iter().find(|c| c.name == part)?;
        }
        Some(n)
    }

    /// The first node anywhere below with this name.
    pub fn find(&self, name: &str) -> Option<&Node> {
        self.children
            .iter()
            .find(|c| c.name == name)
            .or_else(|| self.children.iter().find_map(|c| c.find(name)))
    }

    /// Every node below with this name, in order.
    pub fn find_all<'a>(&'a self, name: &str, out: &mut Vec<&'a Node>) {
        for c in &self.children {
            if c.name == name {
                out.push(c);
            }
            c.find_all(name, out);
        }
    }

    /// The value of the child at `path`, or "".
    pub fn value_of(&self, path: &str) -> &str {
        self.get(path).map_or("", |n| n.value.as_str())
    }

    /// How many nodes, this one included.
    pub fn count(&self) -> usize {
        1 + self.children.iter().map(Node::count).sum::<usize>()
    }

    /// Whether any node below is marked as a problem.
    pub fn any_warn(&self) -> bool {
        self.warn || self.children.iter().any(Node::any_warn)
    }

    pub fn to_json(&self) -> Json {
        let mut f = vec![
            ("name".to_string(), Json::str(self.name.clone())),
            ("value".to_string(), Json::str(self.value.clone())),
        ];
        if let Some(o) = self.off {
            f.push(("off".into(), Json::str(format!("0x{o:x}"))));
        }
        if let Some(s) = self.size {
            f.push(("size".into(), Json::U64(s)));
        }
        if let Some(t) = &self.text {
            f.push(("text".into(), Json::str(t.clone())));
        }
        if let Some(p) = &self.png {
            f.push(("png".into(), Json::str(base64(p))));
        }
        if self.warn {
            f.push(("warn".into(), Json::Bool(true)));
        }
        if !self.children.is_empty() {
            f.push((
                "children".into(),
                Json::Array(self.children.iter().map(Node::to_json).collect()),
            ));
        }
        Json::Object(f)
    }

    /// The tree as indented text, one node a line.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        self.write_text(0, &mut out);
        out
    }

    fn write_text(&self, depth: usize, out: &mut String) {
        let pad = "  ".repeat(depth);
        let _ = write!(out, "{pad}{}", self.name);
        if !self.value.is_empty() {
            let _ = write!(out, "  {}", self.value);
        }
        if let Some(o) = self.off {
            let _ = write!(out, "  @0x{o:x}");
            if let Some(s) = self.size {
                let _ = write!(out, "+0x{s:x}");
            }
        }
        if self.warn {
            out.push_str("  (!)");
        }
        out.push('\n');
        if let Some(t) = &self.text {
            for line in t.lines() {
                let _ = writeln!(out, "{pad}  │ {line}");
            }
        }
        if let Some(p) = &self.png {
            let _ = writeln!(out, "{pad}  │ PNG image, {} bytes", p.len());
        }
        for c in &self.children {
            c.write_text(depth + 1, out);
        }
    }
}

/// Base64, standard alphabet with padding. The alphabet is computed, not
/// stored: `repx id` looks for it in files.
pub fn base64(b: &[u8]) -> String {
    fn sym(v: u32) -> char {
        let v = v as u8;
        (match v {
            0..=25 => b'A' + v,
            26..=51 => b'a' + v - 26,
            52..=61 => b'0' + v - 52,
            62 => b'+',
            _ => b'/',
        }) as char
    }
    let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        s.push(sym(n >> 18 & 63));
        s.push(sym(n >> 12 & 63));
        s.push(if c.len() > 1 { sym(n >> 6 & 63) } else { '=' });
        s.push(if c.len() > 2 { sym(n & 63) } else { '=' });
    }
    s
}

// ---- magic numbers ----

/// Magic numbers that `repx id` searches files for are kept XOR-masked here,
/// so repX's own binary doesn't hold them (an x86 `cmp eax, imm32` would).
pub(crate) const MAGIC_MASK: u64 = 0x6d5a_9c3e_a5c3_5a96;

/// The masked form of up to eight magic bytes, for a `const`.
pub(crate) const fn masked(magic: &[u8]) -> u64 {
    let mut v = [0u8; 8];
    let mut i = 0;
    while i < magic.len() && i < 8 {
        v[i] = magic[i];
        i += 1;
    }
    u64::from_le_bytes(v) ^ MAGIC_MASK
}

/// Whether `b` has the first `n` bytes of a [`masked`] magic at `at`.
#[inline]
pub(crate) fn has_magic(b: &[u8], at: usize, magic: u64, n: usize) -> bool {
    let want = (magic ^ std::hint::black_box(MAGIC_MASK)).to_le_bytes();
    n <= 8
        && at
            .checked_add(n)
            .is_some_and(|e| b.get(at..e) == Some(&want[..n]))
}

// ---- reads ----

pub(crate) fn le16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        b.get(o..o.checked_add(2)?)?.try_into().ok()?,
    ))
}
pub(crate) fn le32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        b.get(o..o.checked_add(4)?)?.try_into().ok()?,
    ))
}
pub(crate) fn le64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        b.get(o..o.checked_add(8)?)?.try_into().ok()?,
    ))
}
pub(crate) fn be16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_be_bytes(
        b.get(o..o.checked_add(2)?)?.try_into().ok()?,
    ))
}
pub(crate) fn be32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_be_bytes(
        b.get(o..o.checked_add(4)?)?.try_into().ok()?,
    ))
}
pub(crate) fn be64(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_be_bytes(
        b.get(o..o.checked_add(8)?)?.try_into().ok()?,
    ))
}

/// `n` bytes at `o`.
pub(crate) fn bytes(b: &[u8], o: usize, n: usize) -> Option<&[u8]> {
    b.get(o..o.checked_add(n)?)
}

/// A NUL-terminated string of at most `max` bytes.
pub(crate) fn cstr(b: &[u8], o: usize, max: usize) -> Option<String> {
    let rest = b.get(o..)?;
    let rest = &rest[..rest.len().min(max)];
    let end = rest.iter().position(|&c| c == 0).unwrap_or(rest.len());
    Some(String::from_utf8_lossy(&rest[..end]).into_owned())
}

/// UTF-16LE code units, stopping at a NUL or after `max` units.
pub(crate) fn utf16z(b: &[u8], o: usize, max: usize) -> (String, usize) {
    let mut units = Vec::new();
    let mut at = o;
    while units.len() < max {
        match le16(b, at) {
            Some(0) => {
                at += 2;
                break;
            }
            Some(u) => {
                units.push(u);
                at += 2;
            }
            None => break,
        }
    }
    (String::from_utf16_lossy(&units), at - o)
}

/// `n` UTF-16LE code units.
pub(crate) fn utf16n(b: &[u8], o: usize, n: usize) -> Option<String> {
    let s = bytes(b, o, n.checked_mul(2)?)?;
    let units: Vec<u16> = s
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&units))
}

pub(crate) fn hex(v: impl Into<u64>) -> String {
    format!("0x{:x}", v.into())
}

/// A short hex preview of bytes.
pub(crate) fn hexdump(b: &[u8], max: usize) -> String {
    let mut s: String = b
        .iter()
        .take(max)
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    if b.len() > max {
        s.push_str(" …");
    }
    s
}

/// Text that is safe to show: printable, with escapes for the rest.
pub(crate) fn printable(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() && c != '\n' { '·' } else { c })
        .collect()
}

/// A GUID as Windows writes it, from its on-disk (mixed-endian) bytes.
pub(crate) fn guid(b: &[u8], o: usize) -> Option<String> {
    let g = bytes(b, o, 16)?;
    Some(format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{}",
        le32(g, 0)?,
        le16(g, 4)?,
        le16(g, 6)?,
        g[8],
        g[9],
        g[10..]
            .iter()
            .map(|x| format!("{x:02X}"))
            .collect::<String>()
    ))
}

/// Unsigned LEB128, as DWARF, DEX and Mach-O use; `None` past the end or
/// beyond 64 bits.
pub(crate) fn uleb(b: &[u8], at: &mut usize) -> Option<u64> {
    let mut v = 0u64;
    for shift in (0..64).step_by(7) {
        let c = *b.get(*at)?;
        *at += 1;
        v |= ((c & 0x7f) as u64) << shift;
        if c & 0x80 == 0 {
            return Some(v);
        }
    }
    None
}

/// Signed LEB128.
pub(crate) fn sleb(b: &[u8], at: &mut usize) -> Option<i64> {
    let mut v = 0i64;
    let mut shift = 0u32;
    loop {
        let c = *b.get(*at)?;
        *at += 1;
        if shift < 64 {
            v |= ((c & 0x7f) as i64) << shift;
        }
        shift += 7;
        if c & 0x80 == 0 {
            if shift < 64 && c & 0x40 != 0 {
                v |= -1i64 << shift;
            }
            return Some(v);
        }
        if shift > 70 {
            return None;
        }
    }
}

/// Names of the bits set in `v`, from a table of (bit, name).
pub(crate) fn flags(v: u64, names: &[(u64, &str)]) -> String {
    let mut out: Vec<String> = names
        .iter()
        .filter(|(bit, _)| *bit != 0 && v & bit == *bit)
        .map(|(_, n)| n.to_string())
        .collect();
    let known = names.iter().fold(0, |a, (b, _)| a | b);
    if v & !known != 0 {
        out.push(format!("0x{:x}", v & !known));
    }
    if out.is_empty() {
        format!("0x{v:x}")
    } else {
        format!("0x{v:x} ({})", out.join(" | "))
    }
}

/// A Unix time as a UTC date.
pub(crate) fn date(secs: u64) -> String {
    if secs == 0 {
        return "0".into();
    }
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    // Civil from days, after Howard Hinnant.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02} UTC (0x{secs:x})",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    )
}

// ---- dispatch ----

/// What [`of`] would read `b` as, or `None` for a file it knows nothing of.
pub fn kind(b: &[u8]) -> Option<&'static str> {
    use crate::format::Format;
    if let Some(k) = firmware::kind(b) {
        return Some(k);
    }
    if dyld_cache::is_cache(b) {
        return Some("dyld shared cache");
    }
    if minidump::is_minidump(b) {
        return Some("Windows minidump");
    }
    if android::is_boot_image(b) {
        return Some("Android boot image");
    }
    if axml::is_axml(b) {
        return Some("Android binary XML");
    }
    if let Some(k) = crate::fs::kind_of(b) {
        return Some(k);
    }
    if let Some(k) = crate::container::detect(b) {
        return Some(match k {
            crate::container::Kind::Ar => "ar archive",
            crate::container::Kind::Zip => "ZIP archive",
            crate::container::Kind::Gzip => "gzip stream",
            crate::container::Kind::Tar => "tar archive",
            crate::container::Kind::Xz => "xz stream",
            crate::container::Kind::Lzma => "LZMA stream",
            crate::container::Kind::SevenZip => "7z archive",
            crate::container::Kind::Bzip2 => "bzip2 stream",
            crate::container::Kind::Zstd => "Zstandard stream",
            crate::container::Kind::DyldCache => "dyld shared cache",
            crate::container::Kind::IntelHex => "Intel HEX",
            crate::container::Kind::SRecord => "Motorola S-record",
            crate::container::Kind::UImage => "U-Boot image",
            k => crate::fs::name(k),
        });
    }
    match crate::format::detect(b).format {
        Format::Elf => Some("ELF"),
        Format::Pe => Some("PE"),
        Format::Coff => Some("COFF object"),
        Format::MachO => Some("Mach-O"),
        Format::MachOFat => Some("universal Mach-O"),
        Format::Wasm => Some("WebAssembly"),
        Format::JavaClass => Some("Java class"),
        Format::Dex => Some("Android DEX"),
        _ => None,
    }
}

/// The structure of a file, whatever it is.
pub fn of(b: &[u8]) -> Node {
    use crate::format::Format;
    if let Some(n) = firmware::structure(b) {
        return n;
    }
    if dyld_cache::is_cache(b) {
        return dyld_cache::structure(b);
    }
    if minidump::is_minidump(b) {
        return minidump::structure(b);
    }
    if android::is_boot_image(b) {
        return android::structure(b);
    }
    if axml::is_axml(b) {
        return axml::structure(b);
    }
    if let Some(n) = crate::fs::structure_of(b) {
        return n;
    }
    let det = crate::format::detect(b);
    match det.format {
        Format::Pe => pe::structure(b),
        Format::Coff => coff::structure(b),
        Format::Elf => elf::structure(b),
        Format::MachO => macho::structure(b),
        Format::MachOFat => macho::fat_structure(b),
        Format::JavaClass => java::structure(b),
        Format::Dex => dex::structure(b),
        Format::Zip(_) => archive(b, "ZIP archive"),
        Format::Wasm => wasm(b),
        _ => match crate::container::detect(b) {
            Some(_) => archive(b, kind(b).unwrap_or("archive")),
            None => Node::field("File", format!("{} bytes", b.len()))
                .with(Node::field("Format", "nothing repX reads the structure of")),
        },
    }
}

/// An archive: its members, and for an APK, its manifest decoded.
fn archive(b: &[u8], what: &str) -> Node {
    let mut root = Node::field(what, format!("{} bytes", b.len())).at(0, b.len());
    if let Some(head) = crate::container::header_structure(b) {
        root.push(head);
    }
    match crate::container::members(b) {
        Ok(list) => {
            let mut m = Node::field("Members", list.len().to_string());
            for x in list.iter().take(MAX_ITEMS) {
                let mut n = Node::field(
                    x.name.clone(),
                    if x.compressed() && x.packed > 0 {
                        format!("{} bytes, packed in {}", x.size, x.packed)
                    } else if x.compressed() {
                        format!("{} bytes, compressed", x.size)
                    } else {
                        format!("{} bytes", x.size)
                    },
                );
                if x.packed > 0 && x.offset > 0 {
                    n = n.at(x.offset, x.packed);
                }
                m.push(n);
            }
            m.capped(list.len());
            // An APK's manifest is binary XML; show it as text.
            if let Ok(man) = crate::container::find(&list, "AndroidManifest.xml")
                .and_then(|m| crate::container::extract(b, m))
            {
                if axml::is_axml(&man) {
                    root.push(axml::structure(&man).val("AndroidManifest.xml"));
                }
            }
            if let Ok(dex) = crate::container::find(&list, "classes.dex")
                .and_then(|m| crate::container::extract(b, m))
            {
                root.push(dex::structure(&dex).val("classes.dex"));
            }
            root.push(m);
        }
        Err(e) => root.warn("Members", e),
    }
    root
}

/// A WebAssembly module's sections.
fn wasm(b: &[u8]) -> Node {
    let mut root = Node::field("WebAssembly module", format!("{} bytes", b.len())).at(0, b.len());
    let mut at = 8usize;
    let mut n = 0;
    while at < b.len() && n < MAX_ITEMS {
        let id = b[at];
        let mut p = at + 1;
        let Some(len) = uleb(b, &mut p).and_then(|l| usize::try_from(l).ok()) else {
            root.warn("Section", "length cut short");
            break;
        };
        let name = match id {
            0 => {
                let mut q = p;
                let s = uleb(b, &mut q)
                    .and_then(|l| bytes(b, q, l as usize))
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .unwrap_or_default();
                format!("custom \"{}\"", printable(&s))
            }
            1 => "type".into(),
            2 => "import".into(),
            3 => "function".into(),
            4 => "table".into(),
            5 => "memory".into(),
            6 => "global".into(),
            7 => "export".into(),
            8 => "start".into(),
            9 => "element".into(),
            10 => "code".into(),
            11 => "data".into(),
            12 => "data count".into(),
            13 => "tag".into(),
            x => format!("unknown {x}"),
        };
        let end = p.saturating_add(len);
        let mut s = Node::field("Section", name).at(at, end - at);
        if end > b.len() {
            s.warn = true;
            s.value.push_str(" (runs past the end)");
        }
        root.push(s);
        at = end;
        n += 1;
    }
    root
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_the_rfc_vectors() {
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }

    #[test]
    fn dates_and_leb128_read_as_their_formats_say() {
        assert_eq!(date(0x5f3e2b1c), "2020-08-20 07:49:48 UTC (0x5f3e2b1c)");
        let b = [0xe5, 0x8e, 0x26, 0x7f, 0x80, 0x7f];
        let mut at = 0;
        assert_eq!(uleb(&b, &mut at), Some(624_485));
        assert_eq!(sleb(&b, &mut at), Some(-1));
        assert_eq!(sleb(&b, &mut at), Some(-128));
        assert_eq!(uleb(&[0xff; 12], &mut 0), None);
        assert_eq!(sleb(&[0xff; 12], &mut 0), None);
    }

    #[test]
    fn tree_paths_and_text() {
        let t = Node::new("root")
            .with(Node::field("a", "1").with(Node::field("b", "2").at(4, 8)))
            .with(Node::problem("c", "bad"));
        assert_eq!(t.value_of("a/b"), "2");
        assert_eq!(t.find("b").and_then(|n| n.off), Some(4));
        assert!(t.any_warn());
        assert_eq!(t.count(), 4);
        assert!(t.to_text().contains("    b  2  @0x4+0x8"));
        assert!(t.to_json().to_string().contains("\"warn\":true"));
    }
}
