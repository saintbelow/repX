//! ISO 9660 images, as CDs, DVDs and installer images are written: the
//! volume descriptors, the directory tree with Rock Ridge (POSIX) or Joliet
//! (Unicode) names when the image has them, and El Torito boot entries.
//!
//! Ghidra 12.0.3's ghidra.file.formats.iso9660 (ISO9660FileSystem,
//! ISO9660FileSystemFactory; Apache-2.0, see third_party/ghidra/NOTICE)
//! probes for `CD001` at 0x8001, 0x8801 and 0x9001 as here, then reads the
//! image through 7-Zip. This reader is written from ECMA-119, the Joliet
//! specification and IEEE P1282 (Rock Ridge) / SUSP instead.

use super::{join, mode_text, MAX_DEPTH, MAX_FILES};
use crate::container::Member;
use crate::structure::{be16, le16, le32, printable, Node};
use std::collections::HashSet;

const SECTOR: usize = 2048;
const FIRST: usize = 16 * SECTOR;

/// Where the first descriptor's `CD001` is.
pub fn is_iso(b: &[u8]) -> bool {
    [0x8000usize, 0x8800, 0x9000]
        .iter()
        .any(|&o| b.get(o + 1..o + 6) == Some(b"CD001"))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Names {
    Iso,
    Joliet,
    RockRidge,
}

/// One volume descriptor.
struct Volume {
    at: usize,
    kind: u8,
    joliet: bool,
    block: usize,
    root: usize,
}

fn volumes(b: &[u8]) -> Vec<Volume> {
    let mut out = Vec::new();
    for i in 0..64 {
        let at = FIRST + i * SECTOR;
        let Some(d) = b.get(at..at + SECTOR) else {
            break;
        };
        if &d[1..6] != b"CD001" {
            break;
        }
        let esc = &d[88..120];
        let joliet = d[0] == 2
            && [b"%/@", b"%/C", b"%/E"]
                .iter()
                .any(|e| esc.windows(3).any(|w| w == *e));
        out.push(Volume {
            at,
            kind: d[0],
            joliet,
            block: usize::from(le16(d, 128).unwrap_or(0)),
            root: at + 156,
        });
        if d[0] == 255 {
            break;
        }
    }
    out
}

/// A directory record.
#[derive(Clone, Debug)]
struct Rec {
    at: usize,
    len: usize,
    extent: usize,
    size: usize,
    flags: u8,
    unit: u8,
    name: Vec<u8>,
    su: (usize, usize),
}

fn record(b: &[u8], at: usize, block: usize) -> Option<Rec> {
    let len = usize::from(*b.get(at)?);
    if len < 34 || b.len() < at + len {
        return None;
    }
    let n = usize::from(b[at + 32]);
    if 33 + n > len {
        return None;
    }
    let ext = usize::from(b[at + 1]);
    let lba = le32(b, at + 2)? as usize;
    let su = at + 33 + n + usize::from(n % 2 == 0);
    Some(Rec {
        at,
        len,
        extent: lba.checked_add(ext)?.checked_mul(block)?,
        size: le32(b, at + 10)? as usize,
        flags: b[at + 25],
        unit: b[at + 26],
        name: b[at + 33..at + 33 + n].to_vec(),
        su: (su.min(at + len), at + len),
    })
}

/// What a record's System Use area says, by SUSP and Rock Ridge.
#[derive(Default, Debug)]
struct Susp {
    name: Option<Vec<u8>>,
    mode: Option<u32>,
    symlink: bool,
    relocated: bool,
    child: Option<usize>,
    rock_ridge: bool,
}

fn susp(b: &[u8], (mut at, mut end): (usize, usize), block: usize) -> Susp {
    let mut s = Susp::default();
    let mut name: Vec<u8> = Vec::new();
    let mut named = false;
    let mut hops = 0;
    loop {
        let mut next = None;
        while at + 4 <= end {
            let sig = &b[at..at + 2];
            let len = usize::from(b[at + 2]);
            if len < 4 || at + len > end {
                break;
            }
            let d = &b[at + 4..at + len];
            match sig {
                b"NM" if !d.is_empty() => {
                    // Flags 2 and 4 name "." and ".."; skip those.
                    if d[0] & 6 == 0 {
                        name.extend_from_slice(&d[1..]);
                        named = true;
                    }
                    s.rock_ridge = true;
                }
                b"PX" => {
                    s.mode = le32(d, 0);
                    s.rock_ridge = true;
                }
                b"SL" => s.symlink = true,
                b"RE" => s.relocated = true,
                b"CL" => s.child = le32(d, 0).and_then(|l| (l as usize).checked_mul(block)),
                b"RR" | b"ER" => s.rock_ridge = true,
                b"CE" if d.len() >= 24 => {
                    let lba = le32(d, 0).unwrap_or(0) as usize;
                    let off = le32(d, 8).unwrap_or(0) as usize;
                    let n = le32(d, 16).unwrap_or(0) as usize;
                    next = lba
                        .checked_mul(block)
                        .and_then(|x| x.checked_add(off))
                        .filter(|&x| x.checked_add(n).is_some_and(|e| e <= b.len()))
                        .map(|x| (x, x + n));
                }
                b"ST" => break,
                _ => {}
            }
            at += len;
        }
        hops += 1;
        match next {
            Some((a, e)) if hops < 16 => (at, end) = (a, e),
            _ => break,
        }
    }
    if named {
        s.name = Some(name);
    }
    s
}

/// A name as the chosen tree spells it, without ISO's `;1` version.
fn name_of(r: &Rec, s: &Susp, names: Names) -> Option<String> {
    let raw: Vec<u8> = match (names, &s.name) {
        (Names::RockRidge, Some(n)) => n.clone(),
        (Names::Joliet, _) => {
            let units: Vec<u16> = r
                .name
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units).into_bytes()
        }
        _ => r.name.clone(),
    };
    let mut text = String::from_utf8_lossy(&raw).into_owned();
    if names != Names::RockRidge || s.name.is_none() {
        if let Some((stem, v)) = text.rsplit_once(';') {
            if v.bytes().all(|c| c.is_ascii_digit()) {
                text = stem.to_string();
            }
        }
        if r.flags & 2 == 0 && text.ends_with('.') {
            text.pop();
        }
    }
    super::safe_name(text.as_bytes())
}

/// A file found in the tree, or a problem met on the way.
struct Found {
    path: String,
    rec: Rec,
    mode: Option<u32>,
}

struct Walk<'a> {
    b: &'a [u8],
    block: usize,
    names: Names,
    seen: HashSet<usize>,
    files: Vec<Found>,
    problems: Vec<String>,
    records: usize,
}

impl Walk<'_> {
    fn dir(&mut self, extent: usize, size: usize, path: &str, depth: usize) {
        if depth > MAX_DEPTH {
            self.problems.push(format!("{path}: nested too deeply"));
            return;
        }
        if !self.seen.insert(extent) {
            self.problems
                .push(format!("{path}: a directory that loops back on itself"));
            return;
        }
        let end = extent.saturating_add(size).min(self.b.len());
        if extent.saturating_add(size) > self.b.len() {
            self.problems
                .push(format!("{path}: directory runs past the end of the file"));
        }
        let mut at = extent;
        let mut first = true;
        let mut pending: Option<Found> = None;
        while at < end {
            if self.records >= MAX_FILES {
                self.problems.push("too many directory records".into());
                return;
            }
            // Records don't cross a block; a zero length means the rest of
            // this block is padding.
            if self.b[at] == 0 {
                at = (at / self.block + 1) * self.block;
                continue;
            }
            let Some(r) = record(self.b, at, self.block) else {
                self.problems
                    .push(format!("{path}: a damaged directory record at 0x{at:x}"));
                return;
            };
            self.records += 1;
            at += r.len;
            let dots = r.name.len() == 1 && r.name[0] <= 1;
            if first || dots {
                first = false;
                continue;
            }
            let s = susp(self.b, r.su, self.block);
            if s.relocated || r.flags & 4 != 0 {
                continue;
            }
            let Some(name) = name_of(&r, &s, self.names) else {
                continue;
            };
            let full = join(path, &name);
            if let Some(child) = s.child {
                // A Rock Ridge child link: the directory was moved, and its
                // own "." record says how big it is.
                if let Some(dot) = record(self.b, child, self.block) {
                    self.dir(child, dot.size, &full, depth + 1);
                }
                continue;
            }
            if r.flags & 2 != 0 {
                self.dir(r.extent, r.size, &full, depth + 1);
                continue;
            }
            if s.symlink || s.mode.is_some_and(|m| m & 0o170000 == 0o120000) {
                continue;
            }
            // A file of several extents: each but the last has flag 0x80.
            if let Some(p) = pending.as_mut() {
                if p.path == full && p.rec.extent.checked_add(p.rec.size) == Some(r.extent) {
                    p.rec.size += r.size;
                    p.rec.flags = r.flags;
                    if r.flags & 0x80 == 0 {
                        self.files.extend(pending.take());
                    }
                    continue;
                }
                self.files.extend(pending.take());
            }
            let f = Found {
                path: full,
                rec: r,
                mode: s.mode,
            };
            if f.rec.flags & 0x80 != 0 {
                pending = Some(f);
            } else {
                self.files.push(f);
            }
        }
        self.files.extend(pending);
    }
}

/// The volume whose tree has the best names, and which names those are.
fn choose(b: &[u8], vols: &[Volume]) -> Option<(usize, usize, Names)> {
    let ok = |v: &&Volume| v.block >= 512 && v.block <= 1 << 16 && v.block.is_power_of_two();
    let primary = vols.iter().filter(ok).find(|v| v.kind == 1);
    if let Some(p) = primary {
        // Rock Ridge announces itself in the root's own "." record.
        let rr = record(b, p.root, p.block)
            .and_then(|r| record(b, r.extent, p.block))
            .map(|dot| susp(b, dot.su, p.block).rock_ridge)
            .unwrap_or(false);
        if rr {
            return Some((p.root, p.block, Names::RockRidge));
        }
    }
    if let Some(j) = vols.iter().filter(ok).find(|v| v.joliet) {
        return Some((j.root, j.block, Names::Joliet));
    }
    primary.map(|p| (p.root, p.block, Names::Iso))
}

fn walk(b: &[u8]) -> Result<(Names, Walk<'_>), String> {
    let vols = volumes(b);
    let (root, block, names) =
        choose(b, &vols).ok_or("this ISO 9660 image has no primary volume descriptor")?;
    let r = record(b, root, block).ok_or("the root directory record is damaged")?;
    let mut w = Walk {
        b,
        block,
        names,
        seen: HashSet::new(),
        files: Vec::new(),
        problems: Vec::new(),
        records: 0,
    };
    w.dir(r.extent, r.size, "", 0);
    Ok((names, w))
}

/// Every regular file, with its path, then the El Torito boot images named
/// as 7-Zip (and so Ghidra) names them: `[BOOT]/Boot-NoEmul.img`.
pub fn members(b: &[u8]) -> Result<Vec<Member>, String> {
    let (_, w) = walk(b)?;
    let mut out: Vec<Member> = w
        .files
        .into_iter()
        .filter(|f| f.rec.unit == 0)
        .map(|f| Member::plain(f.path, f.rec.extent, f.rec.size))
        .collect();
    let boot = boot_images(b);
    let several = boot.len() > 1;
    for (i, (name, off, size)) in boot.into_iter().enumerate() {
        let name = if several {
            format!("[BOOT]/{}-{name}", i + 1)
        } else {
            format!("[BOOT]/{name}")
        };
        out.push(Member::plain(name, off, size));
    }
    Ok(out)
}

/// The boot catalog's entries: a name, where the image starts, and how
/// long 7-Zip takes it to be (a floppy's size, or the sectors loaded).
fn boot_images(b: &[u8]) -> Vec<(String, usize, usize)> {
    let mut out = Vec::new();
    let Some(cat) = volumes(b)
        .iter()
        .find(|v| v.kind == 0 && b[v.at + 7..].starts_with(b"EL TORITO SPECIFICATION"))
        .and_then(|v| le32(b, v.at + 71))
        .and_then(|l| (l as usize).checked_mul(SECTOR))
    else {
        return out;
    };
    if b.get(cat) != Some(&1) {
        return out;
    }
    let mut at = cat + 32;
    for _ in 0..64 {
        let Some(e) = b.get(at..at + 32) else {
            break;
        };
        at += 32;
        match e[0] {
            0x90 | 0x91 => continue,
            0x88 | 0x00 if e[0] == 0x88 || e[1..].iter().any(|&c| c != 0) => {}
            _ => break,
        }
        let media = e[1] & 15;
        let kind = ["NoEmul", "1.2M", "1.44M", "2.88M", "HardDisk"]
            .get(usize::from(media))
            .map_or_else(|| media.to_string(), |s| s.to_string());
        let name = format!(
            "{}-{kind}.img",
            if e[0] == 0x88 { "Boot" } else { "NotBoot" }
        );
        let start = (le32(e, 8).unwrap_or(0) as usize).saturating_mul(SECTOR);
        let mut size = match media {
            1 => 1200 << 10,
            2 => 1440 << 10,
            3 => 2880 << 10,
            _ => usize::from(le16(e, 6).unwrap_or(0)) * 512,
        };
        if start < b.len() {
            size = size.min(b.len() - start);
        }
        out.push((name, start, size));
    }
    out
}

/// An ISO 9660 date and time: 17 digits and a zone in quarter hours.
fn long_date(d: &[u8]) -> String {
    if d.len() < 17 || d[..16].iter().all(|&c| c == b'0' || c == 0) {
        return "not set".into();
    }
    if !d[..16].iter().all(u8::is_ascii_digit) {
        return "not a date".into();
    }
    let s = String::from_utf8_lossy(&d[..16]);
    let zone = d[16] as i8 as i32 * 15;
    format!(
        "{}-{}-{} {}:{}:{} UTC{}{:02}:{:02}",
        &s[0..4],
        &s[4..6],
        &s[6..8],
        &s[8..10],
        &s[10..12],
        &s[12..14],
        if zone < 0 { '-' } else { '+' },
        zone.abs() / 60,
        zone.abs() % 60
    )
}

fn text(d: &[u8], joliet: bool) -> String {
    let s = if joliet {
        let units: Vec<u16> = d
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(d).into_owned()
    };
    printable(s.trim_end_matches([' ', '\0']))
}

/// El Torito: the boot catalog's entries.
fn boot_catalog(b: &[u8], at: usize) -> Node {
    let mut n = Node::new("Boot catalog").at(at, SECTOR);
    let Some(v) = b.get(at..at + 32) else {
        n.warn("Validation entry", "runs past the end of the file");
        return n;
    };
    let sum = v.chunks_exact(2).fold(0u16, |a, c| {
        a.wrapping_add(u16::from_le_bytes([c[0], c[1]]))
    });
    let platform = |p: u8| match p {
        0 => "x86",
        1 => "PowerPC",
        2 => "Mac",
        0xef => "EFI",
        _ => "other",
    };
    let mut val = Node::field("Validation entry", platform(v[1])).at(at, 32);
    val.add("ID", text(&v[4..28], false));
    if v[0] != 1 || v[30..32] != [0x55, 0xaa] || sum != 0 {
        val.warn("Check", "the validation entry is damaged");
    }
    n.push(val);
    let media = |m: u8| match m & 15 {
        0 => "no emulation",
        1 => "1.2 MB floppy",
        2 => "1.44 MB floppy",
        3 => "2.88 MB floppy",
        4 => "hard disk",
        _ => "unknown",
    };
    let mut at = at + 32;
    let mut section = platform(v[1]);
    for _ in 0..64 {
        let Some(e) = b.get(at..at + 32) else {
            break;
        };
        match e[0] {
            0x88 | 0x00 if e[1..].iter().any(|&c| c != 0) || e[0] == 0x88 => {
                let mut x = Node::field(
                    if e[0] == 0x88 {
                        "Bootable"
                    } else {
                        "Not bootable"
                    },
                    format!("{section}, {}", media(e[1])),
                )
                .at(at, 32);
                x.add("Load segment", format!("0x{:x}", le16(e, 2).unwrap_or(0)));
                x.add("Sectors", le16(e, 6).unwrap_or(0).to_string());
                x.add(
                    "Image at",
                    format!("0x{:x}", (le32(e, 8).unwrap_or(0) as u64) * SECTOR as u64),
                );
                n.push(x);
            }
            0x90 | 0x91 => section = platform(e[1]),
            _ => break,
        }
        at += 32;
    }
    n
}

/// The volume descriptors, the names used and the boot catalog.
pub fn structure(b: &[u8]) -> Node {
    let vols = volumes(b);
    let mut root = Node::field("ISO 9660", format!("{} volume descriptors", vols.len()));
    for v in &vols {
        let d = &b[v.at..v.at + SECTOR];
        let what = match v.kind {
            0 => "Boot record",
            1 => "Primary volume",
            2 if v.joliet => "Joliet volume",
            2 => "Supplementary volume",
            3 => "Partition",
            255 => "Terminator",
            _ => "Unknown descriptor",
        };
        let mut n = Node::new(what).at(v.at, SECTOR);
        if v.kind == 0 {
            n.value = text(&d[7..39], false);
            if d[7..].starts_with(b"EL TORITO SPECIFICATION") {
                let cat = le32(d, 71).unwrap_or(0) as usize;
                n.push(boot_catalog(b, cat.saturating_mul(SECTOR)));
            }
        } else if v.kind == 1 || v.kind == 2 {
            n.value = text(&d[40..72], v.joliet);
            n.add_at("System", text(&d[8..40], v.joliet), v.at + 8, 32);
            n.add_at("Volume", text(&d[40..72], v.joliet), v.at + 40, 32);
            n.add_at("Blocks", le32(d, 80).unwrap_or(0).to_string(), v.at + 80, 8);
            n.add_at("Block size", v.block.to_string(), v.at + 128, 4);
            if be16(d, 130).map(usize::from) != Some(v.block) {
                n.warn("Block size", "its two byte orders disagree");
            }
            n.add_at("Publisher", text(&d[318..446], v.joliet), v.at + 318, 128);
            n.add_at("Preparer", text(&d[446..574], v.joliet), v.at + 446, 128);
            n.add_at("Application", text(&d[574..702], v.joliet), v.at + 574, 128);
            n.add_at("Created", long_date(&d[813..830]), v.at + 813, 17);
            n.add_at("Modified", long_date(&d[830..847]), v.at + 830, 17);
            if let Some(r) = record(b, v.root, v.block.max(1)) {
                n.add_at(
                    "Root directory",
                    format!("{} bytes at 0x{:x}", r.size, r.extent),
                    v.root,
                    34,
                );
            }
        }
        root.push(n);
    }
    match walk(b) {
        Ok((names, w)) => {
            root.add(
                "Names",
                match names {
                    Names::RockRidge => "Rock Ridge",
                    Names::Joliet => "Joliet",
                    Names::Iso => "ISO 9660",
                },
            );
            let mut files = Node::field("Files", w.files.len().to_string());
            for f in w.files.iter().take(crate::structure::MAX_ITEMS) {
                let mut x = Node::field(f.path.clone(), format!("{} bytes", f.rec.size))
                    .at(f.rec.at, f.rec.len);
                if let Some(m) = f.mode {
                    x.add("Mode", mode_text(m));
                }
                if f.rec.unit != 0 {
                    x.warn("Interleaved", "repX doesn't read interleaved files");
                }
                if f.rec.extent.saturating_add(f.rec.size) > b.len() {
                    x.warn("Data", "runs past the end of the file");
                }
                files.push(x);
            }
            files.capped(w.files.len());
            root.push(files);
            for p in w.problems.iter().take(100) {
                root.warn("Problem", p.clone());
            }
        }
        Err(e) => root.warn("Directory", e),
    }
    root
}
