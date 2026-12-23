//! ext2, ext3 and ext4: the superblock, group descriptors, inodes, extent
//! trees and the older block maps, directories (hashed ones included, read
//! leaf by leaf) and inline data.
//!
//! Ported from Ghidra 12.0.3's ghidra.file.formats.ext4 (Ext4FileSystem,
//! Ext4SuperBlock, Ext4GroupDescriptor, Ext4Inode, Ext4IBlock,
//! Ext4ExtentHeader, Ext4Extent, Ext4ExtentIdx, Ext4ExtentsHelper,
//! Ext4BlockMapHelper, Ext4DirEntry, Ext4DirEntry2, Ext4Xattributes,
//! Ext4XattrIbodyHeader, Ext4XattrEntry, Ext4Constants), Apache-2.0; see
//! third_party/ghidra/NOTICE. Images whose group descriptors are spread
//! out (meta_bg) aren't read yet.

use super::{join, mode_text, MAX_DEPTH, MAX_FILES};
use crate::container::{Member, MAX_OUTPUT};
use crate::structure::{date, le16, le32, Node};
use std::collections::HashSet;

const SB: usize = 1024;
const MAGIC: u16 = 0xef53;
const ROOT: u32 = 2;

const EXTENTS_FL: u32 = 0x8_0000;
const INLINE_FL: u32 = 0x1000_0000;
const INCOMPAT_FILETYPE: u32 = 0x2;
const INCOMPAT_META_BG: u32 = 0x10;
const INCOMPAT_EXTENTS: u32 = 0x40;
const INCOMPAT_64BIT: u32 = 0x80;
const COMPAT_JOURNAL: u32 = 0x4;

pub fn is_ext(b: &[u8]) -> bool {
    if b.starts_with(b"\x7fELF") || b.starts_with(b"MZ") {
        return false;
    }
    let g = |o: usize| le32(b, SB + o).unwrap_or(0);
    le16(b, SB + 56) == Some(MAGIC)
        && g(24) <= 6
        && g(32) > 0
        && g(40) > 0
        && g(0) > 0
        && g(4) > 0
        && g(76) <= 1
}

struct Fs<'a> {
    b: &'a [u8],
    bs: usize,
    inodes: u32,
    blocks: u64,
    first_data: u32,
    bpg: u32,
    ipg: u32,
    isize: usize,
    desc: usize,
    incompat: u32,
}

#[derive(Default, Debug)]
struct Inode {
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    links: u16,
    flags: u32,
    mtime: u32,
    block: Vec<u8>,
    /// What follows the 128-byte core, for in-inode extended attributes.
    extra: Vec<u8>,
}

impl Inode {
    fn kind(&self) -> u32 {
        self.mode & 0o170000
    }
}

impl<'a> Fs<'a> {
    fn open(b: &'a [u8]) -> Result<Fs<'a>, String> {
        if !is_ext(b) {
            return Err("not an ext2, ext3 or ext4 image".into());
        }
        let g = |o: usize| le32(b, SB + o).unwrap_or(0);
        let incompat = g(96);
        let rev = g(76);
        let fs = Fs {
            b,
            bs: 1024 << g(24),
            inodes: g(0),
            blocks: u64::from(g(4))
                | if incompat & INCOMPAT_64BIT != 0 {
                    u64::from(g(336)) << 32
                } else {
                    0
                },
            first_data: g(20),
            bpg: g(32),
            ipg: g(40),
            isize: if rev == 0 {
                128
            } else {
                usize::from(le16(b, SB + 88).unwrap_or(128))
            },
            desc: if incompat & INCOMPAT_64BIT != 0 {
                usize::from(le16(b, SB + 254).unwrap_or(32)).max(32)
            } else {
                32
            },
            incompat,
        };
        if fs.isize < 128 || fs.isize > fs.bs || !fs.isize.is_power_of_two() {
            return Err(format!("inode size {} isn't one ext allows", fs.isize));
        }
        if fs.desc > 1024 || !fs.desc.is_power_of_two() {
            return Err(format!(
                "group descriptor size {} isn't one ext allows",
                fs.desc
            ));
        }
        if incompat & INCOMPAT_META_BG != 0 {
            return Err("repX doesn't read ext images with meta_bg yet".into());
        }
        Ok(fs)
    }

    fn groups(&self) -> u64 {
        self.blocks
            .saturating_sub(u64::from(self.first_data))
            .div_ceil(u64::from(self.bpg))
    }

    /// Where block `n` starts in the file.
    fn at(&self, n: u64) -> Option<usize> {
        usize::try_from(n).ok()?.checked_mul(self.bs)
    }

    fn inode_table(&self, group: u64) -> Result<u64, String> {
        if group >= self.groups() {
            return Err(format!("group {group} doesn't exist"));
        }
        let gdt = self
            .at(u64::from(self.first_data) + 1)
            .ok_or("bad group descriptor table")?;
        let d = gdt + group as usize * self.desc;
        let lo = le32(self.b, d + 8).ok_or("group descriptor runs past the end")?;
        let hi = if self.desc >= 64 {
            le32(self.b, d + 0x28).unwrap_or(0)
        } else {
            0
        };
        Ok(u64::from(lo) | u64::from(hi) << 32)
    }

    fn inode(&self, n: u32) -> Result<Inode, String> {
        if n == 0 || n > self.inodes {
            return Err(format!("inode {n} doesn't exist"));
        }
        let group = u64::from((n - 1) / self.ipg);
        let index = ((n - 1) % self.ipg) as usize;
        let at = self
            .at(self.inode_table(group)?)
            .and_then(|t| t.checked_add(index * self.isize))
            .ok_or("bad inode table")?;
        let d = self
            .b
            .get(at..at + self.isize)
            .ok_or_else(|| format!("inode {n} runs past the end of the image"))?;
        let w = |o: usize| le32(d, o).unwrap_or(0);
        let h = |o: usize| u32::from(le16(d, o).unwrap_or(0));
        Ok(Inode {
            mode: h(0),
            uid: h(2) | h(120) << 16,
            gid: h(24) | h(122) << 16,
            size: u64::from(w(4)) | u64::from(w(108)) << 32,
            links: h(26) as u16,
            flags: w(32),
            mtime: w(16),
            block: d[40..100].to_vec(),
            extra: d[128..].to_vec(),
        })
    }

    /// Runs of a file's blocks: logical block, physical block, count, and
    /// whether the run is allocated but unwritten (reads as zeros).
    fn runs(&self, ino: &Inode) -> Result<Vec<(u64, u64, u64, bool)>, String> {
        let mut out = Vec::new();
        if ino.flags & EXTENTS_FL != 0 {
            let mut seen = 0usize;
            self.extents(&ino.block, 0, &mut out, &mut seen)?;
        } else {
            let want = ino.size.div_ceil(self.bs as u64);
            let mut logical = 0u64;
            let ptrs: Vec<u64> = (0..15)
                .map(|i| u64::from(le32(&ino.block, i * 4).unwrap_or(0)))
                .collect();
            for &p in &ptrs[..12] {
                if logical >= want {
                    break;
                }
                if p != 0 {
                    out.push((logical, p, 1, false));
                }
                logical += 1;
            }
            for (level, &p) in ptrs[12..].iter().enumerate() {
                if logical >= want {
                    break;
                }
                self.indirect(p, level as u32, &mut logical, want, &mut out)?;
            }
        }
        Ok(out)
    }

    fn indirect(
        &self,
        p: u64,
        level: u32,
        logical: &mut u64,
        want: u64,
        out: &mut Vec<(u64, u64, u64, bool)>,
    ) -> Result<(), String> {
        let per = (self.bs / 4) as u64;
        let span = per.pow(level + 1);
        if p == 0 {
            *logical += span;
            return Ok(());
        }
        let at = self.at(p).ok_or("bad block pointer")?;
        let d = self
            .b
            .get(at..at + self.bs)
            .ok_or("an indirect block runs past the end of the image")?;
        for i in 0..per as usize {
            if *logical >= want {
                break;
            }
            let q = u64::from(le32(d, i * 4).unwrap_or(0));
            if level == 0 {
                if q != 0 {
                    out.push((*logical, q, 1, false));
                }
                *logical += 1;
            } else {
                self.indirect(q, level - 1, logical, want, out)?;
            }
        }
        Ok(())
    }

    fn extents(
        &self,
        node: &[u8],
        depth: usize,
        out: &mut Vec<(u64, u64, u64, bool)>,
        seen: &mut usize,
    ) -> Result<(), String> {
        if le16(node, 0) != Some(0xf30a) {
            return Err("an extent node has no magic".into());
        }
        let n = usize::from(le16(node, 2).unwrap_or(0));
        let level = le16(node, 6).unwrap_or(0);
        if depth > 5 || usize::from(level) > 5 {
            return Err("an extent tree is too deep".into());
        }
        *seen += 1;
        if *seen > 100_000 || out.len() > 1 << 22 {
            return Err("an extent tree is too big".into());
        }
        for i in 0..n {
            let e = node
                .get(12 + 12 * i..24 + 12 * i)
                .ok_or("extent entries run past their node")?;
            if level == 0 {
                let len = u64::from(le16(e, 4).unwrap_or(0));
                let start =
                    u64::from(le16(e, 6).unwrap_or(0)) << 32 | u64::from(le32(e, 8).unwrap_or(0));
                let (len, unwritten) = if len > 32768 {
                    (len - 32768, true)
                } else {
                    (len, false)
                };
                out.push((u64::from(le32(e, 0).unwrap_or(0)), start, len, unwritten));
            } else {
                let leaf =
                    u64::from(le16(e, 8).unwrap_or(0)) << 32 | u64::from(le32(e, 4).unwrap_or(0));
                let at = self.at(leaf).ok_or("bad extent pointer")?;
                let child = self
                    .b
                    .get(at..at + self.bs)
                    .ok_or("an extent node runs past the end of the image")?;
                self.extents(child, depth + 1, out, seen)?;
            }
        }
        Ok(())
    }

    /// An in-inode extended attribute's value, as inline data keeps its
    /// overflow in `system.data`.
    fn inline_xattr(&self, ino: &Inode) -> Option<Vec<u8>> {
        let extra = usize::from(le16(&ino.extra, 0)?);
        let base = extra;
        if le32(&ino.extra, base)? != 0xea02_0000 {
            return None;
        }
        let first = base + 4;
        let mut at = first;
        for _ in 0..64 {
            let len = usize::from(*ino.extra.get(at)?);
            let index = *ino.extra.get(at + 1)?;
            if len == 0 && index == 0 && le32(&ino.extra, at).unwrap_or(0) == 0 {
                return None;
            }
            let off = usize::from(le16(&ino.extra, at + 2)?);
            let size = le32(&ino.extra, at + 8)? as usize;
            let name = ino.extra.get(at + 16..at + 16 + len)?;
            if index == 7 && name == b"data" {
                return ino
                    .extra
                    .get(first + off..first + off + size)
                    .map(<[u8]>::to_vec);
            }
            at += (16 + len).div_ceil(4) * 4;
        }
        None
    }

    fn read(&self, ino: &Inode) -> Result<Vec<u8>, String> {
        let size = usize::try_from(ino.size)
            .ok()
            .filter(|&s| s <= MAX_OUTPUT)
            .ok_or_else(|| format!("unpacks to more than {MAX_OUTPUT} bytes"))?;
        if ino.flags & INLINE_FL != 0 {
            let mut d = ino.block.clone();
            if size > d.len() {
                d.extend(self.inline_xattr(ino).unwrap_or_default());
            }
            if d.len() < size {
                return Err("inline data is shorter than the file".into());
            }
            d.truncate(size);
            return Ok(d);
        }
        // A fast symbolic link keeps its target in the block pointers.
        if ino.kind() == 0o120000 && size < 60 && ino.flags & EXTENTS_FL == 0 {
            return Ok(ino.block[..size].to_vec());
        }
        let mut out = vec![0u8; size];
        let bs = self.bs as u64;
        for (logical, phys, count, unwritten) in self.runs(ino)? {
            if unwritten {
                continue;
            }
            let from = logical.saturating_mul(bs);
            if from >= size as u64 {
                continue;
            }
            let n = count.saturating_mul(bs).min(size as u64 - from) as usize;
            let at = self.at(phys).ok_or("bad block number")?;
            let src = self
                .b
                .get(at..at.checked_add(n).ok_or("bad block")?)
                .ok_or("a file's blocks run past the end of the image")?;
            out[from as usize..from as usize + n].copy_from_slice(src);
        }
        Ok(out)
    }

    /// A directory's entries: name, inode and type.
    fn entries(&self, ino: &Inode) -> Result<Vec<(String, u32)>, String> {
        let mut out = Vec::new();
        let filetype = self.incompat & INCOMPAT_FILETYPE != 0;
        let parse = |d: &[u8], out: &mut Vec<(String, u32)>| {
            let mut at = 0;
            while at + 8 <= d.len() {
                let n = le32(d, at).unwrap_or(0);
                let rec = usize::from(le16(d, at + 4).unwrap_or(0));
                let len = if filetype {
                    usize::from(d[at + 6])
                } else {
                    usize::from(le16(d, at + 6).unwrap_or(0))
                };
                if rec < 8 || rec % 4 != 0 {
                    break;
                }
                if n != 0 {
                    if let Some(name) = d.get(at + 8..at + 8 + len).and_then(super::safe_name) {
                        out.push((name, n));
                    }
                }
                at += rec;
            }
        };
        if ino.flags & INLINE_FL != 0 {
            // The parent's number, then entries; more in `system.data`.
            parse(ino.block.get(4..).unwrap_or(&[]), &mut out);
            if let Some(x) = self.inline_xattr(ino) {
                parse(&x, &mut out);
            }
        } else {
            if ino.size > self.b.len() as u64 {
                return Err("a directory larger than the image".into());
            }
            let d = self.read(ino)?;
            for block in d.chunks(self.bs) {
                parse(block, &mut out);
            }
        }
        Ok(out)
    }
}

/// Every regular file: path, inode number, size.
fn files(fs: &Fs) -> (Vec<(String, u32, u64)>, Vec<String>) {
    let mut out = Vec::new();
    let mut problems = Vec::new();
    let mut seen = HashSet::new();
    let mut stack = vec![(String::new(), ROOT, 0usize)];
    while let Some((path, n, depth)) = stack.pop() {
        if depth > MAX_DEPTH || !seen.insert(n) {
            problems.push(format!("{path}: a directory seen before, or too deep"));
            continue;
        }
        let dir = match fs.inode(n) {
            Ok(i) if i.kind() == 0o040000 => i,
            Ok(_) => {
                problems.push(format!("{path}: not a directory"));
                continue;
            }
            Err(e) => {
                problems.push(format!("{path}: {e}"));
                continue;
            }
        };
        let list = match fs.entries(&dir) {
            Ok(l) => l,
            Err(e) => {
                problems.push(format!("{path}: {e}"));
                continue;
            }
        };
        let mut dirs = Vec::new();
        for (name, child) in list {
            let full = join(&path, &name);
            match fs.inode(child) {
                Ok(i) if i.kind() == 0o040000 => dirs.push((full, child, depth + 1)),
                Ok(i) if i.kind() == 0o100000 => out.push((full, child, i.size)),
                Ok(_) => {}
                Err(e) => problems.push(format!("{full}: {e}")),
            }
            if out.len() >= MAX_FILES {
                problems.push("too many files".into());
                return (out, problems);
            }
        }
        stack.extend(dirs.into_iter().rev());
    }
    (out, problems)
}

pub fn members(b: &[u8]) -> Result<Vec<Member>, String> {
    let fs = Fs::open(b)?;
    let (list, problems) = files(&fs);
    if list.is_empty() {
        if let Some(p) = problems.first() {
            return Err(p.clone());
        }
    }
    Ok(list
        .into_iter()
        .map(|(name, n, size)| super::handled(name, size, u64::from(n)))
        .collect())
}

pub fn extract(b: &[u8], n: u64) -> Result<Vec<u8>, String> {
    let fs = Fs::open(b)?;
    let ino = fs.inode(u32::try_from(n).map_err(|_| "bad inode")?)?;
    if ino.kind() != 0o100000 {
        return Err("not a regular file".into());
    }
    fs.read(&ino)
}

const COMPAT: &[(u64, &str)] = &[
    (0x1, "dir_prealloc"),
    (0x2, "imagic_inodes"),
    (0x4, "has_journal"),
    (0x8, "ext_attr"),
    (0x10, "resize_inode"),
    (0x20, "dir_index"),
    (0x200, "sparse_super2"),
    (0x400, "fast_commit"),
    (0x1000, "orphan_file"),
];
const INCOMPAT: &[(u64, &str)] = &[
    (0x1, "compression"),
    (0x2, "filetype"),
    (0x4, "needs_recovery"),
    (0x8, "journal_dev"),
    (0x10, "meta_bg"),
    (0x40, "extent"),
    (0x80, "64bit"),
    (0x100, "mmp"),
    (0x200, "flex_bg"),
    (0x400, "ea_inode"),
    (0x1000, "dirdata"),
    (0x2000, "metadata_csum_seed"),
    (0x4000, "large_dir"),
    (0x8000, "inline_data"),
    (0x10000, "encrypt"),
    (0x20000, "casefold"),
];
const RO_COMPAT: &[(u64, &str)] = &[
    (0x1, "sparse_super"),
    (0x2, "large_file"),
    (0x8, "huge_file"),
    (0x10, "gdt_csum"),
    (0x20, "dir_nlink"),
    (0x40, "extra_isize"),
    (0x100, "quota"),
    (0x200, "bigalloc"),
    (0x400, "metadata_csum"),
    (0x1000, "readonly"),
    (0x2000, "project"),
    (0x8000, "verity"),
    (0x10000, "orphan_present"),
];

fn text(b: &[u8], at: usize, n: usize) -> String {
    crate::structure::printable(&crate::structure::cstr(b, at, n).unwrap_or_default())
}

pub fn structure(b: &[u8]) -> Node {
    let g = |o: usize| le32(b, SB + o).unwrap_or(0);
    let (compat, incompat) = (g(92), g(96));
    let flavour = if incompat & INCOMPAT_EXTENTS != 0 {
        "ext4"
    } else if compat & COMPAT_JOURNAL != 0 {
        "ext3"
    } else {
        "ext2"
    };
    let mut root = Node::field("ext", flavour);
    let mut sb = Node::new("Superblock").at(SB, 1024);
    sb.add_at("Volume name", text(b, SB + 120, 16), SB + 120, 16);
    let uuid = b
        .get(SB + 104..SB + 120)
        .map(|u| {
            u.iter()
                .enumerate()
                .map(|(i, x)| {
                    format!(
                        "{}{x:02x}",
                        if [4, 6, 8, 10].contains(&i) { "-" } else { "" }
                    )
                })
                .collect::<String>()
        })
        .unwrap_or_default();
    sb.add_at("UUID", uuid, SB + 104, 16);
    sb.add_at("Last mounted on", text(b, SB + 136, 64), SB + 136, 64);
    sb.add_at("Inodes", g(0).to_string(), SB, 4);
    sb.add_at("Blocks", g(4).to_string(), SB + 4, 4);
    sb.add_at(
        "Block size",
        (1024u64 << g(24).min(16)).to_string(),
        SB + 24,
        4,
    );
    sb.add_at("Blocks per group", g(32).to_string(), SB + 32, 4);
    sb.add_at("Inodes per group", g(40).to_string(), SB + 40, 4);
    sb.add_at(
        "Inode size",
        le16(b, SB + 88).unwrap_or(0).to_string(),
        SB + 88,
        2,
    );
    sb.add_at("Revision", g(76).to_string(), SB + 76, 4);
    sb.add_at(
        "Compatible features",
        crate::structure::flags(u64::from(compat), COMPAT),
        SB + 92,
        4,
    );
    sb.add_at(
        "Incompatible features",
        crate::structure::flags(u64::from(incompat), INCOMPAT),
        SB + 96,
        4,
    );
    sb.add_at(
        "Read-only features",
        crate::structure::flags(u64::from(g(100)), RO_COMPAT),
        SB + 100,
        4,
    );
    sb.add_at("Created", date(u64::from(g(264))), SB + 264, 4);
    sb.add_at("Written", date(u64::from(g(48))), SB + 48, 4);
    sb.add_at(
        "State",
        match le16(b, SB + 58).unwrap_or(0) {
            1 => "clean".to_string(),
            s => format!("0x{s:x} (not cleanly unmounted, or errors)"),
        },
        SB + 58,
        2,
    );
    if compat & COMPAT_JOURNAL != 0 {
        sb.add_at("Journal inode", g(224).to_string(), SB + 224, 4);
    }
    root.push(sb);
    let fs = match Fs::open(b) {
        Ok(f) => f,
        Err(e) => {
            root.warn("Image", e);
            return root;
        }
    };
    root.add("Block groups", fs.groups().to_string());
    if fs.blocks.saturating_mul(fs.bs as u64) > b.len() as u64 {
        root.warn("Size", "the image is shorter than its blocks");
    }
    let (list, problems) = files(&fs);
    let mut all = Node::field("Files", list.len().to_string());
    for (path, n, size) in list.iter().take(crate::structure::MAX_ITEMS) {
        let mut x = Node::field(path.clone(), format!("{size} bytes"));
        if let Ok(i) = fs.inode(*n) {
            x.value = format!(
                "{} {size} bytes, uid {} gid {}",
                mode_text(i.mode),
                i.uid,
                i.gid
            );
            x.add("Inode", n.to_string());
            x.add("Modified", date(u64::from(i.mtime)));
            x.add(
                "Data",
                if i.flags & INLINE_FL != 0 {
                    "inline".to_string()
                } else if i.flags & EXTENTS_FL != 0 {
                    format!("{} extents", fs.runs(&i).map_or(0, |r| r.len()))
                } else {
                    "block map".to_string()
                },
            );
            if i.links > 1 {
                x.add("Links", i.links.to_string());
            }
        }
        all.push(x);
    }
    all.capped(list.len());
    root.push(all);
    for p in problems.iter().take(100) {
        root.warn("Problem", p.clone());
    }
    root
}
