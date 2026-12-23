//! cramfs, the compressed ROM file system of older Linux firmware, in
//! either byte order: the superblock and its CRC, 12-byte inodes with
//! packed bit-fields, and files as block pointers then 4 KiB zlib blocks.
//!
//! Ported from Ghidra 12.0.3's ghidra.file.formats.cramfs (CramFsFileSystem,
//! CramFsSuper, CramFsInfo, CramFsInode, CramFsBlockReader,
//! CramFsInputStream, CramFsConstants), Apache-2.0; see
//! third_party/ghidra/NOTICE. Images whose blocks are stored by direct
//! pointers (EXT_BLOCK_POINTERS with bit 30) aren't read yet.

use super::{join, mode_text, MAX_DEPTH, MAX_FILES};
use crate::container::Member;
use crate::structure::Node;
use std::collections::HashSet;

const MAGIC: u32 = 0x28cd_3d45;
const BLOCK: usize = 4096;
const EXT_POINTERS: u32 = 0x800;

pub fn is_cramfs(b: &[u8]) -> bool {
    start(b).is_some()
}

/// Where the superblock is (at 0, or after a 512-byte boot area), and
/// whether the image is big-endian.
fn start(b: &[u8]) -> Option<(usize, bool)> {
    for at in [0usize, 512] {
        let w = b.get(at..at + 4)?;
        let (le, be) = (
            u32::from_le_bytes(w.try_into().ok()?),
            u32::from_be_bytes(w.try_into().ok()?),
        );
        if (le == MAGIC || be == MAGIC) && b.get(at + 16..at + 32) == Some(b"Compressed ROMFS") {
            return Some((at, be == MAGIC));
        }
    }
    None
}

struct Fs<'a> {
    b: &'a [u8],
    base: usize,
    be: bool,
    flags: u32,
}

#[derive(Clone, Copy, Debug)]
struct Inode {
    at: usize,
    mode: u32,
    uid: u32,
    size: usize,
    gid: u32,
    namelen: usize,
    offset: usize,
}

impl Fs<'_> {
    fn word(&self, o: usize) -> Option<u32> {
        let w: [u8; 4] = self.b.get(o..o.checked_add(4)?)?.try_into().ok()?;
        Some(if self.be {
            u32::from_be_bytes(w)
        } else {
            u32::from_le_bytes(w)
        })
    }

    fn inode(&self, at: usize) -> Option<Inode> {
        let (a, b, c) = (self.word(at)?, self.word(at + 4)?, self.word(at + 8)?);
        Some(if self.be {
            Inode {
                at,
                mode: a >> 16,
                uid: a & 0xffff,
                size: (b >> 8) as usize,
                gid: b & 0xff,
                namelen: (c >> 26) as usize * 4,
                offset: (c & 0x03ff_ffff) as usize * 4,
            }
        } else {
            Inode {
                at,
                mode: a & 0xffff,
                uid: a >> 16,
                size: (b & 0xff_ffff) as usize,
                gid: b >> 24,
                namelen: (c & 63) as usize * 4,
                offset: (c >> 6) as usize * 4,
            }
        })
    }

    fn read(&self, i: &Inode) -> Result<Vec<u8>, String> {
        if i.size == 0 {
            return Ok(Vec::new());
        }
        let n = i.size.div_ceil(BLOCK);
        // Offsets count from the start of the image, before any boot area.
        let table = i.offset;
        let mut prev = table + 4 * n;
        let mut out = Vec::with_capacity(i.size);
        for k in 0..n {
            let mut p = self
                .word(table + 4 * k)
                .ok_or("block pointers run past the end")?;
            let mut stored = false;
            if self.flags & EXT_POINTERS != 0 {
                if p & 0x4000_0000 != 0 {
                    return Err("repX doesn't read cramfs direct block pointers yet".into());
                }
                stored = p & 0x8000_0000 != 0;
                p &= 0x3fff_ffff;
            }
            let end = p as usize;
            let want = BLOCK.min(i.size - out.len());
            if end == prev {
                // A hole: a block of zeros, stored nowhere.
                out.resize(out.len() + want, 0);
                continue;
            }
            let d = self
                .b
                .get(prev..end)
                .ok_or("a cramfs block runs past the end of the image")?;
            let block = if stored {
                d.to_vec()
            } else {
                super::zlib(d, BLOCK)?
            };
            if block.len() < want {
                return Err("a cramfs block unpacks short".into());
            }
            out.extend_from_slice(&block[..want]);
            prev = end;
        }
        Ok(out)
    }

    /// A directory's entries: name and inode.
    fn entries(&self, dir: &Inode) -> Vec<(String, Inode)> {
        let mut out = Vec::new();
        let (mut at, end) = (dir.offset, dir.offset.saturating_add(dir.size));
        while at + 12 <= end && out.len() < MAX_FILES {
            let Some(i) = self.inode(at) else { break };
            let name = self.b.get(at + 12..at + 12 + i.namelen).unwrap_or(&[]);
            let name = name.split(|&c| c == 0).next().unwrap_or(&[]);
            if let Some(n) = super::safe_name(name) {
                out.push((n, i));
            }
            if i.namelen == 0 {
                break;
            }
            at += 12 + i.namelen;
        }
        out
    }
}

fn open(b: &[u8]) -> Result<Fs<'_>, String> {
    let (base, be) = start(b).ok_or("not a cramfs image")?;
    let fs = Fs {
        b,
        base,
        be,
        flags: 0,
    };
    let flags = fs.word(base + 8).ok_or("superblock cut short")?;
    Ok(Fs { flags, ..fs })
}

/// Every regular file: path and inode.
fn files(fs: &Fs) -> (Vec<(String, Inode)>, Vec<String>) {
    let mut out = Vec::new();
    let mut problems = Vec::new();
    let Some(root) = fs.inode(fs.base + 64) else {
        return (out, vec!["the root inode is cut short".into()]);
    };
    let mut seen = HashSet::new();
    let mut stack = vec![(String::new(), root, 0usize)];
    while let Some((path, dir, depth)) = stack.pop() {
        if depth > MAX_DEPTH || !seen.insert(dir.offset) {
            problems.push(format!("{path}: a directory seen before, or too deep"));
            continue;
        }
        let mut dirs = Vec::new();
        for (name, i) in fs.entries(&dir) {
            let full = join(&path, &name);
            match i.mode & 0o170000 {
                0o040000 if i.size > 0 => dirs.push((full, i, depth + 1)),
                0o100000 => out.push((full, i)),
                _ => {}
            }
        }
        stack.extend(dirs.into_iter().rev());
    }
    (out, problems)
}

pub fn members(b: &[u8]) -> Result<Vec<Member>, String> {
    let fs = open(b)?;
    let (list, problems) = files(&fs);
    if list.is_empty() {
        if let Some(p) = problems.first() {
            return Err(p.clone());
        }
    }
    Ok(list
        .into_iter()
        .map(|(n, i)| super::handled(n, i.size as u64, i.at as u64))
        .collect())
}

pub fn extract(b: &[u8], at: u64) -> Result<Vec<u8>, String> {
    let fs = open(b)?;
    let i = fs
        .inode(usize::try_from(at).map_err(|_| "bad inode")?)
        .ok_or("the inode runs past the end")?;
    if i.mode & 0o170000 != 0o100000 {
        return Err("not a regular file".into());
    }
    fs.read(&i)
}

pub fn structure(b: &[u8]) -> Node {
    let fs = match open(b) {
        Ok(f) => f,
        Err(e) => return Node::problem("cramfs", e),
    };
    let base = fs.base;
    let g = |o: usize| fs.word(base + o).unwrap_or(0);
    let mut root = Node::field("cramfs", if fs.be { "big-endian" } else { "little-endian" });
    let mut sb = Node::new("Superblock").at(base, 76);
    sb.add_at("Size", g(4).to_string(), base + 4, 4);
    sb.add_at(
        "Flags",
        crate::structure::flags(
            u64::from(fs.flags),
            &[
                (1, "fsid v2"),
                (2, "sorted directories"),
                (0x100, "holes"),
                (0x200, "wrong signature"),
                (0x400, "shifted root"),
                (0x800, "extended block pointers"),
            ],
        ),
        base + 8,
        4,
    );
    sb.add_at("Edition", g(36).to_string(), base + 36, 4);
    sb.add_at("Blocks", g(40).to_string(), base + 40, 4);
    sb.add_at("Files", g(44).to_string(), base + 44, 4);
    let name = crate::structure::cstr(b, base + 48, 16).unwrap_or_default();
    sb.add_at("Name", crate::structure::printable(&name), base + 48, 16);
    if fs.flags & 1 != 0 {
        let size = (g(4) as usize).min(b.len().saturating_sub(base));
        let mut img = b[base..base + size].to_vec();
        let want = g(32);
        if img.len() >= 36 {
            img[32..36].fill(0);
        }
        let have = crate::container::crc32(&img);
        if have == want {
            sb.add_at("CRC", format!("0x{want:08x} (matches)"), base + 32, 4);
        } else {
            sb.push(
                Node::problem(
                    "CRC",
                    format!("0x{want:08x}, but the image's is 0x{have:08x}"),
                )
                .at(base + 32, 4),
            );
        }
    }
    root.push(sb);
    let (list, problems) = files(&fs);
    let mut all = Node::field("Files", list.len().to_string());
    for (path, i) in list.iter().take(crate::structure::MAX_ITEMS) {
        let mut n = Node::field(
            path.clone(),
            format!(
                "{} {} bytes, uid {} gid {}",
                mode_text(i.mode),
                i.size,
                i.uid,
                i.gid
            ),
        )
        .at(i.at, 12 + i.namelen);
        n.add("Blocks", i.size.div_ceil(BLOCK).to_string());
        all.push(n);
    }
    all.capped(list.len());
    root.push(all);
    for p in problems.iter().take(100) {
        root.warn("Problem", p.clone());
    }
    root
}
