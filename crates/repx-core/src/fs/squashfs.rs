//! SquashFS 4.0, the read-only file system of most Linux firmware and of
//! Android's system images: the superblock, metadata blocks, inodes,
//! directories, fragments and data blocks, with every compressor
//! mksquashfs offers (gzip, LZMA, LZO, xz, LZ4, Zstandard).
//!
//! Ported from Ghidra 12.0.3's ghidra.file.formats.squashfs (SquashFileSystem,
//! SquashSuperBlock, SquashMetablock, SquashInodeTable, SquashInode,
//! SquashBasicFileInode, SquashExtendedFileInode, SquashBasicDirectoryInode,
//! SquashExtendedDirectoryInode, SquashSymlinkInode, SquashDirectoryTable,
//! SquashDirectoryTableHeader, SquashDirectoryTableEntry, SquashFragmentTable,
//! SquashFragment, SquashUtils, SquashConstants), Apache-2.0; see
//! third_party/ghidra/NOTICE. Unlike Ghidra's, it reads LZO and Zstandard
//! blocks too, and walks the tree from the root inode by reference rather
//! than reading every inode first.

use super::{join, mode_text, MAX_DEPTH, MAX_FILES};
use crate::compress::{lz4, lzma, lzo, xz, zstd};
use crate::container::{Member, MAX_OUTPUT};
use crate::structure::{date, le16, le32, le64, Node};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

const MAGIC: u32 = 0x7371_7368; // "hsqs"
const META: usize = 8192;
const NO_FRAGMENT: u32 = 0xffff_ffff;
/// Metadata unpacked, in all, before a hostile image is refused.
const MAX_META: usize = 256 << 20;

pub fn is_squashfs(b: &[u8]) -> bool {
    le32(b, 0) == Some(MAGIC) && le16(b, 28) == Some(4)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Codec {
    Gzip,
    Lzma,
    Lzo,
    Xz,
    Lz4,
    Zstd,
}

impl Codec {
    fn name(self) -> &'static str {
        match self {
            Codec::Gzip => "gzip",
            Codec::Lzma => "LZMA",
            Codec::Lzo => "LZO",
            Codec::Xz => "xz",
            Codec::Lz4 => "LZ4",
            Codec::Zstd => "Zstandard",
        }
    }

    fn unpack(self, d: &[u8], max: usize) -> Result<Vec<u8>, String> {
        let out = match self {
            Codec::Gzip => super::zlib(d, max)?,
            // mksquashfs writes LZMA as an `.lzma` stream: properties,
            // then the unpacked size, then the data.
            Codec::Lzma => {
                let props = d.get(..5).ok_or("LZMA block cut short")?;
                let size = le64(d, 5).ok_or("LZMA block cut short")?;
                let size = match usize::try_from(size) {
                    Ok(s) if s <= max => Some(s),
                    _ if size == u64::MAX => None,
                    _ => return Err(format!("a block unpacks to more than {max} bytes")),
                };
                lzma::decompress_raw(&d[13..], props, size, max)?
            }
            Codec::Lzo => lzo::decompress(d, max)?,
            Codec::Xz => xz::decompress(d, max)?,
            Codec::Lz4 => lz4::block(d, max)?,
            Codec::Zstd => zstd::decompress(d, max)?,
        };
        if out.len() > max {
            return Err(format!("a block unpacks to more than {max} bytes"));
        }
        Ok(out)
    }
}

struct Super {
    inodes: u32,
    mtime: u32,
    block: usize,
    fragments: u32,
    codec: Result<Codec, u16>,
    flags: u16,
    ids: u16,
    root: u64,
    used: u64,
    id_table: u64,
    xattr_table: u64,
    inode_table: u64,
    dir_table: u64,
    frag_table: u64,
    export_table: u64,
}

fn superblock(b: &[u8]) -> Result<Super, String> {
    if !is_squashfs(b) {
        return Err("not a SquashFS 4 image".into());
    }
    let w = |o| le32(b, o).ok_or("superblock cut short");
    let h = |o| le16(b, o).ok_or("superblock cut short");
    let q = |o| le64(b, o).ok_or("superblock cut short");
    let s = Super {
        inodes: w(4)?,
        mtime: w(8)?,
        block: w(12)? as usize,
        fragments: w(16)?,
        codec: match h(20)? {
            1 => Ok(Codec::Gzip),
            2 => Ok(Codec::Lzma),
            3 => Ok(Codec::Lzo),
            4 => Ok(Codec::Xz),
            5 => Ok(Codec::Lz4),
            6 => Ok(Codec::Zstd),
            n => Err(n),
        },
        flags: h(24)?,
        ids: h(26)?,
        root: q(32)?,
        used: q(40)?,
        id_table: q(48)?,
        xattr_table: q(56)?,
        inode_table: q(64)?,
        dir_table: q(72)?,
        frag_table: q(80)?,
        export_table: q(88)?,
    };
    if !(4096..=1 << 20).contains(&s.block) || !s.block.is_power_of_two() {
        return Err(format!("block size {} isn't one SquashFS allows", s.block));
    }
    if u32::from(h(22)?) != s.block.trailing_zeros() {
        return Err("block size and its log disagree".into());
    }
    Ok(s)
}

/// An unpacked metadata block, and where the next one starts.
type Meta = (std::rc::Rc<Vec<u8>>, usize);

/// An opened image: the superblock, and metadata blocks once unpacked.
struct Image<'a> {
    b: &'a [u8],
    s: Super,
    codec: Codec,
    /// Unpacked metadata blocks by where they are: data and the next.
    cache: RefCell<HashMap<usize, Meta>>,
    unpacked: RefCell<usize>,
}

impl<'a> Image<'a> {
    fn open(b: &'a [u8]) -> Result<Image<'a>, String> {
        let s = superblock(b)?;
        let codec = s
            .codec
            .map_err(|n| format!("compression {n} isn't one SquashFS defines"))?;
        Ok(Image {
            b,
            s,
            codec,
            cache: RefCell::new(HashMap::new()),
            unpacked: RefCell::new(0),
        })
    }

    /// One metadata block: a 16-bit length (top bit: stored as is), then
    /// at most 8 KiB of data.
    fn meta(&self, at: usize) -> Result<Meta, String> {
        if let Some(c) = self.cache.borrow().get(&at) {
            return Ok(c.clone());
        }
        let h = le16(self.b, at).ok_or("metadata block runs past the end")? as usize;
        let n = h & 0x7fff;
        let raw = self
            .b
            .get(at + 2..at + 2 + n)
            .ok_or("metadata block runs past the end")?;
        let data = if h & 0x8000 != 0 {
            raw.to_vec()
        } else {
            self.codec.unpack(raw, META)?
        };
        let mut total = self.unpacked.borrow_mut();
        *total += data.len();
        if *total > MAX_META {
            return Err("too much metadata".into());
        }
        let entry = (std::rc::Rc::new(data), at + 2 + n);
        self.cache.borrow_mut().insert(at, entry.clone());
        Ok(entry)
    }

    /// `n` bytes of a metadata table, starting `offset` bytes into the
    /// block at `block`, continuing into the blocks after it.
    fn read(&self, mut block: usize, mut offset: usize, n: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::with_capacity(n.min(1 << 16));
        let mut hops = 0;
        while out.len() < n {
            let (d, next) = self.meta(block)?;
            if offset > d.len() {
                return Err("a reference points past its metadata block".into());
            }
            let take = (n - out.len()).min(d.len() - offset);
            out.extend_from_slice(&d[offset..offset + take]);
            if out.len() < n {
                block = next;
                offset = 0;
                hops += 1;
                if hops > MAX_META / META {
                    return Err("metadata runs on too long".into());
                }
            }
        }
        Ok(out)
    }

    /// Where a reference's table position lands: the block and offset after
    /// skipping `skip` bytes.
    fn advance(
        &self,
        mut block: usize,
        mut offset: usize,
        mut skip: usize,
    ) -> Result<(usize, usize), String> {
        for _ in 0..=MAX_META / META {
            let (d, next) = self.meta(block)?;
            if offset > d.len() {
                return Err("a reference points past its metadata block".into());
            }
            if offset + skip < d.len() {
                return Ok((block, offset + skip));
            }
            skip -= d.len() - offset;
            block = next;
            offset = 0;
            if skip == 0 {
                return Ok((block, 0));
            }
        }
        Err("metadata runs on too long".into())
    }

    fn inode(&self, r: u64) -> Result<Inode, String> {
        let block = self
            .s
            .inode_table
            .checked_add(r >> 16)
            .and_then(|x| usize::try_from(x).ok())
            .ok_or("inode reference out of range")?;
        let offset = (r & 0xffff) as usize;
        let h = self.read(block, offset, 16)?;
        let kind = u16::from_le_bytes([h[0], h[1]]);
        let mut ino = Inode {
            kind,
            mode: u32::from(u16::from_le_bytes([h[2], h[3]])),
            uid: u16::from_le_bytes([h[4], h[5]]),
            gid: u16::from_le_bytes([h[6], h[7]]),
            mtime: u32::from_le_bytes([h[8], h[9], h[10], h[11]]),
            number: u32::from_le_bytes([h[12], h[13], h[14], h[15]]),
            ..Inode::default()
        };
        let (block, offset) = self.advance(block, offset, 16)?;
        let g32 = |d: &[u8], o: usize| le32(d, o).unwrap_or(0);
        match kind {
            1 => {
                let d = self.read(block, offset, 16)?;
                ino.dir = Some((
                    g32(&d, 0),
                    u16::from_le_bytes([d[10], d[11]]),
                    u64::from(u16::from_le_bytes([d[8], d[9]])),
                ));
                ino.links = g32(&d, 4);
            }
            8 => {
                let d = self.read(block, offset, 24)?;
                ino.links = g32(&d, 0);
                ino.dir = Some((
                    g32(&d, 8),
                    u16::from_le_bytes([d[18], d[19]]),
                    u64::from(g32(&d, 4)),
                ));
            }
            2 | 9 => {
                let (fixed, start, size, frag, off) = if kind == 2 {
                    let d = self.read(block, offset, 16)?;
                    (
                        16,
                        u64::from(g32(&d, 0)),
                        u64::from(g32(&d, 12)),
                        g32(&d, 4),
                        g32(&d, 8),
                    )
                } else {
                    let d = self.read(block, offset, 40)?;
                    ino.links = g32(&d, 24);
                    ino.sparse = le64(&d, 16).unwrap_or(0);
                    (
                        40,
                        le64(&d, 0).unwrap_or(0),
                        le64(&d, 8).unwrap_or(0),
                        g32(&d, 28),
                        g32(&d, 32),
                    )
                };
                let bs = self.s.block as u64;
                let blocks = if frag == NO_FRAGMENT {
                    size.div_ceil(bs)
                } else {
                    size / bs
                };
                if blocks > (MAX_OUTPUT as u64) / bs + 1 {
                    return Err("a file larger than repX unpacks".into());
                }
                let (block, offset) = self.advance(block, offset, fixed)?;
                let list = self.read(block, offset, blocks as usize * 4)?;
                ino.file = Some(File {
                    start,
                    size,
                    fragment: (frag != NO_FRAGMENT).then_some((frag, off)),
                    blocks: list
                        .chunks_exact(4)
                        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                        .collect(),
                });
            }
            3 | 10 => {
                let d = self.read(block, offset, 8)?;
                ino.links = g32(&d, 0);
                let n = g32(&d, 4) as usize;
                if n > 1 << 16 {
                    return Err("symbolic link target too long".into());
                }
                let (block, offset) = self.advance(block, offset, 8)?;
                self.read(block, offset, n)?;
            }
            4..=7 | 11..=14 => {}
            n => return Err(format!("inode type {n} isn't one SquashFS defines")),
        }
        Ok(ino)
    }

    /// A directory's entries: name, inode reference and type.
    fn entries(
        &self,
        start: u32,
        offset: u16,
        size: u64,
    ) -> Result<Vec<(String, u64, u16)>, String> {
        // A directory's stated size counts three bytes more than its entries.
        let n = usize::try_from(size.saturating_sub(3)).map_err(|_| "directory too big")?;
        if n == 0 {
            return Ok(Vec::new());
        }
        if n > 64 << 20 {
            return Err("directory too big".into());
        }
        let block = self
            .s
            .dir_table
            .checked_add(u64::from(start))
            .and_then(|x| usize::try_from(x).ok())
            .ok_or("directory reference out of range")?;
        let d = self.read(block, usize::from(offset), n)?;
        let mut out = Vec::new();
        let mut at = 0;
        while at + 12 <= d.len() {
            let count = le32(&d, at).unwrap_or(0) as usize + 1;
            let iblock = le32(&d, at + 4).unwrap_or(0);
            let base = le32(&d, at + 8).unwrap_or(0);
            at += 12;
            if count > 256 {
                return Err("a directory header lists too many entries".into());
            }
            for _ in 0..count {
                let e = d.get(at..at + 8).ok_or("directory entry cut short")?;
                let off = u16::from_le_bytes([e[0], e[1]]);
                let _number = base.wrapping_add(i16::from_le_bytes([e[2], e[3]]) as i32 as u32);
                let kind = u16::from_le_bytes([e[4], e[5]]);
                let len = usize::from(u16::from_le_bytes([e[6], e[7]])) + 1;
                let name = d
                    .get(at + 8..at + 8 + len)
                    .ok_or("directory entry cut short")?;
                at += 8 + len;
                if let Some(name) = super::safe_name(name) {
                    out.push((name, u64::from(iblock) << 16 | u64::from(off), kind));
                }
                if out.len() > MAX_FILES {
                    return Err("too many directory entries".into());
                }
            }
        }
        Ok(out)
    }

    fn fragment(&self, i: u32) -> Result<(u64, u32), String> {
        if i >= self.s.fragments {
            return Err("a fragment index past the table".into());
        }
        let ptr_at = usize::try_from(self.s.frag_table).map_err(|_| "bad fragment table")?
            + (i as usize / 512) * 8;
        let block = le64(self.b, ptr_at).ok_or("fragment table runs past the end")?;
        let block = usize::try_from(block).map_err(|_| "bad fragment table")?;
        let e = self.read(block, (i as usize % 512) * 16, 16)?;
        Ok((le64(&e, 0).unwrap_or(0), le32(&e, 8).unwrap_or(0)))
    }

    /// A data block or fragment block: its size word's top bit (1 << 24)
    /// says it is stored as is.
    fn data(&self, at: u64, word: u32, max: usize) -> Result<Vec<u8>, String> {
        let n = (word & 0x00ff_ffff) as usize;
        let at = usize::try_from(at).map_err(|_| "bad block")?;
        let raw = self
            .b
            .get(at..at.checked_add(n).ok_or("bad block")?)
            .ok_or("a data block runs past the end of the image")?;
        if word & 1 << 24 != 0 {
            Ok(raw.to_vec())
        } else {
            self.codec.unpack(raw, max)
        }
    }

    fn file(&self, f: &File) -> Result<Vec<u8>, String> {
        let size = usize::try_from(f.size)
            .ok()
            .filter(|&s| s <= MAX_OUTPUT)
            .ok_or_else(|| format!("unpacks to more than {MAX_OUTPUT} bytes"))?;
        let bs = self.s.block;
        let mut out = Vec::with_capacity(size.min(1 << 26));
        let mut at = f.start;
        for &w in &f.blocks {
            let want = bs.min(size - out.len().min(size));
            if w & 0x00ff_ffff == 0 {
                // A sparse block: zeros, stored nowhere.
                out.resize(out.len() + want, 0);
                continue;
            }
            let d = self.data(at, w, bs)?;
            if d.len() < want {
                return Err("a data block unpacks short".into());
            }
            out.extend_from_slice(&d[..want]);
            at += u64::from(w & 0x00ff_ffff);
        }
        if let Some((i, off)) = f.fragment {
            let (start, word) = self.fragment(i)?;
            let d = self.data(start, word, bs)?;
            let tail = size - out.len().min(size);
            let off = off as usize;
            let t = d
                .get(off..off.checked_add(tail).ok_or("bad fragment")?)
                .ok_or("a file's tail runs past its fragment")?;
            out.extend_from_slice(t);
        }
        if out.len() != size {
            return Err(format!("unpacks to {} bytes, not {size}", out.len()));
        }
        Ok(out)
    }
}

#[derive(Default, Debug)]
struct Inode {
    kind: u16,
    mode: u32,
    uid: u16,
    gid: u16,
    mtime: u32,
    number: u32,
    links: u32,
    sparse: u64,
    /// A directory: start block, offset and size of its listing.
    dir: Option<(u32, u16, u64)>,
    file: Option<File>,
}

#[derive(Debug)]
struct File {
    start: u64,
    size: u64,
    fragment: Option<(u32, u32)>,
    blocks: Vec<u32>,
}

/// Every regular file under the root, depth first: path, inode reference,
/// size.
fn files(img: &Image) -> (Vec<(String, u64, u64)>, Vec<String>) {
    let mut out = Vec::new();
    let mut problems = Vec::new();
    let mut seen = HashSet::new();
    let mut stack = vec![(String::new(), img.s.root, 0usize)];
    while let Some((path, r, depth)) = stack.pop() {
        if depth > MAX_DEPTH || !seen.insert(r) {
            problems.push(format!("{path}: a directory seen before, or too deep"));
            continue;
        }
        let ino = match img.inode(r) {
            Ok(i) => i,
            Err(e) => {
                problems.push(format!("{path}: {e}"));
                continue;
            }
        };
        let Some((start, offset, size)) = ino.dir else {
            problems.push(format!("{path}: not a directory"));
            continue;
        };
        match img.entries(start, offset, size) {
            Ok(list) => {
                let mut dirs = Vec::new();
                for (name, child, kind) in list {
                    let full = join(&path, &name);
                    match kind {
                        1 | 8 => dirs.push((full, child, depth + 1)),
                        2 | 9 => match img.inode(child) {
                            Ok(i) => {
                                let size = i.file.as_ref().map_or(0, |f| f.size);
                                out.push((full, child, size));
                            }
                            Err(e) => problems.push(format!("{full}: {e}")),
                        },
                        _ => {}
                    }
                    if out.len() >= MAX_FILES {
                        problems.push("too many files".into());
                        return (out, problems);
                    }
                }
                // Keep the listing in directory order.
                stack.extend(dirs.into_iter().rev());
            }
            Err(e) => problems.push(format!("{path}: {e}")),
        }
    }
    (out, problems)
}

pub fn members(b: &[u8]) -> Result<Vec<Member>, String> {
    let img = Image::open(b)?;
    let (list, problems) = files(&img);
    if list.is_empty() {
        if let Some(p) = problems.first() {
            return Err(p.clone());
        }
    }
    Ok(list
        .into_iter()
        .map(|(name, r, size)| super::handled(name, size, r))
        .collect())
}

pub fn extract(b: &[u8], r: u64) -> Result<Vec<u8>, String> {
    let img = Image::open(b)?;
    let ino = img.inode(r)?;
    let f = ino.file.as_ref().ok_or("not a regular file")?;
    img.file(f)
}

const FLAGS: &[(u64, &str)] = &[
    (0x1, "inodes stored"),
    (0x2, "data stored"),
    (0x4, "check"),
    (0x8, "fragments stored"),
    (0x10, "no fragments"),
    (0x20, "always fragments"),
    (0x40, "duplicates removed"),
    (0x80, "exportable"),
    (0x100, "xattrs stored"),
    (0x200, "no xattrs"),
    (0x400, "compressor options"),
    (0x800, "ids stored"),
];

pub fn structure(b: &[u8]) -> Node {
    let s = match superblock(b) {
        Ok(s) => s,
        Err(e) => return Node::problem("SquashFS", e),
    };
    let codec = match s.codec {
        Ok(c) => c.name().to_string(),
        Err(n) => format!("unknown ({n})"),
    };
    let mut root = Node::field(
        "SquashFS",
        format!(
            "version 4.{}, {codec}, {} byte blocks",
            le16(b, 30).unwrap_or(0),
            s.block
        ),
    );
    let mut sb = Node::new("Superblock").at(0, 96);
    sb.add_at("Inodes", s.inodes.to_string(), 4, 4);
    sb.add_at("Modified", date(u64::from(s.mtime)), 8, 4);
    sb.add_at("Block size", s.block.to_string(), 12, 4);
    sb.add_at("Fragments", s.fragments.to_string(), 16, 4);
    sb.add_at("Compression", codec, 20, 2);
    sb.add_at(
        "Flags",
        crate::structure::flags(u64::from(s.flags), FLAGS),
        24,
        2,
    );
    sb.add_at("Owner and group IDs", s.ids.to_string(), 26, 2);
    sb.add_at(
        "Root inode",
        format!("block 0x{:x}, offset {}", s.root >> 16, s.root & 0xffff),
        32,
        8,
    );
    sb.add_at("Bytes used", s.used.to_string(), 40, 8);
    for (name, v, o) in [
        ("ID table", s.id_table, 48),
        ("Xattr ID table", s.xattr_table, 56),
        ("Inode table", s.inode_table, 64),
        ("Directory table", s.dir_table, 72),
        ("Fragment table", s.frag_table, 80),
        ("Export table", s.export_table, 88),
    ] {
        sb.add_at(
            name,
            if v == u64::MAX {
                "none".to_string()
            } else {
                format!("0x{v:x}")
            },
            o,
            8,
        );
    }
    if s.used > b.len() as u64 {
        sb.warn("Bytes used", "more than the file holds");
    }
    root.push(sb);
    if s.flags & 0x400 != 0 {
        let n = le16(b, 96).unwrap_or(0) & 0x7fff;
        root.push(Node::field("Compressor options", format!("{n} bytes")).at(98, n));
    }
    let img = match Image::open(b) {
        Ok(i) => i,
        Err(e) => {
            root.warn("Image", e);
            return root;
        }
    };
    let (list, problems) = files(&img);
    let mut all = Node::field("Files", list.len().to_string());
    for (path, r, size) in list.iter().take(crate::structure::MAX_ITEMS) {
        let mut n = Node::field(path.clone(), format!("{size} bytes"));
        if let Ok(i) = img.inode(*r) {
            n.value = format!(
                "{} {size} bytes, uid {} gid {}",
                mode_text(0o100000 | i.mode),
                i.uid,
                i.gid
            );
            n.add(
                "Inode",
                format!(
                    "{} ({})",
                    i.number,
                    if i.kind >= 8 { "extended" } else { "basic" }
                ),
            );
            n.add("Modified", date(u64::from(i.mtime)));
            if let Some(f) = &i.file {
                n.add("Blocks", f.blocks.len().to_string());
                if let Some((frag, off)) = f.fragment {
                    n.add("Tail", format!("fragment {frag}, offset {off}"));
                }
            }
            if i.links > 1 {
                n.add("Links", i.links.to_string());
            }
            if i.sparse > 0 {
                n.add("Sparse bytes", i.sparse.to_string());
            }
        }
        all.push(n);
    }
    all.capped(list.len());
    root.push(all);
    for p in problems.iter().take(100) {
        root.warn("Problem", p.clone());
    }
    root
}
