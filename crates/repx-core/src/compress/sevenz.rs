//! 7z archives: the signature header, the (often LZMA-compressed) header,
//! pack streams, folders of coders bound into chains, substreams and file
//! names. Folders decode with LZMA, LZMA2, copy, deflate, bzip2, delta and the
//! branch converters; encrypted folders and BCJ2 are refused by name.

use super::lzma::Result;
use crate::structure::Node;

pub const MAGIC: u64 = crate::structure::masked(&[b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c]);

pub fn is_7z(b: &[u8]) -> bool {
    crate::structure::has_magic(b, 0, MAGIC, 6)
}

#[derive(Clone, Debug, Default)]
struct Coder {
    id: Vec<u8>,
    ins: usize,
    outs: usize,
    props: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
struct Folder {
    coders: Vec<Coder>,
    /// (in stream, out stream) pairs.
    binds: Vec<(usize, usize)>,
    /// In streams fed by pack streams, in pack order.
    packed: Vec<usize>,
    sizes: Vec<u64>,
    crc: Option<u32>,
    first_pack: usize,
    substreams: usize,
}

/// One file of an archive.
#[derive(Clone, Debug, Default)]
pub struct Entry {
    pub name: String,
    pub size: u64,
    pub dir: bool,
    pub folder: Option<usize>,
    /// Where it starts in its folder once unpacked.
    pub start: u64,
    pub crc: Option<u32>,
    pub attributes: Option<u32>,
}

#[derive(Clone, Debug, Default)]
pub struct Archive {
    pub entries: Vec<Entry>,
    folders: Vec<Folder>,
    pack_at: usize,
    pack_sizes: Vec<u64>,
    pub header_encoded: bool,
}

struct R<'a> {
    b: &'a [u8],
    at: usize,
}

impl R<'_> {
    fn byte(&mut self) -> Result<u8> {
        let c = *self.b.get(self.at).ok_or("7z header ends early")?;
        self.at += 1;
        Ok(c)
    }

    fn num(&mut self) -> Result<u64> {
        let first = self.byte()?;
        let mut mask = 0x80u8;
        let mut v = 0u64;
        for i in 0..8 {
            if first & mask == 0 {
                let high = (first & mask.wrapping_sub(1)) as u64;
                return Ok(v | high << (8 * i));
            }
            v |= (self.byte()? as u64) << (8 * i);
            mask >>= 1;
        }
        Ok(v)
    }

    fn count(&mut self, cap: u64) -> Result<usize> {
        let n = self.num()?;
        if n > cap {
            return Err("7z header counts more than it holds".into());
        }
        Ok(n as usize)
    }

    fn u32(&mut self) -> Result<u32> {
        let s = self
            .b
            .get(self.at..self.at + 4)
            .ok_or("7z header ends early")?;
        self.at += 4;
        Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
    }

    fn bits(&mut self, n: usize) -> Result<Vec<bool>> {
        let mut out = Vec::with_capacity(n);
        let mut byte = 0u8;
        for i in 0..n {
            if i % 8 == 0 {
                byte = self.byte()?;
            }
            out.push(byte & (0x80 >> (i % 8)) != 0);
        }
        Ok(out)
    }

    fn defined(&mut self, n: usize) -> Result<Vec<bool>> {
        if self.byte()? != 0 {
            Ok(vec![true; n])
        } else {
            self.bits(n)
        }
    }

    fn digests(&mut self, n: usize) -> Result<Vec<Option<u32>>> {
        let d = self.defined(n)?;
        d.into_iter()
            .map(|x| if x { self.u32().map(Some) } else { Ok(None) })
            .collect()
    }

    fn expect(&mut self, id: u8) -> Result<()> {
        let c = self.byte()?;
        if c != id {
            return Err(format!("7z header: expected property {id}, found {c}"));
        }
        Ok(())
    }
}

fn folder(r: &mut R) -> Result<Folder> {
    let mut f = Folder::default();
    let n = r.count(64)?;
    for _ in 0..n {
        let flag = r.byte()?;
        let id = (0..flag & 15)
            .map(|_| r.byte())
            .collect::<Result<Vec<u8>>>()?;
        let (ins, outs) = if flag & 0x10 != 0 {
            (r.count(64)?, r.count(64)?)
        } else {
            (1, 1)
        };
        let props = if flag & 0x20 != 0 {
            let k = r.count(1 << 16)?;
            (0..k).map(|_| r.byte()).collect::<Result<Vec<u8>>>()?
        } else {
            Vec::new()
        };
        if flag & 0x80 != 0 {
            return Err("7z alternative coder methods aren't supported".into());
        }
        f.coders.push(Coder {
            id,
            ins,
            outs,
            props,
        });
    }
    let outs: usize = f.coders.iter().map(|c| c.outs).sum();
    let ins: usize = f.coders.iter().map(|c| c.ins).sum();
    for _ in 0..outs.saturating_sub(1) {
        f.binds.push((r.count(1024)?, r.count(1024)?));
    }
    let npacked = ins
        .checked_sub(f.binds.len())
        .ok_or("7z folder binds more than it has")?;
    if npacked == 1 {
        f.packed = (0..ins)
            .filter(|i| !f.binds.iter().any(|b| b.0 == *i))
            .take(1)
            .collect();
    } else {
        for _ in 0..npacked {
            f.packed.push(r.count(1024)?);
        }
    }
    Ok(f)
}

/// MainStreamsInfo (or the encoded header's): pack info, folders, substreams.
fn streams(r: &mut R, a: &mut Archive, sub: &mut Vec<(u64, Option<u32>)>) -> Result<()> {
    loop {
        match r.byte()? {
            0x00 => break,
            0x06 => {
                a.pack_at = 32usize
                    .checked_add(usize::try_from(r.num()?).map_err(|_| "bad pack position")?)
                    .ok_or("bad pack position")?;
                let n = r.count(1 << 20)?;
                loop {
                    match r.byte()? {
                        0x00 => break,
                        0x09 => a.pack_sizes = (0..n).map(|_| r.num()).collect::<Result<_>>()?,
                        0x0a => {
                            r.digests(n)?;
                        }
                        x => return Err(format!("7z pack info: unexpected property {x}")),
                    }
                }
            }
            0x07 => {
                r.expect(0x0b)?;
                let n = r.count(1 << 16)?;
                if r.byte()? != 0 {
                    return Err("7z external folders aren't supported".into());
                }
                let mut first = 0;
                for _ in 0..n {
                    let mut f = folder(r)?;
                    f.first_pack = first;
                    first += f.packed.len();
                    f.substreams = 1;
                    a.folders.push(f);
                }
                r.expect(0x0c)?;
                for f in a.folders.iter_mut() {
                    let outs: usize = f.coders.iter().map(|c| c.outs).sum();
                    f.sizes = (0..outs).map(|_| r.num()).collect::<Result<_>>()?;
                }
                loop {
                    match r.byte()? {
                        0x00 => break,
                        0x0a => {
                            let d = r.digests(a.folders.len())?;
                            for (f, c) in a.folders.iter_mut().zip(d) {
                                f.crc = c;
                            }
                        }
                        x => return Err(format!("7z unpack info: unexpected property {x}")),
                    }
                }
            }
            0x08 => {
                let mut id = r.byte()?;
                if id == 0x0d {
                    for f in a.folders.iter_mut() {
                        f.substreams = r.count(1 << 20)?;
                    }
                    id = r.byte()?;
                }
                let mut sizes: Vec<u64> = Vec::new();
                if id == 0x09 {
                    for f in &a.folders {
                        if f.substreams == 0 {
                            continue;
                        }
                        let mut sum = 0u64;
                        for _ in 1..f.substreams {
                            let s = r.num()?;
                            sum = sum.saturating_add(s);
                            sizes.push(s);
                        }
                        sizes.push(main_size(f).saturating_sub(sum));
                    }
                    id = r.byte()?;
                } else {
                    for f in &a.folders {
                        if f.substreams == 1 {
                            sizes.push(main_size(f));
                        }
                    }
                }
                let mut crcs: Vec<Option<u32>> = Vec::new();
                // Streams whose CRC the folder doesn't already give.
                let unknown = a
                    .folders
                    .iter()
                    .filter(|f| !(f.substreams == 1 && f.crc.is_some()))
                    .map(|f| f.substreams)
                    .sum::<usize>();
                while id != 0x00 {
                    if id == 0x0a {
                        let d = r.digests(unknown)?;
                        let mut di = d.into_iter();
                        for f in &a.folders {
                            if f.substreams == 1 && f.crc.is_some() {
                                crcs.push(f.crc);
                            } else {
                                for _ in 0..f.substreams {
                                    crcs.push(di.next().flatten());
                                }
                            }
                        }
                    } else {
                        return Err(format!("7z substreams: unexpected property {id}"));
                    }
                    id = r.byte()?;
                }
                if crcs.is_empty() {
                    for f in &a.folders {
                        for _ in 0..f.substreams {
                            crcs.push(if f.substreams == 1 { f.crc } else { None });
                        }
                    }
                }
                *sub = sizes
                    .into_iter()
                    .zip(crcs.into_iter().chain(std::iter::repeat(None)))
                    .collect();
            }
            x => return Err(format!("7z streams info: unexpected property {x}")),
        }
    }
    if sub.is_empty() {
        *sub = a.folders.iter().map(|f| (main_size(f), f.crc)).collect();
    }
    Ok(())
}

/// The size of a folder's final output: the out stream nothing binds.
fn main_size(f: &Folder) -> u64 {
    let outs: usize = f.coders.iter().map(|c| c.outs).sum();
    (0..outs)
        .find(|o| !f.binds.iter().any(|b| b.1 == *o))
        .and_then(|o| f.sizes.get(o).copied())
        .unwrap_or(0)
}

fn files(r: &mut R, a: &mut Archive, sub: &[(u64, Option<u32>)]) -> Result<()> {
    let n = r.count(1 << 20)?;
    let mut empty = vec![false; n];
    let mut empty_file: Vec<bool> = Vec::new();
    let mut names: Vec<String> = Vec::new();
    let mut attrs: Vec<Option<u32>> = vec![None; n];
    loop {
        let ty = r.num()?;
        if ty == 0 {
            break;
        }
        let size = usize::try_from(r.num()?).map_err(|_| "bad property size")?;
        let end =
            r.at.checked_add(size)
                .filter(|&e| e <= r.b.len())
                .ok_or("7z file property runs past the header")?;
        let mut p = R {
            b: &r.b[..end],
            at: r.at,
        };
        match ty {
            0x0e => empty = p.bits(n)?,
            0x0f => empty_file = p.bits(empty.iter().filter(|e| **e).count())?,
            0x11 => {
                if p.byte()? != 0 {
                    return Err("7z external names aren't supported".into());
                }
                let units: Vec<u16> = p.b[p.at..]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                names = units
                    .split(|&u| u == 0)
                    .take(n)
                    .map(String::from_utf16_lossy)
                    .collect();
            }
            0x15 => {
                let d = p.defined(n)?;
                if p.byte()? != 0 {
                    return Err("7z external attributes aren't supported".into());
                }
                for (k, def) in d.into_iter().enumerate() {
                    if def {
                        attrs[k] = Some(p.u32()?);
                    }
                }
            }
            _ => {}
        }
        r.at = end;
    }
    let mut stream = 0usize;
    let mut folder = 0usize;
    let mut in_folder = 0usize;
    let mut offset = 0u64;
    let mut empty_i = 0;
    for k in 0..n {
        let mut e = Entry {
            name: crate::structure::printable(names.get(k).map_or("", String::as_str)),
            attributes: attrs[k],
            ..Entry::default()
        };
        if empty[k] {
            let is_file = empty_file.get(empty_i).copied().unwrap_or(false);
            empty_i += 1;
            e.dir = !is_file && attrs[k].map_or(true, |a| a & 0x10 != 0);
        } else {
            while folder < a.folders.len() && in_folder >= a.folders[folder].substreams {
                folder += 1;
                in_folder = 0;
                offset = 0;
            }
            let (size, crc) = sub
                .get(stream)
                .copied()
                .ok_or("7z lists more files than streams")?;
            e.folder = Some(folder);
            e.start = offset;
            e.size = size;
            e.crc = crc;
            offset = offset.saturating_add(size);
            in_folder += 1;
            stream += 1;
        }
        a.entries.push(e);
    }
    Ok(())
}

fn header(r: &mut R, a: &mut Archive) -> Result<()> {
    let mut sub = Vec::new();
    loop {
        match r.byte()? {
            0x00 => return Ok(()),
            0x02 => loop {
                let t = r.num()?;
                if t == 0 {
                    break;
                }
                let n = usize::try_from(r.num()?).map_err(|_| "bad size")?;
                r.at = r.at.saturating_add(n);
            },
            0x03 => return Err("7z additional streams aren't supported".into()),
            0x04 => streams(r, a, &mut sub)?,
            0x05 => files(r, a, &sub)?,
            x => return Err(format!("7z header: unexpected property {x}")),
        }
    }
}

/// Read an archive's directory.
pub fn open(b: &[u8]) -> Result<Archive> {
    if !is_7z(b) || b.len() < 32 {
        return Err("not a 7z archive".into());
    }
    let crc = u32::from_le_bytes(b[8..12].try_into().map_err(|_| "short")?);
    if crate::container::crc32(&b[12..32]) != crc {
        return Err("the 7z start header's CRC is wrong".into());
    }
    let off = u64::from_le_bytes(b[12..20].try_into().map_err(|_| "short")?);
    let size = u64::from_le_bytes(b[20..28].try_into().map_err(|_| "short")?);
    let hcrc = u32::from_le_bytes(b[28..32].try_into().map_err(|_| "short")?);
    let start = usize::try_from(off)
        .ok()
        .and_then(|o| o.checked_add(32))
        .ok_or("bad header offset")?;
    let size = usize::try_from(size).map_err(|_| "bad header size")?;
    let mut head = b
        .get(start..start.saturating_add(size))
        .ok_or("the 7z header is past the end")?
        .to_vec();
    if crate::container::crc32(&head) != hcrc {
        return Err("the 7z header's CRC is wrong".into());
    }
    let mut encoded = false;
    for _ in 0..4 {
        match head.first() {
            Some(0x01) => {
                let mut a = Archive {
                    header_encoded: encoded,
                    ..Archive::default()
                };
                let mut r = R { b: &head, at: 1 };
                header(&mut r, &mut a)?;
                return Ok(a);
            }
            Some(0x17) => {
                // The header is itself packed, as a folder.
                let mut a = Archive::default();
                let mut sub = Vec::new();
                let mut r = R { b: &head, at: 1 };
                streams(&mut r, &mut a, &mut sub)?;
                if a.folders.is_empty() {
                    return Err("an empty encoded 7z header".into());
                }
                let out = decode_folder(b, &a, 0, 1 << 26)?;
                head = out;
                encoded = true;
            }
            _ => return Err("the 7z header is damaged".into()),
        }
    }
    Err("the 7z header nests too deeply".into())
}

/// A packed stream's bytes.
fn pack<'b>(b: &'b [u8], a: &Archive, index: usize) -> Result<&'b [u8]> {
    let mut at = a.pack_at;
    for s in a.pack_sizes.iter().take(index) {
        at = at
            .checked_add(usize::try_from(*s).map_err(|_| "bad size")?)
            .ok_or("bad size")?;
    }
    let n = usize::try_from(*a.pack_sizes.get(index).ok_or("missing pack stream")?)
        .map_err(|_| "bad size")?;
    b.get(at..at.checked_add(n).ok_or("bad size")?)
        .ok_or_else(|| "a 7z pack stream runs past the end".into())
}

/// The bytes a folder decodes to.
pub fn decode_folder(b: &[u8], a: &Archive, fi: usize, max: usize) -> Result<Vec<u8>> {
    let f = a.folders.get(fi).ok_or("no such folder")?;
    let outs: usize = f.coders.iter().map(|c| c.outs).sum();
    let main = (0..outs)
        .find(|o| !f.binds.iter().any(|x| x.1 == *o))
        .ok_or("the folder has no final output")?;
    let out = coder_out(b, a, f, main, max, 0)?;
    if let Some(c) = f.crc {
        if crate::container::crc32(&out) != c {
            return Err("a 7z folder's CRC doesn't match: the data is damaged".into());
        }
    }
    Ok(out)
}

/// The output stream `out` of a folder, decoding what feeds it.
fn coder_out(
    b: &[u8],
    a: &Archive,
    f: &Folder,
    out: usize,
    max: usize,
    depth: usize,
) -> Result<Vec<u8>> {
    if depth > 8 {
        return Err("7z coders chain too deeply".into());
    }
    // Which coder makes this stream, and its first input's index.
    let (mut oi, mut ii) = (0, 0);
    let mut found = None;
    for (k, c) in f.coders.iter().enumerate() {
        if out < oi + c.outs {
            found = Some((k, ii));
            break;
        }
        oi += c.outs;
        ii += c.ins;
    }
    let (k, first_in) = found.ok_or("a 7z bind names no coder")?;
    let c = &f.coders[k];
    if c.outs != 1 || c.ins != 1 {
        return Err(if c.id == [3, 3, 1, 0x1b] {
            "BCJ2 (four-stream x86) isn't supported".into()
        } else {
            "7z coders with several streams aren't supported".into()
        });
    }
    let size = usize::try_from(*f.sizes.get(out).ok_or("missing size")?).map_err(|_| "bad size")?;
    if size > max {
        return Err(format!("unpacks to more than {max} bytes"));
    }
    let input: Vec<u8> = match f.binds.iter().find(|x| x.0 == first_in) {
        Some(&(_, from)) => coder_out(b, a, f, from, max, depth + 1)?,
        None => {
            let p = f
                .packed
                .iter()
                .position(|&x| x == first_in)
                .ok_or("unbound 7z input")?;
            pack(b, a, f.first_pack + p)?.to_vec()
        }
    };
    let mut data = match c.id.as_slice() {
        [0x00] => input,
        [0x21] => super::lzma::decompress_lzma2(&input, max)?.0,
        [3, 1, 1] => super::lzma::decompress_raw(&input, &c.props, Some(size), max)?,
        [4, 1, 8] => crate::container::inflate(&input, max)?,
        [4, 2, 2] => super::bzip2::decompress(&input, max)?,
        [3] => {
            let mut d = input;
            super::xz::undelta(&mut d, *c.props.first().unwrap_or(&0) as usize + 1);
            d
        }
        [3, 3, 1, 3] | [3, 3, 5, 1] | [0x0a] => {
            let mut d = input;
            let id = match c.id.as_slice() {
                [3, 3, 1, 3] => 4,
                [3, 3, 5, 1] => 7,
                _ => 0x0a,
            };
            super::xz::unbranch(id, &mut d, 0)?;
            d
        }
        [6, 0xf1, 7, 1] => return Err("the archive is encrypted (AES)".into()),
        id => {
            return Err(format!(
                "the 7z method {} isn't one repX undoes",
                id.iter().map(|x| format!("{x:02x}")).collect::<String>()
            ))
        }
    };
    if data.len() < size {
        return Err("a 7z stream unpacks short".into());
    }
    data.truncate(size);
    Ok(data)
}

/// The archive's own headers, for the structure view.
pub fn header_structure(b: &[u8]) -> Node {
    let mut n = Node::field("7z", "").at(0, b.len());
    n.add_at(
        "Version",
        format!(
            "{}.{}",
            b.get(6).copied().unwrap_or(0),
            b.get(7).copied().unwrap_or(0)
        ),
        6,
        2,
    );
    match open(b) {
        Ok(a) => {
            n.add("Header", if a.header_encoded { "packed" } else { "plain" });
            let mut folders = crate::structure::Node::field("Folders", a.folders.len().to_string());
            for (i, f) in a.folders.iter().enumerate() {
                let methods: Vec<String> = f
                    .coders
                    .iter()
                    .map(|c| {
                        match c.id.as_slice() {
                            [0] => "copy",
                            [0x21] => "LZMA2",
                            [3, 1, 1] => "LZMA",
                            [4, 1, 8] => "deflate",
                            [4, 2, 2] => "bzip2",
                            [3] => "delta",
                            [3, 3, 1, 3] => "BCJ (x86)",
                            [3, 3, 1, 0x1b] => "BCJ2",
                            [3, 3, 5, 1] => "ARM",
                            [0x0a] => "ARM64",
                            [6, 0xf1, 7, 1] => "AES",
                            _ => "unknown",
                        }
                        .to_string()
                    })
                    .collect();
                folders.add(
                    format!("Folder {i}"),
                    format!(
                        "{} bytes, {} files, {}",
                        main_size(f),
                        f.substreams,
                        methods.join(" + ")
                    ),
                );
            }
            n.push(folders);
            n.value = format!("{} entries in {} folders", a.entries.len(), a.folders.len());
        }
        Err(e) => n.warn("Header", e),
    }
    n
}
