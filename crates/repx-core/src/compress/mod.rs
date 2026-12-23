//! The containers [`crate::container`] reads beyond ar, ZIP, gzip and tar,
//! and the decompressors they need, all written here: xz and `.lzma`
//! (LZMA, LZMA2), 7z, bzip2 and Zstandard; plus the dyld shared cache, and
//! firmware files whose memory regions or parts are members (Intel HEX,
//! S-records, U-Boot images).

pub mod bzip2;
pub mod lz4;
pub mod lzfse;
pub mod lzma;
pub mod lzo;
pub mod lzss;
pub mod sevenz;
pub mod xz;
pub mod zstd;

use crate::container::{Kind, Member, Packing, MAX_OUTPUT};
use crate::structure::{firmware, Node};

const BZH: u64 = crate::structure::masked(b"BZh");

fn is_bzip2(b: &[u8]) -> bool {
    crate::structure::has_magic(b, 0, BZH, 3) && b.get(3).is_some_and(|c| (b'1'..=b'9').contains(c))
}

/// A `.lzma` stream: the usual properties byte, a sane dictionary size and
/// the range coder's zero first byte.
fn is_lzma_alone(b: &[u8]) -> bool {
    let dict = b
        .get(1..5)
        .map_or(0, |d| u32::from_le_bytes([d[0], d[1], d[2], d[3]]));
    b.len() > 18
        && b[0] == 0x5d
        && (dict.is_power_of_two() || (dict >> 1).is_power_of_two() && dict.count_ones() == 2)
        && (1 << 12..=1 << 30).contains(&dict)
        && b[13] == 0
}

/// Which of these containers `b` is.
pub fn detect(b: &[u8]) -> Option<Kind> {
    if crate::structure::dyld_cache::is_cache(b) {
        Some(Kind::DyldCache)
    } else if xz::is_xz(b) {
        Some(Kind::Xz)
    } else if sevenz::is_7z(b) {
        Some(Kind::SevenZip)
    } else if is_bzip2(b) {
        Some(Kind::Bzip2)
    } else if zstd::is_zstd(b) {
        Some(Kind::Zstd)
    } else if is_lzma_alone(b) {
        Some(Kind::Lzma)
    } else if lz4::is_frame(b) {
        Some(Kind::Lz4)
    } else if lz4::is_legacy(b) {
        Some(Kind::Lz4Legacy)
    } else if lzo::is_lzop(b) {
        Some(Kind::Lzop)
    } else if lzss::is_complzss(b) {
        Some(Kind::CompLzss)
    } else if lzfse::is_lzfse(b) {
        Some(Kind::Lzfse)
    } else if firmware::is_ihex(b) {
        Some(Kind::IntelHex)
    } else if firmware::is_srec(b) {
        Some(Kind::SRecord)
    } else if firmware::is_uimage(b) {
        Some(Kind::UImage)
    } else {
        None
    }
}

fn stream(b: &[u8], k: Kind) -> Result<Vec<u8>, String> {
    match k {
        Kind::Xz => xz::decompress(b, MAX_OUTPUT),
        Kind::Lzma => lzma::decompress_alone(b, MAX_OUTPUT),
        Kind::Bzip2 => bzip2::decompress(b, MAX_OUTPUT),
        Kind::Zstd => zstd::decompress(b, MAX_OUTPUT),
        Kind::Lz4 => lz4::decompress_frames(b, MAX_OUTPUT).map(|f| f.0),
        Kind::Lz4Legacy => lz4::decompress_legacy(b, MAX_OUTPUT),
        Kind::Lzop => lzo::decompress_lzop(b, MAX_OUTPUT),
        Kind::CompLzss => lzss::decompress_comp(b, MAX_OUTPUT),
        Kind::Lzfse => lzfse::decompress(b, MAX_OUTPUT),
        _ => Err("not a compressed stream".into()),
    }
}

/// What a stream says it unpacks to, without unpacking it: xz's index
/// (of the last stream), zstd's frame content size, the `.lzma` header's.
/// 0 when it doesn't say.
fn stated_size(b: &[u8], k: Kind) -> u64 {
    let le32 = |o: usize| crate::structure::le32(b, o).map_or(0, u64::from);
    match k {
        Kind::Xz if b.len() >= 24 => {
            let backward = (le32(b.len() - 8) + 1) * 4;
            let Some(index) = b.len().checked_sub(12 + backward as usize) else {
                return 0;
            };
            let mut at = index + 1;
            let v = |at: &mut usize| -> Option<u64> {
                let mut x = 0u64;
                for i in 0..9 {
                    let c = *b.get(*at)?;
                    *at += 1;
                    x |= ((c & 0x7f) as u64) << (7 * i);
                    if c & 0x80 == 0 {
                        return Some(x);
                    }
                }
                None
            };
            let n = v(&mut at).unwrap_or(0).min(100_000);
            let mut total = 0u64;
            for _ in 0..n {
                v(&mut at);
                total = total.saturating_add(v(&mut at).unwrap_or(0));
            }
            total
        }
        Kind::Zstd => {
            let Some(&fhd) = b.get(4) else { return 0 };
            let single = fhd & 0x20 != 0;
            let at = 5 + usize::from(!single) + [0, 1, 2, 4][(fhd & 3) as usize];
            let n = [usize::from(single), 2, 4, 8][(fhd >> 6) as usize];
            let v = b
                .get(at..at + n)
                .map_or(0, |s| s.iter().rev().fold(0u64, |a, &c| a << 8 | c as u64));
            if n == 2 {
                v + 256
            } else {
                v
            }
        }
        Kind::Lz4 => match b.get(4) {
            Some(flg) if flg & 8 != 0 => b
                .get(6..14)
                .map_or(0, |s| u64::from_le_bytes(s.try_into().unwrap_or([0; 8]))),
            _ => 0,
        },
        Kind::CompLzss => lzss::header(b).map_or(0, |h| u64::from(h.size)),
        Kind::Lzma => b
            .get(5..13)
            .map_or(0, |s| u64::from_le_bytes(s.try_into().unwrap_or([0; 8])))
            .min(u64::MAX - 1),
        _ => 0,
    }
}

fn regions(b: &[u8], k: Kind) -> firmware::Image {
    if k == Kind::IntelHex {
        firmware::read_ihex(b).0
    } else {
        firmware::read_srec(b).0
    }
}

/// List the members of one.
pub fn members(b: &[u8], k: Kind) -> Result<Vec<Member>, String> {
    match k {
        Kind::DyldCache => Ok(crate::structure::dyld_cache::images(b)
            .into_iter()
            .enumerate()
            .map(|(i, (path, _, at))| {
                let mut m = Member::plain(path, at.unwrap_or(0), 0);
                m.size = at.map_or(0, |h| crate::structure::dyld_cache::image_size(b, h));
                m.packing = Packing::DyldImage(i);
                m
            })
            .collect()),
        Kind::Xz
        | Kind::Lzma
        | Kind::Bzip2
        | Kind::Zstd
        | Kind::Lz4
        | Kind::Lz4Legacy
        | Kind::Lzop
        | Kind::CompLzss
        | Kind::Lzfse => {
            // One stream, one member, its size as the stream states it;
            // lzop keeps the packed file's name.
            let name = match lzo::header(b) {
                Ok(h) if k == Kind::Lzop && !h.name.is_empty() => h.name,
                _ => "data".into(),
            };
            let mut m = Member::plain(name, 0, b.len());
            m.size = stated_size(b, k);
            m.packing = Packing::Stream(k);
            Ok(vec![m])
        }
        Kind::SevenZip => {
            let a = sevenz::open(b)?;
            Ok(a.entries
                .iter()
                .filter(|e| !e.dir)
                .map(|e| {
                    let mut m = Member::plain(e.name.clone(), 0, 0);
                    m.size = e.size;
                    m.crc = e.crc;
                    m.packing = match e.folder {
                        Some(f) => Packing::SevenZip {
                            folder: f,
                            start: e.start,
                        },
                        None => Packing::Stored,
                    };
                    m
                })
                .collect())
        }
        Kind::IntelHex | Kind::SRecord => Ok(regions(b, k)
            .iter()
            .enumerate()
            .map(|(i, (addr, data))| {
                let mut m = Member::plain(format!("0x{addr:08x}.bin"), 0, 0);
                m.size = data.len() as u64;
                m.packing = Packing::Region(i);
                m
            })
            .collect()),
        Kind::UImage => Ok(firmware::uimage_parts(b)
            .into_iter()
            .enumerate()
            .map(|(i, (o, s))| Member::plain(format!("part{i}"), o, s))
            .collect()),
        _ => Err("repX can't open this kind of container".into()),
    }
}

/// Unpack one member.
pub fn extract(b: &[u8], m: &Member) -> Result<Vec<u8>, String> {
    match m.packing {
        Packing::DyldImage(i) => crate::structure::dyld_cache::extract(b, i),
        Packing::Stream(k) => stream(b, k),
        Packing::SevenZip { folder, start } => {
            let a = sevenz::open(b)?;
            let all = sevenz::decode_folder(b, &a, folder, MAX_OUTPUT)?;
            let s = usize::try_from(start).map_err(|_| "bad offset")?;
            let n = usize::try_from(m.size).map_err(|_| "bad size")?;
            all.get(s..s.checked_add(n).ok_or("bad size")?)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| format!("{} runs past the end of its folder", m.name))
        }
        Packing::Region(i) => {
            let k = detect(b).ok_or("not a firmware file")?;
            regions(b, k)
                .into_iter()
                .nth(i)
                .map(|r| r.1)
                .ok_or_else(|| "no such region".into())
        }
        _ => Err(format!("{} can't be unpacked", m.name)),
    }
}

/// A container's own headers, for the structure view.
pub fn header_structure(b: &[u8]) -> Option<Node> {
    match detect(b)? {
        Kind::Xz => Some(match xz::decompress_info(b, 1 << 26) {
            Ok((_, n)) => n,
            Err(e) => Node::problem("xz", e),
        }),
        Kind::SevenZip => Some(sevenz::header_structure(b)),
        Kind::Bzip2 => Some(Node::field(
            "bzip2",
            format!("block size {}00 kB", b[3] as char),
        )),
        Kind::Zstd => Some(Node::field("Zstandard", "frames")),
        Kind::Lz4 => Some(lz4_structure(b)),
        Kind::Lz4Legacy => Some(Node::field("LZ4", "legacy format, blocks of up to 8 MiB")),
        Kind::Lzop => Some(lzop_structure(b)),
        Kind::Lzfse => Some(Node::field(
            "LZFSE",
            match b.get(..4) {
                Some(b"bvx2") => "LZFSE blocks",
                Some(b"bvxn") => "LZVN blocks",
                _ => "stored blocks",
            },
        )),
        Kind::CompLzss => Some(match lzss::header(b) {
            Ok(h) => {
                let mut n = Node::field("LZSS", "Apple's complzss header").at(0, lzss::HEADER);
                n.add_at("Adler-32", format!("0x{:08x}", h.checksum), 8, 4);
                n.add_at("Unpacked size", h.size.to_string(), 12, 4);
                n.add_at("Packed size", h.packed.to_string(), 16, 4);
                n
            }
            Err(e) => Node::problem("LZSS", e),
        }),
        Kind::Lzma => Some(Node::field(
            "LZMA",
            format!(
                "dictionary {} bytes",
                u32::from_le_bytes([b[1], b[2], b[3], b[4]])
            ),
        )),
        _ => None,
    }
}

fn lz4_structure(b: &[u8]) -> Node {
    match lz4::decompress_frames(b, 1 << 26) {
        Ok((out, frames)) => {
            let mut n = Node::field(
                "LZ4",
                format!("{} frames, {} bytes unpacked", frames.len(), out.len()),
            );
            for (i, f) in frames.iter().enumerate().take(crate::structure::MAX_ITEMS) {
                let mut x = Node::field(
                    format!("Frame {}", i + 1),
                    format!("{} blocks of up to {} KiB", f.blocks, f.block_max >> 10),
                );
                x.add(
                    "Blocks",
                    if f.independent {
                        "independent"
                    } else {
                        "linked"
                    },
                );
                x.add(
                    "Checksums",
                    match (f.block_checksums, f.content_checksum) {
                        (true, true) => "blocks and content",
                        (true, false) => "blocks",
                        (false, true) => "content",
                        (false, false) => "none",
                    },
                );
                if let Some(s) = f.content_size {
                    x.add("Content size", s.to_string());
                }
                n.push(x);
            }
            n
        }
        Err(e) => Node::problem("LZ4", e),
    }
}

fn lzop_structure(b: &[u8]) -> Node {
    match lzo::header(b) {
        Ok(h) => {
            let mut n = Node::field("lzop", h.name.clone()).at(0, h.data);
            n.add("Version", format!("0x{:x}", h.version));
            n.add(
                "Method",
                match h.method {
                    1 => "LZO1X-1",
                    2 => "LZO1X-1(15)",
                    _ => "LZO1X-999",
                },
            );
            if h.level != 0 {
                n.add("Level", h.level.to_string());
            }
            n.add("Mode", crate::fs::mode_text(h.mode));
            n.add("Modified", crate::structure::date(h.mtime));
            n.add("Flags", format!("0x{:x}", h.flags));
            n
        }
        Err(e) => Node::problem("lzop", e),
    }
}
