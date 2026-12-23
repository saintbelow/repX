//! Ported from Ghidra 12.0.3's memstate.cc and memstate.hh (`MemoryState`,
//! `MemoryBank`, `MemoryPageOverlay`, `MemoryImage`), with what Java's
//! `BytesPcodeExecutorStateSpace` adds (Apache-2.0; see
//! third_party/ghidra/NOTICE).
//!
//! The machine's state: one sparse, paged bank per address space, registers
//! and temporaries included. A bank may lie over a load image (the program's
//! bytes); written pages are copied on first write, and bytes nobody wrote
//! or mapped read as zero, as in Ghidra. Values are read and written in the
//! space's byte order. Every access is bounds-free: offsets wrap at 2^64.

use crate::pcode::{SpaceId, Spaces};
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::Arc;

pub const PAGE: usize = 4096;

/// Bytes a load image provides (Ghidra's `LoadImage`): `load` fills `buf`
/// from `addr` and leaves bytes it doesn't have untouched.
pub trait LoadImage: Send + Sync {
    fn load(&self, addr: u64, buf: &mut [u8]);
}

impl LoadImage for crate::image::Image {
    fn load(&self, addr: u64, buf: &mut [u8]) {
        let mut done = 0;
        while done < buf.len() {
            let at = addr.wrapping_add(done as u64);
            let src = self.bytes(at);
            if src.is_empty() {
                // Skip to the next region, if any, within this buffer.
                let next = self.regions.iter().map(|r| r.va).filter(|&v| v > at).min();
                match next {
                    Some(v) if v.wrapping_sub(addr) < buf.len() as u64 => {
                        done = v.wrapping_sub(addr) as usize;
                        continue;
                    }
                    _ => return,
                }
            }
            let n = src.len().min(buf.len() - done);
            buf[done..done + n].copy_from_slice(&src[..n]);
            done += n;
        }
    }
}

/// Page numbers are well spread already; one multiply is enough.
#[derive(Default)]
struct Fast(u64);

impl Hasher for Fast {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, b: &[u8]) {
        for &x in b {
            self.write_u64(x as u64);
        }
    }
    fn write_u64(&mut self, v: u64) {
        self.0 = (self.0 ^ v)
            .wrapping_mul(0x9e37_79b9_7f4a_7c15)
            .rotate_left(26);
    }
}

type Pages = HashMap<u64, Box<[u8; PAGE]>, BuildHasherDefault<Fast>>;

/// One space's bytes (`MemoryPageOverlay` over an optional `MemoryImage`).
#[derive(Clone, Default)]
struct Bank {
    big_endian: bool,
    word_size: u64,
    pages: Pages,
    image: Option<Arc<dyn LoadImage>>,
}

impl Bank {
    fn page(&self, n: u64) -> Option<&[u8; PAGE]> {
        self.pages.get(&n).map(|p| &**p)
    }

    fn page_mut(&mut self, n: u64) -> &mut [u8; PAGE] {
        let image = self.image.clone();
        self.pages.entry(n).or_insert_with(|| {
            let mut p = Box::new([0u8; PAGE]);
            if let Some(im) = image {
                im.load(n.wrapping_mul(PAGE as u64), &mut p[..]);
            }
            p
        })
    }

    fn read(&self, addr: u64, out: &mut [u8]) {
        let mut done = 0;
        while done < out.len() {
            let at = addr.wrapping_add(done as u64);
            let (n, skip) = (at / PAGE as u64, (at % PAGE as u64) as usize);
            let len = (PAGE - skip).min(out.len() - done);
            match self.page(n) {
                Some(p) => out[done..done + len].copy_from_slice(&p[skip..skip + len]),
                None => {
                    out[done..done + len].fill(0);
                    if let Some(im) = &self.image {
                        im.load(at, &mut out[done..done + len]);
                    }
                }
            }
            done += len;
        }
    }

    fn write(&mut self, addr: u64, data: &[u8]) {
        let mut done = 0;
        while done < data.len() {
            let at = addr.wrapping_add(done as u64);
            let (n, skip) = (at / PAGE as u64, (at % PAGE as u64) as usize);
            let len = (PAGE - skip).min(data.len() - done);
            self.page_mut(n)[skip..skip + len].copy_from_slice(&data[done..done + len]);
            done += len;
        }
    }
}

/// Every space's bytes (Ghidra's `MemoryState`).
#[derive(Clone, Default)]
pub struct MemoryState {
    banks: Vec<Bank>,
}

/// `constructValue`: bytes in a space's order as a number.
pub fn construct(b: &[u8], big_endian: bool) -> u64 {
    let mut v = 0u64;
    if big_endian {
        for &x in b {
            v = v << 8 | x as u64;
        }
    } else {
        for &x in b.iter().rev() {
            v = v << 8 | x as u64;
        }
    }
    v
}

/// `deconstructValue`: a number as bytes in a space's order.
pub fn deconstruct(v: u64, out: &mut [u8], big_endian: bool) {
    let n = out.len();
    for k in 0..n {
        let byte = if k < 8 { (v >> (8 * k)) as u8 } else { 0 };
        if big_endian {
            out[n - 1 - k] = byte;
        } else {
            out[k] = byte;
        }
    }
}

impl MemoryState {
    /// A bank for each of `spaces`.
    pub fn new(spaces: &Spaces) -> MemoryState {
        MemoryState {
            banks: spaces
                .0
                .iter()
                .map(|s| Bank {
                    big_endian: s.big_endian,
                    word_size: s.word_size.max(1) as u64,
                    ..Bank::default()
                })
                .collect(),
        }
    }

    fn bank(&self, space: SpaceId) -> Option<&Bank> {
        self.banks.get(space as usize)
    }

    fn bank_mut(&mut self, space: SpaceId) -> Option<&mut Bank> {
        self.banks.get_mut(space as usize)
    }

    /// Put `image` under a space: reads fall through to it until written.
    pub fn set_image(&mut self, space: SpaceId, image: Arc<dyn LoadImage>) {
        if let Some(b) = self.bank_mut(space) {
            b.image = Some(image);
        }
    }

    pub fn big_endian(&self, space: SpaceId) -> bool {
        self.bank(space).is_some_and(|b| b.big_endian)
    }

    /// Bytes per addressable unit (`AddrSpace::addressToByte`).
    pub fn word_size(&self, space: SpaceId) -> u64 {
        self.bank(space).map_or(1, |b| b.word_size)
    }

    /// `getChunk`: bytes as they lie in the space. Unknown spaces read zero.
    pub fn get_chunk(&self, space: SpaceId, off: u64, out: &mut [u8]) {
        match self.bank(space) {
            Some(b) => b.read(off, out),
            None => out.fill(0),
        }
    }

    /// `setChunk`. Writes to unknown spaces are dropped.
    pub fn set_chunk(&mut self, space: SpaceId, off: u64, data: &[u8]) {
        if let Some(b) = self.bank_mut(space) {
            b.write(off, data);
        }
    }

    /// `getValue`: up to 8 bytes as a number, in the space's byte order.
    pub fn get_value(&self, space: SpaceId, off: u64, size: usize) -> u64 {
        let mut b = [0u8; 8];
        let n = size.min(8);
        self.get_chunk(space, off, &mut b[..n]);
        construct(&b[..n], self.big_endian(space))
    }

    /// `setValue`: up to 8 bytes, in the space's byte order.
    pub fn set_value(&mut self, space: SpaceId, off: u64, size: usize, v: u64) {
        let mut b = [0u8; 8];
        let n = size.min(8);
        deconstruct(v, &mut b[..n], self.big_endian(space));
        self.set_chunk(space, off, &b[..n]);
    }

    /// A value of any size, as little-endian bytes of the number.
    pub fn get_le(&self, space: SpaceId, off: u64, size: usize) -> Vec<u8> {
        let mut b = vec![0u8; size];
        self.get_chunk(space, off, &mut b);
        if self.big_endian(space) {
            b.reverse();
        }
        b
    }

    /// A value of any size, from little-endian bytes of the number.
    pub fn set_le(&mut self, space: SpaceId, off: u64, value: &[u8]) {
        if self.big_endian(space) {
            let mut b = value.to_vec();
            b.reverse();
            self.set_chunk(space, off, &b);
        } else {
            self.set_chunk(space, off, value);
        }
    }

    /// Pages written in a space, by start address: what differs from the
    /// image beneath.
    pub fn written(&self, space: SpaceId) -> Vec<u64> {
        let mut v: Vec<u64> = self
            .bank(space)
            .map(|b| {
                b.pages
                    .keys()
                    .map(|n| n.wrapping_mul(PAGE as u64))
                    .collect()
            })
            .unwrap_or_default();
        v.sort_unstable();
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcode::{Space, SpaceKind};

    struct Img;
    impl LoadImage for Img {
        fn load(&self, addr: u64, buf: &mut [u8]) {
            for (k, b) in buf.iter_mut().enumerate() {
                let a = addr.wrapping_add(k as u64);
                if (0x1000..0x2000).contains(&a) {
                    *b = a as u8;
                }
            }
        }
    }

    #[test]
    fn values_pages_and_the_image_beneath() {
        let mut sp = Spaces::new(false);
        let ram = sp.add(Space {
            name: "ram".into(),
            kind: SpaceKind::Processor,
            addr_size: 8,
            word_size: 1,
            big_endian: false,
        });
        let be = sp.add(Space {
            name: "be".into(),
            kind: SpaceKind::Processor,
            addr_size: 4,
            word_size: 1,
            big_endian: true,
        });
        let mut m = MemoryState::new(&sp);
        m.set_image(ram, Arc::new(Img));
        assert_eq!(m.get_value(ram, 0x1004, 4), 0x0706_0504);
        assert_eq!(m.get_value(ram, 0x3000, 8), 0);
        // A write across a page boundary, and the image still beneath.
        m.set_value(ram, 0x1ffe, 4, 0xaabb_ccdd);
        assert_eq!(m.get_value(ram, 0x1ffe, 4), 0xaabb_ccdd);
        assert_eq!(m.get_value(ram, 0x1ff0, 1), 0xf0);
        assert_eq!(m.written(ram), vec![0x1000, 0x2000]);
        // Big-endian order, and wide values.
        m.set_value(be, 0x10, 4, 0x1122_3344);
        let mut raw = [0u8; 4];
        m.get_chunk(be, 0x10, &mut raw);
        assert_eq!(raw, [0x11, 0x22, 0x33, 0x44]);
        let wide: Vec<u8> = (0..16).collect();
        m.set_le(be, 0x20, &wide);
        assert_eq!(m.get_le(be, 0x20, 16), wide);
        m.get_chunk(be, 0x20, &mut raw);
        assert_eq!(raw, [15, 14, 13, 12]);
        // Wrapping at the top of the space never panics.
        m.set_value(ram, u64::MAX - 1, 4, 0x0102_0304);
        assert_eq!(m.get_value(ram, u64::MAX - 1, 4), 0x0102_0304);
        assert_eq!(m.get_value(ram, 0, 2), 0x0102);
        // Unknown spaces read zero and ignore writes.
        m.set_value(99, 0, 8, 1);
        assert_eq!(m.get_value(99, 0, 8), 0);
    }
}
