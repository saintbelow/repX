//! bzip2: Huffman-coded move-to-front runs, the inverse Burrows-Wheeler
//! transform and the final run-length step, with every block's CRC and the
//! stream's combined CRC checked. Concatenated streams are read in turn.

use super::lzma::Result;

const MAX_BLOCK: usize = 900_000;

struct Bits<'a> {
    b: &'a [u8],
    at: usize,
    hold: u64,
    n: u32,
}

impl Bits<'_> {
    fn get(&mut self, n: u32) -> Result<u32> {
        while self.n < n {
            let c = *self.b.get(self.at).ok_or("bzip2 data ends early")?;
            self.at += 1;
            self.hold = self.hold << 8 | c as u64;
            self.n += 8;
        }
        self.n -= n;
        Ok(((self.hold >> self.n) & ((1u64 << n) - 1)) as u32)
    }

    fn bit(&mut self) -> Result<bool> {
        Ok(self.get(1)? == 1)
    }

    /// Drop the bits left in the current byte.
    fn align(&mut self) {
        self.n -= self.n % 8;
    }

    /// Where the unread bytes start.
    fn next_byte(&self) -> usize {
        self.at - (self.n / 8) as usize
    }
}

/// bzip2's CRC: CRC-32 shifted left, its table built at run time.
pub fn crc(data: &[u8], mut c: u32) -> u32 {
    let mut table = [0u32; 256];
    for (i, t) in table.iter_mut().enumerate() {
        *t = (0..8).fold((i as u32) << 24, |c, _| {
            if c & 0x8000_0000 != 0 {
                c << 1 ^ 0x04c1_1db7
            } else {
                c << 1
            }
        });
    }
    for &x in data {
        c = c << 8 ^ table[((c >> 24) ^ x as u32) as usize];
    }
    c
}

struct Table {
    limit: [i32; 24],
    base: [i32; 24],
    perm: [u16; 258],
    min: u32,
}

fn table(len: &[u8]) -> Result<Table> {
    let min = *len.iter().min().ok_or("empty code")? as u32;
    let max = *len.iter().max().ok_or("empty code")? as u32;
    let mut t = Table {
        limit: [0; 24],
        base: [0; 24],
        perm: [0; 258],
        min,
    };
    let mut pp = 0;
    for i in min..=max {
        for (j, &l) in len.iter().enumerate() {
            if l as u32 == i {
                t.perm[pp] = j as u16;
                pp += 1;
            }
        }
    }
    let mut base = [0i32; 24];
    for &l in len {
        base[l as usize + 1] += 1;
    }
    for i in 1..24 {
        base[i] += base[i - 1];
    }
    let mut vec = 0i32;
    for i in min..=max {
        let i = i as usize;
        vec += base[i + 1] - base[i];
        t.limit[i] = vec - 1;
        vec <<= 1;
    }
    for i in min as usize + 1..=max as usize {
        base[i] = ((t.limit[i - 1] + 1) << 1) - base[i];
    }
    t.base = base;
    Ok(t)
}

fn decode(bits: &mut Bits, t: &Table, alpha: usize) -> Result<usize> {
    let mut n = t.min;
    let mut v = bits.get(n)? as i32;
    loop {
        if n > 20 {
            return Err("damaged bzip2 data (bad code)".into());
        }
        if v <= t.limit[n as usize] {
            break;
        }
        n += 1;
        v = v << 1 | bits.get(1)? as i32;
    }
    let i = v - t.base[n as usize];
    if i < 0 || i as usize >= alpha {
        return Err("damaged bzip2 data (bad code)".into());
    }
    Ok(t.perm[i as usize] as usize)
}

/// One block's bytes, after the inverse transform and the run-length step.
fn block(bits: &mut Bits, level: usize, max: usize, out: &mut Vec<u8>) -> Result<u32> {
    let want_crc = bits.get(32)?;
    if bits.bit()? {
        return Err("randomized bzip2 blocks (from bzip2 0.9.0) aren't supported".into());
    }
    let orig = bits.get(24)? as usize;
    let used16 = bits.get(16)?;
    let mut seq = Vec::new();
    for i in 0..16 {
        if used16 & (0x8000 >> i) != 0 {
            let w = bits.get(16)?;
            for j in 0..16 {
                if w & (0x8000 >> j) != 0 {
                    seq.push((i * 16 + j) as u8);
                }
            }
        }
    }
    if seq.is_empty() {
        return Err("damaged bzip2 data (no symbols)".into());
    }
    let alpha = seq.len() + 2;
    let groups = bits.get(3)? as usize;
    if !(2..=6).contains(&groups) {
        return Err("damaged bzip2 data (bad group count)".into());
    }
    let nsel = bits.get(15)? as usize;
    if nsel == 0 {
        return Err("damaged bzip2 data (no selectors)".into());
    }
    let mut mtf: Vec<u8> = (0..groups as u8).collect();
    let mut selectors = Vec::with_capacity(nsel.min(18_002));
    for _ in 0..nsel {
        let mut j = 0;
        while bits.bit()? {
            j += 1;
            if j >= groups {
                return Err("damaged bzip2 data (bad selector)".into());
            }
        }
        let v = mtf.remove(j);
        mtf.insert(0, v);
        if selectors.len() < 18_002 {
            selectors.push(v);
        }
    }
    let mut tables = Vec::new();
    for _ in 0..groups {
        let mut len = vec![0u8; alpha];
        let mut curr = bits.get(5)? as i32;
        for l in len.iter_mut() {
            loop {
                if !(1..=20).contains(&curr) {
                    return Err("damaged bzip2 data (bad code length)".into());
                }
                if !bits.bit()? {
                    break;
                }
                curr += if bits.bit()? { -1 } else { 1 };
            }
            *l = curr as u8;
        }
        tables.push(table(&len)?);
    }
    // Move-to-front runs into the transformed block.
    let limit = 100_000 * level;
    let mut tt: Vec<u32> = Vec::with_capacity(limit.min(MAX_BLOCK));
    let mut counts = [0usize; 256];
    let mut front: Vec<u8> = seq.clone();
    let eob = alpha - 1;
    let (mut group, mut left) = (0usize, 0usize);
    let (mut run, mut weight) = (0usize, 1usize);
    loop {
        if left == 0 {
            if group >= selectors.len() {
                return Err("damaged bzip2 data (out of selectors)".into());
            }
            left = 50;
            group += 1;
        }
        left -= 1;
        let t = &tables[selectors[group - 1] as usize];
        let sym = decode(bits, t, alpha)?;
        if sym <= 1 {
            run += weight << sym;
            weight <<= 1;
            if run > limit {
                return Err("damaged bzip2 data (run too long)".into());
            }
            continue;
        }
        if run > 0 {
            let c = front[0];
            if tt.len() + run > limit {
                return Err("damaged bzip2 data (block too long)".into());
            }
            counts[c as usize] += run;
            tt.extend(std::iter::repeat(c as u32).take(run));
            run = 0;
            weight = 1;
        }
        if sym == eob {
            break;
        }
        let idx = sym - 1;
        if idx >= front.len() {
            return Err("damaged bzip2 data (bad symbol)".into());
        }
        let c = front.remove(idx);
        front.insert(0, c);
        if tt.len() >= limit {
            return Err("damaged bzip2 data (block too long)".into());
        }
        counts[c as usize] += 1;
        tt.push(c as u32);
    }
    let n = tt.len();
    if orig >= n.max(1) {
        return Err("damaged bzip2 data (bad origin pointer)".into());
    }
    // The inverse Burrows-Wheeler transform, as a chain of next pointers.
    let mut cf = [0usize; 256];
    let mut sum = 0;
    for (i, c) in counts.iter().enumerate() {
        cf[i] = sum;
        sum += c;
    }
    for i in 0..n {
        let uc = (tt[i] & 0xff) as usize;
        tt[cf[uc]] |= (i as u32) << 8;
        cf[uc] += 1;
    }
    let mut pos = tt[orig] >> 8;
    let start = out.len();
    // Undo the first run-length step as the bytes come out.
    let (mut last, mut same) = (None::<u8>, 0usize);
    let mut k = 0;
    while k < n {
        let e = *tt.get(pos as usize).ok_or("damaged bzip2 data")?;
        let c = e as u8;
        pos = e >> 8;
        k += 1;
        if same == 4 {
            let extra = c as usize;
            if out.len() + extra > max {
                return Err(format!("unpacks to more than {max} bytes"));
            }
            let l = last.unwrap_or(0);
            out.extend(std::iter::repeat(l).take(extra));
            same = 0;
            last = None;
            continue;
        }
        if Some(c) == last {
            same += 1;
        } else {
            same = 1;
            last = Some(c);
        }
        if out.len() >= max {
            return Err(format!("unpacks to more than {max} bytes"));
        }
        out.push(c);
    }
    let got = !crc(&out[start..], !0);
    if got != want_crc {
        return Err("a bzip2 block's CRC doesn't match: the data is damaged".into());
    }
    Ok(got)
}

/// Decompress every stream in a bzip2 file.
pub fn decompress(b: &[u8], max: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = b;
    let mut streams = 0;
    while rest.len() >= 4 && streams < 4096 {
        if !rest.starts_with(b"BZh") || !(b'1'..=b'9').contains(&rest[3]) {
            if streams == 0 {
                return Err("not a bzip2 stream".into());
            }
            break;
        }
        let level = (rest[3] - b'0') as usize;
        let mut bits = Bits {
            b: rest,
            at: 4,
            hold: 0,
            n: 0,
        };
        let mut combined = 0u32;
        loop {
            let hi = bits.get(24)?;
            let lo = bits.get(24)?;
            match (hi, lo) {
                (0x31_4159, 0x26_5359) => {
                    let c = block(&mut bits, level, max, &mut out)?;
                    combined = combined.rotate_left(1) ^ c;
                }
                (0x17_7245, 0x38_5090) => {
                    if bits.get(32)? != combined {
                        return Err("the bzip2 stream's CRC doesn't match".into());
                    }
                    bits.align();
                    break;
                }
                _ => return Err("damaged bzip2 data (bad block magic)".into()),
            }
        }
        rest = &rest[bits.next_byte()..];
        streams += 1;
    }
    if streams == 0 {
        return Err("not a bzip2 stream".into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bzip2_crc_and_a_known_stream() {
        // CRC-32/BZIP2 check value.
        assert_eq!(!crc(b"123456789", !0), 0xfc89_1918);
        // `printf 'hello hello hello hello\n' | bzip2`
        let b = [
            0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x6f, 0x4f, 0x10, 0xf3,
            0x00, 0x00, 0x05, 0xd1, 0x00, 0x00, 0x10, 0x40, 0x00, 0x02, 0x44, 0xa0, 0x00, 0x30,
            0xc0, 0x02, 0xa8, 0x34, 0x71, 0x0d, 0xad, 0x87, 0x0f, 0x17, 0x72, 0x45, 0x38, 0x50,
            0x90, 0x6f, 0x4f, 0x10, 0xf3,
        ];
        assert_eq!(decompress(&b, 100).unwrap(), b"hello hello hello hello\n");
        for cut in 0..b.len() - 1 {
            assert!(decompress(&b[..cut], 100).is_err(), "cut at {cut}");
        }
    }
}
