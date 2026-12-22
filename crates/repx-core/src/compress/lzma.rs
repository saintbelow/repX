//! LZMA and LZMA2, as xz, 7z and UEFI use them, and the `.lzma` ("LZMA
//! alone") stream. A range decoder over adaptive bit probabilities, written
//! from the format's specification; output is capped by the caller.

const PROBS: u16 = 1 << 10;
const STATES: usize = 12;
const POS_STATES_MAX: usize = 1 << 4;
const END_POS_MODEL: usize = 14;
const FULL_DISTANCES: usize = 1 << (END_POS_MODEL >> 1);
const ALIGN_BITS: usize = 4;
const MATCH_MIN: usize = 2;

pub type Result<T> = std::result::Result<T, String>;

struct Range<'a> {
    b: &'a [u8],
    at: usize,
    range: u32,
    code: u32,
}

impl<'a> Range<'a> {
    fn new(b: &'a [u8]) -> Result<Range<'a>> {
        if b.len() < 5 || b[0] != 0 {
            return Err("damaged LZMA data (bad range coder start)".into());
        }
        let code = u32::from_be_bytes([b[1], b[2], b[3], b[4]]);
        Ok(Range {
            b,
            at: 5,
            range: 0xffff_ffff,
            code,
        })
    }

    fn byte(&mut self) -> Result<u8> {
        let c = *self.b.get(self.at).ok_or("LZMA data ends early")?;
        self.at += 1;
        Ok(c)
    }

    fn normalize(&mut self) -> Result<()> {
        if self.range < 1 << 24 {
            self.range <<= 8;
            self.code = self.code << 8 | self.byte()? as u32;
        }
        Ok(())
    }

    fn direct(&mut self, n: u32) -> Result<u32> {
        let mut res = 0u32;
        for _ in 0..n {
            self.range >>= 1;
            self.code = self.code.wrapping_sub(self.range);
            let t = 0u32.wrapping_sub(self.code >> 31);
            self.code = self.code.wrapping_add(self.range & t);
            if self.code == self.range {
                return Err("damaged LZMA data".into());
            }
            self.normalize()?;
            res = (res << 1).wrapping_add(t.wrapping_add(1));
        }
        Ok(res)
    }

    fn bit(&mut self, p: &mut u16) -> Result<u32> {
        let bound = (self.range >> 11) * *p as u32;
        let bit = if self.code < bound {
            *p += ((1 << 11) - *p) >> 5;
            self.range = bound;
            0
        } else {
            *p -= *p >> 5;
            self.code -= bound;
            self.range -= bound;
            1
        };
        self.normalize()?;
        Ok(bit)
    }

    fn tree(&mut self, probs: &mut [u16], bits: u32) -> Result<u32> {
        let mut m = 1usize;
        for _ in 0..bits {
            m = (m << 1) + self.bit(&mut probs[m])? as usize;
        }
        Ok(m as u32 - (1 << bits))
    }

    fn reverse(&mut self, probs: &mut [u16], bits: u32) -> Result<u32> {
        let mut m = 1usize;
        let mut sym = 0u32;
        for i in 0..bits {
            let b = self.bit(&mut probs[m])?;
            m = (m << 1) + b as usize;
            sym |= b << i;
        }
        Ok(sym)
    }
}

struct LenDecoder {
    choice: u16,
    choice2: u16,
    low: [[u16; 8]; POS_STATES_MAX],
    mid: [[u16; 8]; POS_STATES_MAX],
    high: [u16; 256],
}

impl LenDecoder {
    fn new() -> LenDecoder {
        LenDecoder {
            choice: PROBS,
            choice2: PROBS,
            low: [[PROBS; 8]; POS_STATES_MAX],
            mid: [[PROBS; 8]; POS_STATES_MAX],
            high: [PROBS; 256],
        }
    }

    fn decode(&mut self, rc: &mut Range, pos_state: usize) -> Result<usize> {
        if rc.bit(&mut self.choice)? == 0 {
            return Ok(rc.tree(&mut self.low[pos_state], 3)? as usize);
        }
        if rc.bit(&mut self.choice2)? == 0 {
            return Ok(8 + rc.tree(&mut self.mid[pos_state], 3)? as usize);
        }
        Ok(16 + rc.tree(&mut self.high, 8)? as usize)
    }
}

/// The literal, match and length models with the coder's state.
pub struct Lzma {
    lc: u32,
    lp: u32,
    pb: u32,
    literals: Vec<u16>,
    pos_slot: [[u16; 64]; 4],
    pos: [u16; 1 + FULL_DISTANCES - END_POS_MODEL],
    align: [u16; 1 << ALIGN_BITS],
    is_match: [u16; STATES << 4],
    is_rep: [u16; STATES],
    is_rep_g0: [u16; STATES],
    is_rep_g1: [u16; STATES],
    is_rep_g2: [u16; STATES],
    is_rep0_long: [u16; STATES << 4],
    len: LenDecoder,
    rep_len: LenDecoder,
    state: usize,
    reps: [usize; 4],
}

impl Lzma {
    /// Models for the properties byte (lc, lp, pb).
    pub fn new(props: u8) -> Result<Lzma> {
        if props >= 9 * 5 * 5 {
            return Err("bad LZMA properties".into());
        }
        let (lc, lp, pb) = (props as u32 % 9, props as u32 / 9 % 5, props as u32 / 45);
        Ok(Lzma {
            lc,
            lp,
            pb,
            literals: vec![PROBS; 0x300 << (lc + lp)],
            pos_slot: [[PROBS; 64]; 4],
            pos: [PROBS; 1 + FULL_DISTANCES - END_POS_MODEL],
            align: [PROBS; 1 << ALIGN_BITS],
            is_match: [PROBS; STATES << 4],
            is_rep: [PROBS; STATES],
            is_rep_g0: [PROBS; STATES],
            is_rep_g1: [PROBS; STATES],
            is_rep_g2: [PROBS; STATES],
            is_rep0_long: [PROBS; STATES << 4],
            len: LenDecoder::new(),
            rep_len: LenDecoder::new(),
            state: 0,
            reps: [0; 4],
        })
    }

    /// Back to the start: probabilities and state, not the dictionary.
    fn reset_state(&mut self) {
        let props = (self.pb * 5 + self.lp) * 9 + self.lc;
        if let Ok(n) = Lzma::new(props as u8) {
            *self = n;
        }
    }

    fn distance(&mut self, rc: &mut Range, len: usize) -> Result<usize> {
        let lstate = len.min(3);
        let slot = rc.tree(&mut self.pos_slot[lstate], 6)? as usize;
        if slot < 4 {
            return Ok(slot);
        }
        let bits = (slot >> 1) as u32 - 1;
        let mut dist = (2 | (slot & 1)) << bits;
        if slot < END_POS_MODEL {
            let base = dist - slot;
            dist += rc.reverse(&mut self.pos[base..], bits)? as usize;
        } else {
            dist += (rc.direct(bits - ALIGN_BITS as u32)? as usize) << ALIGN_BITS;
            dist += rc.reverse(&mut self.align, ALIGN_BITS as u32)? as usize;
        }
        Ok(dist)
    }

    /// Decode into `out` (the dictionary is `out[dict..]`) until `want`
    /// bytes are written or, when `want` is `None`, an end marker.
    fn run(
        &mut self,
        rc: &mut Range,
        out: &mut Vec<u8>,
        dict: usize,
        want: Option<usize>,
        max: usize,
    ) -> Result<()> {
        let start = out.len();
        let pb_mask = (1usize << self.pb) - 1;
        let lp_mask = (1usize << self.lp) - 1;
        loop {
            if want.is_some_and(|w| out.len() - start >= w) {
                return Ok(());
            }
            if out.len() >= max {
                return Err(format!("unpacks to more than {max} bytes"));
            }
            let pos = out.len() - dict;
            let ps = pos & pb_mask;
            let st = self.state;
            if rc.bit(&mut self.is_match[(st << 4) + ps])? == 0 {
                let prev = if out.len() > dict {
                    out[out.len() - 1] as usize
                } else {
                    0
                };
                let lit = ((pos & lp_mask) << self.lc) + (prev >> (8 - self.lc));
                let probs = &mut self.literals[0x300 * lit..0x300 * (lit + 1)];
                let mut sym = 1usize;
                if st >= 7 {
                    let back = self.reps[0] + 1;
                    let mut m = *out
                        .get(out.len().wrapping_sub(back))
                        .ok_or("damaged LZMA data")? as usize;
                    while sym < 0x100 {
                        let mb = (m >> 7) & 1;
                        m <<= 1;
                        let b = rc.bit(&mut probs[((1 + mb) << 8) + sym])? as usize;
                        sym = (sym << 1) | b;
                        if mb != b {
                            break;
                        }
                    }
                }
                while sym < 0x100 {
                    sym = (sym << 1) | rc.bit(&mut probs[sym])? as usize;
                }
                out.push(sym as u8);
                self.state = match st {
                    0..=3 => 0,
                    4..=9 => st - 3,
                    _ => st - 6,
                };
                continue;
            }
            let len;
            if rc.bit(&mut self.is_rep[st])? == 1 {
                if out.len() == dict {
                    return Err("damaged LZMA data (repeat before any output)".into());
                }
                if rc.bit(&mut self.is_rep_g0[st])? == 0 {
                    if rc.bit(&mut self.is_rep0_long[(st << 4) + ps])? == 0 {
                        // A short repeat: one byte.
                        self.state = if st < 7 { 9 } else { 11 };
                        let b = out[out.len() - self.reps[0] - 1];
                        out.push(b);
                        continue;
                    }
                } else {
                    let d;
                    if rc.bit(&mut self.is_rep_g1[st])? == 0 {
                        d = self.reps[1];
                    } else {
                        if rc.bit(&mut self.is_rep_g2[st])? == 0 {
                            d = self.reps[2];
                        } else {
                            d = self.reps[3];
                            self.reps[3] = self.reps[2];
                        }
                        self.reps[2] = self.reps[1];
                    }
                    self.reps[1] = self.reps[0];
                    self.reps[0] = d;
                }
                len = self.rep_len.decode(rc, ps)?;
                self.state = if st < 7 { 8 } else { 11 };
            } else {
                self.reps[3] = self.reps[2];
                self.reps[2] = self.reps[1];
                self.reps[1] = self.reps[0];
                len = self.len.decode(rc, ps)?;
                self.state = if st < 7 { 7 } else { 10 };
                let d = self.distance(rc, len)?;
                if d == 0xffff_ffff {
                    // The end marker.
                    return match want {
                        None => Ok(()),
                        Some(w) if out.len() - start == w => Ok(()),
                        Some(_) => Err("LZMA data ends early".into()),
                    };
                }
                self.reps[0] = d;
            }
            let n = len + MATCH_MIN;
            let back = self.reps[0] + 1;
            if back > out.len() - dict {
                return Err("damaged LZMA data (distance before the start)".into());
            }
            let n = match want {
                Some(w) => n.min(w - (out.len() - start)),
                None => n,
            };
            if out.len() + n > max {
                return Err(format!("unpacks to more than {max} bytes"));
            }
            let from = out.len() - back;
            for k in 0..n {
                out.push(out[from + k]);
            }
        }
    }
}

/// Raw LZMA with known properties, as 7z stores it: `size` bytes out (or
/// up to an end marker when unknown).
pub fn decompress_raw(
    data: &[u8],
    props: &[u8],
    size: Option<usize>,
    max: usize,
) -> Result<Vec<u8>> {
    let p = *props.first().ok_or("missing LZMA properties")?;
    let mut lz = Lzma::new(p)?;
    let mut rc = Range::new(data)?;
    let mut out = Vec::with_capacity(size.unwrap_or(0).min(max).min(1 << 26));
    lz.run(&mut rc, &mut out, 0, size, max)?;
    Ok(out)
}

/// A `.lzma` stream: 5 bytes of properties, the size, then LZMA.
pub fn decompress_alone(b: &[u8], max: usize) -> Result<Vec<u8>> {
    if b.len() < 13 {
        return Err("too short for an LZMA stream".into());
    }
    let size = u64::from_le_bytes(b[5..13].try_into().map_err(|_| "short")?);
    let size = if size == u64::MAX {
        None
    } else {
        Some(
            usize::try_from(size)
                .ok()
                .filter(|&s| s <= max)
                .ok_or_else(|| format!("unpacks to more than {max} bytes"))?,
        )
    };
    decompress_raw(&b[13..], &b[..1], size, max)
}

/// LZMA2: chunks of LZMA or stored data with resets between them.
pub fn decompress_lzma2(b: &[u8], max: usize) -> Result<(Vec<u8>, usize)> {
    let mut out: Vec<u8> = Vec::new();
    let mut at = 0usize;
    let mut lz: Option<Lzma> = None;
    let mut dict = 0usize;
    let mut need_dict_reset = true;
    loop {
        let c = *b.get(at).ok_or("LZMA2 data ends early")?;
        at += 1;
        match c {
            0 => return Ok((out, at)),
            1 | 2 => {
                if c == 1 {
                    dict = out.len();
                    need_dict_reset = false;
                } else if need_dict_reset {
                    return Err("LZMA2 data needs a dictionary reset first".into());
                }
                let n = u16::from_be_bytes([
                    *b.get(at).ok_or("short")?,
                    *b.get(at + 1).ok_or("short")?,
                ]) as usize
                    + 1;
                at += 2;
                let chunk = b.get(at..at + n).ok_or("LZMA2 data ends early")?;
                if out.len() + n > max {
                    return Err(format!("unpacks to more than {max} bytes"));
                }
                out.extend_from_slice(chunk);
                at += n;
            }
            0x80..=0xff => {
                let g = |i: usize| b.get(at + i).copied().ok_or("LZMA2 data ends early");
                let unpacked =
                    ((c as usize & 0x1f) << 16 | (g(0)? as usize) << 8 | g(1)? as usize) + 1;
                let packed = ((g(2)? as usize) << 8 | g(3)? as usize) + 1;
                at += 4;
                let reset = (c >> 5) & 3;
                if reset == 3 {
                    dict = out.len();
                    need_dict_reset = false;
                } else if need_dict_reset {
                    return Err("LZMA2 data needs a dictionary reset first".into());
                }
                if reset >= 2 {
                    let p = *b.get(at).ok_or("LZMA2 data ends early")?;
                    at += 1;
                    lz = Some(Lzma::new(p)?);
                } else if reset == 1 {
                    lz.as_mut()
                        .ok_or("LZMA2 data has no properties")?
                        .reset_state();
                }
                let model = lz.as_mut().ok_or("LZMA2 data has no properties")?;
                let data = b.get(at..at + packed).ok_or("LZMA2 data ends early")?;
                let mut rc = Range::new(data)?;
                model.run(&mut rc, &mut out, dict, Some(unpacked), max)?;
                at += packed;
            }
            _ => return Err(format!("bad LZMA2 chunk control byte 0x{c:02x}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lzma_decodes_a_known_stream_and_refuses_damage() {
        // `printf 'hello hello hello hello\n' | xz --format=lzma`
        let b = [
            0x5d, 0x00, 0x00, 0x80, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
            0x34, 0x19, 0x49, 0xee, 0x8d, 0xe9, 0x56, 0x0a, 0xc1, 0xb6, 0x20, 0xb7, 0xff, 0xff,
            0xba, 0x34, 0x00, 0x00,
        ];
        assert_eq!(
            decompress_alone(&b, 1000).unwrap(),
            b"hello hello hello hello\n"
        );
        assert!(decompress_alone(&b, 10)
            .unwrap_err()
            .contains("more than 10"));
        for cut in 13..b.len() - 1 {
            assert!(decompress_alone(&b[..cut], 1000).is_err(), "cut at {cut}");
        }
    }
}
