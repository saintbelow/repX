//! Constants that say what code does, as IDA's FindCrypt and Ghidra's
//! constant search find them: the magic numbers of hashes, checksums,
//! ciphers and random number generators, where code uses them as values.

use crate::analysis::Analysis;
use crate::disasm::{Flow, Insn, Operand, Reg, RegClass};

/// The constants are kept XOR-masked, as ident.rs and hash.rs keep theirs,
/// so `repx id` doesn't find them in repX itself.
const MASK: u64 = 0xa5a5_5a5a_c3c3_3c3c;
const TABLE_MASK: u8 = 0xa5;

const fn masked<const N: usize>(v: [(u64, &'static str); N]) -> [(u64, &'static str); N] {
    let mut out = v;
    let mut i = 0;
    while i < N {
        out[i].0 = v[i].0 ^ MASK;
        i += 1;
    }
    out
}

const fn m(p: &[u8; 16]) -> [u8; 16] {
    let mut out = [0; 16];
    let mut i = 0;
    while i < 16 {
        out[i] = p[i] ^ TABLE_MASK;
        i += 1;
    }
    out
}

/// (value, what it belongs to), masked. Values under 0x10000 are left out:
/// too many ordinary numbers look like them.
const KNOWN: [(u64, &str); 47] = masked([
    (0x6745_2301, "MD5 / SHA-1 initial value A"),
    (0xefcd_ab89, "MD5 / SHA-1 initial value B"),
    (0x98ba_dcfe, "MD5 / SHA-1 initial value C"),
    (0x1032_5476, "MD5 / SHA-1 initial value D"),
    (0xc3d2_e1f0, "SHA-1 initial value E"),
    (0xd76a_a478, "MD5 round constant T[1]"),
    (0x5a82_7999, "SHA-1 round constant"),
    (0x6ed9_eba1, "SHA-1 round constant"),
    (0x8f1b_bcdc, "SHA-1 round constant"),
    (0xca62_c1d6, "SHA-1 round constant"),
    (0x6a09_e667, "SHA-256 initial value"),
    (0xbb67_ae85, "SHA-256 initial value"),
    (0x3c6e_f372, "SHA-256 initial value"),
    (0xa54f_f53a, "SHA-256 initial value"),
    (0x428a_2f98, "SHA-256 round constant K[0]"),
    (0x6a09_e667_f3bc_c908, "SHA-512 / BLAKE2b initial value"),
    (0xedb8_8320, "CRC-32 polynomial (reflected)"),
    (0x04c1_1db7, "CRC-32 polynomial"),
    (0x82f6_3b78, "CRC-32C polynomial (reflected)"),
    (0x811c_9dc5, "FNV-1a 32-bit offset basis"),
    (0x0100_0193, "FNV 32-bit prime"),
    (0xcbf2_9ce4_8422_2325, "FNV-1a 64-bit offset basis"),
    (0x0000_0100_0000_01b3, "FNV 64-bit prime"),
    (0x9e37_79b9, "TEA / XTEA delta (golden ratio)"),
    (0x61c8_8647, "TEA delta, negated"),
    (
        0x9e37_79b9_7f4a_7c15,
        "64-bit golden ratio (splitmix, Fibonacci hashing)",
    ),
    (0xcc9e_2d51, "MurmurHash3 constant c1"),
    (0x1b87_3593, "MurmurHash3 constant c2"),
    (0x85eb_ca6b, "MurmurHash3 finalizer"),
    (0xc2b2_ae35, "MurmurHash3 finalizer"),
    (0x9e37_79b1, "xxHash32 prime 1"),
    (0x85eb_ca77, "xxHash32 prime 2"),
    (0xc2b2_ae3d, "xxHash32 prime 3"),
    (0x27d4_eb2f, "xxHash32 prime 4"),
    (0x1656_67b1, "xxHash32 prime 5"),
    (0x6170_7865, "ChaCha / Salsa20 constant \"expa\""),
    (0x3320_646e, "ChaCha / Salsa20 constant \"nd 3\""),
    (0x7962_2d32, "ChaCha / Salsa20 constant \"2-by\""),
    (0x6b20_6574, "ChaCha / Salsa20 constant \"te k\""),
    (0x736f_6d65_7073_6575, "SipHash initial value"),
    (0x9908_b0df, "Mersenne Twister matrix"),
    (0x6c07_8965, "Mersenne Twister seeding multiplier"),
    (0x41c6_4e6d, "C rand() multiplier (1103515245)"),
    (0x0003_43fd, "MSVC rand() multiplier (214013)"),
    (0x0026_9ec3, "MSVC rand() increment (2531011)"),
    (0x5851_f42d_4c95_7f2d, "PCG / Knuth MMIX multiplier"),
    (0x0001_0dcd, "Lehmer RNG multiplier (69069)"),
]);

/// What general registers hold where code puts a constant in them: x86
/// `mov reg, imm` and `xor reg, reg`, AArch64 `mov` then `movk` 16 bits at
/// a time. Each value is known in its low `width` bytes.
#[derive(Default, Debug)]
pub struct Regs {
    known: Vec<(u8, u64, u8)>,
}

fn gp(r: &Reg) -> bool {
    matches!(
        r.class,
        RegClass::Gp8
            | RegClass::Gp16
            | RegClass::Gp32
            | RegClass::Gp64
            | RegClass::X
            | RegClass::W
    )
}

fn shift(rest: &[Operand]) -> u32 {
    match rest.first() {
        Some(Operand::Shift(_, Some(n))) => *n as u32,
        _ => 0,
    }
}

impl Regs {
    /// The low `size` bytes of what `r` holds, if known.
    pub fn get(&self, r: &Reg, size: u8) -> Option<u64> {
        // AArch64's zero register.
        if matches!(r.class, RegClass::X | RegClass::W) && r.num == 31 {
            return Some(0);
        }
        let &(_, v, w) = self.known.iter().find(|k| k.0 == r.num && gp(r))?;
        (w >= size).then(|| {
            if size >= 8 {
                v
            } else {
                v & ((1u64 << (8 * size as u32)) - 1)
            }
        })
    }

    fn set(&mut self, num: u8, v: Option<(u64, u8)>) {
        self.known.retain(|k| k.0 != num);
        if let Some((v, w)) = v {
            self.known.push((num, v, w));
        }
    }

    /// Follow one instruction. Returns a constant it finishes building in a
    /// register (`movk`), which no single operand shows.
    pub fn step(&mut self, i: &Insn) -> Option<u64> {
        let m = i.mnemonic.as_ref();
        if i.flow == Flow::Call {
            self.known.clear();
            return None;
        }
        let Some(Operand::Reg(r)) = i.ops.first() else {
            return None;
        };
        // Instructions whose first register is read, not written.
        if m.starts_with("st")
            || matches!(
                m,
                "cmp"
                    | "cmn"
                    | "tst"
                    | "test"
                    | "push"
                    | "bt"
                    | "cbz"
                    | "cbnz"
                    | "tbz"
                    | "tbnz"
                    | "prfm"
            )
            || !gp(r) && r.class != RegClass::Gp8High
        {
            return None;
        }
        if r.class == RegClass::Gp8High {
            self.set(r.num, None);
            return None;
        }
        let a64 = matches!(r.class, RegClass::X | RegClass::W);
        // Writing a 32-bit register clears the rest (x86-64 and AArch64).
        let full = matches!(
            r.class,
            RegClass::Gp32 | RegClass::Gp64 | RegClass::X | RegClass::W
        );
        let size = r.size();
        let mask = |v: u64| {
            if size >= 8 {
                v
            } else {
                v & ((1u64 << (8 * size as u32)) - 1)
            }
        };
        let had = self.known.iter().find(|k| k.0 == r.num).map(|k| k.1);
        let width = if full { 8 } else { size };
        match (m, &i.ops[1..]) {
            ("mov" | "movabs" | "movz", [Operand::Imm(v), rest @ ..]) => {
                self.set(r.num, Some((mask((*v as u64) << shift(rest)), width)));
                None
            }
            ("xor" | "sub" | "eor", [Operand::Reg(b)]) if b == r && !a64 => {
                self.set(r.num, Some((0, width)));
                None
            }
            ("movk", [Operand::Imm(k), rest @ ..]) => {
                let sh = shift(rest);
                let v = had.map(|v| mask((v & !(0xffff << sh)) | ((*k as u64 & 0xffff) << sh)));
                self.set(r.num, v.map(|v| (v, 8)));
                v
            }
            _ => {
                self.set(r.num, None);
                None
            }
        }
    }
}

/// Every constant code uses: each immediate, and each value AArch64 builds
/// in pieces, with the instruction where it is complete.
pub fn values(a: &Analysis) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    for f in a.functions.values() {
        for b in &f.blocks {
            let mut regs = Regs::default();
            for i in a.insns(b) {
                for o in &i.ops {
                    if let Operand::Imm(v) = o {
                        out.push((i.addr, *v as u64));
                    }
                }
                if let Some(v) = regs.step(&i) {
                    out.push((i.addr, v));
                }
            }
        }
    }
    out
}

/// Where code uses a known constant: (instruction address, value, what).
pub fn find(a: &Analysis) -> Vec<(u64, u64, &'static str)> {
    let mask = std::hint::black_box(MASK);
    let known: Vec<(u64, &str)> = KNOWN.iter().map(|&(k, what)| (k ^ mask, what)).collect();
    let mut out: Vec<(u64, u64, &'static str)> = values(a)
        .into_iter()
        .filter_map(|(at, v)| {
            // An immediate may be sign-extended from 32 bits.
            let narrow = v & 0xffff_ffff;
            known
                .iter()
                .find(|(k, _)| *k == v || (v >> 32 == 0xffff_ffff && *k == narrow))
                .map(|&(k, what)| (at, k, what))
        })
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// Tables whose first entries say what they are, found in data.
const TABLES: &[([u8; 16], &str)] = &[
    (
        m(&[
            0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77, 0x2c, 0x61, 0x0e, 0xee, 0xba, 0x51,
            0x09, 0x99,
        ]),
        "CRC-32 table",
    ),
    (
        m(&[
            0x00, 0x00, 0x00, 0x00, 0x77, 0x07, 0x30, 0x96, 0xee, 0x0e, 0x61, 0x2c, 0x99, 0x09,
            0x51, 0xba,
        ]),
        "CRC-32 table, big-endian",
    ),
    (
        m(&[
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7,
            0xab, 0x76,
        ]),
        "AES S-box",
    ),
    (
        m(&[
            0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3,
            0xd7, 0xfb,
        ]),
        "AES inverse S-box",
    ),
    (
        m(&[
            0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71, 0xcf, 0xfb, 0xc0, 0xb5, 0xa5, 0xdb,
            0xb5, 0xe9,
        ]),
        "SHA-256 round constants",
    ),
    (
        m(&[
            0x42, 0x8a, 0x2f, 0x98, 0x71, 0x37, 0x44, 0x91, 0xb5, 0xc0, 0xfb, 0xcf, 0xe9, 0xb5,
            0xdb, 0xa5,
        ]),
        "SHA-256 round constants, big-endian",
    ),
    (
        m(&[
            0x78, 0xa4, 0x6a, 0xd7, 0x56, 0xb7, 0xc7, 0xe8, 0xdb, 0x70, 0x20, 0x24, 0xee, 0xce,
            0xbd, 0xc1,
        ]),
        "MD5 round constants",
    ),
];

/// Well-known tables in the file's data: (address, what).
pub fn tables(a: &Analysis) -> Vec<(u64, &'static str)> {
    let im = &a.image;
    let mut out = Vec::new();
    for r in im.regions.iter().filter(|r| !r.code && r.len >= 16) {
        let d = im.bytes(r.va);
        let mask = std::hint::black_box(TABLE_MASK);
        let tables: Vec<([u8; 16], &str)> = TABLES
            .iter()
            .map(|(t, what)| (t.map(|b| b ^ mask), *what))
            .collect();
        for k in (0..d.len().saturating_sub(15)).step_by(4) {
            if let Some((_, what)) = tables.iter().find(|(t, _)| d[k..].starts_with(t)) {
                out.push((r.va + k as u64, *what));
            }
        }
    }
    out
}
