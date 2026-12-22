//! Call frame information: `.eh_frame` CIEs and FDEs, their pointer
//! encodings and augmentations, and the CFA instructions run to a table of
//! rules per address, as an unwinder or a debugger reads them.
//!
//! Instructions are capped per entry and rows per FDE, so a hostile table
//! can't run long.

const MAX_INSNS: usize = 20_000;
const MAX_ROWS: usize = 4096;

/// How a register is recovered.
#[derive(Clone, Debug, PartialEq)]
pub enum Rule {
    Undefined,
    SameValue,
    /// Saved at CFA + n.
    Offset(i64),
    /// Its value is CFA + n.
    ValOffset(i64),
    /// In another register.
    Register(u64),
    Expression,
    ValExpression,
    /// A pseudo-register's state, such as AArch64's return-address signing.
    State(u8),
}

/// How the canonical frame address is computed.
#[derive(Clone, Debug, PartialEq)]
pub enum Cfa {
    RegOffset(u64, i64),
    Expression,
}

/// The rules from one address on.
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub loc: u64,
    pub cfa: Cfa,
    pub regs: Vec<(u64, Rule)>,
}

#[derive(Clone, Debug)]
pub struct Cie {
    /// Offset in the section.
    pub off: usize,
    pub len: usize,
    pub version: u8,
    pub augmentation: String,
    pub code_align: u64,
    pub data_align: i64,
    pub ra: u64,
    pub fde_enc: u8,
    pub lsda_enc: u8,
    pub personality: Option<u64>,
    pub signal: bool,
    /// The initial instructions: (start, end) in the section.
    pub insns: (usize, usize),
}

#[derive(Clone, Debug)]
pub struct Fde {
    pub off: usize,
    pub len: usize,
    /// Index into [`EhFrame::cies`].
    pub cie: usize,
    pub pc_begin: u64,
    pub pc_end: u64,
    pub lsda: Option<u64>,
    pub insns: (usize, usize),
}

#[derive(Clone, Debug, Default)]
pub struct EhFrame {
    pub cies: Vec<Cie>,
    pub fdes: Vec<Fde>,
    pub problems: Vec<String>,
}

/// How to read the section's words.
#[derive(Clone, Copy, Debug)]
pub struct Layout {
    /// The section's address, for pc-relative pointers.
    pub addr: u64,
    /// Pointer size in bytes: 4 or 8.
    pub word: usize,
    pub big: bool,
}

impl Layout {
    fn u16(&self, d: &[u8], o: usize) -> Option<u16> {
        if self.big {
            super::be16(d, o)
        } else {
            super::le16(d, o)
        }
    }
    fn u32(&self, d: &[u8], o: usize) -> Option<u32> {
        if self.big {
            super::be32(d, o)
        } else {
            super::le32(d, o)
        }
    }
    fn u64(&self, d: &[u8], o: usize) -> Option<u64> {
        if self.big {
            super::be64(d, o)
        } else {
            super::le64(d, o)
        }
    }
}

/// Read a pointer in DW_EH_PE encoding `enc`. `None` for "omitted", or past
/// the end.
pub fn pointer(d: &[u8], at: &mut usize, enc: u8, l: &Layout) -> Option<u64> {
    if enc == 0xff {
        return None;
    }
    let here = l.addr.wrapping_add(*at as u64);
    let v = match enc & 0x0f {
        0x00 => {
            let v = if l.word == 8 {
                l.u64(d, *at)?
            } else {
                l.u32(d, *at)? as u64
            };
            *at += l.word;
            v
        }
        0x01 => super::uleb(d, at)?,
        0x02 => {
            let v = l.u16(d, *at)? as u64;
            *at += 2;
            v
        }
        0x03 => {
            let v = l.u32(d, *at)? as u64;
            *at += 4;
            v
        }
        0x04 => {
            let v = l.u64(d, *at)?;
            *at += 8;
            v
        }
        0x09 => super::sleb(d, at)? as u64,
        0x0a => {
            let v = l.u16(d, *at)? as i16 as i64 as u64;
            *at += 2;
            v
        }
        0x0b => {
            let v = l.u32(d, *at)? as i32 as i64 as u64;
            *at += 4;
            v
        }
        0x0c => {
            let v = l.u64(d, *at)?;
            *at += 8;
            v
        }
        _ => return None,
    };
    Some(match enc & 0x70 {
        0x10 => here.wrapping_add(v),
        _ => v,
    })
}

/// Parse a whole `.eh_frame`.
pub fn parse(d: &[u8], l: &Layout) -> EhFrame {
    let mut out = EhFrame::default();
    let mut at = 0usize;
    while at + 4 <= d.len() && out.cies.len() + out.fdes.len() < 200_000 {
        let start = at;
        let Some(mut len) = l.u32(d, at).map(|v| v as u64) else {
            break;
        };
        at += 4;
        if len == 0 {
            break; // terminator
        }
        if len == 0xffff_ffff {
            let Some(v) = l.u64(d, at) else {
                break;
            };
            len = v;
            at += 8;
        }
        let body = at;
        let Some(end) = usize::try_from(len)
            .ok()
            .and_then(|n| body.checked_add(n))
            .filter(|&e| e <= d.len())
        else {
            out.problems
                .push(format!("entry at 0x{start:x} runs past the end"));
            break;
        };
        let Some(id) = l.u32(d, body) else {
            break;
        };
        if id == 0 {
            match cie(d, start, body + 4, end, l) {
                Some(c) => out.cies.push(c),
                None => out.problems.push(format!("CIE at 0x{start:x} is damaged")),
            }
        } else {
            // The CIE pointer counts back from where it is.
            let cie_off = body.checked_sub(id as usize);
            let ci = cie_off.and_then(|o| out.cies.iter().position(|c| c.off == o));
            match ci {
                Some(ci) => {
                    let c = &out.cies[ci];
                    let mut p = body + 4;
                    let begin = pointer(d, &mut p, c.fde_enc, l);
                    let range = pointer(d, &mut p, c.fde_enc & 0x0f, l);
                    let mut lsda = None;
                    if c.augmentation.starts_with('z') {
                        let alen = super::uleb(d, &mut p).unwrap_or(0) as usize;
                        let aend = p.saturating_add(alen);
                        if c.augmentation.contains('L') {
                            let mut q = p;
                            lsda = pointer(d, &mut q, c.lsda_enc, l).filter(|&v| v != 0);
                        }
                        p = aend;
                    }
                    match (begin, range) {
                        (Some(b), Some(r)) if p <= end => out.fdes.push(Fde {
                            off: start,
                            len: end - start,
                            cie: ci,
                            pc_begin: b,
                            pc_end: b.wrapping_add(r),
                            lsda,
                            insns: (p, end),
                        }),
                        _ => out.problems.push(format!("FDE at 0x{start:x} is damaged")),
                    }
                }
                None => out
                    .problems
                    .push(format!("FDE at 0x{start:x} names no CIE")),
            }
        }
        at = end;
    }
    out
}

fn cie(d: &[u8], off: usize, mut p: usize, end: usize, l: &Layout) -> Option<Cie> {
    let version = *d.get(p)?;
    p += 1;
    let aug = super::cstr(d, p, 16)?;
    p += aug.len() + 1;
    if version >= 4 {
        p += 2; // address size, segment size
    }
    let code_align = super::uleb(d, &mut p)?;
    let data_align = super::sleb(d, &mut p)?;
    let ra = if version == 1 {
        let r = *d.get(p)? as u64;
        p += 1;
        r
    } else {
        super::uleb(d, &mut p)?
    };
    let mut c = Cie {
        off,
        len: end - off,
        version,
        augmentation: aug.clone(),
        code_align,
        data_align,
        ra,
        fde_enc: 0,
        lsda_enc: 0xff,
        personality: None,
        signal: false,
        insns: (p, end),
    };
    if aug.starts_with('z') {
        let alen = super::uleb(d, &mut p)? as usize;
        let aend = p.checked_add(alen)?;
        for ch in aug.chars().skip(1) {
            match ch {
                'L' => {
                    c.lsda_enc = *d.get(p)?;
                    p += 1;
                }
                'R' => {
                    c.fde_enc = *d.get(p)?;
                    p += 1;
                }
                'P' => {
                    let enc = *d.get(p)?;
                    p += 1;
                    c.personality = pointer(d, &mut p, enc & 0x7f, l);
                }
                'S' => c.signal = true,
                'B' | 'G' => {}
                _ => break,
            }
        }
        p = aend;
    } else if !aug.is_empty() && aug != "eh" {
        return None;
    }
    if p > end {
        return None;
    }
    c.insns = (p, end);
    Some(c)
}

/// Run a CIE's initial instructions then an FDE's: the rules at each
/// address the FDE covers.
pub fn rows(d: &[u8], c: &Cie, f: &Fde, l: &Layout) -> Vec<Row> {
    let mut row = Row {
        loc: f.pc_begin,
        cfa: Cfa::RegOffset(0, 0),
        regs: Vec::new(),
    };
    let mut out = Vec::new();
    let mut stack: Vec<(Cfa, Vec<(u64, Rule)>)> = Vec::new();
    run(d, c.insns, c, l, &mut row, &mut out, &mut stack, None);
    let initial = row.regs.clone();
    out.clear();
    run(
        d,
        f.insns,
        c,
        l,
        &mut row,
        &mut out,
        &mut stack,
        Some(&initial),
    );
    out.push(row);
    out
}

fn set(regs: &mut Vec<(u64, Rule)>, r: u64, rule: Rule) {
    match regs.iter_mut().find(|x| x.0 == r) {
        Some(x) => x.1 = rule,
        None => {
            if regs.len() < 256 {
                regs.push((r, rule));
                regs.sort_by_key(|x| x.0);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run(
    d: &[u8],
    (start, end): (usize, usize),
    c: &Cie,
    l: &Layout,
    row: &mut Row,
    out: &mut Vec<Row>,
    stack: &mut Vec<(Cfa, Vec<(u64, Rule)>)>,
    initial: Option<&Vec<(u64, Rule)>>,
) {
    let mut p = start;
    let da = c.data_align;
    let restore = |row: &mut Row, r: u64| {
        let rule = initial
            .and_then(|i| i.iter().find(|x| x.0 == r))
            .map(|x| x.1.clone());
        match rule {
            Some(rule) => set(&mut row.regs, r, rule),
            None => row.regs.retain(|x| x.0 != r),
        }
    };
    let advance = |row: &mut Row, out: &mut Vec<Row>, to: u64| {
        if out.len() < MAX_ROWS {
            out.push(row.clone());
        }
        row.loc = to;
    };
    for _ in 0..MAX_INSNS {
        if p >= end {
            return;
        }
        let Some(&op) = d.get(p) else { return };
        p += 1;
        let low = (op & 0x3f) as u64;
        let uleb = |p: &mut usize| super::uleb(d, p).unwrap_or(0);
        match op >> 6 {
            1 => {
                let to = row.loc.wrapping_add(low.wrapping_mul(c.code_align));
                advance(row, out, to);
                continue;
            }
            2 => {
                let off = uleb(&mut p) as i64;
                set(&mut row.regs, low, Rule::Offset(off.wrapping_mul(da)));
                continue;
            }
            3 => {
                restore(row, low);
                continue;
            }
            _ => {}
        }
        match op {
            0x00 => {}
            0x01 => {
                if let Some(to) = pointer(d, &mut p, c.fde_enc, l) {
                    advance(row, out, to);
                }
            }
            0x02..=0x04 => {
                let delta = match op {
                    0x02 => d.get(p).copied().unwrap_or(0) as u64,
                    0x03 => l.u16(d, p).unwrap_or(0) as u64,
                    _ => l.u32(d, p).unwrap_or(0) as u64,
                };
                p += [1, 2, 4][(op - 2) as usize];
                let to = row.loc.wrapping_add(delta.wrapping_mul(c.code_align));
                advance(row, out, to);
            }
            0x05 => {
                let r = uleb(&mut p);
                let off = uleb(&mut p) as i64;
                set(&mut row.regs, r, Rule::Offset(off.wrapping_mul(da)));
            }
            0x06 => {
                let r = uleb(&mut p);
                restore(row, r);
            }
            0x07 => {
                let r = uleb(&mut p);
                set(&mut row.regs, r, Rule::Undefined);
            }
            0x08 => {
                let r = uleb(&mut p);
                set(&mut row.regs, r, Rule::SameValue);
            }
            0x09 => {
                let r = uleb(&mut p);
                let r2 = uleb(&mut p);
                set(&mut row.regs, r, Rule::Register(r2));
            }
            0x0a => {
                if stack.len() < 64 {
                    stack.push((row.cfa.clone(), row.regs.clone()));
                }
            }
            0x0b => {
                if let Some((cfa, regs)) = stack.pop() {
                    // The CFA isn't part of the remembered state in GCC's
                    // reading, but every unwinder restores both.
                    row.cfa = cfa;
                    row.regs = regs;
                }
            }
            0x0c => {
                let r = uleb(&mut p);
                let off = uleb(&mut p) as i64;
                row.cfa = Cfa::RegOffset(r, off);
            }
            0x0d => {
                let r = uleb(&mut p);
                if let Cfa::RegOffset(_, off) = row.cfa {
                    row.cfa = Cfa::RegOffset(r, off);
                }
            }
            0x0e => {
                let off = uleb(&mut p) as i64;
                if let Cfa::RegOffset(r, _) = row.cfa {
                    row.cfa = Cfa::RegOffset(r, off);
                }
            }
            0x0f => {
                let n = uleb(&mut p) as usize;
                p = p.saturating_add(n);
                row.cfa = Cfa::Expression;
            }
            0x10 | 0x16 => {
                let r = uleb(&mut p);
                let n = uleb(&mut p) as usize;
                p = p.saturating_add(n);
                set(
                    &mut row.regs,
                    r,
                    if op == 0x10 {
                        Rule::Expression
                    } else {
                        Rule::ValExpression
                    },
                );
            }
            0x11 => {
                let r = uleb(&mut p);
                let off = super::sleb(d, &mut p).unwrap_or(0);
                set(&mut row.regs, r, Rule::Offset(off.wrapping_mul(da)));
            }
            0x12 => {
                let r = uleb(&mut p);
                let off = super::sleb(d, &mut p).unwrap_or(0);
                row.cfa = Cfa::RegOffset(r, off.wrapping_mul(da));
            }
            0x13 => {
                let off = super::sleb(d, &mut p).unwrap_or(0);
                if let Cfa::RegOffset(r, _) = row.cfa {
                    row.cfa = Cfa::RegOffset(r, off.wrapping_mul(da));
                }
            }
            0x14 => {
                let r = uleb(&mut p);
                let off = uleb(&mut p) as i64;
                set(&mut row.regs, r, Rule::ValOffset(off.wrapping_mul(da)));
            }
            0x15 => {
                let r = uleb(&mut p);
                let off = super::sleb(d, &mut p).unwrap_or(0);
                set(&mut row.regs, r, Rule::ValOffset(off.wrapping_mul(da)));
            }
            0x2d => {
                // AArch64 negate_ra_state: whether the return address is
                // signed flips. (On SPARC this is window save.)
                let now = match row.regs.iter().find(|x| x.0 == 34) {
                    Some((_, Rule::State(v))) => *v ^ 1,
                    _ => 1,
                };
                set(&mut row.regs, 34, Rule::State(now));
            }
            0x2e => {
                uleb(&mut p); // GNU_args_size
            }
            0x2f => {
                let r = uleb(&mut p);
                let off = uleb(&mut p) as i64;
                set(
                    &mut row.regs,
                    r,
                    Rule::Offset(off.wrapping_mul(da).wrapping_neg()),
                );
            }
            _ => return, // unknown: the rest can't be read
        }
    }
}

/// DWARF register names for a machine (ELF `e_machine`).
pub fn reg_name(machine: u16, r: u64) -> String {
    let n: Option<&str> = match machine {
        62 => [
            "rax", "rdx", "rcx", "rbx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11",
            "r12", "r13", "r14", "r15", "rip",
        ]
        .get(r as usize)
        .copied(),
        3 => [
            "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "eip",
        ]
        .get(r as usize)
        .copied(),
        183 => match r {
            29 => Some("fp"),
            30 => Some("lr"),
            31 => Some("sp"),
            34 => Some("ra_signed"),
            _ => None,
        },
        40 => match r {
            13 => Some("sp"),
            14 => Some("lr"),
            15 => Some("pc"),
            _ => None,
        },
        243 => match r {
            1 => Some("ra"),
            2 => Some("sp"),
            8 => Some("s0"),
            _ => None,
        },
        8 => match r {
            29 => Some("sp"),
            30 => Some("fp"),
            31 => Some("ra"),
            _ => None,
        },
        _ => None,
    };
    match (n, machine) {
        (Some(n), _) => n.to_string(),
        (None, 183) if r < 31 => format!("x{r}"),
        (None, 40) if r < 16 => format!("r{r}"),
        (None, 243) if r < 32 => format!("x{r}"),
        (None, 8) if r < 32 => format!("${r}"),
        _ => format!("r{r}"),
    }
}

/// A row as text: "CFA=rsp+16 rbp=[CFA-16] rip=[CFA-8]".
pub fn describe(machine: u16, row: &Row) -> String {
    let off = |o: i64| {
        if o < 0 {
            format!("-{}", o.unsigned_abs())
        } else {
            format!("+{o}")
        }
    };
    let mut s = match &row.cfa {
        Cfa::RegOffset(r, o) => format!("CFA={}{}", reg_name(machine, *r), off(*o)),
        Cfa::Expression => "CFA=expression".into(),
    };
    for (r, rule) in &row.regs {
        let name = reg_name(machine, *r);
        let v = match rule {
            Rule::Undefined => "undefined".into(),
            Rule::SameValue => "same".into(),
            Rule::Offset(o) => format!("[CFA{}]", off(*o)),
            Rule::ValOffset(o) => format!("CFA{}", off(*o)),
            Rule::Register(r2) => reg_name(machine, *r2),
            Rule::Expression => "[expression]".into(),
            Rule::ValExpression => "expression".into(),
            Rule::State(v) => v.to_string(),
        };
        s.push_str(&format!(" {name}={v}"));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cfa_program_with_remember_and_restore() {
        // CIE: version 1, "zR", code 1, data -8, ra 16, sdata4|pcrel,
        // def_cfa rsp+8, offset rip at cfa-8.
        let mut d = vec![];
        let cie_body = [
            0, 0, 0, 0, 1, b'z', b'R', 0, 1, 0x78, 16, 1, 0x1b, 0x0c, 7, 8, 0x90, 1, 0, 0,
        ];
        d.extend((cie_body.len() as u32).to_le_bytes());
        d.extend(cie_body);
        // FDE: begin pcrel -> 0x1000 from its field, range 0x20, no augmentation
        // data; advance 1, def_cfa_offset 16, offset rbp at cfa-16,
        // remember, advance 4, def_cfa_offset 8, restore_state.
        let fde_at = d.len();
        let mut body = vec![];
        body.extend(((fde_at + 4) as u32).to_le_bytes());
        let field = (fde_at + 8) as i64;
        body.extend(((0x1000 - field) as i32).to_le_bytes());
        body.extend(0x20u32.to_le_bytes());
        body.push(0);
        body.extend([0x41, 0x0e, 16, 0x86, 2, 0x0a, 0x44, 0x0e, 8, 0x0b, 0, 0]);
        d.extend((body.len() as u32).to_le_bytes());
        d.extend(body);
        let l = Layout {
            addr: 0,
            word: 8,
            big: false,
        };
        let f = parse(&d, &l);
        assert!(f.problems.is_empty(), "{:?}", f.problems);
        assert_eq!((f.cies.len(), f.fdes.len()), (1, 1));
        let fde = &f.fdes[0];
        assert_eq!((fde.pc_begin, fde.pc_end), (0x1000, 0x1020));
        let r = rows(&d, &f.cies[0], fde, &l);
        let text: Vec<String> = r
            .iter()
            .map(|x| format!("{:x}: {}", x.loc, describe(62, x)))
            .collect();
        assert_eq!(
            text,
            [
                "1000: CFA=rsp+8 rip=[CFA-8]",
                "1001: CFA=rsp+16 rbp=[CFA-16] rip=[CFA-8]",
                "1005: CFA=rsp+16 rbp=[CFA-16] rip=[CFA-8]",
            ]
        );
    }
}
