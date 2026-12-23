// Ported from Ghidra 12.0.3's translate.hh and sleighbase.cc (Apache-2.0);
// see third_party/ghidra/NOTICE.
//! Where the decompiler gets each instruction's p-code and the language's
//! registers: the seam between it and SLEIGH.
//!
//! [`Translate`] is what the decompiler asks. Until repX's own SLEIGH gives
//! full p-code for every language, [`DumpTranslate`] answers from p-code
//! Ghidra itself produced (`tools/decomp_fixtures.py`), so the port is
//! checked against Ghidra's decompiler with exactly Ghidra's input. A live
//! SLEIGH translator implements the same trait.

use repx_core::pcode::{self, Opcode, SpaceId as PSpace, SpaceKind};
use std::collections::BTreeMap;

/// Why an instruction couldn't be translated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TranslateError {
    /// SLEIGH knows the instruction but has no p-code for it; its length.
    Unimplemented(u32),
    /// Not an instruction, or bytes that aren't loaded.
    BadData,
}

/// One address space as the translator defines it, beyond what
/// [`pcode::Space`] says: Ghidra's heritage delays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpaceInfo {
    pub delay: i32,
    pub deadcode_delay: i32,
}

/// What the decompiler asks of a processor's translator (Ghidra's
/// `Translate`).
pub trait Translate {
    /// The spaces the p-code uses, `const` and `unique` first.
    fn spaces(&self) -> &pcode::Spaces;
    /// Heritage delays of a space (Ghidra: `delay`, `deadcodedelay`).
    fn space_info(&self, space: PSpace) -> SpaceInfo;
    /// The instruction at `addr` in the default code space.
    fn instruction(&self, addr: u64) -> Result<pcode::Insn, TranslateError>;
    /// Every named register: name and storage, as `getAllRegisters`.
    fn registers(&self) -> &[(String, pcode::Varnode)];
    /// User-defined p-code operations (CALLOTHER's first input), by index.
    fn userop_names(&self) -> &[String];
    /// Where SLEIGH starts allocating `unique` temporaries.
    fn unique_base(&self) -> u64;
    /// Instruction alignment in bytes.
    fn alignment(&self) -> u32;
    fn big_endian(&self) -> bool;
    /// The default code and data spaces, by name.
    fn default_code_space(&self) -> &str;
    fn default_data_space(&self) -> &str;
}

/// A language as Ghidra's decompiler described it (`decomp_ref lang`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LangDump {
    pub big_endian: bool,
    pub alignment: u32,
    pub unique_base: u64,
    pub default_code: String,
    pub default_data: String,
    pub spaces: Vec<DumpSpace>,
    pub registers: Vec<(String, String, u64, u32)>,
    pub userops: Vec<String>,
}

/// One space line of a language dump.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DumpSpace {
    pub index: u32,
    pub name: String,
    pub kind: String,
    pub size: u32,
    pub word_size: u32,
    pub big_endian: bool,
    pub delay: i32,
    pub deadcode_delay: i32,
    pub shortcut: char,
    pub heritaged: bool,
    pub deadcode: bool,
    pub contain: Option<String>,
}

fn hex(s: &str) -> Option<u64> {
    u64::from_str_radix(s.strip_prefix("0x")?, 16).ok()
}

impl LangDump {
    /// Read `decomp_ref lang` output. Untrusted: errors, never panics.
    pub fn parse(text: &str) -> Result<LangDump, String> {
        let mut d = LangDump::default();
        for (n, line) in text.lines().enumerate() {
            let bad = || format!("lang line {}: {line}", n + 1);
            let mut f = line.split(' ');
            match f.next() {
                Some("bigendian") => d.big_endian = f.next() == Some("1"),
                Some("alignment") => {
                    d.alignment = f.next().and_then(|x| x.parse().ok()).ok_or_else(bad)?
                }
                Some("uniquebase") => d.unique_base = f.next().and_then(hex).ok_or_else(bad)?,
                Some("defaultcode") => d.default_code = f.next().ok_or_else(bad)?.to_string(),
                Some("defaultdata") => d.default_data = f.next().ok_or_else(bad)?.to_string(),
                Some("space") => {
                    let index = f.next().and_then(|x| x.parse().ok()).ok_or_else(bad)?;
                    let name = f.next().ok_or_else(bad)?.to_string();
                    let kind = f.next().ok_or_else(bad)?.to_string();
                    let mut s = DumpSpace {
                        index,
                        name,
                        kind,
                        ..DumpSpace::default()
                    };
                    for kv in f {
                        let (k, v) = kv.split_once('=').ok_or_else(bad)?;
                        let num = || v.parse::<i64>().map_err(|_| bad());
                        match k {
                            "size" => s.size = num()? as u32,
                            "wordsize" => s.word_size = num()? as u32,
                            "bigendian" => s.big_endian = v == "1",
                            "delay" => s.delay = num()? as i32,
                            "deadcodedelay" => s.deadcode_delay = num()? as i32,
                            "shortcut" => s.shortcut = v.chars().next().unwrap_or(' '),
                            "heritaged" => s.heritaged = v == "1",
                            "deadcode" => s.deadcode = v == "1",
                            "contain" => s.contain = Some(v.to_string()),
                            _ => {}
                        }
                    }
                    d.spaces.push(s);
                }
                Some("reg") => {
                    let name = f.next().ok_or_else(bad)?.to_string();
                    let space = f.next().ok_or_else(bad)?.to_string();
                    let off = f.next().and_then(hex).ok_or_else(bad)?;
                    let size = f.next().and_then(|x| x.parse().ok()).ok_or_else(bad)?;
                    d.registers.push((name, space, off, size));
                }
                Some("userop") => {
                    let _ = f.next();
                    d.userops.push(f.next().ok_or_else(bad)?.to_string());
                }
                Some("") | None => {}
                _ => return Err(bad()),
            }
        }
        if d.spaces.is_empty() {
            return Err("lang: no spaces".into());
        }
        Ok(d)
    }
}

/// A [`Translate`] that answers from Ghidra's own p-code, dumped ahead of
/// time.
pub struct DumpTranslate {
    spaces: pcode::Spaces,
    info: Vec<SpaceInfo>,
    insns: BTreeMap<u64, Result<pcode::Insn, TranslateError>>,
    registers: Vec<(String, pcode::Varnode)>,
    userops: Vec<String>,
    unique_base: u64,
    alignment: u32,
    big_endian: bool,
    default_code: String,
    default_data: String,
}

impl DumpTranslate {
    /// From a language dump and a p-code dump (pcode_dump's format).
    pub fn new(lang: &LangDump, pcode_text: &str) -> Result<DumpTranslate, String> {
        let mut spaces = pcode::Spaces::new(lang.big_endian);
        let mut info = vec![
            SpaceInfo {
                delay: 0,
                deadcode_delay: 0
            };
            2
        ];
        for s in &lang.spaces {
            // SLEIGH's own spaces; the decompiler adds the rest.
            let kind = match s.kind.as_str() {
                "processor" => SpaceKind::Processor,
                _ => continue,
            };
            spaces.add(pcode::Space {
                name: s.name.clone(),
                kind,
                addr_size: s.size as u8,
                word_size: s.word_size as u8,
                big_endian: s.big_endian,
            });
            info.push(SpaceInfo {
                delay: s.delay,
                deadcode_delay: s.deadcode_delay,
            });
        }
        if let Some(u) = lang.spaces.iter().find(|s| s.name == "unique") {
            spaces.0[1].addr_size = u.size as u8;
        }
        let mut registers = Vec::new();
        for (name, space, off, size) in &lang.registers {
            let sp = spaces
                .by_name(space)
                .ok_or_else(|| format!("register {name} in unknown space {space}"))?;
            registers.push((
                name.clone(),
                pcode::Varnode {
                    space: sp,
                    offset: *off,
                    size: *size,
                },
            ));
        }
        let mut insns = BTreeMap::new();
        for i in pcode::dump::parse(pcode_text)? {
            let r = if i.text == "bad" {
                Err(TranslateError::BadData)
            } else if i.text.starts_with("unimpl") {
                Err(TranslateError::Unimplemented(i.len))
            } else {
                let mut ops = Vec::with_capacity(i.ops.len());
                for o in &i.ops {
                    ops.push(parse_op(o, &spaces)?);
                }
                Ok(pcode::Insn {
                    addr: i.addr,
                    len: i.len,
                    text: i.text.clone(),
                    ops,
                })
            };
            insns.insert(i.addr, r);
        }
        Ok(DumpTranslate {
            spaces,
            info,
            insns,
            registers,
            userops: lang.userops.clone(),
            unique_base: lang.unique_base,
            alignment: lang.alignment.max(1),
            big_endian: lang.big_endian,
            default_code: lang.default_code.clone(),
            default_data: lang.default_data.clone(),
        })
    }
}

fn parse_varnode(s: &str, spaces: &pcode::Spaces) -> Result<pcode::Varnode, String> {
    let inner = s
        .strip_prefix('(')
        .and_then(|x| x.strip_suffix(')'))
        .ok_or_else(|| format!("not a varnode: {s}"))?;
    let mut f = inner.split(',');
    let (sp, off, size) = (f.next(), f.next(), f.next());
    let space = sp
        .and_then(|x| spaces.by_name(x))
        .ok_or_else(|| format!("unknown space in {s}"))?;
    let offset = off
        .and_then(hex)
        .ok_or_else(|| format!("bad offset in {s}"))?;
    let size = size
        .and_then(|x| x.parse::<u32>().ok())
        .ok_or_else(|| format!("bad size in {s}"))?;
    Ok(pcode::Varnode {
        space,
        offset,
        size,
    })
}

/// Read one op as [`pcode::Op::show`] prints it.
pub fn parse_op(text: &str, spaces: &pcode::Spaces) -> Result<pcode::Op, String> {
    let (out, rest) = match text.split_once(" = ") {
        Some((o, r)) => (Some(parse_varnode(o, spaces)?), r),
        None => (None, text),
    };
    let (name, args) = match rest.split_once(' ') {
        Some((n, a)) => (n, a),
        None => (rest, ""),
    };
    let code = Opcode::from_name(name).ok_or_else(|| format!("unknown opcode {name}"))?;
    let mut ins = Vec::new();
    if !args.is_empty() {
        for (k, a) in args.split(", ").enumerate() {
            if k == 0 && matches!(code, Opcode::Load | Opcode::Store) {
                let sp = a
                    .strip_prefix('[')
                    .and_then(|x| x.strip_suffix(']'))
                    .and_then(|x| spaces.by_name(x))
                    .ok_or_else(|| format!("bad space in {text}"))?;
                ins.push(pcode::Varnode::constant(sp as u64, 8));
            } else {
                ins.push(parse_varnode(a, spaces)?);
            }
        }
    }
    Ok(pcode::Op { code, out, ins })
}

impl Translate for DumpTranslate {
    fn spaces(&self) -> &pcode::Spaces {
        &self.spaces
    }
    fn space_info(&self, space: PSpace) -> SpaceInfo {
        self.info.get(space as usize).cloned().unwrap_or(SpaceInfo {
            delay: 0,
            deadcode_delay: 0,
        })
    }
    fn instruction(&self, addr: u64) -> Result<pcode::Insn, TranslateError> {
        match self.insns.get(&addr) {
            Some(r) => r.clone(),
            None => Err(TranslateError::BadData),
        }
    }
    fn registers(&self) -> &[(String, pcode::Varnode)] {
        &self.registers
    }
    fn userop_names(&self) -> &[String] {
        &self.userops
    }
    fn unique_base(&self) -> u64 {
        self.unique_base
    }
    fn alignment(&self) -> u32 {
        self.alignment
    }
    fn big_endian(&self) -> bool {
        self.big_endian
    }
    fn default_code_space(&self) -> &str {
        &self.default_code
    }
    fn default_data_space(&self) -> &str {
        &self.default_data
    }
}

/// Registers sorted as SLEIGH's `varnode_xref` map, for looking names up
/// as `SleighBase::getRegisterName` does.
#[derive(Clone, Debug, Default)]
pub struct RegisterMap {
    /// (space index, offset, size, name), ordered by space, offset, then
    /// bigger sizes first.
    regs: Vec<(u16, u64, u32, String)>,
}

impl RegisterMap {
    pub fn new(mut regs: Vec<(u16, u64, u32, String)>) -> RegisterMap {
        regs.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)).then(b.2.cmp(&a.2)));
        regs.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1 && a.2 == b.2);
        RegisterMap { regs }
    }

    /// The name of the smallest register at the same base offset holding
    /// `(space, off, size)`, as `SleighBase::getRegisterName`.
    pub fn name(&self, space: u16, off: u64, size: u32) -> Option<&str> {
        // First entry greater than (space, off, size).
        let key = (space, off, size);
        let upper = self.regs.partition_point(|r| {
            (r.0, r.1).cmp(&(key.0, key.1)).then(key.2.cmp(&r.2)) != std::cmp::Ordering::Greater
        });
        if upper == 0 {
            return None;
        }
        let mut k = upper - 1;
        let point = &self.regs[k];
        if point.0 != space {
            return None;
        }
        let offbase = point.1;
        if point.1.wrapping_add(point.2 as u64) >= off.wrapping_add(size as u64) {
            return Some(&point.3);
        }
        while k > 0 {
            k -= 1;
            let p = &self.regs[k];
            if p.0 != space || p.1 != offbase {
                return None;
            }
            if p.1.wrapping_add(p.2 as u64) >= off.wrapping_add(size as u64) {
                return Some(&p.3);
            }
        }
        None
    }

    /// The register called `name`.
    pub fn by_name(&self, name: &str) -> Option<(u16, u64, u32)> {
        self.regs
            .iter()
            .find(|r| r.3 == name)
            .map(|r| (r.0, r.1, r.2))
    }

    /// The register exactly at `(space, off, size)`.
    pub fn exact(&self, space: u16, off: u64, size: u32) -> Option<&str> {
        self.regs
            .iter()
            .find(|r| r.0 == space && r.1 == off && r.2 == size)
            .map(|r| r.3.as_str())
    }

    pub fn all(&self) -> &[(u16, u64, u32, String)] {
        &self.regs
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LANG: &str = "bigendian 0\nalignment 1\nuniquebase 0x364200\ndefaultcode ram\ndefaultdata ram\nspace 0 const constant size=8 wordsize=1 bigendian=0 delay=0 deadcodedelay=0 shortcut=# heritaged=0 deadcode=0\nspace 1 OTHER processor size=8 wordsize=1 bigendian=0 delay=0 deadcodedelay=0 shortcut=o heritaged=0 deadcode=0\nspace 2 unique internal size=4 wordsize=1 bigendian=0 delay=0 deadcodedelay=0 shortcut=u heritaged=1 deadcode=1\nspace 3 ram processor size=8 wordsize=1 bigendian=0 delay=1 deadcodedelay=1 shortcut=r heritaged=1 deadcode=1\nspace 4 register processor size=4 wordsize=1 bigendian=0 delay=0 deadcodedelay=0 shortcut=% heritaged=1 deadcode=1\nreg RAX register 0x0 8\nreg EAX register 0x0 4\nreg AX register 0x0 2\nreg AL register 0x0 1\nreg AH register 0x1 1\nreg RSP register 0x20 8\nuserop 0 segment\n";
    const PCODE: &str = "0x1007 1 RET\n  (register,0x288,8) = LOAD [ram], (register,0x20,8)\n  (register,0x20,8) = INT_ADD (register,0x20,8), (const,0x8,8)\n  RETURN (register,0x288,8)\n0x1008 1 unimpl XYZ\n";

    #[test]
    fn dump_translate_answers_with_ghidras_pcode() {
        let lang = LangDump::parse(LANG).unwrap();
        let t = DumpTranslate::new(&lang, PCODE).unwrap();
        let i = t.instruction(0x1007).unwrap();
        assert_eq!(i.ops.len(), 3);
        assert_eq!(
            pcode::show(&i, t.spaces()),
            "0x1007 1 RET\n  (register,0x288,8) = LOAD [ram], (register,0x20,8)\n  (register,0x20,8) = INT_ADD (register,0x20,8), (const,0x8,8)\n  RETURN (register,0x288,8)\n"
        );
        assert_eq!(t.instruction(0x1008), Err(TranslateError::Unimplemented(1)));
        assert_eq!(t.instruction(0x2000), Err(TranslateError::BadData));
        assert_eq!(t.userop_names(), &["segment".to_string()]);
    }

    #[test]
    fn register_names_follow_sleighbase() {
        let m = RegisterMap::new(vec![
            (4, 0, 8, "RAX".into()),
            (4, 0, 4, "EAX".into()),
            (4, 0, 2, "AX".into()),
            (4, 0, 1, "AL".into()),
            (4, 1, 1, "AH".into()),
        ]);
        assert_eq!(m.name(4, 0, 4), Some("EAX"));
        assert_eq!(m.name(4, 0, 3), Some("EAX"));
        assert_eq!(m.name(4, 1, 1), Some("AH"));
        // Inside RAX but not at a register's start: no name.
        assert_eq!(m.name(4, 2, 1), None);
        assert_eq!(m.name(4, 0, 8), Some("RAX"));
        assert_eq!(m.name(5, 0, 8), None);
    }

    #[test]
    fn hostile_dumps_are_errors_not_panics() {
        let lang = LangDump::parse(LANG).unwrap();
        for cut in 0..PCODE.len() {
            if !PCODE.is_char_boundary(cut) {
                continue;
            }
            let _ = DumpTranslate::new(&lang, &PCODE[..cut]);
        }
        for cut in 0..LANG.len() {
            let _ = LangDump::parse(&LANG[..cut]);
        }
        let mut seed = 0x1234_5678u32;
        for _ in 0..2000 {
            let mut b = PCODE.as_bytes().to_vec();
            for _ in 0..4 {
                seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
                let k = (seed >> 8) as usize % b.len();
                b[k] = (seed >> 16) as u8 & 0x7f;
            }
            let s = String::from_utf8_lossy(&b);
            let _ = DumpTranslate::new(&lang, &s);
            let _ = LangDump::parse(&s);
        }
    }
}
