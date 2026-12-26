//! Where the emulator gets each instruction's p-code.
//!
//! Ghidra's emulators ask SLEIGH to translate the instruction at the
//! program counter (`Translate::oneInstruction` in emulate.cc, the
//! `InstructionDecoder` in Java's PcodeThread). [`PcodeSource`] is that
//! seam. Until repX's own SLEIGH produces full p-code (workstream A), a
//! [`DumpSource`] serves the p-code Ghidra itself produced for a program,
//! read from `tools/ghidra_oracle/pcode_dump`'s output; the live translator
//! takes its place by implementing the same trait.

use crate::pcode::{dump, Insn, Op, Opcode, SpaceId, Spaces, Varnode};
use std::collections::HashMap;
use std::sync::Arc;

/// Reads instruction bytes from the machine's memory, so a translator sees
/// code as the program left it (self-modifying code included).
pub trait CodeBytes {
    /// Fill `buf` from `addr` in the default code space.
    fn code(&self, addr: u64, buf: &mut [u8]);

    /// A context variable the machine changed (ARM's `TMode` after
    /// `setISAMode`), for a translator that decodes by context.
    fn context(&self, _name: &str) -> Option<u64> {
        None
    }
}

/// Something that turns the instruction at an address into p-code.
pub trait PcodeSource {
    /// One instruction's p-code. An error stops the machine: bytes that
    /// aren't an instruction, or one the translator doesn't implement.
    fn insn(&mut self, addr: u64, code: &dyn CodeBytes) -> Result<Arc<Insn>, String>;
}

/// A source with nothing in it.
pub struct Nothing;

impl PcodeSource for Nothing {
    fn insn(&mut self, addr: u64, _: &dyn CodeBytes) -> Result<Arc<Insn>, String> {
        Err(format!("no p-code for 0x{addr:x}"))
    }
}

/// The p-code Ghidra produced for a program, by address.
#[derive(Clone, Default)]
pub struct DumpSource {
    insns: HashMap<u64, Arc<Insn>>,
    /// Addresses Ghidra couldn't translate, and why.
    bad: HashMap<u64, String>,
}

/// Read `(space,0xoffset,size)`.
fn varnode(s: &str, spaces: &Spaces) -> Result<Varnode, String> {
    let inner = s
        .strip_prefix('(')
        .and_then(|s| s.strip_suffix(')'))
        .ok_or_else(|| format!("not a varnode: {s}"))?;
    let mut f = inner.split(',');
    let (name, off, size) = (f.next(), f.next(), f.next());
    let (Some(name), Some(off), Some(size), None) = (name, off, size, f.next()) else {
        return Err(format!("not a varnode: {s}"));
    };
    let space = spaces
        .by_name(name)
        .ok_or_else(|| format!("unknown space {name}"))?;
    let offset = off
        .strip_prefix("0x")
        .and_then(|h| u64::from_str_radix(h, 16).ok())
        .ok_or_else(|| format!("bad offset in {s}"))?;
    let size = size.parse().map_err(|_| format!("bad size in {s}"))?;
    Ok(Varnode {
        space,
        offset,
        size,
    })
}

/// One p-code line as `pcode_dump` prints it, back into an [`Op`].
pub fn parse_op(line: &str, spaces: &Spaces) -> Result<Op, String> {
    let (out, rest) = match line.split_once(" = ") {
        Some((o, r)) => (Some(varnode(o, spaces)?), r),
        None => (None, line),
    };
    let (name, args) = rest.split_once(' ').unwrap_or((rest, ""));
    let code = Opcode::from_name(name).ok_or_else(|| format!("unknown opcode {name}"))?;
    let mut ins = Vec::new();
    for (k, a) in args.split(", ").filter(|a| !a.is_empty()).enumerate() {
        if k == 0 && matches!(code, Opcode::Load | Opcode::Store) {
            let n = a
                .strip_prefix('[')
                .and_then(|a| a.strip_suffix(']'))
                .ok_or_else(|| format!("LOAD/STORE without a space: {line}"))?;
            let id: SpaceId = spaces
                .by_name(n)
                .ok_or_else(|| format!("unknown space {n}"))?;
            ins.push(Varnode::constant(id as u64, 8));
        } else {
            ins.push(varnode(a, spaces)?);
        }
    }
    Ok(Op { code, out, ins })
}

impl DumpSource {
    /// Read pcode_dump's output; space names resolve through `spaces`.
    pub fn parse(text: &str, spaces: &Spaces) -> Result<DumpSource, String> {
        let mut src = DumpSource::default();
        for i in dump::parse(text)? {
            if i.text == "bad" || i.text.starts_with("unimpl") {
                let why = if i.text == "bad" {
                    "bytes Ghidra can't decode".to_string()
                } else {
                    format!("instruction Ghidra doesn't implement:{}", &i.text[6..])
                };
                src.bad.insert(i.addr, why);
                continue;
            }
            let ops = i
                .ops
                .iter()
                .map(|o| parse_op(o, spaces))
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("0x{:x}: {e}", i.addr))?;
            src.insns.insert(
                i.addr,
                Arc::new(Insn {
                    addr: i.addr,
                    len: i.len,
                    text: i.text,
                    ops,
                }),
            );
        }
        Ok(src)
    }

    pub fn len(&self) -> usize {
        self.insns.len()
    }

    pub fn is_empty(&self) -> bool {
        self.insns.is_empty()
    }

    /// Add instructions from another dump.
    pub fn extend(&mut self, other: DumpSource) {
        self.insns.extend(other.insns);
        self.bad.extend(other.bad);
    }
}

impl PcodeSource for DumpSource {
    fn insn(&mut self, addr: u64, _: &dyn CodeBytes) -> Result<Arc<Insn>, String> {
        self.lookup(addr)
    }
}

impl DumpSource {
    /// The instruction at `addr`.
    pub fn lookup(&self, addr: u64) -> Result<Arc<Insn>, String> {
        if let Some(i) = self.insns.get(&addr) {
            return Ok(i.clone());
        }
        Err(match self.bad.get(&addr) {
            Some(why) => format!("{why} at 0x{addr:x}"),
            None => format!("no p-code for 0x{addr:x}"),
        })
    }
}

/// One set of p-code shared by many machines.
impl PcodeSource for Arc<DumpSource> {
    fn insn(&mut self, addr: u64, _: &dyn CodeBytes) -> Result<Arc<Insn>, String> {
        let d: &DumpSource = self;
        d.lookup(addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pcode::{Space, SpaceKind};

    #[test]
    fn dumps_read_back_into_ops() {
        let mut sp = Spaces::new(false);
        for n in ["ram", "register"] {
            sp.add(Space {
                name: n.into(),
                kind: SpaceKind::Processor,
                addr_size: 8,
                word_size: 1,
                big_endian: false,
            });
        }
        let text = "0x1007 1 RET\n  (register,0x288,8) = LOAD [ram], (register,0x20,8)\n  (register,0x20,8) = INT_ADD (register,0x20,8), (const,0x8,8)\n  RETURN (register,0x288,8)\n0x1008 1 bad\n0x1009 2 unimpl XGETBV\n";
        let mut d = DumpSource::parse(text, &sp).unwrap();
        let i = d.insn(0x1007, &NoCode).unwrap();
        assert_eq!(
            crate::pcode::show(&i, &sp),
            text.split("0x1008").next().unwrap()
        );
        assert!(d.insn(0x1008, &NoCode).unwrap_err().contains("decode"));
        assert!(d.insn(0x1009, &NoCode).unwrap_err().contains("XGETBV"));
        assert!(d.insn(0x2000, &NoCode).is_err());
        for bad in [
            "(nospace,0x0,1) = COPY (const,0x1,1)",
            "COPY (ram,zz,1)",
            "NOPE",
            "LOAD ram, (ram,0x0,8)",
            "(ram,0x0) = COPY (ram,0x0,1)",
        ] {
            assert!(parse_op(bad, &sp).is_err(), "{bad}");
        }
    }

    struct NoCode;
    impl CodeBytes for NoCode {
        fn code(&self, _: u64, buf: &mut [u8]) {
            buf.fill(0);
        }
    }
}

/// P-code from repX's own SLEIGH: each instruction translated when the
/// machine first reaches it, its spaces renumbered as the machine's
/// [`Lang`](super::Lang) numbers them. A mode the machine switched
/// (ARM's `TMode` after `setISAMode`, MIPS's `ISA_MODE`) applies to the
/// instruction at hand. Translations are kept by address and mode; clones
/// share them, so one source can serve many calls.
#[cfg(feature = "sleigh")]
#[derive(Clone)]
pub struct SleighSource(Arc<std::sync::Mutex<Live>>);

#[cfg(feature = "sleigh")]
struct Live {
    tr: crate::sleigh::Translator,
    map: Vec<SpaceId>,
    modes: Vec<(&'static str, u16, u16)>,
    seen: HashMap<(u64, u64), Arc<Insn>>,
}

/// Context variables a machine switches between instruction sets with.
#[cfg(feature = "sleigh")]
const MODES: [&str; 2] = ["TMode", "ISA_MODE"];

#[cfg(feature = "sleigh")]
impl SleighSource {
    /// A source for `lang`, and the machine's language to run it with.
    pub fn new(lang: crate::sleigh::Language) -> (super::Lang, SleighSource) {
        let (l, map) = super::Lang::from_sleigh_mapped(&lang);
        let modes = MODES
            .iter()
            .filter_map(|n| lang.context_var(n).map(|(s, e)| (*n, s, e)))
            .collect();
        let live = Live {
            tr: crate::sleigh::Translator::new(lang),
            map,
            modes,
            seen: HashMap::new(),
        };
        (l, SleighSource(Arc::new(std::sync::Mutex::new(live))))
    }
}

#[cfg(feature = "sleigh")]
impl Live {
    fn renumber(&self, v: &mut Varnode) -> Result<(), String> {
        v.space = *self
            .map
            .get(v.space as usize)
            .ok_or("p-code names a space the language lacks")?;
        Ok(())
    }

    fn insn(&mut self, addr: u64, code: &dyn CodeBytes) -> Result<Arc<Insn>, String> {
        // The modes the machine set, packed as one key.
        let mut key = 0u64;
        for (k, (name, start, end)) in self.modes.iter().enumerate() {
            if let Some(v) = code.context(name) {
                self.tr
                    .db
                    .set_region(addr, addr.checked_add(1), *start, *end, v);
                key |= (v & 0xff) << (8 * k);
            }
        }
        if let Some(i) = self.seen.get(&(addr, key)) {
            return Ok(i.clone());
        }
        // Enough for the longest instruction with a delay slot.
        let mut buf = [0u8; 48];
        code.code(addr, &mut buf);
        let mut insn = self.tr.translate(&buf, addr).map_err(|f| match f {
            crate::sleigh::Failure::Bad => format!("no instruction at 0x{addr:x}"),
            crate::sleigh::Failure::Unimpl { text, .. } => {
                format!("{text} at 0x{addr:x} has no p-code in its specification")
            }
            crate::sleigh::Failure::Error(e) => format!("0x{addr:x}: {e}"),
        })?;
        for op in &mut insn.ops {
            if let Some(o) = &mut op.out {
                self.renumber(o)?;
            }
            for v in &mut op.ins {
                self.renumber(v)?;
            }
            // LOAD and STORE name their space by number in a constant.
            if matches!(
                op.code,
                crate::pcode::Opcode::Load | crate::pcode::Opcode::Store
            ) {
                if let Some(c) = op.ins.first_mut() {
                    c.offset = *self
                        .map
                        .get(c.offset as usize)
                        .ok_or("a load names a space the language lacks")?
                        as u64;
                }
            }
        }
        let insn = Arc::new(insn);
        if self.seen.len() < 1 << 20 {
            self.seen.insert((addr, key), insn.clone());
        }
        Ok(insn)
    }
}

#[cfg(feature = "sleigh")]
impl PcodeSource for SleighSource {
    fn insn(&mut self, addr: u64, code: &dyn CodeBytes) -> Result<Arc<Insn>, String> {
        let mut live = self.0.lock().map_err(|_| "the translator failed earlier")?;
        live.insn(addr, code)
    }
}
