//! P-code: the register-transfer language Ghidra's SLEIGH specifications
//! describe every instruction in, and that its decompiler and emulator work
//! on. This is the model repX's ports of Ghidra share: SLEIGH produces it,
//! the emulator runs it, the decompiler reads it.
//!
//! Opcode numbers and names are Ghidra's (`opcodes.hh`, `opcodes.cc`), and
//! [`Op::show`] prints exactly as `tools/ghidra_oracle/pcode_dump.cc` does
//! with Ghidra's own C++, so the two can be compared line for line:
//!
//! ```text
//! 0x1007 1 RET
//!   (register,0x288,8) = LOAD [ram], (register,0x20,8)
//!   (register,0x20,8) = INT_ADD (register,0x20,8), (const,0x8,8)
//!   RETURN (register,0x288,8)
//! ```
//!
//! Parts of this module follow Ghidra's opcodes.hh and space.hh
//! (Apache-2.0; see third_party/ghidra/NOTICE).

use std::fmt;

/// A p-code operation's kind. The numbers are Ghidra's `CPUI_*`.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub enum Opcode {
    Copy = 1,
    Load,
    Store,
    Branch,
    CBranch,
    BranchInd,
    Call,
    CallInd,
    CallOther,
    Return,
    IntEqual,
    IntNotEqual,
    IntSLess,
    IntSLessEqual,
    IntLess,
    IntLessEqual,
    IntZext,
    IntSext,
    IntAdd,
    IntSub,
    IntCarry,
    IntSCarry,
    IntSBorrow,
    Int2Comp,
    IntNegate,
    IntXor,
    IntAnd,
    IntOr,
    IntLeft,
    IntRight,
    IntSRight,
    IntMult,
    IntDiv,
    IntSDiv,
    IntRem,
    IntSRem,
    BoolNegate,
    BoolXor,
    BoolAnd,
    BoolOr,
    FloatEqual,
    FloatNotEqual,
    FloatLess,
    FloatLessEqual,
    // 45 is unused.
    FloatNan = 46,
    FloatAdd,
    FloatDiv,
    FloatMult,
    FloatSub,
    FloatNeg,
    FloatAbs,
    FloatSqrt,
    FloatInt2Float,
    FloatFloat2Float,
    FloatTrunc,
    FloatCeil,
    FloatFloor,
    FloatRound,
    /// Decompiler only: SSA phi-node. SLEIGH's BUILD in templates.
    MultiEqual,
    /// Decompiler only: an indirect effect. SLEIGH's DELAY_SLOT.
    Indirect,
    Piece,
    SubPiece,
    /// Decompiler only.
    Cast,
    /// Decompiler only. SLEIGH's LABEL.
    PtrAdd,
    /// Decompiler only. SLEIGH's CROSSBUILD.
    PtrSub,
    SegmentOp,
    CPoolRef,
    New,
    Insert,
    Extract,
    PopCount,
    LzCount,
}

/// Ghidra's names, by number (`opcode_name` in opcodes.cc). Numbers 60, 61,
/// 65 and 66 carry SLEIGH's template names; raw p-code never has them.
const NAMES: [&str; 74] = [
    "BLANK",
    "COPY",
    "LOAD",
    "STORE",
    "BRANCH",
    "CBRANCH",
    "BRANCHIND",
    "CALL",
    "CALLIND",
    "CALLOTHER",
    "RETURN",
    "INT_EQUAL",
    "INT_NOTEQUAL",
    "INT_SLESS",
    "INT_SLESSEQUAL",
    "INT_LESS",
    "INT_LESSEQUAL",
    "INT_ZEXT",
    "INT_SEXT",
    "INT_ADD",
    "INT_SUB",
    "INT_CARRY",
    "INT_SCARRY",
    "INT_SBORROW",
    "INT_2COMP",
    "INT_NEGATE",
    "INT_XOR",
    "INT_AND",
    "INT_OR",
    "INT_LEFT",
    "INT_RIGHT",
    "INT_SRIGHT",
    "INT_MULT",
    "INT_DIV",
    "INT_SDIV",
    "INT_REM",
    "INT_SREM",
    "BOOL_NEGATE",
    "BOOL_XOR",
    "BOOL_AND",
    "BOOL_OR",
    "FLOAT_EQUAL",
    "FLOAT_NOTEQUAL",
    "FLOAT_LESS",
    "FLOAT_LESSEQUAL",
    "UNUSED1",
    "FLOAT_NAN",
    "FLOAT_ADD",
    "FLOAT_DIV",
    "FLOAT_MULT",
    "FLOAT_SUB",
    "FLOAT_NEG",
    "FLOAT_ABS",
    "FLOAT_SQRT",
    "INT2FLOAT",
    "FLOAT2FLOAT",
    "TRUNC",
    "CEIL",
    "FLOOR",
    "ROUND",
    "BUILD",
    "DELAY_SLOT",
    "PIECE",
    "SUBPIECE",
    "CAST",
    "LABEL",
    "CROSSBUILD",
    "SEGMENTOP",
    "CPOOLREF",
    "NEW",
    "INSERT",
    "EXTRACT",
    "POPCOUNT",
    "LZCOUNT",
];

impl Opcode {
    /// The opcode with Ghidra's number `n`.
    pub fn from_number(n: u8) -> Option<Opcode> {
        use Opcode::*;
        const ALL: [Opcode; 72] = [
            Copy,
            Load,
            Store,
            Branch,
            CBranch,
            BranchInd,
            Call,
            CallInd,
            CallOther,
            Return,
            IntEqual,
            IntNotEqual,
            IntSLess,
            IntSLessEqual,
            IntLess,
            IntLessEqual,
            IntZext,
            IntSext,
            IntAdd,
            IntSub,
            IntCarry,
            IntSCarry,
            IntSBorrow,
            Int2Comp,
            IntNegate,
            IntXor,
            IntAnd,
            IntOr,
            IntLeft,
            IntRight,
            IntSRight,
            IntMult,
            IntDiv,
            IntSDiv,
            IntRem,
            IntSRem,
            BoolNegate,
            BoolXor,
            BoolAnd,
            BoolOr,
            FloatEqual,
            FloatNotEqual,
            FloatLess,
            FloatLessEqual,
            FloatNan,
            FloatAdd,
            FloatDiv,
            FloatMult,
            FloatSub,
            FloatNeg,
            FloatAbs,
            FloatSqrt,
            FloatInt2Float,
            FloatFloat2Float,
            FloatTrunc,
            FloatCeil,
            FloatFloor,
            FloatRound,
            MultiEqual,
            Indirect,
            Piece,
            SubPiece,
            Cast,
            PtrAdd,
            PtrSub,
            SegmentOp,
            CPoolRef,
            New,
            Insert,
            Extract,
            PopCount,
            LzCount,
        ];
        ALL.iter().copied().find(|o| *o as u8 == n)
    }

    /// The opcode Ghidra's raw p-code calls `name`.
    pub fn from_name(name: &str) -> Option<Opcode> {
        let n = NAMES.iter().position(|x| *x == name)?;
        Opcode::from_number(n as u8)
    }

    /// Ghidra's raw p-code name: `INT_ADD`, `INT2FLOAT`.
    pub fn name(self) -> &'static str {
        NAMES[self as usize]
    }

    /// Does it change where control goes?
    pub fn is_flow(self) -> bool {
        matches!(
            self,
            Opcode::Branch
                | Opcode::CBranch
                | Opcode::BranchInd
                | Opcode::Call
                | Opcode::CallInd
                | Opcode::Return
        )
    }
}

impl fmt::Display for Opcode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What an address space holds (Ghidra's `spacetype`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SpaceKind {
    /// Constants: the offset is the value.
    Constant,
    /// Memory or registers of the processor.
    Processor,
    /// Values SLEIGH keeps between the p-code of one instruction.
    Unique,
    /// A value split across several places (decompiler).
    Join,
    /// Other internal spaces (iop, fspec, stack).
    Internal,
}

/// An address space: `ram`, `register`, `const`, `unique`, …
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Space {
    pub name: String,
    pub kind: SpaceKind,
    /// Bytes in an address.
    pub addr_size: u8,
    /// Bytes in one addressable unit (1 almost everywhere).
    pub word_size: u8,
    pub big_endian: bool,
}

/// The spaces of a language. [`Spaces::new`] puts `const` at 0 and
/// `unique` at 1, as repX's emulator numbers them; repX's SLEIGH numbers
/// them as Ghidra does (`const`, `OTHER`, `unique`, then the
/// specification's), so look spaces up by name, or renumber as
/// `pemu::SleighSource` does, when p-code moves between the two.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Spaces(pub Vec<Space>);

pub type SpaceId = u16;
/// `const`, in every numbering.
pub const CONST: SpaceId = 0;
/// `unique` as [`Spaces::new`] numbers it (SLEIGH's is 2).
pub const UNIQUE: SpaceId = 1;

impl Spaces {
    /// `const` and `unique`, before the language adds its own.
    pub fn new(big_endian: bool) -> Spaces {
        let s = |name: &str, kind| Space {
            name: name.into(),
            kind,
            addr_size: 8,
            word_size: 1,
            big_endian,
        };
        Spaces(vec![
            s("const", SpaceKind::Constant),
            s("unique", SpaceKind::Unique),
        ])
    }

    pub fn add(&mut self, space: Space) -> SpaceId {
        self.0.push(space);
        (self.0.len() - 1) as SpaceId
    }

    pub fn get(&self, id: SpaceId) -> Option<&Space> {
        self.0.get(id as usize)
    }

    pub fn by_name(&self, name: &str) -> Option<SpaceId> {
        self.0
            .iter()
            .position(|s| s.name == name)
            .map(|k| k as SpaceId)
    }

    fn name(&self, id: SpaceId) -> &str {
        self.get(id).map_or("?", |s| s.name.as_str())
    }
}

/// A place and a size: a register, bytes of memory, a temporary or a
/// constant.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub struct Varnode {
    pub space: SpaceId,
    pub offset: u64,
    pub size: u32,
}

impl Varnode {
    pub fn constant(value: u64, size: u32) -> Varnode {
        Varnode {
            space: CONST,
            offset: value,
            size,
        }
    }

    pub fn is_constant(&self) -> bool {
        self.space == CONST
    }
}

/// One p-code operation of an instruction.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Op {
    pub code: Opcode,
    pub out: Option<Varnode>,
    /// Inputs. For LOAD and STORE the first is a constant whose offset is
    /// the [`SpaceId`] of the space accessed.
    pub ins: Vec<Varnode>,
}

impl Op {
    /// As Ghidra's pcode_dump prints it, without the leading spaces:
    /// `(register,0x0,4) = INT_ADD (register,0x0,4), (const,0x1,4)`.
    pub fn show(&self, spaces: &Spaces) -> String {
        let v = |v: &Varnode| format!("({},0x{:x},{})", spaces.name(v.space), v.offset, v.size);
        let mut s = String::new();
        if let Some(o) = &self.out {
            s.push_str(&v(o));
            s.push_str(" = ");
        }
        s.push_str(self.code.name());
        for (k, i) in self.ins.iter().enumerate() {
            s.push_str(if k == 0 { " " } else { ", " });
            if k == 0 && matches!(self.code, Opcode::Load | Opcode::Store) {
                s.push_str(&format!("[{}]", spaces.name(i.offset as SpaceId)));
            } else {
                s.push_str(&v(i));
            }
        }
        s
    }
}

/// One instruction as SLEIGH translates it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Insn {
    pub addr: u64,
    pub len: u32,
    /// The disassembly, as Ghidra prints it: `MOV EAX,0x1`.
    pub text: String,
    pub ops: Vec<Op>,
}

/// Ghidra's pcode_dump output, read back, with spaces named rather than
/// numbered: what tests compare repX's translation with.
pub mod dump {
    /// One instruction: address, length, text ("bad" or "unimpl …" when
    /// Ghidra couldn't translate it), and its p-code lines.
    #[derive(Clone, PartialEq, Eq, Debug)]
    pub struct Insn {
        pub addr: u64,
        pub len: u32,
        pub text: String,
        pub ops: Vec<String>,
    }

    /// Read pcode_dump's output. Lines it doesn't understand are errors.
    pub fn parse(text: &str) -> Result<Vec<Insn>, String> {
        let mut out: Vec<Insn> = Vec::new();
        for (n, line) in text.lines().enumerate() {
            if line.is_empty() {
                continue;
            }
            if let Some(op) = line.strip_prefix("  ") {
                let last = out
                    .last_mut()
                    .ok_or(format!("line {}: p-code before any instruction", n + 1))?;
                last.ops.push(op.to_string());
                continue;
            }
            let mut f = line.splitn(3, ' ');
            let (a, l, t) = (f.next(), f.next(), f.next().unwrap_or(""));
            let addr = a
                .and_then(|a| a.strip_prefix("0x"))
                .and_then(|a| u64::from_str_radix(a, 16).ok());
            let len = l.and_then(|l| l.parse().ok());
            let (Some(addr), Some(len)) = (addr, len) else {
                return Err(format!("line {}: not an instruction: {line}", n + 1));
            };
            out.push(Insn {
                addr,
                len,
                text: t.to_string(),
                ops: Vec::new(),
            });
        }
        Ok(out)
    }
}

/// An instruction as pcode_dump prints it: the header line, then each op
/// indented by two spaces.
pub fn show(insn: &Insn, spaces: &Spaces) -> String {
    let mut s = format!("0x{:x} {} {}\n", insn.addr, insn.len, insn.text);
    for op in &insn.ops {
        s.push_str("  ");
        s.push_str(&op.show(spaces));
        s.push('\n');
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What Ghidra 12.0.3's SLEIGH gives for `ret` on x86-64
    /// (tools/ghidra_oracle/pcode_dump.cc).
    const RET: &str = "0x1007 1 RET\n  (register,0x288,8) = LOAD [ram], (register,0x20,8)\n  (register,0x20,8) = INT_ADD (register,0x20,8), (const,0x8,8)\n  RETURN (register,0x288,8)\n";

    #[test]
    fn opcodes_have_ghidras_numbers_and_names() {
        assert_eq!(Opcode::Copy as u8, 1);
        assert_eq!(Opcode::FloatNan as u8, 46);
        assert_eq!(Opcode::MultiEqual as u8, 60);
        assert_eq!(Opcode::LzCount as u8, 73);
        assert_eq!(Opcode::FloatInt2Float.name(), "INT2FLOAT");
        for n in 1..74u8 {
            if n == 45 {
                assert!(Opcode::from_number(n).is_none());
                continue;
            }
            let o = Opcode::from_number(n).unwrap();
            assert_eq!(o as u8, n);
            assert_eq!(Opcode::from_name(o.name()), Some(o));
        }
    }

    #[test]
    fn printing_matches_ghidras_pcode_dump() {
        let mut sp = Spaces::new(false);
        let ram = sp.add(Space {
            name: "ram".into(),
            kind: SpaceKind::Processor,
            addr_size: 8,
            word_size: 1,
            big_endian: false,
        });
        let reg = sp.add(Space {
            name: "register".into(),
            kind: SpaceKind::Processor,
            addr_size: 4,
            word_size: 1,
            big_endian: false,
        });
        let (rip, rsp) = (
            Varnode {
                space: reg,
                offset: 0x288,
                size: 8,
            },
            Varnode {
                space: reg,
                offset: 0x20,
                size: 8,
            },
        );
        let insn = Insn {
            addr: 0x1007,
            len: 1,
            text: "RET".into(),
            ops: vec![
                Op {
                    code: Opcode::Load,
                    out: Some(rip),
                    ins: vec![Varnode::constant(ram as u64, 8), rsp],
                },
                Op {
                    code: Opcode::IntAdd,
                    out: Some(rsp),
                    ins: vec![rsp, Varnode::constant(8, 8)],
                },
                Op {
                    code: Opcode::Return,
                    out: None,
                    ins: vec![rip],
                },
            ],
        };
        assert_eq!(show(&insn, &sp), RET);
        let back = dump::parse(RET).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(
            (
                back[0].addr,
                back[0].len,
                back[0].text.as_str(),
                back[0].ops.len()
            ),
            (0x1007, 1, "RET", 3)
        );
        assert!(dump::parse("  COPY before anything").is_err());
        assert!(dump::parse("zz 1 NOP").is_err());
    }
}
