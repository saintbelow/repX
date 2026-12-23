//! The compiled form of a SLEIGH language: what `build.rs` produces from
//! Ghidra's `.slaspec` text and what the decoder reads.
//!
//! It mirrors Ghidra's own compiled model (constructors, operands, pattern
//! disjoints, context changes, p-code templates) closely enough that decoding
//! follows the same rules, but keeps only what disassembly, control flow and a
//! future lifter need.
//!
//! This file is shared between the library and the build script, so it uses
//! nothing but `std`.

#![allow(dead_code)]

/// A compiled SLEIGH specification (one `.slaspec`).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sla {
    pub name: String,
    pub big_endian: bool,
    pub alignment: u8,
    pub spaces: Vec<Space>,
    /// Index into `spaces` of the default code space.
    pub default_space: u16,
    pub tokens: Vec<Token>,
    /// Registers and other named varnodes.
    pub vars: Vec<Var>,
    /// Context variables, by name, for `.pspec` defaults.
    pub context: Vec<CtxVar>,
    /// Bytes of context state the decoder keeps.
    pub context_bytes: u16,
    pub exprs: Vec<Expr>,
    pub lists: Vec<Attach>,
    pub tables: Vec<Table>,
    pub ctors: Vec<Ctor>,
    pub userops: Vec<String>,
    /// Named p-code sections (`<<name>>`), for crossbuild.
    pub sections: Vec<String>,
    /// Index of the `instruction` table.
    pub root: u16,
    /// Ghidra's `unique_allocatemask`: nonzero when crossbuild needs
    /// temporaries kept apart between instructions.
    pub unique_mask: u32,
    /// The most bytes any `delayslot` takes.
    pub max_delay: u32,
    /// Ghidra's unique base after compiling: temporaries made at run time
    /// (an effective address, `RUNTIME_BITRANGE_EA`) go above it.
    pub unique_base: u64,
    /// Source files, for diagnostics.
    pub files: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Space {
    pub name: String,
    pub kind: SpaceKind,
    /// Bytes in an address.
    pub size: u8,
    /// Bytes per addressable unit.
    pub wordsize: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SpaceKind {
    #[default]
    Const,
    Ram,
    Register,
    Unique,
    /// Ghidra's `OTHER` space.
    Other,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Token {
    /// Bytes.
    pub size: u8,
    pub big: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Var {
    pub name: String,
    pub space: u16,
    pub offset: u64,
    pub size: u32,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct CtxVar {
    pub name: String,
    /// Bit range, numbered from the most significant bit of the context.
    pub start: u16,
    pub end: u16,
    pub flow: bool,
}

/// Binary operators of pattern expressions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatOp {
    Add,
    Sub,
    Mul,
    Div,
    Shl,
    Shr,
    And,
    Or,
    Xor,
}

/// A pattern expression: values computed from instruction bits while
/// decoding (operand values, disassembly actions, context changes).
#[derive(Clone, Debug, PartialEq)]
pub enum Expr {
    /// A token field read at the current offset.
    Token {
        token: u16,
        lo: u8,
        hi: u8,
        signed: bool,
    },
    /// A context field.
    Context {
        start: u16,
        end: u16,
        signed: bool,
    },
    Const(i64),
    /// `inst_start`
    Start,
    /// `inst_next`
    Next,
    /// `inst_next2`
    Next2,
    /// The value of the current constructor's operand.
    Operand(u8),
    Bin(PatOp, u32, u32),
    Neg(u32),
    Not(u32),
}

/// `attach variables/names/values` tables.
#[derive(Clone, Debug, PartialEq)]
pub enum Attach {
    Vars(Vec<Option<u32>>),
    Names(Vec<Option<String>>),
    Values(Vec<Option<i64>>),
}

/// A subtable. `patterns` are ordered so the first that matches wins, as in
/// Ghidra's decision tree leaves.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Table {
    pub name: String,
    pub patterns: Vec<Disjoint>,
}

/// One alternative of a constructor's pattern: mask/value over the context
/// bytes and over the instruction bytes from the constructor's offset.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Disjoint {
    pub ctor: u32,
    pub cmask: Vec<u8>,
    pub cval: Vec<u8>,
    pub imask: Vec<u8>,
    pub ival: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Piece {
    Lit(String),
    Op(u8),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Ctor {
    pub table: u16,
    pub min_len: u16,
    pub ops: Vec<Opnd>,
    pub print: Vec<Piece>,
    /// Index of the first whitespace piece: the mnemonic ends there.
    pub first_ws: i16,
    /// The display is just one subtable operand: print its mnemonic.
    pub flowthru: i16,
    pub context: Vec<CtxChange>,
    /// The main p-code section; `None` for `unimpl`.
    pub tpl: Option<Tpl>,
    /// Named p-code sections, by index into [`Sla::sections`].
    pub named: Vec<(u16, Tpl)>,
    pub file: u16,
    pub line: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Opnd {
    pub name: String,
    pub def: OpDef,
    /// Operand whose end this one is measured from (-1: the constructor).
    pub base: i16,
    pub rel: u16,
    pub min_len: u16,
    /// Used as a branch or call destination.
    pub code: bool,
}

/// What an operand is.
#[derive(Clone, Debug, PartialEq)]
pub enum OpDef {
    /// A value: token or context field, or an expression from the actions.
    Expr(u32),
    Sub(u16),
    Var(u32),
    VarList(u16, u32),
    Names(u16, u32),
    Values(u16, u32),
    Epsilon,
    Start,
    End,
    Next2,
}

/// A disassembly action that changes context.
#[derive(Clone, Debug, PartialEq)]
pub enum CtxChange {
    Set {
        start: u16,
        end: u16,
        expr: u32,
    },
    /// `globalset(addr, var)`: the variable's value for the code at `addr`.
    Commit {
        at: CommitAt,
        start: u16,
        end: u16,
        flow: bool,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitAt {
    Operand(u8),
    Start,
    Next,
    Next2,
    Const(u64),
}

/// Ghidra's `ConstTpl`: a constant in a p-code template, known when the
/// language is compiled or filled in for each instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConstTpl {
    Real(u64),
    /// Part of an operand's handle: operand index, which part, and for
    /// [`Sel::OffsetPlus`] the truncation amount.
    Handle(u16, Sel, u64),
    /// `inst_start`
    Start,
    /// `inst_next`
    Next,
    /// `inst_next2`
    Next2,
    /// The instruction's address space.
    CurSpace,
    CurSpaceSize,
    SpaceId(u16),
    /// A label index, before it becomes a relative branch.
    Relative(u64),
    FlowRef,
    FlowRefSize,
    FlowDest,
    FlowDestSize,
}

/// Which part of a handle a [`ConstTpl::Handle`] names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sel {
    Space,
    Offset,
    Size,
    OffsetPlus,
}

impl ConstTpl {
    /// Ghidra's `ConstTpl::operator==`: handles compare index and part,
    /// real constants and spaces their value, the rest only their kind.
    pub fn same(&self, o: &ConstTpl) -> bool {
        use ConstTpl::*;
        match (self, o) {
            (Real(a), Real(b)) => a == b,
            (Handle(a, x, _), Handle(b, y, _)) => a == b && x == y,
            (SpaceId(a), SpaceId(b)) => a == b,
            _ => std::mem::discriminant(self) == std::mem::discriminant(o),
        }
    }

    pub fn is_zero(&self) -> bool {
        matches!(self, ConstTpl::Real(0))
    }

    /// The value of a real constant, as Ghidra's `getReal` (0 for others,
    /// the truncation amount for handles).
    pub fn real(&self) -> u64 {
        match *self {
            ConstTpl::Real(v) | ConstTpl::Relative(v) => v,
            ConstTpl::Handle(_, _, p) => p,
            _ => 0,
        }
    }
}

/// Ghidra's `VarnodeTpl`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VnTpl {
    pub space: ConstTpl,
    pub offset: ConstTpl,
    pub size: ConstTpl,
}

impl VnTpl {
    pub fn same(&self, o: &VnTpl) -> bool {
        self.space.same(&o.space) && self.offset.same(&o.offset) && self.size.same(&o.size)
    }
    pub fn is_zero_size(&self) -> bool {
        self.size.is_zero()
    }
    pub fn is_relative(&self) -> bool {
        matches!(self.offset, ConstTpl::Relative(_))
    }
}

/// Ghidra's `OpTpl`. `code` is Ghidra's opcode number, with SLEIGH's
/// directives in the numbers it borrows ([`opc::BUILD`] and the rest).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpTpl {
    pub code: u8,
    pub out: Option<VnTpl>,
    pub ins: Vec<VnTpl>,
}

/// Ghidra's `HandleTpl`: what a constructor exports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleTpl {
    pub space: ConstTpl,
    pub size: ConstTpl,
    pub ptrspace: ConstTpl,
    pub ptroffset: ConstTpl,
    pub ptrsize: ConstTpl,
    pub temp_space: ConstTpl,
    pub temp_offset: ConstTpl,
}

/// Ghidra's `ConstructTpl`: one p-code section of a constructor.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tpl {
    /// Bytes of delay slot (`delayslot(n)`).
    pub delay: u32,
    pub labels: u32,
    pub ops: Vec<OpTpl>,
    pub result: Option<HandleTpl>,
}

/// Ghidra's opcode numbers, as templates use them.
pub mod opc {
    pub const COPY: u8 = 1;
    pub const LOAD: u8 = 2;
    pub const STORE: u8 = 3;
    pub const BRANCH: u8 = 4;
    pub const CBRANCH: u8 = 5;
    pub const BRANCHIND: u8 = 6;
    pub const CALL: u8 = 7;
    pub const CALLIND: u8 = 8;
    pub const CALLOTHER: u8 = 9;
    pub const RETURN: u8 = 10;
    pub const INT_EQUAL: u8 = 11;
    pub const INT_NOTEQUAL: u8 = 12;
    pub const INT_SLESS: u8 = 13;
    pub const INT_SLESSEQUAL: u8 = 14;
    pub const INT_LESS: u8 = 15;
    pub const INT_LESSEQUAL: u8 = 16;
    pub const INT_ZEXT: u8 = 17;
    pub const INT_SEXT: u8 = 18;
    pub const INT_ADD: u8 = 19;
    pub const INT_SUB: u8 = 20;
    pub const INT_CARRY: u8 = 21;
    pub const INT_SCARRY: u8 = 22;
    pub const INT_SBORROW: u8 = 23;
    pub const INT_2COMP: u8 = 24;
    pub const INT_NEGATE: u8 = 25;
    pub const INT_XOR: u8 = 26;
    pub const INT_AND: u8 = 27;
    pub const INT_OR: u8 = 28;
    pub const INT_LEFT: u8 = 29;
    pub const INT_RIGHT: u8 = 30;
    pub const INT_SRIGHT: u8 = 31;
    pub const INT_MULT: u8 = 32;
    pub const INT_DIV: u8 = 33;
    pub const INT_SDIV: u8 = 34;
    pub const INT_REM: u8 = 35;
    pub const INT_SREM: u8 = 36;
    pub const BOOL_NEGATE: u8 = 37;
    pub const BOOL_XOR: u8 = 38;
    pub const BOOL_AND: u8 = 39;
    pub const BOOL_OR: u8 = 40;
    pub const FLOAT_EQUAL: u8 = 41;
    pub const FLOAT_NOTEQUAL: u8 = 42;
    pub const FLOAT_LESS: u8 = 43;
    pub const FLOAT_LESSEQUAL: u8 = 44;
    pub const FLOAT_NAN: u8 = 46;
    pub const FLOAT_ADD: u8 = 47;
    pub const FLOAT_DIV: u8 = 48;
    pub const FLOAT_MULT: u8 = 49;
    pub const FLOAT_SUB: u8 = 50;
    pub const FLOAT_NEG: u8 = 51;
    pub const FLOAT_ABS: u8 = 52;
    pub const FLOAT_SQRT: u8 = 53;
    pub const FLOAT_INT2FLOAT: u8 = 54;
    pub const FLOAT_FLOAT2FLOAT: u8 = 55;
    pub const FLOAT_TRUNC: u8 = 56;
    pub const FLOAT_CEIL: u8 = 57;
    pub const FLOAT_FLOOR: u8 = 58;
    pub const FLOAT_ROUND: u8 = 59;
    /// `build operand;` (Ghidra's MULTIEQUAL number).
    pub const BUILD: u8 = 60;
    /// `delayslot(n);` (INDIRECT).
    pub const DELAY_SLOT: u8 = 61;
    pub const SUBPIECE: u8 = 63;
    /// A macro call before expansion (CAST).
    pub const MACROBUILD: u8 = 64;
    /// A label (PTRADD).
    pub const LABELBUILD: u8 = 65;
    /// `crossbuild addr, section;` (PTRSUB).
    pub const CROSSBUILD: u8 = 66;
    pub const CPOOLREF: u8 = 68;
    pub const NEW: u8 = 69;
    pub const POPCOUNT: u8 = 72;
    pub const LZCOUNT: u8 = 73;
}

impl Sla {
    pub fn space_wordsize(&self, s: u16) -> u64 {
        self.spaces
            .get(s as usize)
            .map_or(1, |s| s.wordsize.max(1) as u64)
    }
}
