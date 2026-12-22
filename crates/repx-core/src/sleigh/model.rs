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
    pub macros: Vec<Macro>,
    /// Named p-code sections (`<<name>>`), for crossbuild.
    pub sections: Vec<String>,
    /// Index of the `instruction` table.
    pub root: u16,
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
    /// `None` for `unimpl`.
    pub sem: Option<Sem>,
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

/// A constructor's semantic section.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sem {
    pub body: Vec<Stmt>,
    pub export: Option<Export>,
    /// Named sections, by index into [`Sla::sections`].
    pub named: Vec<(u16, Vec<Stmt>)>,
    /// Names of locals and labels used in the bodies.
    pub locals: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Macro {
    pub name: String,
    pub params: Vec<String>,
    pub body: Vec<Stmt>,
    pub locals: Vec<String>,
}

/// A p-code statement, kept close to the source for a future lifter.
#[derive(Clone, Debug, PartialEq)]
pub enum Stmt {
    /// `[local] lhs[:size] = expr;`
    Assign(Lv, Ex),
    /// `local name[:size];`
    Local(u16, u8),
    /// `*[space]:size addr = value;`
    Store {
        space: u16,
        size: u8,
        addr: Ex,
        value: Ex,
    },
    /// `lhs[lo,width] = value;`
    BitAssign(Lv, u16, u16, Ex),
    UserOp(u16, Vec<Ex>),
    Macro(u16, Vec<Ex>),
    Build(u8),
    CrossBuild(Ex, u16),
    Delay(u8),
    Goto(Dest),
    If(Ex, Dest),
    GotoInd(Ex),
    Call(Dest),
    CallInd(Ex),
    Return(Ex),
    Label(u16),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Lv {
    Var(u32),
    Op(u8),
    /// A local, with an explicit size when one was written.
    Local(u16, u8),
    Param(u8),
    /// `define bitrange` symbol.
    Bits(u32),
}

/// A branch or call destination.
#[derive(Clone, Debug, PartialEq)]
pub enum Dest {
    Start,
    Next,
    Next2,
    Const(u64),
    ConstIn(u64, u16),
    Op(u8),
    Param(u8),
    Label(u16),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinOp {
    Add,
    Sub,
    Eq,
    Ne,
    Lt,
    Le,
    Slt,
    Sle,
    Xor,
    And,
    Or,
    Shl,
    Shr,
    Sar,
    Mul,
    Div,
    Sdiv,
    Rem,
    Srem,
    BoolXor,
    BoolAnd,
    BoolOr,
    Feq,
    Fne,
    Flt,
    Fle,
    Fadd,
    Fsub,
    Fmul,
    Fdiv,
    Carry,
    Scarry,
    Sborrow,
    New,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnOp {
    Neg,
    Not,
    BoolNot,
    Fneg,
    Fabs,
    Fsqrt,
    Sext,
    Zext,
    Float2Float,
    Int2Float,
    Nan,
    Trunc,
    Ceil,
    Floor,
    Round,
    New,
    Popcount,
    Lzcount,
}

/// A p-code expression.
#[derive(Clone, Debug, PartialEq)]
pub enum Ex {
    Var(u32),
    Op(u8),
    Local(u16),
    Param(u8),
    /// A constant, with its size in bytes (0: unspecified).
    Int(u64, u8),
    Start,
    Next,
    Next2,
    Epsilon,
    /// `*[space]:size addr`
    Load(u16, u8, Box<Ex>),
    Bin(BinOp, Box<Ex>, Box<Ex>),
    Un(UnOp, Box<Ex>),
    UserOp(u16, Vec<Ex>),
    Cpool(Vec<Ex>),
    /// `x(n)`: bytes from offset `n`.
    Sub(Box<Ex>, u8),
    /// `x:n`: the low `n` bytes.
    Trunc(Box<Ex>, u8),
    /// `x[lo,width]`
    Bits(Box<Ex>, u16, u16),
    /// `&[:size] x`
    AddrOf(u8, Box<Ex>),
    /// A `define bitrange` symbol.
    BitSym(u32),
}

/// What a constructor exports to its parent.
#[derive(Clone, Debug, PartialEq)]
pub enum Export {
    /// A varnode: register, operand, constant, local.
    Value(Ex),
    /// `*[space]:size ptr`: memory at an address.
    Ptr { space: u16, size: u8, ptr: Ex },
}

impl Sla {
    pub fn space_wordsize(&self, s: u16) -> u64 {
        self.spaces
            .get(s as usize)
            .map_or(1, |s| s.wordsize.max(1) as u64)
    }
}
