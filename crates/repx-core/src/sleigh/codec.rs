//! A compact binary form of [`Sla`](super::model::Sla), so the compiled
//! tables are embedded in the binary instead of the spec text.
//!
//! Integers are LEB128 (signed ones zigzagged), strings are interned once in
//! a table at the front. Shared by the library and the build script.

#![allow(dead_code)]

use super::model::*;
use std::collections::HashMap;

const MAGIC: &[u8; 4] = b"rxsl";
/// Bumped whenever the layout changes.
pub const VERSION: u32 = 1;

#[derive(Default)]
pub struct W {
    out: Vec<u8>,
    strings: HashMap<String, u32>,
    order: Vec<String>,
}

impl W {
    fn uv(&mut self, mut v: u64) {
        loop {
            let b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                self.out.push(b);
                return;
            }
            self.out.push(b | 0x80);
        }
    }
    fn iv(&mut self, v: i64) {
        self.uv(((v << 1) ^ (v >> 63)) as u64);
    }
    fn s(&mut self, s: &str) {
        let n = self.order.len() as u32;
        let i = *self.strings.entry(s.to_string()).or_insert_with(|| {
            self.order.push(s.to_string());
            n
        });
        self.uv(i as u64);
    }
    fn bytes(&mut self, b: &[u8]) {
        self.uv(b.len() as u64);
        self.out.extend_from_slice(b);
    }

    /// Header, string table, then the body.
    pub fn finish(self) -> Vec<u8> {
        let mut head = W::default();
        head.out.extend_from_slice(MAGIC);
        head.uv(VERSION as u64);
        head.uv(self.order.len() as u64);
        for s in &self.order {
            head.bytes(s.as_bytes());
        }
        head.out.extend_from_slice(&self.out);
        head.out
    }
}

pub struct R<'a> {
    b: &'a [u8],
    at: usize,
    strings: Vec<&'a str>,
}

impl<'a> R<'a> {
    fn uv(&mut self) -> Option<u64> {
        let mut v = 0u64;
        let mut shift = 0;
        loop {
            let b = *self.b.get(self.at)?;
            self.at += 1;
            if shift >= 64 {
                return None;
            }
            v |= ((b & 0x7f) as u64) << shift;
            if b & 0x80 == 0 {
                return Some(v);
            }
            shift += 7;
        }
    }
    fn iv(&mut self) -> Option<i64> {
        let u = self.uv()?;
        Some(((u >> 1) as i64) ^ -((u & 1) as i64))
    }
    fn s(&mut self) -> Option<String> {
        let i = self.uv()? as usize;
        self.strings.get(i).map(|s| s.to_string())
    }
    fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.uv()? as usize;
        let b = self.b.get(self.at..self.at.checked_add(n)?)?;
        self.at += n;
        Some(b)
    }
    fn tag(&mut self) -> Option<u8> {
        let t = *self.b.get(self.at)?;
        self.at += 1;
        Some(t)
    }
}

pub fn encode(sla: &Sla) -> Vec<u8> {
    let mut w = W::default();
    sla.enc(&mut w);
    w.finish()
}

pub fn decode(b: &[u8]) -> Option<Sla> {
    if b.get(..4)? != MAGIC {
        return None;
    }
    let mut r = R {
        b,
        at: 4,
        strings: Vec::new(),
    };
    if r.uv()? != VERSION as u64 {
        return None;
    }
    let n = r.uv()? as usize;
    for _ in 0..n {
        let s = std::str::from_utf8(r.bytes()?).ok()?;
        r.strings.push(s);
    }
    let sla = Sla::dec(&mut r)?;
    (r.at == b.len()).then_some(sla)
}

pub trait Enc {
    fn enc(&self, w: &mut W);
}

pub trait Dec: Sized {
    fn dec(r: &mut R) -> Option<Self>;
}

macro_rules! uint {
    ($($t:ty),*) => {$(
        impl Enc for $t {
            fn enc(&self, w: &mut W) {
                w.uv(*self as u64)
            }
        }
        impl Dec for $t {
            fn dec(r: &mut R) -> Option<Self> {
                <$t>::try_from(r.uv()?).ok()
            }
        }
    )*};
}
uint!(u8, u16, u32, u64);

macro_rules! sint {
    ($($t:ty),*) => {$(
        impl Enc for $t {
            fn enc(&self, w: &mut W) {
                w.iv(*self as i64)
            }
        }
        impl Dec for $t {
            fn dec(r: &mut R) -> Option<Self> {
                <$t>::try_from(r.iv()?).ok()
            }
        }
    )*};
}
sint!(i16, i64);

impl Enc for bool {
    fn enc(&self, w: &mut W) {
        w.out.push(*self as u8)
    }
}
impl Dec for bool {
    fn dec(r: &mut R) -> Option<Self> {
        match r.tag()? {
            0 => Some(false),
            1 => Some(true),
            _ => None,
        }
    }
}

impl Enc for String {
    fn enc(&self, w: &mut W) {
        w.s(self)
    }
}
impl Dec for String {
    fn dec(r: &mut R) -> Option<Self> {
        r.s()
    }
}

impl<T: Enc> Enc for Vec<T> {
    fn enc(&self, w: &mut W) {
        w.uv(self.len() as u64);
        for x in self {
            x.enc(w);
        }
    }
}
impl<T: Dec> Dec for Vec<T> {
    fn dec(r: &mut R) -> Option<Self> {
        let n = r.uv()? as usize;
        // Every element takes at least a byte: refuse impossible lengths.
        if n > r.b.len() - r.at {
            return None;
        }
        let mut v = Vec::with_capacity(n);
        for _ in 0..n {
            v.push(T::dec(r)?);
        }
        Some(v)
    }
}

impl<T: Enc> Enc for Option<T> {
    fn enc(&self, w: &mut W) {
        match self {
            None => w.out.push(0),
            Some(x) => {
                w.out.push(1);
                x.enc(w);
            }
        }
    }
}
impl<T: Dec> Dec for Option<T> {
    fn dec(r: &mut R) -> Option<Self> {
        match r.tag()? {
            0 => Some(None),
            1 => Some(Some(T::dec(r)?)),
            _ => None,
        }
    }
}

impl<T: Enc> Enc for Box<T> {
    fn enc(&self, w: &mut W) {
        (**self).enc(w)
    }
}
impl<T: Dec> Dec for Box<T> {
    fn dec(r: &mut R) -> Option<Self> {
        Some(Box::new(T::dec(r)?))
    }
}

impl<A: Enc, B: Enc> Enc for (A, B) {
    fn enc(&self, w: &mut W) {
        self.0.enc(w);
        self.1.enc(w);
    }
}
impl<A: Dec, B: Dec> Dec for (A, B) {
    fn dec(r: &mut R) -> Option<Self> {
        Some((A::dec(r)?, B::dec(r)?))
    }
}

/// Encode/decode a struct field by field.
macro_rules! record {
    ($t:ident { $($f:ident),* }) => {
        impl Enc for $t {
            fn enc(&self, w: &mut W) {
                $(self.$f.enc(w);)*
            }
        }
        impl Dec for $t {
            fn dec(r: &mut R) -> Option<Self> {
                Some($t { $($f: Dec::dec(r)?),* })
            }
        }
    };
}

record!(Sla {
    name,
    big_endian,
    alignment,
    spaces,
    default_space,
    tokens,
    vars,
    context,
    context_bytes,
    exprs,
    lists,
    tables,
    ctors,
    userops,
    macros,
    sections,
    root,
    files
});
record!(Space {
    name,
    kind,
    size,
    wordsize
});
record!(Token { size, big });
record!(Var {
    name,
    space,
    offset,
    size
});
record!(CtxVar {
    name,
    start,
    end,
    flow
});
record!(Table { name, patterns });
record!(Ctor {
    table,
    min_len,
    ops,
    print,
    first_ws,
    flowthru,
    context,
    sem,
    file,
    line
});
record!(Opnd {
    name,
    def,
    base,
    rel,
    min_len,
    code
});
record!(Sem {
    body,
    export,
    named,
    locals
});
record!(Macro {
    name,
    params,
    body,
    locals
});

impl Enc for Disjoint {
    fn enc(&self, w: &mut W) {
        self.ctor.enc(w);
        w.bytes(&self.cmask);
        w.bytes(&self.cval);
        w.bytes(&self.imask);
        w.bytes(&self.ival);
    }
}
impl Dec for Disjoint {
    fn dec(r: &mut R) -> Option<Self> {
        Some(Disjoint {
            ctor: Dec::dec(r)?,
            cmask: r.bytes()?.to_vec(),
            cval: r.bytes()?.to_vec(),
            imask: r.bytes()?.to_vec(),
            ival: r.bytes()?.to_vec(),
        })
    }
}

/// Encode/decode a fieldless enum as its variant index.
macro_rules! plain {
    ($t:ident { $($v:ident),* }) => {
        impl Enc for $t {
            fn enc(&self, w: &mut W) {
                w.out.push(*self as u8)
            }
        }
        impl Dec for $t {
            fn dec(r: &mut R) -> Option<Self> {
                const ALL: &[$t] = &[$($t::$v),*];
                ALL.get(r.tag()? as usize).copied()
            }
        }
    };
}

plain!(SpaceKind {
    Const,
    Ram,
    Register,
    Unique
});
plain!(PatOp {
    Add,
    Sub,
    Mul,
    Div,
    Shl,
    Shr,
    And,
    Or,
    Xor
});
plain!(BinOp {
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
    New
});
plain!(UnOp {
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
    Lzcount
});

/// Encode/decode a data-carrying enum: a tag byte, then the fields.
macro_rules! variants {
    ($t:ident { $($n:literal => $v:ident $( ( $($a:ident),* ) )? $( { $($f:ident),* } )? ),* $(,)? }) => {
        impl Enc for $t {
            #[allow(unused_variables)]
            fn enc(&self, w: &mut W) {
                match self {
                    $($t::$v $( ( $($a),* ) )? $( { $($f),* } )? => {
                        w.out.push($n);
                        $( $( $a.enc(w); )* )?
                        $( $( $f.enc(w); )* )?
                    })*
                }
            }
        }
        impl Dec for $t {
            fn dec(r: &mut R) -> Option<Self> {
                Some(match r.tag()? {
                    $($n => $t::$v $( ( $( { let $a = Dec::dec(r)?; $a } ),* ) )? $( { $($f: Dec::dec(r)?),* } )?,)*
                    _ => return None,
                })
            }
        }
    };
}

variants!(Expr {
    0 => Token { token, lo, hi, signed },
    1 => Context { start, end, signed },
    2 => Const(a),
    3 => Start,
    4 => Next,
    5 => Next2,
    6 => Operand(a),
    7 => Bin(a, b, c),
    8 => Neg(a),
    9 => Not(a),
});
variants!(Attach {
    0 => Vars(a),
    1 => Names(a),
    2 => Values(a),
});
variants!(Piece {
    0 => Lit(a),
    1 => Op(a),
});
variants!(OpDef {
    0 => Expr(a),
    1 => Sub(a),
    2 => Var(a),
    3 => VarList(a, b),
    4 => Names(a, b),
    5 => Values(a, b),
    6 => Epsilon,
    7 => Start,
    8 => End,
    9 => Next2,
});
variants!(CtxChange {
    0 => Set { start, end, expr },
    1 => Commit { at, start, end, flow },
});
variants!(CommitAt {
    0 => Operand(a),
    1 => Start,
    2 => Next,
    3 => Next2,
    4 => Const(a),
});
variants!(Stmt {
    0 => Assign(a, b),
    1 => Local(a, b),
    2 => Store { space, size, addr, value },
    3 => BitAssign(a, b, c, d),
    4 => UserOp(a, b),
    5 => Macro(a, b),
    6 => Build(a),
    7 => CrossBuild(a, b),
    8 => Delay(a),
    9 => Goto(a),
    10 => If(a, b),
    11 => GotoInd(a),
    12 => Call(a),
    13 => CallInd(a),
    14 => Return(a),
    15 => Label(a),
});
variants!(Lv {
    0 => Var(a),
    1 => Op(a),
    2 => Local(a, b),
    3 => Param(a),
    4 => Bits(a),
});
variants!(Dest {
    0 => Start,
    1 => Next,
    2 => Next2,
    3 => Const(a),
    4 => ConstIn(a, b),
    5 => Op(a),
    6 => Param(a),
    7 => Label(a),
});
variants!(Ex {
    0 => Var(a),
    1 => Op(a),
    2 => Local(a),
    3 => Param(a),
    4 => Int(a, b),
    5 => Start,
    6 => Next,
    7 => Next2,
    8 => Epsilon,
    9 => Load(a, b, c),
    10 => Bin(a, b, c),
    11 => Un(a, b),
    12 => UserOp(a, b),
    13 => Cpool(a),
    14 => Sub(a, b),
    15 => Trunc(a, b),
    16 => Bits(a, b, c),
    17 => AddrOf(a, b),
    18 => BitSym(a),
});
variants!(Export {
    0 => Value(a),
    1 => Ptr { space, size, ptr },
});
