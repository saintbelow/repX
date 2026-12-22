//! Semantic sections and macros (the p-code half of `slghparse.y`), parsed
//! into [`m::Stmt`] trees.

use super::lex::T;
use super::m;
use super::{Compiler, CtorB, Sym};

/// Names visible inside one semantic section or macro body.
struct Scope {
    /// Constructor operands, or macro parameters.
    ops: Vec<String>,
    is_macro: bool,
    locals: Vec<String>,
    /// Which operands (or parameters) are branch destinations.
    code: Vec<bool>,
}

enum Name {
    Op(u8),
    Param(u8),
    Local(u16),
    Var(u32),
    Bits(u32),
    Start,
    Next,
    Next2,
    Epsilon,
    UserOp(u16),
    Macro(u16),
    Section(u16),
    Unknown,
}

impl Scope {
    fn local(&mut self, name: &str) -> u16 {
        if let Some(i) = self.locals.iter().position(|l| l == name) {
            return i as u16;
        }
        self.locals.push(name.into());
        (self.locals.len() - 1) as u16
    }
}

impl Compiler {
    pub fn semantics(&mut self, c: &mut CtorB) -> Result<m::Sem, String> {
        let mut s = Scope {
            ops: c.ops.iter().map(|o| o.name.clone()).collect(),
            is_macro: false,
            locals: Vec::new(),
            code: vec![false; c.ops.len()],
        };
        let (body, export) = self.section(&mut s, true)?;
        let mut named = Vec::new();
        while self.eat_op("<<") {
            let name = self.want_id()?;
            if !self.eat_op(">>") {
                return self.err("expected '>>' after section name");
            }
            let id = self.section_id(&name);
            let (b, _) = self.section(&mut s, false)?;
            named.push((id, b));
        }
        self.want_ch('}')?;
        for (o, code) in c.ops.iter_mut().zip(&s.code) {
            o.code |= *code;
        }
        let mut sem = m::Sem {
            body,
            export,
            named,
            locals: s.locals,
        };
        fill_builds(c, &mut sem);
        Ok(sem)
    }

    pub fn macro_body(
        &mut self,
        params: &[String],
    ) -> Result<MacroBody, String> {
        let mut s = Scope {
            ops: params.to_vec(),
            is_macro: true,
            locals: Vec::new(),
            code: vec![false; params.len()],
        };
        let (body, export) = self.section(&mut s, false)?;
        if export.is_some() {
            return self.err("export in a macro");
        }
        self.want_ch('}')?;
        Ok((body, s.locals, s.code))
    }

    fn section_id(&mut self, name: &str) -> u16 {
        if let Some(Sym::Section(i)) = self.syms.get(name) {
            return *i;
        }
        let i = self.sections.len() as u16;
        self.sections.push(name.into());
        self.syms.insert(name.into(), Sym::Section(i));
        i
    }

    fn lookup(&self, s: &Scope, name: &str) -> Name {
        if let Some(i) = s.locals.iter().position(|l| l == name) {
            return Name::Local(i as u16);
        }
        if let Some(i) = s.ops.iter().position(|o| o == name) {
            return if s.is_macro {
                Name::Param(i as u8)
            } else {
                Name::Op(i as u8)
            };
        }
        match self.syms.get(name) {
            Some(Sym::Var(v)) => Name::Var(*v),
            Some(Sym::Bitrange(b)) => Name::Bits(*b),
            Some(Sym::Start) => Name::Start,
            Some(Sym::End) => Name::Next,
            Some(Sym::Next2) => Name::Next2,
            Some(Sym::Epsilon) => Name::Epsilon,
            Some(Sym::UserOp(u)) => Name::UserOp(*u),
            Some(Sym::Macro(u)) => Name::Macro(*u),
            Some(Sym::Section(u)) => Name::Section(*u),
            _ => Name::Unknown,
        }
    }

    /// Statements up to `}` or `<<`, with an optional final `export`.
    fn section(
        &mut self,
        s: &mut Scope,
        allow_export: bool,
    ) -> Result<(Vec<m::Stmt>, Option<m::Export>), String> {
        let mut body = Vec::new();
        loop {
            if self.is_ch('}') || self.is_op("<<") {
                return Ok((body, None));
            }
            if self.is_id("export") {
                if !allow_export {
                    return self.err("export not allowed here");
                }
                self.pos += 1;
                let e = self.export(s)?;
                self.want_ch(';')?;
                return Ok((body, Some(e)));
            }
            self.statement(s, &mut body)?;
        }
    }

    fn export(&mut self, s: &mut Scope) -> Result<m::Export, String> {
        if self.is_ch('*') {
            let (space, size) = self.sized_star()?;
            let ptr = self.varnode(s)?;
            return Ok(m::Export::Ptr { space, size, ptr });
        }
        if self.eat_ch('&') {
            let size = if self.eat_ch(':') {
                self.want_int()? as u8
            } else {
                0
            };
            let v = self.varnode(s)?;
            return Ok(m::Export::Value(m::Ex::AddrOf(size, Box::new(v))));
        }
        Ok(m::Export::Value(self.varnode(s)?))
    }

    /// `*[space]:size`, `*[space]`, `*:size` or `*`.
    fn sized_star(&mut self) -> Result<(u16, u8), String> {
        self.want_ch('*')?;
        let mut space = self.default_space.unwrap_or(0);
        if self.eat_ch('[') {
            let n = self.want_id()?;
            match self.syms.get(&n) {
                Some(Sym::Space(i)) => space = *i,
                _ => return self.err(format!("{n} is not a space")),
            }
            self.want_ch(']')?;
        }
        let size = if self.eat_ch(':') {
            self.want_int()? as u8
        } else {
            0
        };
        Ok((space, size))
    }

    fn statement(&mut self, s: &mut Scope, out: &mut Vec<m::Stmt>) -> Result<(), String> {
        let Some(t) = self.peek().cloned() else {
            return self.err("unexpected end of semantics");
        };
        match t {
            T::Ch('<') => {
                self.pos += 1;
                let name = self.want_id()?;
                self.want_ch('>')?;
                let l = s.local(&format!("<{name}>"));
                out.push(m::Stmt::Label(l));
                return Ok(());
            }
            T::Ch('*') => {
                let (space, size) = self.sized_star()?;
                let addr = self.expr_at(s, 0)?;
                self.want_ch('=')?;
                let value = self.sx(s)?;
                self.want_ch(';')?;
                out.push(m::Stmt::Store {
                    space,
                    size,
                    addr,
                    value,
                });
                return Ok(());
            }
            T::Id(_) => {}
            t => return self.err(format!("unexpected {t:?} in semantics")),
        }
        let T::Id(kw) = t else { unreachable!() };
        match kw.as_str() {
            "local" => {
                self.pos += 1;
                let name = self.want_id()?;
                let size = if self.eat_ch(':') {
                    self.want_int()? as u8
                } else {
                    0
                };
                let l = s.local(&name);
                if self.eat_ch(';') {
                    out.push(m::Stmt::Local(l, size));
                    return Ok(());
                }
                self.want_ch('=')?;
                let e = self.sx(s)?;
                self.want_ch(';')?;
                out.push(m::Stmt::Assign(m::Lv::Local(l, size), e));
            }
            "build" => {
                self.pos += 1;
                let name = self.want_id()?;
                let Name::Op(i) = self.lookup(s, &name) else {
                    return self.err(format!("build of non-operand {name}"));
                };
                self.want_ch(';')?;
                out.push(m::Stmt::Build(i));
            }
            "crossbuild" => {
                self.pos += 1;
                let v = self.varnode(s)?;
                self.want_ch(',')?;
                let name = self.want_id()?;
                let sec = self.section_id(&name);
                self.want_ch(';')?;
                out.push(m::Stmt::CrossBuild(v, sec));
            }
            "delayslot" => {
                self.pos += 1;
                self.want_ch('(')?;
                let n = self.want_int()? as u8;
                self.want_ch(')')?;
                self.want_ch(';')?;
                out.push(m::Stmt::Delay(n));
            }
            "goto" => {
                self.pos += 1;
                if self.eat_ch('[') {
                    let e = self.sx(s)?;
                    self.want_ch(']')?;
                    self.want_ch(';')?;
                    out.push(m::Stmt::GotoInd(e));
                } else {
                    let d = self.dest(s)?;
                    self.want_ch(';')?;
                    out.push(m::Stmt::Goto(d));
                }
            }
            "if" => {
                self.pos += 1;
                let cond = self.sx(s)?;
                self.want_kw("goto")?;
                let d = self.dest(s)?;
                self.want_ch(';')?;
                out.push(m::Stmt::If(cond, d));
            }
            "call" => {
                self.pos += 1;
                if self.eat_ch('[') {
                    let e = self.sx(s)?;
                    self.want_ch(']')?;
                    self.want_ch(';')?;
                    out.push(m::Stmt::CallInd(e));
                } else {
                    let d = self.dest(s)?;
                    self.want_ch(';')?;
                    out.push(m::Stmt::Call(d));
                }
            }
            "return" => {
                self.pos += 1;
                self.want_ch('[')?;
                let e = self.sx(s)?;
                self.want_ch(']')?;
                self.want_ch(';')?;
                out.push(m::Stmt::Return(e));
            }
            _ => {
                self.pos += 1;
                match self.lookup(s, &kw) {
                    Name::Macro(mi) => {
                        let args = self.args(s)?;
                        self.want_ch(';')?;
                        // A parameter used as a destination makes the
                        // operand passed for it one too.
                        let code = self
                            .macro_code
                            .get(mi as usize)
                            .cloned()
                            .unwrap_or_default();
                        for (a, is_code) in args.iter().zip(code) {
                            if let (m::Ex::Op(i), true) = (a, is_code) {
                                if let Some(c) = s.code.get_mut(*i as usize) {
                                    *c = true;
                                }
                            }
                            if let (m::Ex::Param(i), true) = (a, is_code) {
                                if let Some(c) = s.code.get_mut(*i as usize) {
                                    *c = true;
                                }
                            }
                        }
                        out.push(m::Stmt::Macro(mi, args));
                    }
                    Name::UserOp(u) => {
                        let args = self.args(s)?;
                        self.want_ch(';')?;
                        out.push(m::Stmt::UserOp(u, args));
                    }
                    Name::Bits(b) => {
                        self.want_ch('=')?;
                        let e = self.sx(s)?;
                        self.want_ch(';')?;
                        out.push(m::Stmt::Assign(m::Lv::Bits(b), e));
                    }
                    Name::Unknown => {
                        // A new local, sized or not.
                        let size = if self.eat_ch(':') {
                            self.want_int()? as u8
                        } else {
                            0
                        };
                        self.want_ch('=')?;
                        let e = self.sx(s)?;
                        self.want_ch(';')?;
                        let l = s.local(&kw);
                        out.push(m::Stmt::Assign(m::Lv::Local(l, size), e));
                    }
                    n => {
                        let lv = match n {
                            Name::Op(i) => m::Lv::Op(i),
                            Name::Param(i) => m::Lv::Param(i),
                            Name::Local(l) => m::Lv::Local(l, 0),
                            Name::Var(v) => m::Lv::Var(v),
                            _ => return self.err(format!("can't assign to {kw}")),
                        };
                        if self.eat_ch('[') {
                            let lo = self.want_int()? as u16;
                            self.want_ch(',')?;
                            let w = self.want_int()? as u16;
                            self.want_ch(']')?;
                            self.want_ch('=')?;
                            let e = self.sx(s)?;
                            self.want_ch(';')?;
                            out.push(m::Stmt::BitAssign(lv, lo, w, e));
                        } else {
                            self.want_ch('=')?;
                            let e = self.sx(s)?;
                            self.want_ch(';')?;
                            out.push(m::Stmt::Assign(lv, e));
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn args(&mut self, s: &mut Scope) -> Result<Vec<m::Ex>, String> {
        self.want_ch('(')?;
        let mut v = Vec::new();
        if self.eat_ch(')') {
            return Ok(v);
        }
        loop {
            v.push(self.sx(s)?);
            if self.eat_ch(')') {
                return Ok(v);
            }
            self.want_ch(',')?;
        }
    }

    fn dest(&mut self, s: &mut Scope) -> Result<m::Dest, String> {
        match self.next() {
            Some(T::Int(v)) => {
                if self.eat_ch('[') {
                    let n = self.want_id()?;
                    let Some(Sym::Space(sp)) = self.syms.get(&n).cloned() else {
                        return self.err(format!("{n} is not a space"));
                    };
                    self.want_ch(']')?;
                    return Ok(m::Dest::ConstIn(v, sp));
                }
                Ok(m::Dest::Const(v))
            }
            Some(T::Ch('<')) => {
                let name = self.want_id()?;
                self.want_ch('>')?;
                Ok(m::Dest::Label(s.local(&format!("<{name}>"))))
            }
            Some(T::Id(name)) => match self.lookup(s, &name) {
                Name::Start => Ok(m::Dest::Start),
                Name::Next => Ok(m::Dest::Next),
                Name::Next2 => Ok(m::Dest::Next2),
                Name::Op(i) => {
                    s.code[i as usize] = true;
                    Ok(m::Dest::Op(i))
                }
                Name::Param(i) => {
                    s.code[i as usize] = true;
                    Ok(m::Dest::Param(i))
                }
                _ => self.err(format!("unknown jump destination {name}")),
            },
            t => {
                self.pos -= 1;
                self.err(format!("bad jump destination {t:?}"))
            }
        }
    }

    /// A varnode: symbol, sized constant, or address-of.
    fn varnode(&mut self, s: &mut Scope) -> Result<m::Ex, String> {
        match self.next() {
            Some(T::Int(v)) => {
                let size = if self.eat_ch(':') {
                    self.want_int()? as u8
                } else {
                    0
                };
                Ok(m::Ex::Int(v, size))
            }
            Some(T::Ch('&')) => {
                let size = if self.eat_ch(':') {
                    self.want_int()? as u8
                } else {
                    0
                };
                let v = self.varnode(s)?;
                Ok(m::Ex::AddrOf(size, Box::new(v)))
            }
            Some(T::Id(name)) => self.name_ex(s, &name),
            t => {
                self.pos -= 1;
                self.err(format!("expected a varnode, found {t:?}"))
            }
        }
    }

    fn name_ex(&mut self, s: &mut Scope, name: &str) -> Result<m::Ex, String> {
        Ok(match self.lookup(s, name) {
            Name::Op(i) => m::Ex::Op(i),
            Name::Param(i) => m::Ex::Param(i),
            Name::Local(l) => m::Ex::Local(l),
            Name::Var(v) => m::Ex::Var(v),
            Name::Bits(b) => m::Ex::BitSym(b),
            Name::Start => m::Ex::Start,
            Name::Next => m::Ex::Next,
            Name::Next2 => m::Ex::Next2,
            Name::Epsilon => m::Ex::Epsilon,
            _ => return self.err(format!("unknown varnode {name}")),
        })
    }

    fn sx(&mut self, s: &mut Scope) -> Result<m::Ex, String> {
        self.expr_at(s, 0)
    }

    fn expr_at(&mut self, s: &mut Scope, min: u8) -> Result<m::Ex, String> {
        let mut l = self.unary(s)?;
        loop {
            let Some((prec, op)) = self.binop() else {
                return Ok(l);
            };
            if prec < min {
                return Ok(l);
            }
            self.pos += 1;
            let r = self.expr_at(s, prec + 1)?;
            l = match op {
                Bin::B(o) => m::Ex::Bin(o, Box::new(l), Box::new(r)),
                // a > b is b < a, a >= b is b <= a.
                Bin::Swap(o) => m::Ex::Bin(o, Box::new(r), Box::new(l)),
            };
        }
    }

    fn binop(&self) -> Option<(u8, Bin)> {
        use m::BinOp::*;
        Some(match self.peek()? {
            T::Op("||") => (1, Bin::B(BoolOr)),
            T::Op("&&") => (2, Bin::B(BoolAnd)),
            T::Op("^^") => (2, Bin::B(BoolXor)),
            T::Ch('|') => (3, Bin::B(Or)),
            T::Ch('^') => (4, Bin::B(Xor)),
            T::Ch('&') => (5, Bin::B(And)),
            T::Op("==") => (6, Bin::B(Eq)),
            T::Op("!=") => (6, Bin::B(Ne)),
            T::Op("f==") => (6, Bin::B(Feq)),
            T::Op("f!=") => (6, Bin::B(Fne)),
            T::Ch('<') => (7, Bin::B(Lt)),
            T::Ch('>') => (7, Bin::Swap(Lt)),
            T::Op("<=") => (7, Bin::B(Le)),
            T::Op(">=") => (7, Bin::Swap(Le)),
            T::Op("s<") => (7, Bin::B(Slt)),
            T::Op("s>") => (7, Bin::Swap(Slt)),
            T::Op("s<=") => (7, Bin::B(Sle)),
            T::Op("s>=") => (7, Bin::Swap(Sle)),
            T::Op("f<") => (7, Bin::B(Flt)),
            T::Op("f>") => (7, Bin::Swap(Flt)),
            T::Op("f<=") => (7, Bin::B(Fle)),
            T::Op("f>=") => (7, Bin::Swap(Fle)),
            T::Op("<<") => (8, Bin::B(Shl)),
            T::Op(">>") => (8, Bin::B(Shr)),
            T::Op("s>>") => (8, Bin::B(Sar)),
            T::Ch('+') => (9, Bin::B(Add)),
            T::Ch('-') => (9, Bin::B(Sub)),
            T::Op("f+") => (9, Bin::B(Fadd)),
            T::Op("f-") => (9, Bin::B(Fsub)),
            T::Ch('*') => (10, Bin::B(Mul)),
            T::Ch('/') => (10, Bin::B(Div)),
            T::Ch('%') => (10, Bin::B(Rem)),
            T::Op("s/") => (10, Bin::B(Sdiv)),
            T::Op("s%") => (10, Bin::B(Srem)),
            T::Op("f*") => (10, Bin::B(Fmul)),
            T::Op("f/") => (10, Bin::B(Fdiv)),
            _ => return None,
        })
    }

    fn unary(&mut self, s: &mut Scope) -> Result<m::Ex, String> {
        let un = |op, e| m::Ex::Un(op, Box::new(e));
        match self.peek().cloned() {
            Some(T::Ch('!')) => {
                self.pos += 1;
                Ok(un(m::UnOp::BoolNot, self.unary(s)?))
            }
            Some(T::Ch('~')) => {
                self.pos += 1;
                Ok(un(m::UnOp::Not, self.unary(s)?))
            }
            Some(T::Ch('-')) => {
                self.pos += 1;
                Ok(un(m::UnOp::Neg, self.unary(s)?))
            }
            Some(T::Op("f-")) => {
                self.pos += 1;
                Ok(un(m::UnOp::Fneg, self.unary(s)?))
            }
            Some(T::Ch('*')) => {
                let (space, size) = self.sized_star()?;
                let e = self.unary(s)?;
                Ok(m::Ex::Load(space, size, Box::new(e)))
            }
            _ => self.primary(s),
        }
    }

    fn primary(&mut self, s: &mut Scope) -> Result<m::Ex, String> {
        match self.peek().cloned() {
            Some(T::Ch('(')) => {
                self.pos += 1;
                let e = self.sx(s)?;
                self.want_ch(')')?;
                Ok(e)
            }
            Some(T::Int(_)) | Some(T::Ch('&')) => self.varnode(s),
            Some(T::Id(name)) => {
                self.pos += 1;
                let un1 = |op: m::UnOp| -> Option<m::UnOp> { Some(op) };
                let f = match name.as_str() {
                    "zext" => un1(m::UnOp::Zext),
                    "sext" => un1(m::UnOp::Sext),
                    "nan" => un1(m::UnOp::Nan),
                    "abs" => un1(m::UnOp::Fabs),
                    "sqrt" => un1(m::UnOp::Fsqrt),
                    "ceil" => un1(m::UnOp::Ceil),
                    "floor" => un1(m::UnOp::Floor),
                    "round" => un1(m::UnOp::Round),
                    "int2float" => un1(m::UnOp::Int2Float),
                    "float2float" => un1(m::UnOp::Float2Float),
                    "trunc" => un1(m::UnOp::Trunc),
                    "popcount" => un1(m::UnOp::Popcount),
                    "lzcount" => un1(m::UnOp::Lzcount),
                    _ => None,
                };
                if let Some(op) = f {
                    let mut a = self.args(s)?;
                    if a.len() != 1 {
                        return self.err(format!("{name} takes one argument"));
                    }
                    return Ok(m::Ex::Un(op, Box::new(a.remove(0))));
                }
                let f2 = match name.as_str() {
                    "carry" => Some(m::BinOp::Carry),
                    "scarry" => Some(m::BinOp::Scarry),
                    "sborrow" => Some(m::BinOp::Sborrow),
                    _ => None,
                };
                if let Some(op) = f2 {
                    let mut a = self.args(s)?;
                    if a.len() != 2 {
                        return self.err(format!("{name} takes two arguments"));
                    }
                    let b = a.pop().unwrap();
                    let x = a.pop().unwrap();
                    return Ok(m::Ex::Bin(op, Box::new(x), Box::new(b)));
                }
                match name.as_str() {
                    "newobject" => {
                        let mut a = self.args(s)?;
                        return Ok(match a.len() {
                            1 => m::Ex::Un(m::UnOp::New, Box::new(a.remove(0))),
                            2 => {
                                let b = a.pop().unwrap();
                                let x = a.pop().unwrap();
                                m::Ex::Bin(m::BinOp::New, Box::new(x), Box::new(b))
                            }
                            _ => return self.err("newobject takes one or two arguments"),
                        });
                    }
                    "cpool" => return Ok(m::Ex::Cpool(self.args(s)?)),
                    _ => {}
                }
                if let Name::UserOp(u) = self.lookup(s, &name) {
                    return Ok(m::Ex::UserOp(u, self.args(s)?));
                }
                let base = self.name_ex(s, &name)?;
                // Postfix forms on a symbol.
                if self.is_ch('(') && matches!(self.peek_at(1), Some(T::Int(_))) {
                    self.pos += 1;
                    let n = self.want_int()? as u8;
                    self.want_ch(')')?;
                    return Ok(m::Ex::Sub(Box::new(base), n));
                }
                if self.is_ch(':') && matches!(self.peek_at(1), Some(T::Int(_))) {
                    self.pos += 1;
                    let n = self.want_int()? as u8;
                    return Ok(m::Ex::Trunc(Box::new(base), n));
                }
                if self.is_ch('[')
                    && matches!(self.peek_at(1), Some(T::Int(_)))
                    && self.peek_at(2) == Some(&T::Ch(','))
                {
                    self.pos += 1;
                    let lo = self.want_int()? as u16;
                    self.want_ch(',')?;
                    let w = self.want_int()? as u16;
                    self.want_ch(']')?;
                    return Ok(m::Ex::Bits(Box::new(base), lo, w));
                }
                Ok(base)
            }
            t => self.err(format!("unexpected {t:?} in expression")),
        }
    }
}

/// A macro's statements, local names, and which parameters are branch
/// destinations.
type MacroBody = (Vec<m::Stmt>, Vec<String>, Vec<bool>);

enum Bin {
    B(m::BinOp),
    Swap(m::BinOp),
}

/// Ghidra's `fillinBuild`: a subtable operand nobody builds is built first.
fn fill_builds(c: &CtorB, sem: &mut m::Sem) {
    let mut built: Vec<bool> = c
        .ops
        .iter()
        .map(|o| !matches!(o.def, Some(m::OpDef::Sub(_)) | None))
        .collect();
    for st in &sem.body {
        if let m::Stmt::Build(i) = st {
            if let Some(b) = built.get_mut(*i as usize) {
                *b = true;
            }
        }
    }
    for (i, b) in built.iter().enumerate() {
        if !b {
            sem.body.insert(0, m::Stmt::Build(i as u8));
        }
    }
}
