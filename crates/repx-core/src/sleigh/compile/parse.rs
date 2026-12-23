//! Definitions, constructors, display sections, pattern equations and
//! disassembly actions (`slghparse.y`).

use super::lex::T;
use super::m;
use super::{Cmp, Compiler, CtorB, Eq, EqKind, OpB, Sym, With};

/// What an identifier means inside a constructor.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Local {
    Operand(usize),
}

impl Compiler {
    pub fn peek(&self) -> Option<&T> {
        self.toks.get(self.pos).map(|t| &t.t)
    }
    pub fn peek_at(&self, n: usize) -> Option<&T> {
        self.toks.get(self.pos + n).map(|t| &t.t)
    }
    pub fn next(&mut self) -> Option<T> {
        let t = self.toks.get(self.pos).map(|t| t.t.clone());
        self.pos += 1;
        t
    }
    pub fn is_ch(&self, c: char) -> bool {
        self.peek() == Some(&T::Ch(c))
    }
    pub fn is_op(&self, op: &str) -> bool {
        matches!(self.peek(), Some(T::Op(o)) if *o == op)
    }
    pub fn is_id(&self, s: &str) -> bool {
        matches!(self.peek(), Some(T::Id(i)) if i == s)
    }
    pub fn eat_ch(&mut self, c: char) -> bool {
        if self.is_ch(c) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    pub fn eat_op(&mut self, op: &str) -> bool {
        if self.is_op(op) {
            self.pos += 1;
            true
        } else {
            false
        }
    }
    pub fn want_ch(&mut self, c: char) -> Result<(), String> {
        if self.eat_ch(c) {
            Ok(())
        } else {
            self.err(format!("expected '{c}', found {:?}", self.peek()))
        }
    }
    pub fn want_id(&mut self) -> Result<String, String> {
        match self.next() {
            Some(T::Id(s)) => Ok(s),
            t => {
                self.pos -= 1;
                self.err(format!("expected a name, found {t:?}"))
            }
        }
    }
    pub fn want_kw(&mut self, kw: &str) -> Result<(), String> {
        if self.is_id(kw) {
            self.pos += 1;
            Ok(())
        } else {
            self.err(format!("expected '{kw}', found {:?}", self.peek()))
        }
    }
    pub fn want_int(&mut self) -> Result<u64, String> {
        match self.next() {
            Some(T::Int(v)) => Ok(v),
            t => {
                self.pos -= 1;
                self.err(format!("expected a number, found {t:?}"))
            }
        }
    }

    pub fn parse(&mut self) -> Result<(), String> {
        while let Some(t) = self.peek().cloned() {
            match t {
                T::Id(ref k) if k == "define" => {
                    self.pos += 1;
                    self.define()?;
                }
                T::Id(ref k) if k == "attach" => {
                    self.pos += 1;
                    self.attach()?;
                }
                T::Id(ref k) if k == "macro" => {
                    self.pos += 1;
                    self.macro_def()?;
                }
                T::Id(ref k) if k == "with" => {
                    self.pos += 1;
                    self.with_start()?;
                }
                T::Ch('}') if !self.withs.is_empty() => {
                    self.pos += 1;
                    self.withs.pop();
                }
                T::Ch(':') => {
                    self.pos += 1;
                    let table = self.withs.iter().rev().find_map(|w| w.table).unwrap_or(0);
                    self.constructor(table)?;
                }
                T::Id(name) if self.peek_at(1) == Some(&T::Ch(':')) => {
                    let table = match self.syms.get(&name) {
                        Some(Sym::Table(t)) => *t,
                        None => self.table(&name),
                        Some(_) => return self.err(format!("{name} is not a table")),
                    };
                    self.pos += 2;
                    self.constructor(table)?;
                }
                t => return self.err(format!("unexpected {t:?}")),
            }
        }
        if !self.withs.is_empty() {
            return self.err("unterminated with block");
        }
        Ok(())
    }

    // ---- definitions ----

    fn define(&mut self) -> Result<(), String> {
        let kw = self.want_id()?;
        match kw.as_str() {
            "endian" => {
                self.want_ch('=')?;
                let v = self.want_id()?;
                self.big_endian = v == "big";
                self.endian_set = true;
                self.want_ch(';')
            }
            "alignment" => {
                self.want_ch('=')?;
                self.alignment = self.want_int()? as u8;
                self.want_ch(';')
            }
            "space" => self.space(),
            "token" => self.token(),
            "context" => self.context_def(),
            "bitrange" => self.bitrange(),
            "pcodeop" => {
                for name in self.name_list()? {
                    let i = self.userops.len() as u16;
                    self.userops.push(name.clone());
                    self.syms.insert(name, Sym::UserOp(i));
                }
                self.want_ch(';')
            }
            other => match self.syms.get(other) {
                Some(Sym::Space(s)) => {
                    let s = *s;
                    self.varnodes(s)
                }
                _ => self.err(format!("unknown definition {other}")),
            },
        }
    }

    /// `[ a b c ]` or a single name.
    fn name_list(&mut self) -> Result<Vec<String>, String> {
        if self.eat_ch('[') {
            let mut v = Vec::new();
            while !self.eat_ch(']') {
                v.push(self.want_id()?);
            }
            Ok(v)
        } else {
            Ok(vec![self.want_id()?])
        }
    }

    fn space(&mut self) -> Result<(), String> {
        let name = self.want_id()?;
        let mut s = m::Space {
            name: name.clone(),
            kind: m::SpaceKind::Ram,
            size: 0,
            wordsize: 1,
        };
        let mut default = false;
        while !self.eat_ch(';') {
            let k = self.want_id()?;
            match k.as_str() {
                "type" => {
                    self.want_ch('=')?;
                    s.kind = match self.want_id()?.as_str() {
                        "ram_space" => m::SpaceKind::Ram,
                        "register_space" => m::SpaceKind::Register,
                        t => return self.err(format!("unknown space type {t}")),
                    };
                }
                "size" => {
                    self.want_ch('=')?;
                    s.size = self.want_int()? as u8;
                }
                "wordsize" => {
                    self.want_ch('=')?;
                    s.wordsize = self.want_int()? as u8;
                }
                "default" => default = true,
                k => return self.err(format!("unknown space attribute {k}")),
            }
        }
        let i = self.spaces.len() as u16;
        self.spaces.push(s);
        if default {
            self.default_space = Some(i);
        }
        self.syms.insert(name, Sym::Space(i));
        Ok(())
    }

    fn varnodes(&mut self, space: u16) -> Result<(), String> {
        self.want_kw("offset")?;
        self.want_ch('=')?;
        let offset = self.want_int()?;
        self.want_kw("size")?;
        self.want_ch('=')?;
        let size = self.want_int()? as u32;
        let names = self.name_list()?;
        for (k, n) in names.into_iter().enumerate() {
            if n == "_" {
                continue;
            }
            let v = self.vars.len() as u32;
            self.vars.push(m::Var {
                name: n.clone(),
                space,
                offset: offset + k as u64 * size as u64,
                size,
            });
            self.syms.insert(n, Sym::Var(v));
        }
        self.want_ch(';')
    }

    fn token(&mut self) -> Result<(), String> {
        let name = self.want_id()?;
        self.want_ch('(')?;
        let bits = self.want_int()?;
        self.want_ch(')')?;
        let mut big = self.big_endian;
        if self.is_id("endian") {
            self.pos += 1;
            self.want_ch('=')?;
            big = self.want_id()? == "big";
        }
        let t = self.tokens.len() as u16;
        let size = bits.div_ceil(8) as u8;
        self.tokens.push(m::Token { size, big });
        self.syms.insert(name, Sym::Token(t));
        while !self.eat_ch(';') {
            let (f, lo, hi, signed, _) = self.field()?;
            if hi >= bits as u32 || lo > hi {
                return self.err(format!("field {f} doesn't fit its token"));
            }
            let e = self.expr(m::Expr::Token {
                token: t,
                lo: lo as u8,
                hi: hi as u8,
                signed,
            });
            self.syms.insert(f, Sym::Field { expr: e, ctx: None });
        }
        Ok(())
    }

    /// `name=(lo,hi) [signed] [hex|dec] [noflow]`
    fn field(&mut self) -> Result<(String, u32, u32, bool, bool), String> {
        let f = self.want_id()?;
        self.want_ch('=')?;
        self.want_ch('(')?;
        let lo = self.want_int()? as u32;
        self.want_ch(',')?;
        let hi = self.want_int()? as u32;
        self.want_ch(')')?;
        let (mut signed, mut flow) = (false, true);
        loop {
            match self.peek() {
                Some(T::Id(k)) if k == "signed" => signed = true,
                Some(T::Id(k)) if k == "noflow" => flow = false,
                Some(T::Id(k)) if k == "hex" || k == "dec" => {}
                _ => break,
            }
            self.pos += 1;
        }
        Ok((f, lo, hi, signed, flow))
    }

    fn context_def(&mut self) -> Result<(), String> {
        let reg = self.want_id()?;
        let Some(Sym::Var(v)) = self.syms.get(&reg).cloned() else {
            return self.err(format!("context register {reg} is not a register"));
        };
        self.context_reg = Some(v);
        let size = self.vars[v as usize].size * 8;
        while !self.eat_ch(';') {
            let (f, lo, hi, signed, flow) = self.field()?;
            if hi >= size || lo > hi {
                return self.err(format!("context field {f} doesn't fit"));
            }
            let c = self.context.len() as u16;
            self.context.push(m::CtxVar {
                name: f.clone(),
                start: lo as u16,
                end: hi as u16,
                flow,
            });
            let e = self.expr(m::Expr::Context {
                start: lo as u16,
                end: hi as u16,
                signed,
            });
            self.syms.insert(
                f,
                Sym::Field {
                    expr: e,
                    ctx: Some(c),
                },
            );
        }
        Ok(())
    }

    fn bitrange(&mut self) -> Result<(), String> {
        while !self.eat_ch(';') {
            let name = self.want_id()?;
            self.want_ch('=')?;
            let reg = self.want_id()?;
            let Some(Sym::Var(v)) = self.syms.get(&reg).cloned() else {
                return self.err(format!("bitrange base {reg} is not a register"));
            };
            self.want_ch('[')?;
            let lo = self.want_int()? as u16;
            self.want_ch(',')?;
            let n = self.want_int()? as u16;
            self.want_ch(']')?;
            // Ghidra's `defineBitrange`: whole bytes are an ordinary
            // varnode.
            if lo % 8 == 0 && n % 8 == 0 && n > 0 {
                let base = self.vars[v as usize].clone();
                let size = base.size as u64 * 8;
                let off = if self.big_endian {
                    base.offset + (size.saturating_sub(lo as u64 + n as u64)) / 8
                } else {
                    base.offset + lo as u64 / 8
                };
                let nv = self.vars.len() as u32;
                self.vars.push(m::Var {
                    name: name.clone(),
                    space: base.space,
                    offset: off,
                    size: n as u32 / 8,
                });
                self.syms.insert(name, Sym::Var(nv));
                continue;
            }
            let i = self.bitranges.len() as u32;
            self.bitranges.push((v, lo, n));
            self.syms.insert(name, Sym::Bitrange(i));
        }
        Ok(())
    }

    fn attach(&mut self) -> Result<(), String> {
        let kind = self.want_id()?;
        let fields = self.name_list()?;
        let list = match kind.as_str() {
            "variables" => {
                let mut v = Vec::new();
                for n in self.name_list()? {
                    v.push(match self.syms.get(&n) {
                        _ if n == "_" => None,
                        Some(Sym::Var(i)) => Some(*i),
                        _ => return self.err(format!("{n} is not a register")),
                    });
                }
                m::Attach::Vars(v)
            }
            "names" => {
                let mut v = Vec::new();
                if self.eat_ch('[') {
                    while !self.eat_ch(']') {
                        match self.next() {
                            Some(T::Str(s)) | Some(T::Id(s)) => {
                                v.push((s != "_").then_some(s));
                            }
                            t => return self.err(format!("bad name {t:?}")),
                        }
                    }
                } else {
                    match self.next() {
                        Some(T::Str(s)) => v.push(Some(s)),
                        t => return self.err(format!("bad name {t:?}")),
                    }
                }
                m::Attach::Names(v)
            }
            "values" => {
                let mut v = Vec::new();
                let one = !self.is_ch('[');
                self.eat_ch('[');
                loop {
                    if !one && self.eat_ch(']') {
                        break;
                    }
                    let neg = self.eat_ch('-');
                    match self.next() {
                        Some(T::Int(x)) => v.push(Some(if neg { -(x as i64) } else { x as i64 })),
                        Some(T::Id(s)) if s == "_" => v.push(None),
                        t => return self.err(format!("bad value {t:?}")),
                    }
                    if one {
                        break;
                    }
                }
                m::Attach::Values(v)
            }
            k => return self.err(format!("unknown attach {k}")),
        };
        self.want_ch(';')?;
        let l = self.lists.len() as u16;
        self.lists.push(list);
        for f in fields {
            let expr = match self.syms.get(&f) {
                Some(Sym::Field { expr, .. })
                | Some(Sym::VarList { expr, .. })
                | Some(Sym::Names { expr, .. })
                | Some(Sym::Values { expr, .. }) => *expr,
                _ => return self.err(format!("{f} is not a field")),
            };
            let s = match kind.as_str() {
                "variables" => Sym::VarList { list: l, expr },
                "names" => Sym::Names { list: l, expr },
                _ => Sym::Values { list: l, expr },
            };
            self.syms.insert(f, s);
        }
        Ok(())
    }

    fn with_start(&mut self) -> Result<(), String> {
        // with [table] : [pattern] [ [actions] ] {
        let table = match self.peek().cloned() {
            Some(T::Id(n)) => {
                self.pos += 1;
                Some(match self.syms.get(&n) {
                    Some(Sym::Table(t)) => *t,
                    None => self.table(&n),
                    Some(_) => return self.err(format!("{n} is not a table")),
                })
            }
            _ => None,
        };
        self.want_ch(':')?;
        let start = self.pos;
        let mut depth = 0;
        while let Some(t) = self.peek() {
            match t {
                T::Ch('(') => depth += 1,
                T::Ch(')') => depth -= 1,
                T::Ch('[') | T::Ch('{') if depth == 0 => break,
                _ => {}
            }
            self.pos += 1;
        }
        let pattern = (self.pos > start).then_some((start, self.pos));
        let mut actions = None;
        if self.eat_ch('[') {
            let s = self.pos;
            while !self.is_ch(']') {
                if self.next().is_none() {
                    return self.err("unterminated with actions");
                }
            }
            actions = Some((s, self.pos));
            self.pos += 1;
        }
        self.want_ch('{')?;
        self.withs.push(With {
            table,
            pattern,
            actions,
        });
        Ok(())
    }

    // ---- constructors ----

    fn constructor(&mut self, table: u16) -> Result<(), String> {
        let (file, line) = self.src();
        let mut c = CtorB {
            table,
            ops: Vec::new(),
            print: Vec::new(),
            first_ws: -1,
            eq: None,
            context: Vec::new(),
            tpl: None,
            named: Vec::new(),
            file,
            line,
            pat: None,
            min_len: 0,
        };
        let root = table == 0;
        // Display section.
        let mut first = true;
        loop {
            let Some(t) = self.next() else {
                return self.err("unexpected end in display section");
            };
            match t {
                T::Id(s) if s == "is" => break,
                T::Sp => {
                    if !first {
                        add_syntax(&mut c, " ");
                    }
                }
                T::Caret => {
                    if first && !root {
                        return self.err("unexpected '^' at start of display");
                    }
                    first = false;
                }
                T::Str(s) => {
                    add_syntax(&mut c, &s);
                    first = false;
                }
                T::Ch(ch) => {
                    add_syntax(&mut c, &ch.to_string());
                    first = false;
                }
                T::Id(s) => {
                    if first && root {
                        add_syntax(&mut c, &s);
                    } else {
                        if c.ops.iter().any(|o| o.name == s) {
                            return self.err(format!("duplicate operand {s}"));
                        }
                        c.print.push(m::Piece::Op(c.ops.len() as u8));
                        c.ops.push(OpB {
                            name: s,
                            def: None,
                            irrel: false,
                            code: false,
                            base: -1,
                            rel: 0,
                            min_len: 0,
                            varlen: false,
                        });
                    }
                    first = false;
                }
                t => return self.err(format!("unexpected {t:?} in display")),
            }
        }
        // Pattern.
        let eq = if self.is_ch('{') || self.is_ch('[') || self.is_id("unimpl") {
            None
        } else {
            Some(self.equation(&mut c)?)
        };
        let mut eq = eq.ok_or_else(|| format!("{}: missing pattern", self.at()))?;
        let mut context = Vec::new();
        if self.eat_ch('[') {
            self.actions(&mut c, &mut context)?;
        }
        // Semantics, finished as Ghidra's `buildConstructor` does: the main
        // section, then the named ones in the order of their ids.
        if self.is_id("unimpl") {
            self.pos += 1;
        } else {
            self.want_ch('{')?;
            let (mut main, mut named) = self.semantics(&mut c)?;
            self.finalize_section(&c, &mut main, true)?;
            named.sort_by_key(|n| n.0);
            for (_, t) in named.iter_mut() {
                self.finalize_section(&c, t, false)?;
            }
            c.tpl = Some(main);
            c.named = named;
        }
        // Surrounding with blocks: their patterns go in front, outermost
        // innermost-last, as Ghidra prepends them.
        let withs: Vec<_> = self.withs.iter().map(|w| (w.pattern, w.actions)).collect();
        for (pattern, _) in &withs {
            if let Some((s, e)) = *pattern {
                let save = self.pos;
                self.pos = s;
                let weq = self.equation(&mut c)?;
                if self.pos != e {
                    return self.err("bad with pattern");
                }
                self.pos = save;
                eq = Eq::new(EqKind::And(Box::new(weq), Box::new(eq)));
            }
        }
        let mut all = Vec::new();
        for (_, actions) in &withs {
            if let Some((s, e)) = *actions {
                let save = self.pos;
                self.pos = s;
                let mut v = Vec::new();
                self.action_list(&mut c, &mut v, e)?;
                self.pos = save;
                all.extend(v);
            }
        }
        all.extend(context);
        c.context = all;
        // removeTrailingSpace
        if matches!(c.print.last(), Some(m::Piece::Lit(s)) if s == " ") {
            c.print.pop();
        }
        c.eq = Some(eq);
        let id = self.ctors.len() as u32;
        self.tables[table as usize].ctors.push(id);
        self.ctors.push(c);
        Ok(())
    }

    // ---- pattern equations ----

    pub fn equation(&mut self, c: &mut CtorB) -> Result<Eq, String> {
        let mut l = self.eq_cat(c)?;
        while self.eat_ch('|') {
            let r = self.eq_cat(c)?;
            l = Eq::new(EqKind::Or(Box::new(l), Box::new(r)));
        }
        Ok(l)
    }

    fn eq_cat(&mut self, c: &mut CtorB) -> Result<Eq, String> {
        let mut l = self.eq_and(c)?;
        while self.eat_ch(';') {
            let r = self.eq_and(c)?;
            l = Eq::new(EqKind::Cat(Box::new(l), Box::new(r)));
        }
        Ok(l)
    }

    fn eq_and(&mut self, c: &mut CtorB) -> Result<Eq, String> {
        let mut l = self.eq_ell(c)?;
        while self.eat_ch('&') {
            let r = self.eq_ell(c)?;
            l = Eq::new(EqKind::And(Box::new(l), Box::new(r)));
        }
        Ok(l)
    }

    fn eq_ell(&mut self, c: &mut CtorB) -> Result<Eq, String> {
        let left = self.eat_op("...");
        let mut e = if self.eat_ch('(') {
            let e = self.equation(c)?;
            self.want_ch(')')?;
            e
        } else {
            self.constraint(c)?
        };
        if self.eat_op("...") {
            e = Eq::new(EqKind::Right(Box::new(e)));
        }
        if left {
            e = Eq::new(EqKind::Left(Box::new(e)));
        }
        Ok(e)
    }

    pub fn local(&self, c: &CtorB, name: &str) -> Option<Local> {
        c.ops
            .iter()
            .position(|o| o.name == name)
            .map(Local::Operand)
    }

    fn constraint(&mut self, c: &mut CtorB) -> Result<Eq, String> {
        let name = self.want_id()?;
        let cmp = match self.peek() {
            Some(T::Ch('=')) => Some(Cmp::Eq),
            Some(T::Op("!=")) => Some(Cmp::Ne),
            Some(T::Ch('<')) => Some(Cmp::Lt),
            Some(T::Op("<=")) => Some(Cmp::Le),
            Some(T::Ch('>')) => Some(Cmp::Gt),
            Some(T::Op(">=")) => Some(Cmp::Ge),
            _ => None,
        };
        let local = self.local(c, &name);
        if let Some(cmp) = cmp {
            self.pos += 1;
            let rhs = self.pexpr(c, false)?;
            // The field being constrained.
            let lhs = match local {
                Some(Local::Operand(i)) => {
                    if c.ops[i].def.is_none() {
                        self.self_define(c, i)?;
                    }
                    match &c.ops[i].def {
                        Some(m::OpDef::Expr(e))
                            if matches!(
                                self.exprs[*e as usize],
                                m::Expr::Token { .. } | m::Expr::Context { .. }
                            ) =>
                        {
                            *e
                        }
                        Some(
                            m::OpDef::VarList(_, e)
                            | m::OpDef::Names(_, e)
                            | m::OpDef::Values(_, e),
                        ) => *e,
                        _ => return self.err(format!("can't constrain operand {name}")),
                    }
                }
                None => match self.syms.get(&name) {
                    Some(
                        Sym::Field { expr, .. }
                        | Sym::VarList { expr, .. }
                        | Sym::Names { expr, .. }
                        | Sym::Values { expr, .. },
                    ) => *expr,
                    _ => return self.err(format!("{name} can't be constrained")),
                },
            };
            return Ok(Eq::new(EqKind::Cmp(cmp, lhs, rhs)));
        }
        if let Some(Local::Operand(i)) = local {
            if c.ops[i].def.is_none() {
                self.self_define(c, i)?;
            }
            return Ok(Eq::new(EqKind::Operand(i)));
        }
        let def = match self.syms.get(&name).cloned() {
            Some(Sym::Epsilon) => {
                let e = self.expr(m::Expr::Const(0));
                return Ok(Eq::new(EqKind::Unconstrained(e)));
            }
            Some(
                s @ (Sym::Field { .. }
                | Sym::VarList { .. }
                | Sym::Names { .. }
                | Sym::Values { .. }
                | Sym::Table(_)),
            ) => self.triple(&s).unwrap(),
            _ => return self.err(format!("{name} can't be used in a pattern")),
        };
        // An invisible operand.
        let i = c.ops.len();
        c.ops.push(OpB {
            name,
            def: Some(def),
            irrel: false,
            code: false,
            base: -1,
            rel: 0,
            min_len: 0,
            varlen: false,
        });
        Ok(Eq::new(EqKind::Operand(i)))
    }

    /// An operand definition for a global symbol.
    fn triple(&self, s: &Sym) -> Option<m::OpDef> {
        Some(match *s {
            Sym::Field { expr, .. } => m::OpDef::Expr(expr),
            Sym::VarList { list, expr } => m::OpDef::VarList(list, expr),
            Sym::Names { list, expr } => m::OpDef::Names(list, expr),
            Sym::Values { list, expr } => m::OpDef::Values(list, expr),
            Sym::Table(t) => m::OpDef::Sub(t),
            Sym::Var(v) => m::OpDef::Var(v),
            Sym::Epsilon => m::OpDef::Epsilon,
            Sym::Start => m::OpDef::Start,
            Sym::End => m::OpDef::End,
            Sym::Next2 => m::OpDef::Next2,
            _ => return None,
        })
    }

    /// Define a display operand as the global symbol of the same name.
    fn self_define(&mut self, c: &mut CtorB, i: usize) -> Result<(), String> {
        let name = c.ops[i].name.clone();
        let Some(def) = self.syms.get(&name).and_then(|s| self.triple(s)) else {
            return self.err(format!("no global symbol for operand {name}"));
        };
        c.ops[i].def = Some(def);
        Ok(())
    }

    /// A pattern expression. In `actions` `&`, `|` and `^` are operators.
    pub fn pexpr(&mut self, c: &mut CtorB, actions: bool) -> Result<u32, String> {
        self.pbin(c, actions, 0)
    }

    fn pbin(&mut self, c: &mut CtorB, actions: bool, level: u8) -> Result<u32, String> {
        const LEVELS: &[&[(&str, m::PatOp)]] = &[
            &[("$or", m::PatOp::Or)],
            &[("$xor", m::PatOp::Xor)],
            &[("$and", m::PatOp::And)],
            &[("<<", m::PatOp::Shl), (">>", m::PatOp::Shr)],
            &[("+", m::PatOp::Add), ("-", m::PatOp::Sub)],
            &[("*", m::PatOp::Mul), ("/", m::PatOp::Div)],
        ];
        if level as usize == LEVELS.len() {
            return self.patom(c, actions);
        }
        let mut l = self.pbin(c, actions, level + 1)?;
        'outer: loop {
            for (s, op) in LEVELS[level as usize] {
                let hit = match self.peek() {
                    Some(T::Op(o)) => o == s,
                    Some(T::Ch(ch)) => s.len() == 1 && s.starts_with(*ch),
                    _ => false,
                };
                if hit {
                    self.pos += 1;
                    let r = self.pbin(c, actions, level + 1)?;
                    l = self.expr(m::Expr::Bin(*op, l, r));
                    continue 'outer;
                }
            }
            return Ok(l);
        }
    }

    fn patom(&mut self, c: &mut CtorB, actions: bool) -> Result<u32, String> {
        match self.next() {
            Some(T::Int(v)) => Ok(self.expr(m::Expr::Const(v as i64))),
            Some(T::Ch('(')) => {
                let e = self.pexpr(c, actions)?;
                self.want_ch(')')?;
                Ok(e)
            }
            Some(T::Ch('-')) => {
                let e = self.patom(c, actions)?;
                Ok(self.expr(m::Expr::Neg(e)))
            }
            Some(T::Ch('~')) => {
                let e = self.patom(c, actions)?;
                Ok(self.expr(m::Expr::Not(e)))
            }
            Some(T::Id(name)) => {
                if let Some(Local::Operand(i)) = self.local(c, &name) {
                    return Ok(self.expr(m::Expr::Operand(i as u8)));
                }
                match self.syms.get(&name).cloned() {
                    Some(
                        Sym::Field { expr, .. }
                        | Sym::VarList { expr, .. }
                        | Sym::Names { expr, .. }
                        | Sym::Values { expr, .. },
                    ) => Ok(expr),
                    Some(Sym::Start) => Ok(self.expr(m::Expr::Start)),
                    Some(Sym::End) => Ok(self.expr(m::Expr::Next)),
                    Some(Sym::Next2) => Ok(self.expr(m::Expr::Next2)),
                    // Registers and other pattern-less symbols are 0 here.
                    Some(Sym::Epsilon | Sym::Var(_)) => Ok(self.expr(m::Expr::Const(0))),
                    _ => {
                        self.pos -= 1;
                        self.err(format!("{name} has no value here"))
                    }
                }
            }
            t => {
                self.pos -= 1;
                self.err(format!("unexpected {t:?} in expression"))
            }
        }
    }

    /// The body of `[ ... ]` after a pattern.
    fn actions(&mut self, c: &mut CtorB, out: &mut Vec<m::CtxChange>) -> Result<(), String> {
        let mut depth = 0;
        let mut end = self.pos;
        while let Some(t) = self.toks.get(end).map(|t| &t.t) {
            match t {
                T::Ch('[') => depth += 1,
                T::Ch(']') if depth == 0 => break,
                T::Ch(']') => depth -= 1,
                _ => {}
            }
            end += 1;
        }
        self.action_list(c, out, end)?;
        self.want_ch(']')
    }

    fn action_list(
        &mut self,
        c: &mut CtorB,
        out: &mut Vec<m::CtxChange>,
        end: usize,
    ) -> Result<(), String> {
        while self.pos < end {
            let name = self.want_id()?;
            if name == "globalset" {
                self.want_ch('(')?;
                let at = self.want_id()?;
                let at = match self.local(c, &at) {
                    Some(Local::Operand(i)) => m::CommitAt::Operand(i as u8),
                    None => match self.syms.get(&at) {
                        Some(Sym::Start) => m::CommitAt::Start,
                        Some(Sym::End) => m::CommitAt::Next,
                        Some(Sym::Next2) => m::CommitAt::Next2,
                        _ => return self.err(format!("globalset of {at}")),
                    },
                };
                self.want_ch(',')?;
                let var = self.want_id()?;
                let Some(Sym::Field { ctx: Some(cv), .. }) = self.syms.get(&var).cloned() else {
                    return self.err(format!("{var} is not a context variable"));
                };
                self.want_ch(')')?;
                self.want_ch(';')?;
                let v = &self.context[cv as usize];
                out.push(m::CtxChange::Commit {
                    at,
                    start: v.start,
                    end: v.end,
                    flow: v.flow,
                });
                continue;
            }
            self.want_ch('=')?;
            let e = self.pexpr(c, true)?;
            self.want_ch(';')?;
            if let Some(Local::Operand(i)) = self.local(c, &name) {
                c.ops[i].def = Some(m::OpDef::Expr(e));
                c.ops[i].irrel = true;
                continue;
            }
            match self.syms.get(&name).cloned() {
                Some(Sym::Field { ctx: Some(cv), .. }) => {
                    let v = &self.context[cv as usize];
                    out.push(m::CtxChange::Set {
                        start: v.start,
                        end: v.end,
                        expr: e,
                    });
                }
                _ => return self.err(format!("can't assign {name} in actions")),
            }
        }
        Ok(())
    }

    fn macro_def(&mut self) -> Result<(), String> {
        let name = self.want_id()?;
        self.want_ch('(')?;
        let mut params = Vec::new();
        if !self.eat_ch(')') {
            loop {
                params.push(self.want_id()?);
                if self.eat_ch(')') {
                    break;
                }
                self.want_ch(',')?;
            }
        }
        self.want_ch('{')?;
        let id = self.macros.len() as u16;
        // Visible to its own body, as in Ghidra.
        self.syms.insert(name.clone(), Sym::Macro(id));
        self.macros.push(super::sem::MacroDef {
            name: name.clone(),
            nparams: params.len(),
            tpl: m::Tpl::default(),
        });
        self.macro_code.push(vec![false; params.len()]);
        let (tpl, code) = self.macro_body(&params)?;
        self.macros[id as usize].tpl = tpl;
        self.macro_code[id as usize] = code;
        Ok(())
    }
}

/// Ghidra's `Constructor::addSyntax`.
fn add_syntax(c: &mut CtorB, s: &str) {
    if s.is_empty() {
        return;
    }
    let syn = if s.chars().all(|ch| ch == ' ') {
        " "
    } else {
        s
    };
    if c.first_ws == -1 && syn == " " {
        c.first_ws = c.print.len() as i16;
    }
    match c.print.last_mut() {
        None => c.print.push(m::Piece::Lit(syn.into())),
        Some(m::Piece::Lit(last)) if last == " " && syn == " " => {}
        Some(m::Piece::Lit(last)) if last != " " && syn != " " => last.push_str(syn),
        _ => c.print.push(m::Piece::Lit(syn.into())),
    }
}

#[allow(unused_imports)]
pub(crate) use Local as LocalKind;
#[allow(dead_code)]
fn _unused(_: With) {}
