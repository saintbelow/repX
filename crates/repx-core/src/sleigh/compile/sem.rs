//! Semantic sections and macros: the p-code half of Ghidra's `slghparse.y`,
//! building p-code templates as `pcodecompile.cc` and `slgh_compile.cc` do.
//!
//! Ported from Ghidra 12.0.3's pcodecompile.cc, the semantic rules of
//! slghparse.y and the section and macro handling of slgh_compile.cc
//! (Apache-2.0); see third_party/ghidra/NOTICE.
//!
//! Every temporary takes the next 256-byte slot of the unique space in the
//! order Ghidra's parser reduces the expressions that need it (left operand,
//! right operand, then the operation), so templates name the same
//! temporaries Ghidra's do.

use super::lex::T;
use super::m::{self, opc, ConstTpl as C, HandleTpl, OpTpl, Sel, Tpl, VnTpl};
use super::{Compiler, CtorB, Sym, CONST_SPACE, UNIQUE_SPACE};

/// Ghidra's `SleighBase::MAX_UNIQUE_SIZE`: the room each temporary gets.
pub(crate) const MAX_UNIQUE_SIZE: u64 = 256;

/// A macro, compiled: its template, with parameters as handles.
#[derive(Clone, Debug)]
pub(crate) struct MacroDef {
    pub name: String,
    pub nparams: usize,
    pub tpl: Tpl,
}

/// Ghidra's `ExprTree`: the ops computing an expression and its result.
struct Expr {
    ops: Vec<OpTpl>,
    out: VnTpl,
    /// The result is a temporary made for it (Ghidra's `unnamed_flag`).
    unnamed: bool,
}

impl Expr {
    fn vn(v: VnTpl) -> Expr {
        Expr {
            ops: Vec::new(),
            out: v,
            unnamed: false,
        }
    }
}

#[derive(Clone, Copy)]
enum Local {
    /// A local temporary (a `VarnodeSymbol` in the unique space).
    Temp(VnTpl),
    Label(u32),
}

/// Names visible inside one constructor or macro.
struct Scope {
    names: Vec<String>,
    /// Each operand's (or parameter's) varnode, from `getVarnode`.
    opvn: Vec<VnTpl>,
    /// Scopes of local symbols, innermost last.
    frames: Vec<Vec<(String, Local)>>,
    /// Ghidra's `local_labelcount`.
    labels: u32,
    placed: Vec<bool>,
    /// Which operands (or parameters) are branch destinations.
    code: Vec<bool>,
}

#[derive(Clone, Copy)]
enum Name {
    Temp(VnTpl),
    Label(u32),
    Op(u16),
    Var(u32),
    Bits(u32),
    /// `inst_start`, `inst_next`, `inst_next2`: their offset.
    Jump(C),
    Epsilon,
    UserOp(u16),
    Macro(u16),
    Space(u16),
    Section(u16),
    Table,
    Other,
    Unknown,
}

const KEYWORDS: &[&str] = &[
    "zext",
    "carry",
    "borrow",
    "sext",
    "scarry",
    "sborrow",
    "nan",
    "abs",
    "sqrt",
    "ceil",
    "floor",
    "round",
    "int2float",
    "float2float",
    "trunc",
    "cpool",
    "newobject",
    "popcount",
    "lzcount",
    "if",
    "goto",
    "call",
    "return",
    "delayslot",
    "crossbuild",
    "export",
    "build",
    "local",
];

pub(crate) fn konst(v: u64, size: u64) -> VnTpl {
    VnTpl {
        space: C::SpaceId(CONST_SPACE),
        offset: C::Real(v),
        size: C::Real(size),
    }
}

fn handle_vn(i: u16, zerosize: bool) -> VnTpl {
    VnTpl {
        space: C::Handle(i, Sel::Space, 0),
        offset: C::Handle(i, Sel::Offset, 0),
        size: if zerosize {
            C::Real(0)
        } else {
            C::Handle(i, Sel::Size, 0)
        },
    }
}

pub(crate) fn is_local_temp(v: &VnTpl) -> bool {
    v.space == C::SpaceId(UNIQUE_SPACE)
}

pub(crate) fn is_const_space(c: &C) -> bool {
    *c == C::SpaceId(CONST_SPACE)
}

pub(crate) fn is_unique_space(c: &C) -> bool {
    *c == C::SpaceId(UNIQUE_SPACE)
}

fn op(code: u8, out: Option<VnTpl>, ins: Vec<VnTpl>) -> OpTpl {
    OpTpl { code, out, ins }
}

/// Ghidra's `PcodeCompile::force_size`: give a zero-size varnode a size,
/// and every use of the same local temporary in `ops` with it.
pub(crate) fn force_size(vt: &mut VnTpl, size: C, ops: &mut [OpTpl]) -> Result<(), String> {
    if vt.size != C::Real(0) {
        return Ok(());
    }
    vt.size = size;
    if !is_local_temp(vt) {
        return Ok(());
    }
    let fix = |vn: &mut VnTpl| -> Result<(), String> {
        if is_local_temp(vn) && vn.offset.same(&vt.offset) {
            if let (C::Real(s), C::Real(v)) = (size, vn.size) {
                if v != 0 && v != s {
                    return Err("Localtemp size mismatch".into());
                }
            }
            vn.size = size;
        }
        Ok(())
    };
    for o in ops.iter_mut() {
        if let Some(vn) = o.out.as_mut() {
            fix(vn)?;
        }
        for vn in o.ins.iter_mut() {
            fix(vn)?;
        }
    }
    Ok(())
}

/// A varnode of an op: its output (`slot < 0`) or an input.
fn slot(ops: &[OpTpl], k: usize, j: isize) -> VnTpl {
    if j < 0 {
        ops[k].out.unwrap()
    } else {
        ops[k].ins[j as usize]
    }
}

fn set_slot(ops: &mut [OpTpl], k: usize, j: isize, v: VnTpl) {
    if j < 0 {
        ops[k].out = Some(v);
    } else {
        ops[k].ins[j as usize] = v;
    }
}

fn force_slot(ops: &mut [OpTpl], k: usize, j: isize, size: C) -> Result<(), String> {
    let mut v = slot(ops, k, j);
    force_size(&mut v, size, ops)?;
    set_slot(ops, k, j, v);
    Ok(())
}

/// Ghidra's `PcodeCompile::matchSize`.
fn match_size(ops: &mut [OpTpl], k: usize, j: isize, inputonly: bool) -> Result<(), String> {
    let o = &ops[k];
    let mut found = None;
    if !inputonly {
        if let Some(out) = &o.out {
            if !out.is_zero_size() {
                found = Some(out.size);
            }
        }
    }
    for i in &o.ins {
        if found.is_some() {
            break;
        }
        if i.is_zero_size() {
            continue;
        }
        found = Some(i.size);
    }
    if let Some(size) = found {
        force_slot(ops, k, j, size)?;
    }
    Ok(())
}

fn op_zero(o: &OpTpl) -> bool {
    o.out.is_some_and(|v| v.is_zero_size()) || o.ins.iter().any(|v| v.is_zero_size())
}

/// Ghidra's `PcodeCompile::fillinZero`.
fn fillin_zero(ops: &mut [OpTpl], k: usize) -> Result<(), String> {
    use opc::*;
    let code = ops[k].code;
    match code {
        COPY | INT_ADD | INT_SUB | INT_2COMP | INT_NEGATE | INT_XOR | INT_AND | INT_OR
        | INT_MULT | INT_DIV | INT_SDIV | INT_REM | INT_SREM | FLOAT_ADD | FLOAT_DIV
        | FLOAT_MULT | FLOAT_SUB | FLOAT_NEG | FLOAT_ABS | FLOAT_SQRT | FLOAT_CEIL
        | FLOAT_FLOOR | FLOAT_ROUND => {
            if ops[k].out.is_some_and(|v| v.is_zero_size()) {
                match_size(ops, k, -1, false)?;
            }
            for i in 0..ops[k].ins.len() {
                if ops[k].ins[i].is_zero_size() {
                    match_size(ops, k, i as isize, false)?;
                }
            }
        }
        INT_EQUAL | INT_NOTEQUAL | INT_SLESS | INT_SLESSEQUAL | INT_LESS | INT_LESSEQUAL
        | INT_CARRY | INT_SCARRY | INT_SBORROW | FLOAT_EQUAL | FLOAT_NOTEQUAL | FLOAT_LESS
        | FLOAT_LESSEQUAL | FLOAT_NAN | BOOL_NEGATE | BOOL_XOR | BOOL_AND | BOOL_OR => {
            if ops[k].out.is_some_and(|v| v.is_zero_size()) {
                force_slot(ops, k, -1, C::Real(1))?;
            }
            for i in 0..ops[k].ins.len() {
                if ops[k].ins[i].is_zero_size() {
                    match_size(ops, k, i as isize, true)?;
                }
            }
        }
        INT_LEFT | INT_RIGHT | INT_SRIGHT | SUBPIECE => {
            if code != SUBPIECE && ops[k].out.is_some() && !ops[k].ins.is_empty() {
                let out = ops[k].out.unwrap();
                let in0 = ops[k].ins[0];
                if out.is_zero_size() {
                    if !in0.is_zero_size() {
                        force_slot(ops, k, -1, in0.size)?;
                    }
                } else if in0.is_zero_size() {
                    force_slot(ops, k, 0, out.size)?;
                }
            }
            if ops[k].ins.len() > 1 && ops[k].ins[1].is_zero_size() {
                force_slot(ops, k, 1, C::Real(4))?;
            }
        }
        CPOOLREF => {
            if ops[k].out.is_some() && !ops[k].ins.is_empty() {
                let out = ops[k].out.unwrap();
                let in0 = ops[k].ins[0];
                if out.is_zero_size() && !in0.is_zero_size() {
                    force_slot(ops, k, -1, in0.size)?;
                }
                let out = ops[k].out.unwrap();
                if ops[k].ins[0].is_zero_size() && !out.is_zero_size() {
                    force_slot(ops, k, 0, out.size)?;
                }
            }
            for i in 1..ops[k].ins.len() {
                if ops[k].ins[i].is_zero_size() {
                    force_slot(ops, k, i as isize, C::Real(8))?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Ghidra's `PcodeCompile::propagateSize`: true when every size is known.
pub(crate) fn propagate_size(t: &mut Tpl) -> Result<bool, String> {
    let mut zero = Vec::new();
    for k in 0..t.ops.len() {
        if op_zero(&t.ops[k]) {
            fillin_zero(&mut t.ops, k)?;
            if op_zero(&t.ops[k]) {
                zero.push(k);
            }
        }
    }
    let mut last = zero.len() + 1;
    while zero.len() < last {
        last = zero.len();
        let mut next = Vec::new();
        for &k in &zero {
            fillin_zero(&mut t.ops, k)?;
            if op_zero(&t.ops[k]) {
                next.push(k);
            }
        }
        zero = next;
    }
    Ok(last == 0)
}

/// `ConstructTpl::addOp`: count labels and note the delay slot.
fn add_op(t: &mut Tpl, o: OpTpl) -> Result<(), String> {
    if o.code == opc::DELAY_SLOT {
        if t.delay != 0 {
            return Err("Multiple delayslot declarations".into());
        }
        t.delay = o.ins[0].offset.real() as u32;
    } else if o.code == opc::LABELBUILD {
        t.labels += 1;
    }
    t.ops.push(o);
    Ok(())
}

/// `ConstTpl::transfer`: a macro parameter's handle replaced by the
/// argument passed for it.
fn transfer_const(c: &mut C, params: &[HandleTpl]) -> Result<(), String> {
    let C::Handle(i, sel, plus) = *c else {
        return Ok(());
    };
    let h = params
        .get(i as usize)
        .ok_or("macro parameter out of range")?;
    match sel {
        Sel::Space => *c = h.space,
        Sel::Offset => *c = h.ptroffset,
        Sel::Size => *c = h.size,
        Sel::OffsetPlus => {
            *c = h.ptroffset;
            match *c {
                C::Real(v) => *c = C::Real(v.wrapping_add(plus & 0xffff)),
                C::Handle(j, Sel::Offset, _) => *c = C::Handle(j, Sel::OffsetPlus, plus),
                _ => return Err("Cannot truncate macro input in this way".into()),
            }
        }
    }
    Ok(())
}

/// `VarnodeTpl::transfer`: the truncation amount when a truncated
/// parameter turned out to be a temporary or of no fixed size, else -1.
fn transfer_vn(v: &mut VnTpl, params: &[HandleTpl]) -> Result<i64, String> {
    let plus = match v.offset {
        C::Handle(i, Sel::OffsetPlus, p) => Some((i, p)),
        _ => None,
    };
    transfer_const(&mut v.space, params)?;
    transfer_const(&mut v.offset, params)?;
    transfer_const(&mut v.size, params)?;
    if let Some((i, p)) = plus {
        if is_local_temp(v) {
            return Ok(p as i64);
        }
        if params.get(i as usize).is_some_and(|h| h.size.is_zero()) {
            return Ok(p as i64);
        }
    }
    Ok(-1)
}

impl Compiler {
    /// `getUniqueAddr`: the next temporary's offset.
    pub(crate) fn unique_addr(&mut self) -> u64 {
        let b = self.unique_base;
        self.unique_base += MAX_UNIQUE_SIZE;
        b
    }

    /// `buildTemporary`: a new temporary, size unknown yet.
    fn temporary(&mut self) -> VnTpl {
        VnTpl {
            space: C::SpaceId(UNIQUE_SPACE),
            offset: C::Real(self.unique_addr()),
            size: C::Real(0),
        }
    }

    /// The varnode a constructor operand stands for (`getVarnode`).
    fn operand_vn(&self, i: usize, def: &Option<m::OpDef>) -> VnTpl {
        let h = i as u16;
        match def {
            Some(m::OpDef::Expr(_)) => handle_vn(h, true),
            Some(m::OpDef::Var(v)) => self.var_vn(*v),
            Some(m::OpDef::Epsilon) => konst(0, 0),
            Some(m::OpDef::Start) => self.jump_vn(C::Start),
            Some(m::OpDef::End) => self.jump_vn(C::Next),
            Some(m::OpDef::Next2) => self.jump_vn(C::Next2),
            Some(m::OpDef::Names(..)) | Some(m::OpDef::Values(..)) => handle_vn(h, true),
            Some(m::OpDef::Sub(_)) | Some(m::OpDef::VarList(..)) | None => handle_vn(h, false),
        }
    }

    fn var_vn(&self, v: u32) -> VnTpl {
        let var = &self.vars[v as usize];
        VnTpl {
            space: C::SpaceId(var.space),
            offset: C::Real(var.offset),
            size: C::Real(var.size as u64),
        }
    }

    fn jump_vn(&self, c: C) -> VnTpl {
        VnTpl {
            space: C::SpaceId(CONST_SPACE),
            offset: c,
            size: C::Real(0),
        }
    }

    /// A constructor's semantic section(s): `{ ... }`, after the `{`.
    pub fn semantics(&mut self, c: &mut CtorB) -> Result<(Tpl, Vec<(u16, Tpl)>), String> {
        let opvn = (0..c.ops.len())
            .map(|i| self.operand_vn(i, &c.ops[i].def))
            .collect();
        let mut s = Scope {
            names: c.ops.iter().map(|o| o.name.clone()).collect(),
            opvn,
            frames: vec![Vec::new()],
            labels: 0,
            placed: Vec::new(),
            code: vec![false; c.ops.len()],
        };
        let main = self.rtl(&mut s, true)?;
        let mut named = Vec::new();
        while self.eat_op("<<") {
            let name = self.want_id()?;
            if !self.eat_op(">>") {
                return self.err("expected '>>' after section name");
            }
            let id = self.section_id(&name);
            // A new scope under the constructor's for each section.
            s.frames.truncate(1);
            s.frames.push(Vec::new());
            let t = self.rtl(&mut s, false)?;
            named.push((id, t));
        }
        self.want_ch('}')?;
        for (o, code) in c.ops.iter_mut().zip(&s.code) {
            o.code |= *code;
        }
        Ok((main, named))
    }

    /// `finalizeSections` for one section: expand macros, fill in builds,
    /// propagate sizes, size the export.
    pub fn finalize_section(&mut self, c: &CtorB, t: &mut Tpl, main: bool) -> Result<(), String> {
        self.expand_macros(t)?;
        let mut check: Vec<u8> = c
            .ops
            .iter()
            .map(|o| match o.def {
                Some(m::OpDef::Sub(_)) => 0,
                _ => 2,
            })
            .collect();
        // `ConstructTpl::fillinBuild`
        for o in &t.ops {
            if o.code == opc::BUILD {
                let i = o.ins[0].offset.real() as usize;
                match check.get(i) {
                    Some(0) => check[i] = 1,
                    Some(1) => return self.err("Duplicate BUILD statements"),
                    _ => return self.err("Unnecessary BUILD statements"),
                }
            }
        }
        for (i, &k) in check.iter().enumerate() {
            if k == 0 {
                t.ops
                    .insert(0, op(opc::BUILD, None, vec![konst(i as u64, 4)]));
            }
        }
        if !propagate_size(t).map_err(|e| format!("{}: {e}", self.at()))? {
            return self.err("Could not resolve at least 1 variable size");
        }
        if main {
            if let Some(mut r) = t.result {
                // `forceExportSize`
                if is_unique_space(&r.ptrspace) && r.ptrsize.is_zero() {
                    let Some(v) = find_size(&r.ptroffset, t) else {
                        return self.err("Size of export is unknown");
                    };
                    r.ptrsize = v.size;
                } else if is_unique_space(&r.space) && r.size.is_zero() {
                    let Some(v) = find_size(&r.ptroffset, t) else {
                        return self.err("Size of export is unknown");
                    };
                    r.size = v.size;
                }
                t.result = Some(r);
            }
        }
        if t.delay > self.max_delay {
            self.max_delay = t.delay;
        }
        Ok(())
    }

    /// `expandMacros`: replace each macro call with the macro's ops.
    fn expand_macros(&mut self, t: &mut Tpl) -> Result<(), String> {
        let mut out = Vec::new();
        let ops = std::mem::take(&mut t.ops);
        for o in ops {
            if o.code != opc::MACROBUILD {
                out.push(o);
                continue;
            }
            let index = o.ins[0].offset.real() as usize;
            let Some(mac) = self.macros.get(index).cloned() else {
                return self.err("Could not expand macros");
            };
            // `MacroBuilder::setMacroOp`
            let params: Vec<HandleTpl> = o.ins[1..]
                .iter()
                .map(|v| HandleTpl {
                    space: v.space,
                    size: v.size,
                    ptrspace: C::Real(0),
                    ptroffset: v.offset,
                    ptrsize: C::Real(0),
                    temp_space: C::Real(0),
                    temp_offset: C::Real(0),
                })
                .collect();
            let base = t.labels as u64;
            for mo in &mac.tpl.ops {
                if mo.code == opc::LABELBUILD {
                    // `MacroBuilder::setLabel`
                    let mut v = mo.ins[0];
                    v.offset = C::Real(v.offset.real() + base);
                    out.push(op(opc::LABELBUILD, None, vec![v]));
                    continue;
                }
                // `MacroBuilder::dump`
                let mut cl = mo.clone();
                for v in cl.ins.iter_mut() {
                    if let C::Relative(r) = v.offset {
                        v.offset = C::Relative(r + base);
                    }
                }
                self.transfer_op(cl, &params, &mut out)?;
            }
            t.labels += mac.tpl.labels;
        }
        t.ops = out;
        Ok(())
    }

    /// `MacroBuilder::transferOp`
    fn transfer_op(
        &mut self,
        mut o: OpTpl,
        params: &[HandleTpl],
        out: &mut Vec<OpTpl>,
    ) -> Result<(), String> {
        if let Some(v) = o.out.as_mut() {
            if transfer_vn(v, params)? >= 0 {
                return self.err(
                    "Cannot currently assign to bitrange of macro parameter that is a temporary",
                );
            }
        }
        let mut handle = 0usize;
        let mut realsize = None;
        for i in 0..o.ins.len() {
            let v = o.ins[i];
            if let C::Handle(h, _, _) = v.offset {
                handle = h as usize;
                realsize = match v.size {
                    C::Real(s) => Some(s),
                    _ => None,
                };
            }
            let mut nv = v;
            let plus = transfer_vn(&mut nv, params)?;
            o.ins[i] = nv;
            if plus >= 0 {
                let Some(realsize) = realsize else {
                    return self.err("Problem with bit range operator in macro");
                };
                let temp = self.unique_addr();
                let newvn = VnTpl {
                    space: C::SpaceId(UNIQUE_SPACE),
                    offset: C::Real(temp),
                    size: C::Real(realsize),
                };
                let h = params[handle];
                let orig = VnTpl {
                    space: h.space,
                    offset: h.ptroffset,
                    size: h.size,
                };
                out.push(op(
                    opc::SUBPIECE,
                    Some(newvn),
                    vec![orig, konst(plus as u64, 4)],
                ));
                o.ins[i] = newvn;
            }
        }
        out.push(o);
        Ok(())
    }

    pub fn macro_body(&mut self, params: &[String]) -> Result<(Tpl, Vec<bool>), String> {
        let mut s = Scope {
            names: params.to_vec(),
            opvn: (0..params.len())
                .map(|i| handle_vn(i as u16, false))
                .collect(),
            frames: vec![Vec::new()],
            labels: 0,
            placed: Vec::new(),
            code: vec![false; params.len()],
        };
        let mut t = self.rtl(&mut s, true)?;
        self.want_ch('}')?;
        // `buildMacro`
        self.expand_macros(&mut t)?;
        propagate_size(&mut t).map_err(|e| format!("{}: {e}", self.at()))?;
        Ok((t, s.code))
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
        for f in s.frames.iter().rev() {
            if let Some((_, l)) = f.iter().rev().find(|(n, _)| n == name) {
                return match *l {
                    Local::Temp(v) => Name::Temp(v),
                    Local::Label(i) => Name::Label(i),
                };
            }
        }
        if let Some(i) = s.names.iter().position(|o| o == name) {
            return Name::Op(i as u16);
        }
        match self.syms.get(name) {
            Some(Sym::Var(v)) => Name::Var(*v),
            Some(Sym::Bitrange(b)) => Name::Bits(*b),
            Some(Sym::Start) => Name::Jump(C::Start),
            Some(Sym::End) => Name::Jump(C::Next),
            Some(Sym::Next2) => Name::Jump(C::Next2),
            Some(Sym::Epsilon) => Name::Epsilon,
            Some(Sym::UserOp(u)) => Name::UserOp(*u),
            Some(Sym::Macro(u)) => Name::Macro(*u),
            Some(Sym::Space(u)) => Name::Space(*u),
            Some(Sym::Section(u)) => Name::Section(*u),
            Some(Sym::Table(_)) => Name::Table,
            Some(_) => Name::Other,
            None => Name::Unknown,
        }
    }

    /// A specific symbol's varnode (`getVarnode`), if `n` is one.
    fn specific(&self, s: &Scope, n: Name) -> Option<VnTpl> {
        Some(match n {
            Name::Temp(v) => v,
            Name::Op(i) => s.opvn[i as usize],
            Name::Var(v) => self.var_vn(v),
            Name::Jump(c) => self.jump_vn(c),
            Name::Epsilon => konst(0, 0),
            _ => return None,
        })
    }

    /// The next token as an identifier that isn't a keyword, without
    /// consuming it.
    fn peek_name(&self) -> Option<String> {
        match self.peek() {
            Some(T::Id(n)) if !KEYWORDS.contains(&n.as_str()) => Some(n.clone()),
            _ => None,
        }
    }

    fn define_label(&self, s: &mut Scope, name: &str) -> u32 {
        let i = s.labels;
        s.labels += 1;
        s.placed.push(false);
        s.frames
            .last_mut()
            .unwrap()
            .push((name.to_string(), Local::Label(i)));
        i
    }

    /// `rtl`: statements, then an optional export. `allow_export` is false
    /// for named sections, which are `rtlmid` in Ghidra's grammar.
    fn rtl(&mut self, s: &mut Scope, allow_export: bool) -> Result<Tpl, String> {
        // `enterSection`
        let mut t = Tpl::default();
        s.labels = 0;
        s.placed.clear();
        loop {
            if self.is_ch('}') || self.is_op("<<") {
                break;
            }
            if self.is_id("export") {
                if !allow_export {
                    return self.err("export not allowed here");
                }
                self.pos += 1;
                self.export(s, &mut t)?;
                break;
            }
            if self.is_id("local") {
                // `LOCAL_KEY STRING [':' INTEGER] ';'` defines without p-code.
                if let (Some(T::Id(_)), Some(next)) = (self.peek_at(1), self.peek_at(2)) {
                    let decl = match next {
                        T::Ch(';') => true,
                        T::Ch(':') => {
                            matches!(self.peek_at(3), Some(T::Int(_)))
                                && self.peek_at(4) == Some(&T::Ch(';'))
                        }
                        _ => false,
                    };
                    if decl {
                        self.pos += 1;
                        let name = self.want_id()?;
                        let size = if self.eat_ch(':') {
                            self.want_int()?
                        } else {
                            0
                        };
                        self.want_ch(';')?;
                        // `newLocalDefinition`
                        let off = self.unique_addr();
                        let v = VnTpl {
                            space: C::SpaceId(UNIQUE_SPACE),
                            offset: C::Real(off),
                            size: C::Real(size),
                        };
                        s.frames.last_mut().unwrap().push((name, Local::Temp(v)));
                        continue;
                    }
                }
            }
            let ops = self.statement(s)?;
            for o in ops {
                add_op(&mut t, o).map_err(|e| format!("{}: {e}", self.at()))?;
            }
        }
        if t.ops.is_empty() && t.result.is_none() {
            // `recordNop`: nothing to do.
        }
        Ok(t)
    }

    fn export(&mut self, s: &mut Scope, t: &mut Tpl) -> Result<(), String> {
        if self.is_ch('*') {
            // `export sizedstar lhsvarnode`: `setResultStarVarnode`
            let (space, size) = self.sized_star()?;
            let name = self.want_id()?;
            let n = self.lookup(s, &name);
            let Some(vn) = self.specific(s, n) else {
                return self.err(format!("Unknown pointer varnode: {name}"));
            };
            let temp = self.unique_addr();
            self.want_ch(';')?;
            t.result = Some(HandleTpl {
                space: C::SpaceId(space),
                size: C::Real(size),
                ptrspace: vn.space,
                ptroffset: vn.offset,
                ptrsize: vn.size,
                temp_space: C::SpaceId(UNIQUE_SPACE),
                temp_offset: C::Real(temp),
            });
            return Ok(());
        }
        // `exportvarnode`: `setResultVarnode`
        let vn = match self.peek().cloned() {
            Some(T::Ch('&')) => {
                self.pos += 1;
                self.address_of(s)?
            }
            Some(T::Int(v)) => {
                self.pos += 1;
                self.want_ch(':')?;
                let size = self.want_int()?;
                konst(v, size)
            }
            Some(T::Id(name)) => {
                self.pos += 1;
                let n = self.lookup(s, &name);
                match self.specific(s, n) {
                    Some(v) => v,
                    None => return self.err(format!("Unknown export varnode: {name}")),
                }
            }
            t => return self.err(format!("bad export {t:?}")),
        };
        self.want_ch(';')?;
        t.result = Some(HandleTpl {
            space: vn.space,
            size: vn.size,
            ptrspace: C::Real(0),
            ptroffset: vn.offset,
            ptrsize: C::Real(0),
            temp_space: C::Real(0),
            temp_offset: C::Real(0),
        });
        Ok(())
    }

    /// `sizedstar`: `*[space]:size`, `*[space]`, `*:size` or `*`.
    fn sized_star(&mut self) -> Result<(u16, u64), String> {
        self.want_ch('*')?;
        let mut space = self.default_space.unwrap_or(CONST_SPACE);
        if self.eat_ch('[') {
            let n = self.want_id()?;
            match self.syms.get(&n) {
                Some(Sym::Space(i)) => space = *i,
                _ => return self.err(format!("{n} is not a space")),
            }
            self.want_ch(']')?;
        }
        let size = if self.eat_ch(':') {
            self.want_int()?
        } else {
            0
        };
        Ok((space, size))
    }

    fn statement(&mut self, s: &mut Scope) -> Result<Vec<OpTpl>, String> {
        let Some(tk) = self.peek().cloned() else {
            return self.err("unexpected end of semantics");
        };
        match tk {
            T::Ch('<') => {
                // A label: `placeLabel`
                self.pos += 1;
                let name = self.want_id()?;
                self.want_ch('>')?;
                let i = match self.lookup(s, &name) {
                    Name::Label(i) => i,
                    _ => self.define_label(s, &name),
                };
                if s.placed.get(i as usize).copied().unwrap_or(false) {
                    return self.err(format!("Label '{name}' is placed more than once"));
                }
                if let Some(p) = s.placed.get_mut(i as usize) {
                    *p = true;
                }
                return Ok(vec![op(opc::LABELBUILD, None, vec![konst(i as u64, 4)])]);
            }
            T::Ch('*') => {
                // `sizedstar expr '=' expr ';'`: `createStore`
                let (space, size) = self.sized_star()?;
                let ptr = self.sx(s, 0)?;
                self.want_ch('=')?;
                let val = self.sx(s, 0)?;
                self.want_ch(';')?;
                let mut res = ptr.ops;
                res.extend(val.ops);
                res.push(op(
                    opc::STORE,
                    None,
                    vec![konst_space(space), ptr.out, val.out],
                ));
                let k = res.len() - 1;
                force_slot(&mut res, k, 2, C::Real(size))
                    .map_err(|e| format!("{}: {e}", self.at()))?;
                return Ok(res);
            }
            T::Id(_) => {}
            t => return self.err(format!("unexpected {t:?} in semantics")),
        }
        let T::Id(kw) = tk else { unreachable!() };
        match kw.as_str() {
            "local" => {
                // `LOCAL_KEY STRING [':' INTEGER] '=' expr ';'`
                self.pos += 1;
                let name = self.want_id()?;
                if !matches!(self.lookup(s, &name), Name::Unknown) {
                    return self.err(format!("Redefinition of symbol: {name}"));
                }
                let size = if self.eat_ch(':') {
                    self.want_int()?
                } else {
                    0
                };
                self.want_ch('=')?;
                let e = self.sx(s, 0)?;
                self.want_ch(';')?;
                return self.new_output(s, e, name, size);
            }
            "build" => {
                self.pos += 1;
                let name = self.want_id()?;
                let Name::Op(i) = self.lookup(s, &name) else {
                    return self.err(format!("build of non-operand {name}"));
                };
                self.want_ch(';')?;
                return Ok(vec![op(opc::BUILD, None, vec![konst(i as u64, 4)])]);
            }
            "crossbuild" => {
                self.pos += 1;
                let v = self.varnode(s)?;
                self.want_ch(',')?;
                let name = self.want_id()?;
                let sec = self.section_id(&name);
                self.want_ch(';')?;
                // `createCrossBuild`
                self.unique_mask = 1;
                return Ok(vec![op(
                    opc::CROSSBUILD,
                    None,
                    vec![v, konst(sec as u64, 4)],
                )]);
            }
            "delayslot" => {
                self.pos += 1;
                self.want_ch('(')?;
                let n = self.want_int()?;
                self.want_ch(')')?;
                self.want_ch(';')?;
                return Ok(vec![op(opc::DELAY_SLOT, None, vec![konst(n, 4)])]);
            }
            "goto" => {
                self.pos += 1;
                if self.eat_ch('[') {
                    let e = self.sx(s, 0)?;
                    self.want_ch(']')?;
                    self.want_ch(';')?;
                    return Ok(no_out(opc::BRANCHIND, vec![e]));
                }
                let d = self.jumpdest(s)?;
                self.want_ch(';')?;
                return Ok(no_out(opc::BRANCH, vec![Expr::vn(d)]));
            }
            "if" => {
                self.pos += 1;
                let cond = self.sx(s, 0)?;
                self.want_kw("goto")?;
                let d = self.jumpdest(s)?;
                self.want_ch(';')?;
                return Ok(no_out(opc::CBRANCH, vec![Expr::vn(d), cond]));
            }
            "call" => {
                self.pos += 1;
                if self.eat_ch('[') {
                    let e = self.sx(s, 0)?;
                    self.want_ch(']')?;
                    self.want_ch(';')?;
                    return Ok(no_out(opc::CALLIND, vec![e]));
                }
                let d = self.jumpdest(s)?;
                self.want_ch(';')?;
                return Ok(no_out(opc::CALL, vec![Expr::vn(d)]));
            }
            "return" => {
                self.pos += 1;
                self.want_ch('[')?;
                let e = self.sx(s, 0)?;
                self.want_ch(']')?;
                self.want_ch(';')?;
                return Ok(no_out(opc::RETURN, vec![e]));
            }
            _ => {}
        }
        self.pos += 1;
        let n = self.lookup(s, &kw);
        match n {
            Name::Macro(mi) => {
                let args = self.paramlist(s)?;
                self.want_ch(';')?;
                // `createMacroUse` (with `compareMacroParams`)
                let nparams = self.macros.get(mi as usize).map_or(0, |m| m.nparams);
                if nparams != args.len() {
                    return self.err(format!(
                        "Invocation of macro '{kw}' passes too {} parameters",
                        if args.len() > nparams { "many" } else { "few" }
                    ));
                }
                let code = self
                    .macro_code
                    .get(mi as usize)
                    .cloned()
                    .unwrap_or_default();
                for (a, is_code) in args.iter().zip(code) {
                    if let (C::Handle(h, _, _), true) = (a.out.offset, is_code) {
                        if let Some(c) = s.code.get_mut(h as usize) {
                            *c = true;
                        }
                    }
                }
                let mut ins = vec![konst(mi as u64, 4)];
                let mut ops = Vec::new();
                for a in args {
                    ops.extend(a.ops);
                    ins.push(a.out);
                }
                ops.push(op(opc::MACROBUILD, None, ins));
                Ok(ops)
            }
            Name::UserOp(u) => {
                let args = self.paramlist(s)?;
                self.want_ch(';')?;
                Ok(user_op(u, args))
            }
            Name::Bits(b) => {
                self.want_ch('=')?;
                let e = self.sx(s, 0)?;
                self.want_ch(';')?;
                let (v, lo, nb) = self.bitranges[b as usize];
                let vn = self.var_vn(v);
                self.assign_bit_range(vn, lo as u32, nb as u32, e)
            }
            Name::Unknown => {
                // A new local: `STRING [':' INTEGER] '=' expr ';'`
                let size = if self.eat_ch(':') {
                    self.want_int()?
                } else {
                    0
                };
                self.want_ch('=')?;
                let e = self.sx(s, 0)?;
                self.want_ch(';')?;
                self.new_output(s, e, kw, size)
            }
            n => {
                let Some(lhs) = self.specific(s, n) else {
                    return self.err(format!("can't assign to {kw}"));
                };
                if self.eat_ch('[') {
                    let lo = self.want_int()?;
                    self.want_ch(',')?;
                    let w = self.want_int()?;
                    self.want_ch(']')?;
                    self.want_ch('=')?;
                    let e = self.sx(s, 0)?;
                    self.want_ch(';')?;
                    return self.assign_bit_range(lhs, lo as u32, w as u32, e);
                }
                if self.is_ch(':') || self.is_ch('(') {
                    return self.err("Illegal truncation on left-hand side of assignment");
                }
                self.want_ch('=')?;
                let mut e = self.sx(s, 0)?;
                self.want_ch(';')?;
                set_output(&mut e, lhs, false);
                Ok(e.ops)
            }
        }
    }

    /// `newOutput`: a new local temporary holding `rhs`.
    fn new_output(
        &mut self,
        s: &mut Scope,
        mut rhs: Expr,
        name: String,
        size: u64,
    ) -> Result<Vec<OpTpl>, String> {
        let mut tmp = self.temporary();
        if size != 0 {
            tmp.size = C::Real(size);
        } else if let C::Real(z) = rhs.out.size {
            if z != 0 {
                tmp.size = rhs.out.size;
            }
        }
        set_output(&mut rhs, tmp, true);
        let sym = VnTpl {
            space: tmp.space,
            offset: tmp.offset,
            size: C::Real(tmp.size.real()),
        };
        s.frames.last_mut().unwrap().push((name, Local::Temp(sym)));
        Ok(rhs.ops)
    }

    fn paramlist(&mut self, s: &mut Scope) -> Result<Vec<Expr>, String> {
        self.want_ch('(')?;
        let mut v = Vec::new();
        if self.eat_ch(')') {
            return Ok(v);
        }
        loop {
            v.push(self.sx(s, 0)?);
            if self.eat_ch(')') {
                return Ok(v);
            }
            self.want_ch(',')?;
        }
    }

    fn jumpdest(&mut self, s: &mut Scope) -> Result<VnTpl, String> {
        match self.next() {
            Some(T::Int(v)) => {
                if self.eat_ch('[') {
                    let n = self.want_id()?;
                    let Some(Sym::Space(sp)) = self.syms.get(&n).cloned() else {
                        return self.err(format!("{n} is not a space"));
                    };
                    self.want_ch(']')?;
                    let size = self.spaces[sp as usize].size as u64;
                    return Ok(VnTpl {
                        space: C::SpaceId(sp),
                        offset: C::Real(v),
                        size: C::Real(size),
                    });
                }
                Ok(VnTpl {
                    space: C::CurSpace,
                    offset: C::Real(v),
                    size: C::CurSpaceSize,
                })
            }
            Some(T::Ch('<')) => {
                let name = self.want_id()?;
                self.want_ch('>')?;
                let i = match self.lookup(s, &name) {
                    Name::Label(i) => i,
                    _ => self.define_label(s, &name),
                };
                Ok(VnTpl {
                    space: C::SpaceId(CONST_SPACE),
                    offset: C::Relative(i as u64),
                    size: C::Real(4),
                })
            }
            Some(T::Id(name)) => match self.lookup(s, &name) {
                Name::Jump(c) => Ok(VnTpl {
                    space: C::CurSpace,
                    offset: c,
                    size: C::CurSpaceSize,
                }),
                Name::Op(i) => {
                    s.code[i as usize] = true;
                    Ok(s.opvn[i as usize])
                }
                _ => self.err(format!("Unknown jump destination: {name}")),
            },
            t => {
                self.pos -= 1;
                self.err(format!("bad jump destination {t:?}"))
            }
        }
    }

    /// `varnode`: a specific symbol or an integer varnode.
    fn varnode(&mut self, s: &mut Scope) -> Result<VnTpl, String> {
        match self.next() {
            Some(T::Int(v)) => {
                let size = if self.is_ch(':') && matches!(self.peek_at(1), Some(T::Int(_))) {
                    self.pos += 1;
                    self.want_int()?
                } else {
                    0
                };
                Ok(konst(v, size))
            }
            Some(T::Ch('&')) => self.address_of(s),
            Some(T::Id(name)) => {
                let n = self.lookup(s, &name);
                match self.specific(s, n) {
                    Some(v) => Ok(v),
                    None => self.err(format!("Unknown varnode parameter: {name}")),
                }
            }
            t => {
                self.pos -= 1;
                self.err(format!("expected a varnode, found {t:?}"))
            }
        }
    }

    /// After `&`: `[':' INTEGER] varnode`, as `addressOf`.
    fn address_of(&mut self, s: &mut Scope) -> Result<VnTpl, String> {
        let mut size = if self.eat_ch(':') {
            self.want_int()?
        } else {
            0
        };
        let var = self.varnode(s)?;
        if size == 0 {
            if let C::SpaceId(sp) = var.space {
                size = self.spaces[sp as usize].size as u64;
            }
        }
        if let (C::Real(off), C::SpaceId(sp)) = (var.offset, var.space) {
            let ws = self.spaces[sp as usize].wordsize.max(1) as u64;
            return Ok(konst(off / ws, size));
        }
        Ok(VnTpl {
            space: C::SpaceId(CONST_SPACE),
            offset: var.offset,
            size: C::Real(size),
        })
    }

    // ---- expressions ----

    fn create_op1(&mut self, code: u8, mut e: Expr) -> Expr {
        let out = self.temporary();
        e.ops.push(op(code, Some(out), vec![e.out]));
        e.out = out;
        e.unnamed = true;
        e
    }

    fn create_op2(&mut self, code: u8, mut a: Expr, b: Expr) -> Expr {
        let out = self.temporary();
        a.ops.extend(b.ops);
        a.ops.push(op(code, Some(out), vec![a.out, b.out]));
        a.out = out;
        a.unnamed = true;
        a
    }

    /// `appendOp`: the expression combined with a constant.
    fn append_op(&mut self, code: u8, e: &mut Expr, val: u64, size: u64) {
        let out = self.temporary();
        e.ops
            .push(op(code, Some(out), vec![e.out, konst(val, size)]));
        e.out = out;
        e.unnamed = true;
    }

    fn sx(&mut self, s: &mut Scope, min: u8) -> Result<Expr, String> {
        let mut l = self.unary(s)?;
        loop {
            let Some((prec, code, swap)) = self.binop() else {
                return Ok(l);
            };
            if prec < min {
                return Ok(l);
            }
            self.pos += 1;
            let r = self.sx(s, prec + 1)?;
            l = if swap {
                self.create_op2(code, r, l)
            } else {
                self.create_op2(code, l, r)
            };
        }
    }

    /// Binary operators: precedence (as in Ghidra's grammar), opcode, and
    /// whether the operands are swapped (`a > b` is `b < a`).
    fn binop(&self) -> Option<(u8, u8, bool)> {
        use opc::*;
        Some(match self.peek()? {
            T::Op("||") => (1, BOOL_OR, false),
            T::Op("&&") => (2, BOOL_AND, false),
            T::Op("^^") => (2, BOOL_XOR, false),
            T::Ch('|') => (3, INT_OR, false),
            T::Ch('^') => (4, INT_XOR, false),
            T::Ch('&') => (5, INT_AND, false),
            T::Op("==") => (6, INT_EQUAL, false),
            T::Op("!=") => (6, INT_NOTEQUAL, false),
            T::Op("f==") => (6, FLOAT_EQUAL, false),
            T::Op("f!=") => (6, FLOAT_NOTEQUAL, false),
            T::Ch('<') => (7, INT_LESS, false),
            T::Ch('>') => (7, INT_LESS, true),
            T::Op("<=") => (7, INT_LESSEQUAL, false),
            T::Op(">=") => (7, INT_LESSEQUAL, true),
            T::Op("s<") => (7, INT_SLESS, false),
            T::Op("s>") => (7, INT_SLESS, true),
            T::Op("s<=") => (7, INT_SLESSEQUAL, false),
            T::Op("s>=") => (7, INT_SLESSEQUAL, true),
            T::Op("f<") => (7, FLOAT_LESS, false),
            T::Op("f>") => (7, FLOAT_LESS, true),
            T::Op("f<=") => (7, FLOAT_LESSEQUAL, false),
            T::Op("f>=") => (7, FLOAT_LESSEQUAL, true),
            T::Op("<<") => (8, INT_LEFT, false),
            T::Op(">>") => (8, INT_RIGHT, false),
            T::Op("s>>") => (8, INT_SRIGHT, false),
            T::Ch('+') => (9, INT_ADD, false),
            T::Ch('-') => (9, INT_SUB, false),
            T::Op("f+") => (9, FLOAT_ADD, false),
            T::Op("f-") => (9, FLOAT_SUB, false),
            T::Ch('*') => (10, INT_MULT, false),
            T::Ch('/') => (10, INT_DIV, false),
            T::Ch('%') => (10, INT_REM, false),
            T::Op("s/") => (10, INT_SDIV, false),
            T::Op("s%") => (10, INT_SREM, false),
            T::Op("f*") => (10, FLOAT_MULT, false),
            T::Op("f/") => (10, FLOAT_DIV, false),
            _ => return None,
        })
    }

    fn unary(&mut self, s: &mut Scope) -> Result<Expr, String> {
        let code = match self.peek() {
            Some(T::Ch('!')) => Some(opc::BOOL_NEGATE),
            Some(T::Ch('~')) => Some(opc::INT_NEGATE),
            Some(T::Ch('-')) => Some(opc::INT_2COMP),
            Some(T::Op("f-")) => Some(opc::FLOAT_NEG),
            _ => None,
        };
        if let Some(code) = code {
            self.pos += 1;
            let e = self.unary(s)?;
            return Ok(self.create_op1(code, e));
        }
        if self.is_ch('*') {
            // `sizedstar expr`: `createLoad`
            let (space, size) = self.sized_star()?;
            let mut e = self.unary(s)?;
            let mut out = self.temporary();
            if size > 0 {
                out.size = C::Real(size);
            }
            e.ops
                .push(op(opc::LOAD, Some(out), vec![konst_space(space), e.out]));
            e.out = out;
            e.unnamed = true;
            return Ok(e);
        }
        self.primary(s)
    }

    fn primary(&mut self, s: &mut Scope) -> Result<Expr, String> {
        match self.peek().cloned() {
            Some(T::Ch('(')) => {
                self.pos += 1;
                let e = self.sx(s, 0)?;
                self.want_ch(')')?;
                Ok(e)
            }
            Some(T::Int(_)) | Some(T::Ch('&')) => Ok(Expr::vn(self.varnode(s)?)),
            Some(T::Id(name)) => {
                self.pos += 1;
                use opc::*;
                let un = match name.as_str() {
                    "zext" => Some(INT_ZEXT),
                    "sext" => Some(INT_SEXT),
                    "nan" => Some(FLOAT_NAN),
                    "abs" => Some(FLOAT_ABS),
                    "sqrt" => Some(FLOAT_SQRT),
                    "ceil" => Some(FLOAT_CEIL),
                    "floor" => Some(FLOAT_FLOOR),
                    "round" => Some(FLOAT_ROUND),
                    "int2float" => Some(FLOAT_INT2FLOAT),
                    "float2float" => Some(FLOAT_FLOAT2FLOAT),
                    "trunc" => Some(FLOAT_TRUNC),
                    "popcount" => Some(POPCOUNT),
                    "lzcount" => Some(LZCOUNT),
                    _ => None,
                };
                if let Some(code) = un {
                    self.want_ch('(')?;
                    let e = self.sx(s, 0)?;
                    self.want_ch(')')?;
                    return Ok(self.create_op1(code, e));
                }
                let bin = match name.as_str() {
                    "carry" => Some(INT_CARRY),
                    "scarry" => Some(INT_SCARRY),
                    "sborrow" => Some(INT_SBORROW),
                    _ => None,
                };
                if let Some(code) = bin {
                    self.want_ch('(')?;
                    let a = self.sx(s, 0)?;
                    self.want_ch(',')?;
                    let b = self.sx(s, 0)?;
                    self.want_ch(')')?;
                    return Ok(self.create_op2(code, a, b));
                }
                match name.as_str() {
                    "newobject" => {
                        self.want_ch('(')?;
                        let a = self.sx(s, 0)?;
                        if self.eat_ch(',') {
                            let b = self.sx(s, 0)?;
                            self.want_ch(')')?;
                            return Ok(self.create_op2(NEW, a, b));
                        }
                        self.want_ch(')')?;
                        return Ok(self.create_op1(NEW, a));
                    }
                    "cpool" => {
                        let args = self.paramlist(s)?;
                        if args.len() < 2 {
                            return self.err("Must at least two inputs to cpool");
                        }
                        let out = self.temporary();
                        let mut ops = Vec::new();
                        let mut ins = Vec::new();
                        for a in args {
                            ops.extend(a.ops);
                            ins.push(a.out);
                        }
                        ops.push(op(CPOOLREF, Some(out), ins));
                        return Ok(Expr {
                            ops,
                            out,
                            unnamed: true,
                        });
                    }
                    "borrow" => return self.err("borrow is not an operator"),
                    _ => {}
                }
                let n = self.lookup(s, &name);
                match n {
                    Name::UserOp(u) => {
                        let args = self.paramlist(s)?;
                        // `createUserOp`
                        let out = self.temporary();
                        let mut ops = user_op(u, args);
                        ops.last_mut().unwrap().out = Some(out);
                        return Ok(Expr {
                            ops,
                            out,
                            unnamed: true,
                        });
                    }
                    Name::Bits(b) => {
                        let (v, lo, nb) = self.bitranges[b as usize];
                        let vn = self.var_vn(v);
                        return self.create_bit_range(vn, lo as u32, nb as u32);
                    }
                    _ => {}
                }
                let Some(base) = self.specific(s, n) else {
                    return self.err(format!("Unknown varnode parameter: {name}"));
                };
                // Postfix forms on a specific symbol.
                if self.is_ch('(') && matches!(self.peek_at(1), Some(T::Int(_)) | Some(T::Ch('&')))
                {
                    self.pos += 1;
                    let iv = self.integer_varnode(s)?;
                    self.want_ch(')')?;
                    return Ok(self.create_op2(SUBPIECE, Expr::vn(base), Expr::vn(iv)));
                }
                if self.is_ch(':') && matches!(self.peek_at(1), Some(T::Int(_))) {
                    self.pos += 1;
                    let n = self.want_int()?;
                    return self.create_bit_range(base, 0, (n * 8) as u32);
                }
                if self.is_ch('[')
                    && matches!(self.peek_at(1), Some(T::Int(_)))
                    && self.peek_at(2) == Some(&T::Ch(','))
                {
                    self.pos += 1;
                    let lo = self.want_int()?;
                    self.want_ch(',')?;
                    let w = self.want_int()?;
                    self.want_ch(']')?;
                    return self.create_bit_range(base, lo as u32, w as u32);
                }
                Ok(Expr::vn(base))
            }
            t => self.err(format!("unexpected {t:?} in expression")),
        }
    }

    /// `integervarnode`: `INTEGER`, `INTEGER:INTEGER`, `&varnode`,
    /// `&:size varnode`.
    fn integer_varnode(&mut self, s: &mut Scope) -> Result<VnTpl, String> {
        match self.next() {
            Some(T::Int(v)) => {
                let size = if self.is_ch(':') && matches!(self.peek_at(1), Some(T::Int(_))) {
                    self.pos += 1;
                    self.want_int()?
                } else {
                    0
                };
                Ok(konst(v, size))
            }
            Some(T::Ch('&')) => self.address_of(s),
            t => {
                self.pos -= 1;
                self.err(format!("expected an integer varnode, found {t:?}"))
            }
        }
    }

    /// `buildTruncatedVarnode`
    fn truncated(
        &self,
        base: &VnTpl,
        bitoffset: u32,
        numbits: u32,
    ) -> Result<Option<VnTpl>, String> {
        let byteoffset = (bitoffset / 8) as u64;
        let numbytes = (numbits / 8) as u64;
        let mut fullsz = 0;
        if let C::Real(sz) = base.size {
            fullsz = sz;
            if fullsz == 0 {
                return Ok(None);
            }
            if byteoffset + numbytes > fullsz {
                return self.err("Requested bit range out of bounds");
            }
        }
        if bitoffset % 8 != 0 || numbits % 8 != 0 {
            return Ok(None);
        }
        let off = match base.offset {
            C::Handle(i, _, _) => C::Handle(i, Sel::OffsetPlus, byteoffset),
            C::Real(o) => {
                if !matches!(base.size, C::Real(_)) {
                    return self.err("Could not construct requested bit range");
                }
                let plus = if self.big_endian {
                    fullsz - (byteoffset + numbytes)
                } else {
                    byteoffset
                };
                C::Real(o.wrapping_add(plus))
            }
            _ => return Ok(None),
        };
        Ok(Some(VnTpl {
            space: base.space,
            offset: off,
            size: C::Real(numbytes),
        }))
    }

    /// `createBitRange`
    fn create_bit_range(
        &mut self,
        mut vn: VnTpl,
        bitoffset: u32,
        numbits: u32,
    ) -> Result<Expr, String> {
        if numbits == 0 {
            return self.err("Size of bitrange is zero");
        }
        let finalsize = numbits.div_ceil(8) as u64;
        let mut maskneeded = numbits % 8 != 0;
        let mut truncneeded = true;
        if bitoffset == 0 && !maskneeded && matches!(vn.space, C::Handle(..)) && vn.is_zero_size() {
            vn.size = C::Real(finalsize);
            return Ok(Expr::vn(vn));
        }
        if let Some(t) = self.truncated(&vn, bitoffset, numbits)? {
            return Ok(Expr::vn(t));
        }
        let mut bitoffset = bitoffset;
        if let C::Real(insize) = vn.size {
            if insize > 0 {
                truncneeded = finalsize < insize;
                let bits = insize * 8;
                if bitoffset as u64 >= bits || (bitoffset + numbits) as u64 > bits {
                    return self.err("Bitrange is bad");
                }
                if maskneeded && (bitoffset + numbits) as u64 == bits {
                    maskneeded = false;
                }
            }
        }
        let mask = (2u64.wrapping_shl(numbits - 1)).wrapping_sub(1);
        let mut truncshift = 0;
        if truncneeded && bitoffset % 8 == 0 {
            truncshift = (bitoffset / 8) as u64;
            bitoffset = 0;
        }
        if bitoffset == 0 && !truncneeded && !maskneeded {
            return self.err("Superfluous bitrange");
        }
        if maskneeded && finalsize > 8 {
            return self.err("Illegal masked bitrange producing varnode larger than 64 bits");
        }
        let mut res = Expr::vn(vn);
        if bitoffset != 0 {
            self.append_op(opc::INT_RIGHT, &mut res, bitoffset as u64, 4);
        }
        if truncneeded {
            self.append_op(opc::SUBPIECE, &mut res, truncshift, 4);
        }
        if maskneeded {
            self.append_op(opc::INT_AND, &mut res, mask, finalsize);
        }
        let mut out = res.out;
        force_size(&mut out, C::Real(finalsize), &mut res.ops)
            .map_err(|e| format!("{}: {e}", self.at()))?;
        res.out = out;
        Ok(res)
    }

    /// `assignBitRange`
    fn assign_bit_range(
        &mut self,
        vn: VnTpl,
        bitoffset: u32,
        numbits: u32,
        mut rhs: Expr,
    ) -> Result<Vec<OpTpl>, String> {
        if numbits == 0 {
            return self.err("Size of bitrange is zero");
        }
        let smallsize = numbits.div_ceil(8) as u64;
        let shiftneeded = bitoffset != 0;
        let mut zextneeded = true;
        let mask = !((2u64.wrapping_shl(numbits - 1)).wrapping_sub(1)).wrapping_shl(bitoffset);
        if let C::Real(symsize) = vn.size {
            if symsize > 0 {
                zextneeded = symsize > smallsize;
            }
            let bits = symsize * 8;
            if bitoffset as u64 >= bits || (bitoffset + numbits) as u64 > bits {
                return self.err("Assigned bitrange is bad");
            }
            if bitoffset == 0 && numbits as u64 == bits {
                return self.err("Assigning to bitrange is superfluous");
            }
        }
        let mut out = rhs.out;
        force_size(&mut out, C::Real(smallsize), &mut rhs.ops)
            .map_err(|e| format!("{}: {e}", self.at()))?;
        rhs.out = out;
        if let Some(fin) = self.truncated(&vn, bitoffset, numbits)? {
            // `createOpOutUnary(finalout, COPY, rhs)`
            rhs.ops.push(op(opc::COPY, Some(fin), vec![rhs.out]));
            return Ok(rhs.ops);
        }
        if bitoffset + numbits > 64 {
            return self.err("Assigned bitrange extends past first 64 bits");
        }
        let mut res = Expr::vn(vn);
        self.append_op(opc::INT_AND, &mut res, mask, 0);
        if zextneeded {
            rhs = self.create_op1(opc::INT_ZEXT, rhs);
        }
        if shiftneeded {
            self.append_op(opc::INT_LEFT, &mut rhs, bitoffset as u64, 4);
        }
        // `createOpOut(finalout, INT_OR, res, rhs)`
        res.ops.extend(rhs.ops);
        res.ops
            .push(op(opc::INT_OR, Some(vn), vec![res.out, rhs.out]));
        Ok(res.ops)
    }
}

/// `find_size`: a local temporary's size from where the section uses it.
fn find_size(off: &C, t: &Tpl) -> Option<VnTpl> {
    for o in &t.ops {
        if let Some(v) = &o.out {
            if is_local_temp(v) && v.offset.same(off) {
                return Some(*v);
            }
        }
        for v in &o.ins {
            if is_local_temp(v) && v.offset.same(off) {
                return Some(*v);
            }
        }
    }
    None
}

fn konst_space(space: u16) -> VnTpl {
    VnTpl {
        space: C::SpaceId(CONST_SPACE),
        offset: C::SpaceId(space),
        size: C::Real(8),
    }
}

/// `ExprTree::setOutput`: make `newout` the expression's result.
fn set_output(e: &mut Expr, newout: VnTpl, unnamed: bool) {
    if e.unnamed {
        if let Some(last) = e.ops.last_mut() {
            last.out = Some(newout);
        }
    } else {
        e.ops.push(op(opc::COPY, Some(newout), vec![e.out]));
    }
    e.out = newout;
    e.unnamed = unnamed;
}

/// `createOpNoOut`: an op with no output over the expressions' results.
fn no_out(code: u8, params: Vec<Expr>) -> Vec<OpTpl> {
    let mut ops = Vec::new();
    let mut ins = Vec::new();
    for p in params {
        ops.extend(p.ops);
        ins.push(p.out);
    }
    ops.push(op(code, None, ins));
    ops
}

/// `createUserOpNoOut`
fn user_op(u: u16, args: Vec<Expr>) -> Vec<OpTpl> {
    let mut ops = Vec::new();
    let mut ins = vec![konst(u as u64, 4)];
    for a in args {
        ops.extend(a.ops);
        ins.push(a.out);
    }
    ops.push(op(opc::CALLOTHER, None, ins));
    ops
}
