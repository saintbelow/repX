//! After parsing: build every constructor's pattern, place and order its
//! operands, order each table's patterns by specialization, and emit the
//! [`m::Sla`] tables (`Constructor::buildPattern`, `orderOperands`,
//! `DecisionNode::orderPatterns`).

use super::m;
use super::pattern::{Dis, TokPat};
use super::{Cmp, Compiler, Eq, EqKind, OpB};

/// Patterns with more alternatives than this are refused rather than
/// letting one `!=` on a wide field explode.
const MAX_ALTS: usize = 1 << 16;

impl Compiler {
    pub fn finish(mut self) -> Result<m::Sla, String> {
        let Some(default_space) = self.default_space else {
            return Err(format!("{}: no default space", self.name));
        };
        // Every display operand must have been defined somewhere.
        for c in &self.ctors {
            for o in &c.ops {
                if o.def.is_none() {
                    return Err(format!(
                        "{}:{}: operand {} is undefined",
                        self.files.get(c.file as usize).map_or("?", String::as_str),
                        c.line,
                        o.name
                    ));
                }
            }
        }
        let root = self.root.unwrap_or(0);
        self.build_table(root)?;
        // Operand indices change when operands are reordered; patterns
        // and offsets were computed with the original ones.
        let mut ctors = Vec::with_capacity(self.ctors.len());
        let mut exprs = self.exprs.clone();
        let mut expr_owner = vec![u32::MAX; exprs.len()];
        for (ci, c) in self.ctors.iter().enumerate() {
            if let Some(eq) = &c.eq {
                mark_exprs(eq, ci as u32, &self.exprs, &mut expr_owner);
            }
            for o in &c.ops {
                if let Some(
                    m::OpDef::Expr(e)
                    | m::OpDef::VarList(_, e)
                    | m::OpDef::Names(_, e)
                    | m::OpDef::Values(_, e),
                ) = o.def
                {
                    mark_expr(e, ci as u32, &self.exprs, &mut expr_owner);
                }
            }
            for x in &c.context {
                if let m::CtxChange::Set { expr, .. } = x {
                    mark_expr(*expr, ci as u32, &self.exprs, &mut expr_owner);
                }
            }
        }
        let mut maps: Vec<Vec<u8>> = Vec::with_capacity(self.ctors.len());
        for (ci, c) in self.ctors.iter_mut().enumerate() {
            let map = if c.pat.is_some() {
                order_operands(c).map_err(|e| {
                    format!(
                        "{}:{}: {e}",
                        self.files.get(c.file as usize).map_or("?", String::as_str),
                        c.line
                    )
                })?
            } else {
                (0..c.ops.len() as u8).collect()
            };
            let _ = ci;
            maps.push(map);
        }
        for (i, e) in exprs.iter_mut().enumerate() {
            if let m::Expr::Operand(o) = e {
                let owner = expr_owner[i];
                if owner != u32::MAX {
                    *o = maps[owner as usize][*o as usize];
                }
            }
        }
        for (ci, c) in self.ctors.iter().enumerate() {
            let map = &maps[ci];
            let mut ops: Vec<Option<m::Opnd>> = vec![None; c.ops.len()];
            for (old, o) in c.ops.iter().enumerate() {
                let base = if o.base < 0 {
                    -1
                } else {
                    map[o.base as usize] as i16
                };
                ops[map[old] as usize] = Some(m::Opnd {
                    name: o.name.clone(),
                    def: o.def.clone().unwrap(),
                    base,
                    rel: o.rel.max(0) as u16,
                    min_len: o.min_len as u16,
                    code: o.code,
                });
            }
            let print = c
                .print
                .iter()
                .map(|p| match p {
                    m::Piece::Op(i) => m::Piece::Op(map[*i as usize]),
                    l => l.clone(),
                })
                .collect::<Vec<_>>();
            let flowthru = match print.as_slice() {
                [m::Piece::Op(i)] => *i as i16,
                _ => -1,
            };
            let context = c
                .context
                .iter()
                .map(|x| match x {
                    m::CtxChange::Commit {
                        at: m::CommitAt::Operand(i),
                        start,
                        end,
                        flow,
                    } => m::CtxChange::Commit {
                        at: m::CommitAt::Operand(map[*i as usize]),
                        start: *start,
                        end: *end,
                        flow: *flow,
                    },
                    x => x.clone(),
                })
                .collect();
            let sem = c.sem.clone().map(|mut s| {
                remap_sem(&mut s, map);
                s
            });
            ctors.push(m::Ctor {
                table: c.table,
                min_len: c.min_len as u16,
                ops: ops.into_iter().map(Option::unwrap).collect(),
                print,
                first_ws: c.first_ws,
                flowthru,
                context,
                sem,
                file: c.file,
                line: c.line,
            });
        }
        // Order each table's alternatives: more specific first.
        let mut tables = Vec::new();
        for t in &self.tables {
            let mut list: Vec<(u32, Dis)> = Vec::new();
            for &ci in &t.ctors {
                if let Some(p) = &self.ctors[ci as usize].pat {
                    for d in &p.pat.alts {
                        list.push((ci, d.clone()));
                    }
                }
            }
            for i in 0..list.len() {
                let mut j = 0;
                while j < i && !list[i].1.specializes(&list[j].1) {
                    j += 1;
                }
                if j < i {
                    let x = list.remove(i);
                    list.insert(j, x);
                }
            }
            tables.push(m::Table {
                name: t.name.clone(),
                patterns: list
                    .into_iter()
                    .map(|(ctor, d)| m::Disjoint {
                        ctor,
                        cmask: d.ctx.mask,
                        cval: d.ctx.val,
                        imask: d.ins.mask,
                        ival: d.ins.val,
                    })
                    .collect(),
            });
        }
        let context_bytes = self
            .context
            .iter()
            .map(|c| c.end / 8 + 1)
            .max()
            .unwrap_or(0);
        Ok(m::Sla {
            name: self.name,
            big_endian: self.big_endian,
            alignment: self.alignment,
            spaces: self.spaces,
            default_space,
            tokens: self.tokens,
            vars: self.vars,
            context: self.context,
            context_bytes,
            exprs,
            lists: self.lists,
            tables,
            ctors,
            userops: self.userops,
            macros: self.macros,
            sections: self.sections,
            root,
            files: self.files,
        })
    }

    fn where_(&self, ci: usize) -> String {
        let c = &self.ctors[ci];
        format!(
            "{}:{}",
            self.files.get(c.file as usize).map_or("?", String::as_str),
            c.line
        )
    }

    fn build_table(&mut self, t: u16) -> Result<TokPat, String> {
        if let Some(p) = &self.tables[t as usize].pat {
            return Ok(p.clone());
        }
        self.tables[t as usize].building = true;
        let ctors = self.tables[t as usize].ctors.clone();
        if ctors.is_empty() {
            return Err(format!(
                "{}: no constructors in table {}",
                self.name, self.tables[t as usize].name
            ));
        }
        let mut pat: Option<TokPat> = None;
        for ci in ctors {
            let p = self
                .build_ctor(ci as usize)
                .map_err(|e| format!("{}: {e}", self.where_(ci as usize)))?;
            pat = Some(match pat {
                None => p,
                Some(acc) => p
                    .common(&acc)
                    .map_err(|e| format!("{}: {e}", self.where_(ci as usize)))?,
            });
        }
        self.tables[t as usize].building = false;
        let pat = pat.unwrap();
        self.tables[t as usize].pat = Some(pat.clone());
        Ok(pat)
    }

    fn build_ctor(&mut self, ci: usize) -> Result<TokPat, String> {
        if let Some(p) = &self.ctors[ci].pat {
            return Ok(p.clone());
        }
        let mut pats: Vec<TokPat> = Vec::new();
        let mut recursion = false;
        let n = self.ctors[ci].ops.len();
        for i in 0..n {
            let def = self.ctors[ci].ops[i].def.clone().unwrap();
            let p = match def {
                m::OpDef::Sub(t) => {
                    if self.tables[t as usize].building {
                        if recursion {
                            return Err("illegal recursion".into());
                        }
                        recursion = true;
                        TokPat::default()
                    } else {
                        self.build_table(t)?
                    }
                }
                m::OpDef::Expr(e)
                | m::OpDef::VarList(_, e)
                | m::OpDef::Names(_, e)
                | m::OpDef::Values(_, e) => self.gen_min(e, &pats),
                _ => TokPat::default(),
            };
            let o = &mut self.ctors[ci].ops[i];
            o.min_len = p.min_len();
            o.varlen = p.left || p.right;
            pats.push(p);
        }
        let mut eq = self.ctors[ci].eq.take().ok_or("missing pattern")?;
        let res = self.gen_pattern(&mut eq, &pats);
        let mut pat = match res {
            Ok(p) => p,
            Err(e) => {
                self.ctors[ci].eq = Some(eq);
                return Err(e);
            }
        };
        if pat.pat.always_false() {
            self.ctors[ci].eq = Some(eq);
            return Err("impossible pattern".into());
        }
        if recursion {
            pat.right = true;
        }
        let c = &mut self.ctors[ci];
        c.min_len = pat.min_len();
        let mut st = Res {
            base: -1,
            offset: 0,
            rightmost: -1,
            size: 0,
        };
        if !resolve(&eq, &mut c.ops, &mut st) {
            c.eq = Some(eq);
            return Err("unable to resolve operand offsets".into());
        }
        // Unravel relative offsets to absolute ones where possible.
        for i in 0..c.ops.len() {
            if c.ops[i].irrel {
                c.ops[i].base = -1;
                c.ops[i].rel = 0;
                continue;
            }
            let mut base = c.ops[i].base;
            let mut offset = c.ops[i].rel;
            while base >= 0 {
                let s = &c.ops[base as usize];
                if s.varlen {
                    break;
                }
                base = s.base;
                offset += s.min_len as i32 + s.rel;
                if base < 0 {
                    c.ops[i].base = base;
                    c.ops[i].rel = offset;
                }
            }
        }
        c.eq = Some(eq);
        c.pat = Some(pat.clone());
        Ok(pat)
    }

    fn gen_min(&self, e: u32, pats: &[TokPat]) -> TokPat {
        match self.exprs[e as usize] {
            m::Expr::Token { token, .. } => TokPat::token(token, self.tokens[token as usize].size),
            m::Expr::Operand(i) => pats.get(i as usize).cloned().unwrap_or_default(),
            _ => TokPat::default(),
        }
    }

    fn gen_pattern(&self, eq: &mut Eq, pats: &[TokPat]) -> Result<TokPat, String> {
        let p = match &mut eq.kind {
            EqKind::Operand(i) => pats.get(*i).cloned().unwrap_or_default(),
            EqKind::Unconstrained(e) => self.gen_min(*e, pats),
            EqKind::Cmp(op, lhs, rhs) => self.expand_constraint(*op, *lhs, *rhs)?,
            EqKind::And(l, r) => {
                let a = self.gen_pattern(l, pats)?;
                let b = self.gen_pattern(r, pats)?;
                a.and(&b)?
            }
            EqKind::Or(l, r) => {
                let a = self.gen_pattern(l, pats)?;
                let b = self.gen_pattern(r, pats)?;
                a.or(&b)?
            }
            EqKind::Cat(l, r) => {
                let a = self.gen_pattern(l, pats)?;
                let b = self.gen_pattern(r, pats)?;
                a.cat(&b)?
            }
            EqKind::Left(x) => {
                let mut a = self.gen_pattern(x, pats)?;
                a.left = true;
                a
            }
            EqKind::Right(x) => {
                let mut a = self.gen_pattern(x, pats)?;
                a.right = true;
                a
            }
        };
        if p.pat.alts.len() > MAX_ALTS {
            return Err("pattern has too many alternatives".into());
        }
        eq.pat = p.clone();
        Ok(p)
    }

    /// The pattern for one value of a field.
    fn value_pattern(&self, e: u32, v: i64) -> TokPat {
        match self.exprs[e as usize] {
            m::Expr::Token { token, lo, hi, .. } => {
                let t = self.tokens[token as usize];
                TokPat::field(token, t.size, t.big, lo as u32, hi as u32, v)
            }
            m::Expr::Context { start, end, .. } => TokPat::context(start as u32, end as u32, v),
            _ => TokPat::default(),
        }
    }

    fn range(&self, e: u32) -> (i64, i64) {
        match self.exprs[e as usize] {
            m::Expr::Token { lo, hi, .. } => (0, mask(hi as u32 - lo as u32 + 1)),
            m::Expr::Context { start, end, .. } => (0, mask(end as u32 - start as u32 + 1)),
            m::Expr::Const(v) => (v, v),
            _ => (0, 0),
        }
    }

    fn values(&self, e: u32, out: &mut Vec<u32>) {
        match self.exprs[e as usize] {
            m::Expr::Token { .. }
            | m::Expr::Context { .. }
            | m::Expr::Start
            | m::Expr::Next
            | m::Expr::Next2 => out.push(e),
            m::Expr::Bin(_, a, b) => {
                self.values(a, out);
                self.values(b, out);
            }
            m::Expr::Neg(a) | m::Expr::Not(a) => self.values(a, out),
            _ => {}
        }
    }

    fn subvalue(&self, e: u32, vals: &[i64], pos: &mut usize) -> Result<i64, String> {
        Ok(match self.exprs[e as usize] {
            m::Expr::Token { .. }
            | m::Expr::Context { .. }
            | m::Expr::Start
            | m::Expr::Next
            | m::Expr::Next2 => {
                let v = vals[*pos];
                *pos += 1;
                v
            }
            m::Expr::Const(v) => v,
            m::Expr::Operand(_) => return Err("operand used in pattern expression".into()),
            m::Expr::Bin(op, a, b) => {
                let a = self.subvalue(a, vals, pos)?;
                let b = self.subvalue(b, vals, pos)?;
                patop(op, a, b)
            }
            m::Expr::Neg(a) => self.subvalue(a, vals, pos)?.wrapping_neg(),
            m::Expr::Not(a) => !self.subvalue(a, vals, pos)?,
        })
    }

    /// `lhs op rhs`, expanded into one alternative per value combination
    /// (`EqualEquation::genPattern` and its siblings).
    fn expand_constraint(&self, op: Cmp, lhs: u32, rhs: u32) -> Result<TokPat, String> {
        let (lmin, lmax) = self.range(lhs);
        let mut sem = Vec::new();
        self.values(rhs, &mut sem);
        let ranges: Vec<(i64, i64)> = sem.iter().map(|&e| self.range(e)).collect();
        let mut cur: Vec<i64> = ranges.iter().map(|r| r.0).collect();
        let mut res: Option<TokPat> = None;
        let mut count = 0usize;
        loop {
            let mut pos = 0;
            let val = self.subvalue(rhs, &cur, &mut pos)?;
            let mut emit = |lv: i64, res: &mut Option<TokPat>| -> Result<(), String> {
                let mut p = self.value_pattern(lhs, lv);
                for (i, &e) in sem.iter().enumerate() {
                    p = p.and(&self.value_pattern(e, cur[i]))?;
                }
                count += 1;
                if count > MAX_ALTS {
                    return Err("constraint expands to too many alternatives".into());
                }
                match res {
                    None => *res = Some(p),
                    Some(r) => {
                        if r.toks == p.toks && r.left == p.left && r.right == p.right {
                            r.pat.alts.extend(p.pat.alts);
                        } else {
                            *r = r.or(&p)?;
                        }
                    }
                }
                Ok(())
            };
            match op {
                Cmp::Eq => {
                    if val >= lmin && val <= lmax {
                        emit(val, &mut res)?;
                    }
                }
                _ => {
                    let mut lv = lmin;
                    while lv <= lmax {
                        let keep = match op {
                            Cmp::Ne => lv != val,
                            Cmp::Lt => lv < val,
                            Cmp::Le => lv <= val,
                            Cmp::Gt => lv > val,
                            Cmp::Ge => lv >= val,
                            Cmp::Eq => unreachable!(),
                        };
                        if keep {
                            emit(lv, &mut res)?;
                        }
                        lv += 1;
                    }
                }
            }
            // Next combination.
            let mut i = 0;
            loop {
                if i == cur.len() {
                    let Some(mut r) = res else {
                        return Err("constraint is impossible to match".into());
                    };
                    if r.pat.alts.len() > 1 && r.pat.alts.iter().any(|d| *d == Dis::default()) {
                        r.pat.alts = vec![Dis::default()];
                    }
                    return Ok(r);
                }
                cur[i] += 1;
                if cur[i] <= ranges[i].1 {
                    break;
                }
                cur[i] = ranges[i].0;
                i += 1;
            }
        }
    }
}

fn mask(bits: u32) -> i64 {
    if bits >= 63 {
        i64::MAX
    } else {
        (1i64 << bits) - 1
    }
}

pub(crate) fn patop(op: m::PatOp, a: i64, b: i64) -> i64 {
    match op {
        m::PatOp::Add => a.wrapping_add(b),
        m::PatOp::Sub => a.wrapping_sub(b),
        m::PatOp::Mul => a.wrapping_mul(b),
        m::PatOp::Div => {
            if b == 0 {
                0
            } else {
                a.wrapping_div(b)
            }
        }
        m::PatOp::Shl => u32::try_from(b)
            .ok()
            .and_then(|b| a.checked_shl(b))
            .unwrap_or(0),
        m::PatOp::Shr => match u32::try_from(b).ok().and_then(|b| a.checked_shr(b)) {
            Some(v) => v,
            None => {
                if a < 0 {
                    -1
                } else {
                    0
                }
            }
        },
        m::PatOp::And => a & b,
        m::PatOp::Or => a | b,
        m::PatOp::Xor => a ^ b,
    }
}

struct Res {
    base: i32,
    offset: i32,
    rightmost: i32,
    size: i32,
}

/// `PatternEquation::resolveOperandLeft`: where each operand starts,
/// relative to the end of another operand or the constructor.
fn resolve(eq: &Eq, ops: &mut [OpB], st: &mut Res) -> bool {
    match &eq.kind {
        EqKind::Operand(i) => {
            let o = &mut ops[*i];
            if o.irrel {
                o.base = -1;
                o.rel = 0;
                return true;
            }
            if st.base == -2 {
                return false;
            }
            o.base = st.base;
            o.rel = st.offset;
            st.rightmost = *i as i32;
            st.size = 0;
            true
        }
        EqKind::Unconstrained(_) | EqKind::Cmp(..) => {
            st.rightmost = -1;
            st.size = if eq.pat.left || eq.pat.right {
                -1
            } else {
                eq.pat.min_len() as i32
            };
            true
        }
        EqKind::And(l, r) | EqKind::Or(l, r) => {
            let (mut cr, mut cs) = (-1, -1);
            if !resolve(r, ops, st) {
                return false;
            }
            if st.rightmost != -1 && st.size != -1 {
                cr = st.rightmost;
                cs = st.size;
            }
            if !resolve(l, ops, st) {
                return false;
            }
            if st.rightmost == -1 || st.size == -1 {
                st.rightmost = cr;
                st.size = cs;
            }
            true
        }
        EqKind::Cat(l, r) => {
            if !resolve(l, ops, st) {
                return false;
            }
            let (cur_base, cur_offset) = (st.base, st.offset);
            if !l.pat.left && !l.pat.right {
                st.offset += l.pat.min_len() as i32;
            } else if st.rightmost != -1 {
                st.base = st.rightmost;
                st.offset = st.size;
            } else if st.size != -1 {
                st.offset += st.size;
            } else {
                st.base = -2;
            }
            let (cr, cs) = (st.rightmost, st.size);
            if !resolve(r, ops, st) {
                return false;
            }
            st.base = cur_base;
            st.offset = cur_offset;
            if st.rightmost == -1 && st.size != -1 && cr != -1 && cs != -1 {
                st.rightmost = cr;
                st.size += cs;
            }
            true
        }
        EqKind::Left(x) => {
            let cb = st.base;
            st.base = -2;
            if !resolve(x, ops, st) {
                return false;
            }
            st.base = cb;
            true
        }
        EqKind::Right(x) => {
            if !resolve(x, ops, st) {
                return false;
            }
            st.size = -1;
            true
        }
    }
}

fn operand_order(eq: &Eq, seen: &mut [bool], out: &mut Vec<usize>) {
    match &eq.kind {
        EqKind::Operand(i) => {
            if !seen[*i] {
                seen[*i] = true;
                out.push(*i);
            }
        }
        EqKind::And(l, r) | EqKind::Or(l, r) | EqKind::Cat(l, r) => {
            operand_order(l, seen, out);
            operand_order(r, seen, out);
        }
        EqKind::Left(x) | EqKind::Right(x) => operand_order(x, seen, out),
        _ => {}
    }
}

/// `Constructor::orderOperands`: resolve operands after the ones they are
/// placed against, expression operands last. Returns old index -> new.
fn order_operands(c: &mut super::CtorB) -> Result<Vec<u8>, String> {
    let n = c.ops.len();
    let mut seen = vec![false; n];
    let mut order = Vec::new();
    if let Some(eq) = &c.eq {
        operand_order(eq, &mut seen, &mut order);
    }
    for (i, s) in seen.iter().enumerate() {
        if !s {
            order.push(i);
        }
    }
    let mut marked = vec![true; n];
    let mut newops: Vec<usize> = Vec::new();
    loop {
        let last = newops.len();
        for &i in &order {
            if !marked[i] || c.ops[i].irrel {
                continue;
            }
            let b = c.ops[i].base;
            if b == -1 || !marked[b as usize] {
                newops.push(i);
                marked[i] = false;
            }
        }
        if newops.len() == last {
            break;
        }
    }
    for &i in &order {
        if c.ops[i].irrel && marked[i] {
            newops.push(i);
            marked[i] = false;
        }
    }
    if newops.len() != n {
        return Err("circular offset dependency between operands".into());
    }
    let mut map = vec![0u8; n];
    for (new, &old) in newops.iter().enumerate() {
        map[old] = new as u8;
    }
    Ok(map)
}

fn mark_exprs(eq: &Eq, owner: u32, exprs: &[m::Expr], out: &mut [u32]) {
    match &eq.kind {
        EqKind::Cmp(_, l, r) => {
            mark_expr(*l, owner, exprs, out);
            mark_expr(*r, owner, exprs, out);
        }
        EqKind::Unconstrained(e) => mark_expr(*e, owner, exprs, out),
        EqKind::And(l, r) | EqKind::Or(l, r) | EqKind::Cat(l, r) => {
            mark_exprs(l, owner, exprs, out);
            mark_exprs(r, owner, exprs, out);
        }
        EqKind::Left(x) | EqKind::Right(x) => mark_exprs(x, owner, exprs, out),
        EqKind::Operand(_) => {}
    }
}

/// Record which constructor an expression's operand references belong to.
fn mark_expr(e: u32, owner: u32, exprs: &[m::Expr], out: &mut [u32]) {
    match exprs[e as usize] {
        m::Expr::Operand(_) => out[e as usize] = owner,
        m::Expr::Bin(_, a, b) => {
            mark_expr(a, owner, exprs, out);
            mark_expr(b, owner, exprs, out);
        }
        m::Expr::Neg(a) | m::Expr::Not(a) => mark_expr(a, owner, exprs, out),
        _ => {}
    }
}

fn remap_sem(s: &mut m::Sem, map: &[u8]) {
    for st in &mut s.body {
        remap_stmt(st, map);
    }
    for (_, b) in &mut s.named {
        for st in b {
            remap_stmt(st, map);
        }
    }
    if let Some(e) = &mut s.export {
        match e {
            m::Export::Value(x) => remap_ex(x, map),
            m::Export::Ptr { ptr, .. } => remap_ex(ptr, map),
        }
    }
}

fn remap_stmt(st: &mut m::Stmt, map: &[u8]) {
    use m::Stmt::*;
    match st {
        Assign(lv, e) => {
            remap_lv(lv, map);
            remap_ex(e, map);
        }
        Store { addr, value, .. } => {
            remap_ex(addr, map);
            remap_ex(value, map);
        }
        BitAssign(lv, _, _, e) => {
            remap_lv(lv, map);
            remap_ex(e, map);
        }
        UserOp(_, a) | Macro(_, a) => a.iter_mut().for_each(|x| remap_ex(x, map)),
        Build(i) => *i = map[*i as usize],
        CrossBuild(e, _) | GotoInd(e) | CallInd(e) | Return(e) => remap_ex(e, map),
        Goto(d) | Call(d) => remap_dest(d, map),
        If(e, d) => {
            remap_ex(e, map);
            remap_dest(d, map);
        }
        Local(..) | Delay(_) | Label(_) => {}
    }
}

fn remap_lv(lv: &mut m::Lv, map: &[u8]) {
    if let m::Lv::Op(i) = lv {
        *i = map[*i as usize];
    }
}

fn remap_dest(d: &mut m::Dest, map: &[u8]) {
    if let m::Dest::Op(i) = d {
        *i = map[*i as usize];
    }
}

fn remap_ex(e: &mut m::Ex, map: &[u8]) {
    use m::Ex::*;
    match e {
        Op(i) => *i = map[*i as usize],
        Load(_, _, x) | Un(_, x) | Sub(x, _) | Trunc(x, _) | Bits(x, _, _) | AddrOf(_, x) => {
            remap_ex(x, map)
        }
        Bin(_, a, b) => {
            remap_ex(a, map);
            remap_ex(b, map);
        }
        UserOp(_, a) | Cpool(a) => a.iter_mut().for_each(|x| remap_ex(x, map)),
        _ => {}
    }
}
