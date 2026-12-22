//! Instruction patterns: mask/value blocks over the instruction stream and
//! the context, combined the way Ghidra's `TokenPattern` combines them
//! (`&`, `|`, `;`, `...`, and the common sub-pattern of a subtable).

/// A mask/value pair over bytes. Empty means "matches anything".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Block {
    pub mask: Vec<u8>,
    pub val: Vec<u8>,
}

impl Block {
    fn normalize(mut self) -> Block {
        for (v, m) in self.val.iter_mut().zip(&self.mask) {
            *v &= *m;
        }
        while self.mask.last() == Some(&0) {
            self.mask.pop();
        }
        self.val.truncate(self.mask.len());
        self
    }

    fn get(&self, i: usize) -> (u8, u8) {
        (
            self.mask.get(i).copied().unwrap_or(0),
            self.val.get(i).copied().unwrap_or(0),
        )
    }

    pub fn always(&self) -> bool {
        self.mask.is_empty()
    }

    fn shift(&self, n: usize) -> Block {
        if self.always() || n == 0 {
            return self.clone();
        }
        let mut mask = vec![0; n];
        mask.extend_from_slice(&self.mask);
        let mut val = vec![0; n];
        val.extend_from_slice(&self.val);
        Block { mask, val }
    }

    /// Both patterns at once; `None` if they contradict.
    fn intersect(&self, b: &Block) -> Option<Block> {
        let n = self.mask.len().max(b.mask.len());
        let mut r = Block {
            mask: Vec::with_capacity(n),
            val: Vec::with_capacity(n),
        };
        for i in 0..n {
            let (m1, v1) = self.get(i);
            let (m2, v2) = b.get(i);
            let common = m1 & m2;
            if common & v1 != common & v2 {
                return None;
            }
            r.mask.push(m1 | m2);
            r.val.push((m1 & v1) | (m2 & v2));
        }
        Some(r.normalize())
    }

    /// The bits both fix to the same value.
    fn common(&self, b: &Block) -> Block {
        let n = self.mask.len().max(b.mask.len());
        let mut r = Block::default();
        for i in 0..n {
            let (m1, v1) = self.get(i);
            let (m2, v2) = b.get(i);
            let m = m1 & m2 & !(v1 ^ v2);
            r.mask.push(m);
            r.val.push(v1 & v2 & m);
        }
        r.normalize()
    }

    /// Every bit `b` fixes, `self` fixes to the same value.
    pub fn specializes(&self, b: &Block) -> bool {
        (0..b.mask.len()).all(|i| {
            let (m1, v1) = self.get(i);
            let (m2, v2) = b.get(i);
            m1 & m2 == m2 && v1 & m2 == v2 & m2
        })
    }

    pub fn identical(&self, b: &Block) -> bool {
        self == b
    }
}

/// One alternative: context and instruction constraints together.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dis {
    pub ctx: Block,
    pub ins: Block,
}

impl Dis {
    fn always(&self) -> bool {
        self.ctx.always() && self.ins.always()
    }
    pub fn specializes(&self, b: &Dis) -> bool {
        self.ins.specializes(&b.ins) && self.ctx.specializes(&b.ctx)
    }
    pub fn identical(&self, b: &Dis) -> bool {
        self == b
    }
}

/// A disjunction of alternatives; no alternatives means it never matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern {
    pub alts: Vec<Dis>,
}

impl Pattern {
    pub fn always() -> Pattern {
        Pattern {
            alts: vec![Dis::default()],
        }
    }

    fn shift_ins(&self, n: usize) -> Pattern {
        Pattern {
            alts: self
                .alts
                .iter()
                .map(|d| Dis {
                    ctx: d.ctx.clone(),
                    ins: d.ins.shift(n),
                })
                .collect(),
        }
    }

    /// `self` and `b`, with `b`'s instruction bits `sa` bytes later (or
    /// `self`'s `-sa` bytes later when `sa` is negative).
    fn and(&self, b: &Pattern, sa: i32) -> Pattern {
        let (a, b) = if sa < 0 {
            (self.shift_ins(-sa as usize), b.clone())
        } else {
            (self.clone(), b.shift_ins(sa as usize))
        };
        let mut alts = Vec::new();
        for x in &a.alts {
            for y in &b.alts {
                if let (Some(ctx), Some(ins)) = (x.ctx.intersect(&y.ctx), x.ins.intersect(&y.ins)) {
                    alts.push(Dis { ctx, ins });
                }
            }
        }
        Pattern { alts }.simplify()
    }

    fn or(&self, b: &Pattern, sa: i32) -> Pattern {
        let (a, b) = if sa < 0 {
            (self.shift_ins(-sa as usize), b.clone())
        } else {
            (self.clone(), b.shift_ins(sa as usize))
        };
        let mut alts = a.alts;
        alts.extend(b.alts);
        Pattern { alts }.simplify()
    }

    fn common(&self, b: &Pattern, sa: i32) -> Pattern {
        let (a, b) = if sa < 0 {
            (self.shift_ins(-sa as usize), b.clone())
        } else {
            (self.clone(), b.shift_ins(sa as usize))
        };
        let mut all = a.alts.iter().chain(&b.alts);
        let Some(first) = all.next() else {
            return Pattern::always();
        };
        let mut r = first.clone();
        for d in all {
            r = Dis {
                ctx: r.ctx.common(&d.ctx),
                ins: r.ins.common(&d.ins),
            };
        }
        Pattern { alts: vec![r] }
    }

    /// Like Ghidra's `simplifyClone`: an alternative that always matches
    /// makes the whole disjunction always match.
    fn simplify(self) -> Pattern {
        if self.alts.len() > 1 && self.alts.iter().any(Dis::always) {
            return Pattern::always();
        }
        self
    }

    pub fn always_false(&self) -> bool {
        self.alts.is_empty()
    }

    fn always_ins(&self) -> bool {
        self.alts.iter().all(|d| d.ins.always())
    }
}

/// A pattern with the tokens it spans and its ellipses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TokPat {
    pub pat: Pattern,
    /// Token ids with their sizes in bytes.
    pub toks: Vec<(u16, u8)>,
    pub left: bool,
    pub right: bool,
}

impl Default for TokPat {
    fn default() -> Self {
        TokPat {
            pat: Pattern::always(),
            toks: Vec::new(),
            left: false,
            right: false,
        }
    }
}

impl TokPat {
    pub fn token(tok: u16, size: u8) -> TokPat {
        TokPat {
            toks: vec![(tok, size)],
            ..TokPat::default()
        }
    }

    /// `field = value` for a token field.
    pub fn field(tok: u16, size: u8, big: bool, lo: u32, hi: u32, value: i64) -> TokPat {
        let n = size as usize;
        let mut b = Block {
            mask: vec![0; n],
            val: vec![0; n],
        };
        for bit in lo..=hi {
            let byte = if big {
                n - 1 - (bit / 8) as usize
            } else {
                (bit / 8) as usize
            };
            let m = 1u8 << (bit % 8);
            b.mask[byte] |= m;
            if (value >> (bit - lo)) & 1 != 0 {
                b.val[byte] |= m;
            }
        }
        TokPat {
            pat: Pattern {
                alts: vec![Dis {
                    ctx: Block::default(),
                    ins: b.normalize(),
                }],
            },
            toks: vec![(tok, size)],
            left: false,
            right: false,
        }
    }

    /// `field = value` for a context field; bits count from the most
    /// significant bit of the context.
    pub fn context(start: u32, end: u32, value: i64) -> TokPat {
        let n = (end / 8 + 1) as usize;
        let mut b = Block {
            mask: vec![0; n],
            val: vec![0; n],
        };
        for k in start..=end {
            let m = 0x80u8 >> (k % 8);
            b.mask[(k / 8) as usize] |= m;
            if (value >> (end - k)) & 1 != 0 {
                b.val[(k / 8) as usize] |= m;
            }
        }
        TokPat {
            pat: Pattern {
                alts: vec![Dis {
                    ctx: b.normalize(),
                    ins: Block::default(),
                }],
            },
            ..TokPat::default()
        }
    }

    pub fn min_len(&self) -> u32 {
        self.toks.iter().map(|t| t.1 as u32).sum()
    }

    /// Ghidra's `resolveTokens`: how far `b` is shifted against `a`, and the
    /// combined token list and ellipses.
    fn resolve(a: &TokPat, b: &TokPat) -> Result<(i32, TokPat), String> {
        let mut res = TokPat {
            pat: Pattern::always(),
            toks: Vec::new(),
            left: false,
            right: false,
        };
        let min = a.toks.len().min(b.toks.len());
        if min == 0 {
            if a.toks.is_empty() && !a.left && !a.right {
                res.toks = b.toks.clone();
                res.left = b.left;
                res.right = b.right;
                return Ok((0, res));
            }
            if b.toks.is_empty() && !b.left && !b.right {
                res.toks = a.toks.clone();
                res.left = a.left;
                res.right = a.right;
                return Ok((0, res));
            }
        }
        let mut reverse = false;
        if a.left {
            reverse = true;
            if b.right {
                return Err("right/left ellipsis".into());
            } else if b.left {
                res.left = true;
            } else if a.toks.len() != min {
                return Err("mismatched pattern sizes".into());
            } else if a.toks.len() == b.toks.len() {
                return Err("pattern size cannot vary (missing '...'?)".into());
            }
        } else if a.right {
            if b.left {
                return Err("left/right ellipsis".into());
            } else if b.right {
                res.right = true;
            } else if a.toks.len() != min {
                return Err("mismatched pattern sizes".into());
            } else if a.toks.len() == b.toks.len() {
                return Err("pattern size cannot vary (missing '...'?)".into());
            }
        } else if b.left {
            reverse = true;
            if b.toks.len() != min {
                return Err("mismatched pattern sizes".into());
            } else if a.toks.len() == b.toks.len() {
                return Err("pattern size cannot vary (missing '...'?)".into());
            }
        } else if b.right {
            if b.toks.len() != min {
                return Err("mismatched pattern sizes".into());
            } else if a.toks.len() == b.toks.len() {
                return Err("pattern size cannot vary (missing '...'?)".into());
            }
        } else if b.toks.len() != a.toks.len() {
            return Err(format!(
                "mismatched pattern sizes -- {} != {}",
                b.toks.len(),
                a.toks.len()
            ));
        }
        let mut sa = 0i32;
        if reverse {
            for i in 0..min {
                if a.toks[a.toks.len() - 1 - i].0 != b.toks[b.toks.len() - 1 - i].0 {
                    return Err("mismatched tokens when combining patterns".into());
                }
            }
            let longer = if a.toks.len() <= b.toks.len() { b } else { a };
            for i in min..longer.toks.len() {
                sa += longer.toks[longer.toks.len() - 1 - i].1 as i32;
            }
            if a.toks.len() < b.toks.len() {
                sa = -sa;
            }
        } else {
            for i in 0..min {
                if a.toks[i].0 != b.toks[i].0 {
                    return Err("mismatched tokens when combining patterns".into());
                }
            }
        }
        res.toks = if a.toks.len() <= b.toks.len() {
            b.toks.clone()
        } else {
            a.toks.clone()
        };
        Ok((sa, res))
    }

    pub fn and(&self, b: &TokPat) -> Result<TokPat, String> {
        let (sa, mut r) = TokPat::resolve(self, b)?;
        r.pat = self.pat.and(&b.pat, sa);
        Ok(r)
    }

    pub fn or(&self, b: &TokPat) -> Result<TokPat, String> {
        let (sa, mut r) = TokPat::resolve(self, b)?;
        r.pat = self.pat.or(&b.pat, sa);
        Ok(r)
    }

    pub fn cat(&self, b: &TokPat) -> Result<TokPat, String> {
        let mut r = TokPat {
            pat: Pattern::always(),
            toks: self.toks.clone(),
            left: self.left,
            right: self.right,
        };
        let sa;
        if self.right || b.left {
            if self.right && !b.pat.always_ins() {
                return Err("interior ellipsis in pattern".into());
            }
            if b.left {
                if !self.pat.always_ins() {
                    return Err("interior ellipsis in pattern".into());
                }
                r.left = true;
            }
            sa = 0;
        } else {
            sa = self.min_len() as i32;
            r.toks.extend_from_slice(&b.toks);
            r.right = b.right;
        }
        if r.left && r.right {
            return Err("double ellipsis in pattern".into());
        }
        r.pat = self.pat.and(&b.pat, sa);
        Ok(r)
    }

    /// What every constructor of a subtable agrees on.
    pub fn common(&self, b: &TokPat) -> Result<TokPat, String> {
        let mut r = TokPat {
            pat: Pattern::always(),
            toks: Vec::new(),
            left: self.left || b.left,
            right: self.right || b.right,
        };
        let reverse = self.left || b.left;
        if reverse && (self.right || b.right) {
            return Err("right/left ellipsis in common sub-pattern".into());
        }
        let min = self.toks.len().min(b.toks.len());
        let max = self.toks.len().max(b.toks.len());
        let mut i = 0;
        if reverse {
            while i < min {
                let t = self.toks[self.toks.len() - 1 - i];
                if t.0 != b.toks[b.toks.len() - 1 - i].0 {
                    break;
                }
                r.toks.insert(0, t);
                i += 1;
            }
            if i < max {
                r.left = true;
            }
        } else {
            while i < min {
                let t = self.toks[i];
                if t.0 != b.toks[i].0 {
                    break;
                }
                r.toks.push(t);
                i += 1;
            }
            if i < max {
                r.right = true;
            }
        }
        r.pat = self.pat.common(&b.pat, 0);
        Ok(r)
    }
}
