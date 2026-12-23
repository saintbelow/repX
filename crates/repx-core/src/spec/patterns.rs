//! Function-start patterns: the byte patterns Ghidra's Function Start Search
//! looks for (`Processors/*/data/patterns/*.xml`), the constraints that pick
//! a language's pattern files (`patternconstraints.xml`), and the search.
//!
//! A pattern is a sequence of bits, some of them "don't care" (`.`), with a
//! mark (the byte the actions apply to), post rules (alignment) and actions:
//! `funcstart` (a function starts here), `possiblefuncstart` (one may, if
//! nothing else claims the place), `codeboundary` and `setcontext`. Pattern
//! pairs combine every pre-pattern (what ends the code before: a return,
//! padding) with every post-pattern (a prologue) that together fix enough
//! bits. [`crate::analysis`] applies the actions as Ghidra's analyzer does.
//!
//! Ported from Ghidra 12.0.3's DittedBitSequence.java, Pattern.java,
//! PatternPairSet.java, AlignRule.java, Match.java, SequenceSearchState.java,
//! MemoryBytePatternSearcher.java, FunctionStartAnalyzer.java, Patterns.java,
//! LanguageConstraint.java, CompilerConstraint.java, DecisionTree.java and
//! DecisionNode.java (Apache-2.0); see third_party/ghidra/NOTICE.

use crate::xml::{self, Element};

/// Bits to match, and which of them matter (`mask` bit 1).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ditted {
    pub bits: Vec<u8>,
    pub mask: Vec<u8>,
}

impl Ditted {
    /// Read Ghidra's text form: `0x` hex bytes (`.` a don't-care nibble) or
    /// eight binary digits a byte (`.` a don't-care bit), white space between
    /// groups, `#` to the end of a line a comment, and `*` marking a byte.
    /// Returns the sequence and the marked offset.
    pub fn parse(text: &str) -> Result<(Ditted, Option<usize>), String> {
        let c: Vec<char> = text.chars().collect();
        let at = |i: usize| c.get(i).copied().ok_or("a ditted sequence ends early");
        let mut d = Ditted::default();
        let mut mark = None;
        // -1 looking for a group, -2 in a comment, 0 hex, 1 binary.
        let mut mode = -1i32;
        let mut i = 0;
        while i < c.len() {
            let c1 = c[i];
            if mode == -2 && c1 != '\n' {
                i += 1;
                continue;
            }
            if c1.is_whitespace() {
                mode = -1;
                i += 1;
                continue;
            }
            if c1 == '#' {
                mode = -2;
                i += 1;
                continue;
            }
            if mode == -1 {
                if c1 == '0' {
                    if at(i + 1)? == 'x' {
                        mode = 0;
                        i += 2;
                        continue;
                    }
                } else if c1 == '*' {
                    mark = Some(d.bits.len());
                    i += 1;
                    continue;
                } else if c1 == '1' || c1 == '.' {
                    mode = 1;
                } else {
                    return Err(format!("{c1:?} in a ditted sequence"));
                }
            }
            if mode == 0 {
                let c2 = at(i + 1)?;
                i += 2;
                let (mut val, mut mask) = (0u8, 0xffu8);
                let nib = |ch: char| ch.to_digit(16).map(|v| v as u8).ok_or("not a hex digit");
                if c1 == '.' {
                    mask ^= 0xf0;
                } else {
                    val = nib(c1)? << 4;
                }
                if c2 == '.' {
                    mask ^= 0x0f;
                } else {
                    val |= nib(c2)?;
                }
                d.bits.push(val);
                d.mask.push(mask);
            } else {
                let (mut val, mut mask) = (0u8, 0u8);
                for j in 0..8 {
                    let ch = at(i + j)?;
                    val <<= 1;
                    mask <<= 1;
                    match ch {
                        '0' => mask |= 1,
                        '.' => {}
                        _ => {
                            val |= 1;
                            mask |= 1;
                        }
                    }
                }
                i += 8;
                d.bits.push(val);
                d.mask.push(mask);
            }
            if d.bits.len() > 4096 {
                return Err("a ditted sequence is too long".into());
            }
        }
        Ok((d, mark))
    }

    /// Bits that must match.
    pub fn fixed_bits(&self) -> u32 {
        self.mask.iter().map(|m| m.count_ones()).sum()
    }

    pub fn len(&self) -> usize {
        self.bits.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bits.is_empty()
    }

    fn concat(&self, o: &Ditted) -> Ditted {
        let mut d = self.clone();
        d.bits.extend_from_slice(&o.bits);
        d.mask.extend_from_slice(&o.mask);
        d
    }

    /// Whether the bytes at `at` match.
    pub fn matches(&self, bytes: &[u8], at: usize) -> bool {
        let Some(b) = at
            .checked_add(self.bits.len())
            .and_then(|end| bytes.get(at..end))
        else {
            return false;
        };
        b.iter()
            .zip(self.bits.iter().zip(&self.mask))
            .all(|(x, (v, m))| x & m == *v)
    }
}

/// Where the code before a function start must end, for a pattern to apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum After {
    /// A function ends right before it.
    Function,
    /// An instruction ends right before it.
    Instruction,
    /// Defined data ends right before it.
    Data,
    /// Only pointers in data refer to it.
    Ptr,
    /// An instruction or data ends right before it, or pointers refer to it.
    Defined,
}

/// The checks and effects of a `funcstart` or `possiblefuncstart`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Start {
    pub after: Option<After>,
    /// Instructions that must decode from the start: 0 none, -1 a whole
    /// valid subroutine.
    pub valid_code_min: i32,
    /// Instructions to check at most; -1 no limit.
    pub valid_code_max: i32,
    /// The instructions checked must follow each other.
    pub contiguous: bool,
    /// Must already be a function (the pattern only labels or marks it).
    pub valid_function: bool,
    pub label: Option<String>,
    pub thunk: bool,
    pub noreturn: bool,
    /// The memory block's name must match this (a Java regular expression).
    pub section: Option<String>,
}

/// What a pattern does where it matches.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    FuncStart(Start),
    PossibleFuncStart(Start),
    CodeBoundary,
    SetContext(String, u64),
}

/// A pattern's alignment rule: the matched address plus `mark` has its low
/// `bits` bits clear.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Align {
    pub mark: i64,
    pub mask: u64,
}

/// One pattern.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern {
    pub seq: Ditted,
    /// Offset of the byte the actions apply to.
    pub mark: usize,
    pub align: Vec<Align>,
    pub actions: Vec<Action>,
}

fn start(e: &Element) -> Result<Start, String> {
    let mut s = Start {
        valid_code_max: -1,
        contiguous: true,
        ..Start::default()
    };
    for (k, v) in &e.attrs {
        match k.to_lowercase().as_str() {
            "after" => {
                s.after = Some(if v.starts_with("func") {
                    After::Function
                } else if v.starts_with("inst") {
                    After::Instruction
                } else if v.starts_with("data") {
                    After::Data
                } else if v.starts_with("ptr") {
                    After::Ptr
                } else if v.starts_with("def") {
                    After::Defined
                } else {
                    return Err(format!("after={v:?}"));
                })
            }
            "validcode" => {
                if v == "0" || v == "false" {
                    s.valid_code_min = 0;
                } else if v.eq_ignore_ascii_case("true") || v.eq_ignore_ascii_case("subroutine") {
                    s.valid_code_min = -1;
                } else if v.eq_ignore_ascii_case("function") {
                    s.valid_function = true;
                    s.valid_code_min = 0;
                } else {
                    s.valid_code_min = v.trim().parse().map_err(|_| format!("validcode={v:?}"))?;
                }
                if s.valid_code_max == -1 {
                    s.valid_code_max = s.valid_code_min;
                }
            }
            "validcodemax" => {
                s.valid_code_max = v
                    .trim()
                    .parse()
                    .map_err(|_| format!("validcodemax={v:?}"))?;
                if s.valid_code_min == 0 {
                    s.valid_code_min = -1;
                }
            }
            "contiguous" => s.contiguous = !v.eq_ignore_ascii_case("false"),
            "label" => s.label = Some(v.clone()),
            "thunk" => s.thunk = true,
            "section" => s.section = Some(v.clone()),
            "noreturn" => s.noreturn = true,
            other => return Err(format!("{other}= in <{}>", e.name)),
        }
    }
    Ok(s)
}

/// The rules and actions after a pattern's `<data>`.
fn rules_and_actions(
    e: &Element,
    align: &mut Vec<Align>,
    actions: &mut Vec<Action>,
) -> Result<(), String> {
    for c in e.elements().filter(|c| c.name != "data") {
        match c.name.as_str() {
            "align" => {
                let mark = super::ldefs::int(c.attr("mark").unwrap_or("0")).ok_or("align mark")?;
                let bits = super::ldefs::int(c.attr("bits").unwrap_or("0"))
                    .filter(|b| (0..64).contains(b))
                    .ok_or("align bits")?;
                align.push(Align {
                    mark,
                    mask: (1u64 << bits) - 1,
                });
            }
            "funcstart" => actions.push(Action::FuncStart(start(c)?)),
            "possiblefuncstart" => actions.push(Action::PossibleFuncStart(start(c)?)),
            "codeboundary" => actions.push(Action::CodeBoundary),
            "setcontext" => actions.push(Action::SetContext(
                c.attr("name").ok_or("setcontext name")?.to_string(),
                super::ldefs::int(c.attr("value").ok_or("setcontext value")?)
                    .ok_or("setcontext value")? as u64,
            )),
            other => return Err(format!("<{other}> in a pattern")),
        }
    }
    Ok(())
}

/// Read a pattern file: its `<pattern>`s and `<patternpairs>`, in order.
pub fn read(text: &str) -> Result<Vec<Pattern>, String> {
    let root = xml::parse(text)?;
    if root.name != "patternlist" {
        return Err(format!("<{}> isn't <patternlist>", root.name));
    }
    let mut out = Vec::new();
    for e in root.elements() {
        if e.name == "patternpairs" {
            pairs(e, &mut out)?;
            continue;
        }
        let data = e.child("data").ok_or("a pattern has no <data>")?;
        let (seq, m) = Ditted::parse(&data.text())?;
        let mut mark = e
            .attr("mark")
            .and_then(super::ldefs::int)
            .map_or(0, |v| v.max(0) as usize);
        if let Some(m) = m {
            mark = m;
        }
        let mut p = Pattern {
            seq,
            mark,
            align: Vec::new(),
            actions: Vec::new(),
        };
        rules_and_actions(e, &mut p.align, &mut p.actions)?;
        out.push(p);
    }
    Ok(out)
}

fn pairs(e: &Element, out: &mut Vec<Pattern>) -> Result<(), String> {
    let num = |k: &str| super::ldefs::int(e.attr(k).unwrap_or("0")).ok_or(format!("{k}"));
    let total = num("totalbits")? as i64;
    let postbits = num("postbits")? as i64;
    let pre: Vec<Ditted> = e
        .child("prepatterns")
        .ok_or("<patternpairs> has no <prepatterns>")?
        .all("data")
        .map(|d| Ditted::parse(&d.text()).map(|x| x.0))
        .collect::<Result<_, _>>()?;
    let mut post: Vec<Pattern> = Vec::new();
    for pp in e.all("postpatterns") {
        let mut align = Vec::new();
        let mut actions = Vec::new();
        rules_and_actions(pp, &mut align, &mut actions)?;
        for d in pp.all("data") {
            let (seq, _) = Ditted::parse(&d.text())?;
            if i64::from(seq.fixed_bits()) >= postbits {
                post.push(Pattern {
                    seq,
                    mark: 0,
                    align: align.clone(),
                    actions: actions.clone(),
                });
            }
        }
    }
    for p in &post {
        let postcheck = i64::from(p.seq.fixed_bits());
        if postcheck < postbits {
            continue;
        }
        for q in &pre {
            if i64::from(q.fixed_bits()) + postcheck < total {
                continue;
            }
            out.push(Pattern {
                seq: q.concat(&p.seq),
                mark: q.len(),
                align: p.align.clone(),
                actions: p.actions.clone(),
            });
        }
    }
    Ok(())
}

/// Whether a `<language id=...>` constraint holds: `:`-separated fields,
/// `*` matching any one.
fn language_matches(pattern: &str, id: &str) -> bool {
    let a: Vec<&str> = pattern.split(':').filter(|s| !s.is_empty()).collect();
    let b: Vec<&str> = id.split(':').filter(|s| !s.is_empty()).collect();
    a.len() == b.len() && a.iter().zip(&b).all(|(x, y)| *x == "*" || x == y)
}

fn holds(e: &Element, language: &str, compiler: &str) -> Option<bool> {
    match e.name.as_str() {
        "language" => Some(e.attr("id").is_some_and(|p| language_matches(p, language))),
        "compiler" => {
            let id = e.attr("id");
            let name = e.attr("name");
            if id.is_none() && name.is_none() {
                return Some(false);
            }
            Some(id.map_or(true, |i| i == compiler) && name.map_or(true, |n| n.contains(compiler)))
        }
        _ => None,
    }
}

fn decide(
    e: &Element,
    language: &str,
    compiler: &str,
    out: &mut Vec<String>,
    depth: usize,
) -> bool {
    if depth > 32 {
        return false;
    }
    let mut found = false;
    for c in e.elements() {
        if holds(c, language, compiler) == Some(true) {
            found |= decide(c, language, compiler, out, depth + 1);
        }
    }
    if !found {
        if let Some(f) = e.child("patternfile") {
            out.push(f.text().trim().to_string());
            found = true;
        }
    }
    found
}

/// The pattern files a constraints file names for a language and compiler.
pub fn files_in(constraints: &str, language: &str, compiler: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(root) = xml::parse(constraints) {
        decide(&root, language, compiler, &mut out, 0);
    }
    out
}

/// Every pattern for a language and compiler, from all bundled constraint
/// files (`patternconstraints.xml`, or `prepatternconstraints.xml` for the
/// search Ghidra runs before disassembly), in Ghidra's order.
pub fn for_language(language: &str, compiler: &str, pre: bool) -> Vec<Pattern> {
    let want = if pre {
        "prepatternconstraints.xml"
    } else {
        "patternconstraints.xml"
    };
    let mut out = Vec::new();
    let dirs: Vec<&str> = super::paths()
        .filter(|p| p.ends_with(&format!("/data/patterns/{want}")))
        .collect();
    for c in dirs {
        let Some(text) = super::file(c) else { continue };
        for f in files_in(text, language, compiler) {
            // Ghidra looks for the file in every patterns folder.
            let found = super::paths()
                .filter(|p| p.contains("/data/patterns/"))
                .find(|p| p.rsplit('/').next() == Some(f.as_str()));
            if let Some(text) = found.and_then(super::file) {
                if let Ok(p) = read(text) {
                    out.extend(p);
                }
            }
        }
    }
    out
}

/// A match: the pattern's index, and the address where it starts and where
/// its mark is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Match {
    pub pattern: usize,
    pub start: u64,
    pub mark: u64,
}

/// Every place the patterns match in `bytes` (loaded at `base`) whose
/// alignment rules hold, in the order Ghidra's search reports them: by
/// address, then shorter patterns first, then in pattern order.
pub fn search(patterns: &[Pattern], bytes: &[u8], base: u64) -> Vec<Match> {
    // Patterns by the values their first byte can take.
    let mut first: Vec<Vec<usize>> = vec![Vec::new(); 256];
    for (i, p) in patterns.iter().enumerate() {
        if p.seq.is_empty() {
            continue;
        }
        for (b, list) in first.iter_mut().enumerate() {
            if b as u8 & p.seq.mask[0] == p.seq.bits[0] {
                list.push(i);
            }
        }
    }
    for list in &mut first {
        list.sort_by_key(|&i| (patterns[i].seq.len(), i));
    }
    let mut out = Vec::new();
    for (off, &b) in bytes.iter().enumerate() {
        for &i in &first[b as usize] {
            let p = &patterns[i];
            if !p.seq.matches(bytes, off) {
                continue;
            }
            let start = base.wrapping_add(off as u64);
            if p.align
                .iter()
                .all(|a| start.wrapping_add(a.mark as u64) & a.mask == 0)
            {
                out.push(Match {
                    pattern: i,
                    start,
                    mark: start.wrapping_add(p.mark as u64),
                });
            }
        }
    }
    out
}
