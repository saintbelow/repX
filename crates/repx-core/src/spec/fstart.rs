//! Ghidra's Function Start Search, applied to repX's analysis: after the
//! functions reachable from symbols, entry points and calls are explored,
//! the language's patterns are searched for in the executable bytes no
//! function covers, and their actions decide which become functions.
//!
//! A `funcstart` makes a function where its checks pass: the memory block's
//! name (`section`), what ends right before it (`after`: a function, an
//! instruction, data, or only pointers referring to it), and how many valid
//! instructions follow (`validcode`). A `possiblefuncstart` does the same,
//! but only after the definite ones are made, and only where no function
//! has taken the place since. Patterns that require a function already
//! there (`validcode="function"`) name it (`label`) or mark it as never
//! returning. `setcontext` patterns apply where their mode (ARM's `TMode`)
//! is the program's.
//!
//! repX keeps no listing of defined data, so "defined data right before"
//! is read as data the code reads or points at, ending right before. The
//! search runs over the gaps between functions; Ghidra searches whole
//! blocks, but its actions only create functions in such gaps.
//!
//! Ported from Ghidra 12.0.3's FunctionStartAnalyzer.java (with its
//! FunctionStartAction, PossibleFunctionStartAction, ContextAction and
//! PossibleDelayedFunctionCreator) and PseudoDisassembler.java's checks
//! (Apache-2.0); see third_party/ghidra/NOTICE.

use super::patterns::{self, Action, After, Pattern, Start};
use crate::analysis::{Analysis, RefKind};
use crate::disasm::{self, Flow};
use crate::image::Image;
use crate::Arch;

/// What the search found, before it is applied.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Found {
    /// Ghidra's language and compiler for the program.
    pub language: Option<(&'static str, &'static str)>,
    pub patterns: usize,
    /// Functions a `funcstart` makes.
    pub starts: Vec<u64>,
    /// Functions a `possiblefuncstart` makes, if nothing takes the place.
    pub possible: Vec<u64>,
    /// Names patterns give functions.
    pub labels: Vec<(u64, String)>,
    /// Functions patterns say never return.
    pub noreturn: Vec<u64>,
}

/// Ghidra's language and compiler for an image, by its loader's opinions.
pub fn language_of(image: &Image) -> Option<(&'static str, &'static str)> {
    super::for_file(&image.data, &image.program)
}

/// The patterns for an image, by its language and compiler.
pub fn patterns_for(image: &Image) -> (Option<(&'static str, &'static str)>, Vec<Pattern>) {
    let lang = language_of(image);
    let pats = lang
        .map(|(l, c)| patterns::for_language(l, c, false))
        .unwrap_or_default();
    (lang, pats)
}

/// Instruction alignment, as the languages' SLEIGH specifications give it.
fn alignment(arch: Arch) -> u64 {
    match arch {
        Arch::AArch64
        | Arch::Mips
        | Arch::MipsEl
        | Arch::Mips64
        | Arch::Mips64El
        | Arch::PowerPc
        | Arch::PowerPcLe
        | Arch::PowerPc64
        | Arch::PowerPc64Le
        | Arch::Sparc
        | Arch::Sparc64
        | Arch::LoongArch32
        | Arch::LoongArch64 => 4,
        Arch::Arm | Arch::ArmBe | Arch::Thumb | Arch::ThumbBe | Arch::RiscV32 | Arch::RiscV64 => 2,
        Arch::SuperH | Arch::SuperHLe | Arch::M68k | Arch::Msp430 | Arch::Avr => 2,
        _ => 1,
    }
}

/// The program's value of a context variable a pattern sets, where repX
/// knows it: ARM's Thumb mode.
fn mode_of(arch: Arch, name: &str) -> Option<u64> {
    match (arch, name) {
        (Arch::Thumb | Arch::ThumbBe, "TMode" | "ISA_MODE") => Some(1),
        (Arch::Arm | Arch::ArmBe, "TMode" | "ISA_MODE") => Some(0),
        _ => None,
    }
}

/// Code covered by functions: sorted, merged `(start, end, function)`.
struct Cover {
    spans: Vec<(u64, u64, u64)>,
}

impl Cover {
    fn new(a: &Analysis) -> Cover {
        let mut spans: Vec<(u64, u64, u64)> = a
            .functions
            .values()
            .flat_map(|f| f.blocks.iter().map(move |b| (b.start, b.end, f.addr)))
            .filter(|s| s.0 < s.1)
            .collect();
        spans.sort_unstable();
        Cover { spans }
    }

    /// The function whose code holds `va`.
    fn at(&self, va: u64) -> Option<u64> {
        let i = self.spans.partition_point(|s| s.0 <= va);
        self.spans[..i]
            .iter()
            .rev()
            .take(64)
            .find(|s| va < s.1)
            .map(|s| s.2)
    }

    /// Gaps no function covers in `[lo, hi)`.
    fn gaps(&self, lo: u64, hi: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut at = lo;
        let first = self.spans.partition_point(|s| s.1 <= lo);
        for s in &self.spans[first..] {
            if s.0 >= hi {
                break;
            }
            if s.0 > at {
                out.push((at, s.0.min(hi)));
            }
            at = at.max(s.1);
            if at >= hi {
                break;
            }
        }
        if at < hi {
            out.push((at, hi));
        }
        out
    }
}

/// Valid instructions from `va`, falling through: how many decode before
/// control leaves or the limit is reached, and whether any byte failed.
fn valid_run(image: &Image, va: u64, max: usize) -> (usize, bool) {
    let mut at = va;
    for n in 0..max {
        let b = image.bytes(at);
        let Some(i) = disasm::decode(image.arch(), b, at) else {
            return (n, false);
        };
        at = i.next();
        if matches!(i.flow, Flow::Return | Flow::Jump | Flow::Stop) {
            return (n + 1, true);
        }
    }
    (max, true)
}

struct State<'a> {
    a: &'a Analysis,
    cover: Cover,
    align: u64,
    word: u64,
}

impl State<'_> {
    fn region_start(&self, va: u64) -> bool {
        self.a.image.region(va).map_or(true, |r| r.va == va)
            || va == 0
            || self.a.image.region(va - 1).is_none()
    }

    /// Only pointers in data refer to `va` (no calls, jumps, reads, writes).
    fn pure_data_refs(&self, va: u64) -> bool {
        let refs = self.a.xrefs_to(va);
        !refs.is_empty()
            && refs
                .iter()
                .all(|r| matches!(r.kind, RefKind::Address | RefKind::Pointer))
    }

    /// Data the code reads or points at ends right before `va`.
    fn data_before(&self, va: u64) -> bool {
        let w = self.word;
        (1..=w).any(|back| {
            va.checked_sub(back).is_some_and(|t| {
                back <= w
                    && self
                        .a
                        .xrefs_to(t)
                        .iter()
                        .any(|r| !matches!(r.kind, RefKind::Call | RefKind::TailCall))
                    && !self.a.functions.contains_key(&t)
            })
        })
    }

    /// Ghidra's `checkAlreadyInFunctionAbove`.
    fn in_function_above(&self, va: u64) -> bool {
        let Some(prev) = va.checked_sub(1) else {
            return false;
        };
        match self.cover.at(prev) {
            Some(f) => self.cover.at(va) == Some(f),
            None => self
                .a
                .xrefs_to(va)
                .iter()
                .any(|r| !matches!(r.kind, RefKind::Address | RefKind::Pointer)),
        }
    }

    /// Ghidra's `checkAfterName`.
    fn after_ok(&self, s: &Start, va: u64) -> bool {
        let Some(after) = s.after else {
            return true;
        };
        if self.region_start(va) {
            return true;
        }
        let prev = va - 1;
        match after {
            After::Function => self.cover.at(prev).is_some() && !self.in_function_above(va),
            After::Instruction => self.cover.at(prev).is_some(),
            After::Data => self.data_before(va),
            After::Ptr => self.pure_data_refs(va),
            After::Defined => {
                if self.cover.at(prev).is_some() {
                    !self.in_function_above(va)
                } else {
                    self.data_before(va) || self.pure_data_refs(va)
                }
            }
        }
    }

    /// Ghidra's `checkPreRequisites`, for a start where no function is.
    fn checks(&self, s: &Start, va: u64) -> bool {
        if let Some(re) = &s.section {
            let name = self.a.image.region(va).map_or("", |r| r.name.as_str());
            match crate::regex::Regex::new(&format!("^(?:{re})$"), false) {
                Ok(r) if r.is_match(name) => {}
                _ => return false,
            }
        }
        if s.valid_function {
            return false;
        }
        if !self.after_ok(s, va) {
            return false;
        }
        match s.valid_code_min {
            0 => true,
            -1 => {
                let max = if s.valid_code_max > 0 {
                    s.valid_code_max as usize
                } else {
                    4096
                };
                valid_run(&self.a.image, va, max).1
            }
            n => {
                let max = s.valid_code_max.max(n).max(1) as usize;
                let (count, ok) = valid_run(&self.a.image, va, max);
                ok && count >= n.max(0) as usize
            }
        }
    }
}

/// Search an analyzed program for function starts with its language's
/// patterns.
pub fn search(a: &Analysis, pats: &[Pattern]) -> Found {
    let image = &a.image;
    let mut found = Found {
        patterns: pats.len(),
        ..Found::default()
    };
    if pats.is_empty() {
        return found;
    }
    let arch = image.arch();
    let st = State {
        a,
        cover: Cover::new(a),
        align: alignment(arch),
        word: image.ptr_size().max(4) as u64,
    };
    // Patterns that apply where their mode (TMode) is the program's.
    let mode_ok = |p: &Pattern| {
        p.actions.iter().all(|act| match act {
            Action::SetContext(n, v) => mode_of(arch, n).map_or(true, |m| m == *v),
            _ => true,
        })
    };
    // Patterns that only mark functions already there.
    for f in a.functions.values() {
        for p in pats.iter().filter(|p| mode_ok(p)) {
            let Some(start) = f.addr.checked_sub(p.mark as u64) else {
                continue;
            };
            let b = image.bytes(start);
            if !p.seq.matches(b, 0)
                || !p
                    .align
                    .iter()
                    .all(|r| start.wrapping_add(r.mark as u64) & r.mask == 0)
            {
                continue;
            }
            for act in &p.actions {
                let (Action::FuncStart(s) | Action::PossibleFuncStart(s)) = act else {
                    continue;
                };
                if !s.valid_function {
                    continue;
                }
                if let Some(l) = &s.label {
                    found.labels.push((f.addr, l.clone()));
                }
                if s.noreturn {
                    found.noreturn.push(f.addr);
                }
            }
        }
    }
    // Patterns that make functions, over the gaps between functions.
    for r in image.regions.iter().filter(|r| r.code) {
        let end = r.va + r.len as u64;
        for (lo, hi) in st.cover.gaps(r.va, end) {
            let from = lo.saturating_sub(64).max(r.va);
            let bytes = image.bytes(from);
            let n = ((hi - from) as usize).min(bytes.len());
            for m in patterns::search(pats, &bytes[..n], from) {
                if m.mark < lo || m.mark >= hi || m.mark % st.align != 0 {
                    continue;
                }
                let p = &pats[m.pattern];
                if !mode_ok(p) {
                    continue;
                }
                for act in &p.actions {
                    match act {
                        Action::FuncStart(s) if st.checks(s, m.mark) => {
                            found.starts.push(m.mark);
                            if let Some(l) = &s.label {
                                found.labels.push((m.mark, l.clone()));
                            }
                            if s.noreturn {
                                found.noreturn.push(m.mark);
                            }
                        }
                        Action::PossibleFuncStart(s) if st.checks(s, m.mark) => {
                            found.possible.push(m.mark);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    for v in [&mut found.starts, &mut found.possible, &mut found.noreturn] {
        v.sort_unstable();
        v.dedup();
    }
    let starts = found.starts.clone();
    found.possible.retain(|p| starts.binary_search(p).is_err());
    found.labels.sort();
    found.labels.dedup_by(|a, b| a.0 == b.0);
    found
}

/// Run the search and make what it finds: definite starts first, then the
/// possible ones nothing has taken, then names and non-returning marks.
/// Repeats while new code makes more patterns apply (Ghidra's searches
/// after code and after data), as long as each round adds functions. The
/// functions made.
pub fn apply(a: &mut Analysis) -> Vec<u64> {
    let (lang, pats) = patterns_for(&a.image);
    if lang.is_none() || pats.is_empty() {
        return Vec::new();
    }
    let mut made = Vec::new();
    for _ in 0..256 {
        let f = search(a, &pats);
        let before = a.functions.len();
        let mut cover = Cover::new(a);
        for s in f.starts.iter().chain(&f.possible) {
            if cover.at(*s).is_none() && a.add_functions(&[*s]) > 0 {
                made.push(*s);
                cover = Cover::new(a);
            }
        }
        for (va, name) in &f.labels {
            if let Some(x) = a.functions.get_mut(va).filter(|x| !x.named) {
                (x.name, x.named) = (name.clone(), true);
                a.image.names.entry(*va).or_insert_with(|| name.clone());
            }
        }
        for va in &f.noreturn {
            if let Some(x) = a.functions.get_mut(va) {
                x.noreturn = true;
            }
        }
        if a.functions.len() == before {
            break;
        }
    }
    made.sort_unstable();
    made
}
