//! C++ exception handling: which code is in a `try`, where its handlers
//! are, and what each catches, as IDA's and Ghidra's exception analyzers
//! show it.
//!
//! Itanium (GCC, Clang): each function's `.eh_frame` entry points at its
//! LSDA in `.gcc_except_table`, whose call-site table gives code ranges and
//! landing pads, and whose action and type tables give what each catches.
//! Microsoft x64 (MSVC, clang-cl): `.pdata` entries point at unwind info,
//! whose handler data is a FuncInfo (magic 0x1993052x) with try blocks,
//! catch handlers and the instruction ranges of each state.
//! Windows structured exception handling (`__try`, x64): where the handler
//! is `__C_specific_handler`, its data is a scope table, each record a code
//! range with an `__except` filter and block, or a `__finally` handler.

use crate::analysis::Analysis;
use crate::format::Format;
use crate::image::Image;
use crate::read::u32_at;
use crate::structure::cfi;
use std::collections::BTreeMap;

/// One `try`: the code it covers and what it does when something is thrown.
#[derive(Debug, Clone, PartialEq)]
pub struct Try {
    /// The function it is in.
    pub function: u64,
    /// The code covered, as [start, end) ranges.
    pub ranges: Vec<(u64, u64)>,
    /// Where control goes when something is thrown: the landing pad
    /// (Itanium), or 0 when each catch has its own handler (Microsoft).
    pub landing: u64,
    pub catches: Vec<Catch>,
    /// Only destructors run: nothing is caught.
    pub cleanup: bool,
    /// Windows structured exception handling: `__except` or `__finally`.
    pub seh: Option<Seh>,
}

/// What a Windows `__try` does when an exception passes through it.
#[derive(Debug, Clone, PartialEq)]
pub enum Seh {
    /// `__except (filter) { … }`: the filter funclet, or the value a
    /// constant filter gives (1 runs the block, 0 passes the exception on,
    /// -1 retries the instruction); and where the block is.
    Except {
        filter: u64,
        constant: Option<i32>,
        block: u64,
    },
    /// `__finally { … }`: the termination handler, run on the way out.
    Finally { handler: u64 },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Catch {
    /// The type caught; `None` is `catch (...)`.
    pub ty: Option<String>,
    /// Its typeinfo or Type Descriptor; 0 for `catch (...)`.
    pub typeinfo: u64,
    /// Microsoft: the catch funclet. Itanium: 0 (the landing pad picks).
    pub handler: u64,
}

/// Every function's landing pads, and on Windows its `__except` blocks,
/// for exploring them as part of it.
pub fn landing_pads(im: &Image) -> BTreeMap<u64, Vec<u64>> {
    let mut m: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    let tries = if im.program.format == Format::Pe {
        microsoft(im)
    } else {
        itanium(im)
    };
    for t in tries {
        if t.landing != 0 {
            m.entry(t.function).or_default().push(t.landing);
        }
    }
    for v in m.values_mut() {
        v.sort_unstable();
        v.dedup();
    }
    m
}

/// Where each `.eh_frame` entry says a function starts: every function
/// with unwind information, which is nearly all of them, stripped or not.
pub fn fde_starts(im: &Image) -> Vec<u64> {
    let Some(r) = im
        .regions
        .iter()
        .find(|r| r.name == ".eh_frame" || r.name == "__eh_frame")
    else {
        return Vec::new();
    };
    let frame = cfi::parse(im.bytes(r.va), &layout(im, r.va));
    frame
        .fdes
        .iter()
        .filter(|f| f.pc_end > f.pc_begin)
        .map(|f| f.pc_begin)
        .collect()
}

/// Every `try` in the file, with its catches named from RTTI and symbols.
pub fn find(a: &Analysis) -> Vec<Try> {
    let im = &a.image;
    let mut v = if im.program.format == Format::Pe {
        microsoft(im)
    } else {
        itanium(im)
    };
    let name = |ti: u64| -> Option<String> {
        if let Some(c) = a.classes.iter().find(|c| c.typeinfo == ti) {
            return Some(c.name.clone());
        }
        let n = im
            .mangled_imports
            .get(&ti)
            .or_else(|| im.imports.get(&ti))
            .or_else(|| im.mangled.get(&ti))
            .or_else(|| im.names.get(&ti))?;
        let read = crate::demangle::demangle(n).unwrap_or_else(|| n.clone());
        Some(
            read.strip_prefix("typeinfo for ")
                .unwrap_or(&read)
                .trim_end_matches(" `RTTI Type Descriptor'")
                .to_string(),
        )
    };
    for t in &mut v {
        for c in &mut t.catches {
            if c.typeinfo != 0 && c.ty.is_none() {
                c.ty = Some(name(c.typeinfo).unwrap_or_else(|| format!("0x{:x}", c.typeinfo)));
            }
        }
    }
    v.sort_by_key(|t| (t.function, t.ranges.first().map_or(0, |r| r.0)));
    v
}

// ---- Itanium ----

fn layout(im: &Image, addr: u64) -> cfi::Layout {
    cfi::Layout {
        addr,
        word: im.ptr_size(),
        big: im.program.endianness == crate::arch::Endianness::Big,
    }
}

fn itanium(im: &Image) -> Vec<Try> {
    let Some(r) = im
        .regions
        .iter()
        .find(|r| r.name == ".eh_frame" || r.name == "__eh_frame")
    else {
        return Vec::new();
    };
    let d = im.bytes(r.va);
    let frame = cfi::parse(d, &layout(im, r.va));
    let mut out = Vec::new();
    for f in &frame.fdes {
        let Some(lsda) = f.lsda else { continue };
        if let Some(t) = lsda_tries(im, f.pc_begin, lsda) {
            out.extend(t);
        }
    }
    out
}

/// Read one LSDA: its call sites with landing pads, and their catches.
fn lsda_tries(im: &Image, func: u64, at: u64) -> Option<Vec<Try>> {
    let d = im.bytes(at);
    let l = layout(im, at);
    let mut p = 0usize;
    let lp_enc = *d.get(p)?;
    p += 1;
    let lp_start = if lp_enc == 0xff {
        func
    } else {
        cfi::pointer(d, &mut p, lp_enc, &l)?
    };
    let tt_enc = *d.get(p)?;
    p += 1;
    let tt_base = if tt_enc == 0xff {
        None
    } else {
        let off = crate::structure::uleb(d, &mut p)? as usize;
        Some(p.checked_add(off)?)
    };
    let cs_enc = *d.get(p)?;
    p += 1;
    let cs_len = crate::structure::uleb(d, &mut p)? as usize;
    let cs_end = p.checked_add(cs_len)?;
    if cs_end > d.len() {
        return None;
    }
    let actions = cs_end;
    let tt_size = match tt_enc & 0x0f {
        0x00 => im.ptr_size(),
        0x02 | 0x0a => 2,
        0x03 | 0x0b => 4,
        0x04 | 0x0c => 8,
        _ => 0,
    };
    // A type filter's typeinfo: the type table counts back from its base.
    let typeinfo = |filter: i64| -> Option<u64> {
        let base = tt_base?;
        let k = (filter as usize).checked_mul(tt_size)?;
        let q0 = base.checked_sub(k)?;
        // A stored zero is catch (...), whatever the encoding adds to it.
        let mut raw = q0;
        if cfi::pointer(d, &mut raw, tt_enc & 0x0f, &l)? == 0 {
            return Some(0);
        }
        let mut q = q0;
        let v = cfi::pointer(d, &mut q, tt_enc & 0x7f, &l)?;
        // DW_EH_PE_indirect: the word there points at the typeinfo.
        if tt_enc & 0x80 != 0 {
            if im.imports.contains_key(&v) {
                return Some(v);
            }
            return im.ptr(v).filter(|&x| x != 0).or(Some(v));
        }
        Some(v)
    };
    let mut out: Vec<Try> = Vec::new();
    let mut n = 0;
    while p < cs_end && n < 4096 {
        n += 1;
        let start = cfi::pointer(d, &mut p, cs_enc, &l.clone_at(0))?;
        let len = cfi::pointer(d, &mut p, cs_enc, &l.clone_at(0))?;
        let lp = cfi::pointer(d, &mut p, cs_enc, &l.clone_at(0))?;
        let action = crate::structure::uleb(d, &mut p)? as usize;
        if lp == 0 {
            continue;
        }
        let range = (
            lp_start.wrapping_add(start),
            lp_start.wrapping_add(start).wrapping_add(len),
        );
        let landing = lp_start.wrapping_add(lp);
        let mut catches = Vec::new();
        let mut cleanup = action == 0;
        if action != 0 {
            let mut a = actions.checked_add(action - 1)?;
            for _ in 0..64 {
                let here = a;
                let filter = crate::structure::sleb(d, &mut a)?;
                let next_at = a;
                let next = crate::structure::sleb(d, &mut a)?;
                if filter > 0 {
                    let ti = typeinfo(filter).unwrap_or(0);
                    catches.push(Catch {
                        ty: None,
                        typeinfo: ti,
                        handler: 0,
                    });
                } else if filter == 0 {
                    cleanup = true;
                }
                if next == 0 {
                    break;
                }
                a = (next_at as i64 + next) as usize;
                if a == here {
                    break;
                }
            }
        }
        // Call sites sharing a landing pad and catches are one `try`.
        if let Some(t) = out
            .iter_mut()
            .find(|t| t.landing == landing && t.catches == catches)
        {
            t.ranges.push(range);
        } else {
            out.push(Try {
                function: func,
                ranges: vec![range],
                landing,
                catches,
                cleanup: cleanup && action == 0,
                seh: None,
            });
        }
    }
    for t in &mut out {
        t.ranges.sort_unstable();
        // catch (...) is a typeinfo of 0.
        for c in &mut t.catches {
            if c.typeinfo == 0 {
                c.ty = None;
            }
        }
    }
    Some(out)
}

trait At {
    fn clone_at(&self, addr: u64) -> cfi::Layout;
}
impl At for cfi::Layout {
    fn clone_at(&self, addr: u64) -> cfi::Layout {
        cfi::Layout {
            addr,
            word: self.word,
            big: self.big,
        }
    }
}

// ---- Microsoft x64 ----

fn microsoft(im: &Image) -> Vec<Try> {
    if im.ptr_size() != 8 {
        return Vec::new();
    }
    let base = im.program.image_base.unwrap_or(0);
    let Some(pdata) = im.regions.iter().find(|r| r.name == ".pdata") else {
        return Vec::new();
    };
    let le = crate::arch::Endianness::Little;
    let u32v = |va: u64| u32_at(im.bytes(va), 0, le);
    let i32v = |va: u64| u32v(va).map(|v| v as i32);
    let rva = |va: u64| u32v(va).map(|v| base + v as u64);
    let mut seen = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    let count = (pdata.len / 12).min(1 << 20);
    for k in 0..count as u64 {
        let e = pdata.va + 12 * k;
        let (Some(begin), Some(unwind)) = (rva(e), rva(e + 8)) else {
            break;
        };
        let Some(info) = u32v(unwind) else { continue };
        let flags = (info & 0xff) >> 3;
        if flags & 0x3 == 0 {
            continue;
        }
        let codes = ((info >> 16) & 0xff) as u64;
        let after = unwind + 4 + 2 * (codes + (codes & 1));
        // __try: the handler is __C_specific_handler, and its data a scope
        // table rather than a FuncInfo's RVA.
        if let Some(h) = rva(after) {
            if handler_name(im, h).is_some_and(|n| {
                n.contains("C_specific_handler") || n.contains("GSHandlerCheck_SEH")
            }) {
                out.extend(scopes(im, begin, after + 4));
                continue;
            }
        }
        // The handler, then its data: a FuncInfo's RVA for C++.
        let Some(fi) = rva(after + 4) else { continue };
        let Some(magic) = u32v(fi) else { continue };
        if !(0x1993_0520..=0x1993_0522).contains(&magic) || !seen.insert(fi) {
            continue;
        }
        let (Some(ntry), Some(tmap), Some(nip), Some(ipmap)) =
            (u32v(fi + 12), rva(fi + 16), u32v(fi + 20), rva(fi + 24))
        else {
            continue;
        };
        // The state of each instruction range.
        let mut ips: Vec<(u64, i32)> = Vec::new();
        for j in 0..nip.min(65536) as u64 {
            if let (Some(ip), Some(st)) = (rva(ipmap + 8 * j), i32v(ipmap + 8 * j + 4)) {
                ips.push((ip, st));
            }
        }
        for t in 0..ntry.min(4096) as u64 {
            let e = tmap + 20 * t;
            let (Some(low), Some(high), Some(n), Some(arr)) =
                (i32v(e), i32v(e + 4), u32v(e + 12), rva(e + 16))
            else {
                break;
            };
            let mut ranges = Vec::new();
            for (j, &(ip, st)) in ips.iter().enumerate() {
                if st >= low && st <= high {
                    let end = ips.get(j + 1).map_or(ip + 1, |x| x.0);
                    ranges.push((ip, end));
                }
            }
            let mut catches = Vec::new();
            for c in 0..n.min(256) as u64 {
                let h = arr + 20 * c;
                let ty = u32v(h + 4)
                    .filter(|&v| v != 0)
                    .map(|v| base + v as u64)
                    .unwrap_or(0);
                let handler = rva(h + 12).unwrap_or(0);
                catches.push(Catch {
                    ty: None,
                    typeinfo: ty,
                    handler,
                });
            }
            out.push(Try {
                function: begin,
                ranges,
                landing: 0,
                catches,
                cleanup: false,
                seh: None,
            });
        }
    }
    out
}

/// The name of a language handler: an import, called directly or through
/// a `jmp [slot]` thunk.
fn handler_name(im: &Image, va: u64) -> Option<&str> {
    if let Some(n) = im.imports.get(&va).or_else(|| im.names.get(&va)) {
        return Some(n);
    }
    let b = im.bytes(va);
    if b.len() >= 6 && b[0] == 0xff && b[1] == 0x25 {
        let disp = i32::from_le_bytes([b[2], b[3], b[4], b[5]]) as i64;
        let slot = (va as i64 + 6 + disp) as u64;
        return im.imports.get(&slot).map(String::as_str);
    }
    None
}

/// A function's `__try` scopes: records of [begin, end), handler and
/// target; consecutive records of one `__try` become one, with its ranges.
fn scopes(im: &Image, function: u64, table: u64) -> Vec<Try> {
    let base = im.program.image_base.unwrap_or(0);
    let u32v = |va: u64| u32_at(im.bytes(va), 0, crate::arch::Endianness::Little);
    let Some(count) = u32v(table) else {
        return Vec::new();
    };
    let mut out: Vec<Try> = Vec::new();
    for k in 0..count.min(1024) as u64 {
        let r = table + 4 + 16 * k;
        let (Some(b), Some(e), Some(h), Some(t)) =
            (u32v(r), u32v(r + 4), u32v(r + 8), u32v(r + 12))
        else {
            break;
        };
        if b >= e {
            break;
        }
        let seh = if t == 0 {
            Seh::Finally {
                handler: base + h as u64,
            }
        } else if h <= 1 || h == u32::MAX {
            Seh::Except {
                filter: 0,
                constant: Some(h as i32),
                block: base + t as u64,
            }
        } else {
            Seh::Except {
                filter: base + h as u64,
                constant: None,
                block: base + t as u64,
            }
        };
        let range = (base + b as u64, base + e as u64);
        if let Some(x) = out.iter_mut().find(|x| x.seh.as_ref() == Some(&seh)) {
            x.ranges.push(range);
            continue;
        }
        let finally = matches!(seh, Seh::Finally { .. });
        out.push(Try {
            function,
            ranges: vec![range],
            landing: match seh {
                Seh::Except { block, .. } => block,
                Seh::Finally { .. } => 0,
            },
            catches: Vec::new(),
            cleanup: finally,
            seh: Some(seh),
        });
    }
    out
}

/// The funclets SEH data names: filters and termination handlers.
pub fn funclets(tries: &[Try]) -> Vec<u64> {
    tries
        .iter()
        .filter_map(|t| match t.seh {
            Some(Seh::Except {
                filter,
                constant: None,
                ..
            }) => Some(filter),
            Some(Seh::Finally { handler }) => Some(handler),
            _ => None,
        })
        .filter(|&a| a != 0)
        .collect()
}

/// Name what exception data explains, where nothing names it yet: Itanium
/// landing pads as labels ("catch (zoo::Error)", "cleanup"), Microsoft
/// catch funclets as functions of the function they belong to.
pub fn name(a: &mut Analysis, tries: &[Try]) {
    for t in tries.iter().filter(|t| t.seh.is_some()) {
        let owner = a
            .functions
            .get(&t.function)
            .map(|f| f.name.clone())
            .unwrap_or_else(|| format!("sub_{:x}", t.function));
        let (at, what) = match t.seh {
            Some(Seh::Except {
                filter,
                constant: None,
                block,
            }) => {
                a.image
                    .names
                    .entry(block)
                    .or_insert_with(|| "__except".into());
                (filter, "__except filter")
            }
            Some(Seh::Except { block, .. }) => {
                a.image
                    .names
                    .entry(block)
                    .or_insert_with(|| "__except".into());
                continue;
            }
            Some(Seh::Finally { handler }) => (handler, "__finally"),
            None => continue,
        };
        if let Some(f) = a.functions.get_mut(&at) {
            if !f.named {
                f.name = format!("{owner}::{what}");
                f.named = true;
                a.image.names.insert(at, f.name.clone());
            }
        }
    }
    for t in tries.iter().filter(|t| t.seh.is_none()) {
        let what = if t.catches.is_empty() {
            "cleanup".to_string()
        } else {
            format!(
                "catch ({})",
                t.catches
                    .iter()
                    .map(|c| c.ty.clone().unwrap_or_else(|| "...".into()))
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        };
        if t.landing != 0 {
            a.image.names.entry(t.landing).or_insert(what);
            continue;
        }
        let owner = a
            .functions
            .get(&t.function)
            .map(|f| f.name.clone())
            .unwrap_or_else(|| format!("sub_{:x}", t.function));
        for c in &t.catches {
            if let Some(f) = a.functions.get_mut(&c.handler) {
                if !f.named {
                    f.name = format!(
                        "{owner}::catch ({})",
                        c.ty.clone().unwrap_or_else(|| "...".into())
                    );
                    f.named = true;
                    a.image.names.insert(c.handler, f.name.clone());
                }
            }
        }
    }
}
