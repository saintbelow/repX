//! Classes from run-time type information, as IDA's ClassInformer and
//! Ghidra's RTTI analyzers find them: each class's name, its bases with
//! their offsets, and its virtual function tables, in stripped files too.
//!
//! Two layouts are read. The Itanium C++ ABI (GCC and Clang everywhere but
//! Windows): a `typeinfo` object whose first word points into one of
//! `__cxxabiv1`'s type-info vtables, then the type's mangled name, then its
//! bases; vtables are an offset to the top, the typeinfo, then functions.
//! Microsoft's (MSVC and clang-cl): a Complete Object Locator just before
//! each vftable, pointing at a Type Descriptor (`.?AVName@@`) and a Class
//! Hierarchy Descriptor listing every base.

use crate::analysis::Analysis;
use crate::format::Format;
use crate::image::Image;
use crate::read::u32_at;
use std::collections::{BTreeMap, BTreeSet};

/// A class, as its RTTI describes it.
#[derive(Debug, Clone, PartialEq)]
pub struct Class {
    pub name: String,
    /// The typeinfo object (Itanium) or Type Descriptor (Microsoft).
    pub typeinfo: u64,
    /// Itanium: "class", "single" or "multiple" (what its typeinfo is);
    /// Microsoft: "class" or "struct".
    pub kind: &'static str,
    /// Direct bases, in declaration order.
    pub bases: Vec<Base>,
    pub vtables: Vec<Vtable>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Base {
    pub name: String,
    pub typeinfo: u64,
    /// Where the base sits inside the class; for a virtual base, Itanium
    /// gives where its offset is found in the vtable instead.
    pub offset: i64,
    pub virtual_: bool,
    pub public: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Vtable {
    /// Where an object's vptr points: the first virtual function's slot.
    pub addr: u64,
    /// Where the table starts (its offset-to-top word, or the locator).
    pub start: u64,
    /// How far this part of the object is from its start (0 for the
    /// primary table).
    pub offset: i64,
    /// The functions in slot order; 0 where a slot isn't code.
    pub functions: Vec<u64>,
    /// For a construction vtable, the class being built when it is used
    /// (Itanium: "construction vtable for B-in-C"), found through C's VTT.
    pub within: Option<String>,
}

/// Every class whose RTTI the file carries.
pub fn find(a: &Analysis) -> Vec<Class> {
    let im = &a.image;
    let mut classes = if matches!(im.program.format, Format::Pe | Format::Coff) {
        microsoft(a)
    } else {
        itanium(a)
    };
    classes.sort_by(|x, y| x.name.cmp(&y.name).then(x.typeinfo.cmp(&y.typeinfo)));
    classes
}

fn word(im: &Image) -> u64 {
    im.ptr_size() as u64
}

/// Data the program reads: not code, file-backed.
fn data_regions(im: &Image) -> Vec<(u64, u64)> {
    im.regions
        .iter()
        .filter(|r| !r.code && r.len > 0)
        .map(|r| (r.va, r.va + r.len as u64))
        .collect()
}

// ---- Itanium ----

/// Which of __cxxabiv1's typeinfo classes a name is the vtable of.
fn abi_kind(name: &str) -> Option<&'static str> {
    if !name.contains("__cxxabiv1") {
        return None;
    }
    if name.contains("__vmi_class_type_info") {
        Some("multiple")
    } else if name.contains("__si_class_type_info") {
        Some("single")
    } else if name.contains("__class_type_info") {
        Some("class")
    } else {
        None
    }
}

/// What a typeinfo's first word refers to: an import bound there, or a
/// pointer to a named vtable (two words past its start).
fn typeinfo_kind(a: &Analysis, at: u64) -> Option<&'static str> {
    let im = &a.image;
    let named = |va: u64| -> Option<&'static str> {
        let n = im
            .mangled_imports
            .get(&va)
            .or_else(|| im.imports.get(&va))
            .or_else(|| im.mangled.get(&va))
            .or_else(|| im.names.get(&va))?;
        abi_kind(n)
    };
    if let Some(k) = named(at) {
        return Some(k);
    }
    // A typeinfo's vptr is always two words into its vtable.
    let p = im.ptr(at)?;
    named(p.wrapping_sub(2 * word(im)))
}

fn type_name(im: &Image, at: u64) -> Option<String> {
    let s = im.string(at)?;
    if s.is_empty() || s.len() > 4096 {
        return None;
    }
    let read = crate::demangle::demangle(&format!("_ZTS{s}"))?;
    read.strip_prefix("typeinfo name for ").map(str::to_string)
}

fn itanium(a: &Analysis) -> Vec<Class> {
    let im = &a.image;
    let w = word(im);
    // Every typeinfo: an aligned word in data whose kind reads.
    let mut found: BTreeMap<u64, (&'static str, String)> = BTreeMap::new();
    for (lo, hi) in data_regions(im) {
        let mut at = lo.next_multiple_of(w);
        while at + 2 * w <= hi {
            if let Some(kind) = typeinfo_kind(a, at) {
                if let Some(name) = im.ptr(at + w).and_then(|p| type_name(im, p)) {
                    found.insert(at, (kind, name));
                }
            }
            at += w;
        }
    }
    let name_of = |t: u64| found.get(&t).map(|(_, n)| n.clone());
    let mut classes: BTreeMap<u64, Class> = BTreeMap::new();
    for (&ti, (kind, name)) in &found {
        let mut bases = Vec::new();
        match *kind {
            "single" => {
                if let Some(b) = im.ptr(ti + 2 * w) {
                    bases.push(Base {
                        name: name_of(b).unwrap_or_else(|| format!("0x{b:x}")),
                        typeinfo: b,
                        offset: 0,
                        virtual_: false,
                        public: true,
                    });
                }
            }
            "multiple" => {
                let count = u32_at(im.bytes(ti + 2 * w + 4), 0, im.program.endianness)
                    .unwrap_or(0)
                    .min(256);
                for k in 0..count as u64 {
                    let at = ti + 2 * w + 8 + k * 2 * w;
                    let (Some(b), Some(flags)) = (im.ptr(at), im.ptr(at + w)) else {
                        break;
                    };
                    let flags = if w == 4 {
                        flags as u32 as i32 as i64
                    } else {
                        flags as i64
                    };
                    bases.push(Base {
                        name: name_of(b).unwrap_or_else(|| format!("0x{b:x}")),
                        typeinfo: b,
                        offset: flags >> 8,
                        virtual_: flags & 1 != 0,
                        public: flags & 2 != 0,
                    });
                }
            }
            _ => {}
        }
        classes.insert(
            ti,
            Class {
                name: name.clone(),
                typeinfo: ti,
                kind,
                bases,
                vtables: Vec::new(),
            },
        );
    }
    // Vtables: an offset to the top, then a known typeinfo, then code.
    for (lo, hi) in data_regions(im) {
        let mut at = lo.next_multiple_of(w) + w;
        while at + w <= hi {
            let Some(p) = im.ptr(at) else { break };
            if let Some(c) = classes.get_mut(&p) {
                let top = im.ptr(at - w).map(|v| {
                    if w == 4 {
                        v as u32 as i32 as i64
                    } else {
                        v as i64
                    }
                });
                if let Some(top) =
                    top.filter(|t| t.unsigned_abs() < 1 << 24 && t % w as i64 == 0 && *t <= 0)
                {
                    let functions = slots(a, at + w, hi);
                    if !functions.is_empty() || top == 0 {
                        c.vtables.push(Vtable {
                            addr: at + w,
                            start: at - w,
                            offset: -top,
                            functions,
                            within: None,
                        });
                    }
                }
            }
            at += w;
        }
    }
    construction(im, &mut classes);
    classes.into_values().collect()
}

/// A VTT is a run of pointers to vtable address points whose first is the
/// class's own primary table; a later entry that is another class's table
/// is a construction vtable used while building this one.
fn construction(im: &Image, classes: &mut BTreeMap<u64, Class>) {
    let w = word(im);
    let owner: BTreeMap<u64, (u64, i64)> = classes
        .values()
        .flat_map(|c| {
            c.vtables
                .iter()
                .map(move |v| (v.addr, (c.typeinfo, v.offset)))
        })
        .collect();
    let mut marks: Vec<(u64, u64, String)> = Vec::new();
    for (lo, hi) in data_regions(im) {
        let mut at = lo.next_multiple_of(w);
        while at + w <= hi {
            let first = im.ptr(at).and_then(|p| owner.get(&p).copied());
            // A VTT starts with a primary table and isn't inside another run.
            let before = at
                .checked_sub(w)
                .and_then(|b| im.ptr(b))
                .and_then(|p| owner.get(&p));
            if let (Some((ti, 0)), None) = (first, before) {
                let whole = classes.get(&ti).map(|c| c.name.clone()).unwrap_or_default();
                let mut k = at + w;
                let mut run = 1;
                while k + w <= hi {
                    let Some((t, _)) = im.ptr(k).and_then(|p| owner.get(&p).copied()) else {
                        break;
                    };
                    if t != ti {
                        marks.push((t, im.ptr(k).unwrap_or(0), whole.clone()));
                    }
                    run += 1;
                    k += w;
                }
                if run > 1 {
                    at = k;
                    continue;
                }
                marks.retain(|_| true);
            }
            at += w;
        }
    }
    for (t, addr, whole) in marks {
        if let Some(v) = classes
            .get_mut(&t)
            .and_then(|c| c.vtables.iter_mut().find(|v| v.addr == addr))
        {
            v.within = Some(whole);
        }
    }
    // Where symbols remain, a table's own name says so: "construction
    // vtable for B-in-C" starts at or just before it.
    for c in classes.values_mut() {
        for v in &mut c.vtables {
            if v.within.is_some() {
                continue;
            }
            let near = im
                .names
                .range(v.start.saturating_sub(8 * w)..=v.start)
                .next_back()
                .map(|(_, n)| n.clone());
            if let Some(rest) = near
                .as_deref()
                .and_then(|n| n.strip_prefix("construction vtable for "))
            {
                if let Some((_, whole)) = rest.split_once("-in-") {
                    v.within = Some(whole.to_string());
                }
            }
        }
    }
}

/// Virtual function slots from `at`: code addresses (or imports such as
/// `__cxa_pure_virtual`) until something else.
fn slots(a: &Analysis, mut at: u64, hi: u64) -> Vec<u64> {
    let im = &a.image;
    let w = word(im);
    let mut v = Vec::new();
    while at + w <= hi && v.len() < 4096 {
        if let Some(n) = im.imports.get(&at) {
            if n.contains("pure_virtual") || n.contains("purecall") || n.contains("deleted_virtual")
            {
                v.push(0);
                at += w;
                continue;
            }
            break;
        }
        let Some(p) = im.ptr(at) else { break };
        let code = a.functions.contains_key(&p) || (im.is_code(p) && p != 0);
        if !code {
            break;
        }
        v.push(p);
        at += w;
    }
    v
}

// ---- Microsoft ----

fn microsoft(a: &Analysis) -> Vec<Class> {
    let im = &a.image;
    let end = im.program.endianness;
    let base = im.program.image_base.unwrap_or(0);
    let x64 = im.ptr_size() == 8;
    let u32v = |va: u64| u32_at(im.bytes(va), 0, end);
    // A pointer field: an RVA in 64-bit images, an address in 32-bit ones.
    let field = |va: u64| -> Option<u64> {
        let v = u32v(va)? as u64;
        Some(if x64 { base + v } else { v })
    };
    let rva = |va: u64| va.wrapping_sub(base);
    // Type Descriptors: a vftable pointer, a spare word, ".?AV…@@".
    let td_name = |td: u64| -> Option<(String, &'static str)> {
        let name = im.string(td + 2 * word(im))?;
        let kind = if name.starts_with(".?AV") {
            "class"
        } else if name.starts_with(".?AU") {
            "struct"
        } else {
            return None;
        };
        let read = crate::demangle::demangle(&format!("??_R0{}@8", &name[1..]))?;
        let t = read.strip_suffix(" `RTTI Type Descriptor'")?;
        let t = t
            .strip_prefix("class ")
            .or_else(|| t.strip_prefix("struct "))
            .unwrap_or(t);
        Some((t.to_string(), kind))
    };
    // Complete Object Locators: signature 1 and their own RVA (64-bit), or
    // signature 0 and a Type Descriptor that reads (32-bit).
    let mut cols: BTreeMap<u64, (u64, u64, u32)> = BTreeMap::new();
    for (lo, hi) in data_regions(im) {
        let mut at = lo.next_multiple_of(4);
        while at + 24 <= hi {
            let sig = u32v(at);
            let ok = if x64 {
                sig == Some(1) && u32v(at + 20) == Some(rva(at) as u32)
            } else {
                sig == Some(0)
            };
            if ok {
                if let (Some(td), Some(chd), Some(off)) =
                    (field(at + 12), field(at + 16), u32v(at + 4))
                {
                    if td_name(td).is_some() && u32v(chd) == Some(0) {
                        cols.insert(at, (td, chd, off));
                    }
                }
            }
            at += 4;
        }
    }
    // Every Type Descriptor: a word (type_info's vftable), a zero word,
    // then ".?AV…" or ".?AU…"; classes without vftables have them too.
    let w = word(im);
    let mut tds: BTreeSet<u64> = cols.values().map(|c| c.0).collect();
    for (lo, hi) in data_regions(im) {
        let mut at = lo.next_multiple_of(w);
        while at + 2 * w + 4 <= hi {
            if im.ptr(at + w) == Some(0) && td_name(at).is_some() {
                tds.insert(at);
            }
            at += w;
        }
    }
    // Class Hierarchy Descriptors: from each locator, and from base class
    // descriptors that carry one (attribute 0x40).
    let mut chds: BTreeMap<u64, u64> = cols.values().map(|c| (c.0, c.1)).collect();
    let mut seen = BTreeSet::new();
    let mut queue: Vec<u64> = chds.values().copied().collect();
    while let Some(chd) = queue.pop() {
        if !seen.insert(chd) || seen.len() > 10_000 {
            continue;
        }
        let n = u32v(chd + 8).unwrap_or(0).min(256) as u64;
        let Some(arr) = field(chd + 12) else { continue };
        for k in 0..n {
            let Some(bcd) = field(arr + 4 * k) else { break };
            let (Some(btd), Some(attr)) = (field(bcd), u32v(bcd + 20)) else {
                break;
            };
            tds.insert(btd);
            if attr & 0x40 != 0 {
                if let Some(own) = field(bcd + 24).filter(|&c| u32v(c) == Some(0)) {
                    chds.entry(btd).or_insert(own);
                    queue.push(own);
                }
            }
        }
    }
    let mut classes: BTreeMap<u64, Class> = BTreeMap::new();
    for &td in &tds {
        let Some((name, kind)) = td_name(td) else {
            continue;
        };
        // The hierarchy: every base, flattened; direct ones are those not
        // contained in an earlier base.
        let mut bases = Vec::new();
        if let Some(&chd) = chds.get(&td) {
            let n = u32v(chd + 8).unwrap_or(0).min(256) as u64;
            if let Some(arr) = field(chd + 12) {
                let mut k = 1;
                while k < n {
                    let Some(bcd) = field(arr + 4 * k) else { break };
                    let (Some(btd), Some(contained), Some(mdisp), Some(pdisp), Some(attr)) = (
                        field(bcd),
                        u32v(bcd + 4),
                        u32v(bcd + 8),
                        u32v(bcd + 12),
                        u32v(bcd + 20),
                    ) else {
                        break;
                    };
                    bases.push(Base {
                        name: td_name(btd).map_or_else(|| format!("0x{btd:x}"), |t| t.0),
                        typeinfo: btd,
                        offset: mdisp as i32 as i64,
                        virtual_: pdisp as i32 != -1,
                        public: attr & 0x3 == 0,
                    });
                    k += 1 + contained as u64;
                }
            }
        }
        classes.insert(
            td,
            Class {
                name,
                typeinfo: td,
                kind,
                bases,
                vtables: Vec::new(),
            },
        );
    }
    // vftables: the word after a pointer to a locator.
    for (lo, hi) in data_regions(im) {
        let mut at = lo.next_multiple_of(w);
        while at + 2 * w <= hi {
            if let Some((td, _, off)) = im.ptr(at).and_then(|p| cols.get(&p)) {
                let functions = slots(a, at + w, hi);
                if let Some(c) = classes.get_mut(td) {
                    if !functions.is_empty() {
                        c.vtables.push(Vtable {
                            addr: at + w,
                            start: at,
                            offset: *off as i64,
                            functions,
                            within: None,
                        });
                    }
                }
            }
            at += w;
        }
    }
    classes.into_values().collect()
}

/// Name what RTTI explains: typeinfo, vtables and the virtual functions no
/// symbol names, each after the class that first has it in that slot.
pub fn name(a: &mut Analysis, classes: &[Class]) {
    // Every slot is a function, whether or not anything calls it directly.
    let starts: Vec<u64> = classes
        .iter()
        .flat_map(|c| c.vtables.iter().flat_map(|v| v.functions.iter().copied()))
        .filter(|&f| f != 0)
        .collect();
    a.add_functions(&starts);
    let ms = matches!(a.image.program.format, Format::Pe | Format::Coff);
    let mut taken: BTreeSet<u64> = BTreeSet::new();
    let put = |a: &mut Analysis, at: u64, name: String| {
        a.image.names.entry(at).or_insert(name);
    };
    for c in classes {
        if ms {
            put(a, c.typeinfo, format!("{} `RTTI Type Descriptor'", c.name));
        } else {
            put(a, c.typeinfo, format!("typeinfo for {}", c.name));
            if let Some(n) = a.image.ptr(c.typeinfo + word(&a.image)) {
                put(a, n, format!("typeinfo name for {}", c.name));
            }
        }
        for v in &c.vtables {
            let label = match (ms, v.offset, &v.within) {
                (false, _, Some(whole)) => format!("construction vtable for {}-in-{whole}", c.name),
                (true, 0, _) => format!("{}::`vftable'", c.name),
                (true, o, _) => format!("{}::`vftable' at {o}", c.name),
                (false, 0, _) => format!("vtable for {}", c.name),
                (false, o, _) => format!("vtable for {} at {o}", c.name),
            };
            put(a, v.start, label);
        }
    }
    // Bases before the classes that derive from them: a slot keeps the name
    // of the class that put the function there.
    let depth = |c: &Class| -> usize {
        let mut d = 0;
        let mut cur = c.bases.first().map(|b| b.typeinfo);
        while let Some(t) = cur {
            d += 1;
            cur = classes
                .iter()
                .find(|x| x.typeinfo == t)
                .and_then(|x| x.bases.first().map(|b| b.typeinfo));
            if d > 64 {
                break;
            }
        }
        d
    };
    let mut order: Vec<&Class> = classes.iter().collect();
    order.sort_by_key(|c| depth(c));
    for c in order {
        for v in c.vtables.iter().filter(|v| v.within.is_none()) {
            for (k, &f) in v.functions.iter().enumerate() {
                if f == 0 || !taken.insert(f) {
                    continue;
                }
                if let Some(func) = a.functions.get_mut(&f) {
                    if !func.named {
                        // Secondary tables' slots say which table they're in.
                        func.name = match v.offset {
                            0 => format!("{}::vfunc{k}", c.name),
                            o => format!("{}::vfunc{k}_at{o}", c.name),
                        };
                        func.named = true;
                        a.image.names.insert(f, func.name.clone());
                    }
                }
            }
        }
    }
}
