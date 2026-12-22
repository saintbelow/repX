//! Objective-C and Swift metadata in Mach-O images: classes with their
//! methods, ivars and properties, categories, protocols and selectors
//! (`__objc_*`), and Swift's type and protocol descriptors (`__swift5_*`).
//!
//! Pointers are read through the image's fixups, so chained-fixup images
//! resolve as dyld would. 64-bit images only.

use super::macho::{Mo, Target};
use super::{printable, Node, MAX_ITEMS};

/// A pointer, as a name: its string, or the imported symbol.
fn name_at(m: &Mo, a: u64) -> String {
    match m.ptr(a) {
        Some(Target::Addr(p)) => m.str_at(p).unwrap_or_else(|| format!("0x{p:x}")),
        Some(Target::Import(n)) => n,
        None => "?".into(),
    }
}

/// The class a pointer names: one in this image, or an import.
fn class_name(m: &Mo, a: u64) -> String {
    match m.ptr(a) {
        Some(Target::Import(n)) => n
            .rsplit('/')
            .next()
            .unwrap_or(&n)
            .trim_start_matches("_OBJC_CLASS_$_")
            .to_string(),
        Some(Target::Addr(0)) => "none".into(),
        Some(Target::Addr(c)) => ro(m, c)
            .and_then(|r| m.ptr_addr(r + 24))
            .and_then(|n| m.str_at(n))
            .unwrap_or_else(|| format!("0x{c:x}")),
        None => "?".into(),
    }
}

/// A class's read-only data.
fn ro(m: &Mo, class: u64) -> Option<u64> {
    m.ptr_addr(class + 32).map(|d| d & 0x0000_7fff_ffff_fff8)
}

/// A method list, relative or absolute: (selector, types, implementation).
fn methods(m: &Mo, list: u64) -> Vec<(String, String, u64)> {
    let mut out = Vec::new();
    let Some(o) = m.off(list) else {
        return out;
    };
    let (Some(ef), Some(count)) = (m.u32(o), m.u32(o + 4)) else {
        return out;
    };
    let relative = ef & 0x8000_0000 != 0;
    let direct_sel = ef & 0x4000_0000 != 0;
    let size = (ef & 0xfffc) as u64;
    for i in 0..count.min(4096) as u64 {
        let e = list + 8 + i * size.max(12);
        if relative {
            // An offset of 0 means none (protocols' methods have no code).
            let rel = |k: u64| -> Option<u64> {
                let v = m.u32(m.off(e + 4 * k)?)? as i32 as i64;
                Some(if v == 0 {
                    0
                } else {
                    (e + 4 * k).wrapping_add(v as u64)
                })
            };
            let (Some(n), Some(t), Some(imp)) = (rel(0), rel(1), rel(2)) else {
                break;
            };
            let sel = if direct_sel {
                m.str_at(n).unwrap_or_default()
            } else {
                name_at(m, n)
            };
            out.push((sel, m.str_at(t).unwrap_or_default(), imp));
        } else {
            out.push((
                name_at(m, e),
                name_at(m, e + 8),
                m.ptr_addr(e + 16).unwrap_or(0),
            ));
        }
    }
    out
}

fn method_nodes(m: &Mo, list: u64, title: &str, prefix: char, out: &mut Node) {
    if list == 0 {
        return;
    }
    let ms = methods(m, list);
    let mut n = Node::field(title, ms.len().to_string());
    for (sel, types, imp) in ms {
        n.push(Node::field(
            format!("{prefix}{sel}"),
            if imp == 0 {
                types
            } else {
                format!("0x{imp:x}, {types}")
            },
        ));
    }
    out.push(n);
}

fn protocol_names(m: &Mo, list: u64) -> Vec<String> {
    let mut out = Vec::new();
    let Some(count) = m.off(list).and_then(|o| m.u64(o)) else {
        return out;
    };
    for i in 0..count.min(256) {
        if let Some(p) = m.ptr_addr(list + 8 + 8 * i) {
            out.push(name_at(m, p + 8));
        }
    }
    out
}

fn class_node(m: &Mo, c: u64, depth: usize) -> Node {
    let Some(r) = ro(m, c) else {
        return Node::problem(format!("0x{c:x}"), "class data outside the file");
    };
    let name = m
        .ptr_addr(r + 24)
        .and_then(|n| m.str_at(n))
        .unwrap_or_default();
    let flags = m.off(r).and_then(|o| m.u32(o)).unwrap_or(0);
    let size = m.off(r + 8).and_then(|o| m.u32(o)).unwrap_or(0);
    let mut n = Node::field(name.clone(), format!("superclass {}", class_name(m, c + 8)));
    n.add("Address", format!("0x{c:x}"));
    n.add("Instance size", size.to_string());
    n.add(
        "Flags",
        super::flags(
            flags as u64,
            &[
                (1, "META"),
                (2, "ROOT"),
                (4, "HAS_CXX_STRUCTORS"),
                (0x20, "HIDDEN"),
                (0x40, "EXCEPTION"),
                (0x80, "HAS_SWIFT_INITIALIZER"),
                (0x100, "IS_ARC"),
                (0x200, "HAS_CXX_DTOR_ONLY"),
            ],
        ),
    );
    method_nodes(
        m,
        m.ptr_addr(r + 32).unwrap_or(0),
        "Instance methods",
        '-',
        &mut n,
    );
    // The metaclass holds the class methods.
    if depth == 0 {
        if let Some(meta) = m.ptr_addr(c) {
            if let Some(mr) = ro(m, meta) {
                method_nodes(
                    m,
                    m.ptr_addr(mr + 32).unwrap_or(0),
                    "Class methods",
                    '+',
                    &mut n,
                );
            }
        }
    }
    let protos = protocol_names(m, m.ptr_addr(r + 40).unwrap_or(0));
    if !protos.is_empty() {
        n.add("Protocols", protos.join(", "));
    }
    if let Some(iv) = m.ptr_addr(r + 48).filter(|&v| v != 0) {
        let count = m.off(iv + 4).and_then(|o| m.u32(o)).unwrap_or(0);
        let es = m.off(iv).and_then(|o| m.u32(o)).unwrap_or(32).max(32) as u64;
        let mut x = Node::field("Instance variables", count.to_string());
        for i in 0..count.min(1024) as u64 {
            let e = iv + 8 + i * es;
            let offset = m
                .ptr_addr(e)
                .and_then(|p| m.off(p))
                .and_then(|o| m.u32(o))
                .unwrap_or(0);
            x.add(
                name_at(m, e + 8),
                format!("{} at offset {offset}", name_at(m, e + 16)),
            );
        }
        n.push(x);
    }
    if let Some(pl) = m.ptr_addr(r + 64).filter(|&v| v != 0) {
        let count = m.off(pl + 4).and_then(|o| m.u32(o)).unwrap_or(0);
        let mut x = Node::field("Properties", count.to_string());
        for i in 0..count.min(1024) as u64 {
            let e = pl + 8 + i * 16;
            x.add(name_at(m, e), name_at(m, e + 8));
        }
        n.push(x);
    }
    n
}

fn pointers(m: &Mo, seg_hint: &str, name: &str) -> Vec<u64> {
    let Some(s) = m.section(seg_hint, name).or_else(|| m.section("", name)) else {
        return Vec::new();
    };
    (0..(s.size / 8).min(100_000))
        .filter_map(|i| m.ptr_addr(s.addr + 8 * i))
        .collect()
}

/// The Objective-C metadata, if the image has any.
pub(crate) fn objc(m: &Mo) -> Option<Node> {
    if !m.w64 {
        return None;
    }
    let has = |n: &str| m.section("", n).is_some();
    if !has("__objc_classlist")
        && !has("__objc_catlist")
        && !has("__objc_protolist")
        && !has("__objc_selrefs")
    {
        return None;
    }
    let mut root = Node::new("Objective-C");
    if let Some(info) = m
        .section("", "__objc_imageinfo")
        .and_then(|s| m.off(s.addr))
    {
        let f = m.u32(info + 4).unwrap_or(0);
        let swift = f >> 8 & 0xff;
        root.add(
            "Image info",
            format!(
                "flags 0x{f:x}{}",
                if swift != 0 {
                    format!(", Swift ABI {swift}")
                } else {
                    String::new()
                }
            ),
        );
    }
    let classes = pointers(m, "__DATA_CONST", "__objc_classlist");
    let mut cn = Node::field("Classes", classes.len().to_string());
    for c in classes.iter().take(MAX_ITEMS) {
        cn.push(class_node(m, *c, 0));
    }
    root.push(cn);
    let cats = pointers(m, "__DATA_CONST", "__objc_catlist");
    if !cats.is_empty() {
        let mut x = Node::field("Categories", cats.len().to_string());
        for c in cats.iter().take(MAX_ITEMS) {
            let mut k = Node::field(name_at(m, *c), format!("on {}", class_name(m, c + 8)));
            method_nodes(
                m,
                m.ptr_addr(c + 16).unwrap_or(0),
                "Instance methods",
                '-',
                &mut k,
            );
            method_nodes(
                m,
                m.ptr_addr(c + 24).unwrap_or(0),
                "Class methods",
                '+',
                &mut k,
            );
            x.push(k);
        }
        root.push(x);
    }
    let protos = pointers(m, "__DATA_CONST", "__objc_protolist");
    let mut pn = Node::field("Protocols", protos.len().to_string());
    for p in protos.iter().take(MAX_ITEMS) {
        let mut x = Node::field(name_at(m, p + 8), "");
        let inherits = protocol_names(m, m.ptr_addr(p + 16).unwrap_or(0));
        if !inherits.is_empty() {
            x.value = format!("adopts {}", inherits.join(", "));
        }
        method_nodes(
            m,
            m.ptr_addr(p + 24).unwrap_or(0),
            "Required instance methods",
            '-',
            &mut x,
        );
        method_nodes(
            m,
            m.ptr_addr(p + 32).unwrap_or(0),
            "Required class methods",
            '+',
            &mut x,
        );
        method_nodes(
            m,
            m.ptr_addr(p + 40).unwrap_or(0),
            "Optional instance methods",
            '-',
            &mut x,
        );
        method_nodes(
            m,
            m.ptr_addr(p + 48).unwrap_or(0),
            "Optional class methods",
            '+',
            &mut x,
        );
        pn.push(x);
    }
    root.push(pn);
    if let Some(s) = m.section("", "__objc_selrefs") {
        let n = (s.size / 8) as usize;
        let mut x = Node::field("Selectors", n.to_string()).at(s.offset, s.size);
        let mut names: Vec<String> = (0..n.min(MAX_ITEMS))
            .map(|i| name_at(m, s.addr + 8 * i as u64))
            .collect();
        names.sort();
        for nm in names {
            x.add(nm, "");
        }
        x.capped(n);
        root.push(x);
    }
    root.value = format!("{} classes, {} protocols", classes.len(), protos.len());
    Some(root)
}

/// A relative pointer at `a`: the address it points to.
fn rel(m: &Mo, a: u64) -> Option<u64> {
    let v = m.u32(m.off(a)?)? as i32 as i64;
    (v != 0).then(|| a.wrapping_add(v as u64))
}

fn context_kind(k: u32) -> &'static str {
    match k {
        0 => "module",
        1 => "extension",
        2 => "anonymous",
        3 => "protocol",
        4 => "opaque type",
        16 => "class",
        17 => "struct",
        18 => "enum",
        _ => "context",
    }
}

/// A context descriptor's full name: Module.Outer.Name.
fn context_name(m: &Mo, d: u64, depth: usize) -> String {
    if depth > 16 {
        return "…".into();
    }
    let flags = m.off(d).and_then(|o| m.u32(o)).unwrap_or(0);
    let name = rel(m, d + 8).and_then(|n| m.str_at(n)).unwrap_or_default();
    // The parent pointer's low bit says it goes through a GOT slot.
    let parent = m.off(d + 4).and_then(|o| m.u32(o)).map(|v| v as i32);
    let parent = match parent {
        Some(0) | None => None,
        Some(v) if v & 1 == 1 => m.ptr_addr((d + 4).wrapping_add((v & !1) as i64 as u64)),
        Some(v) => Some((d + 4).wrapping_add(v as i64 as u64)),
    };
    let kind = flags & 0x1f;
    match parent {
        Some(p) if kind != 0 && p != d => {
            let up = context_name(m, p, depth + 1);
            if up.is_empty() {
                name
            } else {
                format!("{up}.{name}")
            }
        }
        _ => name,
    }
}

/// The Swift type and protocol descriptors, if the image has any.
pub(crate) fn swift(m: &Mo) -> Option<Node> {
    let types = m.section("__TEXT", "__swift5_types");
    let protos = m.section("__TEXT", "__swift5_protos");
    if types.is_none() && protos.is_none() {
        return None;
    }
    let mut root = Node::new("Swift");
    let mut count = 0;
    if let Some(s) = types {
        let mut n = Node::field("Types", "").at(s.offset, s.size);
        for i in 0..(s.size / 4).min(MAX_ITEMS as u64) {
            let at = s.addr + 4 * i;
            let Some(raw) = m.off(at).and_then(|o| m.u32(o)) else {
                break;
            };
            let target = at.wrapping_add((raw as i32 & !3) as i64 as u64);
            let d = match raw & 3 {
                0 => Some(target),
                1 => m.ptr_addr(target),
                _ => None,
            };
            let Some(d) = d else {
                n.add(format!("[{i}]"), "an Objective-C class reference");
                continue;
            };
            let flags = m.off(d).and_then(|o| m.u32(o)).unwrap_or(0);
            let kind = context_kind(flags & 0x1f);
            let mut x = Node::field(context_name(m, d, 0), kind);
            // Fields, from the field descriptor.
            if let Some(fd) = rel(m, d + 16) {
                let nf = m.off(fd + 12).and_then(|o| m.u32(o)).unwrap_or(0);
                let rs = m.off(fd + 10).and_then(|o| m.u16(o)).unwrap_or(12).max(12) as u64;
                let mut f = Node::field(
                    if kind == "enum" { "Cases" } else { "Fields" },
                    nf.to_string(),
                );
                for k in 0..nf.min(1024) as u64 {
                    let r = fd + 16 + k * rs;
                    if let Some(name) = rel(m, r + 8).and_then(|n| m.str_at(n)) {
                        f.add(name, "");
                    }
                }
                x.push(f);
            }
            n.push(x);
            count += 1;
        }
        n.value = count.to_string();
        root.push(n);
    }
    if let Some(s) = protos {
        let mut n = Node::field("Protocols", "").at(s.offset, s.size);
        for i in 0..(s.size / 4).min(MAX_ITEMS as u64) {
            let at = s.addr + 4 * i;
            let Some(raw) = m.off(at).and_then(|o| m.u32(o)) else {
                break;
            };
            let target = at.wrapping_add((raw as i32 & !1) as i64 as u64);
            let d = if raw & 1 == 1 {
                m.ptr_addr(target)
            } else {
                Some(target)
            };
            if let Some(d) = d {
                n.add(context_name(m, d, 0), "protocol");
            }
        }
        n.value = n.children.len().to_string();
        root.push(n);
    }
    root.value = format!("{count} types");
    let _ = printable;
    Some(root)
}
