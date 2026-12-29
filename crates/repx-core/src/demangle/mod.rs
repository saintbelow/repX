//! Mangled names read back into the language they came from: C++ as the
//! Itanium ABI (GCC, Clang) and Microsoft mangle it, Rust's legacy and v0
//! schemes. Each reader agrees with LLVM's demanglers on a corpus of real
//! symbols (tests/demangle.rs), and gives no answer rather than a wrong one.

pub mod itanium;
pub mod microsoft;
pub mod rust;

/// Which scheme a name is mangled in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Itanium,
    Microsoft,
    RustLegacy,
    RustV0,
}

/// The scheme of a mangled name, after any leading underscore Mach-O adds.
pub fn scheme(name: &str) -> Option<Scheme> {
    let n = name
        .strip_prefix('_')
        .filter(|n| n.starts_with("_Z") || n.starts_with("_R"))
        .unwrap_or(name);
    if n.starts_with("_R") {
        return Some(Scheme::RustV0);
    }
    if n.starts_with("_Z") {
        return Some(Scheme::Itanium);
    }
    if n.starts_with('?') {
        return Some(Scheme::Microsoft);
    }
    None
}

/// A name in its language, or `None` when it isn't mangled or can't be read.
pub fn demangle(name: &str) -> Option<String> {
    let n = name
        .strip_prefix('_')
        .filter(|n| n.starts_with("_Z") || n.starts_with("_R"))
        .unwrap_or(name);
    match scheme(name)? {
        Scheme::Itanium | Scheme::RustLegacy => {
            let it = itanium::demangle(n)?;
            // A legacy Rust name is Itanium with a hash last: decode its escapes.
            Some(rust::legacy(&it, true).unwrap_or(it))
        }
        Scheme::Microsoft => microsoft::demangle(name),
        Scheme::RustV0 => rust::demangle_v0(n),
    }
}

/// A shorter reading for lists and listings, as IDA's "short names" give:
/// no Rust hash, no parameter list, no return type or qualifiers.
pub fn short(name: &str) -> Option<String> {
    let full = demangle(name)?;
    let scheme = scheme(name);
    if scheme == Some(Scheme::Itanium) {
        if let Some(r) = rust_short(&full) {
            return Some(r);
        }
        // "vtable for A", "non-virtual thunk to A::f()": keep the words.
        for p in SPECIAL {
            if let Some(rest) = full.strip_prefix(p) {
                return Some(format!("{p}{}", strip_signature(rest, false)));
            }
        }
    }
    if scheme == Some(Scheme::RustV0) {
        return Some(full);
    }
    Some(strip_signature(&full, scheme == Some(Scheme::Microsoft)))
}

const SPECIAL: &[&str] = &[
    "vtable for ",
    "VTT for ",
    "typeinfo for ",
    "typeinfo name for ",
    "construction vtable for ",
    "guard variable for ",
    "reference temporary for ",
    "non-virtual thunk to ",
    "virtual thunk to ",
    "covariant return thunk to ",
    "thread-local wrapper routine for ",
    "thread-local initialization routine for ",
    "transaction clone for ",
    "template parameter object for ",
];

fn rust_short(full: &str) -> Option<String> {
    let (body, last) = full.rsplit_once("::")?;
    (last.len() == 17 && last.starts_with('h') && last[1..].bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| body.to_string())
}

/// Brackets of a demangled name: <>, (), [] and, in Microsoft names, `'.
fn opens(c: u8, ms: bool) -> bool {
    matches!(c, b'<' | b'(' | b'[') || (ms && c == b'`')
}
fn closes(c: u8, ms: bool) -> bool {
    matches!(c, b'>' | b')' | b']') || (ms && c == b'\'')
}

/// `int A<B>::f(char) const` → `A<B>::f`: the name without what is around
/// it, found by matching brackets so templates and lambdas stay whole.
fn strip_signature(full: &str, ms: bool) -> String {
    let b = full.as_bytes();
    // The parameter list: the last top-level "(…)" that isn't an operator's.
    let mut depth = 0i32;
    let mut end = b.len();
    let mut k = b.len();
    while k > 0 {
        k -= 1;
        if closes(b[k], ms) {
            depth += 1;
        } else if opens(b[k], ms) {
            depth -= 1;
            if depth == 0 && b[k] == b'(' && !full[..k].ends_with("operator") {
                end = k;
                break;
            }
        }
    }
    let mut name = &full[..end];
    // A function returning a function pointer: int (*f(char))(long).
    if end < b.len() && name.ends_with(')') {
        let nb = name.as_bytes();
        let mut d = 0i32;
        let mut k = nb.len();
        while k > 0 {
            k -= 1;
            if closes(nb[k], ms) {
                d += 1;
            } else if opens(nb[k], ms) {
                d -= 1;
                // Only "ret (… f(args))": the group follows a space.
                if d == 0 {
                    if k > 0 && nb[k - 1] == b' ' && k + 1 < nb.len() - 1 {
                        return strip_signature(&name[k + 1..nb.len() - 1], ms);
                    }
                    break;
                }
            }
        }
    }
    // Where the name starts: after the last top-level space, but before
    // "operator", whose own words ("operator new") stay.
    let nb = name.as_bytes();
    let mut depth = 0i32;
    let mut start = 0;
    let mut op = None;
    for (i, &c) in nb.iter().enumerate() {
        if opens(c, ms) {
            depth += 1;
        } else if closes(c, ms) {
            depth -= 1;
        } else if depth == 0 {
            if c == b' ' && op.is_none() {
                start = i + 1;
            } else if name[i..].starts_with("operator")
                && (i == 0 || name[..i].ends_with("::") || name[..i].ends_with(' '))
                && op.is_none()
            {
                op = Some(i);
            }
        }
    }
    if op.is_none() {
        // Without an operator the last top-level space counts.
        let mut depth = 0i32;
        for (i, &c) in nb.iter().enumerate() {
            if opens(c, ms) {
                depth += 1;
            } else if closes(c, ms) {
                depth -= 1;
            } else if depth == 0 && c == b' ' {
                start = i + 1;
            }
        }
    }
    // "class A `RTTI Type Descriptor'": the words before a quoted name are
    // what it describes, so they stay.
    if ms && name[start..].starts_with('`') {
        return name.trim_start_matches("const ").trim_end().to_string();
    }
    name = &name[start..];
    name.trim_end().to_string()
}

/// How an analysis shows mangled names: short (`A::f`), in full
/// (`int A::f(char) const`), or as the file spells them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Style {
    #[default]
    Short,
    Full,
    Off,
}

impl Style {
    pub fn parse(s: &str) -> Option<Style> {
        Some(match s {
            "short" | "" => Style::Short,
            "full" => Style::Full,
            "off" | "mangled" => Style::Off,
            _ => return None,
        })
    }
    pub fn id(self) -> &'static str {
        match self {
            Style::Short => "short",
            Style::Full => "full",
            Style::Off => "off",
        }
    }
}

fn styled(raw: &str, style: Style) -> Option<String> {
    match style {
        Style::Short => short(raw),
        Style::Full => demangle(raw),
        Style::Off => None,
    }
}

/// Show an analysis's names in `style`: symbols, imports, and the
/// functions named after them. What the file spells is kept in
/// `image.mangled` and `image.mangled_imports`, so the style can change
/// back. Functions the analyst renamed keep their names.
pub fn show(a: &mut crate::analysis::Analysis, style: Style) {
    let im = &mut a.image;
    // What each address showed before, to find functions named after it.
    let before: std::collections::HashMap<u64, String> =
        im.names.iter().map(|(k, v)| (*k, v.clone())).collect();
    let before_imports: std::collections::HashMap<String, String> = im
        .imports
        .iter()
        .map(|(k, v)| {
            (
                v.clone(),
                im.mangled_imports
                    .get(k)
                    .cloned()
                    .unwrap_or_else(|| v.clone()),
            )
        })
        .collect();
    for (addr, shown) in im.names.iter_mut() {
        let raw = im
            .mangled
            .get(addr)
            .cloned()
            .unwrap_or_else(|| shown.clone());
        match styled(&raw, style) {
            Some(d) if d != raw => {
                im.mangled.insert(*addr, raw);
                *shown = d;
            }
            _ => {
                im.mangled.remove(addr);
                *shown = raw;
            }
        }
    }
    for (addr, shown) in im.imports.iter_mut() {
        let raw = im
            .mangled_imports
            .get(addr)
            .cloned()
            .unwrap_or_else(|| shown.clone());
        *shown = match styled(&raw, style) {
            Some(d) if d != raw => {
                im.mangled_imports.insert(*addr, raw);
                d
            }
            _ => {
                im.mangled_imports.remove(addr);
                raw
            }
        };
    }
    for (addr, f) in a.functions.iter_mut() {
        if before.get(addr) == Some(&f.name) {
            if let Some(n) = a.image.names.get(addr) {
                f.name = n.clone();
            }
        } else if let Some(t) = &f.thunk {
            // A stub is named after what it imports.
            if f.name == *t || before_imports.get(&f.name) == Some(t) {
                f.name = styled(t, style)
                    .filter(|d| d != t)
                    .unwrap_or_else(|| t.clone());
            }
        }
    }
}
