//! `.opinion` files: which language a loader's input maps to, by keys the
//! loader reads from the file (an ELF's `e_machine` and `e_flags`, a PE's
//! machine and the compiler that built it, a Mach-O's CPU type).
//!
//! Ported from Ghidra 12.0.3's QueryOpinionServiceHandler.java and
//! QueryOpinionService.java (Apache-2.0); see third_party/ghidra/NOTICE.

use crate::format::Format;
use crate::xml::{self, Element};

/// One opinion: constraints nest, and each element is an opinion of its
/// own with the attributes it doesn't set taken from the one around it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Opinion {
    pub loader: Option<String>,
    pub primary: Option<String>,
    pub secondary: Option<String>,
    pub processor: Option<String>,
    pub endian: Option<String>,
    pub size: Option<u32>,
    pub variant: Option<String>,
    /// The compiler this opinion prefers among the matching languages'.
    pub compiler: Option<String>,
}

/// Every opinion in a `.opinion` file.
pub fn parse(text: &str) -> Result<Vec<Opinion>, String> {
    let root = xml::parse(text)?;
    if root.name != "opinions" {
        return Err(format!("<{}> isn't <opinions>", root.name));
    }
    let mut out = Vec::new();
    for c in root.all("constraint") {
        walk(c, &Opinion::default(), &mut out, 0)?;
    }
    Ok(out)
}

fn walk(e: &Element, outer: &Opinion, out: &mut Vec<Opinion>, depth: usize) -> Result<(), String> {
    let pick = |k: &str, o: &Option<String>| e.attr(k).map(str::to_string).or_else(|| o.clone());
    let size = match e.attr("size") {
        Some(s) => Some(s.trim().parse().map_err(|_| format!("size {s:?}"))?),
        None => outer.size,
    };
    if let Some(en) = e.attr("endian") {
        if !matches!(en, "little" | "big") {
            return Err(format!("endian {en:?}"));
        }
    }
    let o = Opinion {
        loader: pick("loader", &outer.loader),
        primary: pick("primary", &outer.primary),
        secondary: pick("secondary", &outer.secondary),
        processor: pick("processor", &outer.processor),
        endian: pick("endian", &outer.endian),
        size,
        variant: pick("variant", &outer.variant),
        compiler: pick("compilerSpecID", &outer.compiler),
    };
    out.push(o.clone());
    if depth < 64 {
        for c in e.all("constraint") {
            walk(c, &o, out, depth + 1)?;
        }
    }
    Ok(())
}

/// Whether a secondary key matches a constraint written as a hex number
/// (`0x...`) or bits (`0b...`, `.` for any bit; `_` and spaces ignored).
fn secondary_matches(key: &str, constraint: &str) -> bool {
    let Ok(k) = key.parse::<i32>() else {
        return false;
    };
    let c: String = constraint
        .chars()
        .filter(|ch| !ch.is_whitespace() && *ch != '_')
        .collect::<String>()
        .to_lowercase();
    if let Some(h) = c.strip_prefix("0x") {
        return u32::from_str_radix(h, 16).is_ok_and(|v| v as i32 == k);
    }
    if let Some(b) = c.strip_prefix("0b") {
        if b.len() > 32 {
            return false;
        }
        let bits = format!("{:032b}", k as u32);
        let pat = format!("{b:0>32}");
        return pat
            .bytes()
            .zip(bits.bytes())
            .all(|(p, x)| p == b'.' || p == x);
    }
    false
}

/// A language and compiler an opinion allows, and whether the opinion
/// prefers that compiler.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Choice {
    pub language: &'static str,
    pub compiler: &'static str,
    pub preferred: bool,
}

/// What Ghidra's opinion service answers for a loader and its keys: every
/// language and compiler the matching opinions allow.
pub fn query(loader: &str, primary: &str, secondary: Option<&str>) -> Vec<Choice> {
    let all: Vec<&Opinion> = super::opinions()
        .iter()
        .filter(|o| o.loader.as_deref() == Some(loader))
        .collect();
    // The primary key exactly, or as one of a comma-separated list.
    let exact: Vec<&Opinion> = all
        .iter()
        .copied()
        .filter(|o| o.primary.as_deref() == Some(primary))
        .collect();
    let by_primary = if exact.is_empty() {
        let listed = all.iter().copied().find(|o| {
            o.primary.as_deref().is_some_and(|p| {
                p.split(',')
                    .any(|t| t.split_whitespace().collect::<String>() == primary)
            })
        });
        match listed {
            Some(l) => all
                .iter()
                .copied()
                .filter(|o| o.primary == l.primary)
                .collect(),
            None => Vec::new(),
        }
    } else {
        exact
    };
    let mut pick: Vec<&Opinion> = by_primary
        .iter()
        .copied()
        .filter(|o| secondary.is_some() && o.secondary.as_deref() == secondary)
        .collect();
    if pick.is_empty() {
        if let Some(s) = secondary {
            pick = by_primary
                .iter()
                .copied()
                .filter(|o| {
                    o.secondary
                        .as_deref()
                        .is_some_and(|c| secondary_matches(s, c))
                })
                .collect();
        }
    }
    if pick.is_empty() {
        pick = by_primary
            .iter()
            .copied()
            .filter(|o| o.secondary.is_none())
            .collect();
    }
    let mut out: Vec<Choice> = Vec::new();
    for o in pick {
        for l in super::languages().iter().filter(|l| {
            o.processor.as_deref().map_or(true, |p| p == l.processor)
                && o.endian
                    .as_deref()
                    .map_or(true, |e| (e == "big") == l.big_endian)
                && o.size.map_or(true, |s| s == l.size)
                && o.variant.as_deref().map_or(true, |v| v == l.variant)
        }) {
            for c in &l.compilers {
                let preferred = o.compiler.as_deref() == Some(c.id.as_str());
                match out
                    .iter_mut()
                    .find(|x| x.language == l.id && x.compiler == c.id)
                {
                    Some(x) => x.preferred |= preferred,
                    None => out.push(Choice {
                        language: &l.id,
                        compiler: &c.id,
                        preferred,
                    }),
                }
            }
        }
    }
    out
}

/// The loader Ghidra names, and the keys it queries opinions with, for a
/// program repX has read.
pub fn keys(
    bytes: &[u8],
    p: &crate::parse::Program,
) -> Option<(&'static str, String, Option<String>)> {
    use crate::read::{u16_at, u32_at};
    let end = p.endianness;
    match p.format {
        Format::Elf => {
            let machine = u16_at(bytes, 18, end)?;
            let wide = bytes.get(4) == Some(&2);
            let flags = u32_at(bytes, if wide { 0x30 } else { 0x24 }, end)?;
            Some((
                "Executable and Linking Format (ELF)",
                machine.to_string(),
                Some((flags as i32).to_string()),
            ))
        }
        Format::Pe => {
            let pe = u32_at(bytes, 0x3c, end)? as usize;
            let machine = u16_at(bytes, pe.checked_add(4)?, end)?;
            Some(("Portable Executable (PE)", machine.to_string(), None))
        }
        Format::MachO => {
            let base = p.file_base as usize;
            let cpu = u32_at(bytes, base.checked_add(4)?, end)?;
            Some(("Mac OS X Mach-O", (cpu as i32).to_string(), None))
        }
        _ => None,
    }
}

/// The language and compiler Ghidra would pick for a program: the one its
/// loader's opinion prefers, else the first it allows.
pub fn choose_for(bytes: &[u8], p: &crate::parse::Program) -> Option<(&'static str, &'static str)> {
    let (loader, primary, secondary) = keys(bytes, p)?;
    let all = query(loader, &primary, secondary.as_deref());
    let best = all.iter().find(|c| c.preferred).or_else(|| all.first())?;
    Some((best.language, best.compiler))
}
