//! `.ldefs`: the language variants of a processor family and the compilers
//! each has.
//!
//! Ported from Ghidra 12.0.3's sleigh_arch.cc (`LanguageDescription::decode`,
//! `CompilerTag::decode`) and translate.cc (`TruncationTag::decode`)
//! (Apache-2.0); see third_party/ghidra/NOTICE.

use crate::xml::{self, Element};

/// One language variant, such as `x86:LE:64:default`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Language {
    pub id: String,
    pub processor: String,
    pub big_endian: bool,
    /// Byte order of instructions, when it differs from data's.
    pub instruction_endian: Option<String>,
    /// Address size in bits.
    pub size: u32,
    pub variant: String,
    pub version: String,
    pub slafile: String,
    pub processorspec: String,
    pub manualindexfile: Option<String>,
    pub deprecated: bool,
    pub description: String,
    pub compilers: Vec<Compiler>,
    /// Names other tools use: `(tool, name)`, such as `("gnu", "i386:x86-64")`.
    pub external_names: Vec<(String, String)>,
    /// Address spaces narrower than the language says: `(space, bytes)`.
    pub truncate: Vec<(String, u32)>,
    /// The `Processors/` folder the `.ldefs` came from.
    pub family: String,
}

/// A compiler a language supports, and its `.cspec`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Compiler {
    pub id: String,
    pub name: String,
    pub spec: String,
}

/// An integer as Ghidra's decoder reads one: `0x` hex, a leading `0` octal,
/// else decimal, with an optional sign.
pub fn int(s: &str) -> Option<i64> {
    let s = s.trim();
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let v = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()?
    } else if s.len() > 1 && s.starts_with('0') {
        u64::from_str_radix(&s[1..], 8).ok()?
    } else {
        s.parse::<u64>().ok()?
    } as i64;
    Some(if neg { v.wrapping_neg() } else { v })
}

/// A boolean as Ghidra's decoder reads one: starting with `t`, `y` or `1`.
pub fn boolean(s: &str) -> bool {
    matches!(s.as_bytes().first(), Some(b't' | b'y' | b'1'))
}

pub(crate) fn need<'a>(e: &'a Element, name: &str) -> Result<&'a str, String> {
    e.attr(name)
        .ok_or_else(|| format!("<{}> has no {name}", e.name))
}

/// The `<language>` elements of an `.ldefs` file.
pub fn parse(text: &str) -> Result<Vec<Language>, String> {
    let root = xml::parse(text)?;
    if root.name != "language_definitions" {
        return Err(format!("<{}> isn't <language_definitions>", root.name));
    }
    root.all("language").map(language).collect()
}

fn language(e: &Element) -> Result<Language, String> {
    let mut l = Language {
        id: need(e, "id")?.to_string(),
        processor: need(e, "processor")?.to_string(),
        big_endian: need(e, "endian")? == "big",
        instruction_endian: e.attr("instructionEndian").map(str::to_string),
        size: need(e, "size").and_then(|s| {
            int(s)
                .and_then(|v| u32::try_from(v).ok())
                .ok_or_else(|| format!("size {s:?}"))
        })?,
        variant: need(e, "variant")?.to_string(),
        version: need(e, "version")?.to_string(),
        slafile: need(e, "slafile")?.to_string(),
        processorspec: need(e, "processorspec")?.to_string(),
        manualindexfile: e.attr("manualindexfile").map(str::to_string),
        deprecated: e.attr("deprecated").is_some_and(boolean),
        ..Language::default()
    };
    for c in e.elements() {
        match c.name.as_str() {
            "description" => l.description = c.text(),
            "compiler" => l.compilers.push(Compiler {
                name: need(c, "name")?.to_string(),
                spec: need(c, "spec")?.to_string(),
                id: need(c, "id")?.to_string(),
            }),
            "truncate_space" => l.truncate.push((
                need(c, "space")?.to_string(),
                int(need(c, "size")?)
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or("truncate_space size")?,
            )),
            "external_name" => l
                .external_names
                .push((need(c, "tool")?.to_string(), need(c, "name")?.to_string())),
            _ => {}
        }
    }
    Ok(l)
}
