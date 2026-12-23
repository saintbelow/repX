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

/// Java's `String.hashCode`.
fn java_hash(s: &str) -> i32 {
    s.encode_utf16()
        .fold(0i32, |h, c| h.wrapping_mul(31).wrapping_add(i32::from(c)))
}

/// `QueryResult.hashCode`, from its `LanguageCompilerSpecPair`'s.
fn result_hash(language: &str, compiler: &str) -> i32 {
    let cs = 31i32.wrapping_add(java_hash(compiler));
    let lang = 31i32.wrapping_add(java_hash(language));
    let pair = 31i32.wrapping_add(cs).wrapping_mul(31).wrapping_add(lang);
    31i32.wrapping_add(pair)
}

/// The order a `java.util.HashSet` (or a `HashMap`'s keys) built by adding
/// these hashes in turn iterates in: by bucket under the table's final
/// capacity, then by insertion. Duplicates are already gone.
fn java_order(hashes: &[i32]) -> Vec<usize> {
    let mut cap = 16usize;
    while hashes.len() * 4 > cap * 3 {
        cap *= 2;
    }
    let mut idx: Vec<usize> = (0..hashes.len()).collect();
    idx.sort_by_key(|&i| {
        let h = hashes[i] as u32;
        (((h ^ (h >> 16)) as usize) & (cap - 1), i)
    });
    idx
}

type Key = (Option<String>, Option<String>, Option<String>);

/// Ghidra's opinion database: for each loader, primary and secondary key,
/// the language and compiler pairs its opinions allow, in insertion order,
/// each with whether the first opinion to name it preferred it.
fn database() -> &'static Vec<(Key, Vec<Choice>)> {
    static DB: std::sync::OnceLock<Vec<(Key, Vec<Choice>)>> = std::sync::OnceLock::new();
    DB.get_or_init(|| {
        let mut db: Vec<(Key, Vec<Choice>)> = Vec::new();
        for o in super::opinions() {
            let key = (o.loader.clone(), o.primary.clone(), o.secondary.clone());
            let at = match db.iter().position(|e| e.0 == key) {
                Some(i) => i,
                None => {
                    db.push((key, Vec::new()));
                    db.len() - 1
                }
            };
            // Ghidra's language service leaves deprecated languages out.
            for l in super::languages()
                .iter()
                .filter(|l| !l.deprecated)
                .filter(|l| {
                    o.processor.as_deref().map_or(true, |p| p == l.processor)
                        && o.endian
                            .as_deref()
                            .map_or(true, |e| (e == "big") == l.big_endian)
                        && o.size.map_or(true, |s| s == l.size)
                        && o.variant
                            .as_deref()
                            .map_or(true, |v| v.eq_ignore_ascii_case(&l.variant))
                })
            {
                for c in &l.compilers {
                    let set = &mut db[at].1;
                    if !set.iter().any(|x| x.language == l.id && x.compiler == c.id) {
                        set.push(Choice {
                            language: &l.id,
                            compiler: &c.id,
                            preferred: o.compiler.as_deref() == Some(c.id.as_str()),
                        });
                    }
                }
            }
        }
        db
    })
}

/// A set's members in the order Java iterates it.
fn iterate(set: &[Choice]) -> Vec<Choice> {
    let hashes: Vec<i32> = set
        .iter()
        .map(|c| result_hash(c.language, c.compiler))
        .collect();
    java_order(&hashes)
        .into_iter()
        .map(|i| set[i].clone())
        .collect()
}

/// What Ghidra's opinion service answers for a loader and its keys: every
/// language and compiler the matching opinions allow, in the order Ghidra
/// lists them.
pub fn query(loader: &str, primary: &str, secondary: Option<&str>) -> Vec<Choice> {
    let db = database();
    let for_loader: Vec<&(Key, Vec<Choice>)> = db
        .iter()
        .filter(|e| e.0 .0.as_deref() == Some(loader))
        .collect();
    // The primary key exactly, or as one of a comma-separated list.
    let mut primary_key: Option<Option<String>> = for_loader
        .iter()
        .find(|e| e.0 .1.as_deref() == Some(primary))
        .map(|e| e.0 .1.clone());
    if primary_key.is_none() {
        // Java walks the keys in its HashMap's order.
        let mut keys: Vec<&Option<String>> = Vec::new();
        for e in &for_loader {
            if !keys.contains(&&e.0 .1) {
                keys.push(&e.0 .1);
            }
        }
        let hashes: Vec<i32> = keys
            .iter()
            .map(|k| k.as_deref().map_or(0, java_hash))
            .collect();
        primary_key = java_order(&hashes)
            .into_iter()
            .map(|i| keys[i])
            .find(|k| {
                k.as_deref().is_some_and(|p| {
                    p.split(',')
                        .any(|t| t.split_whitespace().collect::<String>() == primary)
                })
            })
            .cloned();
    }
    let Some(primary_key) = primary_key else {
        return Vec::new();
    };
    let by_primary: Vec<&(Key, Vec<Choice>)> = for_loader
        .into_iter()
        .filter(|e| e.0 .1 == primary_key)
        .collect();
    if let Some(e) = by_primary
        .iter()
        .find(|e| secondary.is_some() && e.0 .2.as_deref() == secondary)
    {
        return iterate(&e.1);
    }
    if let Some(sk) = secondary {
        // Secondary keys written as hex or bits, in the HashMap's order.
        let hashes: Vec<i32> = by_primary
            .iter()
            .map(|e| e.0 .2.as_deref().map_or(0, java_hash))
            .collect();
        let mut merged: Vec<Choice> = Vec::new();
        for i in java_order(&hashes) {
            let e = by_primary[i];
            if e.0 .2.as_deref().is_some_and(|c| secondary_matches(sk, c)) {
                for c in iterate(&e.1) {
                    if !merged
                        .iter()
                        .any(|x| x.language == c.language && x.compiler == c.compiler)
                    {
                        merged.push(c);
                    }
                }
            }
        }
        if !merged.is_empty() {
            return iterate(&merged);
        }
    }
    by_primary
        .iter()
        .find(|e| e.0 .2.is_none())
        .map(|e| iterate(&e.1))
        .unwrap_or_default()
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
            Some((
                "Portable Executable (PE)",
                machine.to_string(),
                Some(pe_compiler(bytes, p).to_string()),
            ))
        }
        Format::MachO => {
            let base = p.file_base as usize;
            let cpu = u32_at(bytes, base.checked_add(4)?, end)?;
            // The compiler, from section names (MachoLoader.detectCompilerName).
            // repX names a section `segment,section`.
            let has = |pre: &str| {
                p.sections.iter().any(|s| {
                    s.name
                        .rsplit(',')
                        .next()
                        .is_some_and(|n| n.starts_with(pre))
                })
            };
            let compiler = if has("__swift5") {
                Some("swift".to_string())
            } else if has("__gopclntab") || has("__go_buildinfo") {
                Some("golang".to_string())
            } else {
                None
            };
            Some(("Mac OS X Mach-O", (cpu as i32).to_string(), compiler))
        }
        Format::Coff => {
            let machine = u16_at(bytes, 0, end)?;
            let flags = u16_at(bytes, 18, end)?;
            let has = |pre: &str| p.sections.iter().any(|s| s.name.starts_with(pre));
            // Visual Studio's objects have linker directives or CodeView.
            let loader = if has(".drectve") || has(".debug$S") {
                "MS Common Object File Format (COFF)"
            } else {
                "Common Object File Format (COFF)"
            };
            let secondary = if has(".cormeta") {
                "cli".to_string()
            } else {
                flags.to_string()
            };
            Some((loader, (machine as i16).to_string(), Some(secondary)))
        }
        _ => None,
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

/// The compiler family Ghidra's PE loader reads from a file's DOS stub,
/// Rich header and sections (`PeLoader.CompilerOpinion`): the secondary key
/// of its opinion query. `visualstudio`, `gcc`, `clang`, `borlanddelphi`,
/// `borlandcpp`, `cli`, `rustc`, `golang` or `unknown`.
pub fn pe_compiler(bytes: &[u8], p: &crate::parse::Program) -> &'static str {
    use crate::read::u32_at;
    let le = crate::Endianness::Little;
    if super::noreturn::compiler_of(bytes, p) == super::noreturn::Compiler::Rust {
        return "rustc";
    }
    let Some(lfanew) = u32_at(bytes, 0x3c, le).map(|v| v as usize) else {
        return "unknown";
    };
    // .NET: the optional header's CLR data directory.
    let opt = lfanew + 24;
    let dirs = match crate::read::u16_at(bytes, opt, le) {
        Some(0x10b) => Some(opt + 96),
        Some(0x20b) => Some(opt + 112),
        _ => None,
    };
    if dirs
        .and_then(|d| u32_at(bytes, d + 14 * 8, le))
        .is_some_and(|va| va != 0)
    {
        return "cli";
    }
    #[derive(PartialEq, Clone, Copy)]
    enum C {
        Unknown,
        GccVs,
        GccVsClang,
        Clang,
        BorlandPascal,
        BorlandCpp,
        BorlandUnk,
    }
    let mut offset_choice = C::Unknown;
    if lfanew == 0x80 {
        offset_choice = C::GccVs;
    } else if lfanew == 0x78 {
        offset_choice = C::Clang;
    } else if lfanew >= 0x80 {
        let v1 = u32_at(bytes, 0x80, le).unwrap_or(0);
        let v2 = u32_at(bytes, 0x84, le).unwrap_or(0);
        if v1 != 0 && v2 != 0 && v1 ^ v2 == 0x536e_6144 {
            return "visualstudio";
        }
        if lfanew == 0x100 {
            offset_choice = C::BorlandPascal;
        } else if lfanew == 0x200 {
            offset_choice = C::BorlandCpp;
        } else if lfanew > 0x300 {
            return "unknown";
        }
    }
    let Some(asm) = bytes.get(0x40..0x140) else {
        return "unknown";
    };
    const BORLAND: [u8; 16] = [
        0xba, 0x10, 0x00, 0x0e, 0x1f, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21, 0x90,
        0x90,
    ];
    const MS: [u8; 14] = [
        0x0e, 0x1f, 0xba, 0x0e, 0x00, 0xb4, 0x09, 0xcd, 0x21, 0xb8, 0x01, 0x4c, 0xcd, 0x21,
    ];
    let mut asm_choice = if asm.starts_with(&BORLAND) {
        C::BorlandUnk
    } else if asm.starts_with(&MS) {
        C::GccVsClang
    } else {
        C::Unknown
    };
    let mut err_choice = C::Unknown;
    match find(asm, b"This") {
        None => asm_choice = C::Unknown,
        Some(at) => {
            let is = |s: &[u8]| at + s.len() < asm.len() && asm[at..].starts_with(s);
            if is(b"This program must be run under Win32\r\n$") {
                if matches!(offset_choice, C::BorlandCpp | C::BorlandPascal) {
                    return if offset_choice == C::BorlandCpp {
                        "borlandcpp"
                    } else {
                        "borlanddelphi"
                    };
                }
                err_choice = C::BorlandUnk;
            } else if is(b"This program cannot be run in DOS mode.\r\r\n$") {
                err_choice = C::GccVs;
            } else if is(b"This program cannot be run in DOS mode.$") {
                err_choice = C::Clang;
            }
        }
    }
    if err_choice == C::GccVs && asm_choice == C::GccVsClang && lfanew == 0x80 {
        if find(bytes, b"\xff Go buildinf:").is_some() || find(bytes, b" Go build ID: \"").is_some()
        {
            return "golang";
        }
        if u32_at(bytes, lfanew + 12, le).is_some_and(|v| v != 0) {
            return "gcc";
        }
    } else if (offset_choice == C::Clang || err_choice == C::Clang) && asm_choice == C::GccVsClang {
        return "clang";
    } else if err_choice == C::Unknown || asm_choice == C::Unknown {
        return "unknown";
    }
    if err_choice == C::BorlandUnk || asm_choice == C::BorlandUnk {
        return "borlandcpp";
    }
    let has = |n: &str| p.sections.iter().any(|s| s.name == n);
    if has("CODE") {
        return "borlanddelphi";
    }
    if has(".bss") {
        return "gcc";
    }
    if !has(".idata") {
        return "visualstudio";
    }
    if has(".tls") {
        return "borlandcpp";
    }
    "unknown"
}

/// The language and compiler Ghidra would pick for a program: the one its
/// loader's opinion prefers, else the first it allows.
pub fn choose_for(bytes: &[u8], p: &crate::parse::Program) -> Option<(&'static str, &'static str)> {
    let (loader, primary, secondary) = keys(bytes, p)?;
    let mut all = query(loader, &primary, secondary.as_deref());
    // The ELF loader keeps the languages of the file's width and byte order.
    if p.format == Format::Elf {
        let wide = bytes.get(4) == Some(&2);
        let big = bytes.get(5) == Some(&2);
        all.retain(|c| {
            super::language(c.language)
                .is_some_and(|l| (l.size > 32) == wide && l.big_endian == big)
        });
    }
    // Ghidra's importer takes the first preferred.
    let best = all.iter().find(|c| c.preferred)?;
    Some((best.language, best.compiler))
}
