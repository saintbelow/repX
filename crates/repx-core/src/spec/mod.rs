//! Ghidra's language specifications and the analysis they drive.
//!
//! Ghidra describes each processor in data files: `.ldefs` list the language
//! variants and their compilers, a `.pspec` gives a processor's defaults
//! (program counter, register groups, context, volatile memory, symbols), a
//! `.cspec` gives a compiler's conventions (type sizes, stack pointer,
//! prototype models with their parameter and return storage, call fixups),
//! and `.opinion` files say which loader input maps to which language. The
//! function-start patterns (`data/patterns/`) and the lists of functions that
//! never return drive two of Ghidra's analyzers.
//!
//! The files are vendored byte for byte under `third_party/ghidra/` and
//! bundled into the binary by `build.rs`; this module reads them with
//! [`crate::xml`]. Every reader takes untrusted text: anything malformed is
//! an error, never a panic. `tools/make_spec_fixtures.sh` records how
//! Ghidra's own C++ reads the same files, and the tests compare.
//!
//! Ported from Ghidra 12.0.3's sleigh_arch.cc, architecture.cc, fspec.cc,
//! globalcontext.cc and type.cc (Apache-2.0); see third_party/ghidra/NOTICE.

pub mod abi;
pub mod cspec;
pub mod dump;
pub mod fstart;
pub mod ldefs;
pub mod noreturn;
pub mod opinion;
pub mod patterns;
pub mod pspec;
pub mod report;

// The SLEIGH tables' LZ coder, which build.rs also compresses the bundle with.
#[allow(clippy::duplicate_mod)]
#[path = "../sleigh/lz.rs"]
mod lz;

pub use cspec::Cspec;
pub use ldefs::{Compiler, Language};
pub use pspec::Pspec;

use std::sync::OnceLock;

/// The bundled files: path (relative to `third_party/ghidra/`) and text.
fn bundle() -> &'static [(String, String)] {
    static FILES: OnceLock<Vec<(String, String)>> = OnceLock::new();
    FILES.get_or_init(|| {
        let raw: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ghidra_spec.bin"));
        lz::decompress(raw).map(|b| split(&b)).unwrap_or_default()
    })
}

/// Unpack the bundle's `len path len data` records.
fn split(b: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut at = 0usize;
    let take = |n: usize, at: &mut usize| -> Option<&[u8]> {
        let s = b.get(*at..at.checked_add(n)?)?;
        *at += n;
        Some(s)
    };
    while let Some(n) = take(4, &mut at) {
        let n = u32::from_le_bytes([n[0], n[1], n[2], n[3]]) as usize;
        let Some(path) = take(n, &mut at) else { break };
        let path = String::from_utf8_lossy(path).into_owned();
        let Some(n) = take(4, &mut at) else { break };
        let n = u32::from_le_bytes([n[0], n[1], n[2], n[3]]) as usize;
        let Some(data) = take(n, &mut at) else { break };
        out.push((path, String::from_utf8_lossy(data).into_owned()));
    }
    out
}

/// Every bundled file's path, relative to `third_party/ghidra/`.
pub fn paths() -> impl Iterator<Item = &'static str> {
    bundle().iter().map(|f| f.0.as_str())
}

/// A bundled file by its path, relative to `third_party/ghidra/`.
pub fn file(path: &str) -> Option<&'static str> {
    bundle()
        .binary_search_by(|f| f.0.as_str().cmp(path))
        .ok()
        .map(|i| bundle()[i].1.as_str())
}

/// The processor family a file belongs to (`Processors/<family>/...`).
fn family(path: &str) -> Option<&str> {
    path.strip_prefix("Processors/")?.split('/').next()
}

/// A file in a processor's `data/languages/`, by name; like Ghidra, look in
/// its folders, then in every processor's.
pub fn language_file(family_name: &str, name: &str) -> Option<&'static str> {
    file(&format!("Processors/{family_name}/data/languages/{name}")).or_else(|| {
        let tail = format!("/{name}");
        let mine = format!("Processors/{family_name}/data/languages/");
        let all = || paths().filter(|p| p.contains("/data/languages/") && p.ends_with(&tail));
        all()
            .find(|p| p.starts_with(&mine))
            .or_else(|| all().next())
            .and_then(file)
    })
}

/// Every language variant the bundled `.ldefs` define, ordered by id.
pub fn languages() -> &'static [Language] {
    static LANGS: OnceLock<Vec<Language>> = OnceLock::new();
    LANGS.get_or_init(|| {
        let mut all = Vec::new();
        for (path, text) in bundle() {
            if path.ends_with(".ldefs") {
                if let (Some(fam), Ok(mut l)) = (family(path), ldefs::parse(text)) {
                    for x in &mut l {
                        x.family = fam.to_string();
                    }
                    all.extend(l);
                }
            }
        }
        all.sort_by(|a: &Language, b| a.id.cmp(&b.id));
        all
    })
}

/// A language variant by its id, such as `x86:LE:64:default`.
pub fn language(id: &str) -> Option<&'static Language> {
    let all = languages();
    all.binary_search_by(|l| l.id.as_str().cmp(id))
        .ok()
        .map(|i| &all[i])
}

impl Language {
    /// The processor specification.
    pub fn pspec(&self) -> Result<Pspec, String> {
        let text = language_file(&self.family, &self.processorspec)
            .ok_or_else(|| format!("{} isn't bundled", self.processorspec))?;
        pspec::parse(text)
    }

    /// The compiler specification for one of its compilers, by id.
    pub fn cspec(&self, compiler: &str) -> Result<Cspec, String> {
        let c = self
            .compilers
            .iter()
            .find(|c| c.id == compiler)
            .ok_or_else(|| format!("{} has no compiler {compiler}", self.id))?;
        let text = language_file(&self.family, &c.spec)
            .ok_or_else(|| format!("{} isn't bundled", c.spec))?;
        cspec::parse(text)
    }
}

/// Every opinion (which loader input maps to which language), from all
/// bundled `.opinion` files.
pub fn opinions() -> &'static [opinion::Opinion] {
    static ALL: OnceLock<Vec<opinion::Opinion>> = OnceLock::new();
    ALL.get_or_init(|| {
        bundle()
            .iter()
            .filter(|f| f.0.ends_with(".opinion"))
            .filter_map(|f| opinion::parse(&f.1).ok())
            .flatten()
            .collect()
    })
}

/// The language and compiler Ghidra picks for a file repX has parsed, by the
/// opinions of its loader: `(language id, compiler id)`.
pub fn for_file(bytes: &[u8], p: &crate::parse::Program) -> Option<(&'static str, &'static str)> {
    opinion::choose_for(bytes, p)
}

#[cfg(test)]
mod tests;
