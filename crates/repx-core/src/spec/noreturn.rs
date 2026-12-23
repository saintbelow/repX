//! Functions known never to return, by name: Ghidra's lists for each kind
//! of file and compiler (`Features/Base/data/*FunctionsThatDoNotReturn`),
//! chosen by `noReturnFunctionConstraints.xml`.
//!
//! Ported from Ghidra 12.0.3's NoReturnFunctionAnalyzer.java and
//! NonReturningFunctionNames.java, with the decision tree of
//! DecisionTree.java and DecisionNode.java (Apache-2.0); see
//! third_party/ghidra/NOTICE.

use crate::format::Format;
use crate::xml::{self, Element};

/// Which compiler built a program, as far as the lists care.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Compiler {
    Go,
    Rust,
    Other,
}

/// The executable format names Ghidra's loaders give.
pub fn format_name(f: Format) -> Option<&'static str> {
    Some(match f {
        Format::Elf => "Executable and Linking Format (ELF)",
        Format::MachO | Format::MachOFat => "Mac OS X Mach-O",
        Format::Pe => "Portable Executable (PE)",
        _ => return None,
    })
}

/// A node's constraint holds for a program with this format and compiler.
fn holds(e: &Element, format: &str, compiler: Compiler) -> Option<bool> {
    match e.name.as_str() {
        "executable_format" => Some(e.attr("name") == Some(format)),
        "compiler" => {
            // `id` must equal the compiler spec's id; `name` must contain the
            // program's compiler name.
            let id_ok = e.attr("id").map(|id| match compiler {
                Compiler::Go => id == "golang",
                _ => false,
            });
            let name_ok = e.attr("name").map(|n| match compiler {
                Compiler::Rust => n.contains("rustc"),
                Compiler::Go => n.contains("golang"),
                Compiler::Other => false,
            });
            match (id_ok, name_ok) {
                (None, None) => Some(false),
                (a, b) => Some(a.unwrap_or(true) && b.unwrap_or(true)),
            }
        }
        _ => None,
    }
}

/// Ghidra's decision tree: children first; a node's own value only when no
/// child decided.
fn decide(
    e: &Element,
    format: &str,
    compiler: Compiler,
    out: &mut Vec<String>,
    depth: usize,
) -> bool {
    if depth > 32 {
        return false;
    }
    let mut found = false;
    for c in e.elements() {
        if holds(c, format, compiler) == Some(true) {
            found |= decide(c, format, compiler, out, depth + 1);
        }
    }
    if !found {
        if let Some(v) = e.child("functionNamesFile") {
            out.push(v.text().trim().to_string());
            found = true;
        }
    }
    found
}

/// The list files that apply to a format and compiler.
pub fn files(format: Format, compiler: Compiler) -> Vec<String> {
    let Some(name) = format_name(format) else {
        return Vec::new();
    };
    let Some(text) = super::file("Features/Base/data/noReturnFunctionConstraints.xml") else {
        return Vec::new();
    };
    let Ok(root) = xml::parse(text) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for c in root.elements() {
        if holds(c, name, compiler) == Some(true) {
            decide(c, name, compiler, &mut out, 0);
        }
    }
    out
}

/// Names from the lists: exact ones, and prefixes (written with a trailing
/// `*`). Leading underscores are dropped, as Ghidra drops them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Names {
    pub exact: Vec<String>,
    pub prefixes: Vec<String>,
}

/// Read one list file's names.
pub fn read_list(text: &str, into: &mut Names) {
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let name = line.trim_start_matches('_').trim();
        if name.is_empty() {
            continue;
        }
        match name.strip_suffix('*') {
            Some(p) => into.prefixes.push(p.to_string()),
            None => into.exact.push(name.to_string()),
        }
    }
    into.exact.sort();
    into.exact.dedup();
}

impl Names {
    /// The names Ghidra's lists hold for a format and compiler.
    pub fn for_program(format: Format, compiler: Compiler) -> Names {
        let mut n = Names::default();
        for f in files(format, compiler) {
            if let Some(text) = super::file(&format!("Features/Base/data/{f}")) {
                read_list(text, &mut n);
            }
        }
        n
    }

    /// Whether a symbol by this name never returns, as Ghidra's analyzer
    /// decides: leading underscores stripped, then an exact name or a prefix.
    pub fn matches(&self, symbol: &str) -> bool {
        let name = symbol.trim_start_matches('_');
        self.exact
            .binary_search_by(|e| e.as_str().cmp(name))
            .is_ok()
            || self.prefixes.iter().any(|p| name.starts_with(p.as_str()))
    }
}

/// Ghidra's names for a format and compiler, read once.
pub fn known(format: Format, compiler: Compiler) -> &'static Names {
    use std::sync::OnceLock;
    static CACHE: [OnceLock<Names>; 12] = [const { OnceLock::new() }; 12];
    let f = match format {
        Format::Elf => 0,
        Format::MachO | Format::MachOFat => 1,
        Format::Pe => 2,
        _ => 3,
    };
    let c = match compiler {
        Compiler::Go => 0,
        Compiler::Rust => 1,
        Compiler::Other => 2,
    };
    CACHE[f * 3 + c].get_or_init(|| Names::for_program(format, compiler))
}

/// Ghidra's names for a file repX has parsed.
pub fn known_for(bytes: &[u8], p: &crate::parse::Program) -> &'static Names {
    known(p.format, compiler_of(bytes, p))
}

/// The compiler of a program, as the lists tell compilers apart: Go by its
/// build information or `pclntab`, Rust by its runtime's strings.
pub fn compiler_of(bytes: &[u8], p: &crate::parse::Program) -> Compiler {
    let has = |needle: &[u8]| {
        let mut at = 0;
        while let Some(k) = bytes
            .get(at..)
            .and_then(|b| b.iter().position(|&x| x == needle[0]))
        {
            let i = at + k;
            if bytes.get(i..i + needle.len()) == Some(needle) {
                return true;
            }
            at = i + 1;
        }
        false
    };
    let go_section = p
        .sections
        .iter()
        .any(|s| s.name.ends_with("gopclntab") || s.name == ".go.buildinfo");
    if go_section || has(b"\xff Go buildinf:") {
        Compiler::Go
    } else if has(b"/rustc/") || has(b"rust_panic") {
        Compiler::Rust
    } else {
        Compiler::Other
    }
}
