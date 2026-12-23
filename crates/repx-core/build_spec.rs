//! Bundle the Ghidra language description files repX reads at run time
//! (`repx_core::spec`): every vendored `.ldefs`, `.pspec`, `.cspec` and
//! `.opinion`, the function-start pattern files, and the lists of functions
//! that don't return. They are concatenated and compressed with the same LZ
//! coder as the SLEIGH tables, so the binary grows by a fraction of their
//! 2 MB of text.
//!
//! Bundle layout, before compression: for each file, a little-endian u32
//! path length, the path (relative to `third_party/ghidra/`), a u32 data
//! length and the data.

use std::path::Path;

fn wanted(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or("");
    let lang = rel.contains("/data/languages/");
    (lang
        && (name.ends_with(".ldefs")
            || name.ends_with(".pspec")
            || name.ends_with(".cspec")
            || name.ends_with(".opinion")))
        || (rel.contains("/data/patterns/") && name.ends_with(".xml"))
        || (rel.starts_with("Features/Base/data/")
            && (name == "noReturnFunctionConstraints.xml"
                || name.ends_with("FunctionsThatDoNotReturn")))
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            walk(root, &p, out);
        } else if let Ok(rel) = p.strip_prefix(root) {
            let rel = rel.to_string_lossy().replace('\\', "/");
            if wanted(&rel) {
                out.push(rel);
            }
        }
    }
}

/// Write `ghidra_spec.bin` into `out_dir`; empty when `enabled` is false.
pub fn bundle(ghidra: &Path, out_dir: &Path, enabled: bool) {
    println!("cargo:rerun-if-changed=build_spec.rs");
    println!(
        "cargo:rerun-if-changed={}",
        ghidra.join("Features").display()
    );
    let mut files = Vec::new();
    if enabled {
        walk(ghidra, ghidra, &mut files);
    }
    files.sort();
    let mut raw = Vec::new();
    for rel in &files {
        let data = std::fs::read(ghidra.join(rel)).expect("vendored Ghidra file");
        raw.extend_from_slice(&(rel.len() as u32).to_le_bytes());
        raw.extend_from_slice(rel.as_bytes());
        raw.extend_from_slice(&(data.len() as u32).to_le_bytes());
        raw.extend_from_slice(&data);
    }
    std::fs::write(out_dir.join("ghidra_spec.bin"), crate::lz::compress(&raw)).unwrap();
}
