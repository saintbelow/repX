//! repX → WebAssembly bridge.
//!
//! Compiles [`repx_core::triage`] to `wasm32` and exposes it to JavaScript as a
//! single `triage_json(bytes) -> String` entry point. This is what rsaha.tech
//! loads to run first-pass binary triage **entirely in the browser** (the file
//! never leaves the user's machine) and inside a Vercel Edge function.
//!
//! On `wasm32` there is no hand-written assembly kernel, so the content hash is
//! produced by `repx-asm`'s portable Rust reference — the result is identical to
//! the native backends, which the workspace's cross-check tests guarantee.

use repx_core::{triage, Triage};
use serde::Serialize;
use wasm_bindgen::prelude::*;

/// Flat, display-friendly view of a [`Triage`], shaped for clean JSON.
///
/// We serialize the human-readable `Display` forms (and the hash as a hex
/// string, since a `u64` can exceed JS's safe integer range) rather than the
/// raw Rust enums — so the frontend gets `"arch": "x86-64"`, not `{"X86_64":null}`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TriageJson {
    size: usize,
    format: String,
    arch: String,
    word_size: String,
    endianness: String,
    /// Per-slice architectures for fat/universal binaries; empty otherwise.
    slices: Vec<String>,
    entropy: f64,
    entropy_label: String,
    /// Content fingerprint as `0x…` hex (FNV-1a-64).
    content_hash: String,
    hash_backend: String,
    /// Space-separated leading magic bytes.
    magic: String,
    notes: Vec<String>,
}

impl From<&Triage> for TriageJson {
    fn from(t: &Triage) -> Self {
        let d = &t.detection;
        TriageJson {
            size: t.size,
            format: d.format.to_string(),
            arch: d.arch.to_string(),
            word_size: d.word_size.to_string(),
            endianness: d.endianness.to_string(),
            slices: d.slices.iter().map(|a| a.to_string()).collect(),
            entropy: t.entropy,
            entropy_label: t.entropy_label.to_string(),
            content_hash: format!("0x{:016x}", t.content_hash),
            hash_backend: t.hash_backend.to_string(),
            magic: t.magic.clone(),
            notes: d.notes.clone(),
        }
    }
}

/// Run repX first-pass triage over `data` and return the report as JSON.
///
/// Never panics: on the (practically impossible) serialization failure it
/// returns `"{}"` so the caller always gets valid JSON.
#[wasm_bindgen]
pub fn triage_json(data: &[u8]) -> String {
    let report = triage(data);
    serde_json::to_string(&TriageJson::from(&report)).unwrap_or_else(|_| "{}".to_string())
}

/// Run triage **plus structural parsing** (segments, sections, symbols,
/// libraries) and return `{"triage": …, "program": … | null}` as JSON.
///
/// This uses repx-core's own dependency-free serializer, so the shape is
/// byte-for-byte what `repx info --json` prints natively (snake_case keys,
/// addresses as `0x…` strings). `program` is `null` for formats repX does not
/// structurally parse yet.
#[wasm_bindgen]
pub fn inspect_json(data: &[u8]) -> String {
    repx_core::inspect(data).to_json().to_string()
}

/// The repX crate version this WASM module was built from.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triage_json_shapes_an_elf() {
        // Minimal x86-64 ELF ident.
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        b[4] = 2; // 64-bit
        b[5] = 1; // little-endian
        b[0x12] = 0x3e; // x86-64
        let json = triage_json(&b);
        assert!(json.contains("\"format\":\"ELF\""));
        assert!(json.contains("\"arch\":\"x86-64\""));
        assert!(json.contains("\"contentHash\":\"0x"));
        assert!(json.contains("\"wordSize\":\"64-bit\""));
    }

    #[test]
    fn inspect_json_includes_structure_for_real_elf() {
        let b = include_bytes!("../../repx-core/tests/fixtures/hello_x64.o");
        let json = inspect_json(b);
        assert!(json.starts_with("{\"triage\":{"));
        assert!(json.contains("\"name\":\".text\""));
        assert!(json.contains("\"name\":\"main\""));
        // Addresses are hex strings, never raw u64 numbers.
        assert!(json.contains("\"addr\":\"0x"));
    }

    #[test]
    fn inspect_json_null_program_for_unparsed_formats() {
        let json = inspect_json(b"!<arch>\nnot parsed yet");
        assert!(json.ends_with("\"program\":null}"));
    }
}
