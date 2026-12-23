//! `repx decompile FILE --engine ghidra`: Ghidra's decompiler, as repX's port
//! of it (crates/repx-decomp) gets there.
//!
//! The port reads p-code through `repx_decomp::translate::Translate`. Until
//! repX's SLEIGH gives full p-code for a file's processor, there is nothing
//! to give it here, and this says so rather than showing a partial result;
//! the port runs today on Ghidra's own p-code in its tests, against Ghidra's
//! regression tests.

use crate::Args;
use std::process::ExitCode;

pub fn decompile(bytes: &[u8], _args: &Args) -> ExitCode {
    let t = repx_core::triage(bytes);
    let stage = repx_decomp::STAGE;
    eprintln!(
        "repx: Ghidra's decompiler (--engine ghidra) is being ported: {stage}. \
         It needs full p-code from repX's SLEIGH, which isn't ready for {} yet; \
         decompile without --engine to use repX's own decompiler.",
        t.detection.arch
    );
    ExitCode::from(2)
}
