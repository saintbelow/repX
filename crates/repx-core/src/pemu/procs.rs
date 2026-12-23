//! Ported from Ghidra 12.0.3's ARMEmulateInstructionStateModifier.java
//! (Ghidra/Processors/ARM) (Apache-2.0; see third_party/ghidra/NOTICE).
//!
//! User-defined operations that a processor module gives Ghidra's emulator.
//! ARM's `BX`, `BLX` and exception returns write `ISAModeSwitch` and then
//! call `setISAMode`, which switches the decoder between ARM and Thumb by
//! setting the `TMode` context variable.
//!
//! Not yet ported: AArch64's multi-precision and SIMD helpers (`MP_INT_*`,
//! `SIMD_PIECE`, `a64_TBL`), PowerPC's `vectorPermute`, Xtensa's register
//! windows, and the 68000 and MIPS ISA-mode modifiers.

use super::machine::{Machine, Userop};

/// Define the operations the language's processor module provides.
pub fn install(m: &mut Machine) {
    if m.lang.id.starts_with("ARM") && m.lang.register("ISAModeSwitch").is_some() {
        // initialExecuteCallback: ISAModeSwitch mirrors the starting mode.
        let thumb = m.lang.id.contains("v8T") || m.lang.id.ends_with('T');
        m.set_context("TMode", thumb as u64);
        m.set_reg("ISAModeSwitch", thumb as u64);
        m.userop("setISAMode", |m, _| {
            let tb = m.reg("ISAModeSwitch").unwrap_or(0);
            if tb == 1 {
                m.set_context("TMode", 1);
                if m.pc & 1 == 1 {
                    return Ok(Userop::Goto(m.pc - 1));
                }
            } else if tb == 0 {
                if m.pc & 1 == 1 {
                    return Err(
                        "Flow to odd address occurred without setting TB register (Thumb mode)"
                            .into(),
                    );
                }
                m.set_context("TMode", 0);
            }
            Ok(Userop::Continue)
        });
    }
}
