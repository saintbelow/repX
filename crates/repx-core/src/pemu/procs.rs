//! Ported from Ghidra 12.0.3's ARMEmulateInstructionStateModifier.java
//! (Ghidra/Processors/ARM) (Apache-2.0; see third_party/ghidra/NOTICE).
//!
//! User-defined operations that a processor module gives Ghidra's emulator.
//! ARM's `BX`, `BLX` and exception returns write `ISAModeSwitch` and then
//! call `setISAMode`, which switches the decoder between ARM and Thumb by
//! setting the `TMode` context variable. Ghidra 12.2's ARM specification,
//! which repX's own SLEIGH tables are built from, has no `ISAModeSwitch`:
//! it writes `TB` and passes it to `setISAMode(TB)`, so the mode is read
//! from whichever of the two the language has.
//!
//! Also MIPSEmulateInstructionStateModifier.java: MIPS16 and microMIPS
//! switch the same way through `ISAModeSwitch` and `ISA_MODE`.
//!
//! Not yet ported: AArch64's multi-precision and SIMD helpers (`MP_INT_*`,
//! `SIMD_PIECE`, `a64_TBL`), PowerPC's `vectorPermute`, Xtensa's register
//! windows, and the 68000 ISA-mode modifier.

use super::machine::{Machine, Userop};

/// Define the operations the language's processor module provides.
pub fn install(m: &mut Machine) {
    let has = |m: &Machine, op: &str| m.lang.userops.iter().any(|u| u == op);
    if m.lang.id.starts_with("ARM") && has(m, "setISAMode") {
        if let Some(switch) = ["ISAModeSwitch", "TB"]
            .into_iter()
            .find(|r| m.lang.register(r).is_some())
        {
            // initialExecuteCallback: the switch mirrors the starting mode.
            let thumb = m.lang.id.contains("v8T") || m.lang.id.ends_with('T');
            mode_switch(m, switch, "TMode", thumb, "Thumb mode");
        }
    }
    // MIPS16 and microMIPS: Ghidra 12.0.3's MIPS modifier switches ISA_MODE
    // after a branch from ISAModeSwitch; 12.2's specification calls
    // setISAMode(ISAModeSwitch) at the branch instead.
    if m.lang.id.starts_with("MIPS")
        && has(m, "setISAMode")
        && m.lang.register("ISAModeSwitch").is_some()
    {
        mode_switch(m, "ISAModeSwitch", "ISA_MODE", false, "16-bit mode");
    }
}

/// `setISAMode`: the mode in `switch` becomes context variable `var`; a
/// flow to an odd address in the alternate mode goes to the even one.
fn mode_switch(
    m: &mut Machine,
    switch: &'static str,
    var: &'static str,
    start: bool,
    alt: &'static str,
) {
    m.set_context(var, start as u64);
    m.set_reg(switch, start as u64);
    m.userop("setISAMode", move |m, _| {
        let tb = m.reg(switch).unwrap_or(0);
        if tb == 1 {
            m.set_context(var, 1);
            if m.pc & 1 == 1 {
                return Ok(Userop::Goto(m.pc - 1));
            }
        } else if tb == 0 {
            if m.pc & 1 == 1 {
                return Err(format!(
                    "Flow to odd address occurred without setting {switch} ({alt})"
                ));
            }
            m.set_context(var, 0);
        }
        Ok(Userop::Continue)
    });
}
