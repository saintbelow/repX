//! A p-code emulator for every CPU: Ghidra's, in Rust.
//!
//! Ported from Ghidra 12.0.3's emulate.cc, emulateutil.cc, memstate.cc,
//! opbehavior.cc and float.cc, and from its Java emulation framework
//! (Apache-2.0; see third_party/ghidra/NOTICE).

pub mod arith;
pub mod behavior;
pub mod bigfloat;
pub mod bigint;
pub mod float;
pub mod wide;
