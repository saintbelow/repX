//! A p-code emulator for every CPU: Ghidra's, in Rust.
//!
//! Ghidra emulates any processor it has a SLEIGH specification for by
//! running the p-code SLEIGH translates each instruction into. This is that
//! emulator, ported from Ghidra 12.0.3's C++ (emulate.cc, emulateutil.cc,
//! memstate.cc, opbehavior.cc, float.cc) and Java emulation framework
//! (PcodeExecutor, PcodeThread, the userop library, OpBehavior*, FloatFormat
//! and BigFloat) (Apache-2.0; see third_party/ghidra/NOTICE):
//!
//! - [`arith`], [`behavior`], [`float`], [`bigfloat`], [`wide`]: what every
//!   p-code operation computes, exactly as Ghidra does, at every size;
//! - [`memstate`]: memory, registers and temporaries as sparse pages;
//! - [`machine`]: running instructions' p-code, with breakpoints, hooks on
//!   addresses and user-defined operations, and step and run limits;
//! - [`source`]: where p-code comes from (the seam repX's SLEIGH plugs into);
//! - [`lang`]: registers and spaces of a language; [`call`]: calling a
//!   function with arguments; [`procs`]: processor modules' operations.
//! - [`run`]: emulating one function on either engine, for the CLI and the
//!   workbench; [`snippet`]: p-code snippets, as Ghidra evaluates injections.
//!
//! `tests/pemu.rs` holds all of it to Ghidra's own output.

pub mod arith;
pub mod behavior;
pub mod bigfloat;
pub mod bigint;
pub mod call;
pub mod float;
pub mod lang;
pub mod machine;
pub mod memstate;
pub mod procs;
pub mod run;
pub mod snippet;
pub mod source;
pub mod wide;

pub use call::Convention;
pub use lang::Lang;
pub use machine::{Fault, Hook, Machine, Stop, Userop};
#[cfg(feature = "sleigh")]
pub use source::SleighSource;
pub use source::{DumpSource, PcodeSource};
