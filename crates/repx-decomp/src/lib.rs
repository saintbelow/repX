//! Ghidra's decompiler, ported to Rust from Ghidra 12.0.3's C++
//! (`Ghidra/Features/Decompiler/src/decompile/cpp`, Apache-2.0; see
//! third_party/ghidra/NOTICE). Each module names the Ghidra files it
//! follows.
//!
//! The port is checked against Ghidra itself: Ghidra's own regression
//! tests ([`datatest`]) run here as Ghidra's runner runs them, with p-code
//! and language details Ghidra produced (`tools/decomp_fixtures.py`), and
//! the state after each stage is compared with Ghidra's at the same stage.
//!
//! How far it has got is recorded in `design/features/features.txt` under
//! "Phase 6: Ghidra's decompiler"; [`coreaction::not_ported`] lists the
//! actions and rules a group runs that are not ported yet.

// The port keeps Ghidra's signatures, some of which are long, and its
// index loops, which other loops in the same function mirror.
#![allow(clippy::too_many_arguments)]
#![allow(clippy::needless_range_loop)]

pub mod action;
pub mod address;
pub mod arch;
pub mod block;
pub mod console;
pub mod coreaction;
pub mod cparse;
pub mod cppsort;
pub mod database;
pub mod datatest;
pub mod expression;
pub mod fixtures;
pub mod flow;
pub mod fspec;
pub mod fspec_call;
pub mod funcdata;
pub mod funcdata_block;
pub mod funcdata_varnode;
pub mod heritage;
pub mod ir;
pub mod modelrules;
pub mod op;
pub mod opbehavior;
pub mod ruleaction;
pub mod transform;
pub mod translate;
pub mod typeop;
pub mod types;
pub mod varmap;
pub mod varnode;

/// How far the port has got, in a phrase the CLI shows.
pub const STAGE: &str = "flow, heritage and lane splitting (Ghidra's firstpass group) are ported, matching Ghidra on 64 of its 78 regression tests";
