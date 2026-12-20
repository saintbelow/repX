//! repX's own analysis intelligence.
//!
//! No language model, no trained weights, no datasets, no network. Every
//! conclusion is derived from the bytes of the file by rules that live in this
//! crate, and every conclusion cites the evidence it came from.
//!
//! - [`findings`]: deterministic rules over an
//!   [`Inspection`](repx_core::Inspection) and its strings.
//! - [`notes`]: what the analyst chose to write down, searchable by relevance
//!   and by file.
//!
//! What this crate will not do (VISION principles 2 and 3): it never modifies
//! or executes the binary, and it never sends anything off the machine.

pub mod findings;
pub mod notes;

pub use findings::{analyze, Finding, Severity};
pub use notes::{Note, Notebook};
