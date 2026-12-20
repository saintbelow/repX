//! repX's own analysis intelligence.
//!
//! No language model, no trained weights, no datasets, no network. Every
//! conclusion is derived from the bytes of the file by rules that live in this
//! crate, and every conclusion cites the evidence it came from.
//!
//! - [`findings`]: deterministic rules over an
//!   [`Inspection`](repx_core::Inspection) and its strings.
//! - [`mind`]: what each function does, inferred from its decoded code, with
//!   a confidence and the addresses that support it; and matching functions
//!   between two programs.
//! - [`ask`]: questions in plain English, run as queries on the analysis.
//! - [`workbench`]: one open file behind JSON requests, for the graphical
//!   interface; includes reversible byte patches.
//! - [`project`]: the names and comments an analyst gives a file.
//! - [`notes`]: what the analyst chose to write down, searchable by relevance
//!   and by file.
//!
//! What this crate will not do (VISION principles 2 and 3): it never modifies
//! or executes the binary, and it never sends anything off the machine.

pub mod ask;
pub mod findings;
pub mod mind;
pub mod notes;
pub mod project;
pub mod workbench;

pub use ask::{Answer, Session};
pub use findings::{analyze, Finding, Severity};
pub use mind::{Belief, Mind};
pub use notes::{Note, Notebook};
pub use workbench::Workbench;
