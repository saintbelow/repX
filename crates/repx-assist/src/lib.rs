//! repX's workbench and deterministic findings.
//!
//! - [`findings`]: rules over an [`Inspection`](repx_core::Inspection) and its
//!   strings that flag what is worth a person's attention, each citing the
//!   evidence it came from.
//! - [`workbench`]: one open file behind JSON requests, for the graphical and
//!   terminal interfaces; includes reversible byte patches.
//! - [`project`]: the names and comments an analyst gives a file.
//!
//! What this crate does not do: it never modifies or executes the binary beyond
//! reversible in-memory patches a person asks for, and it never touches the
//! network.

pub mod findings;
pub mod project;
pub mod workbench;

pub use findings::{analyze, Finding, Severity};
pub use workbench::Workbench;
