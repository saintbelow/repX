//! repX's workbench and deterministic findings.
//!
//! - [`findings`]: rules over an [`Inspection`](repx_core::Inspection) and its
//!   strings that flag what is worth a person's attention, each citing the
//!   evidence it came from.
//! - [`workbench`]: one open file behind JSON requests, for the graphical and
//!   terminal interfaces; includes reversible byte patches.
//! - [`project`]: the names, comments, types and bookmarks an analyst gives a
//!   file.
//! - [`workspace`]: a project folder of several files and their work.
//!
//! What this crate does not do: it never modifies or executes the binary beyond
//! reversible in-memory patches a person asks for, and it never touches the
//! network.

pub mod att;
pub mod autocomment;
pub mod findings;
pub mod operand;
pub mod project;
pub mod shape;
pub mod workbench;
pub mod workspace;

pub use findings::{analyze, Finding, Severity};
pub use workbench::{tables, Workbench};
