//! repX's own analysis intelligence.
//!
//! Every conclusion about a file is derived from its bytes by rules that live
//! in this crate, and cites the evidence it came from. repX's own language
//! model (`repx-slm`) chooses what to look at and how to say it, and never
//! supplies a fact.
//!
//! - [`findings`]: deterministic rules over an
//!   [`Inspection`](repx_core::Inspection) and its strings.
//! - [`mind`]: what each function does, inferred from its decoded code, with
//!   a confidence and the addresses that support it; and matching functions
//!   between two programs.
//! - [`ask`]: questions in plain English, run as queries on the analysis.
//! - [`desk`]: the actions the model can choose, and what it is told of them.
//! - [`crew`]: the conversation, and agents that work by themselves.
//! - [`knowledge`]: the written reference, and the person's own documents.
//! - [`library`]: an encyclopedia and answers about security, read offline.
//! - [`talker`]: conversation with the larger model on this computer.
//! - [`claude`]: conversation with Claude, for whoever switches it on.
//! - [`workbench`]: one open file behind JSON requests, for the graphical
//!   interface; includes reversible byte patches.
//! - [`project`]: the names and comments an analyst gives a file.
//! - [`notes`]: what the analyst chose to write down, searchable by relevance
//!   and by file.
//!
//! What this crate will not do: it never modifies or executes the binary, and
//! it has no network code. [`claude`] writes requests and reads replies, over a
//! connection that the caller provides once a person switches it on.

pub mod ask;
pub mod claude;
pub mod crew;
pub mod desk;
pub mod findings;
pub mod knowledge;
pub mod lessons;
pub mod library;
pub mod mind;
pub mod notes;
pub mod project;
pub mod talker;
pub mod workbench;

pub use ask::{Answer, Session};
pub use findings::{analyze, Finding, Severity};
pub use mind::{Belief, Mind};
pub use notes::{Note, Notebook};
pub use workbench::Workbench;
