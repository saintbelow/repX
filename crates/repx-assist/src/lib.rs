//! The repX assistant — a thin, human-in-the-loop layer over repX's analysis.
//!
//! Two halves, deliberately separable:
//!
//! 1. [`findings`] — **deterministic, offline** rules over an
//!    [`Inspection`](repx_core::Inspection) and its strings: W^X segments,
//!    packer markers, entry points outside code, capability-revealing imports,
//!    network/shell indicators. Every finding cites concrete evidence. This half
//!    needs no model and is always shown.
//! 2. A model, behind one narrow trait ([`Model`]): [`local`] runs remX —
//!    repX's own engine — in this process on a GGUF from disk; [`client`]
//!    talks to a **local** OpenAI-compatible server (Ollama, LM Studio,
//!    llama.cpp, vLLM). [`prompt`] packs the facts and findings into a
//!    bounded prompt; the answer is presented as *proposals* for a human to
//!    verify. [`memory`] is what the analyst chose to keep, recalled into
//!    later prompts.
//!
//! What this crate will not do (VISION principles 2 and 3):
//! - It never modifies or executes the binary. There is no patch path here.
//! - It never sends analysis off the machine unless explicitly allowed:
//!   non-loopback endpoints are refused without `allow_remote`.
//! - It treats strings recovered from the binary as untrusted data. They are
//!   fenced, sanitized, and the model is told not to follow instructions in them.

pub mod client;
pub mod findings;
pub mod http;
pub mod local;
pub mod memory;
pub mod prompt;

pub use client::{AssistError, Model, OpenAiCompat};
pub use findings::{analyze, Finding, Severity};
pub use local::Local;
pub use memory::Memory;
pub use prompt::{build_prompt, Prompt};
