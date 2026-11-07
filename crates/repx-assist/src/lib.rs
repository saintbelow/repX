//! The repX assistant — a thin, human-in-the-loop layer over repX's analysis.
//!
//! Two halves, deliberately separable:
//!
//! 1. [`findings`] — **deterministic, offline** rules over an
//!    [`Inspection`](repx_core::Inspection) and its strings: W^X segments,
//!    packer markers, entry points outside code, capability-revealing imports,
//!    network/shell indicators. Every finding cites concrete evidence. This half
//!    needs no model and is always shown.
//! 2. [`client`] — a narrow client for a **local** OpenAI-compatible model
//!    server (Ollama, LM Studio, llama.cpp, vLLM). [`prompt`] packs the facts
//!    and findings into a bounded prompt; the model's answer is presented as
//!    *proposals* for a human to verify.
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
pub mod prompt;

pub use client::{AssistError, Model, OpenAiCompat};
pub use findings::{analyze, Finding, Severity};
pub use prompt::{build_prompt, Prompt};
