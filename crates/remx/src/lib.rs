//! remX — repX's own offline language-model engine.
//!
//! A from-scratch, dependency-free inference engine for open-weight
//! transformer models in GGUF format: memory-mapped loading ([`gguf`]),
//! quantized integer kernels with NEON fast paths ([`quant`]), byte-level BPE
//! ([`tokenizer`]), grouped-query attention, rotary positions and
//! mixture-of-experts ([`model`]), sampling ([`sample`]) and chat
//! formatting ([`chat`]). It runs natively with a thread pool, and in the
//! browser through `repx-wasm`.
//!
//! remX does not ship or train weights. It runs models you already have —
//! from `~/.repx/models` or Ollama's store ([`catalog`]) — locally, with no
//! server and no network. The weights keep their own licenses (e.g.
//! Qwen3: Apache-2.0).
//!
//! ```no_run
//! use remx::{Remx, chat::{Message, Role, GenParams}};
//! let rx = Remx::open(std::path::Path::new("model.gguf"), 8).unwrap();
//! let mut s = rx.session(4096);
//! let msgs = [Message::new(Role::User, "What does `call_indirect` do?")];
//! rx.chat(&mut s, &msgs, &GenParams::default(), &mut |t| { print!("{t}"); true }).unwrap();
//! ```

pub mod catalog;
pub mod chat;
pub mod clock;
pub mod gguf;
pub mod model;
#[cfg(target_arch = "aarch64")]
mod neon;
pub mod pool;
pub mod quant;
pub mod sample;
pub mod tokenizer;
#[doc(hidden)]
pub mod toy;
#[cfg(all(target_arch = "wasm32", target_feature = "simd128"))]
mod wsimd;

use chat::{GenParams, Message, Stats, Template};
use gguf::{Error, Gguf};
use model::{Model, Session};
use tokenizer::Tokenizer;

/// A loaded model, its tokenizer, and its chat format.
pub struct Remx {
    pub model: Model,
    pub tok: Tokenizer,
    pub template: Template,
    stops: Vec<u32>,
}

impl Remx {
    pub fn open(path: &std::path::Path, threads: usize) -> Result<Remx, Error> {
        Remx::from_gguf(Gguf::open(path)?, threads)
    }

    pub fn from_bytes(bytes: Vec<u8>, threads: usize) -> Result<Remx, Error> {
        Remx::from_gguf(Gguf::from_vec(bytes)?, threads)
    }

    pub fn from_gguf(g: Gguf, threads: usize) -> Result<Remx, Error> {
        let tok = Tokenizer::from_gguf(&g)?;
        let template = Template::detect(&tok, g.get_str("tokenizer.chat_template"));
        let model = Model::load(g, threads)?;
        if tok.vocab_size() > model.cfg.n_vocab {
            return Err(Error(format!(
                "tokenizer has {} tokens but the model only {}",
                tok.vocab_size(),
                model.cfg.n_vocab
            )));
        }
        let stops = template.stops(&tok);
        Ok(Remx {
            model,
            tok,
            template,
            stops,
        })
    }

    /// A conversation with a `ctx`-token window (capped at the model's).
    pub fn session(&self, ctx: usize) -> Session {
        // Prompt tokens per pass: bigger batches reuse each weight row more.
        let batch = if cfg!(target_arch = "wasm32") {
            16
        } else {
            128
        };
        self.model.session(ctx, batch)
    }

    pub fn render(&self, msgs: &[Message]) -> Vec<u32> {
        self.template.render(&self.tok, msgs)
    }

    /// Answer the conversation `msgs`, streaming text to `on_text` (return
    /// false to stop). The session's cache is reused for a shared prefix, so
    /// follow-up turns only process the new tokens.
    pub fn chat(
        &self,
        s: &mut Session,
        msgs: &[Message],
        params: &GenParams,
        on_text: &mut dyn FnMut(&str) -> bool,
    ) -> Result<Stats, Error> {
        let prompt = self.render(msgs);
        chat::generate(
            &self.model,
            &self.tok,
            s,
            &prompt,
            &self.stops,
            params,
            on_text,
        )
    }

    /// Raw completion of `text` (no chat template).
    pub fn complete(
        &self,
        s: &mut Session,
        text: &str,
        params: &GenParams,
        on_text: &mut dyn FnMut(&str) -> bool,
    ) -> Result<Stats, Error> {
        let mut prompt = Vec::new();
        if self.tok.add_bos {
            prompt.extend(self.tok.bos);
        }
        prompt.extend(self.tok.encode(text));
        chat::generate(
            &self.model,
            &self.tok,
            s,
            &prompt,
            &self.stops,
            params,
            on_text,
        )
    }

    /// One line describing the model, e.g. for a status bar.
    pub fn describe(&self) -> String {
        let c = &self.model.cfg;
        let moe = if c.n_expert > 0 {
            format!(", {} experts ({} active)", c.n_expert, c.n_expert_used)
        } else {
            String::new()
        };
        format!(
            "{} · {} · {} params{} · {} · ctx {}",
            c.name,
            c.arch,
            human(c.params),
            moe,
            c.quant,
            c.ctx_train
        )
    }
}

/// 30532122624 → "30.5B".
pub fn human(n: u64) -> String {
    match n {
        n if n >= 1_000_000_000 => format!("{:.1}B", n as f64 / 1e9),
        n if n >= 1_000_000 => format!("{:.0}M", n as f64 / 1e6),
        n => n.to_string(),
    }
}
