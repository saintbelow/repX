//! Chat formatting and the generation loop.
//!
//! Templates are rendered by remX itself (ChatML for Qwen/SmolLM, the Llama 3
//! header format, or a plain fallback), with one safety property the usual
//! "render a string, then tokenize it" approach lacks: message *content* is
//! encoded with special tokens disabled. A binary whose strings contain
//! `<|im_start|>system` can't open a new turn — it stays text.

use crate::clock::Instant;
use crate::gguf::Error;
use crate::model::{Model, Session};
use crate::sample::{Sampler, SamplerCfg};
use crate::tokenizer::{Tokenizer, Utf8Stream};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    System,
    User,
    Assistant,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::System => "system",
            Role::User => "user",
            Role::Assistant => "assistant",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Message {
    pub role: Role,
    pub content: String,
}

impl Message {
    pub fn new(role: Role, content: impl Into<String>) -> Message {
        Message {
            role,
            content: content.into(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Template {
    /// `<|im_start|>role\n…<|im_end|>`; `no_think` pre-fills an empty
    /// `<think></think>` block for Qwen3 hybrid-reasoning models.
    ChatMl {
        no_think: bool,
    },
    Llama3,
    Plain,
}

impl Template {
    pub fn detect(tok: &Tokenizer, chat_template: Option<&str>) -> Template {
        if tok.id("<|im_start|>").is_some() && tok.id("<|im_end|>").is_some() {
            let hybrid = chat_template.is_some_and(|t| t.contains("enable_thinking"));
            Template::ChatMl { no_think: hybrid }
        } else if tok.id("<|start_header_id|>").is_some() && tok.id("<|eot_id|>").is_some() {
            Template::Llama3
        } else {
            Template::Plain
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Template::ChatMl { .. } => "chatml",
            Template::Llama3 => "llama3",
            Template::Plain => "plain",
        }
    }

    /// Token ids for the conversation, ending where the assistant speaks.
    pub fn render(self, tok: &Tokenizer, msgs: &[Message]) -> Vec<u32> {
        let mut out = Vec::new();
        let sp = |s: &str| tok.id(s);
        match self {
            Template::ChatMl { no_think } => {
                let (start, end) = (sp("<|im_start|>").unwrap(), sp("<|im_end|>").unwrap());
                for m in msgs {
                    out.push(start);
                    tok.encode_plain(&format!("{}\n{}", m.role.name(), m.content), &mut out);
                    out.push(end);
                    tok.encode_plain("\n", &mut out);
                }
                out.push(start);
                tok.encode_plain("assistant\n", &mut out);
                if no_think {
                    if let (Some(a), Some(b)) = (sp("<think>"), sp("</think>")) {
                        out.push(a);
                        tok.encode_plain("\n\n", &mut out);
                        out.push(b);
                        tok.encode_plain("\n\n", &mut out);
                    }
                }
            }
            Template::Llama3 => {
                let (h0, h1, eot) = (
                    sp("<|start_header_id|>").unwrap(),
                    sp("<|end_header_id|>").unwrap(),
                    sp("<|eot_id|>").unwrap(),
                );
                if let Some(b) = sp("<|begin_of_text|>") {
                    out.push(b);
                }
                for m in msgs {
                    out.push(h0);
                    tok.encode_plain(m.role.name(), &mut out);
                    out.push(h1);
                    tok.encode_plain(&format!("\n\n{}", m.content.trim()), &mut out);
                    out.push(eot);
                }
                out.push(h0);
                tok.encode_plain("assistant", &mut out);
                out.push(h1);
                tok.encode_plain("\n\n", &mut out);
            }
            Template::Plain => {
                if tok.add_bos {
                    if let Some(b) = tok.bos {
                        out.push(b);
                    }
                }
                for m in msgs {
                    tok.encode_plain(
                        &format!("### {}:\n{}\n\n", m.role.name(), m.content),
                        &mut out,
                    );
                }
                tok.encode_plain("### assistant:\n", &mut out);
            }
        }
        out
    }

    /// Tokens that end the assistant's turn.
    pub fn stops(self, tok: &Tokenizer) -> Vec<u32> {
        let mut v: Vec<u32> = [
            "<|im_end|>",
            "<|endoftext|>",
            "<|eot_id|>",
            "<|end_of_text|>",
        ]
        .iter()
        .filter_map(|s| tok.id(s))
        .collect();
        v.extend(tok.eos);
        v.sort_unstable();
        v.dedup();
        v
    }
}

#[derive(Clone, Debug)]
pub struct GenParams {
    pub max_tokens: usize,
    pub sampler: SamplerCfg,
}

impl Default for GenParams {
    fn default() -> Self {
        GenParams {
            max_tokens: 1024,
            sampler: SamplerCfg::default(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub prompt_tokens: usize,
    /// Prompt tokens reused from the session's cache (not recomputed).
    pub cached_tokens: usize,
    pub gen_tokens: usize,
    pub prefill_ms: f64,
    pub decode_ms: f64,
    /// "stop", "length", "context", or "cancelled".
    pub stop: &'static str,
}

impl Stats {
    pub fn prefill_tps(&self) -> f64 {
        let n = (self.prompt_tokens - self.cached_tokens) as f64;
        if self.prefill_ms > 0.0 {
            n / self.prefill_ms * 1000.0
        } else {
            0.0
        }
    }
    pub fn decode_tps(&self) -> f64 {
        if self.decode_ms > 0.0 {
            self.gen_tokens as f64 / self.decode_ms * 1000.0
        } else {
            0.0
        }
    }
}

/// One unit of progress from a [`Stepper`].
#[derive(Debug)]
pub enum Step {
    /// A prompt chunk was processed: `done` of `total` new tokens.
    Prefill { done: usize, total: usize },
    /// Generated text (may be empty while a UTF-8 sequence is incomplete).
    Text(String),
    /// Finished; no more steps.
    Done(Stats),
}

/// Generation as a state machine the caller drives one step at a time — a
/// prompt chunk or one token per call. The CLI loops it; a browser worker
/// can yield between steps and stop whenever it likes.
pub struct Stepper {
    prompt: Vec<u32>,
    pos: usize,
    sampler: Sampler,
    utf8: Utf8Stream,
    history: Vec<u32>,
    stops: Vec<u32>,
    max_tokens: usize,
    stats: Stats,
    prefill_started: Option<Instant>,
    decode_started: Option<Instant>,
    finished: bool,
}

impl Stepper {
    pub fn new(
        s: &Session,
        ctx_train: usize,
        prompt: Vec<u32>,
        stops: &[u32],
        params: &GenParams,
    ) -> Result<Stepper, Error> {
        if prompt.is_empty() {
            return Err(Error("empty prompt".into()));
        }
        if prompt.len() >= s.ctx {
            return Err(Error(format!(
                "prompt is {} tokens; the context window is {} (raise --ctx, up to {ctx_train})",
                prompt.len(),
                s.ctx
            )));
        }
        // Keep the longest cached prefix, but always recompute the last
        // prompt token so there are logits to sample from.
        let common = s
            .tokens
            .iter()
            .zip(&prompt)
            .take_while(|(a, b)| a == b)
            .count()
            .min(prompt.len() - 1);
        Ok(Stepper {
            stats: Stats {
                prompt_tokens: prompt.len(),
                cached_tokens: common,
                stop: "length",
                ..Stats::default()
            },
            pos: common,
            history: prompt.clone(),
            prompt,
            sampler: Sampler::new(params.sampler.clone()),
            utf8: Utf8Stream::default(),
            stops: stops.to_vec(),
            max_tokens: params.max_tokens,
            prefill_started: None,
            decode_started: None,
            finished: false,
        })
    }

    fn finish(&mut self, why: &'static str) -> Step {
        self.finished = true;
        self.stats.stop = why;
        if let Some(t) = self.decode_started {
            self.stats.decode_ms = t.elapsed().as_secs_f64() * 1000.0;
        }
        Step::Done(self.stats.clone())
    }

    /// Stop early (e.g. the user hit Ctrl-C); the next step reports Done.
    pub fn cancel(&mut self) {
        if !self.finished {
            self.stats.stop = "cancelled";
            self.max_tokens = 0;
        }
    }

    pub fn step(&mut self, model: &Model, tok: &Tokenizer, s: &mut Session) -> Result<Step, Error> {
        if self.finished {
            return Ok(Step::Done(self.stats.clone()));
        }
        // A cancel lands between prompt chunks too, not only between tokens.
        if self.stats.stop == "cancelled" && self.stats.gen_tokens >= self.max_tokens {
            if let Some(t) = self
                .prefill_started
                .filter(|_| self.stats.prefill_ms == 0.0)
            {
                self.stats.prefill_ms = t.elapsed().as_secs_f64() * 1000.0;
            }
            return Ok(self.finish("cancelled"));
        }
        // Prompt first, one batch per step.
        if self.pos < self.prompt.len() {
            let t0 = *self.prefill_started.get_or_insert_with(Instant::now);
            let end = (self.pos + s.max_batch).min(self.prompt.len());
            let last = end == self.prompt.len();
            model.forward(s, &self.prompt[self.pos..end], self.pos, last)?;
            self.pos = end;
            if last {
                self.stats.prefill_ms = t0.elapsed().as_secs_f64() * 1000.0;
            }
            return Ok(Step::Prefill {
                done: self.pos - self.stats.cached_tokens,
                total: self.prompt.len() - self.stats.cached_tokens,
            });
        }
        self.decode_started.get_or_insert_with(Instant::now);
        if self.stats.gen_tokens >= self.max_tokens {
            let why = if self.stats.stop == "cancelled" {
                "cancelled"
            } else {
                "length"
            };
            let rest = self.utf8.finish();
            if !rest.is_empty() {
                return Ok(Step::Text(rest));
            }
            return Ok(self.finish(why));
        }
        let t = self.sampler.sample(&s.logits, &self.history);
        if self.stops.contains(&t) {
            let rest = self.utf8.finish();
            if !rest.is_empty() {
                self.max_tokens = self.stats.gen_tokens; // report Done next
                self.stats.stop = "stop";
                return Ok(Step::Text(rest));
            }
            return Ok(self.finish("stop"));
        }
        self.history.push(t);
        self.stats.gen_tokens += 1;
        let text = self.utf8.push(&tok.token_bytes(t));
        if self.pos + 1 >= s.ctx {
            self.max_tokens = self.stats.gen_tokens;
            self.stats.stop = "context";
            return Ok(Step::Text(text + &self.utf8.finish()));
        }
        model.forward(s, &[t], self.pos, true)?;
        self.pos += 1;
        Ok(Step::Text(text))
    }
}

/// Run `prompt` (reusing whatever prefix the session already holds), then
/// sample until a stop token, `max_tokens`, or `on_text` returns false.
pub fn generate(
    model: &Model,
    tok: &Tokenizer,
    s: &mut Session,
    prompt: &[u32],
    stops: &[u32],
    params: &GenParams,
    on_text: &mut dyn FnMut(&str) -> bool,
) -> Result<Stats, Error> {
    let mut st = Stepper::new(s, model.cfg.ctx_train, prompt.to_vec(), stops, params)?;
    loop {
        match st.step(model, tok, s)? {
            Step::Prefill { .. } => {}
            Step::Text(t) => {
                if !t.is_empty() && !on_text(&t) {
                    st.cancel();
                }
            }
            Step::Done(stats) => return Ok(stats),
        }
    }
}
