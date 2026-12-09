//! remX in-process: the [`Model`] contract served by repX's own engine.
//!
//! No server, no socket: the GGUF is mapped into this process and answered
//! here. The output is still only text for a human to read — the model gets
//! no tools and no way back into repX.

use crate::client::{strip_think, AssistError, Model};
use crate::prompt::Prompt;
use remx::chat::{GenParams, Message, Role, Stats, Step, Stepper};
use remx::model::Session;
use remx::Remx;
use std::sync::Mutex;

/// A loaded remX model plus one conversation's KV cache.
pub struct Local {
    pub rx: Remx,
    /// Catalog name (`qwen3-coder:30b`, a file name…).
    pub label: String,
    pub tier: remx::catalog::Tier,
    pub params: GenParams,
    session: Mutex<Session>,
}

impl Local {
    /// Resolve `spec` (path, catalog name, tier, or `auto`) and load it.
    pub fn open(spec: &str, threads: usize, ctx: usize) -> Result<Local, AssistError> {
        let entry = remx::catalog::resolve(spec).map_err(AssistError::Local)?;
        let rx = Remx::open(&entry.path, threads)
            .map_err(|e| AssistError::Local(format!("{}: {e}", entry.name)))?;
        Ok(Local::new(rx, entry.name, ctx))
    }

    pub fn new(rx: Remx, label: String, ctx: usize) -> Local {
        let session = Mutex::new(rx.session(ctx));
        Local {
            tier: remx::catalog::Tier::of(rx.model.cfg.params),
            rx,
            label,
            params: GenParams::default(),
            session,
        }
    }

    /// Default worker threads: the performance cores' worth of parallelism.
    pub fn default_threads() -> usize {
        std::thread::available_parallelism()
            .map_or(4, |n| n.get())
            .clamp(1, 16)
    }

    /// Stream an answer to `msgs`; `on_event` sees prefill progress and text
    /// and returns false to stop. Returns the full text and the stats.
    pub fn stream(
        &self,
        msgs: &[Message],
        on_event: &mut dyn FnMut(Event<'_>) -> bool,
    ) -> Result<(String, Stats), AssistError> {
        self.stream_with(msgs, &self.params, on_event)
    }

    /// [`Local::stream`] with explicit generation settings.
    pub fn stream_with(
        &self,
        msgs: &[Message],
        params: &GenParams,
        on_event: &mut dyn FnMut(Event<'_>) -> bool,
    ) -> Result<(String, Stats), AssistError> {
        let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
        let prompt = self.rx.render(msgs);
        let stops = self.rx.template.stops(&self.rx.tok);
        let mut st = Stepper::new(&s, self.rx.model.cfg.ctx_train, prompt, &stops, params)
            .map_err(|e| AssistError::Local(e.to_string()))?;
        let mut text = String::new();
        loop {
            let step = st
                .step(&self.rx.model, &self.rx.tok, &mut s)
                .map_err(|e| AssistError::Local(e.to_string()))?;
            match step {
                Step::Prefill { done, total } => {
                    if !on_event(Event::Prefill { done, total }) {
                        st.cancel();
                    }
                }
                Step::Text(t) => {
                    text.push_str(&t);
                    if !t.is_empty() && !on_event(Event::Text(&t)) {
                        st.cancel();
                    }
                }
                Step::Done(stats) => return Ok((text, stats)),
            }
        }
    }

    /// Forget the conversation's cache (the next prompt starts fresh).
    pub fn reset(&self) {
        let mut s = self.session.lock().unwrap_or_else(|p| p.into_inner());
        s.tokens.clear();
    }
}

pub enum Event<'a> {
    Prefill { done: usize, total: usize },
    Text(&'a str),
}

impl Model for Local {
    fn name(&self) -> String {
        format!("remX · {} ({})", self.label, self.rx.describe())
    }

    fn complete(&self, prompt: &Prompt) -> Result<String, AssistError> {
        let msgs = [
            Message::new(Role::System, prompt.system.clone()),
            Message::new(Role::User, prompt.user.clone()),
        ];
        let (text, _) = self.stream(&msgs, &mut |_| true)?;
        Ok(strip_think(&text))
    }
}
