//! repX's own small language model.
//!
//! It is trained from nothing by `tools/slm/train.py`, on examples repX writes
//! itself, and shipped inside the program. It chooses what to do next and how to
//! put an answer into words. It is not a store of facts: where a name, an
//! address or a claim belongs it writes a mark, and repX fills that in from its
//! analysis. Actions are marks too, and [`Mind::next`] only lets the model write
//! ones that can be carried out.

pub mod brain;
mod engine;
pub mod kernels;
pub mod pool;
mod tokens;
pub mod train;
pub mod vocab;

pub use engine::{Engine, State};
pub use tokens::Tokens;

use std::sync::{Arc, OnceLock};

/// The model that ships with repX, if it was built in.
#[cfg(feature = "builtin")]
pub fn builtin() -> Option<Arc<Slm>> {
    static MODEL: OnceLock<Option<Arc<Slm>>> = OnceLock::new();
    MODEL
        .get_or_init(|| Slm::read(include_bytes!("../model/repx.slm")).map(Arc::new))
        .clone()
}

#[cfg(not(feature = "builtin"))]
pub fn builtin() -> Option<Arc<Slm>> {
    None
}

/// The library that goes with the model; `repx-assist` reads it.
#[cfg(feature = "builtin")]
pub fn library() -> Option<&'static [u8]> {
    Some(include_bytes!("../model/library.pack"))
}

#[cfg(not(feature = "builtin"))]
pub fn library() -> Option<&'static [u8]> {
    None
}

/// Give a model read from elsewhere to everything that asks for [`shared`].
pub fn provide(m: Slm) {
    let _ = PROVIDED.set(Arc::new(m));
}

static PROVIDED: OnceLock<Arc<Slm>> = OnceLock::new();

/// The provided model, or else the one built in.
pub fn shared() -> Option<Arc<Slm>> {
    PROVIDED.get().cloned().or_else(builtin)
}

/// What may follow an action, as the trainer's `spec.py` lists it.
#[derive(Clone, Debug)]
pub struct Verb {
    pub token: u32,
    pub name: String,
    pub args: Vec<String>,
}

pub struct Slm {
    pub tokens: Tokens,
    engine: Engine,
    pub verbs: Vec<Verb>,
    do_: u32,
    say: u32,
    end: u32,
    obs: u32,
}

/// What the model decided.
#[derive(Clone, Debug, PartialEq)]
pub enum Move {
    /// An action and its arguments, without the brackets: `find`, `t:network`.
    Do(String, Vec<String>),
    /// Words, with marks still in place.
    Say(String),
}

impl Slm {
    /// Read a model file. `None` if it is not one, or is damaged.
    pub fn read(bytes: &[u8]) -> Option<Slm> {
        let (engine, head) = Engine::read(bytes)?;
        let tokens = Tokens::read(&head)?;
        if engine.vocabulary() != tokens.len() {
            return None;
        }
        let mut verbs = Vec::new();
        if let Some(repx_core::Json::Object(acts)) = head.get("acts") {
            for (name, args) in acts {
                verbs.push(Verb {
                    token: tokens.mark(name)?,
                    name: name.clone(),
                    args: args
                        .as_array()?
                        .iter()
                        .filter_map(|a| a.as_str().map(str::to_string))
                        .collect(),
                });
            }
        }
        Some(Slm {
            do_: tokens.mark("do")?,
            say: tokens.mark("say")?,
            end: tokens.mark("end")?,
            obs: tokens.mark("obs")?,
            tokens,
            engine,
            verbs,
        })
    }

    /// Whether `token` may stand where an argument of kind `want` belongs,
    /// given the marks already in the conversation.
    fn fits(&self, want: &str, token: u32, seen: &[bool]) -> bool {
        let Some(m) = self.tokens.name(token) else {
            return false;
        };
        let known = seen.get(token as usize).copied().unwrap_or(false);
        let numbered = |k: &str| {
            m.strip_prefix(k)
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
        };
        match want.trim_end_matches(['?', '*']) {
            "x" => {
                m == "it"
                    || known
                        && (numbered("fn") || numbered("im") || numbered("ad") || numbered("r"))
            }
            "st" => known && numbered("st"),
            "nu" => known && numbered("nu"),
            "kb" => known && numbered("kb"),
            "ag" => known && numbered("ag"),
            "topic" => m.starts_with("t:"),
            "rank" => m.starts_with("k:"),
            "count" => m.starts_with("q:"),
            "view" => m.starts_with("v:"),
            "role" => m.starts_with("role:"),
            _ => false,
        }
    }
}

/// One line of thought: a conversation, or an agent's run.
pub struct Mind {
    slm: Arc<Slm>,
    state: State,
    /// Marks that have appeared, by token. Only these can be referred to.
    seen: Vec<bool>,
    scores: Vec<f32>,
    /// How sure it was of the last thing it said, from 0 to 1.
    pub sure: f32,
}

impl Mind {
    pub fn new(slm: Arc<Slm>) -> Mind {
        Mind {
            state: State::new(&slm.engine),
            seen: vec![false; slm.tokens.len()],
            scores: vec![],
            sure: 1.0,
            slm,
        }
    }

    /// Take in text with marks in it.
    pub fn hear(&mut self, text: &str) {
        self.hear_most(text, usize::MAX);
    }

    /// The same, but no more than `limit` tokens of it. Nonsense takes many
    /// more than words do, and must not use up the room to think.
    pub fn hear_most(&mut self, text: &str, limit: usize) {
        for t in self.slm.tokens.encode(text).into_iter().take(limit) {
            self.push(t);
        }
    }

    fn push(&mut self, t: u32) {
        self.seen[t as usize] = true;
        self.scores = self.slm.engine.step(&mut self.state, t);
    }

    /// Room left, in tokens, before the model forgets how it began.
    pub fn room(&self) -> usize {
        engine::MAX_TOKENS.saturating_sub(self.state.len())
    }

    fn best(&self, ok: impl Fn(u32) -> bool) -> Option<u32> {
        (0..self.scores.len() as u32)
            .filter(|&t| ok(t))
            .max_by(|&a, &b| self.scores[a as usize].total_cmp(&self.scores[b as usize]))
    }

    /// Decide the next move. `allowed` can rule actions out, given the action
    /// and its arguments so far, for example to prevent repeating one.
    pub fn next(&mut self, allowed: &dyn Fn(&str, &[String]) -> bool) -> Move {
        let slm = self.slm.clone();
        let may_act = !self.possible(&slm, allowed).is_empty();
        let first = self.best(|t| t == slm.say || t == slm.do_ && may_act);
        if first == Some(slm.do_) {
            self.push(slm.do_);
            if let Some(m) = self.act(&slm, allowed) {
                return m;
            }
        }
        self.push(slm.say);
        self.speak(&slm)
    }

    /// The actions that are allowed and that something could be given to.
    fn possible<'s>(
        &self,
        slm: &'s Slm,
        allowed: &dyn Fn(&str, &[String]) -> bool,
    ) -> Vec<&'s Verb> {
        let marks = 0..slm.tokens.len() as u32;
        let given = |v: &Verb, i: usize, want: &str| {
            want.ends_with(['?', '*'])
                || marks.clone().any(|t| {
                    slm.fits(want, t, &self.seen)
                        && (i > 0 || {
                            let name = slm.tokens.name(t).unwrap_or("");
                            allowed(&v.name, &[name.to_string()])
                        })
                })
        };
        let open = |v: &&Verb| {
            allowed(&v.name, &[]) && v.args.iter().enumerate().all(|(i, a)| given(v, i, a))
        };
        slm.verbs.iter().filter(open).collect()
    }

    fn act(&mut self, slm: &Slm, allowed: &dyn Fn(&str, &[String]) -> bool) -> Option<Move> {
        let open = self.possible(slm, allowed);
        let t = self.best(|t| open.iter().any(|v| v.token == t))?;
        let verb = open.into_iter().find(|v| v.token == t)?.clone();
        self.push(t);
        let mut args: Vec<String> = Vec::new();
        for want in &verb.args {
            let optional = want.ends_with(['?', '*']);
            let most = if want.ends_with('*') { 4 } else { 1 };
            for _ in 0..most {
                let fits = |t: u32| {
                    slm.fits(want, t, &self.seen) && {
                        let mut tried = args.clone();
                        tried.extend(slm.tokens.name(t).map(str::to_string));
                        allowed(&verb.name, &tried)
                    }
                };
                // An optional one is given only if the model prefers it to going on.
                let Some(t) = self.best(|t| fits(t) || optional && t == slm.obs) else {
                    if optional {
                        break;
                    }
                    return None;
                };
                if t == slm.obs {
                    break;
                }
                self.push(t);
                args.push(slm.tokens.name(t)?.to_string());
            }
        }
        Some(Move::Do(verb.name, args))
    }

    fn speak(&mut self, slm: &Slm) -> Move {
        let mut out = Vec::new();
        let (mut doubt, mut least) = (0.0, 1.0f32);
        while out.len() < 120 && self.room() > 1 {
            // Words, marks for things already seen, and nothing else.
            let Some(t) = self.best(|t| {
                t == slm.end
                    || match slm.tokens.name(t) {
                        None => true,
                        Some(m) => self.sayable(slm, m, t),
                    }
            }) else {
                break;
            };
            let chance = self.chance(t);
            doubt -= chance.ln();
            least = least.min(chance);
            self.push(t);
            if t == slm.end {
                break;
            }
            out.push(t);
        }
        self.sure = (-doubt / (out.len() + 1) as f32).exp();
        // One wild guess spoils a sentence, however sure it is of the rest.
        if least < 0.04 {
            self.sure = 0.0;
        }
        Move::Say(slm.tokens.decode(&out).trim().to_string())
    }

    /// How well it would have written something itself, token by token: how
    /// likely it thought each one, and whether it was the first choice. Marks
    /// the parts of a lesson; see `examples/lessons.rs`.
    pub fn follow(&mut self, text: &str) -> Vec<(f32, bool)> {
        let mut out = Vec::new();
        for t in self.slm.tokens.encode(text) {
            if !self.scores.is_empty() {
                out.push((self.chance(t), self.best(|_| true) == Some(t)));
            }
            self.push(t);
        }
        out
    }

    /// How likely the model thought a token was, before any rule applied.
    fn chance(&self, t: u32) -> f32 {
        let top = self.scores.iter().copied().fold(f32::MIN, f32::max);
        let all: f32 = self.scores.iter().map(|s| (s - top).exp()).sum();
        ((self.scores[t as usize] - top).exp() / all).max(1e-9)
    }

    fn sayable(&self, slm: &Slm, m: &str, t: u32) -> bool {
        let digits = m.trim_start_matches(|c: char| c.is_ascii_alphabetic());
        let kind = &m[..m.len() - digits.len()];
        // <c3> and <w3> need <r3>; <s1> needs <kb1>; <g1> needs <ag1>.
        let source = match kind {
            "c" | "w" => format!("r{digits}"),
            "s" => format!("kb{digits}"),
            "g" => format!("ag{digits}"),
            "r" | "ag" => return self.seen[t as usize],
            "n" | "val" => return digits.is_empty(),
            _ => return false,
        };
        slm.tokens
            .mark(&source)
            .is_some_and(|s| self.seen[s as usize])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_damaged_model_is_refused() {
        assert!(Slm::read(b"").is_none());
        assert!(Slm::read(b"REPXSLM1\xff\xff\xff\xff").is_none());
        #[cfg(feature = "builtin")]
        {
            let whole = include_bytes!("../model/repx.slm");
            for n in [8, 12, 4000, whole.len() / 2, whole.len() - 1] {
                assert!(Slm::read(&whole[..n]).is_none(), "cut at {n}");
            }
        }
    }

    #[cfg(feature = "builtin")]
    #[test]
    fn it_can_only_name_what_it_has_been_shown() {
        let slm = builtin().expect("the model is built in");
        let mut m = Mind::new(slm);
        m.hear("<bos><chat><file><named><user>who calls <fn1>?");
        let Move::Do(verb, args) = m.next(&|_, _| true) else {
            panic!("expected an action");
        };
        assert_eq!((verb.as_str(), args), ("callers", vec!["fn1".to_string()]));
        m.hear("<obs><none>");
        let Move::Say(s) = m.next(&|_, _| true) else {
            panic!("expected words");
        };
        assert!(!s.contains("<r") && !s.is_empty(), "{s}");
        // Ruling every action out leaves only words.
        m.hear("<user>decompile <fn1>");
        assert!(matches!(m.next(&|_, _| false), Move::Say(_)));
    }

    /// A model of a few hundred numbers, enough to run.
    fn tiny() -> Vec<u8> {
        let (dim, inner, special) = (
            8usize,
            6usize,
            [
                "<do>", "<say>", "<end>", "<obs>", "<user>", "<it>", "<fn1>", "<find>", "<read>",
                "<t:net>",
            ],
        );
        let rows = special.len() + 256;
        let mut tensors = vec![("embed".to_string(), vec![rows, dim])];
        for (n, r, c) in [
            ("q", dim, dim),
            ("k", dim, dim),
            ("v", dim, dim),
            ("o", dim, dim),
            ("up", inner, dim),
            ("gate", inner, dim),
            ("down", dim, inner),
        ] {
            tensors.push((format!("0.{n}"), vec![r, c]));
        }
        tensors.extend(["0.n1", "0.n2", "norm"].map(|n| (n.to_string(), vec![dim])));
        let list: Vec<String> = tensors
            .iter()
            .map(|(n, s)| {
                format!(
                    "[\"{n}\",\"{}\",{s:?}]",
                    if s.len() == 2 { "i8" } else { "f32" }
                )
            })
            .collect();
        let head = format!(
            "{{\"dim\":{dim},\"layers\":1,\"heads\":2,\"inner\":{inner},\"special\":{special:?},\"merges\":[[\"61\",\"62\"]],\"acts\":{{\"find\":[\"topic\"],\"read\":[\"x\"]}},\"tensors\":[{}]}}",
            list.join(",")
        )
        // One more word than there are bytes, for the merge.
        .replace(&format!("[{rows}, {dim}]"), &format!("[{}, {dim}]", rows + 1));
        let mut out = b"REPXSLM1".to_vec();
        out.extend((head.len() as u32).to_le_bytes());
        out.extend(head.bytes());
        let mut seed = 7u32;
        let mut next = || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (seed >> 24) as u8
        };
        for (n, s) in &tensors {
            let rows = if n == "embed" { rows + 1 } else { s[0] };
            for _ in 0..rows {
                out.extend(0.01f32.to_le_bytes());
            }
            if s.len() == 2 {
                out.extend((0..rows * s[1]).map(|_| next()));
            }
        }
        out
    }

    #[test]
    fn no_damage_to_a_model_can_crash_it() {
        let whole = tiny();
        let run = |bytes: &[u8]| {
            let Some(slm) = Slm::read(bytes) else {
                return false;
            };
            let mut m = Mind::new(Arc::new(slm));
            m.hear("<user>ab read <fn1> \u{1F600}");
            for _ in 0..3 {
                m.next(&|_, _| true);
            }
            true
        };
        assert!(run(&whole), "the undamaged one runs");
        let head = 12 + u32::from_le_bytes([whole[8], whole[9], whole[10], whole[11]]) as usize;
        let (mut seed, mut ran) = (1u64, 0);
        for i in 0..6000 {
            let mut b = whole.clone();
            for _ in 0..=i % 3 {
                seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
                // Mostly the header, where the sizes are.
                let within = if i % 5 == 0 { b.len() } else { head };
                let at = (seed >> 33) as usize % within;
                b[at] = if i % 2 == 0 {
                    b"0123456789"[(seed >> 20) as usize % 10]
                } else {
                    (seed >> 24) as u8
                };
            }
            ran += run(&b) as usize;
        }
        assert!(
            ran > 100,
            "damage that leaves it readable is tried too: {ran}"
        );
    }
}
