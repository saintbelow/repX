//! Byte-level BPE (GPT-2 style), the tokenizer of Qwen, Llama 3, SmolLM and
//! most current open models. The vocabulary and merge ranks come from the
//! GGUF file itself; nothing is downloaded.
//!
//! Encoding: split out special tokens (`<|im_start|>` …), pre-tokenize the
//! rest with the model's split rules (hand-written equivalents of the
//! `qwen2`, `llama-bpe` and `gpt2` patterns — no regex crate), map bytes to
//! the byte-level alphabet, then apply merges lowest-rank first.

use crate::gguf::{err, Error, Gguf, Value};
use std::collections::HashMap;
use std::sync::Mutex;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Pre {
    /// Qwen2/3: digits split one by one.
    Qwen2,
    /// Llama 3: digit runs of up to three.
    Llama3,
    /// GPT-2's original pattern.
    Gpt2,
}

pub struct Tokenizer {
    /// Token text in the byte-level alphabet (as stored in the file).
    vocab: Vec<String>,
    ids: HashMap<String, u32>,
    /// (left, right) → (rank, merged id).
    merges: HashMap<(u32, u32), (u32, u32)>,
    /// Special tokens to match verbatim in input, longest first.
    specials: Vec<(String, u32)>,
    /// Control tokens: never printed.
    control: Vec<bool>,
    byte_id: [u32; 256],
    unicode_to_byte: HashMap<char, u8>,
    pre: Pre,
    pub bos: Option<u32>,
    pub eos: Option<u32>,
    pub add_bos: bool,
    cache: Mutex<HashMap<String, Vec<u32>>>,
}

/// GPT-2's reversible byte ↔ printable-unicode map.
fn bytes_to_unicode() -> [char; 256] {
    let mut out = ['\0'; 256];
    let mut n = 0u32;
    for b in 0..256u32 {
        let printable =
            (33..=126).contains(&b) || (161..=172).contains(&b) || (174..=255).contains(&b);
        out[b as usize] = if printable {
            char::from_u32(b).unwrap()
        } else {
            n += 1;
            char::from_u32(255 + n).unwrap()
        };
    }
    out
}

impl Tokenizer {
    pub fn from_gguf(g: &Gguf) -> Result<Tokenizer, Error> {
        let model = g.get_str("tokenizer.ggml.model").unwrap_or("");
        if model != "gpt2" {
            return err(format!(
                "tokenizer '{model}' is not supported yet (remX speaks byte-level BPE: Qwen, Llama 3, SmolLM, Mistral Nemo…)"
            ));
        }
        let vocab: Vec<String> = g
            .get("tokenizer.ggml.tokens")
            .and_then(Value::as_arr)
            .ok_or_else(|| Error("GGUF has no tokenizer.ggml.tokens".into()))?
            .iter()
            .map(|v| v.as_str().unwrap_or("").to_string())
            .collect();
        let ids: HashMap<String, u32> = vocab
            .iter()
            .enumerate()
            .map(|(i, t)| (t.clone(), i as u32))
            .collect();
        let mut merges = HashMap::new();
        if let Some(ms) = g.get("tokenizer.ggml.merges").and_then(Value::as_arr) {
            for (rank, m) in ms.iter().enumerate() {
                let Some(m) = m.as_str() else { continue };
                let Some((a, b)) = m.split_once(' ') else {
                    continue;
                };
                if let (Some(&ia), Some(&ib), Some(&ic)) =
                    (ids.get(a), ids.get(b), ids.get(&format!("{a}{b}")))
                {
                    merges.entry((ia, ib)).or_insert((rank as u32, ic));
                }
            }
        }
        let types: Vec<u64> = g
            .get("tokenizer.ggml.token_type")
            .and_then(Value::as_arr)
            .map(|a| a.iter().map(|v| v.as_u64().unwrap_or(1)).collect())
            .unwrap_or_default();
        // 3 = control, 4 = user-defined: both are matched verbatim.
        let mut specials: Vec<(String, u32)> = types
            .iter()
            .enumerate()
            .filter(|(_, &t)| t == 3 || t == 4)
            .map(|(i, _)| (vocab[i].clone(), i as u32))
            .filter(|(s, _)| !s.is_empty())
            .collect();
        specials.sort_by_key(|s| std::cmp::Reverse(s.0.len()));
        let control = (0..vocab.len()).map(|i| types.get(i) == Some(&3)).collect();
        let b2u = bytes_to_unicode();
        let mut byte_id = [u32::MAX; 256];
        for (b, c) in b2u.iter().enumerate() {
            if let Some(&id) = ids.get(&c.to_string()) {
                byte_id[b] = id;
            }
        }
        let unicode_to_byte = b2u.iter().enumerate().map(|(b, &c)| (c, b as u8)).collect();
        let pre = match g.get_str("tokenizer.ggml.pre").unwrap_or("default") {
            "qwen2" | "deepseek-r1-qwen" => Pre::Qwen2,
            "llama-bpe" | "llama3" | "smaug-bpe" | "dbrx" | "tekken" => Pre::Llama3,
            _ => Pre::Gpt2,
        };
        let tok = |k: &str| {
            g.get_u64(k)
                .map(|v| v as u32)
                .filter(|&v| (v as usize) < vocab.len())
        };
        Ok(Tokenizer {
            bos: tok("tokenizer.ggml.bos_token_id"),
            eos: tok("tokenizer.ggml.eos_token_id"),
            add_bos: g
                .get("tokenizer.ggml.add_bos_token")
                .and_then(Value::as_bool)
                .unwrap_or(false),
            vocab,
            ids,
            merges,
            specials,
            control,
            byte_id,
            unicode_to_byte,
            pre,
            cache: Mutex::new(HashMap::new()),
        })
    }

    pub fn vocab_size(&self) -> usize {
        self.vocab.len()
    }

    pub fn id(&self, token: &str) -> Option<u32> {
        self.ids.get(token).copied()
    }

    pub fn is_control(&self, id: u32) -> bool {
        self.control.get(id as usize).copied().unwrap_or(false)
    }

    /// Encode text; special-token strings in it become their ids.
    pub fn encode(&self, text: &str) -> Vec<u32> {
        let mut out = Vec::new();
        let mut rest = text;
        while !rest.is_empty() {
            // Earliest special token occurrence (longest wins at a position).
            let hit = self
                .specials
                .iter()
                .filter_map(|(s, id)| rest.find(s.as_str()).map(|p| (p, s.len(), *id)))
                .min_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
            match hit {
                Some((p, len, id)) => {
                    self.encode_plain(&rest[..p], &mut out);
                    out.push(id);
                    rest = &rest[p + len..];
                }
                None => {
                    self.encode_plain(rest, &mut out);
                    break;
                }
            }
        }
        out
    }

    /// Encode text with no special-token handling (data, not instructions).
    pub fn encode_plain(&self, text: &str, out: &mut Vec<u32>) {
        for piece in pretokenize(text, self.pre) {
            if let Some(ids) = self.cache.lock().unwrap().get(piece) {
                out.extend(ids);
                continue;
            }
            let ids = self.bpe(piece);
            out.extend(&ids);
            let mut c = self.cache.lock().unwrap();
            if c.len() > 100_000 {
                c.clear();
            }
            c.insert(piece.to_string(), ids);
        }
    }

    fn bpe(&self, piece: &str) -> Vec<u32> {
        let mut ids: Vec<u32> = piece.bytes().map(|b| self.byte_id[b as usize]).collect();
        if ids.contains(&u32::MAX) {
            ids.retain(|&i| i != u32::MAX);
        }
        loop {
            let best = ids
                .windows(2)
                .enumerate()
                .filter_map(|(i, w)| self.merges.get(&(w[0], w[1])).map(|&(r, m)| (r, i, m)))
                .min();
            let Some((_, i, m)) = best else { break };
            ids[i] = m;
            ids.remove(i + 1);
        }
        ids
    }

    /// The raw bytes a token stands for (control tokens: none).
    pub fn token_bytes(&self, id: u32) -> Vec<u8> {
        let Some(t) = self.vocab.get(id as usize) else {
            return Vec::new();
        };
        if self.is_control(id) {
            return Vec::new();
        }
        if self.specials.iter().any(|(_, s)| *s == id) {
            return t.as_bytes().to_vec();
        }
        t.chars()
            .map(|c| self.unicode_to_byte.get(&c).copied())
            .collect::<Option<Vec<u8>>>()
            .unwrap_or_else(|| t.as_bytes().to_vec())
    }

    /// The token's text as stored (for display of special tokens).
    pub fn token_text(&self, id: u32) -> &str {
        self.vocab.get(id as usize).map_or("", String::as_str)
    }

    pub fn decode(&self, ids: &[u32]) -> String {
        let bytes: Vec<u8> = ids.iter().flat_map(|&i| self.token_bytes(i)).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

/// Streams tokens to text, holding back incomplete UTF-8 sequences.
#[derive(Default)]
pub struct Utf8Stream {
    pending: Vec<u8>,
}

impl Utf8Stream {
    pub fn push(&mut self, bytes: &[u8]) -> String {
        self.pending.extend_from_slice(bytes);
        let valid = match std::str::from_utf8(&self.pending) {
            Ok(_) => self.pending.len(),
            Err(e) if e.error_len().is_none() => e.valid_up_to(),
            Err(_) => {
                // Invalid bytes: emit lossily rather than stall.
                let s = String::from_utf8_lossy(&self.pending).into_owned();
                self.pending.clear();
                return s;
            }
        };
        let s = String::from_utf8(self.pending[..valid].to_vec()).unwrap_or_default();
        self.pending.drain(..valid);
        s
    }

    pub fn finish(&mut self) -> String {
        let s = String::from_utf8_lossy(&self.pending).into_owned();
        self.pending.clear();
        s
    }
}

// ---------------------------------------------------------------------------
// Pre-tokenization
// ---------------------------------------------------------------------------

fn is_l(c: char) -> bool {
    c.is_alphabetic()
}
fn is_n(c: char) -> bool {
    c.is_numeric()
}
fn is_s(c: char) -> bool {
    c.is_whitespace()
}
fn is_nl(c: char) -> bool {
    c == '\r' || c == '\n'
}

/// Split text into pieces exactly where the model's regex would.
///
/// qwen2:  `(?i:'s|'t|'re|'ve|'m|'ll|'d)|[^\r\n\p{L}\p{N}]?\p{L}+|\p{N}|
///          ?[^\s\p{L}\p{N}]+[\r\n]*|\s*[\r\n]+|\s+(?!\S)|\s+`
/// llama3: the same with `\p{N}{1,3}`.
/// gpt2:   `'s|'t|'re|'ve|'m|'ll|'d| ?\p{L}+| ?\p{N}+| ?[^\s\p{L}\p{N}]+|\s+(?!\S)|\s+`
pub fn pretokenize(text: &str, pre: Pre) -> Vec<&str> {
    let cs: Vec<(usize, char)> = text.char_indices().collect();
    let n = cs.len();
    let at = |i: usize| cs.get(i).map(|c| c.1);
    let byte = |i: usize| if i < n { cs[i].0 } else { text.len() };
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        let len = match pre {
            Pre::Gpt2 => match_gpt2(&at, i, n),
            _ => match_qwen(&at, i, n, if pre == Pre::Qwen2 { 1 } else { 3 }),
        };
        let j = i + len.max(1);
        out.push(&text[byte(i)..byte(j)]);
        i = j;
    }
    out
}

fn contraction(at: &dyn Fn(usize) -> Option<char>, i: usize, ci: bool) -> usize {
    if at(i) != Some('\'') {
        return 0;
    }
    let low = |k: usize| at(k).map(|c| if ci { c.to_ascii_lowercase() } else { c });
    match (low(i + 1), low(i + 2)) {
        (Some('r'), Some('e')) | (Some('v'), Some('e')) | (Some('l'), Some('l')) => 3,
        (Some('s' | 't' | 'm' | 'd'), _) => 2,
        _ => 0,
    }
}

fn run(at: &dyn Fn(usize) -> Option<char>, mut i: usize, f: impl Fn(char) -> bool) -> usize {
    let s = i;
    while at(i).is_some_and(&f) {
        i += 1;
    }
    i - s
}

/// Whitespace alternatives shared by all patterns: `\s+(?!\S)|\s+`.
fn ws_tail(at: &dyn Fn(usize) -> Option<char>, i: usize, n: usize) -> usize {
    let w = run(at, i, is_s);
    if w == 0 {
        return 0;
    }
    if i + w >= n || w == 1 {
        w
    } else {
        w - 1
    }
}

fn match_qwen(at: &dyn Fn(usize) -> Option<char>, i: usize, n: usize, digits: usize) -> usize {
    let c = at(i).unwrap();
    let k = contraction(at, i, true);
    if k > 0 {
        return k;
    }
    // [^\r\n\p{L}\p{N}]?\p{L}+
    if is_l(c) {
        return run(at, i, is_l);
    }
    if !is_nl(c) && !is_n(c) && at(i + 1).is_some_and(is_l) {
        return 1 + run(at, i + 1, is_l);
    }
    // \p{N}{1,digits}
    if is_n(c) {
        return run(at, i, is_n).min(digits);
    }
    // ' ?[^\s\p{L}\p{N}]+[\r\n]*'
    let other = |c: char| !is_s(c) && !is_l(c) && !is_n(c);
    let sp = usize::from(c == ' ' && at(i + 1).is_some_and(other));
    let o = run(at, i + sp, other);
    if o > 0 {
        return sp + o + run(at, i + sp + o, is_nl);
    }
    // \s*[\r\n]+ — ends at the last newline of the whitespace run.
    let w = run(at, i, is_s);
    if let Some(last) = (i..i + w).rev().find(|&k| at(k).is_some_and(is_nl)) {
        return last + 1 - i;
    }
    ws_tail(at, i, n)
}

fn match_gpt2(at: &dyn Fn(usize) -> Option<char>, i: usize, n: usize) -> usize {
    let c = at(i).unwrap();
    let k = contraction(at, i, false);
    if k > 0 {
        return k;
    }
    let sp = usize::from(c == ' ');
    for class in [is_l as fn(char) -> bool, is_n] {
        let r = run(at, i + sp, class);
        if r > 0 {
            return sp + r;
        }
    }
    let other = |c: char| !is_s(c) && !is_l(c) && !is_n(c);
    let r = run(at, i + sp, other);
    if r > 0 {
        return sp + r;
    }
    ws_tail(at, i, n)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn split(s: &str, p: Pre) -> Vec<&str> {
        pretokenize(s, p)
    }

    #[test]
    fn qwen_pretokenizer_matches_the_regex() {
        assert_eq!(split("Hello world", Pre::Qwen2), ["Hello", " world"]);
        assert_eq!(
            split("x = 12345;", Pre::Qwen2),
            ["x", " =", " ", "1", "2", "3", "4", "5", ";"]
        );
        assert_eq!(
            split("x = 12345;", Pre::Llama3),
            ["x", " =", " ", "123", "45", ";"]
        );
        assert_eq!(split("I'M here", Pre::Qwen2), ["I", "'M", " here"]);
        assert_eq!(split("a  b", Pre::Qwen2), ["a", " ", " b"]);
        assert_eq!(split("a\n\n  b", Pre::Qwen2), ["a", "\n\n", " ", " b"]);
        assert_eq!(split("end.  \n", Pre::Qwen2), ["end", ".", "  \n"]);
        // One non-letter may prefix a word: "(fn" is a single piece.
        assert_eq!(split("(fn) {\n", Pre::Qwen2), ["(fn", ")", " {\n"]);
        assert_eq!(split("trailing   ", Pre::Qwen2), ["trailing", "   "]);
        assert_eq!(split("日本語 text", Pre::Qwen2), ["日本語", " text"]);
    }

    #[test]
    fn gpt2_pretokenizer() {
        assert_eq!(
            split("Hello world 42!!", Pre::Gpt2),
            ["Hello", " world", " 42", "!!"]
        );
        assert_eq!(split("it's", Pre::Gpt2), ["it", "'s"]);
    }

    #[test]
    fn utf8_stream_holds_partial_sequences() {
        let mut s = Utf8Stream::default();
        let e = "é".as_bytes();
        assert_eq!(s.push(&e[..1]), "");
        assert_eq!(s.push(&e[1..]), "é");
        assert_eq!(s.push(b"ok"), "ok");
    }

    #[test]
    fn byte_map_is_a_bijection() {
        let m = bytes_to_unicode();
        let set: std::collections::HashSet<char> = m.iter().copied().collect();
        assert_eq!(set.len(), 256);
        assert_eq!(m[b'A' as usize], 'A');
        assert_eq!(m[b' ' as usize], 'Ġ');
        assert_eq!(m[b'\n' as usize], 'Ċ');
    }
}
