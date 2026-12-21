//! The larger model's tokenizer: byte pairs, split the way its makers split.

use std::collections::HashMap;

pub struct Vocab {
    words: Vec<Vec<u8>>,
    bytes: [u32; 256],
    /// Joining two tokens: how early it happens, and what it makes.
    joins: HashMap<(u32, u32), (u32, u32)>,
    /// Marks such as `<|im_start|>`, longest first.
    marks: Vec<(String, u32)>,
}

impl Vocab {
    /// `words` is a length (two bytes) and the bytes of each token in turn;
    /// `joins` is three numbers of four bytes for each join, earliest first.
    pub fn read(words: &[u8], joins: &[u8], marks: Vec<(String, u32)>) -> Option<Vocab> {
        let (mut list, mut i) = (Vec::new(), 0);
        while i < words.len() {
            let n = u16::from_le_bytes([words[i], *words.get(i + 1)?]) as usize;
            list.push(words.get(i + 2..i + 2 + n)?.to_vec());
            i += 2 + n;
        }
        let mut bytes = [0; 256];
        for (i, w) in list.iter().enumerate() {
            if let [b] = w[..] {
                bytes[b as usize] = i as u32;
            }
        }
        let n = |c: &[u8]| u32::from_le_bytes([c[0], c[1], c[2], c[3]]);
        let joins: HashMap<_, _> = joins
            .chunks_exact(12)
            .enumerate()
            .map(|(rank, c)| ((n(c), n(&c[4..])), (rank as u32, n(&c[8..]))))
            .collect();
        let sound = |t: &u32| (*t as usize) < list.len();
        if joins.values().any(|j| !sound(&j.1)) {
            return None;
        }
        let mut marks = marks;
        marks.sort_by_key(|m| std::cmp::Reverse(m.0.len()));
        Some(Vocab {
            words: list,
            bytes,
            joins,
            marks,
        })
    }

    pub fn mark(&self, name: &str) -> Option<u32> {
        self.marks.iter().find(|m| m.0 == name).map(|m| m.1)
    }

    /// Tokens of a text. Marks written in it count only if `marks` is set, so
    /// that text from a person or a file can't pass for one.
    pub fn encode(&self, text: &str, marks: bool) -> Vec<u32> {
        let mut out = Vec::new();
        let mut rest = text;
        while !rest.is_empty() {
            let next = marks
                .then(|| {
                    self.marks
                        .iter()
                        .filter_map(|m| Some((rest.find(&m.0)?, m)))
                        .min_by_key(|m| m.0)
                })
                .flatten();
            let (before, after, mark) = match next {
                Some((i, m)) => (&rest[..i], &rest[i + m.0.len()..], Some(m.1)),
                None => (rest, "", None),
            };
            for p in split(before) {
                self.join(p, &mut out);
            }
            out.extend(mark);
            rest = after;
        }
        out
    }

    fn join(&self, piece: &str, out: &mut Vec<u32>) {
        let mut s: Vec<u32> = piece.bytes().map(|b| self.bytes[b as usize]).collect();
        // Long pieces are rare, and joining is cheap at the length words have.
        while s.len() > 1 {
            let best = s
                .windows(2)
                .enumerate()
                .filter_map(|(i, w)| self.joins.get(&(w[0], w[1])).map(|j| (j.0, i, j.1)))
                .min();
            let Some((_, i, id)) = best else { break };
            s[i] = id;
            s.remove(i + 1);
        }
        out.extend(s);
    }

    /// The mark a token stands for, if it is one.
    pub fn name(&self, id: u32) -> Option<&str> {
        self.marks.iter().find(|m| m.1 == id).map(|m| m.0.as_str())
    }

    /// The bytes a token stands for; nothing for a mark.
    pub fn bytes(&self, id: u32) -> &[u8] {
        self.words.get(id as usize).map_or(&[], |w| w)
    }
}

/// Cut text as the pattern in the model's tokenizer file does:
/// contractions, words with one leading character, single digits, runs of
/// symbols, line ends, and spaces.
pub fn split(text: &str) -> Vec<&str> {
    let cs: Vec<(usize, char)> = text.char_indices().collect();
    let c = |i: usize| cs.get(i).map(|c| c.1);
    let letter = |i: usize| c(i).is_some_and(char::is_alphabetic);
    let digit = |i: usize| c(i).is_some_and(char::is_numeric);
    let space = |i: usize| c(i).is_some_and(char::is_whitespace);
    let line = |i: usize| matches!(c(i), Some('\r' | '\n'));
    let symbol = |i: usize| i < cs.len() && !letter(i) && !digit(i) && !space(i);
    let run = |mut i: usize, f: &dyn Fn(usize) -> bool| {
        while f(i) {
            i += 1;
        }
        i
    };
    let (mut out, mut i) = (Vec::new(), 0);
    while i < cs.len() {
        let short = |s: &str| {
            s.chars()
                .enumerate()
                .all(|(k, x)| c(i + 1 + k).is_some_and(|y| y.eq_ignore_ascii_case(&x)))
        };
        let end = if let Some(s) = (c(i) == Some('\''))
            .then(|| {
                ["s", "t", "re", "ve", "m", "ll", "d"]
                    .into_iter()
                    .find(|s| short(s))
            })
            .flatten()
        {
            i + 1 + s.len()
        } else if letter(i) || !line(i) && !digit(i) && letter(i + 1) {
            run(i + 1, &letter)
        } else if digit(i) {
            i + 1
        } else if symbol(i) || c(i) == Some(' ') && symbol(i + 1) {
            run(run(i + 1, &symbol), &line)
        } else {
            let all = run(i, &space);
            match (i..all).rev().find(|k| line(*k)) {
                Some(last) => last + 1,
                // Leave one space for the word that follows.
                None if all < cs.len() && all - i > 1 => all - 1,
                None => all,
            }
        };
        let at = |i: usize| cs.get(i).map_or(text.len(), |c| c.0);
        out.push(&text[at(i)..at(end)]);
        i = end;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_is_cut_where_the_pattern_cuts_it() {
        for (t, want) in [
            (
                "I'm here, it's 42!",
                vec!["I", "'m", " here", ",", " it", "'s", " ", "4", "2", "!"],
            ),
            ("a  b\n\n  c", vec!["a", " ", " b", "\n\n", " ", " c"]),
            (
                "x = foo(1);\n\treturn",
                vec!["x", " =", " foo", "(", "1", ");\n", "\treturn"],
            ),
            ("  \n \n end  ", vec!["  \n \n", " end", "  "]),
            ("naïve 函数", vec!["naïve", " 函数"]),
            ("", vec![]),
        ] {
            assert_eq!(split(t), want, "{t:?}");
        }
    }
}
