//! Text to tokens and back, exactly as `tools/slm/tokens.py` does it.

use repx_core::Json;
use std::collections::HashMap;

pub struct Tokens {
    marks: Vec<String>,
    by_mark: HashMap<String, u32>,
    words: Vec<Vec<u8>>,
    /// Joining two tokens: which one it makes. Lower numbers join first.
    joins: HashMap<(u32, u32), u32>,
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 || !s.is_ascii() {
        return None;
    }
    (0..b.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

impl Tokens {
    pub(crate) fn read(head: &Json) -> Option<Tokens> {
        let marks: Vec<String> = head
            .get("special")?
            .as_array()?
            .iter()
            .map(|s| {
                let s = s.as_str()?;
                Some(s.strip_prefix('<')?.strip_suffix('>')?.to_string())
            })
            .collect::<Option<_>>()?;
        let base = marks.len() as u32;
        let mut words: Vec<Vec<u8>> = (0..=255u8).map(|b| vec![b]).collect();
        let mut ids: HashMap<Vec<u8>, u32> = words
            .iter()
            .enumerate()
            .map(|(i, w)| (w.clone(), base + i as u32))
            .collect();
        let mut joins = HashMap::new();
        for m in head.get("merges")?.as_array()? {
            let pair = m.as_array()?;
            let (a, b) = (
                unhex(pair.first()?.as_str()?)?,
                unhex(pair.get(1)?.as_str()?)?,
            );
            let id = base + words.len() as u32;
            joins.insert((*ids.get(&a)?, *ids.get(&b)?), id);
            let whole = [a, b].concat();
            ids.entry(whole.clone()).or_insert(id);
            words.push(whole);
        }
        Some(Tokens {
            by_mark: marks
                .iter()
                .enumerate()
                .map(|(i, m)| (m.clone(), i as u32))
                .collect(),
            marks,
            words,
            joins,
        })
    }

    pub fn len(&self) -> usize {
        self.marks.len() + self.words.len()
    }

    pub fn is_empty(&self) -> bool {
        false
    }

    /// The token for a mark written without its brackets.
    pub fn mark(&self, name: &str) -> Option<u32> {
        self.by_mark.get(name).copied()
    }

    /// The mark a token stands for, or `None` for ordinary text.
    pub fn name(&self, token: u32) -> Option<&str> {
        self.marks.get(token as usize).map(String::as_str)
    }

    pub fn encode(&self, text: &str) -> Vec<u32> {
        let mut out = Vec::new();
        let mut rest = text;
        while !rest.is_empty() {
            // Up to the next known mark is plain text.
            let next = rest.match_indices('<').find_map(|(i, _)| {
                let end = rest[i..].find('>')?;
                Some((i, i + end + 1, self.mark(&rest[i + 1..i + end])?))
            });
            let (plain, after) = next.map_or((rest, ""), |n| (&rest[..n.0], &rest[n.1..]));
            for p in pieces(plain) {
                self.piece(p, &mut out);
            }
            out.extend(next.map(|n| n.2));
            rest = after;
        }
        out
    }

    fn piece(&self, p: &str, out: &mut Vec<u32>) {
        let base = self.marks.len() as u32;
        let mut s: Vec<u32> = p.bytes().map(|b| base + b as u32).collect();
        while let Some((id, i)) = s
            .windows(2)
            .enumerate()
            .filter_map(|(i, w)| Some((*self.joins.get(&(w[0], w[1]))?, i)))
            .min()
        {
            s.splice(i..i + 2, [id]);
        }
        out.extend(s);
    }

    pub fn decode(&self, ids: &[u32]) -> String {
        let mut b = Vec::new();
        for &i in ids {
            match self.name(i) {
                Some(m) => b.extend(format!("<{m}>").bytes()),
                None => b.extend(
                    self.words
                        .get(i as usize - self.marks.len())
                        .into_iter()
                        .flatten(),
                ),
            }
        }
        String::from_utf8_lossy(&b).into_owned()
    }
}

/// Words with the space before them, single digits, runs of punctuation, and
/// other white space.
fn pieces(text: &str) -> Vec<&str> {
    let kind = |c: char| {
        if c.is_ascii_alphabetic() {
            0
        } else if c.is_ascii_digit() {
            1
        } else if c.is_whitespace() {
            3
        } else {
            2
        }
    };
    let cs: Vec<(usize, char)> = text.char_indices().collect();
    let at = |i: usize| cs.get(i).map_or(text.len(), |c| c.0);
    let (mut out, mut i) = (Vec::new(), 0);
    while i < cs.len() {
        let start = i;
        // One leading space belongs to what follows it.
        if cs[i].1 == ' ' && cs.get(i + 1).is_some_and(|c| kind(c.1) != 3) {
            i += 1;
        }
        let k = kind(cs[i].1);
        i += 1;
        while k != 1 && i < cs.len() && kind(cs[i].1) == k {
            i += 1;
        }
        out.push(&text[at(start)..at(i)]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_splits_as_the_trainer_splits_it() {
        assert_eq!(
            pieces("what's  up at 0x40?!"),
            ["what", "'", "s", "  ", "up", " at", " 0", "x", "4", "0", "?!"]
        );
        assert_eq!(pieces(""), Vec::<&str>::new());
        assert_eq!(pieces("é ü"), ["é", " ü"]);
    }
}
