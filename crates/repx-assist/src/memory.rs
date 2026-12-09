//! remX's memory: how the model grows without anyone pretending to train it.
//!
//! The analyst saves notes ("func 280 is the license check") and approved
//! question/answer pairs. They live in one local JSONL file
//! (`~/.repx/remx/memory.jsonl`, or `$REPX_MEMORY`), are recalled into future
//! prompts by relevance (BM25 over words) and by file (content hash), and can
//! be exported as chat-format fine-tuning data when there's enough to train
//! on. Only the human writes memory; the model never does.

use repx_core::Json;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq)]
pub struct Note {
    pub id: u64,
    /// Unix seconds.
    pub at: u64,
    /// The note, or the approved answer of a Q&A pair.
    pub text: String,
    /// For a Q&A pair, the question.
    pub question: Option<String>,
    /// File the note is about (display name).
    pub file: Option<String>,
    /// Content hash (`0x…`, FNV-1a-64) of that file, to recall it exactly.
    pub hash: Option<String>,
}

impl Note {
    fn to_json(&self) -> Json {
        let opt = |v: &Option<String>| v.clone().map_or(Json::Null, Json::Str);
        Json::Object(vec![
            ("id".into(), Json::U64(self.id)),
            ("at".into(), Json::U64(self.at)),
            (
                "kind".into(),
                Json::str(if self.question.is_some() {
                    "qa"
                } else {
                    "note"
                }),
            ),
            ("question".into(), opt(&self.question)),
            ("text".into(), Json::str(self.text.clone())),
            ("file".into(), opt(&self.file)),
            ("hash".into(), opt(&self.hash)),
        ])
    }

    fn from_json(j: &Json) -> Option<Note> {
        let s = |k: &str| j.get(k).and_then(Json::as_str).map(str::to_string);
        Some(Note {
            id: j.get("id")?.as_u64()?,
            at: j.get("at").and_then(Json::as_u64).unwrap_or(0),
            text: s("text")?,
            question: s("question"),
            file: s("file"),
            hash: s("hash"),
        })
    }
}

pub struct Memory {
    path: PathBuf,
    pub notes: Vec<Note>,
}

fn words(s: &str) -> Vec<String> {
    s.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| w.len() >= 2)
        .map(|w| w.to_lowercase())
        .collect()
}

impl Memory {
    pub fn default_path() -> PathBuf {
        if let Some(p) = std::env::var_os("REPX_MEMORY") {
            return PathBuf::from(p);
        }
        let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
        home.map_or_else(|| PathBuf::from("remx-memory.jsonl"), PathBuf::from)
            .join(".repx")
            .join("remx")
            .join("memory.jsonl")
    }

    /// Load a memory file; a missing file is an empty memory, and lines that
    /// don't parse are skipped (a hand-edited file shouldn't brick recall).
    pub fn load(path: &Path) -> Memory {
        let notes = std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| Json::parse(l).ok())
            .filter_map(|j| Note::from_json(&j))
            .collect();
        Memory {
            path: path.to_path_buf(),
            notes,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append a note (assigned the next id) and persist it.
    pub fn add(&mut self, mut note: Note) -> std::io::Result<u64> {
        note.id = self.notes.iter().map(|n| n.id).max().unwrap_or(0) + 1;
        if note.at == 0 {
            note.at = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());
        }
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        writeln!(f, "{}", note.to_json())?;
        let id = note.id;
        self.notes.push(note);
        Ok(id)
    }

    /// Remove a note by id; rewrites the file. Returns whether it existed.
    pub fn forget(&mut self, id: u64) -> std::io::Result<bool> {
        let before = self.notes.len();
        self.notes.retain(|n| n.id != id);
        if self.notes.len() == before {
            return Ok(false);
        }
        let tmp = self.path.with_extension("jsonl.tmp");
        let body: String = self
            .notes
            .iter()
            .map(|n| format!("{}\n", n.to_json()))
            .collect();
        std::fs::write(&tmp, body)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(true)
    }

    /// The `k` most relevant notes: BM25 over words, plus a strong boost for
    /// notes about the same file (by content hash).
    pub fn recall(&self, query: &str, hash: Option<&str>, k: usize) -> Vec<&Note> {
        let docs: Vec<Vec<String>> = self
            .notes
            .iter()
            .map(|n| {
                words(&format!(
                    "{} {} {}",
                    n.question.as_deref().unwrap_or(""),
                    n.text,
                    n.file.as_deref().unwrap_or("")
                ))
            })
            .collect();
        let n = docs.len() as f64;
        let avg = docs.iter().map(Vec::len).sum::<usize>() as f64 / n.max(1.0);
        let mut df: HashMap<&str, usize> = HashMap::new();
        for d in &docs {
            for w in d.iter().map(String::as_str).collect::<HashSet<_>>() {
                *df.entry(w).or_default() += 1;
            }
        }
        let q: HashSet<String> = words(query).into_iter().collect();
        let mut scored: Vec<(f64, &Note)> = self
            .notes
            .iter()
            .zip(&docs)
            .map(|(note, d)| {
                let mut score = 0.0;
                for w in &q {
                    let tf = d.iter().filter(|x| *x == w).count() as f64;
                    if tf == 0.0 {
                        continue;
                    }
                    let dfw = *df.get(w.as_str()).unwrap_or(&0) as f64;
                    let idf = ((n - dfw + 0.5) / (dfw + 0.5) + 1.0).ln();
                    score +=
                        idf * tf * 2.2 / (tf + 1.2 * (0.25 + 0.75 * d.len() as f64 / avg.max(1.0)));
                }
                if hash.is_some() && note.hash.as_deref() == hash {
                    score += 5.0;
                }
                (score, note)
            })
            .filter(|(s, _)| *s > 0.0)
            .collect();
        scored.sort_by(|a, b| b.0.total_cmp(&a.0).then(b.1.id.cmp(&a.1.id)));
        scored.into_iter().take(k).map(|(_, n)| n).collect()
    }

    /// A prompt section with the recalled notes (empty if none), capped at
    /// `max_chars`.
    pub fn context(&self, query: &str, hash: Option<&str>, max_chars: usize) -> String {
        let hits = self.recall(query, hash, 8);
        if hits.is_empty() {
            return String::new();
        }
        let mut out = String::from(
            "## Analyst memory\nNotes the analyst saved earlier (human-approved; may be outdated — prefer fresh evidence when they disagree):\n",
        );
        for n in hits {
            let about = n
                .file
                .as_deref()
                .map(|f| format!(", about {f}"))
                .unwrap_or_default();
            let line = match &n.question {
                Some(q) => format!(
                    "- [#{}{about}] Q: {} A: {}\n",
                    n.id,
                    crate::prompt::sanitize(q, 300),
                    crate::prompt::sanitize(&n.text, 600)
                ),
                None => format!(
                    "- [#{}{about}] {}\n",
                    n.id,
                    crate::prompt::sanitize(&n.text, 600)
                ),
            };
            if out.len() + line.len() > max_chars {
                break;
            }
            out.push_str(&line);
        }
        out
    }

    /// Fine-tuning data: approved Q&A pairs as chat records
    /// (`{"messages":[system,user,assistant]}`), notes as `{"text":…}`.
    pub fn export(&self, system: &str) -> String {
        let msg = |role: &str, c: &str| {
            Json::Object(vec![
                ("role".into(), Json::str(role)),
                ("content".into(), Json::str(c)),
            ])
        };
        self.notes
            .iter()
            .map(|n| {
                let rec = match &n.question {
                    Some(q) => Json::Object(vec![(
                        "messages".into(),
                        Json::Array(vec![
                            msg("system", system),
                            msg("user", q),
                            msg("assistant", &n.text),
                        ]),
                    )]),
                    None => Json::Object(vec![("text".into(), Json::str(n.text.clone()))]),
                };
                format!("{rec}\n")
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("repx-mem-{}-{name}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    fn note(text: &str, q: Option<&str>, hash: Option<&str>) -> Note {
        Note {
            id: 0,
            at: 1,
            text: text.into(),
            question: q.map(Into::into),
            file: Some("curl".into()),
            hash: hash.map(Into::into),
        }
    }

    #[test]
    fn persists_recalls_and_forgets() {
        let p = temp("a");
        let mut m = Memory::load(&p);
        assert!(m.notes.is_empty());
        m.add(note(
            "func 280 is the license check; it calls func 306",
            None,
            Some("0xaa"),
        ))
        .unwrap();
        m.add(note("the TLS stack is BoringSSL", None, Some("0xbb")))
            .unwrap();
        m.add(note(
            "It walks the import table",
            Some("what does func 12 do?"),
            None,
        ))
        .unwrap();
        // Reload from disk.
        let m = Memory::load(&p);
        assert_eq!(m.notes.len(), 3);
        assert_eq!(
            m.notes[2].question.as_deref(),
            Some("what does func 12 do?")
        );
        let hits = m.recall("where is the license check", None, 2);
        assert_eq!(hits[0].id, 1);
        // Same file outranks word overlap.
        assert_eq!(m.recall("tls", Some("0xaa"), 1)[0].id, 1);
        assert!(m.recall("nothing matches this", None, 3).is_empty());
        let ctx = m.context("license", None, 2000);
        assert!(ctx.contains("[#1, about curl] func 280"), "{ctx}");
        let mut m = m;
        assert!(m.forget(2).unwrap());
        assert!(!m.forget(2).unwrap());
        assert_eq!(Memory::load(&p).notes.len(), 2);
        let ex = m.export("SYS");
        assert!(ex.contains(r#"{"text":"func 280"#), "{ex}");
        assert!(
            ex.contains(r#""role":"user","content":"what does func 12 do?""#),
            "{ex}"
        );
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn bad_lines_are_skipped() {
        let p = temp("b");
        std::fs::write(&p, "not json\n{\"id\":4,\"text\":\"ok\"}\n{\"id\":\"x\"}\n").unwrap();
        let m = Memory::load(&p);
        assert_eq!(m.notes.len(), 1);
        assert_eq!(m.notes[0].id, 4);
        std::fs::remove_file(p).unwrap();
    }
}
