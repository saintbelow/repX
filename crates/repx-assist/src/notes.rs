//! Analyst notes ("func 280 is the license check"), kept across sessions.
//!
//! Notes live in one local JSONL file (`~/.repx/notes.jsonl`, or
//! `$REPX_NOTES`) and are searched by relevance (BM25 over words) and by file
//! (content hash). Only the human writes them.

use repx_core::Json;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq)]
pub struct Note {
    pub id: u64,
    /// Unix seconds.
    pub at: u64,
    pub text: String,
    /// File the note is about (display name).
    pub file: Option<String>,
    /// Content hash (`0x…`, FNV-1a-64) of that file, to recall it exactly.
    pub hash: Option<String>,
}

impl Note {
    pub fn to_json(&self) -> Json {
        let opt = |v: &Option<String>| v.clone().map_or(Json::Null, Json::Str);
        Json::Object(vec![
            ("id".into(), Json::U64(self.id)),
            ("at".into(), Json::U64(self.at)),
            ("text".into(), Json::str(self.text.clone())),
            ("file".into(), opt(&self.file)),
            ("hash".into(), opt(&self.hash)),
        ])
    }

    fn from_json(j: &Json) -> Option<Note> {
        let s = |k: &str| j.get(k).and_then(Json::as_str).map(str::to_string);
        let text = s("text")?;
        Some(Note {
            id: j.get("id")?.as_u64()?,
            at: j.get("at").and_then(Json::as_u64).unwrap_or(0),
            // Files from repX 0.1 could pair a note with a question; keep both.
            text: match s("question") {
                Some(q) => format!("{q}: {text}"),
                None => text,
            },
            file: s("file"),
            hash: s("hash"),
        })
    }
}

pub struct Notebook {
    path: PathBuf,
    pub notes: Vec<Note>,
}

fn words(s: &str) -> Vec<String> {
    s.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|w| w.len() >= 2)
        .map(|w| w.to_lowercase())
        .collect()
}

impl Notebook {
    fn home() -> PathBuf {
        std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map_or_else(|| PathBuf::from("."), PathBuf::from)
            .join(".repx")
    }

    pub fn default_path() -> PathBuf {
        std::env::var_os("REPX_NOTES")
            .map_or_else(|| Self::home().join("notes.jsonl"), PathBuf::from)
    }

    /// The analyst's notebook. Until a new file exists, notes saved by repX
    /// 0.1 are read from their old location; the first write carries them over.
    pub fn open_default() -> Notebook {
        let path = Self::default_path();
        let legacy = Self::home().join("remx").join("memory.jsonl");
        if std::env::var_os("REPX_NOTES").is_none() && !path.exists() && legacy.exists() {
            return Notebook {
                path,
                notes: Self::load(&legacy).notes,
            };
        }
        Self::load(&path)
    }

    /// Load a notes file; a missing file is an empty notebook, and lines that
    /// don't parse are skipped (a hand-edited file shouldn't brick recall).
    pub fn load(path: &Path) -> Notebook {
        let notes = std::fs::read_to_string(path)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| Json::parse(l).ok())
            .filter_map(|j| Note::from_json(&j))
            .collect();
        Notebook {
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
        if !self.path.exists() {
            self.notes.push(note);
            self.rewrite()?;
            return Ok(self.notes.last().map_or(0, |n| n.id));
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
        self.rewrite()?;
        Ok(true)
    }

    /// Write every note to a temporary file, then swap it into place.
    fn rewrite(&self) -> std::io::Result<()> {
        let tmp = self.path.with_extension("jsonl.tmp");
        let body: String = self
            .notes
            .iter()
            .map(|n| format!("{}\n", n.to_json()))
            .collect();
        std::fs::write(&tmp, body)?;
        std::fs::rename(&tmp, &self.path)
    }

    /// The `k` most relevant notes: BM25 over words, plus a strong boost for
    /// notes about the same file (by content hash).
    pub fn recall(&self, query: &str, hash: Option<&str>, k: usize) -> Vec<&Note> {
        let docs: Vec<Vec<String>> = self
            .notes
            .iter()
            .map(|n| words(&format!("{} {}", n.text, n.file.as_deref().unwrap_or(""))))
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
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("repx-mem-{}-{name}.jsonl", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    fn note(text: &str, hash: Option<&str>) -> Note {
        Note {
            id: 0,
            at: 1,
            text: text.into(),
            file: Some("curl".into()),
            hash: hash.map(Into::into),
        }
    }

    #[test]
    fn persists_recalls_and_forgets() {
        let p = temp("a");
        let mut m = Notebook::load(&p);
        assert!(m.notes.is_empty());
        m.add(note(
            "func 280 is the license check; it calls func 306",
            Some("0xaa"),
        ))
        .unwrap();
        m.add(note("the TLS stack is BoringSSL", Some("0xbb")))
            .unwrap();
        m.add(note("func 12 walks the import table", None)).unwrap();
        // Reload from disk.
        let mut m = Notebook::load(&p);
        assert_eq!(m.notes.len(), 3);
        assert_eq!(m.recall("where is the license check", None, 2)[0].id, 1);
        // Same file outranks word overlap.
        assert_eq!(m.recall("tls", Some("0xaa"), 1)[0].id, 1);
        assert!(m.recall("nothing matches this", None, 3).is_empty());
        assert!(m.forget(2).unwrap());
        assert!(!m.forget(2).unwrap());
        assert_eq!(Notebook::load(&p).notes.len(), 2);
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn old_question_pairs_and_carried_over_notes_survive_the_first_write() {
        let old = temp("old");
        std::fs::write(
            &old,
            "{\"id\":7,\"question\":\"what is f?\",\"text\":\"a parser\"}\n",
        )
        .unwrap();
        let p = temp("new");
        let mut m = Notebook {
            path: p.clone(),
            notes: Notebook::load(&old).notes,
        };
        assert_eq!(m.notes[0].text, "what is f?: a parser");
        assert_eq!(m.add(note("second", None)).unwrap(), 8);
        assert_eq!(m.add(note("third", None)).unwrap(), 9);
        let ids: Vec<u64> = Notebook::load(&p).notes.iter().map(|n| n.id).collect();
        assert_eq!(ids, [7, 8, 9]);
        std::fs::remove_file(old).unwrap();
        std::fs::remove_file(p).unwrap();
    }

    #[test]
    fn bad_lines_are_skipped() {
        let p = temp("b");
        std::fs::write(&p, "not json\n{\"id\":4,\"text\":\"ok\"}\n{\"id\":\"x\"}\n").unwrap();
        let m = Notebook::load(&p);
        assert_eq!(m.notes.len(), 1);
        assert_eq!(m.notes[0].id, 4);
        std::fs::remove_file(p).unwrap();
    }
}
