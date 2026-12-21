//! What repX knows. The written reference says what languages look like once
//! compiled and explains the subjects reverse engineers talk about; it lives in
//! `knowledge/` as text. Beside it are pages repX has read: in its
//! library, and in documents a person gave it.

use crate::library::{self, Page};
use repx_core::Json;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{OnceLock, PoisonError, RwLock};

/// The reference names the very text repX looks for in files, such as packers'
/// marks. It is masked in the program, as the signatures are, so that repX
/// doesn't find those in itself.
const MASK: u8 = 0xa5;

const fn masked<const N: usize>(plain: &[u8; N]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = plain[i] ^ MASK;
        i += 1;
    }
    out
}

static LANGUAGES: &[u8] = &masked(include_bytes!("../../../knowledge/languages.txt"));
static TOPICS: &[u8] = &masked(include_bytes!("../../../knowledge/topics.txt"));

fn text(masked: &[u8]) -> &'static str {
    let plain: Vec<u8> = masked.iter().map(|b| b ^ MASK).collect();
    String::from_utf8_lossy(&plain).into_owned().leak()
}

#[derive(Debug)]
pub struct Entry {
    pub name: &'static str,
    /// Other names, in lower case, with the main one first.
    names: Vec<String>,
    pub summary: String,
    /// Further paragraphs, each with its heading.
    pub parts: Vec<(&'static str, String)>,
    pub language: bool,
    /// Where it was read, if it wasn't written here.
    pub page: Option<Page>,
}

impl Entry {
    /// Which of its names a text uses, if any, as that text has it.
    pub(crate) fn used_in(&self, text: &str) -> Option<String> {
        let lower = text.to_lowercase();
        let edge = |c: Option<char>| c.map_or(true, |c| !c.is_alphanumeric());
        let mut names: Vec<&String> = self.names.iter().collect();
        names.sort_by_key(|n| std::cmp::Reverse(n.len()));
        names.into_iter().find_map(|n| {
            let i = lower.find(n.as_str())?;
            let whole =
                edge(lower[..i].chars().last()) && edge(lower[i + n.len()..].chars().next());
            whole.then(|| text.get(i..i + n.len()).map(str::to_string))?
        })
    }
}

struct Shelf {
    entries: Vec<Entry>,
    names: HashMap<String, usize>,
    longest: usize,
    /// How telling each word is, and where it occurs.
    words: BTreeMap<String, (f32, Vec<(usize, f32)>)>,
}

fn shelf() -> &'static Shelf {
    static SHELF: OnceLock<Shelf> = OnceLock::new();
    SHELF.get_or_init(|| {
        let mut entries: Vec<Entry> = Vec::new();
        for (n, file) in [LANGUAGES, TOPICS].into_iter().enumerate() {
            for line in text(file).lines() {
                if let Some(names) = line.strip_prefix("= ") {
                    let all: Vec<&str> = names.split(['|', ',']).map(str::trim).collect();
                    entries.push(Entry {
                        name: all[0],
                        names: all.iter().map(|a| a.to_lowercase()).collect(),
                        summary: String::new(),
                        parts: vec![],
                        language: n == 0,
                        page: None,
                    });
                } else if let Some(e) = entries.last_mut().filter(|_| !line.starts_with('#')) {
                    match line.split_once(": ") {
                        Some(("spot", t)) => e.parts.push(("How to spot it", t.into())),
                        Some(("read", t)) => e.parts.push(("How to read it", t.into())),
                        Some(("more", t)) => e.parts.push(("More", t.into())),
                        _ => {
                            if !e.summary.is_empty() {
                                e.summary.push(' ');
                            }
                            e.summary.push_str(line.trim());
                        }
                    }
                }
            }
        }
        let mut names = HashMap::new();
        let mut found: BTreeMap<String, BTreeMap<usize, f32>> = BTreeMap::new();
        for (i, e) in entries.iter().enumerate() {
            for n in &e.names {
                names.insert(n.clone(), i);
                for w in words(n) {
                    *found.entry(w).or_default().entry(i).or_default() += 4.0;
                }
            }
            for t in std::iter::once(&e.summary).chain(e.parts.iter().map(|p| &p.1)) {
                for w in words(t) {
                    *found.entry(w).or_default().entry(i).or_default() += 1.0;
                }
            }
        }
        let total = entries.len() as f32;
        Shelf {
            longest: names
                .keys()
                .map(|n| n.split(' ').count())
                .max()
                .unwrap_or(1),
            words: found
                .into_iter()
                .map(|(w, at)| {
                    let rare = (total / at.len() as f32).ln().max(0.05);
                    (w, (rare, at.into_iter().collect()))
                })
                .collect(),
            names,
            entries,
        }
    })
}

/// The stem of each telling word.
fn words(text: &str) -> Vec<String> {
    const DULL: &[&str] = &[
        "the", "and", "for", "are", "with", "that", "this", "from", "its", "it", "is", "in", "of",
        "to", "a", "an", "or", "on", "as", "by", "be", "can", "what", "how", "why", "do", "does",
        "when", "which", "you", "your", "i", "my", "me", "there", "have", "has", "not", "into",
        "one", "so", "at", "if", "mean", "see", "find", "found", "like", "look", "call", "use",
        "thing", "way", "best", "right", "get", "past", "was", "but", "them", "they", "program",
    ];
    text.to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| w.len() > 1 && !DULL.contains(w))
        .map(|w| {
            let mut w = w;
            for end in ["ing", "ed", "es", "s"] {
                if let Some(s) = w.strip_suffix(end).filter(|s| s.len() > 3) {
                    w = s;
                    break;
                }
            }
            w.trim_end_matches('e').to_string()
        })
        .collect()
}

pub fn all() -> &'static [Entry] {
    &shelf().entries
}

/// An entry by number. Those that were learned follow the written ones.
pub fn entry(i: usize) -> Option<&'static Entry> {
    let written = &shelf().entries;
    match i.checked_sub(written.len()) {
        None => written.get(i),
        Some(n) => learned_list().get(n).copied().flatten(),
    }
}

// ---- what has been learned ----

/// The most pages remembered; the oldest make way.
const MOST: usize = 4000;
static LEARNED: RwLock<Vec<Option<&'static Entry>>> = RwLock::new(Vec::new());
static UNSAVED: AtomicBool = AtomicBool::new(false);

fn learned_list() -> std::sync::RwLockReadGuard<'static, Vec<Option<&'static Entry>>> {
    LEARNED.read().unwrap_or_else(PoisonError::into_inner)
}

/// Remember a page and return its number. Entries are never freed, so that the
/// rest of the program can hold on to them; [`MOST`] and the size of a page
/// limit what that can cost.
pub fn learn(mut page: Page) -> usize {
    let written = shelf().entries.len();
    let mut list = LEARNED.write().unwrap_or_else(PoisonError::into_inner);
    let old = list.iter().position(|e| {
        e.and_then(|e| e.page.as_ref())
            .is_some_and(|p| p.url == page.url)
    });
    if let Some(p) = old.and_then(|i| list[i]).and_then(|e| e.page.as_ref()) {
        for n in &p.names {
            if !page.names.contains(n) {
                page.names.push(n.clone());
            }
        }
        if p.text.len() > page.text.len() {
            page.text.clone_from(&p.text);
        }
        if *p == page {
            return written + old.unwrap_or(0);
        }
    }
    page.names.truncate(12);
    let all = library::sentences(&page.text);
    let take = |from: usize, most: usize| {
        let mut s = String::new();
        for x in all.iter().skip(from).take(3) {
            if s.len() + x.len() > most && !s.is_empty() {
                break;
            }
            s = format!("{s} {x}").trim().to_string();
        }
        s.chars().take(most).collect::<String>()
    };
    let first = take(0, 330);
    let rest = take(library::sentences(&first).len(), 420);
    let e: &'static Entry = Box::leak(Box::new(Entry {
        name: page.names.first().cloned().unwrap_or_default().leak(),
        names: page.names.iter().map(|n| n.to_lowercase()).collect(),
        summary: first,
        parts: if rest.is_empty() {
            vec![]
        } else {
            vec![("More", rest)]
        },
        language: false,
        page: Some(page),
    }));
    // Pages of the library are there anyway; only documents need saving.
    let own = e.page.as_ref().is_some_and(|p| p.site() == "Your document");
    UNSAVED.fetch_or(own, Ordering::Relaxed);
    let at = old.unwrap_or(list.len());
    if at < list.len() {
        list[at] = Some(e);
    } else if at < MOST {
        list.push(Some(e));
    } else {
        list.rotate_left(1);
        list[MOST - 1] = Some(e);
        return written + MOST - 1;
    }
    written + at
}

/// Everything learned so far, with its number.
pub fn learned() -> Vec<(usize, &'static Entry)> {
    let written = shelf().entries.len();
    let list = learned_list();
    let each = list.iter().enumerate();
    each.filter_map(|(i, e)| Some((written + i, (*e)?)))
        .collect()
}

/// A person's own documents that may bear on a question.
pub fn documents(q: &str) -> Vec<Page> {
    let pages = learned().into_iter().filter_map(|e| e.1.page.clone());
    pages
        .filter(|p| p.site() == "Your document" && library::touches(q, p))
        .collect()
}

/// Add a person's own document. It is kept in sections, so that an answer
/// comes from the part that has it. Returns how many.
pub fn add_document(name: &str, text: &str) -> usize {
    const SECTION: usize = 2400;
    let mut sections: Vec<(String, String)> = vec![(String::new(), String::new())];
    for line in text.lines().map(str::trim_end) {
        let heading = line.trim_start_matches('#').trim();
        let begins = line.starts_with('#') && line.len() > heading.len() && !heading.is_empty();
        let full = sections
            .last()
            .is_some_and(|s| s.1.len() > SECTION && line.trim().is_empty());
        if begins || full {
            let title = if begins {
                heading
            } else {
                &sections[sections.len() - 1].0
            }
            .to_string();
            sections.push((title, String::new()));
        }
        if let Some(s) = sections.last_mut().filter(|_| !begins) {
            s.1.push_str(line);
            s.1.push('\n');
        }
        if sections.len() > 2000 {
            break;
        }
    }
    let mut n = 0;
    for (i, (heading, text)) in sections.into_iter().enumerate() {
        let text: String = text.trim().chars().take(6000).collect();
        if text.is_empty() {
            continue;
        }
        let title = if heading.is_empty() {
            name.to_string()
        } else {
            heading
        };
        learn(Page {
            names: vec![title, name.to_string()],
            text,
            code: String::new(),
            url: format!("{name}#{i}"),
        });
        n += 1;
    }
    n
}

/// Forget pages with this name, or all of them. Returns how many.
pub fn forget(name: Option<&str>) -> usize {
    let mut list = LEARNED.write().unwrap_or_else(PoisonError::into_inner);
    let name = name.map(str::to_lowercase);
    let mut n = 0;
    for e in list.iter_mut() {
        let goes = |x: &&Entry| {
            name.as_ref()
                .map_or(true, |w| x.names.iter().any(|n| n == w))
        };
        if e.as_ref().is_some_and(goes) {
            *e = None;
            n += 1;
        }
    }
    UNSAVED.fetch_or(n > 0, Ordering::Relaxed);
    n
}

/// Whether anything changed since this was last asked.
pub fn take_unsaved() -> bool {
    UNSAVED.swap(false, Ordering::Relaxed)
}

/// A person's documents, as lines of JSON.
pub fn export() -> String {
    let mut out = String::new();
    for (_, e) in learned() {
        let Some(p) = e.page.as_ref().filter(|p| p.site() == "Your document") else {
            continue;
        };
        let s = |t: &str| Json::str(t.to_string());
        let j = Json::Object(vec![
            (
                "names".into(),
                Json::Array(p.names.iter().map(|n| s(n)).collect()),
            ),
            ("url".into(), s(&p.url)),
            ("text".into(), s(&p.text)),
            ("code".into(), s(&p.code)),
        ]);
        out.push_str(&j.to_string());
        out.push('\n');
    }
    out
}

/// Take in what [`export`] wrote. Lines that aren't such are passed over.
pub fn import(lines: &str) -> usize {
    let mut n = 0;
    for j in lines.lines().filter_map(|l| Json::parse(l).ok()) {
        let text = |k: &str| j.get(k).and_then(Json::as_str).unwrap_or("").to_string();
        let names = j.get("names").and_then(Json::as_array).unwrap_or(&[]);
        let names: Vec<String> = names
            .iter()
            .filter_map(|n| n.as_str().map(str::to_string))
            .collect();
        let page = Page {
            names,
            url: text("url"),
            text: text("text"),
            code: text("code"),
        };
        if !page.names.is_empty() && !page.text.is_empty() {
            learn(page);
            n += 1;
        }
    }
    n
}

/// The entry with exactly this name, ignoring case and a plural.
pub(crate) fn named(name: &str) -> Option<usize> {
    let s = shelf();
    let one = |n: &str| s.names.get(n).copied();
    one(name).or_else(|| {
        let last = name.rsplit(' ').next().unwrap_or(name);
        let single = last.len() > 3 && last.ends_with('s') && !last.ends_with("ss");
        one(name.strip_suffix('s').filter(|_| single)?)
    })
}

/// The most words any name has.
pub(crate) fn longest() -> usize {
    shelf().longest
}

/// The entries that best answer a question put in other words, best first.
pub fn search(question: &str, most: usize) -> Vec<usize> {
    let s = shelf();
    let mut score: BTreeMap<usize, f32> = BTreeMap::new();
    let asked: BTreeSet<String> = words(question).into_iter().collect();
    for w in &asked {
        if let Some((rare, at)) = s.words.get(w) {
            for (i, n) in at {
                *score.entry(*i).or_default() += rare * n / (n + 1.2);
            }
        }
    }
    let mut v: Vec<(usize, f32)> = score.into_iter().collect();
    v.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    let best = v.first().map_or(0.0, |b| b.1);
    // A faint match is worse than saying so.
    v.retain(|x| x.1 > 1.6 && x.1 > best * 0.62);
    v.truncate(most);
    v.into_iter().map(|x| x.0).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_reference_is_whole() {
        assert!(all().len() >= 150);
        for e in all() {
            assert!(!e.summary.is_empty() && !e.parts.is_empty(), "{}", e.name);
            assert!(!e.language || e.parts.len() == 2, "{}", e.name);
        }
    }

    #[test]
    fn things_are_found_by_name_and_by_description() {
        let name = |i: Option<usize>| i.and_then(entry).map(|e| e.name);
        assert_eq!(name(named("golang")), Some("Go"));
        assert_eq!(name(named("vtables")), Some("Virtual table"));
        assert_eq!(name(named("nonsense")), None);
        for (q, want) in [
            ("the file has high entropy, like random noise", "Entropy"),
            (
                "a call that pops the next address, code without a header",
                "x86 machine code",
            ),
            (
                "a secret value checked before the function returns",
                "Stack canary",
            ),
        ] {
            let got: Vec<_> = search(q, 3).into_iter().map(|i| all()[i].name).collect();
            assert!(got.contains(&want), "{q}: {got:?}");
        }
        assert!(search("zzz qqq", 3).is_empty());
    }

    #[test]
    fn a_document_answers_and_can_be_forgotten() {
        let text = "Intro line.\n# Zorbium\nZorbium is a metal. It was found in 1903 by Ada Example. It is blue.\n# Storage\nKeep it dry.\n";
        assert_eq!(add_document("notes.md", text), 3);
        assert_eq!(
            add_document("notes.md", text),
            3,
            "again, in place of the old"
        );
        assert_eq!(
            learned()
                .iter()
                .filter(|e| e
                    .1
                    .page
                    .as_ref()
                    .is_some_and(|p| p.url.starts_with("notes.md")))
                .count(),
            3
        );
        let (a, pages) = library::find("who found zorbium?").expect("it is in the document");
        assert!(
            a.text.contains("Ada Example") && pages[a.page].site() == "Your document",
            "{}",
            a.text
        );
        let saved = export();
        assert!(saved.contains("Zorbium") && !saved.contains("wikipedia.org"));
        assert_eq!(forget(Some("notes.md")), 3);
        assert!(
            library::find("who found zorbium?").map_or(true, |f| !f.0.text.contains("Ada Example"))
        );
        assert!(import(&saved) >= 3);
        assert_eq!(import("{\"names\":[],\"text\":\"x\"}\nnot json\n{}"), 0);
    }
}
