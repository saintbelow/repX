//! The library: an offline encyclopedia, and choosing the sentence in it that
//! answers a question.
//!
//! It is Simple English Wikipedia and two sites of Stack Exchange, cut to the
//! start of each page and packed by `tools/slm/library.py`. Nothing is fetched:
//! the pack is part of the program, and [`repx learn`](crate::knowledge) can
//! add a person's own documents. Pages are quoted with their source; the model
//! itself only learns that something was found.

use repx_core::container::inflate;
use repx_core::Json;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

/// Put after a name to say which of the things called that is meant.
pub const LANGUAGE: &str = " (programming language)";

/// One page: what it is called, what it says and where it came from.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Page {
    /// Its title, then other names it was found by.
    pub names: Vec<String>,
    pub text: String,
    /// A code example, if it has one.
    pub code: String,
    pub url: String,
}

impl Page {
    pub fn site(&self) -> &'static str {
        match self.url.split('/').nth(2) {
            Some("simple.wikipedia.org") => "Simple Wikipedia",
            // Read by an earlier version, and still a person's to keep.
            Some("en.wikipedia.org") => "Wikipedia",
            Some("reverseengineering.stackexchange.com") => "Reverse Engineering Stack Exchange",
            Some("security.stackexchange.com") => "Information Security Stack Exchange",
            _ => "Your document",
        }
    }

    /// Whether it is a person's own, and not a page of the library.
    pub fn own(&self) -> bool {
        matches!(self.site(), "Your document" | "Wikipedia")
    }

    fn answers(&self) -> bool {
        self.url.contains("stackexchange.com")
    }
}

/// Words that say how something is asked, not what about.
const ASKING: &[&str] = &[
    "a",
    "an",
    "the",
    "of",
    "in",
    "on",
    "at",
    "to",
    "for",
    "by",
    "with",
    "from",
    "and",
    "or",
    "is",
    "are",
    "was",
    "were",
    "be",
    "been",
    "am",
    "do",
    "does",
    "did",
    "how",
    "what",
    "whats",
    "who",
    "whos",
    "whom",
    "whose",
    "when",
    "where",
    "why",
    "which",
    "can",
    "could",
    "would",
    "should",
    "will",
    "shall",
    "may",
    "might",
    "must",
    "i",
    "you",
    "me",
    "my",
    "your",
    "we",
    "us",
    "our",
    "it",
    "its",
    "it's",
    "this",
    "that",
    "these",
    "those",
    "there",
    "their",
    "they",
    "them",
    "he",
    "she",
    "his",
    "her",
    "him",
    "tell",
    "about",
    "explain",
    "describe",
    "show",
    "please",
    "define",
    "definition",
    "mean",
    "means",
    "meaning",
    "find",
    "out",
    "look",
    "up",
    "search",
    "google",
    "web",
    "internet",
    "online",
    "learn",
    "research",
    "read",
    "study",
    "know",
    "everything",
    "something",
    "anything",
    "much",
    "many",
    "some",
    "any",
    "so",
    "if",
    "as",
    "than",
    "then",
    "have",
    "has",
    "had",
    "get",
    "got",
    "give",
    "let",
    "hey",
    "hi",
    "ok",
    "um",
    "quick",
    "question",
    "just",
    "really",
    "actually",
    "exactly",
    "called",
    "name",
    "vs",
    "versus",
    "between",
    "difference",
    "differences",
    "compare",
    "work",
    "works",
    "working",
    "thing",
    "things",
    "kind",
    "type",
    "what's",
    "who's",
    "where's",
    "when's",
    "how's",
    "i'm",
    "don't",
    "not",
    "into",
    "used",
    "use",
    "using",
    "ever",
    "knowledge",
    "gather",
    "info",
    "information",
    "facts",
    "more",
    "wikipedia",
    "say",
    "want",
    "need",
    "like",
    "also",
];

fn clean(w: &str) -> &str {
    let w = w.trim_matches(|c: char| !c.is_alphanumeric() && !matches!(c, '+' | '#' | '.'));
    let w = w.trim_start_matches(['+', '#']).trim_end_matches('.');
    w.strip_suffix("'s").or(w.strip_suffix("’s")).unwrap_or(w)
}

fn asking(w: &str) -> bool {
    ASKING.contains(&w.to_lowercase().as_str())
}

/// The words a question is about.
pub fn subject_words(q: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in q.replace(LANGUAGE, "").split_whitespace() {
        if asking(w.trim_matches(|c: char| !c.is_alphanumeric() && c != '\'')) {
            continue;
        }
        let w = clean(w);
        if !w.is_empty() && !asking(w) && !out.iter().any(|o| o.eq_ignore_ascii_case(w)) {
            out.push(w.to_string());
        }
    }
    out
}

/// Words that mean much the same when a fact is asked for.
const SAME: &[&[&str]] = &[
    &[
        "invent", "creat", "design", "develop", "author", "found", "made", "mak", "writ", "wrot",
        "written", "built", "build", "conceiv", "introduc", "originat", "attribut", "releas",
        "compos", "start",
    ],
    &["tall", "height", "high", "elevation", "metr", "feet"],
    &["die", "died", "death", "dead", "kill"],
    &["born", "birth", "old", "age"],
    &[
        "big",
        "larg",
        "siz",
        "area",
        "biggest",
        "largest",
        "population",
    ],
    &["end", "finish", "over", "conclud", "surrender"],
    &["start", "begin", "began", "outbreak", "commenc"],
    &["fast", "speed", "quick", "velocity"],
    &["far", "distanc", "away"],
    &["hot", "cold", "temperatur"],
    &["heavy", "weigh", "weight", "mass"],
    &["leader", "president", "minister", "king", "queen", "head"],
    &["discover", "find", "identifi", "observ", "report"],
    &[
        "happen", "disaster", "accident", "incident", "attack", "explod", "occurr", "occur",
    ],
    &["work", "process", "function", "operat"],
    &["caus", "result", "due", "becaus", "produc"],
    &["paint", "artist", "portrait"],
    &["cost", "pric", "worth"],
    &["long", "length", "km", "mil"],
    &["release", "releas", "publish", "launch", "appear"],
];

fn stem(w: &str) -> String {
    let w = w.to_lowercase();
    for end in ["ing", "est", "ed", "es", "s"] {
        if let Some(s) = w
            .strip_suffix(end)
            .filter(|s| s.chars().count() > 2 && !s.ends_with('s'))
        {
            return s.trim_end_matches('e').to_string();
        }
    }
    if w.chars().count() > 3 {
        w.trim_end_matches('e').to_string()
    } else {
        w
    }
}

fn stems(text: &str) -> Vec<String> {
    let word = |c: char| c.is_alphanumeric() || matches!(c, '+' | '#');
    text.split(|c| !word(c))
        .filter(|w| !w.is_empty())
        .map(stem)
        .collect()
}

/// The words a question is about, cut the way the words of pages are.
fn wanted<T: FromIterator<String>>(q: &str) -> T {
    let mut seen = BTreeSet::new();
    let all = subject_words(q).join(" ");
    stems(&all)
        .into_iter()
        .filter(|w| seen.insert(w.clone()))
        .collect()
}

fn alike(a: &str, b: &str) -> bool {
    a == b || SAME.iter().any(|g| g.contains(&a) && g.contains(&b))
}

/// Names a page about this might have, longest first. The library knows many
/// other names for a page, so asking by name beats searching.
fn names_in(q: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |t: String| {
        if !out.contains(&t) && out.len() < 40 {
            out.push(t);
        }
    };
    if let Some(i) = q.find(LANGUAGE) {
        add(format!("{}{LANGUAGE}", q[..i].rsplit(' ').next().unwrap_or("")).to_lowercase());
    }
    let q = q.replace(LANGUAGE, "").to_lowercase();
    let words: Vec<&str> = q
        .split_whitespace()
        .map(clean)
        .filter(|w| !w.is_empty())
        .take(24)
        .collect();
    // "What happened at X" is about an event there, not the place.
    if q.contains("what happened") || q.contains("what caused") {
        let about: Vec<String> = subject_words(&q)
            .into_iter()
            .filter(|w| !matches!(w.as_str(), "happened" | "caused"))
            .collect();
        for k in ["disaster", "accident", "attack"] {
            add(format!("{} {k}", about.join(" ")));
        }
    }
    for n in (1..=5usize).rev() {
        for part in words.windows(n) {
            if asking(part[0]) || asking(part[n - 1]) {
                continue;
            }
            let t = part.join(" ");
            let single = t
                .strip_suffix('s')
                .filter(|s| s.len() > 3)
                .map(str::to_string);
            add(t);
            single.into_iter().for_each(&mut add);
        }
    }
    out
}

/// Whether a question is about writing or fixing code, where worked answers
/// help more than an encyclopedia.
fn practical(q: &str) -> bool {
    const CODE: &[&str] = &[
        "code",
        "function",
        "compile",
        "compiler",
        "error",
        "python",
        "rust",
        "java",
        "javascript",
        "c++",
        "c#",
        "golang",
        "sql",
        "regex",
        "git",
        "linux",
        "bash",
        "shell",
        "library",
        "segfault",
        "pointer",
        "array",
        "loop",
        "string",
        "exception",
        "debugger",
        "gdb",
        "ghidra",
        "ida",
        "assembly",
        "disassemble",
        "decompile",
        "unpack",
        "upx",
        "elf",
        "dll",
        "malware",
        "binary",
        "firmware",
        "struct",
        "typescript",
        "kotlin",
        "swift",
        "docker",
        "cmake",
        "makefile",
        "linker",
        "syscall",
        "hook",
        "x64dbg",
        "radare2",
        "frida",
        "shellcode",
        "api",
        "json",
        "thread",
        "mutex",
        "css",
        "html",
        "div",
        "flexbox",
        "query",
        "database",
        "script",
        "class",
        "npm",
        "react",
        "vim",
        "program",
        "variable",
        "list",
        "dictionary",
        "file",
        "php",
        "ruby",
        "perl",
        "haskell",
        "lua",
        "windows",
        "server",
        "socket",
        "ssh",
    ];
    let l = q.to_lowercase();
    let has = |w: &str| {
        l.split(|c: char| !c.is_alphanumeric() && c != '+' && c != '#')
            .any(|x| x == w)
    };
    let how = [
        "how do i",
        "how to",
        "how can i",
        "how would",
        "why does",
        "why is my",
        "fix",
        "example",
    ]
    .iter()
    .any(|h| l.contains(h));
    how && CODE.iter().any(|w| has(w))
}

// ---- the pack ----

struct Pack {
    data: Cow<'static, [u8]>,
    /// Where each deflated part lies, and how long it is inflated.
    parts: Vec<(usize, usize, usize)>,
    /// The number of the first page in each block.
    first: Vec<usize>,
    names: OnceLock<Lines>,
    terms: OnceLock<Lines>,
}

/// Sorted records in one buffer, and where each begins.
#[derive(Default)]
struct Lines {
    b: Vec<u8>,
    at: Vec<u32>,
}

impl Pack {
    fn read(data: Cow<'static, [u8]>) -> Option<Pack> {
        let rest = data.strip_prefix(b"REPXLIB1")?;
        let n = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?) as usize;
        let head = Json::parse(std::str::from_utf8(rest.get(4..n.checked_add(4)?)?).ok()?).ok()?;
        let number = |j: &Json| j.as_u64().map(|n| n as usize);
        let first: Vec<usize> = head
            .get("first")?
            .as_array()?
            .iter()
            .map(number)
            .collect::<Option<_>>()?;
        let mut at = 12 + n;
        let mut parts = Vec::new();
        for s in head.get("sizes")?.as_array()? {
            let (packed, whole) = (number(s.at(0)?)?, number(s.at(1)?)?);
            let end = at.checked_add(packed).filter(|e| *e <= data.len())?;
            if whole > 200_000_000 {
                return None;
            }
            parts.push((at, end, whole));
            at = end;
        }
        (parts.len() == first.len() + 2 && !first.is_empty()).then(|| Pack {
            data,
            parts,
            first,
            names: OnceLock::new(),
            terms: OnceLock::new(),
        })
    }

    fn part(&self, i: usize) -> Vec<u8> {
        let Some(&(a, b, whole)) = self.parts.get(i) else {
            return vec![];
        };
        inflate(&self.data[a..b], whole).unwrap_or_default()
    }

    fn names(&self) -> &Lines {
        self.names.get_or_init(|| {
            let b = self.part(0);
            let ends = b
                .iter()
                .enumerate()
                .filter(|x| *x.1 == b'\n')
                .map(|x| x.0 as u32 + 1);
            let at = std::iter::once(0).chain(ends).collect();
            Lines { b, at }
        })
    }

    fn terms(&self) -> &Lines {
        self.terms.get_or_init(|| {
            let b = self.part(1);
            let (mut at, mut i) = (Vec::new(), 0usize);
            while let Some(&n) = b.get(i) {
                let end = i + 1 + n as usize;
                let Some(&k) = b.get(end) else { break };
                at.push(i as u32);
                i = end + 1 + k as usize * 4;
            }
            if i > b.len() {
                at.pop();
            }
            Lines { b, at }
        })
    }

    /// Pages with exactly this name, in lower case.
    fn named(&self, name: &str) -> Vec<usize> {
        let l = self.names();
        let line = |i: usize| {
            let end = l.at.get(i + 1).map_or(l.b.len(), |e| *e as usize - 1);
            &l.b[l.at[i] as usize..end]
        };
        let key = |i: usize| line(i).split(|b| *b == b'\t').next().unwrap_or(&[]);
        let i = find_by(l.at.len(), |i| key(i).cmp(name.as_bytes()));
        let Some(i) = i else { return vec![] };
        let pages = line(i).get(name.len() + 1..).unwrap_or(&[]);
        pages
            .split(|b| *b == b',')
            .filter_map(|n| std::str::from_utf8(n).ok()?.parse().ok())
            .collect()
    }

    /// Pages a word is most telling for, with how telling.
    fn about(&self, word: &str) -> impl Iterator<Item = (usize, f32)> + '_ {
        let l = self.terms();
        let key = |i: usize| {
            let a = l.at[i] as usize;
            &l.b[a + 1..a + 1 + l.b[a] as usize]
        };
        let i = find_by(l.at.len(), |i| key(i).cmp(word.as_bytes()));
        let list = i.map_or(&[][..], |i| {
            let a = l.at[i] as usize + 1 + word.len();
            &l.b[a + 1..a + 1 + l.b[a] as usize * 4]
        });
        list.chunks_exact(4).map(|c| {
            (
                u32::from_le_bytes([c[0], c[1], c[2], 0]) as usize,
                f32::from(c[3]),
            )
        })
    }

    fn page(&self, n: usize) -> Option<Page> {
        let block = self.first.partition_point(|f| *f <= n).checked_sub(1)?;
        let b = self.part(block + 2);
        let p = b.split(|b| *b == 0).nth(n - self.first[block])?;
        let p = String::from_utf8_lossy(p);
        let mut f = p.splitn(4, '\n');
        let (title, url, code, text) = (f.next()?, f.next()?, f.next()?, f.next()?);
        let url = if url.contains("://") {
            url.to_string()
        } else {
            format!("https://simple.wikipedia.org/wiki/{url}")
        };
        Some(Page {
            names: vec![title.to_string()],
            text: text.to_string(),
            code: code.replace('\r', "\n"),
            url,
        })
    }

    /// The pages that share the most telling words with a text.
    fn search(&self, text: &str, most: usize) -> Vec<usize> {
        let mut score: BTreeMap<usize, (f32, usize)> = BTreeMap::new();
        let words = wanted::<Vec<String>>(text);
        for w in &words {
            for (n, s) in self.about(w) {
                let e = score.entry(n).or_default();
                *e = (e.0 + s, e.1 + 1);
            }
        }
        // "The longest river" is indexed as a pair, under each way to say it.
        for two in words.windows(2) {
            let like = |w: &String| -> Vec<String> {
                let same = SAME.iter().find(|g| g.contains(&w.as_str()));
                same.map_or(vec![w.clone()], |g| {
                    g.iter().map(|x| x.to_string()).collect()
                })
            };
            for a in like(&two[0]) {
                for (n, s) in self.about(&format!("{a}_{}", two[1])) {
                    let e = score.entry(n).or_default();
                    *e = (e.0 + s * 2.0, e.1 + 1);
                }
            }
        }
        let mut v: Vec<(usize, f32)> = score
            .into_iter()
            .map(|(n, (s, hits))| (n, s * hits as f32))
            .collect();
        v.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        v.into_iter().take(most).map(|x| x.0).collect()
    }
}

fn find_by(n: usize, order: impl Fn(usize) -> std::cmp::Ordering) -> Option<usize> {
    let (mut a, mut b) = (0, n);
    while a < b {
        let m = (a + b) / 2;
        match order(m) {
            std::cmp::Ordering::Less => a = m + 1,
            std::cmp::Ordering::Greater => b = m,
            std::cmp::Ordering::Equal => return Some(m),
        }
    }
    None
}

static PROVIDED: OnceLock<Pack> = OnceLock::new();

/// Use a library read from elsewhere. Returns whether it was one.
pub fn provide(data: Vec<u8>) -> bool {
    Pack::read(Cow::Owned(data)).is_some_and(|p| PROVIDED.set(p).is_ok())
}

fn pack() -> Option<&'static Pack> {
    static BUILT_IN: OnceLock<Option<Pack>> = OnceLock::new();
    let own = || {
        BUILT_IN
            .get_or_init(|| Pack::read(Cow::Borrowed(repx_slm::library()?)))
            .as_ref()
    };
    PROVIDED.get().or_else(own)
}

/// Whether there is a library to look in.
pub fn open() -> bool {
    pack().is_some()
}

/// The page with this title, or another name of it.
pub fn titled(name: &str) -> Option<Page> {
    let p = pack()?;
    let lower = name.to_lowercase();
    let n = p
        .named(&lower)
        .into_iter()
        .next()
        .or_else(|| p.named(lower.strip_suffix(LANGUAGE)?).into_iter().next())?;
    p.page(n)
}

/// Pages on subjects that a page mentions by name.
pub fn near(title: &str, most: usize) -> Vec<Page> {
    let (Some(p), Some(page)) = (pack(), titled(title)) else {
        return vec![];
    };
    let start: String = page.text.chars().take(900).collect();
    let words: Vec<&str> = start.split_whitespace().collect();
    let mut seen: BTreeSet<usize> = p.named(&title.to_lowercase()).into_iter().collect();
    let mut out = Vec::new();
    for i in 1..words.len() {
        let big = |w: &str| w.chars().next().is_some_and(char::is_uppercase);
        if !big(words[i]) || words[i - 1].ends_with(['.', '!', '?']) {
            continue;
        }
        for n in (1..=4usize).rev().filter(|n| i + n <= words.len()) {
            let name = words[i..i + n].join(" ");
            let name = name
                .trim_matches(|c: char| !c.is_alphanumeric())
                .to_lowercase();
            let Some(&k) = p
                .named(&name)
                .first()
                .filter(|_| name.len() > 3 && !asking(&name))
            else {
                continue;
            };
            if seen.insert(k) {
                out.extend(p.page(k));
            }
            break;
        }
        if out.len() >= most {
            break;
        }
    }
    out
}

/// Look a question up: the answer, and the pages it was chosen from.
pub fn find(q: &str) -> Option<(Answer, Vec<Page>)> {
    let mut pages: Vec<Page> = crate::knowledge::documents(q);
    let mut seen = BTreeSet::new();
    let mut add = |p: &Pack, n: usize, called: Option<&str>, pages: &mut Vec<Page>| {
        if seen.insert(n) {
            if let Some(mut page) = p.page(n) {
                page.names.extend(called.map(str::to_string));
                pages.push(page);
            }
        }
    };
    let Some(p) = pack() else {
        let a = answer(q, &pages)?;
        return Some((a, pages));
    };
    for name in names_in(q) {
        for n in p.named(&name).into_iter().take(2) {
            add(p, n, Some(&name), &mut pages);
        }
    }
    let first = answer(q, &pages);
    let done = first.as_ref().is_some_and(|a| a.sure >= 0.99)
        && !practical(q)
        && (compared(q).is_none() || side_by_side(q, &pages).is_some());
    if !done {
        for n in p.search(q, 10) {
            add(p, n, None, &mut pages);
        }
    }
    let a = if done { first } else { answer(q, &pages) }?;
    Some((a, pages))
}

/// Split text into sentences, minding abbreviations and brackets.
pub fn sentences(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("=="))
    {
        let (mut start, mut depth) = (0usize, 0i32);
        let b: Vec<(usize, char)> = line.char_indices().collect();
        for (n, &(i, c)) in b.iter().enumerate() {
            match c {
                '(' | '[' => depth += 1,
                ')' | ']' => depth = (depth - 1).max(0),
                '.' | '!' | '?' if depth == 0 => {
                    let next = b.get(n + 1).map(|x| x.1);
                    let after = b.get(n + 2).map(|x| x.1);
                    let word = line[start..i].rsplit(' ').next().unwrap_or("");
                    let short = word.chars().count() < 2
                        || word.contains('.')
                        || [
                            "Dr", "Mr", "Mrs", "St", "No", "vs", "etc", "Inc", "approx", "ca",
                            "Jr", "Sr", "Prof",
                        ]
                        .contains(&word);
                    let ends = next.is_none()
                        || next == Some(' ')
                            && after
                                .map_or(true, |a| a.is_uppercase() || a.is_numeric() || a == '"');
                    if ends && !(c == '.' && short && next.is_some()) {
                        out.push(line[start..i + c.len_utf8()].trim());
                        start = i + c.len_utf8();
                    }
                }
                _ => {}
            }
        }
        if !line[start..].trim().is_empty() {
            out.push(line[start..].trim());
        }
    }
    out
}

/// An answer to a question, in words from one page.
#[derive(Clone, Debug)]
pub struct Answer {
    /// Which of the pages it is from.
    pub page: usize,
    pub text: String,
    /// How much of the question it covers, from 0 to 1.
    pub sure: f32,
    /// Every page worth keeping, best first.
    pub good: Vec<usize>,
}

/// Scores a sentence.
type Judge = Box<dyn Fn(&str) -> f32>;

/// How well a sentence gives the kind of thing a question asks for, such as a
/// name or a date. `None` if it asks for no such thing.
fn fact(q: &str) -> Option<Judge> {
    let l = format!(" {} ", q.to_lowercase().trim_end_matches('?'));
    let has = |list: &[&str]| list.iter().any(|w| l.contains(w));
    let yes = |b: bool, good: f32| if b { good } else { -0.4 };
    let roles = [
        " author ",
        " founder ",
        " creator ",
        " inventor ",
        " president ",
        " king ",
        " queen ",
        " ceo ",
        " leader ",
        " first ",
        " director ",
    ];
    if has(&[
        " who is ",
        " who's ",
        " who was ",
        " who are ",
        " who were ",
    ]) && !has(&roles)
    {
        return None; // asks what is known about someone
    }
    if has(&[
        " who ",
        " who's ",
        " whose ",
        " whom ",
        " author of ",
        " inventor of ",
        " creator of ",
        " founder of ",
        " director of ",
    ]) {
        return Some(Box::new(move |s| {
            let w: Vec<&str> = s.split(' ').collect();
            let big = |x: &str| {
                x.trim_start_matches(['"', '(', '\u{201c}'])
                    .chars()
                    .next()
                    .is_some_and(char::is_uppercase)
            };
            let maker = w.iter().enumerate().any(|(i, x)| {
                (*x == "by" || *x == "to" && i > 0 && w[i - 1] == "attributed")
                    && w[i + 1..].iter().take(5).any(|x| big(x))
            });
            // "Ada Example created it" as well as "created by Ada Example".
            let maker = maker
                || w.windows(2)
                    .skip(1)
                    .any(|w| big(w[0]) && alike(&stem(w[1].trim_matches(',')), "creat"));
            let named = w.windows(3).any(|w| !big(w[0]) && big(w[1]) && big(w[2]))
                || w.len() > 2 && big(w[0]) && big(w[1]);
            if maker {
                1.3
            } else {
                yes(named, 0.5)
            }
        }));
    }
    if has(&[" when ", " what year ", " what date "]) {
        return Some(Box::new(move |s| {
            let year = stems(s)
                .iter()
                .any(|w| w.len() == 4 && w.bytes().all(|b| b.is_ascii_digit()));
            let first = s.contains(" first ") || s.contains(" originally ");
            yes(year, if first { 1.3 } else { 0.9 })
        }));
    }
    let lengths = [
        " how tall ",
        " how high ",
        " how far ",
        " how deep ",
        " how long is ",
        " how big ",
        " height of ",
        " distance ",
    ];
    if has(&lengths) {
        return Some(Box::new(move |s| {
            let w: Vec<&str> = s
                .split(|c: char| c.is_whitespace() || "()-\u{a0}".contains(c))
                .collect();
            let units = [
                "m",
                "km",
                "ft",
                "mi",
                "metres",
                "meters",
                "kilometres",
                "kilometers",
                "miles",
                "feet",
                "km2",
                "square",
                "light-years",
                "cm",
                "inches",
            ];
            let length = |w: &[&str]| {
                w[0].bytes().next().is_some_and(|b| b.is_ascii_digit())
                    && units.contains(&w[1].trim_matches(|c: char| !c.is_alphanumeric()))
            };
            yes(w.windows(2).any(length), 0.9)
        }));
    }
    if let Some(at) = l.find(" how many ") {
        // "206 bones" and "eight planets" both answer.
        let of = stem(l[at + 10..].split(' ').next().unwrap_or(""));
        return Some(Box::new(move |s| {
            let w = stems(s);
            const COUNTS: [&str; 12] = [
                "one", "two", "three", "four", "fiv", "five", "six", "seven", "eight", "nin",
                "nine", "ten",
            ];
            let number =
                |x: &String| COUNTS.contains(&x.as_str()) || x.bytes().all(|b| b.is_ascii_digit());
            let near = w
                .iter()
                .enumerate()
                .any(|(i, x)| *x == of && w[i.saturating_sub(3)..i].iter().any(number));
            if near {
                1.6
            } else {
                yes(s.bytes().any(|b| b.is_ascii_digit()), 0.4)
            }
        }));
    }
    let amounts = [
        " how much ",
        " how old ",
        " how long ",
        " how fast ",
        " how large ",
        " how heavy ",
        " what size ",
        " population ",
        " boiling point ",
        " temperature ",
        " speed of ",
        " number of ",
    ];
    has(&amounts).then(|| {
        Box::new(move |s: &str| yes(s.bytes().filter(u8::is_ascii_digit).count() > 2, 0.9)) as Judge
    })
}

fn clip(s: &str, most: usize) -> String {
    if s.chars().count() <= most {
        return s.to_string();
    }
    let cut: String = s.chars().take(most).collect();
    format!("{}…", cut.rsplit_once(' ').map_or(cut.as_str(), |c| c.0))
}

/// How well a page's names match, and which words of the question they use up.
/// The last says whether the name has no other words in it.
fn fit(p: &Page, want: &[String]) -> (f32, Vec<bool>, bool) {
    let mut best = (0.0f32, vec![false; want.len()], false);
    let title = stems(p.names[0].split(" (").next().unwrap_or(""));
    for (i, n) in p.names.iter().enumerate() {
        // A question this page answered before leads back to it, but its words
        // still have to be found in the text.
        let asked = n.starts_with('?');
        // What stands in brackets says which of several is meant.
        let main = n.split(" (").next().unwrap_or(n);
        let name = stems(main);
        let used: Vec<bool> = want
            .iter()
            .map(|w| name.iter().any(|t| alike(t, w)))
            .collect();
        let hits = used.iter().filter(|u| **u).count() as f32;
        let told = name
            .iter()
            .filter(|t| t.len() > 2 && !asking(t))
            .count()
            .max(1) as f32;
        let extra = (told - hits).max(0.0);
        let s = hits - extra * 0.8 - i as f32 * 0.01;
        if s > best.0 {
            let used = if asked {
                want.iter()
                    .map(|w| title.iter().any(|t| alike(t, w)))
                    .collect()
            } else {
                used
            };
            best = (s, used, extra == 0.0 && !asked);
        }
    }
    best
}

/// Whether a page's name says it is about what a question asks.
pub fn about(q: &str, p: &Page) -> bool {
    let want: Vec<String> = wanted(q);
    fit(p, &want).0 > 0.4
}

/// Whether a page mentions enough of what a question is about to be worth
/// reading for an answer.
pub fn touches(q: &str, p: &Page) -> bool {
    let want: Vec<String> = wanted(q);
    let have: BTreeSet<String> = stems(&p.text)
        .into_iter()
        .chain(stems(&p.names.join(" ")))
        .collect();
    let hits = want
        .iter()
        .filter(|w| have.iter().any(|h| alike(h, w)))
        .count();
    hits > 0 && hits * 2 >= want.len()
}

/// What comes after the start of a page, leaving out what was said already.
pub fn further(p: &Page, said: &BTreeSet<String>) -> Option<(String, Vec<String>)> {
    let (mut out, mut used) = (String::new(), vec![]);
    for s in sentences(&p.text)
        .into_iter()
        .filter(|s| s.len() > 30 && !said.contains(*s))
    {
        if used.len() == 4 || !out.is_empty() && out.len() + s.len() > 560 {
            break;
        }
        out = format!("{out} {s}").trim().to_string();
        used.push(s.to_string());
    }
    (!out.is_empty()).then_some((clip(&out, 700), used))
}

/// The two things a question compares, if it does.
fn compared(q: &str) -> Option<(String, String)> {
    let l = q.to_lowercase();
    let l = l.trim_end_matches(['?', '.', ' ']);
    let after = |k: &str| l.find(k).map(|i| &l[i + k.len()..]);
    let (rest, joins): (&str, &[&str]) = if let Some(r) = after("between ") {
        (r, &[" and "])
    } else if let Some(r) = after("compare ") {
        (r, &[" and ", " with ", " to "])
    } else {
        (l, &[" vs ", " vs. ", " versus "])
    };
    let (a, b) = joins.iter().find_map(|j| rest.split_once(j))?;
    let only = |t: &str| subject_words(t).join(" ");
    let (a, b) = (only(a), only(b));
    (!a.is_empty() && !b.is_empty()).then_some((a, b))
}

/// What each of two things is, from a page about each.
fn side_by_side(q: &str, pages: &[Page]) -> Option<Answer> {
    let (a, b) = compared(q)?;
    let one = |name: &str| {
        let want: Vec<String> = wanted(name);
        let each = pages
            .iter()
            .enumerate()
            .filter(|p| !p.1.text.is_empty())
            .map(|(i, p)| (fit(p, &want).0, i));
        let best = each
            .filter(|e| e.0 >= want.len() as f32 * 0.9)
            .reduce(|a, b| if b.0 > a.0 { b } else { a })?;
        let said = sentences(&pages[best.1].text)
            .first()
            .map(|s| clip(s, 330))?;
        Some((best.1, said))
    };
    let (x, y) = (one(&a)?, one(&b)?);
    (x.0 != y.0).then(|| Answer {
        page: x.0,
        text: format!("{} {}", x.1, y.1),
        sure: 1.0,
        good: vec![x.0, y.0],
    })
}

/// Find the words that answer, among pages that might.
pub fn answer(q: &str, pages: &[Page]) -> Option<Answer> {
    let want: Vec<String> = wanted(q);
    if want.is_empty() {
        return None;
    }
    if let Some(a) = side_by_side(q, pages) {
        return Some(a);
    }
    let total = want.len() as f32;
    let fact = fact(q);
    let lower = format!(" {} ", q.to_lowercase());
    let maker = lower.contains(" who ")
        && want
            .iter()
            .any(|w| alike(w, "creat") || w == "discover" || w == "paint");
    let mut ranked: Vec<(f32, usize, f32, String)> = Vec::new();
    for (n, p) in pages.iter().enumerate().filter(|p| !p.1.text.is_empty()) {
        let (named, used, plain) = fit(p, &want);
        let all = sentences(&p.text);
        let worked = p.answers();
        // A list of things names them but says little.
        let listing = [
            "List of",
            "Lists of",
            "Outline of",
            "Index of",
            "Glossary of",
            "Timeline of",
        ]
        .iter()
        .any(|l| p.names[0].starts_with(l));
        // How much each sentence adds to what the title already covers.
        let mut best: Option<(f32, usize, f32)> = None;
        for (i, s) in all.iter().enumerate().take(400) {
            let have = stems(s);
            let hit = |w: &String| have.iter().any(|h| alike(h, w));
            let covered = want
                .iter()
                .zip(&used)
                .filter(|(w, u)| **u || hit(w))
                .count() as f32;
            let left = want.iter().zip(&used).filter(|(_, u)| !**u).count() as f32;
            let adds = want
                .iter()
                .zip(&used)
                .filter(|(w, u)| !**u && hit(w))
                .count() as f32;
            let echo = want
                .iter()
                .zip(&used)
                .filter(|(w, u)| **u && hit(w))
                .count() as f32;
            // The words asked for, near each other, are better than far apart.
            let kind = fact.as_ref().map_or(0.0, |f| f(s));
            // "is the tallest" says it outright; "was once" and "perhaps" don't.
            let hedged = [
                "perhaps",
                "claim",
                "disputed",
                "some members",
                "for example",
                "such as",
                "however",
                "to approximate",
                "version",
            ]
            .iter()
            .filter(|h| s.to_lowercase().contains(*h))
            .count() as f32;
            // What a thing is comes first in a page about it.
            let early = if left == 0.0 && fact.is_none() && plain {
                2.0
            } else {
                0.7
            } / (1.0 + i as f32 * 0.5);
            let size = if s.len() < 25 { -0.5 } else { 0.0 };
            // "to create a system" names no creator.
            let adds = if kind < 1.0 && maker {
                adds * 0.4
            } else {
                adds
            };
            let because = if lower.contains("what causes")
                && ["caused by", "because", "due to"]
                    .iter()
                    .any(|c| s.contains(c))
            {
                1.2
            } else {
                0.0
            };
            let score = because + adds * 1.6 + echo * 0.3 - hedged * 0.45
                + if left > 0.0 || fact.is_some() {
                    kind
                } else {
                    0.0
                }
                + early
                + size;
            let sure = covered / total
                * if kind < 0.0 { 0.6 } else { 1.0 }
                * if listing || hedged > 0.0 { 0.6 } else { 1.0 };
            if best.as_ref().map_or(true, |b| score > b.0 + 1e-4) {
                best = Some((score, i, sure));
            }
        }
        let Some((score, i, sure)) = best else {
            continue;
        };
        let mut said = all[i].to_string();
        // A definition reads better with the sentence that follows it.
        let defines = i == 0 && fact.is_none() || worked;
        for s in all.iter().skip(i + 1).take(if defines { 2 } else { 1 }) {
            if said.len() + s.len() > 380 || !defines && said.len() > 90 {
                break;
            }
            said = format!("{said} {s}");
        }
        // Of several things with one name, the one to do with computers.
        let start: String = p.text.chars().take(300).collect::<String>().to_lowercase();
        let near = [
            "comput", "software", "program", "protocol", "malware", "data", "cyber",
        ]
        .iter()
        .any(|w| start.contains(w));
        // "What is X" wants the page called X, not one that mentions it.
        let asks_what = [
            "what is", "what's", "whats", "what are", "define", "explain", "who is", "who was",
            "who are",
        ]
        .iter()
        .any(|k| q.to_lowercase().trim_start().starts_with(k));
        let first: Vec<String> = stems(p.names[0].split(" (").next().unwrap_or(""));
        let same = asks_what && fact.is_none() && !first.is_empty() && want.starts_with(&first);
        // One of several things called that, and not the kind computers have.
        let one_of = p.names[0].contains(" (")
            && !p.names[0].contains("comput")
            && !p.names[0].contains("programming");
        // Asked about a language, the page about the language.
        let language = q.contains(LANGUAGE) && p.names[0].ends_with(LANGUAGE);
        let place = if language { 3.0 } else { 0.0 } + if same { 2.4 } else { 0.0 }
            - if one_of { 0.6 } else { 0.0 }
            + if listing { -4.0 } else { 0.0 }
            + if near { 0.5 } else { 0.0 }
            + named * 1.5
            + if worked && practical(q) { 1.6 } else { 0.0 };
        ranked.push((place + score, n, sure, clip(&said, 480)));
    }
    ranked.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
    ranked.retain(|r| r.2 >= 0.34);
    let (_, page, sure, said) = ranked.first()?.clone();
    let titled = |n: usize, said: &str| {
        let name = pages[n].names[0]
            .split(" (")
            .next()
            .unwrap_or("")
            .to_string();
        let first = stems(&said.chars().take(name.len() + 40).collect::<String>());
        if stems(&name).iter().any(|w| first.contains(w)) || pages[n].answers() {
            said.to_string()
        } else {
            format!("{name}: {said}")
        }
    };
    let said = titled(page, &said);
    let lists = |n: usize| {
        ["List of", "Lists of", "Outline of", "Index of"]
            .iter()
            .any(|l| pages[n].names[0].starts_with(l))
    };
    let good = ranked
        .iter()
        .filter(|r| r.1 == page || !lists(r.1) && fit(&pages[r.1], &want).0 > 0.4)
        .map(|r| r.1)
        .take(3)
        .collect();
    Some(Answer {
        page,
        text: said,
        sure,
        good,
    })
}

// ---- arithmetic ----

/// Work out a sum such as `0x40 * 3` or `255 in hex`. `None` if the text is
/// anything else.
pub fn calculate(said: &str) -> Option<String> {
    let mut t = said
        .trim()
        .trim_end_matches(['?', '=', '.', ' '])
        .to_lowercase();
    for start in [
        "what is ",
        "what's ",
        "whats ",
        "calculate ",
        "compute ",
        "convert ",
        "work out ",
        "how much is ",
        "evaluate ",
    ] {
        if let Some(r) = t.strip_prefix(start) {
            t = r.to_string();
        }
    }
    const DIGITS: [&str; 13] = [
        "zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
        "eleven", "twelve",
    ];
    let digit = |w: &str| {
        DIGITS
            .iter()
            .position(|d| *d == w)
            .map_or(w.to_string(), |n| n.to_string())
    };
    t = t.split(' ').map(digit).collect::<Vec<_>>().join(" ");
    let mut asked = false;
    for (end, names) in [
        ("hex", ["hex", "hexadecimal"]),
        ("decimal", ["decimal", "dec"]),
        ("binary", ["binary", "bin"]),
    ] {
        for n in names {
            for join in [" in ", " to ", " as "] {
                if let Some(r) = t.strip_suffix(&format!("{join}{n}")) {
                    (t, asked) = (r.to_string(), !end.is_empty());
                }
            }
        }
    }
    for (word, sign) in [
        (" plus ", "+"),
        (" minus ", "-"),
        (" times ", "*"),
        (" multiplied by ", "*"),
        (" divided by ", "/"),
        (" mod ", "%"),
        (" xor ", "^"),
        (" and ", "&"),
        (" or ", "|"),
    ] {
        t = t.replace(word, sign);
    }
    let mut s = Sum {
        b: t.bytes().filter(|b| *b != b' ').collect(),
        at: 0,
        signs: 0,
        deep: 0,
    };
    if s.b.len() > 200 || said.split_whitespace().count() > 24 {
        return None;
    }
    let v = s.any(0)?;
    if s.at != s.b.len() || s.signs == 0 && !asked {
        return None;
    }
    Some(if v < 0 {
        format!("{v}, or 0x{:x} as 64 bits.", v as i64)
    } else {
        let bin = if v < 1 << 16 {
            format!(", 0b{v:b}")
        } else {
            String::new()
        };
        format!("{v}, or 0x{v:x}{bin}.")
    })
}

struct Sum {
    b: Vec<u8>,
    at: usize,
    signs: usize,
    deep: usize,
}

impl Sum {
    fn sign(&self) -> Option<(&'static str, u8)> {
        let rest = &self.b[self.at.min(self.b.len())..];
        [
            ("<<", 4),
            (">>", 4),
            ("|", 1),
            ("^", 2),
            ("&", 3),
            ("+", 5),
            ("-", 5),
            ("*", 6),
            ("/", 6),
            ("%", 6),
        ]
        .into_iter()
        .find(|(s, _)| rest.starts_with(s.as_bytes()))
    }

    fn any(&mut self, least: u8) -> Option<i128> {
        let mut a = self.one()?;
        while let Some((s, p)) = self.sign().filter(|s| s.1 > least) {
            self.at += s.len();
            self.signs += 1;
            let b = self.any(p)?;
            a = match s {
                "+" => a.checked_add(b)?,
                "-" => a.checked_sub(b)?,
                "*" => a.checked_mul(b)?,
                "/" => a.checked_div(b)?,
                "%" => a.checked_rem(b)?,
                "&" => a & b,
                "|" => a | b,
                "^" => a ^ b,
                "<<" if (0..64).contains(&b) => a.checked_mul(1 << b)?,
                ">>" if (0..64).contains(&b) => a >> b,
                _ => return None,
            };
            if a.unsigned_abs() > 1 << 100 {
                return None;
            }
        }
        Some(a)
    }

    fn one(&mut self) -> Option<i128> {
        self.deep += 1;
        if self.deep > 60 {
            return None;
        }
        let c = *self.b.get(self.at)?;
        let v = match c {
            b'(' => {
                self.at += 1;
                let v = self.any(0)?;
                (self.b.get(self.at) == Some(&b')')).then_some(())?;
                self.at += 1;
                v
            }
            b'-' => {
                self.at += 1;
                -self.one()?
            }
            b'~' => {
                self.at += 1;
                self.signs += 1;
                !self.one()?
            }
            _ => {
                let start = self.at;
                while self
                    .b
                    .get(self.at)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                {
                    self.at += 1;
                }
                let w = std::str::from_utf8(&self.b[start..self.at])
                    .ok()?
                    .replace('_', "");
                let (digits, base) = match w.get(..2) {
                    Some("0x") => (&w[2..], 16),
                    Some("0b") => (&w[2..], 2),
                    Some("0o") => (&w[2..], 8),
                    _ => (&w[..], 10),
                };
                i128::from_str_radix(digits, base)
                    .ok()
                    .filter(|v| *v < 1 << 64)?
            }
        };
        self.deep -= 1;
        Some(v)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(names: &[&str], text: &str) -> Page {
        Page {
            names: names.iter().map(|n| n.to_string()).collect(),
            text: text.into(),
            code: String::new(),
            url: "https://simple.wikipedia.org/wiki/X".into(),
        }
    }

    #[test]
    fn the_sentence_that_answers_is_found() {
        let pages = [
            page(&["Tallinn"], "Tallinn is the most populous city of Estonia. It has a harbour. The city was first mentioned in 1219."),
            page(&["Estonia"], "Estonia is a country in Northern Europe. Its capital and largest city is Tallinn. It has 1.3 million people."),
            page(&["Widget (language)", "Widget programming language"], "Widget is a small language. It was created in 1984 by Ada Example at a research laboratory. It is compiled."),
        ];
        let say = |q: &str| answer(q, &pages).map_or(String::new(), |a| a.text);
        assert!(
            say("what is the capital of estonia").contains("largest city is Tallinn"),
            "{}",
            say("what is the capital of estonia")
        );
        assert!(say("who invented the widget programming language").contains("Ada Example"));
        assert!(say("when was tallinn first mentioned").contains("1219"));
        assert!(say("how many people live in estonia").contains("1.3 million"));
        assert!(answer("how do volcanoes erupt", &pages).is_none());
    }

    #[test]
    fn two_things_are_set_side_by_side() {
        for (q, want) in [
            ("what's the difference between tcp and udp?", ("tcp", "udp")),
            ("cats vs dogs", ("cats", "dogs")),
            ("compare a lion with a tiger", ("lion", "tiger")),
        ] {
            assert_eq!(compared(q), Some((want.0.into(), want.1.into())), "{q}");
        }
        assert!(compared("who wrote it").is_none());
        let pages = [
            page(&["Lion"], "Lions live in prides. They hunt."),
            page(&["Tiger"], "Tigers live alone. They swim."),
        ];
        let a = answer("difference between a lion and a tiger", &pages).unwrap();
        assert_eq!(a.text, "Lions live in prides. Tigers live alone.");
    }

    #[test]
    fn a_language_is_not_the_other_thing_of_that_name() {
        let t = names_in("who created Rust (programming language)");
        assert_eq!(t[0], "rust (programming language)");
        assert_eq!(
            subject_words("who created Rust (programming language)"),
            ["created", "Rust"]
        );
        let mut p = page(&["Rust (programming language)"], "Rust is a language. It has been sponsored by a foundation since 2021. Ada Example created Rust as a personal project in 2006.");
        assert!(
            answer("who created Rust (programming language)", &[p.clone()])
                .unwrap()
                .text
                .contains("Ada Example")
        );
        // Asked again, a page that answered before gives the same answer.
        p.names.push("?created Rust".into());
        assert!(answer("who created Rust (programming language)", &[p])
            .unwrap()
            .text
            .contains("Ada Example"));
    }

    #[test]
    fn sentences_end_where_they_should() {
        let t = "Dr. A. Example (b. 1941. in X) worked at U.S. Labs. He wrote 3.5 books! Why?\n== Life ==\nMore.";
        assert_eq!(
            sentences(t),
            [
                "Dr. A. Example (b. 1941. in X) worked at U.S. Labs.",
                "He wrote 3.5 books!",
                "Why?",
                "More."
            ]
        );
    }

    #[test]
    fn sums_are_worked_out_and_nothing_else_is() {
        for (q, want) in [
            ("what is 0x40 * 3?", "192, or 0xc0, 0b11000000."),
            ("255 in hex", "255, or 0xff, 0b11111111."),
            ("2 + 3 * 4", "14, or 0xe, 0b1110."),
            ("(2+3)*4", "20, or 0x14, 0b10100."),
            ("1 << 40", "1099511627776, or 0x10000000000."),
            ("0xff ^ 0x0f", "240, or 0xf0, 0b11110000."),
            ("two plus two", "4, or 0x4, 0b100."),
            ("3 - 5", "-2, or 0xfffffffffffffffe as 64 bits."),
            ("0x401000", ""),
            ("who calls malloc", ""),
            ("1/0", ""),
            ("", ""),
            ("((((((((", ""),
        ] {
            assert_eq!(calculate(q).unwrap_or_default(), want, "{q}");
        }
        assert!(calculate(&"(".repeat(5000)).is_none());
        assert!(calculate(&"9*".repeat(90)).is_none());
    }
}
