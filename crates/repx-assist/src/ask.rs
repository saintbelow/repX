//! Questions in plain English, answered from the program itself.
//!
//! This is the exact, scriptable way to ask; [`crew`](crate::crew) holds the
//! conversation with repX's model. A question is matched against a small
//! grammar of things an analyst asks, the names in it are resolved against the
//! binary's own functions, imports, strings and addresses, and the result is a
//! [`Query`] that runs on the analysis. The answer always says how the question
//! was read, so a misreading is visible, and an unrecognized question gets a
//! list of what can be asked instead of a made-up reply.

use crate::mind::{api_name, clip, Mind, Topic};
use repx_core::analysis::{Function, RefKind};
use std::collections::BTreeSet;

/// A question once understood.
#[derive(Clone, Debug, PartialEq)]
pub enum Query {
    /// What is this program?
    Overview,
    Describe(Vec<u64>),
    Callers(Vec<u64>),
    Callees(Vec<u64>),
    /// Is there any of this, and where?
    About(Topic),
    /// Where is this text used?
    Text(String),
    Path(Vec<u64>, Vec<u64>),
    Similar(u64),
    At(u64),
    Rank(Rank),
    Count(&'static str),
    Start,
    Names,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rank {
    Largest,
    Complex,
    Called,
    Uncalled,
    Recursive,
    Dispatchers,
}

#[derive(Clone, Debug)]
pub struct Answer {
    /// The question as it was understood.
    pub read_as: String,
    pub lines: Vec<String>,
    /// Addresses worth jumping to.
    pub places: Vec<u64>,
    pub understood: bool,
}

/// A conversation: remembers what "it" refers to.
pub struct Session<'m, 'a> {
    pub mind: &'m Mind<'a>,
    subject: Option<u64>,
}

const TOPIC_WORDS: &[(Topic, &[&str])] = &[
    (
        Topic::Network,
        &[
            "network",
            "internet",
            "socket",
            "sockets",
            "connect",
            "connects",
            "connection",
            "http",
            "tcp",
            "udp",
            "server",
            "online",
            "download",
            "phone",
            "remote",
        ],
    ),
    (
        Topic::Files,
        &[
            "file",
            "files",
            "filesystem",
            "disk",
            "directory",
            "folder",
            "path",
            "paths",
        ],
    ),
    (
        Topic::Processes,
        &[
            "process",
            "processes",
            "command",
            "commands",
            "shell",
            "execute",
            "executes",
            "spawn",
            "spawns",
            "launch",
            "launches",
            "programs",
            "fork",
        ],
    ),
    (
        Topic::Memory,
        &[
            "memory",
            "allocate",
            "allocates",
            "allocation",
            "heap",
            "jit",
            "executable",
            "mmap",
        ],
    ),
    (
        Topic::Crypto,
        &[
            "crypto",
            "cryptography",
            "encrypt",
            "encrypts",
            "encryption",
            "decrypt",
            "decryption",
            "cipher",
            "hash",
            "hashes",
            "hashing",
            "checksum",
            "xor",
            "encode",
            "decode",
            "obfuscate",
            "obfuscated",
            "random",
        ],
    ),
    (
        Topic::AntiDebug,
        &[
            "debugger",
            "debuggers",
            "debugged",
            "debugging",
            "debug",
            "antidebug",
            "anti-debug",
            "anti-debugging",
            "ptrace",
        ],
    ),
    (
        Topic::Loading,
        &[
            "dlopen",
            "plugin",
            "plugins",
            "dynamically",
            "library",
            "libraries",
            "dynamic",
        ],
    ),
    (
        Topic::Injection,
        &["inject", "injects", "injection", "hollowing"],
    ),
    (
        Topic::Persistence,
        &[
            "persistence",
            "persist",
            "persists",
            "registry",
            "service",
            "autostart",
            "startup",
            "boot",
        ],
    ),
    (
        Topic::Input,
        &[
            "option",
            "options",
            "argument",
            "arguments",
            "input",
            "environment",
            "parse",
            "parses",
        ],
    ),
    (
        Topic::Output,
        &[
            "print", "prints", "output", "log", "logs", "logging", "usage", "help",
        ],
    ),
    (
        Topic::Errors,
        &[
            "error", "errors", "fail", "fails", "crash", "abort", "exit", "exits",
        ],
    ),
    (
        Topic::Threads,
        &["thread", "threads", "concurrency", "lock", "locks", "mutex"],
    ),
];

impl<'m, 'a> Session<'m, 'a> {
    pub fn new(mind: &'m Mind<'a>) -> Self {
        Session {
            mind,
            subject: None,
        }
    }

    /// Point "it" at a function, as when one is selected in a UI.
    pub fn focus(&mut self, addr: u64) {
        self.subject = Some(addr);
    }

    pub fn ask(&mut self, question: &str) -> Answer {
        let q = self.understand(question);
        match &q {
            Query::Describe(v) | Query::Callers(v) | Query::Callees(v) if v.len() == 1 => {
                self.subject = Some(v[0])
            }
            Query::Similar(a) => self.subject = Some(*a),
            Query::At(a) => {
                self.subject = self.mind.a.function_at(*a).map(|f| f.addr).or(self.subject)
            }
            _ => {}
        }
        self.answer(&q)
    }

    /// Addresses a word names: functions, imports (and their stubs), `0x…`.
    fn resolve(&self, word: &str) -> Vec<u64> {
        let a = self.mind.a;
        let mut out: BTreeSet<u64> = BTreeSet::new();
        if let Some(v) = word
            .strip_prefix("0x")
            .and_then(|h| u64::from_str_radix(h, 16).ok())
        {
            out.extend(
                a.functions
                    .get(&v)
                    .or_else(|| a.function_at(v))
                    .map(|f| f.addr),
            );
            return out.into_iter().collect();
        }
        let same =
            |n: &str| n == word || api_name(n) == word || n.strip_suffix(['A', 'W']) == Some(word);
        out.extend(
            a.functions
                .values()
                .filter(|f| same(&f.name) || f.thunk.as_deref().is_some_and(same))
                .map(|f| f.addr),
        );
        out.extend(
            a.image
                .imports
                .iter()
                .filter(|(_, n)| same(n))
                .map(|(x, _)| *x),
        );
        out.into_iter().collect()
    }

    /// Parse a question into something that can be computed.
    pub fn understand(&self, question: &str) -> Query {
        let quoted = ['"', '\'', '`', '“'].iter().find_map(|&q| {
            let close = if q == '“' { '”' } else { q };
            let rest = &question[question.find(q)? + q.len_utf8()..];
            Some(rest[..rest.find(close)?].to_string()).filter(|s| !s.is_empty())
        });
        let words: Vec<String> = question
            .split(|c: char| {
                c.is_whitespace() || matches!(c, '?' | ',' | ';' | '!' | '(' | ')' | '"' | '`')
            })
            .map(|w| {
                w.trim_matches(|c: char| matches!(c, '.' | ':' | '\''))
                    .to_string()
            })
            .filter(|w| !w.is_empty())
            .collect();
        let lower: Vec<String> = words.iter().map(|w| w.to_lowercase()).collect();
        let has = |any: &[&str]| lower.iter().any(|w| any.contains(&w.as_str()));
        let phrase = |p: &str| format!(" {} ", lower.join(" ")).contains(&format!(" {p} "));

        // Names in the question. Common English words that are also function
        // names (`read`, `open`, `main`) only count where a name is expected.
        const ENGLISH: &[&str] = &[
            "read", "write", "open", "close", "connect", "send", "time", "system", "select",
            "accept", "listen", "bind", "start", "main", "exit", "wait", "access", "link", "index",
            "signal", "sleep", "free", "log", "error", "random", "entry", "kill", "abort", "pipe",
        ];
        let mut names: Vec<(usize, Vec<u64>)> = Vec::new();
        for (i, w) in words.iter().enumerate() {
            let hit = self.resolve(w);
            if hit.is_empty() {
                continue;
            }
            let expected = i > 0
                && matches!(
                    lower[i - 1].as_str(),
                    "calls"
                        | "call"
                        | "to"
                        | "of"
                        | "from"
                        | "does"
                        | "is"
                        | "function"
                        | "reach"
                        | "reaches"
                        | "uses"
                        | "use"
                        | "explain"
                        | "describe"
                        | "like"
                        | "about"
                );
            let cued = expected
                || words.len() <= 2
                || w.contains('_')
                || w.contains("0x")
                || w.chars().any(|c| c.is_ascii_digit());
            if cued || !ENGLISH.contains(&lower[i].as_str()) {
                names.push((i, hit));
            }
        }
        let pronoun = has(&["it", "this", "that", "itself"])
            && !has(&["program", "binary", "file", "app", "executable", "sample"]);
        let subject = || {
            names
                .first()
                .map(|n| n.1.clone())
                .or_else(|| self.subject.filter(|_| pronoun).map(|s| vec![s]))
        };

        if names.len() >= 2
            && (has(&[
                "reach", "reaches", "path", "route", "get", "gets", "between", "lead", "leads",
            ]) || (has(&["from"]) && has(&["to"])))
        {
            return Query::Path(names[0].1.clone(), names[1].1.clone());
        }
        if has(&["similar", "resembles", "alike"])
            || phrase("looks like")
            || phrase("functions like")
        {
            if let Some(s) = subject() {
                return Query::Similar(s[0]);
            }
        }
        if let Some(text) = quoted.filter(|t| self.resolve(t).is_empty()) {
            return Query::Text(text);
        }
        // "does it encrypt anything?" is about the program even mid-conversation.
        let score = |words: &[&str]| lower.iter().filter(|w| words.contains(&w.as_str())).count();
        let topic = || {
            TOPIC_WORDS
                .iter()
                .map(|(t, w)| (*t, score(w)))
                .filter(|x| x.1 > 0)
                .max_by_key(|x| x.1)
                .map(|x| x.0)
        };
        if names.is_empty()
            && matches!(
                lower.first().map(String::as_str),
                Some("does" | "do" | "is" | "are" | "can" | "any" | "will")
            )
        {
            if let Some(t) = topic() {
                return Query::About(t);
            }
        }
        if let Some(s) = subject() {
            let at = names.first().map(|n| n.0).or_else(|| {
                lower
                    .iter()
                    .position(|w| matches!(w.as_str(), "it" | "this" | "that"))
            });
            let calls_after = at.is_some_and(|n| {
                n > 0
                    && matches!(
                        lower[n - 1].as_str(),
                        "calls" | "call" | "uses" | "use" | "invokes" | "references"
                    )
            });
            if has(&[
                "callers",
                "caller",
                "called",
                "xrefs",
                "references",
                "referenced",
                "used",
            ]) || (calls_after && has(&["who", "what", "which", "where"]))
            {
                return Query::Callers(s);
            }
            if has(&["callees"])
                || (has(&["call", "calls", "invoke", "use", "uses"])
                    && has(&["what", "which", "does"]))
            {
                return Query::Callees(s);
            }
            if let Some(a) = words
                .iter()
                .find_map(|w| u64::from_str_radix(w.strip_prefix("0x")?, 16).ok())
                .filter(|_| has(&["at", "address"]))
            {
                return Query::At(a);
            }
            return Query::Describe(s);
        }
        if let Some(a) = words
            .iter()
            .find_map(|w| u64::from_str_radix(w.strip_prefix("0x")?, 16).ok())
        {
            return Query::At(a);
        }
        if phrase("how many") || has(&["count", "number"]) {
            for (w, k) in [
                ("function", "functions"),
                ("import", "imports"),
                ("string", "strings"),
                ("instruction", "instructions"),
            ] {
                if lower.iter().any(|x| x.trim_end_matches('s') == w) {
                    return Query::Count(k);
                }
            }
        }
        let rank = [
            (
                Rank::Uncalled,
                &[
                    "unused",
                    "uncalled",
                    "dead",
                    "unreachable",
                    "orphan",
                    "orphans",
                ][..],
            ),
            (Rank::Recursive, &["recursive", "recursion"]),
            (
                Rank::Complex,
                &["complex", "complicated", "hardest", "complexity"],
            ),
            (
                Rank::Dispatchers,
                &[
                    "switch",
                    "switches",
                    "dispatch",
                    "dispatcher",
                    "dispatchers",
                    "interpreter",
                    "state",
                ],
            ),
            (Rank::Called, &["popular", "central", "hottest"]),
            (
                Rank::Largest,
                &["largest", "biggest", "longest", "big", "large"],
            ),
        ];
        if let Some((r, _)) = rank.iter().find(|(_, w)| has(w)) {
            return Query::Rank(*r);
        }
        if phrase("most called") || phrase("called most") || phrase("called the most") {
            return Query::Rank(Rank::Called);
        }
        if phrase("never called") || phrase("not called") {
            return Query::Rank(Rank::Uncalled);
        }
        if has(&["rename", "names", "naming", "name"]) {
            return Query::Names;
        }
        if has(&[
            "start",
            "begin",
            "interesting",
            "important",
            "first",
            "suspicious",
            "look",
        ]) {
            return Query::Start;
        }
        // A topic needs a verb or noun about behaviour, so "what does this
        // program do" isn't read as a question about processes.
        let general = has(&["overview", "summary", "summarize", "purpose"])
            || phrase("what is this")
            || phrase("what's this")
            || phrase("program do")
            || phrase("binary do")
            || phrase("file do")
            || phrase("it do")
            || phrase("this do")
            || phrase("app do");
        if !general {
            if let Some(t) = topic() {
                return Query::About(t);
            }
        }
        if general || has(&["explain", "describe"]) {
            return Query::Overview;
        }
        Query::Unknown
    }

    fn name(&self, addr: u64) -> String {
        self.mind
            .a
            .name_of(addr)
            .map_or_else(|| format!("0x{addr:x}"), str::to_string)
    }

    /// `name (0xaddr)`, with a guess for unnamed functions.
    fn cite(&self, addr: u64) -> String {
        match self.mind.a.functions.get(&addr) {
            Some(f) if !f.named => match self.mind.suggest_name(addr) {
                Some((n, _)) => format!(
                    "{} [{}?]",
                    f.name,
                    n.rsplit_once('_').map_or(n.as_str(), |x| x.0)
                ),
                None => f.name.clone(),
            },
            _ => format!("{} (0x{addr:x})", self.name(addr)),
        }
    }

    pub fn answer(&self, q: &Query) -> Answer {
        let m = self.mind;
        let a = m.a;
        let mut places: Vec<u64> = Vec::new();
        let mut lines: Vec<String> = Vec::new();
        let names = |v: &[u64]| v.first().map(|x| self.name(*x)).unwrap_or_default();
        let read_as = match q {
            Query::Overview => {
                self.overview(&mut lines, &mut places);
                "what is this program?".into()
            }
            Query::Describe(v) => {
                // An import has no code here, so say who uses it instead.
                let code = v
                    .iter()
                    .find_map(|x| a.functions.get(x).filter(|f| f.thunk.is_none()));
                match code {
                    Some(f) => self.describe(f, &mut lines, &mut places),
                    None => {
                        lines.push(format!(
                            "{} is imported, so its code is in another library.",
                            names(v)
                        ));
                        self.callers(v, &mut lines, &mut places);
                    }
                }
                format!("what does {} do?", names(v))
            }
            Query::Callers(v) => {
                self.callers(v, &mut lines, &mut places);
                format!("what uses {}?", names(v))
            }
            Query::Callees(v) => {
                self.callees(v, &mut lines, &mut places);
                format!("what does {} call?", names(v))
            }
            Query::About(t) => {
                self.about(*t, &mut lines, &mut places);
                format!("does it do anything with {}, and where?", t.label())
            }
            Query::Text(s) => {
                self.text(s, &mut lines, &mut places);
                format!("where is the text {s:?} used?")
            }
            Query::Path(x, y) => {
                let goal: BTreeSet<u64> = y.iter().copied().collect();
                match x.iter().find_map(|&s| m.path(s, &goal)) {
                    Some(p) => {
                        lines.push(format!("Yes, in {} call(s):", p.len() - 1));
                        lines.push(format!("  {}", p.iter().map(|&n| self.cite(n)).collect::<Vec<_>>().join(" → ")));
                        places.extend(p);
                    }
                    None => lines.push("I found no chain of direct calls. Calls through pointers aren't followed, so this isn't proof that it can't happen.".into()),
                }
                format!("how does {} reach {}?", names(x), names(y))
            }
            Query::Similar(x) => {
                let s = m.similar(*x, 10);
                if s.is_empty() {
                    lines.push("Nothing else in this file looks much like it.".into());
                }
                for (y, score) in s {
                    lines.push(format!("  {:>3.0}%  {}", score * 100.0, self.cite(y)));
                    places.push(y);
                }
                format!("which functions resemble {}?", self.name(*x))
            }
            Query::At(x) => {
                self.at(*x, &mut lines, &mut places);
                format!("what is at 0x{x:x}?")
            }
            Query::Rank(r) => {
                self.rank(*r, &mut lines, &mut places);
                match r {
                    Rank::Largest => "which functions are largest?",
                    Rank::Complex => "which functions are most complex?",
                    Rank::Called => "which functions are called from the most places?",
                    Rank::Uncalled => "which functions have no visible caller?",
                    Rank::Recursive => "which functions are recursive?",
                    Rank::Dispatchers => "which functions dispatch through a table?",
                }
                .into()
            }
            Query::Count(k) => {
                let n = match *k {
                    "functions" => a.functions.len(),
                    "imports" => a.image.imports.values().collect::<BTreeSet<_>>().len(),
                    "strings" => m
                        .profiles
                        .values()
                        .flat_map(|p| &p.strings)
                        .map(|s| &s.1)
                        .collect::<BTreeSet<_>>()
                        .len(),
                    _ => m.profiles.values().map(|p| p.insns).sum(),
                };
                let qualifier = if *k == "strings" {
                    " referenced from code"
                } else {
                    ""
                };
                lines.push(format!("{n} {k}{qualifier}."));
                format!("how many {k}?")
            }
            Query::Start => {
                lines.push("In this order:".into());
                for (x, _, why) in m.worth_reading(8) {
                    lines.push(format!("  {}: {why}", self.cite(x)));
                    places.push(x);
                }
                "where should I start reading?".into()
            }
            Query::Names => {
                let mut all: Vec<(u64, String, f64)> = a
                    .functions
                    .keys()
                    .filter_map(|&x| m.suggest_name(x).map(|(n, b)| (x, n, b.confidence)))
                    .collect();
                all.sort_by(|x, y| y.2.total_cmp(&x.2).then(x.0.cmp(&y.0)));
                if all.is_empty() {
                    lines.push(
                        "No suggestions: either everything is named, or nothing stands out.".into(),
                    );
                }
                for (x, n, c) in all.iter().take(25) {
                    lines.push(format!("  0x{x:x}  {n}  ({:.0}%)", c * 100.0));
                    places.push(*x);
                }
                "what would you name the unnamed functions?".into()
            }
            Query::Unknown => {
                lines.extend(help());
                "(not understood)".into()
            }
        };
        Answer {
            read_as,
            lines,
            places,
            understood: *q != Query::Unknown,
        }
    }

    fn overview(&self, lines: &mut Vec<String>, places: &mut Vec<u64>) {
        let m = self.mind;
        let im = &m.a.image;
        let named = m.a.functions.values().filter(|f| f.named).count();
        lines.push(format!(
            "A {} program for {}, with {} functions ({named} named) using {} library functions.",
            im.program.format,
            im.arch(),
            m.a.functions.len(),
            im.imports.values().collect::<BTreeSet<_>>().len()
        ));
        let mut topics = BTreeSet::new();
        for (addr, b) in m.program() {
            if topics.len() >= 8 || !topics.insert((b.topic, b.id)) {
                continue;
            }
            lines.push(format!(
                "- It {} {}. See {}.",
                b.certainty(),
                b.claim,
                self.cite(addr)
            ));
            places.push(addr);
        }
        if places.is_empty() {
            lines.push("Nothing in the code points to network, file, process or crypto activity. It may be pure computation, or it may hide what it does.".into());
        }
        if let Some((x, _, why)) = m.worth_reading(1).first() {
            lines.push(format!("Start at {}: {why}.", self.cite(*x)));
            places.push(*x);
        }
    }

    fn describe(&self, f: &Function, lines: &mut Vec<String>, places: &mut Vec<u64>) {
        let m = self.mind;
        let Some(p) = m.profiles.get(&f.addr) else {
            return;
        };
        let beliefs = m.beliefs(f.addr);
        match beliefs.first() {
            Some(b) => lines.push(format!("{} {} {}.", f.name, b.certainty(), b.claim)),
            None => lines.push(format!(
                "{} has no behaviour I recognize, so here is what it contains.",
                f.name
            )),
        }
        for b in &beliefs {
            if b.id != beliefs[0].id {
                lines.push(format!("It also {} {}.", b.certainty(), b.claim));
            }
            for e in &b.evidence {
                lines.push(format!("  0x{:x}  {}", e.addr, e.text));
            }
        }
        let callers = m.callers(f.addr).len();
        let loops = match p.loops {
            0 => "no loops".into(),
            1 => "1 loop".into(),
            n => format!("{n} loops"),
        };
        lines.push(format!(
            "{} instructions in {} blocks, {loops}, called from {callers} function(s).",
            p.insns,
            f.blocks.len()
        ));
        if !p.strings.is_empty() {
            let s: Vec<String> = p
                .strings
                .iter()
                .take(5)
                .map(|s| format!("{:?}", clip(&s.1, 50)))
                .collect();
            lines.push(format!("Text it uses: {}.", s.join(", ")));
        }
        if f.bad.is_some() || f.unresolved_jumps > 0 {
            lines.push("Part of it could not be followed, so this may be incomplete.".into());
        }
        places.push(f.addr);
    }

    fn callers(&self, v: &[u64], lines: &mut Vec<String>, places: &mut Vec<u64>) {
        let a = self.mind.a;
        let mut seen: BTreeSet<(u64, u64)> = BTreeSet::new();
        for x in v.iter().flat_map(|t| a.xrefs_to(*t)) {
            // A stub's reference to its own slot isn't a use.
            if a.functions.get(&x.func).is_some_and(|f| f.thunk.is_none()) {
                seen.insert((x.func, x.from));
            }
        }
        if seen.is_empty() {
            lines.push("Nothing refers to it directly. It may be called through a pointer, or from outside this file.".into());
        }
        let funcs: BTreeSet<u64> = seen.iter().map(|s| s.0).collect();
        if !funcs.is_empty() {
            lines.push(format!(
                "{} place(s) in {} function(s):",
                seen.len(),
                funcs.len()
            ));
        }
        for f in funcs.iter().take(25) {
            let at: Vec<String> = seen
                .iter()
                .filter(|s| s.0 == *f)
                .take(4)
                .map(|s| format!("0x{:x}", s.1))
                .collect();
            lines.push(format!("  {}  at {}", self.cite(*f), at.join(", ")));
            places.push(*f);
        }
        if funcs.len() > 25 {
            lines.push(format!("  … and {} more", funcs.len() - 25));
        }
    }

    fn callees(&self, v: &[u64], lines: &mut Vec<String>, places: &mut Vec<u64>) {
        let a = self.mind.a;
        let Some(f) = v.iter().find_map(|x| a.functions.get(x)) else {
            lines.push("It is imported; its code isn't in this file.".into());
            return;
        };
        let mut seen = BTreeSet::new();
        for r in f
            .refs
            .iter()
            .filter(|r| matches!(r.kind, RefKind::Call | RefKind::TailCall))
        {
            if seen.insert(r.to) {
                lines.push(format!("  0x{:x}  {}", r.from, self.cite(r.to)));
                places.push(r.to);
            }
        }
        if f.indirect_calls > 0 {
            lines.push(format!(
                "  and {} call(s) through pointers, whose targets I can't see",
                f.indirect_calls
            ));
        }
        if lines.is_empty() {
            lines.push("Nothing: it is a leaf function.".into());
        }
    }

    fn about(&self, t: Topic, lines: &mut Vec<String>, places: &mut Vec<u64>) {
        let m = self.mind;
        let mut hits: Vec<(u64, crate::mind::Belief)> = m
            .profiles
            .keys()
            .flat_map(|&x| {
                m.beliefs(x)
                    .into_iter()
                    .filter(|b| b.topic == t)
                    .map(move |b| (x, b))
            })
            .collect();
        hits.sort_by(|x, y| {
            y.1.confidence
                .total_cmp(&x.1.confidence)
                .then(x.0.cmp(&y.0))
        });
        for (x, b) in hits.iter().take(6) {
            lines.push(format!("{} {} {}.", self.cite(*x), b.certainty(), b.claim));
            for e in b.evidence.iter().take(3) {
                lines.push(format!("  0x{:x}  {}", e.addr, e.text));
            }
            places.push(*x);
        }
        if hits.len() > 6 {
            lines.push(format!("… and {} more function(s).", hits.len() - 6));
        }
        // Library calls on the topic that didn't add up to a conclusion.
        let mut apis: std::collections::BTreeMap<&str, BTreeSet<u64>> =
            std::collections::BTreeMap::new();
        for (x, p) in m.profiles.iter() {
            for c in p.apis.iter().filter(|c| c.topic == Some(t)) {
                if m.a.functions[x].thunk.is_none() {
                    apis.entry(api_name(&c.name)).or_default().insert(*x);
                }
            }
        }
        if !apis.is_empty() {
            let list: Vec<String> = apis
                .iter()
                .take(16)
                .map(|(n, f)| format!("{n} ({})", f.len()))
                .collect();
            lines.push(format!(
                "Related library calls, with how many functions use each: {}.",
                list.join(", ")
            ));
            if hits.is_empty() {
                places.extend(apis.values().flatten().take(10));
            }
        }
        if lines.is_empty() {
            lines.push(format!(
                "I see no sign of {} in the code I could follow.",
                t.label()
            ));
            let hidden = m
                .profiles
                .values()
                .flat_map(|p| &p.apis)
                .any(|c| c.topic == Some(Topic::Loading));
            if hidden && t != Topic::Loading {
                lines.push("It does look up library functions at run time, so it could still do this without an import to show for it.".into());
            }
        }
    }

    fn text(&self, s: &str, lines: &mut Vec<String>, places: &mut Vec<u64>) {
        let want = s.to_lowercase();
        for (x, p) in self.mind.profiles.iter() {
            for (at, t) in p
                .strings
                .iter()
                .filter(|t| t.1.to_lowercase().contains(&want))
            {
                if lines.len() < 30 {
                    lines.push(format!("  0x{at:x}  {}  {:?}", self.cite(*x), clip(t, 70)));
                }
                places.push(*x);
            }
        }
        if lines.is_empty() {
            lines.push("No function refers to text containing that. It may be in the file but unreferenced, or built at run time.".into());
        }
    }

    fn at(&self, x: u64, lines: &mut Vec<String>, places: &mut Vec<u64>) {
        let a = self.mind.a;
        let Some(r) = a.image.region(x) else {
            lines.push("Nothing is mapped at that address.".into());
            return;
        };
        if let Some(f) = a.function_at(x) {
            lines.push(format!(
                "Code in {}, at offset 0x{:x}.",
                self.cite(f.addr),
                x - f.addr
            ));
            places.push(f.addr);
        } else {
            lines.push(format!(
                "{} in {}.",
                if r.code {
                    "Bytes no function reaches,"
                } else {
                    "Data"
                },
                r.name
            ));
        }
        if let Some(n) = a.name_of(x) {
            lines.push(format!("It is named {n}."));
        }
        if let Some(s) = a.image.string(x).filter(|_| !r.code) {
            lines.push(format!("It holds the text {:?}.", clip(&s, 100)));
        }
        let n = a.xrefs_to(x).len();
        if n > 0 {
            lines.push(format!("{n} reference(s) to it."));
        }
    }

    fn rank(&self, r: Rank, lines: &mut Vec<String>, places: &mut Vec<u64>) {
        let m = self.mind;
        let real = || m.a.functions.values().filter(|f| f.thunk.is_none());
        let mut rows: Vec<(i64, u64, String)> = match r {
            Rank::Largest => real()
                .map(|f| (f.insn_count() as i64, f.addr, "instructions".into()))
                .collect(),
            Rank::Complex => real()
                .map(|f| (f.complexity(), f.addr, "independent paths".into()))
                .collect(),
            Rank::Called => real()
                .map(|f| (m.callers(f.addr).len() as i64, f.addr, "callers".into()))
                .collect(),
            Rank::Recursive => real()
                .filter(|f| m.profiles[&f.addr].recursive)
                .map(|f| (f.insn_count() as i64, f.addr, "instructions".into()))
                .collect(),
            Rank::Dispatchers => real()
                .filter(|f| !f.switches.is_empty())
                .map(|f| {
                    (
                        m.profiles[&f.addr].switch_cases as i64,
                        f.addr,
                        "cases".into(),
                    )
                })
                .collect(),
            Rank::Uncalled => real()
                .filter(|f| m.a.xrefs_to(f.addr).is_empty() && m.a.image.entry != Some(f.addr))
                .map(|f| (f.insn_count() as i64, f.addr, "instructions".into()))
                .collect(),
        };
        rows.sort_by(|x, y| y.0.cmp(&x.0).then(x.1.cmp(&y.1)));
        if rows.is_empty() {
            lines.push("None.".into());
        }
        if r == Rank::Uncalled && !rows.is_empty() {
            lines.push(format!("{} have no reference I can see. Exported functions, callbacks and methods look like this too.", rows.len()));
        }
        for (n, x, unit) in rows.iter().take(12) {
            lines.push(format!("  {n:>6} {unit}  {}", self.cite(*x)));
            places.push(*x);
        }
    }
}

/// What can be asked.
pub fn help() -> Vec<String> {
    [
        "I don't recognize that question. I answer from this file's code, so ask things like:",
        "  what does this program do?          where should I start?",
        "  what does sub_1234 do?              what does it call?",
        "  who calls malloc?                   how does main reach connect?",
        "  does it use the network?            any encryption? does it detect debuggers?",
        "  where is \"password\" used?           what is at 0x401000?",
        "  which functions are most complex?   which are recursive? which are never called?",
        "  functions similar to sub_1234       what would you name things?",
    ]
    .map(String::from)
    .to_vec()
}
