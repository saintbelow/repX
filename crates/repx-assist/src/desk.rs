//! What repX's model can do with an open file, and how it is told the result.
//!
//! The model asks for an action by name and gets back an observation in marks
//! (see `tools/slm/spec.py`). The person gets the same result in words, with the
//! addresses behind it. Nothing here changes the file or runs it: a new name is
//! only proposed, and emulation happens inside repX.

use crate::ask::{Query, Rank};
use crate::knowledge;
use crate::mind::{api_name, Belief, Mind, Topic};
use repx_core::analysis::{Analysis, RefKind};
use repx_core::ident::{Ident, Kind};
use repx_core::{decompile, Json};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::sync::Arc;

/// Something a request mentions, by the mark that stands for it.
#[derive(Clone, Debug, PartialEq)]
pub enum Mark {
    Function(u64),
    /// Every address that stands for the imported function.
    Import(Vec<u64>, String),
    Address(u64),
    Text(String),
    Number(u64),
    Topic(usize),
    Agent(usize),
}

/// Something an observation found.
#[derive(Clone, Debug, Default)]
pub struct Thing {
    pub addr: Option<u64>,
    pub name: String,
    /// What it does, as a verb phrase.
    pub claim: String,
    /// Why repX thinks so.
    pub why: String,
    pub topic: Option<Topic>,
}

/// A change waiting for a person to approve it.
#[derive(Clone, Debug)]
pub struct Proposal {
    pub addr: u64,
    pub name: String,
    pub why: String,
}

/// What came of an action.
#[derive(Default)]
pub struct Seen {
    /// For the model.
    pub marks: String,
    /// For the person: what was found, with its evidence.
    pub lines: Vec<String>,
    pub code: Vec<String>,
    pub things: Vec<Thing>,
    pub topics: Vec<usize>,
    pub count: usize,
    pub value: String,
    pub open: Option<u64>,
    pub view: Option<String>,
    pub proposal: Option<Proposal>,
    /// What was done, if its usual name doesn't say enough.
    pub what: Option<String>,
}

/// Facts about the file that take a while to work out, kept between actions.
pub struct Facts {
    pub ident: Ident,
    pub findings: Vec<crate::Finding>,
    /// Every belief, strongest first.
    beliefs: Vec<(u64, Belief)>,
    /// How random each stored section looks.
    entropy: Vec<(String, f64, usize)>,
}

impl Facts {
    pub fn learn(file: &[u8], m: &Mind) -> Facts {
        let ins = repx_core::inspect(file);
        let mut beliefs: Vec<(u64, Belief)> = m
            .profiles
            .keys()
            .flat_map(|&x| m.beliefs(x).into_iter().map(move |b| (x, b)))
            .collect();
        beliefs.sort_by(|x, y| {
            let by = y.1.confidence.total_cmp(&x.1.confidence);
            by.then(x.0.cmp(&y.0))
        });
        let im = &m.a.image;
        Facts {
            ident: repx_core::ident::identify(file, &ins),
            findings: crate::analyze(&ins, &repx_core::strings::extract(file, 5)),
            beliefs,
            entropy: im
                .regions
                .iter()
                .map(|r| {
                    let b = im.data.get(r.off..r.off + r.len).unwrap_or(&[]);
                    (r.name.clone(), repx_core::entropy::shannon(b), b.len())
                })
                .collect(),
        }
    }
}

pub struct Desk<'m, 'a> {
    pub mind: &'m Mind<'a>,
    pub facts: &'m Facts,
}

fn topic(name: &str) -> Option<Topic> {
    Some(match name {
        "network" => Topic::Network,
        "files" => Topic::Files,
        "processes" => Topic::Processes,
        "memory" => Topic::Memory,
        "crypto" => Topic::Crypto,
        "debug" => Topic::AntiDebug,
        "loading" => Topic::Loading,
        "injection" => Topic::Injection,
        "persistence" => Topic::Persistence,
        "input" => Topic::Input,
        "output" => Topic::Output,
        "errors" => Topic::Errors,
        "threads" => Topic::Threads,
        "structure" => Topic::Structure,
        _ => return None,
    })
}

pub(crate) fn topic_mark(t: Topic) -> &'static str {
    match t {
        Topic::Network => "network",
        Topic::Files => "files",
        Topic::Processes => "processes",
        Topic::Memory => "memory",
        Topic::Crypto => "crypto",
        Topic::AntiDebug => "debug",
        Topic::Loading => "loading",
        Topic::Injection => "injection",
        Topic::Persistence => "persistence",
        Topic::Input => "input",
        Topic::Output => "output",
        Topic::Errors => "errors",
        Topic::Threads => "threads",
        Topic::Structure => "structure",
    }
}

fn bucket(n: usize) -> &'static str {
    match n {
        0 => "<none>",
        1 => "<one>",
        2..=5 => "<few>",
        _ => "<many>",
    }
}

fn sure(c: f64) -> &'static str {
    match c {
        c if c >= 0.75 => "<hi>",
        c if c >= 0.55 => "<mid>",
        _ => "<lo>",
    }
}

/// C functions that are easy to misuse, and why.
const RISKY: &[(&str, &str)] = &[
    ("gets", "has no limit on how much it reads"),
    ("strcpy", "copies without checking the size"),
    ("strcat", "appends without checking the size"),
    ("sprintf", "writes without checking the size"),
    ("vsprintf", "writes without checking the size"),
    ("scanf", "can read more than fits"),
    ("sscanf", "can read more than fits"),
    ("fscanf", "can read more than fits"),
    ("lstrcpy", "copies without checking the size"),
    ("lstrcat", "appends without checking the size"),
    ("system", "runs a shell command"),
    ("popen", "runs a shell command"),
    ("WinExec", "runs a command"),
    ("alloca", "takes stack space of any size"),
    ("strncpy", "can leave text without its end"),
    ("mktemp", "makes a name someone else can guess"),
    ("tmpnam", "makes a name someone else can guess"),
];

impl<'m, 'a> Desk<'m, 'a> {
    fn a(&self) -> &'a Analysis {
        self.mind.a
    }

    /// Replace what a request mentions with marks. The same steps as
    /// `mark` in `tools/slm/generate.py`.
    pub fn mark(&self, text: &str) -> (String, BTreeMap<String, Mark>) {
        mark(text, Some(self))
    }

    fn resolve(&self, name: &str) -> Option<Mark> {
        let a = self.a();
        let import = || {
            let at: Vec<u64> = a
                .image
                .imports
                .iter()
                .filter(|(_, n)| n.as_str() == name || api_name(n) == name)
                .map(|x| *x.0)
                .collect();
            (!at.is_empty()).then(|| Mark::Import(at, name.to_string()))
        };
        match a.find(name).filter(|f| f.name == name) {
            Some(f) if f.thunk.is_none() => Some(Mark::Function(f.addr)),
            // A stub is how the program reaches the import of that name.
            Some(f) => import().or(Some(Mark::Function(f.addr))),
            None => import(),
        }
    }

    /// A function as something to talk about.
    pub fn thing(&self, addr: u64) -> Thing {
        let name = self
            .a()
            .name_of(addr)
            .map_or_else(|| format!("0x{addr:x}"), str::to_string);
        let mut t = Thing {
            addr: Some(addr),
            name,
            ..Thing::default()
        };
        if let Some(b) = self.mind.beliefs(addr).into_iter().next() {
            t.why = b.evidence.first().map_or(String::new(), |e| e.text.clone());
            t.topic = Some(b.topic);
            t.claim = b.claim;
        } else if let Some(p) = self.mind.profiles.get(&addr) {
            // Nothing recognised, so say what is certain.
            let mut calls: Vec<&str> = p.apis.iter().map(|c| api_name(&c.name)).collect();
            calls.dedup();
            t.claim = match calls[..] {
                [] if p.loops > 0 => format!("has {} instructions and a loop", p.insns),
                [] => format!("has {} instructions", p.insns),
                [one] => format!("calls {one}"),
                [one, two, ..] => format!("calls {one} and {two}"),
            };
            t.why = format!("it {}", t.claim);
        } else {
            t.claim = "is in another library".into();
            t.why = "it is imported".into();
        }
        t
    }

    /// Show a list, up to five in marks and all of it in words.
    fn list(&self, addrs: &[u64], numbered: usize, seen: &mut Seen, tagged: Option<Topic>) {
        seen.count = addrs.len();
        seen.marks += bucket(addrs.len());
        for (i, &x) in addrs.iter().take(5).enumerate() {
            let t = self.thing(x);
            let _ = write!(seen.marks, "<r{}>", numbered + i);
            if let Some(t) = tagged.or(t.topic) {
                let _ = write!(seen.marks, "<t:{}>", topic_mark(t));
            }
            seen.things.push(t);
        }
    }

    /// Answer an existing kind of question and show its places as a list.
    fn query(&self, q: Query, first: usize, seen: &mut Seen) {
        let s = crate::Session::new(self.mind);
        let answer = s.answer(&q);
        seen.lines = answer.lines;
        let mut places = answer.places;
        let mut once = BTreeSet::new();
        places.retain(|p| once.insert(*p));
        self.list(&places, first, seen, None);
    }

    /// Carry out an action. `first` is the number the next thing found will get.
    pub fn act(&self, verb: &str, args: &[Mark], words: &[String], first: usize) -> Seen {
        let mut seen = Seen::default();
        let a = self.a();
        let addrs = |m: Option<&Mark>| -> Vec<u64> {
            match m {
                Some(Mark::Function(x) | Mark::Address(x)) => vec![*x],
                Some(Mark::Import(v, _)) => v.clone(),
                _ => vec![],
            }
        };
        let one = addrs(args.first());
        // An address inside a function means that function.
        let inside: Vec<u64> = one
            .iter()
            .map(|&x| a.function_at(x).map_or(x, |f| f.addr))
            .collect();
        let real = |v: &[u64]| {
            v.iter()
                .copied()
                .find(|x| a.functions.get(x).is_some_and(|f| f.thunk.is_none()))
        };
        let word = words.first().map_or("", String::as_str);
        match verb {
            "overview" => {
                seen.lines = crate::Session::new(self.mind)
                    .answer(&Query::Overview)
                    .lines;
                let mut topics = BTreeSet::new();
                let live: Vec<&(u64, Belief)> = self
                    .facts
                    .beliefs
                    .iter()
                    .filter(|(_, b)| b.topic != Topic::Structure && topics.insert(b.topic))
                    .take(5)
                    .collect();
                seen.count = live.len();
                seen.marks += bucket(live.len());
                for (i, (x, b)) in live.into_iter().enumerate() {
                    let _ = write!(
                        seen.marks,
                        "<r{}><t:{}>{}",
                        first + i,
                        topic_mark(b.topic),
                        if b.confidence >= 0.75 {
                            "<hi>"
                        } else {
                            "<mid>"
                        }
                    );
                    seen.things.push(self.of(*x, b));
                }
            }
            "find" => {
                let Some(t) = word.strip_prefix("t:").and_then(topic) else {
                    return self.nothing(seen);
                };
                seen.lines = crate::Session::new(self.mind)
                    .answer(&Query::About(t))
                    .lines;
                let mut once = BTreeSet::new();
                let hits: Vec<&(u64, Belief)> = self
                    .facts
                    .beliefs
                    .iter()
                    .filter(|(x, b)| b.topic == t && once.insert(*x))
                    .collect();
                seen.count = hits.len();
                seen.marks += bucket(hits.len());
                for (i, (x, b)) in hits.iter().take(5).enumerate() {
                    let _ = write!(
                        seen.marks,
                        "<r{}><t:{}>{}",
                        first + i,
                        topic_mark(t),
                        sure(b.confidence)
                    );
                    seen.things.push(self.of(*x, b));
                }
                if hits.is_empty() {
                    // Calls that didn't add up to a conclusion are still worth showing.
                    let callers: Vec<u64> = self
                        .mind
                        .profiles
                        .iter()
                        .filter(|(x, p)| {
                            a.functions[x].thunk.is_none()
                                && p.apis.iter().any(|c| c.topic == Some(t))
                        })
                        .map(|x| *x.0)
                        .collect();
                    if !callers.is_empty() {
                        seen.marks.clear();
                        seen.marks += bucket(callers.len());
                        seen.count = callers.len();
                        for (i, &x) in callers.iter().take(5).enumerate() {
                            let _ = write!(seen.marks, "<r{}><t:{}><lo>", first + i, topic_mark(t));
                            seen.things.push(self.thing(x));
                        }
                    } else if t != Topic::Loading
                        && self
                            .facts
                            .beliefs
                            .iter()
                            .any(|b| b.1.topic == Topic::Loading)
                    {
                        seen.marks += "<hidden>";
                    }
                }
            }
            "read" | "at" if verb == "at" && real(&one).is_none() && inside == one => {
                let x = one.first().copied().unwrap_or(0);
                seen.lines = crate::Session::new(self.mind).answer(&Query::At(x)).lines;
                let _ = write!(seen.marks, "<r{first}><isdata>");
                seen.things.push(Thing {
                    addr: Some(x),
                    name: format!("0x{x:x}"),
                    claim: "holds data".into(),
                    why: "no function reaches it".into(),
                    topic: None,
                });
                seen.count = 1;
            }
            "at" => {
                let x = one.first().copied().unwrap_or(0);
                seen.lines = crate::Session::new(self.mind).answer(&Query::At(x)).lines;
                let _ = write!(seen.marks, "<r{first}><isfn>");
                seen.things.push(self.thing(inside[0]));
                seen.count = 1;
            }
            "read" => {
                let Some(&x) = inside.first() else {
                    return self.nothing(seen);
                };
                let x = real(&inside).unwrap_or(x);
                seen.lines = crate::Session::new(self.mind)
                    .answer(&Query::Describe(vec![x]))
                    .lines;
                let t = self.thing(x);
                let _ = write!(seen.marks, "<r{first}>");
                match self.mind.beliefs(x).first() {
                    Some(b) => {
                        let _ = write!(
                            seen.marks,
                            "<t:{}>{}",
                            topic_mark(b.topic),
                            sure(b.confidence)
                        );
                    }
                    None => seen.marks += "<plain>",
                }
                let down = a.functions.get(&x).map_or(0, |f| {
                    let calls = f.refs.iter();
                    calls
                        .filter(|r| matches!(r.kind, RefKind::Call | RefKind::TailCall))
                        .map(|r| r.to)
                        .collect::<BTreeSet<_>>()
                        .len()
                });
                let up = self.mind.callers(x).len();
                let _ = write!(seen.marks, "<up>{}<down>{}", bucket(up), bucket(down));
                seen.things.push(t);
                seen.count = 1;
                seen.open = Some(x);
            }
            "code" | "open" => match real(&inside) {
                Some(x) => {
                    if verb == "code" {
                        let d = decompile::decompile(a, &a.functions[&x]);
                        seen.code = d
                            .lines
                            .iter()
                            .map(|l| format!("{}{}", "    ".repeat(l.indent as usize), l.text))
                            .collect();
                    }
                    seen.open = Some(x);
                    seen.things.push(self.thing(x));
                    seen.marks += "<ok>";
                }
                None => {
                    seen.lines.push("Its code is in another library.".into());
                    seen.marks += "<err>";
                }
            },
            "callers" => self.query(
                Query::Callers(if inside.is_empty() { one } else { inside }),
                first,
                &mut seen,
            ),
            "callees" => self.query(Query::Callees(inside), first, &mut seen),
            "similar" => match real(&inside) {
                Some(x) => self.query(Query::Similar(x), first, &mut seen),
                None => return self.nothing(seen),
            },
            "path" => {
                let to = addrs(args.get(1));
                self.query(Query::Path(inside, to), first, &mut seen);
            }
            "text" => match args.first() {
                Some(Mark::Text(s)) => self.query(Query::Text(s.clone()), first, &mut seen),
                _ => return self.nothing(seen),
            },
            "rank" => {
                let r = match word {
                    "k:complex" => Rank::Complex,
                    "k:called" => Rank::Called,
                    "k:uncalled" => Rank::Uncalled,
                    "k:recursive" => Rank::Recursive,
                    "k:dispatchers" => Rank::Dispatchers,
                    _ => Rank::Largest,
                };
                self.query(Query::Rank(r), first, &mut seen);
            }
            "count" => {
                let k = match word {
                    "q:imports" => "imports",
                    "q:strings" => "strings",
                    "q:instructions" => "instructions",
                    _ => "functions",
                };
                let s = crate::Session::new(self.mind).answer(&Query::Count(k));
                seen.value = s.lines.concat().trim_end_matches('.').to_string();
                seen.marks += "<ok>";
            }
            "start" => {
                let best = self.mind.worth_reading(8);
                let addrs: Vec<u64> = best.iter().map(|b| b.0).collect();
                self.list(&addrs, first, &mut seen, None);
                for (t, b) in seen.things.iter_mut().zip(&best) {
                    t.why = b.2.clone();
                }
                seen.lines = best
                    .iter()
                    .map(|(x, _, why)| format!("{} @ 0x{x:x}: {why}", self.thing(*x).name))
                    .collect();
            }
            "names" => {
                let all: Vec<u64> = a
                    .functions
                    .keys()
                    .copied()
                    .filter(|&x| self.mind.suggest_name(x).is_some())
                    .collect();
                let mut all: Vec<(u64, f64)> = all
                    .into_iter()
                    .filter_map(|x| Some((x, self.mind.suggest_name(x)?.1.confidence)))
                    .collect();
                all.sort_by(|x, y| y.1.total_cmp(&x.1).then(x.0.cmp(&y.0)));
                let addrs: Vec<u64> = all.iter().map(|x| x.0).collect();
                self.list(&addrs, first, &mut seen, None);
                seen.lines = all
                    .iter()
                    .take(25)
                    .filter_map(|(x, c)| {
                        let (n, b) = self.mind.suggest_name(*x)?;
                        Some(format!("0x{x:x}  {n}  {} ({:.0}%)", b.claim, c * 100.0))
                    })
                    .collect();
            }
            "name" => match real(&inside).and_then(|x| self.propose(x)) {
                Some(p) => {
                    seen.lines
                        .push(format!("0x{:x} → {}: {}", p.addr, p.name, p.why));
                    seen.proposal = Some(p);
                    seen.marks += "<ok>";
                }
                None => {
                    seen.lines
                        .push("Nothing it does is clear enough to name it after.".into());
                    seen.marks += "<err>";
                }
            },
            "identify" => {
                let hits = &self.facts.ident.hits;
                let mut order: Vec<_> = hits.iter().collect();
                order.sort_by_key(|h| match h.kind {
                    Kind::Packer | Kind::Installer => 0,
                    Kind::Runtime | Kind::Toolchain => 1,
                    _ => 2,
                });
                // Five certificates are one thing to say.
                let mut once = BTreeSet::new();
                order.retain(|h| once.insert((h.kind, &h.name)));
                if order.is_empty() {
                    seen.marks += "<none>";
                }
                let mut known = false;
                for (i, h) in order.iter().take(4).enumerate() {
                    let kind = match h.kind {
                        Kind::Packer | Kind::Installer => "<packer>",
                        Kind::Runtime | Kind::Toolchain => "<tool>",
                        Kind::Library => "<lib>",
                        Kind::Crypto => "<t:crypto>",
                        Kind::Embedded => "<embed>",
                    };
                    let _ = write!(seen.marks, "<r{}>{kind}", first + i);
                    if !known && matches!(kind, "<packer>" | "<tool>") {
                        if let Some(k) = subject(&h.name) {
                            seen.marks += "<kb1>";
                            seen.topics.push(k);
                            known = true;
                        }
                    }
                    let version = h
                        .version
                        .as_ref()
                        .map_or(String::new(), |v| format!(" {v}"));
                    seen.things.push(Thing {
                        addr: None,
                        name: format!("{}{version}", h.name),
                        claim: format!("is a {}", h.kind.label()),
                        why: h.evidence.first().cloned().unwrap_or_default(),
                        topic: None,
                    });
                }
                seen.count = order.len();
                seen.lines = order
                    .iter()
                    .map(|h| {
                        let v = h
                            .version
                            .as_ref()
                            .map_or(String::new(), |v| format!(" {v}"));
                        let why = h
                            .evidence
                            .first()
                            .map_or(String::new(), |e| format!("  ({e})"));
                        format!("{}: {}{v}{why}", h.kind.label(), h.name)
                    })
                    .collect();
            }
            "findings" => {
                seen.count = self.facts.findings.len();
                seen.marks += bucket(seen.count);
                for (i, f) in self.facts.findings.iter().take(5).enumerate() {
                    let _ = write!(seen.marks, "<r{}>", first + i);
                    let mut title = f.title.clone();
                    if let Some(c) = title.get_mut(0..1) {
                        c.make_ascii_lowercase();
                    }
                    seen.things.push(Thing {
                        name: f.title.clone(),
                        claim: title,
                        why: f.evidence.first().cloned().unwrap_or_default(),
                        ..Thing::default()
                    });
                }
                for f in &self.facts.findings {
                    seen.lines
                        .push(format!("{}: {}", f.severity.label(), f.title));
                    seen.lines
                        .extend(f.evidence.iter().take(3).map(|e| format!("  {e}")));
                }
            }
            "urls" => self.telling_text(first, &mut seen),
            "risky" => self.risky(first, &mut seen),
            "imports" => {
                let mut by: BTreeMap<&str, (bool, usize)> = BTreeMap::new();
                for p in self.mind.profiles.values() {
                    for c in &p.apis {
                        let e = by.entry(api_name(&c.name)).or_default();
                        e.0 |= c.topic.is_some();
                        e.1 += 1;
                    }
                }
                let all: BTreeSet<&str> = a.image.imports.values().map(|n| api_name(n)).collect();
                let mut v: Vec<(&str, bool, usize)> = all
                    .iter()
                    .map(|n| by.get(n).map_or((*n, false, 0), |b| (*n, b.0, b.1)))
                    .collect();
                v.sort_by(|x, y| y.1.cmp(&x.1).then(y.2.cmp(&x.2)).then(x.0.cmp(y.0)));
                seen.count = v.len();
                seen.marks += bucket(v.len());
                seen.lines = v
                    .iter()
                    .take(80)
                    .map(|(n, _, uses)| {
                        format!("{n}  used {uses} time{}", if *uses == 1 { "" } else { "s" })
                    })
                    .collect();
            }
            "sections" => {
                seen.count = self.facts.entropy.len();
                seen.marks += bucket(seen.count);
                let mut odd = false;
                for (r, (name, h, stored)) in a.image.regions.iter().zip(&self.facts.entropy) {
                    let packed = *h > 7.2 && *stored > 1024;
                    odd |= packed;
                    seen.lines.push(format!(
                        "0x{:x}  {:<20} {:>9} bytes  {}  {}",
                        r.va,
                        name,
                        r.size,
                        r.perms,
                        if packed {
                            "looks compressed or encrypted"
                        } else if r.perms.w && r.perms.x {
                            "writable and executable"
                        } else {
                            ""
                        }
                    ));
                }
                if odd {
                    seen.marks += "<odd>";
                }
            }
            "emulate" => self.emulate(real(&inside), args, &mut seen),
            "know" => match args.first() {
                Some(Mark::Topic(k)) => {
                    seen.topics.push(*k);
                    seen.marks += "<kb1>";
                }
                _ => return self.nothing(seen),
            },
            "view" => {
                seen.view = word.strip_prefix("v:").map(str::to_string);
                seen.marks += "<ok>";
            }
            _ => return self.nothing(seen),
        }
        seen
    }

    fn nothing(&self, mut seen: Seen) -> Seen {
        seen.marks = "<none>".into();
        seen
    }

    fn of(&self, x: u64, b: &Belief) -> Thing {
        Thing {
            claim: b.claim.clone(),
            why: b.evidence.first().map_or(String::new(), |e| e.text.clone()),
            topic: Some(b.topic),
            ..self.thing(x)
        }
    }

    /// A better name for a function, if what it does is clear.
    fn propose(&self, x: u64) -> Option<Proposal> {
        if let Some((name, b)) = self.mind.suggest_name(x) {
            return Some(Proposal {
                addr: x,
                name,
                why: b.claim,
            });
        }
        let now = &self.a().functions.get(&x)?.name;
        let b = self.mind.beliefs(x).into_iter().find(|b| {
            b.confidence >= 0.6 && !matches!(b.id, "recursive" | "wrapper" | "constant")
        })?;
        let name = b.id.replace('-', "_");
        (!now.contains(&name)).then_some(Proposal {
            addr: x,
            name,
            why: b.claim,
        })
    }

    /// Functions that use text which says something about the outside world.
    fn telling_text(&self, first: usize, seen: &mut Seen) {
        let telling = |s: &str| {
            let l = s.to_lowercase();
            let ip = l.split('.').count() == 4 && l.split('.').all(|p| p.parse::<u8>().is_ok());
            ip || [
                "://",
                "www.",
                ".com",
                ".net",
                ".org",
                ".onion",
                "/etc/",
                "/tmp/",
                "/bin/",
                "/dev/",
                "/usr/",
                "\\\\",
                "c:\\",
                "%appdata%",
                "hkey_",
                "software\\",
                "password",
                "passwd",
                "token",
                "secret",
                "api_key",
                "user-agent",
                "powersh", // cut short, or repX would find it in itself
                "usage:",
                ".dll",
                ".exe",
                ".conf",
                ".ini",
                "bitcoin",
                "-----begin",
            ]
            .iter()
            .any(|k| l.contains(k))
                || l.contains('@') && l.contains('.') && !l.contains(' ') && !l.starts_with('@')
        };
        let mut rows: Vec<(u64, u64, String)> = Vec::new();
        for (x, p) in self.mind.profiles.iter() {
            for (at, s) in p.strings.iter().filter(|s| telling(&s.1)) {
                rows.push((*x, *at, s.chars().take(90).collect()));
            }
        }
        seen.count = rows.iter().map(|r| &r.2).collect::<BTreeSet<_>>().len();
        seen.marks += bucket(seen.count);
        let mut once = BTreeSet::new();
        for (x, _, s) in rows.iter().filter(|r| once.insert(r.0)).take(5) {
            let mut t = self.thing(*x);
            let _ = write!(seen.marks, "<r{}>", first + seen.things.len());
            if let Some(t) = t.topic {
                let _ = write!(seen.marks, "<t:{}>", topic_mark(t));
            }
            t.why = format!("it uses {s:?}");
            seen.things.push(t);
        }
        seen.lines = rows
            .iter()
            .take(60)
            .map(|(x, at, s)| format!("0x{at:x}  {}  {s:?}", self.thing(*x).name))
            .collect();
    }

    fn risky(&self, first: usize, seen: &mut Seen) {
        let mut rows: Vec<(usize, u64, u64, String)> = Vec::new();
        for (x, p) in self.mind.profiles.iter() {
            if self.a().functions[x].thunk.is_some() {
                continue;
            }
            for c in &p.apis {
                let n = api_name(&c.name);
                let n = n.strip_suffix(['A', 'W']).unwrap_or(n);
                if let Some(rank) = RISKY.iter().position(|r| r.0 == n) {
                    rows.push((
                        rank,
                        *x,
                        c.addr,
                        format!("it calls {n}, which {}", RISKY[rank].1),
                    ));
                }
            }
        }
        rows.sort();
        let mut once = BTreeSet::new();
        let funcs: Vec<_> = rows.iter().filter(|r| once.insert(r.1)).collect();
        seen.count = funcs.len();
        seen.marks += bucket(funcs.len());
        for r in funcs.iter().take(5) {
            let mut t = self.thing(r.1);
            let _ = write!(seen.marks, "<r{}>", first + seen.things.len());
            if let Some(t) = t.topic {
                let _ = write!(seen.marks, "<t:{}>", topic_mark(t));
            }
            t.why.clone_from(&r.3);
            seen.things.push(t);
        }
        seen.lines = rows
            .iter()
            .take(60)
            .map(|(_, x, at, why)| format!("0x{at:x}  {}: {why}", self.thing(*x).name))
            .collect();
    }

    fn emulate(&self, at: Option<u64>, args: &[Mark], seen: &mut Seen) {
        let Some(x) = at else {
            seen.value = "its code is in another library".into();
            seen.marks += "<err>";
            return;
        };
        let given: Vec<u64> = args[1..]
            .iter()
            .filter_map(|m| match m {
                Mark::Number(n) | Mark::Address(n) => Some(*n),
                _ => None,
            })
            .collect();
        let mut s = repx_debug::Session::emulate(self.a(), x, &given);
        // Enough for any sensible function, and short enough to wait for.
        let _ = s.go();
        for _ in 0..12 {
            if s.status != repx_debug::Status::Running {
                break;
            }
            let _ = s.poll();
        }
        let done = s.status == repx_debug::Status::Ended;
        let running = s.status == repx_debug::Status::Running;
        let state = s.state(self.a());
        let steps = state.get("count").and_then(Json::as_u64).unwrap_or(0);
        let shown: Vec<String> = given.iter().map(|g| format!("0x{g:x}")).collect();
        seen.value = if done {
            s.reason.trim_start_matches("returned ").to_string()
        } else if running {
            "it was still running after a long time".into()
        } else {
            s.reason.clone()
        };
        seen.lines.push(format!(
            "{}({}) {}, after {steps} instructions",
            self.thing(x).name,
            shown.join(", "),
            if done {
                s.reason.clone()
            } else {
                format!("stopped: {}", seen.value)
            }
        ));
        let out = state.get("output").and_then(Json::as_str).unwrap_or("");
        if !out.is_empty() {
            seen.lines.push(format!("It printed {out:?}."));
        }
        seen.things.push(self.thing(x));
        seen.marks += if done { "<ok>" } else { "<err>" };
    }
}

/// The reference entry a compiler, runtime or packer belongs to.
fn subject(name: &str) -> Option<usize> {
    let l = name.to_lowercase();
    knowledge::named(&l).or_else(|| {
        l.split(|c: char| !(c.is_alphanumeric() || "+#.".contains(c)))
            .filter(|w| w.len() > 1)
            .find_map(knowledge::named)
    })
}

/// [`Desk::mark`], also without a file.
///
/// Only the marks made here may reach the model as marks. Angle brackets that
/// a person typed, or that came in a name, are taken out, so that text can't
/// pretend to be an action or a result.
pub fn mark(text: &str, desk: Option<&Desk>) -> (String, BTreeMap<String, Mark>) {
    let bare = |t: &str| t.replace(['<', '>'], " ");
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut out: Vec<String> = Vec::new();
    let mut marks: BTreeMap<String, Mark> = BTreeMap::new();
    let mut count: HashMap<&str, usize> = HashMap::new();
    let mut tag = |kind: &'static str, value: Mark| -> String {
        if let Some((m, _)) = marks.iter().find(|m| *m.1 == value) {
            return format!("<{m}>");
        }
        let n = count.entry(kind).or_default();
        if *n >= 4 {
            return String::new();
        }
        *n += 1;
        marks.insert(format!("{kind}{n}"), value);
        format!("<{kind}{n}>")
    };
    // Lower-case words read as words as well as names, so both are kept.
    let plain = |n: &str| (2..=12).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_lowercase());
    let mut i = 0;
    'words: while i < words.len() {
        let w = words[i];
        if w.starts_with('"') {
            let ends = |j: usize| {
                let t = words[j].trim_end_matches(['?', '!', '.', ',']);
                t.ends_with('"') && (j > i || t.len() > 1)
            };
            if let Some(j) = (i..words.len()).find(|&j| ends(j)) {
                let body = words[i..=j].join(" ");
                let end = body.rfind('"').unwrap_or(1);
                let m = tag("st", Mark::Text(body[1..end].to_string()));
                out.push(m + &bare(&body[end + 1..]));
                i = j + 1;
                continue;
            }
        }
        let core = w.trim_start_matches(['"', '\'', '(']);
        let pre = &w[..w.len() - core.len()];
        let trimmed = core.trim_end_matches(['"', '\'', ')', '?', '!', '.', ',', ':', ';']);
        let (core, post) = (trimmed, &core[trimmed.len()..]);
        if let (Some(d), false) = (desk, core.is_empty()) {
            // A name may open a sentence.
            let mut lower = core.to_string();
            if let Some(c) = lower.get_mut(0..1) {
                c.make_ascii_lowercase();
            }
            let hit = d
                .resolve(core)
                .map(|m| (core, m))
                .or_else(|| Some((lower.as_str(), d.resolve(&lower)?)));
            if let Some((name, m)) = hit {
                let kind = if matches!(m, Mark::Import(..)) {
                    "im"
                } else {
                    "fn"
                };
                let t = tag(kind, m);
                let keep = if plain(name) || t.is_empty() {
                    bare(core)
                } else {
                    String::new()
                };
                out.push(format!("{pre}{keep}{t}{post}"));
                i += 1;
                continue;
            }
        }
        let number = match core.strip_prefix("0x") {
            Some(h) => u64::from_str_radix(h, 16).ok(),
            None if core.bytes().all(|b| b.is_ascii_digit()) => core.parse().ok(),
            None => None,
        };
        if let Some(n) = number {
            let mapped =
                core.starts_with("0x") && desk.is_some_and(|d| d.a().image.region(n).is_some());
            let t = if mapped {
                tag("ad", Mark::Address(n))
            } else {
                tag("nu", Mark::Number(n))
            };
            out.push(format!(
                "{pre}{}{post}",
                if t.is_empty() { core } else { &t }
            ));
            i += 1;
            continue;
        }
        for n in (1..=knowledge::longest().min(words.len() - i)).rev() {
            let clean = |w: &str| {
                w.trim_matches(['"', '\'', '(', ')', '?', '!', '.', ',', ':', ';'])
                    .to_lowercase()
            };
            let phrase = words[i..i + n].iter().map(|w| clean(w)).collect::<Vec<_>>();
            if let Some(k) = knowledge::named(&phrase.join(" ")) {
                let last = words[i + n - 1];
                let body = last.trim_end_matches(['"', '\'', ')', '?', '!', '.', ',', ':', ';']);
                let mut s = words[i..i + n - 1].join(" ");
                if n > 1 {
                    s.push(' ');
                }
                out.push(s + body + &tag("kb", Mark::Topic(k)) + &last[body.len()..]);
                i += n;
                continue 'words;
            }
        }
        out.push(bare(w));
        i += 1;
    }
    (out.join(" "), marks)
}

/// Shared by everything that reads one file.
pub type SharedFacts = Arc<Facts>;
