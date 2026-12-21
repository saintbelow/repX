//! Conversations and agents.
//!
//! Both are the same loop: repX's model looks at what has been said and seen,
//! chooses an action, [`Desk`] carries it out, and the result goes back to the
//! model until it has something to say. A conversation answers one request at a
//! time. An agent keeps going on its own, can start others, and ends with a
//! report. Anything that would change the file's notes waits for approval.

use crate::claude::{self, Claude};
use crate::desk::{mark, Desk, Mark, Proposal, Seen, Thing};
use crate::knowledge;
use crate::library::{self, Page};
use crate::talker::{shape, use_tool, Look, Progress, Talker};
use repx_core::Json;
use repx_slm::{Mind, Move, Slm};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

/// Steps an agent may take before it must report.
const BUDGET: usize = 18;
/// Actions a conversation may take for one request.
const PER_REQUEST: usize = 5;
/// The most things that can be numbered in one line of thought.
const THINGS: usize = 24;
const AGENTS: usize = 24;
/// The most subjects numbered in one line of thought.
const SUBJECTS: usize = 8;
/// The most of one message, or goal, that the model takes in, in tokens.
const MESSAGE: usize = 120;
/// Below this the model is making words up. Over the exam its real answers
/// all score above 0.6, and garbled ones below 0.3.
const SURE: f32 = 0.45;
/// Tokens to keep free for a request and its answer.
const ROOM_TO_ANSWER: usize = 130;
/// The website leaves the library out.
const NO_LIBRARY: &str = "That needs repX's library, which this page leaves out so that it loads quickly. The installed program has it.";
const LOST: &str = "I didn't follow that. Try asking it another way.";

/// How long to work on an answer at a time: long enough to be worth the trip,
/// short enough that nobody notices.
const SLICE: Duration = Duration::from_millis(120);

fn obj(fields: Vec<(&str, Json)>) -> Json {
    let named = fields.into_iter().map(|(k, v)| (k.to_string(), v));
    Json::Object(named.collect())
}

fn strings(v: &[String]) -> Json {
    Json::Array(v.iter().map(|s| Json::str(s.clone())).collect())
}

/// Part of a sentence: words, or a link to a place or an agent.
#[derive(Clone, Debug, PartialEq)]
pub enum Part {
    Text(String),
    Place(u64, String),
    Agent(usize, String),
}

impl Part {
    pub fn text(&self) -> &str {
        match self {
            Part::Text(t) | Part::Place(_, t) | Part::Agent(_, t) => t,
        }
    }

    fn to_json(&self) -> Json {
        match self {
            Part::Text(t) => obj(vec![("t", Json::str(t.clone()))]),
            Part::Place(a, t) => obj(vec![
                ("t", Json::str(t.clone())),
                ("a", Json::str(format!("0x{a:x}"))),
            ]),
            Part::Agent(id, t) => obj(vec![
                ("t", Json::str(t.clone())),
                ("agent", Json::U64(*id as u64)),
            ]),
        }
    }
}

pub fn plain(parts: &[Part]) -> String {
    parts.iter().map(Part::text).collect()
}

/// One thing done on the way to an answer, for showing.
#[derive(Clone, Debug)]
pub struct Step {
    pub verb: String,
    pub what: String,
    pub result: String,
    pub lines: Vec<String>,
    /// The larger model's tool that does the same, and its arguments.
    tool: Option<(String, Json)>,
}

impl Step {
    /// Something the person should know about how this was answered.
    fn note(what: String) -> Step {
        Step {
            verb: "note".into(),
            what,
            result: String::new(),
            lines: vec![],
            tool: None,
        }
    }

    fn to_json(&self) -> Json {
        obj(vec![
            ("verb", Json::str(self.verb.clone())),
            ("what", Json::str(self.what.clone())),
            ("result", Json::str(self.result.clone())),
            ("lines", strings(&self.lines)),
        ])
    }
}

/// One line of thought, with what its marks stand for.
struct Thread {
    mind: Mind,
    marks: BTreeMap<String, Mark>,
    things: Vec<Thing>,
    /// Ids of the agents it knows, in the order it met them.
    agents: Vec<usize>,
    focus: Option<Mark>,
    tried: BTreeSet<String>,
    /// How many names it has suggested.
    named: usize,
    count: usize,
    value: String,
    /// What to say for a subject in place of its summary: the part that
    /// answers the question.
    told: BTreeMap<String, String>,
    /// Sentences already said, so that "tell me more" says something new.
    said: BTreeSet<String>,
    /// What the last question looked up was about.
    subject: String,
    /// Whether this is an agent's, not a conversation.
    agent: bool,
    /// Whether the next search may number subjects from one again.
    fresh: bool,
    /// How many subjects it has read about.
    learned: usize,
}

impl Thread {
    fn new(slm: Arc<Slm>, opening: &str) -> Thread {
        let mut mind = Mind::new(slm);
        mind.hear(opening);
        Thread {
            mind,
            marks: BTreeMap::new(),
            things: vec![],
            agents: vec![],
            focus: None,
            tried: BTreeSet::new(),
            named: 0,
            count: 0,
            value: String::new(),
            told: BTreeMap::new(),
            said: BTreeSet::new(),
            subject: String::new(),
            agent: opening.contains("<agent>"),
            fresh: false,
            learned: 0,
        }
    }

    fn mark_of(&self, name: &str) -> Option<Mark> {
        if name == "it" {
            return self.focus.clone();
        }
        if let Some(n) = name.strip_prefix('r').and_then(|n| n.parse::<usize>().ok()) {
            return self.things.get(n.checked_sub(1)?)?.addr.map(Mark::Function);
        }
        if let Some(n) = name
            .strip_prefix("ag")
            .and_then(|n| n.parse::<usize>().ok())
        {
            return self.agents.get(n.checked_sub(1)?).map(|a| Mark::Agent(*a));
        }
        self.marks.get(name).cloned()
    }

    fn args(&self, names: &[String]) -> Vec<Mark> {
        names.iter().filter_map(|n| self.mark_of(n)).collect()
    }

    /// Let the model know what came of an action.
    fn saw(&mut self, seen: &Seen) {
        self.mind.hear(&format!("<obs>{}", seen.marks));
        if let Some(x) = seen
            .open
            .or_else(|| seen.things.first().and_then(|t| t.addr))
        {
            self.focus = Some(Mark::Function(x));
        }
        self.things.extend(seen.things.iter().cloned());
        self.count = seen.count;
        self.value.clone_from(&seen.value);
    }

    /// Number subjects that were found, after those already numbered.
    fn number(&mut self, topics: &[usize]) -> String {
        let mut out = String::new();
        for k in topics {
            let has = |m: &Mark| matches!(m, Mark::Topic(x) if x == k);
            let old = self.marks.iter().find(|m| has(m.1)).map(|m| m.0.clone());
            let name = old.or_else(|| {
                let free = (1..=SUBJECTS).map(|n| format!("kb{n}"));
                free.into_iter().find(|n| !self.marks.contains_key(n))
            });
            let Some(name) = name else { break };
            out += &format!("<{name}>");
            self.marks.insert(name, Mark::Topic(*k));
        }
        if out.is_empty() {
            out = "<none>".into();
        }
        out
    }

    /// What was seen, said without the model.
    fn plainly(&self) -> Option<Vec<Part>> {
        let t = self.things.last()?;
        let name = t.addr.map_or(Part::Text(t.name.clone()), |a| {
            Part::Place(a, t.name.clone())
        });
        Some(vec![name, Part::Text(format!(" {}.", t.claim))])
    }

    /// Put facts where the model left marks.
    fn fill(&self, said: &str, crew: &[Agent]) -> Vec<Part> {
        let mut out: Vec<Part> = Vec::new();
        let mut add = |p: Part| match (out.last_mut(), &p) {
            (Some(Part::Text(a)), Part::Text(b)) => a.push_str(b),
            _ => out.push(p),
        };
        let mut rest = said;
        while let Some(i) = rest.find('<') {
            let Some(end) = rest[i..].find('>').map(|e| i + e) else {
                break;
            };
            add(Part::Text(rest[..i].to_string()));
            let m = &rest[i + 1..end];
            rest = &rest[end + 1..];
            let letters = m.trim_end_matches(|c: char| c.is_ascii_digit());
            let n: usize = m[letters.len()..].parse().unwrap_or(0);
            let thing = || self.things.get(n.checked_sub(1)?);
            let agent = || {
                let id = *self.agents.get(n.checked_sub(1)?)?;
                crew.iter().find(|a| a.id == id)
            };
            match letters {
                "r" => match thing() {
                    Some(Thing {
                        addr: Some(a),
                        name,
                        ..
                    }) => add(Part::Place(*a, name.clone())),
                    Some(t) => add(Part::Text(t.name.clone())),
                    None => {}
                },
                "c" => add(Part::Text(
                    thing().map_or(String::new(), |t| t.claim.clone()),
                )),
                "w" => add(Part::Text(thing().map_or(String::new(), |t| t.why.clone()))),
                "n" => add(Part::Text(self.count.to_string())),
                "val" => add(Part::Text(self.value.clone())),
                "s" => {
                    if let Some(t) = self.told.get(&format!("kb{n}")) {
                        add(Part::Text(t.clone()));
                    } else if let Some(Mark::Topic(k)) = self.marks.get(&format!("kb{n}")) {
                        if let Some(e) = knowledge::entry(*k).filter(|e| e.page.is_some()) {
                            add(Part::Text(e.summary.clone()));
                        } else if let Some(e) = knowledge::entry(*k) {
                            add(Part::Text(format!("{}: {}", e.name, e.summary)));
                        }
                    }
                }
                "ag" => {
                    if let Some(a) = agent() {
                        add(Part::Agent(a.id, a.name()));
                    }
                }
                "g" => {
                    if let Some(a) = agent() {
                        a.headline().into_iter().for_each(&mut add);
                    }
                }
                _ => {}
            }
        }
        add(Part::Text(rest.to_string()));
        for p in &mut out {
            if let Part::Text(t) = p {
                *t = t
                    .replace("All 1 subjects are", "That subject is")
                    .replace("1 subjects", "1 subject")
                    .replace(" 1 functions", " 1 function");
            }
        }
        out
    }
}

/// What an action is called when shown to a person.
fn describe(verb: &str, args: &[Mark], words: &[String], d: Option<&Desk>) -> String {
    let name = |m: Option<&Mark>| match m {
        Some(Mark::Function(x) | Mark::Address(x)) => {
            d.map_or_else(|| format!("0x{x:x}"), |d| d.thing(*x).name)
        }
        Some(Mark::Import(_, n)) => n.clone(),
        Some(Mark::Text(t)) => format!("{t:?}"),
        Some(Mark::Number(n)) => n.to_string(),
        Some(Mark::Topic(k)) => knowledge::entry(*k).map_or("", |e| e.name).to_string(),
        _ => "it".into(),
    };
    let x = name(args.first());
    let w = words
        .first()
        .and_then(|w| w.split_once(':'))
        .map_or("", |w| w.1);
    match verb {
        "overview" => "Looked the program over".into(),
        "start" => "Ranked what is worth reading".into(),
        "identify" => "Identified what built it".into(),
        "findings" => "Checked for warning signs".into(),
        "names" => "Looked for functions to name".into(),
        "urls" => "Searched its text".into(),
        "risky" => "Looked for risky calls".into(),
        "imports" => "Listed its imports".into(),
        "sections" => "Checked its layout".into(),
        "count" => format!("Counted {w}"),
        "find" => format!(
            "Looked for {}",
            match w {
                "debug" => "debugger checks",
                "injection" => "process injection",
                w => w,
            }
        ),
        "read" => format!("Read {x}"),
        "code" => format!("Decompiled {x}"),
        "callers" => format!("Found what uses {x}"),
        "callees" => format!("Found what {x} calls"),
        "path" => format!("Traced {x} to {}", name(args.get(1))),
        "text" => format!("Searched for {x}"),
        "similar" => format!("Compared others with {x}"),
        "rank" => format!("Ranked functions: {w}"),
        "at" => format!("Looked at {x}"),
        "emulate" => format!("Emulated {x}"),
        "know" => format!("Looked up {x}"),
        "look" => "Searched the reference".into(),
        "library" => "Looked it up".into(),
        "dig" => format!("Read more about {x}"),
        "name" => format!("Suggested a name for {x}"),
        "open" => format!("Opened {x}"),
        "view" => "Changed the view".into(),
        "spawn" => "Started an agent".into(),
        "agents" => "Checked on the agents".into(),
        "stop" => "Stopped agents".into(),
        "wait" => "Heard back from an agent".into(),
        v => v.into(),
    }
}

fn result(verb: &str, seen: &Seen) -> String {
    match verb {
        "emulate" | "count" => seen.value.clone(),
        "read" | "at" => seen
            .things
            .first()
            .map_or(String::new(), |t| t.claim.clone()),
        "name" => seen
            .proposal
            .as_ref()
            .map_or("not sure enough".into(), |p| p.name.clone()),
        "library" | "dig" => seen.value.clone(),
        "know" | "look" | "open" | "view" | "code" => String::new(),
        _ if seen.count == 0 => "nothing".into(),
        _ => format!("{} found", seen.count),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Phase {
    Working,
    /// The lead, until an agent it started has reported.
    Waiting,
    Paused,
    Done,
    Stopped,
}

impl Phase {
    pub fn label(self) -> &'static str {
        match self {
            Phase::Working => "working",
            Phase::Waiting => "waiting",
            Phase::Paused => "paused",
            Phase::Done => "done",
            Phase::Stopped => "stopped",
        }
    }
}

/// Every kind of agent: its mark, what it is called, and its usual task.
pub const ROLES: [(&str, &str, &str); 13] = [
    ("lead", "Lead", "analyse the whole program"),
    ("network", "Network analyst", "look into the networking"),
    ("crypto", "Crypto hunter", "hunt for encryption and hashing"),
    ("files", "File watcher", "look into what it does with files"),
    ("naming", "Namer", "name the unnamed functions"),
    ("strings", "Text reader", "go through the strings"),
    (
        "packing",
        "Build inspector",
        "check whether it's packed and what built it",
    ),
    ("threats", "Threat analyst", "look for signs of malware"),
    ("bugs", "Bug hunter", "look for unsafe calls"),
    ("explain", "Explainer", "explain a function in detail"),
    (
        "trace",
        "Tracer",
        "trace the path from one function to another",
    ),
    ("emulate", "Emulator", "emulate a function"),
    (
        "research",
        "Researcher",
        "read up on what this program is built with",
    ),
];

pub struct Agent {
    pub id: usize,
    pub parent: Option<usize>,
    role: usize,
    pub goal: String,
    pub phase: Phase,
    pub steps: Vec<Step>,
    pub report: Vec<Part>,
    /// What backs the report.
    pub evidence: Vec<String>,
    things: Vec<Thing>,
    thread: Thread,
    /// Agents it started and hasn't heard from.
    owed: Vec<usize>,
    /// What it was doing when it was paused, to go back to.
    before: Phase,
    /// Its conversation with Claude, if that is who does the work.
    online: Option<Claude>,
    /// Who did the work, and what it cost in dollars.
    by: &'static str,
    cost: f64,
}

impl Agent {
    pub fn role(&self) -> &'static str {
        ROLES[self.role].0
    }

    pub fn name(&self) -> String {
        format!("{} {}", ROLES[self.role].1, self.id)
    }

    fn active(&self) -> bool {
        matches!(self.phase, Phase::Working | Phase::Waiting | Phase::Paused)
    }

    /// The first sentence of its report.
    fn headline(&self) -> Vec<Part> {
        let mut out = Vec::new();
        for p in &self.report {
            if let Part::Text(t) = p {
                if let Some(i) = t
                    .find(". ")
                    .or_else(|| t.ends_with('.').then(|| t.len() - 1))
                {
                    out.push(Part::Text(t[..=i].to_string()));
                    return out;
                }
            }
            out.push(p.clone());
        }
        out
    }

    fn to_json(&self) -> Json {
        obj(vec![
            ("id", Json::U64(self.id as u64)),
            (
                "parent",
                self.parent.map_or(Json::Null, |p| Json::U64(p as u64)),
            ),
            ("role", Json::str(self.role())),
            ("name", Json::str(self.name())),
            ("goal", Json::str(self.goal.clone())),
            ("phase", Json::str(self.phase.label())),
            (
                "steps",
                Json::Array(self.steps.iter().map(Step::to_json).collect()),
            ),
            (
                "report",
                Json::Array(self.report.iter().map(Part::to_json).collect()),
            ),
            ("evidence", strings(&self.evidence)),
            ("by", Json::str(self.by)),
            ("cost", Json::F64(self.cost)),
        ])
    }
}

/// A proposal, who made it, and what became of it.
struct Waiting {
    id: usize,
    agent: Option<usize>,
    p: Proposal,
    old: String,
    /// Claude thought of it, so the local model isn't taught it.
    claudes: bool,
}

/// An answer to one request.
#[derive(Default)]
pub struct Reply {
    pub parts: Vec<Part>,
    pub steps: Vec<Step>,
    pub code: Vec<String>,
    pub topics: Vec<usize>,
    pub open: Option<u64>,
    pub view: Option<String>,
    /// How sure the model was of its own words, from 0 to 1.
    pub sure: f32,
}

impl Reply {
    /// Add something that was done on the way.
    fn took(&mut self, verb: String, what: String, seen: &Seen) {
        if !seen.code.is_empty() {
            self.code.clone_from(&seen.code);
        }
        self.topics.extend(&seen.topics);
        if matches!(verb.as_str(), "open" | "code") {
            self.open = seen.open;
        }
        self.view = seen.view.clone().or(self.view.take());
        self.steps.push(Step {
            result: result(&verb, seen),
            what: seen.what.clone().unwrap_or(what),
            verb,
            lines: seen.lines.clone(),
            tool: None,
        });
    }

    pub fn to_json(&self) -> Json {
        let entries = self.topics.iter().filter_map(|k| knowledge::entry(*k));
        let entries = entries.map(|e| {
            let part =
                |p: &(&str, String)| Json::Array(vec![Json::str(p.0), Json::str(p.1.clone())]);
            obj(vec![
                ("name", Json::str(e.name)),
                ("language", Json::Bool(e.language)),
                ("summary", Json::str(e.summary.clone())),
                ("parts", Json::Array(e.parts.iter().map(part).collect())),
                (
                    "url",
                    e.page
                        .as_ref()
                        .map_or(Json::Null, |p| Json::str(p.url.clone())),
                ),
                (
                    "site",
                    e.page.as_ref().map_or(Json::Null, |p| Json::str(p.site())),
                ),
            ])
        });
        obj(vec![
            (
                "parts",
                Json::Array(self.parts.iter().map(Part::to_json).collect()),
            ),
            (
                "steps",
                Json::Array(self.steps.iter().map(Step::to_json).collect()),
            ),
            ("code", strings(&self.code)),
            ("entries", Json::Array(entries.collect())),
            (
                "open",
                self.open
                    .map_or(Json::Null, |a| Json::str(format!("0x{a:x}"))),
            ),
            ("view", self.view.clone().map_or(Json::Null, Json::Str)),
        ])
    }
}

/// The conversation about one file, and every agent working on it.
#[derive(Default)]
pub struct Crew {
    talk: Option<Thread>,
    pub agents: Vec<Agent>,
    proposals: Vec<Waiting>,
    next: usize,
    next_proposal: usize,
    turn: usize,
    /// The conversation with the larger model, where there is one.
    talker: Talker,
    /// The conversation with Claude, for those who switched it on.
    claude: Claude,
    /// The question Claude is answering, in case it can't be reached.
    asked: (String, Option<u64>, String),
    /// Why the model on this computer answers instead, for the present answer.
    instead: Option<String>,
    /// Whether the program as a whole was the last thing spoken of.
    about_all: bool,
    /// What the open file is called.
    title: String,
}

/// How a line of thought begins: who is thinking, and what kind of file it is.
fn opening(mode: &str, d: Option<&Desk>) -> String {
    let named = d.map_or(true, |d| {
        let all = d.mind.a.functions.values();
        let named = all.clone().filter(|f| f.named).count();
        named * 2 > all.count()
    });
    let file = if mode == "<chat>" {
        if d.is_some() {
            "<file>"
        } else {
            "<nofile>"
        }
    } else {
        ""
    };
    format!(
        "<bos>{mode}{file}{}",
        if named { "<named>" } else { "<stripped>" }
    )
}

impl Crew {
    /// Answer a request, doing whatever it takes first.
    pub fn talk(&mut self, slm: &Arc<Slm>, d: Option<&Desk>, text: &str) -> Reply {
        let text: String = text.chars().take(400).collect();
        if let Some(sum) = library::calculate(&text) {
            let step = Step {
                verb: "sum".into(),
                what: "Worked it out".into(),
                result: String::new(),
                lines: vec![],
                tool: None,
            };
            return Reply {
                parts: vec![Part::Text(sum)],
                steps: vec![step],
                sure: 1.0,
                ..Reply::default()
            };
        }
        // Start afresh when there is no room left to number things or to think.
        let stale = |t: &Thread| {
            t.things.len() + 12 > THINGS || t.mind.room() < ROOM_TO_ANSWER || t.agents.len() > 4
        };
        let mut t = match self.talk.take() {
            Some(t) if !stale(&t) => t,
            old => {
                let mut t = Thread::new(slm.clone(), &opening("<chat>", d));
                if let Some(old) = old {
                    (t.focus, t.subject, t.said) = (old.focus, old.subject, old.said);
                }
                t
            }
        };
        let (marked, mut marks) = mark(&text, d);
        // Subjects stay numbered until others are named.
        t.fresh = !marks.contains_key("kb1");
        if t.fresh {
            marks.extend(
                std::mem::take(&mut t.marks)
                    .into_iter()
                    .filter(|m| m.0.starts_with("kb")),
            );
        } else {
            t.told.clear();
        }
        t.marks = marks;
        if let Some(m) = t.marks.get("fn1") {
            t.focus = Some(m.clone());
        }
        t.tried.clear();
        t.mind.hear_most(&format!("<user>{marked}"), MESSAGE);
        let mut reply = Reply::default();
        loop {
            let (tried, acts) = (t.tried.clone(), reply.steps.len());
            let has_focus = t.focus.is_some();
            let ok = |verb: &str, args: &[String]| {
                acts < PER_REQUEST
                    && verb != "wait"
                    && (d.is_some()
                        || matches!(
                            verb,
                            "know" | "look" | "library" | "dig" | "agents" | "stop"
                        )
                        || verb == "spawn" && args.first().map_or(true, |a| a == "role:research"))
                    && (has_focus || !args.iter().any(|a| a == "it"))
                    && !tried.contains(&format!("{verb} {}", args.join(" ")))
            };
            match t.mind.next(&ok) {
                Move::Say(s) => {
                    reply.sure = t.mind.sure;
                    reply.parts = t.fill(&s, &self.agents);
                    if reply.sure >= SURE && !plain(&reply.parts).trim().is_empty() {
                        break;
                    }
                    reply.parts = t.plainly().unwrap_or(vec![Part::Text(LOST.into())]);
                    // Words it can't place may still mean something. This line
                    // of thought has lost its way, so the next starts afresh.
                    if reply.steps.is_empty() && !library::subject_words(&text).is_empty() {
                        let seen = look_up(&mut t, &text);
                        if let Some(told) = t.told.values().next().cloned() {
                            reply.parts = vec![Part::Text(told)];
                        }
                        reply.took("library".into(), "Looked it up".into(), &seen);
                    }
                    return reply;
                }
                Move::Do(verb, words) => {
                    t.tried.insert(format!("{verb} {}", words.join(" ")));
                    let args = t.args(&words);
                    let what = describe(&verb, &args, &words, d);
                    let tool = as_tool(&verb, &args, &words, &text, d);
                    let seen = self.carry_out(slm, d, &mut t, &verb, &words, &args, &text, None);
                    reply.took(verb, what, &seen);
                    if let Some(s) = reply.steps.last_mut() {
                        s.tool = tool;
                    }
                    t.saw(&seen);
                }
            }
        }
        self.talk = Some(t);
        if !library::open()
            && reply
                .steps
                .iter()
                .any(|s| s.verb == "library" && s.result == "nothing")
        {
            reply.parts = vec![Part::Text(NO_LIBRARY.into())];
        }
        reply
    }

    /// A conversation about a file of this name.
    pub fn about(title: &str) -> Crew {
        Crew {
            title: title.to_string(),
            ..Crew::default()
        }
    }

    /// The lesson in a name that a person gave or approved.
    pub(crate) fn taught(&self, d: &Desk, x: u64, name: &str) -> Option<Vec<(String, String)>> {
        crate::talker::naming(d, &self.title, x, name)
    }

    /// Handle `chat` and `crew` requests, for a file or for none. Names are
    /// approved by whoever holds the project.
    ///
    /// - `{"do":"chat","text":"..."}` answers. The larger model takes seconds,
    ///   so its reply may have `more`: ask again with `"act":"more"` for the
    ///   next part, or `"act":"stop"`.
    /// - `{"do":"crew","act":...}` returns every agent; see
    ///   [`Workbench`](crate::Workbench).
    pub fn request(&mut self, r: &Json, d: Option<&Desk>) -> Result<Json, String> {
        let text = |k: &str| r.get(k).and_then(Json::as_str).unwrap_or("");
        let slm = repx_slm::shared().ok_or("this build has no model, so it has no agents")?;
        if text("do") == "chat" {
            if let Some(j) = self.talk_to_claude(&slm, d, r) {
                return Ok(j);
            }
            return Ok(match repx_slm::brain::shared() {
                Some(b) => self.talk_with(&b, &slm, d, r),
                None => self.talk(&slm, d, text("text")).to_json(),
            });
        }
        let id = r.get("id").and_then(Json::as_u64).map(|n| n as usize);
        let mut busy = false;
        match text("act") {
            "list" => {}
            // One agent takes one step, so the interface stays responsive.
            "tick" => busy = self.tick(&slm, d),
            "new" => {
                let role = text("role");
                let usual = ROLES
                    .iter()
                    .find(|x| x.0 == role)
                    .ok_or("there is no agent of that kind")?;
                let goal = Some(text("goal"))
                    .filter(|g| !g.trim().is_empty())
                    .unwrap_or(usual.2);
                // What starts by itself stays on this computer.
                let local = r.get("local").and_then(Json::as_bool) == Some(true);
                let begun = if local {
                    self.start(&slm, d, role, goal, None)
                } else {
                    self.begin(&slm, d, role, goal)
                };
                begun.ok_or("there are too many agents already")?;
                busy = true;
            }
            "stop" => {
                self.stop(id);
            }
            act @ ("pause" | "resume") => {
                self.pause(id.ok_or("id is missing")?, act == "pause");
                busy = act == "resume";
            }
            "tidy" => self.tidy(),
            "" => return Err("act is missing".into()),
            other => return Err(format!("agents can't {other:?}")),
        }
        let mut j = self.to_json();
        if let Json::Object(v) = &mut j {
            v.push(("busy".into(), Json::Bool(busy)));
        }
        Ok(j)
    }

    /// Look at whatever a request needs before the larger model says a word.
    ///
    /// The small model is poor company but quick, and nearly always right about
    /// what to look at. So it chooses, repX looks, and the larger one speaks
    /// with the results in front of it. Returns them, and a place or a view that
    /// should be shown.
    #[allow(clippy::type_complexity)]
    fn look_first(
        &mut self,
        slm: &Arc<Slm>,
        d: Option<&Desk>,
        text: &str,
        at: Option<u64>,
        view: &str,
    ) -> (Vec<(Look, Json)>, (Option<u64>, Option<String>)) {
        let lower = text.to_lowercase();
        let word = |w: &str| lower.split(|c: char| !c.is_alphanumeric()).any(|x| x == w);
        let mut out = Vec::new();
        let field = |k: &str, v: &str| Json::Object(vec![(k.to_string(), Json::str(v))]);
        // "Explain the graph" and "what is this" are about the screen.
        if let (Some(d), Some(x)) = (d, at.filter(|_| on_screen(text))) {
            let name = d.thing(x).name;
            let args = field("function", &name);
            let mut did = use_tool(Some(d), "read_function", &args);
            if view == "graph" || word("graph") {
                did.text += &shape(d, x);
            }
            self.focus(slm, Some(d), x);
            out.push((
                Look {
                    tool: "read_function".into(),
                    what: did.what,
                    result: did.text,
                },
                args,
            ));
            return (out, (None, None));
        }
        if let (Some(x), true) = (at, word("it") || word("this") || word("here")) {
            // What is on screen is meant, unless something was just named.
            if self.talk.as_ref().map_or(true, |t| t.focus.is_none()) {
                self.focus(slm, d, x);
            }
        }
        let quick = self.talk(slm, d, text);
        for s in quick.steps.iter().take(3) {
            let Some((mut tool, mut args)) = s.tool.clone() else {
                continue;
            };
            // After talk of the whole program, "it" is the program.
            let named = args
                .get("function")
                .and_then(Json::as_str)
                .map_or(true, |f| lower.contains(&f.to_lowercase()));
            let whole = tool == "read_function" && !named && self.about_all;
            if whole {
                (tool, args) = ("overview".into(), Json::Object(vec![]));
            }
            // Looking up only what was asked as a question about the world.
            if tool == "look_up" && !asks_a_fact(&lower) {
                continue;
            }
            // Its own result is short; the tools say more, and show the code.
            let own = s.lines.join("\n");
            let same = matches!(
                s.verb.as_str(),
                "names"
                    | "urls"
                    | "risky"
                    | "count"
                    | "similar"
                    | "sections"
                    | "agents"
                    | "stop"
                    | "spawn"
                    | "name"
                    | "open"
                    | "view"
            );
            let result = if same {
                own
            } else {
                use_tool(d, &tool, &args).text
            };
            let result = if result.trim().is_empty() {
                format!(
                    "{}{}",
                    s.what,
                    if s.result.is_empty() {
                        String::new()
                    } else {
                        format!(": {}", s.result)
                    }
                )
            } else {
                result
            };
            self.about_all = matches!(tool.as_str(), "overview" | "identify");
            let what = if whole {
                "Looked the program over".into()
            } else {
                s.what.clone()
            };
            out.push((Look { tool, what, result }, args));
        }
        (
            out,
            (
                quick
                    .open
                    .filter(|_| quick.steps.iter().any(|s| s.verb == "open")),
                quick.view,
            ),
        )
    }

    /// Make the small model's "it" mean this function.
    fn focus(&mut self, slm: &Arc<Slm>, d: Option<&Desk>, x: u64) {
        let t = self
            .talk
            .get_or_insert_with(|| Thread::new(slm.clone(), &opening("<chat>", d)));
        t.focus = Some(Mark::Function(x));
    }

    /// One slice of a conversation with Claude. `None` if it isn't switched on,
    /// or if the model on this computer is in the middle of an answer.
    fn talk_to_claude(&mut self, slm: &Arc<Slm>, d: Option<&Desk>, r: &Json) -> Option<Json> {
        let text = |k: &str| r.get(k).and_then(Json::as_str).unwrap_or("");
        let p = match text("act") {
            "good" | "bad" => return None,
            // Reading ahead would cost money before anyone has asked.
            "warm" => return claude::wire().map(|_| obj(vec![("more", Json::Bool(false))])),
            "stop" if self.claude.busy() => self.claude.stop(),
            "more" if self.claude.busy() && claude::wire().is_none() => {
                switched_off(&mut self.claude)
            }
            "more" if self.claude.busy() => self.claude.advance(d, SLICE),
            "more" | "stop" => return None,
            _ => {
                let wire = claude::wire()?;
                self.instead = None;
                if let Some(sum) = library::calculate(text("text")) {
                    let parts = vec![Part::Text(sum)];
                    return Some(
                        Reply {
                            parts,
                            sure: 1.0,
                            ..Reply::default()
                        }
                        .to_json(),
                    );
                }
                let (at, view) = (place_of(r), text("view"));
                self.asked = (text("text").into(), at, view.into());
                let screen = d.zip(at).map(|(d, x)| {
                    let view = if view.is_empty() { "code" } else { view };
                    format!("{} at 0x{x:x}, in the {view} view", d.thing(x).name)
                });
                self.claude.ask(
                    wire,
                    &self.title,
                    d,
                    text("text"),
                    &screen.unwrap_or_default(),
                );
                self.claude.advance(d, SLICE)
            }
        };
        if p.lost {
            return Some(self.answer_here(slm, d, p.text));
        }
        for n in &p.proposals {
            if let Some(d) = d {
                self.propose(d, n.clone(), None, true);
            }
        }
        if let Some(goal) = &p.agents {
            let goal = Some(goal.trim()).filter(|g| !g.is_empty());
            self.begin(slm, d, "lead", goal.unwrap_or(ROLES[0].2));
        }
        let mut j = spoken(&p, d).to_json();
        if let Json::Object(v) = &mut j {
            v.push(("more".into(), Json::Bool(self.claude.busy())));
            v.push(("agents".into(), Json::Bool(p.agents.is_some())));
            v.push(("by".into(), Json::str(claude::NAME)));
            v.push(("cost".into(), p.cost.map_or(Json::Null, Json::F64)));
            v.push(("thinking".into(), Json::str(p.thinking)));
        }
        Some(j)
    }

    /// Claude couldn't be reached, so a model on this computer takes the
    /// question.
    fn answer_here(&mut self, slm: &Arc<Slm>, d: Option<&Desk>, why: String) -> Json {
        let why = format!("{why} A model on this computer answers instead.");
        self.instead = Some(why.clone());
        let (text, at, view) = std::mem::take(&mut self.asked);
        if let Some(b) = repx_slm::brain::shared() {
            return self.answer_with(&b, slm, d, &text, at, &view);
        }
        let mut reply = self.talk(slm, d, &text);
        reply.steps.insert(0, Step::note(why));
        let mut j = reply.to_json();
        if let Json::Object(v) = &mut j {
            // Whoever asked is following an answer as it grows.
            v.push(("more".into(), Json::Bool(false)));
            let team = reply.steps.iter().any(|s| s.verb == "spawn");
            v.push(("agents".into(), Json::Bool(team)));
        }
        j
    }

    /// One slice of a conversation with the larger model.
    fn talk_with(
        &mut self,
        b: &repx_slm::brain::Brain,
        slm: &Arc<Slm>,
        d: Option<&Desk>,
        r: &Json,
    ) -> Json {
        let mut stopped = None;
        match r.get("act").and_then(Json::as_str) {
            Some(act @ ("good" | "bad")) => {
                let n = r.get("lesson").and_then(Json::as_u64).unwrap_or(u64::MAX) as usize;
                return obj(vec![(
                    "rated",
                    Json::Bool(crate::lessons::rate(n, act == "good")),
                )]);
            }
            Some("warm") => {
                let more = self.talker.warm(b, &self.title, d);
                return obj(vec![("more", Json::Bool(more))]);
            }
            Some("stop") => stopped = Some(self.talker.stop()),
            Some("more") => {}
            _ => {
                let text = r.get("text").and_then(Json::as_str).unwrap_or("");
                self.instead = None;
                if let Some(sum) = library::calculate(text) {
                    return Reply {
                        parts: vec![Part::Text(sum)],
                        sure: 1.0,
                        ..Reply::default()
                    }
                    .to_json();
                }
                let view = r.get("view").and_then(Json::as_str).unwrap_or("");
                return self.answer_with(b, slm, d, text, place_of(r), view);
            }
        }
        self.slice(b, slm, d, stopped, (None, None))
    }

    /// Put a question to the larger model, and begin on the answer.
    fn answer_with(
        &mut self,
        b: &repx_slm::brain::Brain,
        slm: &Arc<Slm>,
        d: Option<&Desk>,
        text: &str,
        at: Option<u64>,
        view: &str,
    ) -> Json {
        let (mut looks, shown) = self.look_first(slm, d, text, at, view);
        let text = match (d, at) {
            (Some(d), Some(x)) if on_screen(text) => {
                let name = d
                    .mind
                    .a
                    .name_of(x)
                    .map_or(format!("0x{x:x}"), str::to_string);
                let view = if view.is_empty() { "code" } else { view };
                format!("{text}\n\n(On their screen: {name}, {view} view.)")
            }
            _ => text.to_string(),
        };
        // What it has in front of it already need not be read again.
        let exact = !looks.is_empty();
        looks.retain(|(l, a)| !self.talker.has(l, a));
        self.talker.ask(b, &self.title, d, &text, looks, exact);
        self.slice(b, slm, d, None, shown)
    }

    /// Go on with the larger model's answer for a moment, and tell what there
    /// is of it.
    fn slice(
        &mut self,
        b: &repx_slm::brain::Brain,
        slm: &Arc<Slm>,
        d: Option<&Desk>,
        stopped: Option<Progress>,
        (open, change): (Option<u64>, Option<String>),
    ) -> Json {
        let p = stopped.unwrap_or_else(|| self.talker.advance(b, &self.title, d, SLICE));
        for n in &p.proposals {
            if let Some(d) = d {
                self.propose(d, n.clone(), None, false);
            }
        }
        if let Some(goal) = &p.agents {
            let goal = if goal.trim().is_empty() {
                ROLES[0].2
            } else {
                goal
            };
            self.start(slm, d, "lead", goal, None);
        }
        let more = self.talker.busy();
        let mut reply = spoken(&p, d);
        if let Some(why) = &self.instead {
            reply.steps.insert(0, Step::note(why.clone()));
        }
        reply.open = reply.open.or(open);
        reply.view = change;
        let mut j = reply.to_json();
        if let Json::Object(v) = &mut j {
            if p.done {
                // Nobody has said yet whether it was right, so it counts little.
                let n = crate::lessons::keep(self.talker.last_exchange(&self.title, d), 0.3);
                v.push(("lesson".into(), Json::U64(n as u64)));
            }
            v.push(("more".into(), Json::Bool(more)));
            v.push(("agents".into(), Json::Bool(p.agents.is_some())));
        }
        j
    }

    /// Do what the model asked. `by` is the agent asking, if it isn't the person.
    #[allow(clippy::too_many_arguments)]
    fn carry_out(
        &mut self,
        slm: &Arc<Slm>,
        d: Option<&Desk>,
        t: &mut Thread,
        verb: &str,
        words: &[String],
        args: &[Mark],
        asked: &str,
        by: Option<usize>,
    ) -> Seen {
        let mut seen = Seen::default();
        match verb {
            "library" => seen = look_up(t, asked),
            "dig" => {
                if let Some(Mark::Topic(k)) = args.first() {
                    seen = read_on(t, *k);
                }
            }
            "look" => {
                seen.topics = knowledge::search(asked, 3);
                seen.count = seen.topics.len();
                afresh(t);
                seen.marks = t.number(&seen.topics);
            }
            "spawn" => {
                let role = words
                    .first()
                    .and_then(|w| w.strip_prefix("role:"))
                    .unwrap_or("lead");
                let place = args.iter().find_map(|m| match m {
                    Mark::Function(x) | Mark::Address(x) => Some(*x),
                    _ => None,
                });
                let usual = ROLES.iter().find(|r| r.0 == role).map_or("", |r| r.2);
                // What repX's own signatures named is public, such as a library.
                let part = words.iter().skip(1).find_map(|w| {
                    let n = w.strip_prefix('r')?.parse::<usize>().ok()?;
                    let t = t.things.get(n.checked_sub(1)?)?;
                    t.addr.is_none().then(|| t.name.clone())
                });
                // A person's own words are the goal, unless they say "it".
                let goal = match (by, place, d) {
                    (Some(_), ..) if role == "research" && part.is_some() => {
                        format!("read up on {}", part.unwrap_or_default())
                    }
                    (None, Some(x), Some(d)) if !asked.contains(&d.thing(x).name) => {
                        format!("explain {}", d.thing(x).name)
                    }
                    (None, ..) => asked.to_string(),
                    _ => usual.to_string(),
                };
                match self.start(slm, d, role, &goal, by) {
                    Some(id) => {
                        t.agents.push(id);
                        seen.marks = format!("<ag{}>", t.agents.len());
                        seen.count = 1;
                    }
                    None => seen.marks = "<none>".into(),
                }
            }
            "agents" => {
                let mut mine: Vec<usize> = self
                    .agents
                    .iter()
                    .filter(|a| a.parent.is_none())
                    .map(|a| a.id)
                    .collect();
                mine.reverse();
                mine.truncate(3);
                t.agents.clone_from(&mine);
                for (i, id) in mine.iter().enumerate() {
                    let going = self.agents.iter().any(|a| a.id == *id && a.active());
                    seen.marks += &format!(
                        "<ag{}>{}",
                        i + 1,
                        if going { "<running>" } else { "<finished>" }
                    );
                }
                seen.count = self.agents.len();
                if mine.is_empty() {
                    seen.marks = "<none>".into();
                }
                seen.lines = self
                    .agents
                    .iter()
                    .map(|a| {
                        format!(
                            "{}: {}  {}",
                            a.name(),
                            a.phase.label(),
                            plain(&a.headline())
                        )
                    })
                    .collect();
            }
            "stop" => {
                let one = args.iter().find_map(|m| {
                    if let Mark::Agent(a) = m {
                        Some(*a)
                    } else {
                        None
                    }
                });
                seen.count = self.stop(one);
                seen.marks = "<ok>".into();
            }
            _ => {
                let Some(d) = d else {
                    seen.marks = "<none>".into();
                    return seen;
                };
                seen = d.act(verb, args, words, t.things.len() + 1);
                if let Some(p) = seen.proposal.take() {
                    self.propose(d, p.clone(), by, false);
                    seen.proposal = Some(p);
                    t.named += 1;
                }
                if verb == "name" {
                    // A report speaks of all of them, not of the last one.
                    seen.count = t.named;
                }
            }
        }
        seen
    }

    fn propose(&mut self, d: &Desk, p: Proposal, agent: Option<usize>, claudes: bool) {
        self.proposals.retain(|w| w.p.addr != p.addr);
        self.next_proposal += 1;
        self.proposals.push(Waiting {
            id: self.next_proposal,
            agent,
            old: d.thing(p.addr).name,
            p,
            claudes,
        });
    }

    /// Start an agent because a person asked for one. Claude does the work if it
    /// is switched on.
    pub fn begin(
        &mut self,
        slm: &Arc<Slm>,
        d: Option<&Desk>,
        role: &str,
        goal: &str,
    ) -> Option<usize> {
        let id = self.start(slm, d, role, goal, None)?;
        let a = self.agents.iter_mut().find(|a| a.id == id)?;
        if let Some(wire) = claude::wire() {
            let mut c = Claude::agent();
            let task = format!("Your task as the {}: {}", ROLES[a.role].1, a.goal);
            c.ask(wire, &self.title, d, &task, "");
            (a.online, a.by) = (Some(c), claude::NAME);
        }
        Some(id)
    }

    /// Start an agent. `None` if the role is unknown or there are too many.
    pub fn start(
        &mut self,
        slm: &Arc<Slm>,
        d: Option<&Desk>,
        role: &str,
        goal: &str,
        parent: Option<usize>,
    ) -> Option<usize> {
        let role = ROLES.iter().position(|r| r.0 == role)?;
        if self.agents.iter().filter(|a| a.active()).count() >= AGENTS {
            return None;
        }
        // Only reading up on something needs no file.
        if d.is_none() && ROLES[role].0 != "research" {
            return None;
        }
        self.next += 1;
        let mode = format!("<agent><role:{}>", ROLES[role].0);
        let mut thread = Thread::new(slm.clone(), &opening(&mode, d));
        let goal: String = goal.chars().take(300).collect();
        let (marked, marks) = mark(&goal, d);
        thread.marks = marks;
        thread.mind.hear_most(&format!("<goal>{marked}"), MESSAGE);
        self.agents.push(Agent {
            id: self.next,
            parent,
            role,
            goal,
            phase: Phase::Working,
            steps: vec![],
            report: vec![],
            evidence: vec![],
            things: vec![],
            thread,
            owed: vec![],
            before: Phase::Working,
            online: None,
            by: "",
            cost: 0.0,
        });
        // Old finished ones make room for new.
        while self.agents.len() > AGENTS * 2 {
            let i = self.agents.iter().position(|a| !a.active())?;
            self.agents.remove(i);
        }
        Some(self.next)
    }

    /// Stop one agent and those it started, or all of them.
    pub fn stop(&mut self, id: Option<usize>) -> usize {
        let mut ids: BTreeSet<usize> = id.into_iter().collect();
        for a in &self.agents {
            if id.is_none() || a.parent.is_some_and(|p| ids.contains(&p)) {
                ids.insert(a.id);
            }
        }
        let mut n = 0;
        for a in self
            .agents
            .iter_mut()
            .filter(|a| ids.contains(&a.id) && a.active())
        {
            a.phase = Phase::Stopped;
            // Hangs up, so that nothing more is paid for.
            if let Some(p) = a.online.take().map(|mut c| c.stop()) {
                a.cost = p.cost.unwrap_or(0.0);
            }
            n += 1;
        }
        n
    }

    pub fn pause(&mut self, id: usize, on: bool) {
        for a in self.agents.iter_mut().filter(|a| a.id == id && a.active()) {
            match (on, a.phase) {
                (true, Phase::Working | Phase::Waiting) => {
                    a.before = a.phase;
                    a.phase = Phase::Paused;
                }
                (false, Phase::Paused) => a.phase = a.before,
                _ => {}
            }
        }
    }

    /// Let one agent take one step. Returns whether any still has work to do.
    pub fn tick(&mut self, slm: &Arc<Slm>, d: Option<&Desk>) -> bool {
        let ready = |a: &Agent, all: &[Agent]| match a.phase {
            Phase::Working => true,
            Phase::Waiting => a
                .owed
                .first()
                .map_or(true, |o| all.iter().all(|x| x.id != *o || !x.active())),
            _ => false,
        };
        let n = self.agents.len();
        let Some(i) = (0..n)
            .map(|k| (self.turn + k) % n)
            .find(|&i| ready(&self.agents[i], &self.agents))
        else {
            return false;
        };
        self.turn = i + 1;
        let mut a = self.agents.remove(i);
        self.step(slm, d, &mut a);
        self.agents.insert(i.min(self.agents.len()), a);
        // Agents started during the step were added at the end.
        self.agents.sort_by_key(|a| a.id);
        self.agents.iter().any(|a| ready(a, &self.agents))
    }

    /// Let Claude go on with an agent's work for a moment.
    fn step_online(&mut self, d: Option<&Desk>, a: &mut Agent, mut c: Claude) {
        let p = match claude::wire() {
            Some(_) => c.advance(d, SLICE),
            None => switched_off(&mut c),
        };
        if p.lost {
            // The small model takes over, as if it had been asked first.
            a.steps.push(Step::note(format!(
                "{} A model on this computer works instead.",
                p.text
            )));
            a.by = "";
            return;
        }
        let done = spoken(&p, d);
        for s in done.steps.into_iter().skip(a.steps.len()) {
            a.steps.push(s);
        }
        for n in &p.proposals {
            if let Some(d) = d {
                self.propose(d, n.clone(), Some(a.id), true);
            }
        }
        if !p.done {
            a.online = Some(c);
            return;
        }
        a.cost = p.cost.unwrap_or(0.0);
        a.report = done.parts;
        let lines = a
            .steps
            .iter()
            .flat_map(|s| s.lines.iter().take(14).cloned());
        a.evidence = lines.take(80).collect();
        a.phase = Phase::Done;
    }

    fn step(&mut self, slm: &Arc<Slm>, d: Option<&Desk>, a: &mut Agent) {
        if let Some(c) = a.online.take() {
            return self.step_online(d, a, c);
        }
        if a.phase == Phase::Waiting {
            a.phase = Phase::Working;
            let heard = self.hear_from(a);
            self.record(a, "wait", "Heard back from an agent".into(), &heard);
            return;
        }
        let (lead, reads) = (a.role() == "lead", a.role() == "research");
        let (tried, steps, room) = (a.thread.tried.clone(), a.steps.len(), a.thread.mind.room());
        let (owed, started, full) = (
            a.owed.len(),
            a.thread.agents.len(),
            a.thread.things.len() + 6 > THINGS,
        );
        let focus = a.thread.focus.is_some();
        let ok = |verb: &str, args: &[String]| {
            let fine = match verb {
                "wait" => lead && owed > 0,
                "spawn" => lead && started < 5 && args.first().map_or(true, |r| r != "role:lead"),
                "agents" | "stop" | "open" | "view" | "look" => false,
                "library" | "dig" => reads,
                "know" => true,
                _ => !full && !reads && d.is_some(),
            };
            fine && (steps < BUDGET || verb == "wait")
                && room > 40
                && (focus || !args.iter().any(|a| a == "it"))
                // The role alone decides whether an agent is a repeat.
                && !(verb != "wait" && tried.contains(&format!("{verb} {}", args.join(" "))))
        };
        match a.thread.mind.next(&ok) {
            Move::Say(s) => {
                a.report = a.thread.fill(&s, &self.agents);
                if a.thread.mind.sure < SURE || plain(&a.report).trim().is_empty() {
                    let nothing = || vec![Part::Text("I found nothing worth reporting.".into())];
                    a.report = a.thread.plainly().unwrap_or_else(nothing);
                }
                a.things = a
                    .thread
                    .things
                    .iter()
                    .filter(|t| s_mentions(&s, &a.thread.things, t))
                    .cloned()
                    .collect();
                a.evidence = a
                    .steps
                    .iter()
                    .filter(|s| s.verb != "wait")
                    .flat_map(|s| s.lines.iter().take(14).cloned())
                    .take(80)
                    .collect();
                a.phase = Phase::Done;
            }
            Move::Do(verb, words) => {
                a.thread.tried.insert(format!("{verb} {}", words.join(" ")));
                if verb == "wait" {
                    // Its turn comes again once that agent has finished.
                    let busy = a
                        .owed
                        .first()
                        .is_some_and(|o| self.agents.iter().any(|x| x.id == *o && x.active()));
                    if busy {
                        a.phase = Phase::Waiting;
                        return;
                    }
                    let heard = self.hear_from(a);
                    self.record(a, "wait", "Heard back from an agent".into(), &heard);
                    return;
                }
                let args = a.thread.args(&words);
                let what = describe(&verb, &args, &words, d);
                let goal = a.goal.clone();
                let mut thread = std::mem::replace(&mut a.thread, Thread::new(slm.clone(), ""));
                let seen =
                    self.carry_out(slm, d, &mut thread, &verb, &words, &args, &goal, Some(a.id));
                a.thread = thread;
                let what = if verb == "spawn" {
                    let id = a.thread.agents.last().copied();
                    a.owed.extend(id.filter(|_| seen.count == 1));
                    self.agents
                        .iter()
                        .find(|x| Some(x.id) == id)
                        .map_or(what, |x| format!("Started {}", x.name()))
                } else {
                    what
                };
                self.record(a, &verb, what, &seen);
            }
        }
    }

    fn record(&self, a: &mut Agent, verb: &str, what: String, seen: &Seen) {
        let result = match verb {
            "wait" => seen.value.clone(),
            "spawn" => String::new(),
            v => result(v, seen),
        };
        a.steps.push(Step {
            verb: verb.to_string(),
            what,
            result,
            lines: seen.lines.clone(),
            tool: None,
        });
        a.thread.saw(seen);
    }

    /// The next agent it is waiting for, as something seen.
    fn hear_from(&self, a: &mut Agent) -> Seen {
        let mut seen = Seen::default();
        let id = if a.owed.is_empty() {
            0
        } else {
            a.owed.remove(0)
        };
        let k = a
            .thread
            .agents
            .iter()
            .position(|x| *x == id)
            .map_or(1, |k| k + 1);
        match self.agents.iter().find(|x| x.id == id) {
            Some(x) if !x.things.is_empty() => {
                seen.marks = format!("<ag{k}><good><r{}>", a.thread.things.len() + 1);
                seen.things.push(x.things[0].clone());
                seen.count = 1;
                seen.value = format!("{}: {}", x.name(), plain(&x.headline()));
            }
            x => {
                seen.marks = format!("<ag{k}><nothing>");
                seen.value = x.map_or(String::new(), |x| {
                    format!("{}: {}", x.name(), plain(&x.headline()))
                });
            }
        }
        seen
    }

    /// Take a proposal that was approved, or throw it away. Also returns
    /// whether it was Claude's.
    pub fn settle(&mut self, id: usize) -> Option<(Proposal, bool)> {
        let i = self.proposals.iter().position(|w| w.id == id)?;
        let w = self.proposals.remove(i);
        Some((w.p, w.claudes))
    }

    /// Names waiting for approval: where, the old and new names, and why.
    pub fn suggestions(&self) -> Vec<(u64, String, String, String)> {
        let each = |w: &Waiting| (w.p.addr, w.old.clone(), w.p.name.clone(), w.p.why.clone());
        self.proposals.iter().map(each).collect()
    }

    pub fn waiting(&self) -> Vec<usize> {
        self.proposals.iter().map(|w| w.id).collect()
    }

    /// Forget agents that have finished.
    pub fn tidy(&mut self) {
        self.agents.retain(Agent::active);
    }

    pub fn to_json(&self) -> Json {
        let proposals = self.proposals.iter().map(|w| {
            obj(vec![
                ("id", Json::U64(w.id as u64)),
                ("agent", w.agent.map_or(Json::Null, |a| Json::U64(a as u64))),
                ("addr", Json::str(format!("0x{:x}", w.p.addr))),
                ("old", Json::str(w.old.clone())),
                ("name", Json::str(w.p.name.clone())),
                ("why", Json::str(w.p.why.clone())),
            ])
        });
        obj(vec![
            (
                "agents",
                Json::Array(self.agents.iter().map(Agent::to_json).collect()),
            ),
            ("proposals", Json::Array(proposals.collect())),
        ])
    }
}

/// In a conversation, a new search starts numbering again, unless the person
/// named a subject in the same breath.
fn afresh(t: &mut Thread) {
    if t.fresh {
        t.marks.retain(|n, _| !n.starts_with("kb"));
    }
    t.told.clear();
}

/// Look a question up, and put what was found in marks.
fn look_up(t: &mut Thread, asked: &str) -> Seen {
    let mut q = asked.to_string();
    let about = library::subject_words(&q);
    let lower = asked.to_lowercase();
    let points = lower.split(|c: char| !c.is_alphanumeric()).any(|w| {
        matches!(
            w,
            "it" | "its"
                | "that"
                | "they"
                | "their"
                | "he"
                | "his"
                | "him"
                | "she"
                | "her"
                | "this"
                | "one"
        )
    });
    if !t.subject.is_empty() && (about.is_empty() || points) {
        q = format!("{q} {}", t.subject);
    } else if !about.is_empty() {
        t.subject = about.join(" ");
    }
    // "Rust" alone is an iron oxide.
    for m in t.marks.values().filter(|_| !t.fresh) {
        let Mark::Topic(k) = m else { continue };
        let Some(e) = knowledge::entry(*k).filter(|e| e.language) else {
            continue;
        };
        if let Some(n) = e.used_in(&q) {
            q = q.replacen(&n, &format!("{}{}", e.name, library::LANGUAGE), 1);
        }
    }
    let words = library::subject_words(&q).join(" ");
    let mut seen = Seen {
        what: Some(if words.is_empty() {
            "Looked it up".into()
        } else {
            format!("Looked up {words}")
        }),
        marks: "<none>".into(),
        value: "nothing".into(),
        ..Seen::default()
    };
    let Some((a, pages)) = library::find(&q) else {
        return seen;
    };
    seen.code = pages[a.page].code.lines().map(str::to_string).collect();
    seen.value = pages[a.page].site().to_string();
    let mut order = vec![a.page];
    order.extend(a.good.iter().filter(|g| **g != a.page));
    for p in order.into_iter().filter_map(|i| pages.get(i)) {
        seen.lines.push(format!("{}  {}", p.names[0], p.url));
        seen.topics.push(knowledge::learn(p.clone()));
    }
    afresh(t);
    seen.marks = t.number(&seen.topics);
    let first = seen.marks[1..].split('>').next().unwrap_or("").to_string();
    t.said
        .extend(library::sentences(&a.text).into_iter().map(str::to_string));
    t.told.insert(first, a.text);
    t.learned += seen.topics.len();
    seen.count = t.learned;
    seen
}

/// Read further about a subject, and find what is near it.
fn read_on(t: &mut Thread, k: usize) -> Seen {
    let mut seen = Seen {
        marks: "<none>".into(),
        value: "nothing new".into(),
        count: t.learned.max(1),
        ..Seen::default()
    };
    let Some(e) = knowledge::entry(k) else {
        return seen;
    };
    let kind = if e.language { library::LANGUAGE } else { "" };
    let title = format!("{}{kind}", e.name);
    let page = e.page.clone().or_else(|| library::titled(&title));
    let Some((text, used)) = page.as_ref().and_then(|p| library::further(p, &t.said)) else {
        return seen;
    };
    seen.value = page.as_ref().map_or("", Page::site).to_string();
    let near = library::near(&title, 2);
    seen.lines = near
        .iter()
        .map(|p| format!("{}  {}", p.names[0], p.url))
        .collect();
    seen.topics.push(k);
    seen.topics.extend(near.into_iter().map(knowledge::learn));
    seen.marks = t.number(&seen.topics);
    let own = seen.marks[1..].split('>').next().unwrap_or("").to_string();
    // A report keeps the answer; in conversation, this is the news.
    if t.agent {
        t.told.entry(own).or_insert(text);
    } else {
        t.told.insert(own, text);
    }
    t.said.extend(used);
    t.learned += seen.topics.len() - 1;
    seen.count = t.learned.max(1);
    seen
}

/// The larger model's tool for an action of the small one.
fn as_tool(
    verb: &str,
    args: &[Mark],
    words: &[String],
    asked: &str,
    d: Option<&Desk>,
) -> Option<(String, Json)> {
    let name = |m: Option<&Mark>| match m {
        Some(Mark::Function(x) | Mark::Address(x)) => {
            d.map_or(format!("0x{x:x}"), |d| d.thing(*x).name)
        }
        Some(Mark::Import(_, n)) => n.clone(),
        Some(Mark::Text(t)) => t.clone(),
        _ => String::new(),
    };
    let (x, y) = (name(args.first()), name(args.get(1)));
    let kind = words
        .first()
        .and_then(|w| w.split_once(':'))
        .map_or("", |w| w.1);
    let with = |fields: &[(&str, &str)]| {
        Json::Object(
            fields
                .iter()
                .map(|(k, v)| (k.to_string(), Json::str(*v)))
                .collect(),
        )
    };
    let (tool, args) = match verb {
        "overview" | "start" | "names" => ("overview", with(&[])),
        "identify" | "findings" | "sections" => ("identify", with(&[])),
        "find" => ("look_for", with(&[("behaviour", kind)])),
        "risky" => ("look_for", with(&[("behaviour", "memory")])),
        "read" | "code" | "at" => ("read_function", with(&[("function", &x)])),
        "callers" => ("callers", with(&[("function", &x)])),
        "callees" => ("callees", with(&[("function", &x)])),
        "path" => ("path", with(&[("from", &x), ("to", &y)])),
        "text" => ("find_text", with(&[("text", &x)])),
        "urls" => ("find_text", with(&[("text", "http")])),
        "imports" => ("imports", with(&[])),
        "rank" => ("list_functions", with(&[("order", kind)])),
        "count" | "similar" => ("list_functions", with(&[])),
        "emulate" => {
            let numbers = args.iter().skip(1).filter_map(|m| {
                if let Mark::Number(n) = m {
                    Some(Json::U64(*n))
                } else {
                    None
                }
            });
            let fields = vec![
                ("function".to_string(), Json::str(x)),
                ("numbers".to_string(), Json::Array(numbers.collect())),
            ];
            ("run_function", Json::Object(fields))
        }
        "name" => ("suggest_name", with(&[("function", &x)])),
        "open" | "view" => ("open", with(&[("function", &x)])),
        "know" | "look" | "library" | "dig" => ("look_up", with(&[("question", asked)])),
        "spawn" | "agents" | "stop" => ("start_agents", with(&[("goal", asked)])),
        _ => return None,
    };
    Some((tool.to_string(), args))
}

/// Whether a request is about what they have in front of them.
fn on_screen(text: &str) -> bool {
    let l = text.to_lowercase();
    let points = [
        "the graph",
        "this graph",
        "this function",
        "this code",
        "on screen",
        "the screen",
        "my screen",
        "looking at",
        "what is this",
        "what's this",
        "whats this",
        "explain this",
        "the listing",
        "what am i",
    ];
    // "What is this program" is about all of it.
    let whole = [
        "this program",
        "this file",
        "this binary",
        "this app",
        "this thing",
    ];
    points.iter().any(|p| l.contains(p)) && !whole.iter().any(|w| l.contains(w))
}

/// Whether this asks for a fact about the world, and not about them or us.
fn asks_a_fact(lower: &str) -> bool {
    let words: Vec<&str> = lower
        .split(|c: char| !c.is_alphanumeric() && c != '\'')
        .filter(|w| !w.is_empty())
        .collect();
    let asks = [
        "who",
        "who's",
        "what",
        "what's",
        "whats",
        "when",
        "where",
        "how",
        "why",
        "which",
        "define",
        "explain",
        "is",
        "are",
        "does",
        "did",
        "was",
        "were",
        "tell",
        "difference",
    ];
    let personal = [
        "you", "your", "you're", "youre", "i", "i'm", "im", "my", "me", "we", "us", "our", "u",
        "ur",
    ];
    words.first().is_some_and(|w| asks.contains(w))
        && !words
            .iter()
            .skip(1)
            .any(|w| personal.contains(w) && *w != "me")
}

/// Leave what Claude was doing, because the person switched it off.
fn switched_off(c: &mut Claude) -> Progress {
    let mut p = c.stop();
    p.text = format!("{}\n\nClaude was switched off.", p.text);
    p
}

/// The address in a request of what the person is looking at.
fn place_of(r: &Json) -> Option<u64> {
    let at = r.get("at").and_then(Json::as_str)?;
    u64::from_str_radix(at.trim_start_matches("0x"), 16).ok()
}

/// What the larger model has said so far, with the places it names made into
/// links.
fn spoken(p: &Progress, d: Option<&Desk>) -> Reply {
    let mut reply = Reply {
        open: p.open,
        sure: 1.0,
        ..Reply::default()
    };
    for l in &p.looks {
        reply.steps.push(Step {
            verb: l.tool.clone(),
            what: l.what.clone(),
            result: String::new(),
            lines: l.result.lines().map(str::to_string).collect(),
            tool: None,
        });
    }
    let name = |c: char| c.is_alphanumeric() || matches!(c, '_' | '.' | '$' | '@');
    let mut plain = String::new();
    // Code between fences is left alone.
    for (i, part) in p.text.split("```").enumerate() {
        if i > 0 {
            plain.push_str("```");
        }
        let mut rest = part;
        while let Some(start) = rest.find(name) {
            let end = rest[start..]
                .find(|c| !name(c))
                .map_or(rest.len(), |e| start + e);
            let word = rest[start..end].trim_end_matches('.');
            let end = start + word.len().max(1);
            plain.push_str(&rest[..start]);
            let quoted = plain.ends_with('`') && rest[end..].starts_with('`');
            // A plain word is a name only if it is written as one.
            let telling =
                quoted || word.contains('_') || word.starts_with("0x") || word.starts_with("sub_");
            let place = d.filter(|_| i % 2 == 0 && telling).and_then(|d| {
                let a = d.mind.a;
                match word.strip_prefix("0x") {
                    Some(h) => u64::from_str_radix(h, 16)
                        .ok()
                        .filter(|x| a.image.region(*x).is_some()),
                    None => a.find(word).filter(|f| f.name == word).map(|f| f.addr),
                }
            });
            match place {
                Some(x) => {
                    if quoted {
                        plain.pop();
                    }
                    reply.parts.push(Part::Text(std::mem::take(&mut plain)));
                    reply.parts.push(Part::Place(x, word.to_string()));
                    rest = &rest[end + usize::from(quoted)..];
                }
                None => {
                    plain.push_str(&rest[start..end]);
                    rest = &rest[end..];
                }
            }
        }
        plain.push_str(rest);
    }
    reply.parts.push(Part::Text(plain));
    reply
        .parts
        .retain(|p| !matches!(p, Part::Text(t) if t.is_empty()));
    reply
}

/// Whether a report refers to a thing by number.
fn s_mentions(said: &str, all: &[Thing], t: &Thing) -> bool {
    all.iter()
        .position(|x| std::ptr::eq(x, t))
        .is_some_and(|i| said.contains(&format!("<r{}>", i + 1)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The model was taught these words by `tools/slm/spec.py`. If one is
    /// renamed on either side only, it could never be used.
    #[test]
    fn the_model_and_repx_use_the_same_words() {
        let slm = repx_slm::builtin().expect("the model is built in");
        let has = |m: String| {
            assert!(
                slm.tokens.mark(&m).is_some(),
                "the model doesn't know <{m}>"
            )
        };
        ROLES.iter().for_each(|r| has(format!("role:{}", r.0)));
        crate::mind::Topic::ALL
            .iter()
            .for_each(|t| has(format!("t:{}", crate::desk::topic_mark(*t))));
        (1..=THINGS).for_each(|n| has(format!("r{n}")));
        for v in &slm.verbs {
            assert!(
                describe(&v.name, &[], &[], None) != v.name,
                "{} has no description",
                v.name
            );
        }
    }

    #[test]
    fn places_the_larger_model_names_become_links() {
        use crate::{desk::Facts, Mind};
        let bytes = include_bytes!("../../repx-core/tests/fixtures/mind_x64.o");
        let a = repx_core::analysis::Analysis::run(repx_core::image::Image::load(bytes).unwrap());
        let m = Mind::new(&a);
        let facts = Facts::learn(bytes, &m);
        let d = Desk {
            mind: &m,
            facts: &facts,
        };
        let text = "`serve` waits, and call_home. connects at 0x4000b0. I start here.\n```\ncall_home();\n```\nDone, naïvely: 0xzz";
        let p = Progress {
            done: true,
            text: text.into(),
            ..Progress::default()
        };
        let r = spoken(&p, Some(&d));
        let links: Vec<&str> = r
            .parts
            .iter()
            .filter(|p| matches!(p, Part::Place(..)))
            .map(Part::text)
            .collect();
        assert_eq!(links, ["serve", "call_home", "0x4000b0"]);
        assert_eq!(plain(&r.parts), text.replace("`serve`", "serve"));
    }
}
