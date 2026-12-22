//! The debugger beyond stepping, as x64dbg has it: breakpoints with
//! conditions, logs and commands; tracing and coverage; the memory map,
//! searching and filling; threads, signals and events; every register;
//! snapshots; and a command line. Both engines take every request; what only
//! a live process or only a particular debug server can do says so.

// WebAssembly has only the emulator, so the live parts go unused there.
#![cfg_attr(target_family = "wasm", allow(dead_code))]

#[cfg(not(target_family = "wasm"))]
use super::counter;
use super::{flag_register, names, Session, Status, SLICE};
use crate::expr::{self, Env};
#[cfg(not(target_family = "wasm"))]
use crate::points::pieces;
use crate::points::{Kind, Point};
use repx_core::analysis::Analysis;
use repx_core::disasm;
use repx_core::{Arch, Json};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[cfg(not(target_family = "wasm"))]
use super::Live;
#[cfg(not(target_family = "wasm"))]
use crate::remote::Region;

#[cfg(target_family = "wasm")]
use super::Instant;
#[cfg(not(target_family = "wasm"))]
use std::time::Instant;

/// Where the session came from, to start it again.
#[derive(Clone, Debug, Default)]
pub(super) enum Origin {
    #[default]
    None,
    Emulated(u64, Vec<u64>),
    Launched(String, Vec<String>, Vec<(String, String)>),
    Connected(String),
    Attached(u32),
}

/// What to pause for besides breakpoints.
#[derive(Clone, Debug)]
pub(super) struct Events {
    /// Run to the program's entry point when starting, rather than stopping
    /// where the system first does.
    pub entry: bool,
    pub library: bool,
    pub thread: bool,
}

impl Default for Events {
    fn default() -> Events {
        Events {
            entry: true,
            library: false,
            thread: false,
        }
    }
}

/// A trace in progress: steps taken one at a time until something stops it.
#[derive(Clone, Debug)]
pub(super) struct Trace {
    over: bool,
    until: String,
    log: String,
    max: u64,
    pub steps: u64,
}

/// The process's registers and writable memory at one moment.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Snapshot {
    pub registers: Vec<(String, u64)>,
    pub memory: Vec<(u64, Vec<u8>)>,
}

const MAGIC: &[u8; 8] = b"REPXSNAP";

impl Snapshot {
    /// As bytes for a file: a header, the registers, then each range.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = MAGIC.to_vec();
        b.extend(1u32.to_le_bytes());
        b.extend((self.registers.len() as u32).to_le_bytes());
        for (n, v) in &self.registers {
            b.push(n.len().min(255) as u8);
            b.extend(&n.as_bytes()[..n.len().min(255)]);
            b.extend(v.to_le_bytes());
        }
        b.extend((self.memory.len() as u32).to_le_bytes());
        for (at, m) in &self.memory {
            b.extend(at.to_le_bytes());
            b.extend((m.len() as u64).to_le_bytes());
            b.extend(m);
        }
        b
    }

    /// Read one back; `None` if it isn't a snapshot or is cut short.
    pub fn from_bytes(b: &[u8]) -> Option<Snapshot> {
        let mut at = 0usize;
        let mut take = |n: usize| {
            let s = b.get(at..at.checked_add(n)?)?;
            at += n;
            Some(s)
        };
        if take(8)? != MAGIC || take(4)? != 1u32.to_le_bytes() {
            return None;
        }
        let mut s = Snapshot::default();
        let n = u32::from_le_bytes(take(4)?.try_into().ok()?);
        for _ in 0..n.min(10_000) {
            let len = take(1)?[0] as usize;
            let name = String::from_utf8_lossy(take(len)?).into_owned();
            s.registers
                .push((name, u64::from_le_bytes(take(8)?.try_into().ok()?)));
        }
        let n = u32::from_le_bytes(take(4)?.try_into().ok()?);
        for _ in 0..n.min(1_000_000) {
            let start = u64::from_le_bytes(take(8)?.try_into().ok()?);
            let len = u64::from_le_bytes(take(8)?.try_into().ok()?);
            s.memory
                .push((start, take(usize::try_from(len).ok()?)?.to_vec()));
        }
        Some(s)
    }
}

#[derive(Default)]
pub(super) struct Extra {
    pub origin: Origin,
    /// Names in the open file, at file addresses.
    names: HashMap<String, u64>,
    /// Functions by file address: name and size.
    labels: BTreeMap<u64, (String, u64)>,
    /// Symbols of loaded libraries, at runtime addresses.
    symbols: BTreeMap<u64, String>,
    by_name: HashMap<String, u64>,
    /// Libraries whose symbols are loaded.
    loaded: BTreeSet<String>,
    /// Log lines not yet shown.
    lines: Vec<String>,
    pub trace: Option<Trace>,
    /// Keep every address run in `covered`.
    pub recording: bool,
    pub covered: BTreeSet<u64>,
    /// The signal the process last stopped with.
    pub signal: Option<u8>,
    /// The last stop was a watchpoint's.
    pub on_watch: bool,
    /// A signal to hand to the program when it next moves.
    pending: Option<u8>,
    /// The analyst's choices per signal: stop, and pass.
    policy: BTreeMap<u8, (bool, bool)>,
    pub events: Events,
    /// Where the loader reports libraries, and whether a trap is there.
    hook: Option<u64>,
    hooked: bool,
    /// Libraries seen so far, to tell new ones.
    seen: BTreeSet<String>,
    /// The breakpoint that caused this pause.
    hit: Option<usize>,
    pub hit_reason: Option<String>,
    /// Commands to run now that it has paused.
    queued: Vec<String>,
    /// `$hits` while a breakpoint's condition is worked out.
    hits_now: u64,
    snapshots: Vec<Snapshot>,
}

/// GDB's signal numbers, which every server uses whatever the system's own.
const SIGNALS: [&str; 32] = [
    "",
    "SIGHUP",
    "SIGINT",
    "SIGQUIT",
    "SIGILL",
    "SIGTRAP",
    "SIGABRT",
    "SIGEMT",
    "SIGFPE",
    "SIGKILL",
    "SIGBUS",
    "SIGSEGV",
    "SIGSYS",
    "SIGPIPE",
    "SIGALRM",
    "SIGTERM",
    "SIGURG",
    "SIGSTOP",
    "SIGTSTP",
    "SIGCONT",
    "SIGCHLD",
    "SIGTTIN",
    "SIGTTOU",
    "SIGIO",
    "SIGXCPU",
    "SIGXFSZ",
    "SIGVTALRM",
    "SIGPROF",
    "SIGWINCH",
    "SIGLOST",
    "SIGUSR1",
    "SIGUSR2",
];

/// Whether the debugger stops for a signal, and passes it on, unless the
/// analyst says otherwise: as GDB does.
fn default_policy(s: u8) -> (bool, bool) {
    match s {
        14 | 16 | 20 | 23 | 26 | 27 | 28 => (false, true),
        2 | 5 | 17 => (true, false),
        _ => (true, true),
    }
}

pub fn signal_name(s: u8) -> String {
    SIGNALS
        .get(s as usize)
        .filter(|n| !n.is_empty())
        .map_or(format!("signal {s}"), |n| n.to_string())
}

impl Extra {
    /// Take the open file's names.
    pub fn learn(&mut self, a: &Analysis) {
        self.names.clear();
        self.labels.clear();
        for f in a.functions.values() {
            self.names.insert(f.name.clone(), f.addr);
            self.labels
                .insert(f.addr, (f.name.clone(), f.size().max(1)));
        }
        for (at, n) in a.image.imports.iter().chain(&a.image.names) {
            self.names.entry(n.clone()).or_insert(*at);
            self.labels.entry(*at).or_insert((n.clone(), 1));
        }
    }

    pub fn log(&mut self, line: impl Into<String>) {
        if self.lines.len() < 100_000 {
            self.lines.push(line.into());
        }
    }

    fn policy(&self, s: u8) -> (bool, bool) {
        self.policy.get(&s).copied().unwrap_or(default_policy(s))
    }

    /// Hand the pending signal to the server for the next move.
    #[cfg(not(target_family = "wasm"))]
    pub fn take_signal(&mut self, live: &mut Option<Live>) {
        if let (Some(s), Some(l)) = (self.pending.take(), live) {
            if let Some(r) = l
                .remote
                .lock()
                .ok()
                .as_deref_mut()
                .and_then(|r| r.as_remote())
            {
                r.signal = Some(s);
            }
        }
    }

    /// Whether a library's symbols have been read.
    pub fn has_symbols(&self, path: &str) -> bool {
        self.loaded.contains(path)
    }

    /// A library symbol near a runtime address: `libc!malloc+0x4`.
    pub fn symbolize(&self, v: u64) -> Option<String> {
        let (at, n) = self.symbols.range(..=v).next_back()?;
        let off = v - at;
        (off < 0x4000).then(|| {
            if off == 0 {
                n.clone()
            } else {
                format!("{n}+0x{off:x}")
            }
        })
    }

    /// For the state reply.
    pub fn state(&mut self) -> Vec<(&'static str, Json)> {
        let mut v = vec![(
            "log",
            Json::Array(
                std::mem::take(&mut self.lines)
                    .into_iter()
                    .map(Json::str)
                    .collect(),
            ),
        )];
        v.push((
            "events",
            Json::Object(vec![
                ("entry".into(), Json::Bool(self.events.entry)),
                ("library".into(), Json::Bool(self.events.library)),
                ("thread".into(), Json::Bool(self.events.thread)),
            ]),
        ));
        v.push((
            "origin",
            Json::str(match &self.origin {
                Origin::None => String::new(),
                Origin::Emulated(at, _) => format!("emulating 0x{at:x}"),
                Origin::Launched(p, ..) => format!("started {p}"),
                Origin::Connected(to) => format!("connected to {to}"),
                Origin::Attached(pid) => format!("attached to process {pid}"),
            }),
        ));
        v.push((
            "restartable",
            Json::Bool(matches!(
                self.origin,
                Origin::Emulated(..) | Origin::Launched(..)
            )),
        ));
        v.push(("recording", Json::Bool(self.recording)));
        v.push(("covered", Json::U64(self.covered.len() as u64)));
        if let Some(t) = &self.trace {
            v.push(("traced", Json::U64(t.steps)));
        }
        if let Some(i) = self.hit {
            v.push(("hit", Json::U64(i as u64)));
        }
        if let Some(s) = self.pending {
            v.push(("signal", Json::str(signal_name(s))));
        }
        v.push(("snapshots", Json::U64(self.snapshots.len() as u64)));
        v
    }
}

/// What an expression sees: this session's registers, memory and names.
struct View<'s>(&'s mut Session);

impl Env for View<'_> {
    fn register(&mut self, name: &str) -> Option<u64> {
        self.0.register_value(name)
    }
    fn read(&mut self, at: u64, size: u8) -> Option<u64> {
        let mut b = [0u8; 8];
        let n = size.min(8) as usize;
        self.0.read(at, &mut b[..n]).then(|| u64::from_le_bytes(b))
    }
    fn symbol(&mut self, name: &str) -> Option<u64> {
        self.0.symbol_value(name)
    }
    fn describe(&mut self, v: u64) -> String {
        self.0.describe_value(v)
    }
    fn word(&self) -> u8 {
        self.0.word() as u8
    }
}

fn num(r: &Json, k: &str) -> Result<u64, String> {
    match r.get(k) {
        Some(Json::U64(n)) => Ok(*n),
        Some(v) => v
            .as_str()
            .and_then(super::parse_number)
            .ok_or_else(|| format!("{k} is not a number")),
        None => Err(format!("{k} is missing")),
    }
}

fn text<'j>(r: &'j Json, k: &str) -> &'j str {
    r.get(k).and_then(Json::as_str).unwrap_or("")
}

fn flag(r: &Json, k: &str) -> Option<bool> {
    match r.get(k) {
        Some(Json::Bool(b)) => Some(*b),
        _ => None,
    }
}

fn hex(v: u64) -> Json {
    Json::str(format!("0x{v:x}"))
}

fn obj(v: Vec<(&str, Json)>) -> Json {
    Json::Object(v.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn bytes_hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

/// `48 8b ?? 05`, `488b05`, or `"text"`: the bytes, with `None` for any.
pub fn parse_pattern(s: &str) -> Result<Vec<Option<u8>>, String> {
    let s = s.trim();
    if let Some(t) = s.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
        if t.is_empty() {
            return Err("the text is empty".into());
        }
        return Ok(t.bytes().map(Some).collect());
    }
    let mut out = Vec::new();
    for w in s.split_whitespace() {
        if w == "?" || w == "??" {
            out.push(None);
            continue;
        }
        let w = w.trim_start_matches("0x");
        if w.len() % 2 != 0 {
            return Err(format!("{w:?} is not whole bytes"));
        }
        for i in (0..w.len()).step_by(2) {
            let p = w.get(i..i + 2).ok_or("not hex")?;
            out.push(if p == "??" {
                None
            } else {
                Some(u8::from_str_radix(p, 16).map_err(|_| format!("{p:?} is not hex"))?)
            });
        }
    }
    if out.is_empty() || out.len() > 256 || out.iter().all(Option::is_none) {
        return Err("give 1 to 256 bytes, at least one of them known".into());
    }
    Ok(out)
}

/// Where a pattern occurs in a buffer.
fn matches(hay: &[u8], pat: &[Option<u8>]) -> Vec<usize> {
    if pat.len() > hay.len() {
        return vec![];
    }
    (0..=hay.len() - pat.len())
        .filter(|&i| {
            pat.iter()
                .zip(&hay[i..])
                .all(|(p, b)| p.map_or(true, |p| p == *b))
        })
        .collect()
}

/// How much one search may read from a process.
const SEARCH_LIMIT: u64 = 256 << 20;
const SNAPSHOT_LIMIT: u64 = 64 << 20;

impl Session {
    // ---- breakpoints ----

    /// Whether an enabled code breakpoint is at this file address.
    pub(super) fn armed(&self, at: u64) -> bool {
        self.points
            .iter()
            .any(|p| p.enabled && p.kind.code() && p.at == at)
    }

    /// The `Z` kinds of every trap the process has at a runtime address.
    #[cfg(not(target_family = "wasm"))]
    pub(super) fn traps_at(&self, rt: u64) -> Vec<u8> {
        let at = rt.wrapping_sub(self.slide);
        let mut v: Vec<u8> = self
            .points
            .iter()
            .filter(|p| p.enabled && p.kind.code() && p.at == at)
            .map(|p| p.kind.packet())
            .collect();
        if self.x.hooked && self.x.hook == Some(rt) && !v.contains(&0) {
            v.push(0);
        }
        if self.goal.is_some_and(|g| g.0 == at) && !v.contains(&0) {
            v.push(0);
        }
        v.dedup();
        v
    }

    /// The breakpoints, as records.
    pub fn points(&self) -> &[Point] {
        &self.points
    }

    /// Every watch register in use: `Z` kind, address and size.
    #[cfg(not(target_family = "wasm"))]
    pub(super) fn watch_pieces(&self) -> Vec<(u8, u64, u8)> {
        self.points
            .iter()
            .filter(|p| p.enabled && p.kind.data())
            .flat_map(|p| {
                pieces(p.at, p.size)
                    .into_iter()
                    .map(|(a, n)| (p.kind.packet(), a, n))
            })
            .collect()
    }

    /// Put a breakpoint in the process, or take it out.
    fn arm(&mut self, p: &Point, on: bool) -> Result<(), String> {
        if !p.enabled && on {
            return Ok(());
        }
        if self.machine.is_some() {
            return Ok(()); // arm_machine does the emulator
        }
        #[cfg(not(target_family = "wasm"))]
        if self.live.is_some() {
            if p.kind == Kind::Library {
                return self.hook_libraries();
            }
            if p.kind.code() {
                let (at, n) = (p.at.wrapping_add(self.slide), self.trap_size());
                // A goal's trap stays until the goal is cleared.
                if !on && self.goal.is_some_and(|g| g.0 == p.at) && p.kind == Kind::Software {
                    return Ok(());
                }
                return self
                    .with_remote(|r| r.point(on, p.kind.packet(), at, n))
                    .ok_or("no program")?
                    .map_err(|e| {
                        if p.kind == Kind::Hardware {
                            format!("{e}: the CPU's breakpoint registers may all be in use")
                        } else {
                            e
                        }
                    });
            }
            let parts = pieces(p.at, p.size);
            if parts.len() > 16 {
                return Err(format!(
                    "{} bytes need {} watch registers; CPUs have about 4, so watch 32 bytes or fewer",
                    p.size,
                    parts.len()
                ));
            }
            let mut done = Vec::new();
            for (a, n) in parts {
                let r = self
                    .with_remote(|r| r.point(on, p.kind.packet(), a, n))
                    .ok_or("no program")?;
                match r {
                    Ok(()) => done.push((a, n)),
                    Err(_) if on => {
                        let slots = self.with_gdb(|r| r.watch_slots()).flatten();
                        for (a, n) in done {
                            let _ = self.with_remote(|r| r.point(false, p.kind.packet(), a, n));
                        }
                        return Err(match slots {
                            _ if p.kind == Kind::Read => "this CPU or debug server can't watch reads alone (x86 can't); stop on reads or writes instead".into(),
                            Some(k) => format!("the CPU has {k} watch registers, and this range needs more than are free"),
                            None => "the debug server would not watch this memory: the CPU's watch registers may all be in use".into(),
                        });
                    }
                    Err(_) => {}
                }
            }
        }
        Ok(())
    }

    /// The emulator's breakpoints and watches, from the records.
    pub(super) fn arm_machine(&mut self) {
        let slide = self.slide;
        let goal = self.goal.map(|g| g.0.wrapping_add(slide));
        let Some(m) = &mut self.machine else { return };
        m.breakpoints = self
            .points
            .iter()
            .filter(|p| p.enabled && p.kind.code())
            .map(|p| p.at.wrapping_add(slide))
            .chain(goal)
            .collect();
        // The emulator stops on writes only, or on any access; reads alone
        // are told apart when it stops.
        m.watches = self
            .points
            .iter()
            .filter(|p| p.enabled && p.kind.data())
            .map(|p| (p.at, p.size, p.kind == Kind::Write))
            .collect();
    }

    /// Add a breakpoint, returning its place in the list.
    pub fn add_point(&mut self, p: Point) -> Result<usize, String> {
        if self.status == Status::Running {
            return Err("pause the program first".into());
        }
        if let Some(i) = self
            .points
            .iter()
            .position(|q| q.same(p.kind, p.at) && q.size == p.size)
        {
            return Ok(i);
        }
        if p.kind == Kind::Library && p.name.trim().is_empty() {
            return Err("name the library to wait for".into());
        }
        // In the list first: a library breakpoint arms by looking there.
        self.points.push(p.clone());
        if let Err(e) = self.arm(&p, true) {
            self.points.pop();
            return Err(e);
        }
        self.arm_machine();
        Ok(self.points.len() - 1)
    }

    pub fn remove_point(&mut self, i: usize) -> Result<(), String> {
        let p = self
            .points
            .get(i)
            .cloned()
            .ok_or("there is no such breakpoint")?;
        if p.enabled {
            self.arm(&p, false)?;
        }
        self.points.remove(i);
        self.x.hit = None;
        self.arm_machine();
        #[cfg(not(target_family = "wasm"))]
        if p.kind == Kind::Library {
            self.hook_libraries()?;
        }
        Ok(())
    }

    /// Turn one breakpoint on or off; it stays in the list either way.
    pub fn enable_point(&mut self, i: usize, on: bool) -> Result<(), String> {
        let p = self
            .points
            .get(i)
            .cloned()
            .ok_or("there is no such breakpoint")?;
        if p.enabled == on {
            return Ok(());
        }
        let mut q = p.clone();
        q.enabled = true;
        self.arm(&q, on)?;
        self.points[i].enabled = on;
        self.arm_machine();
        #[cfg(not(target_family = "wasm"))]
        if p.kind == Kind::Library {
            self.hook_libraries()?;
        }
        Ok(())
    }

    fn find_point(&self, r: &Json) -> Result<usize, String> {
        if let Ok(i) = num(r, "index") {
            return (i < self.points.len() as u64)
                .then_some(i as usize)
                .ok_or_else(|| "there is no such breakpoint".to_string());
        }
        let at = num(r, "addr")?;
        let kind = Kind::parse(text(r, "kind"));
        self.points
            .iter()
            .position(|p| {
                p.at == at
                    && kind.map_or(true, |k| {
                        k == p.kind || k == Kind::Software && p.kind.code()
                    })
            })
            .ok_or_else(|| format!("there is no breakpoint at 0x{at:x}"))
    }

    /// A breakpoint was reached while running: count it, write its log, and
    /// say whether to pause.
    pub(super) fn hit(&mut self, i: usize) -> bool {
        let Some(p) = self.points.get_mut(i) else {
            return true;
        };
        p.hits += 1;
        let p = p.clone();
        self.x.hits_now = p.hits;
        if !p.log.is_empty() {
            let line = expr::interpolate(&p.log, &mut View(self));
            self.x.log(line);
        }
        if p.hits < p.after {
            return false;
        }
        match expr::holds(&p.condition, &mut View(self)) {
            Ok(false) => return false,
            Ok(true) => {}
            Err(e) => {
                self.x.log(format!("breakpoint 0x{:x}: {e}; pausing", p.at));
            }
        }
        self.x.hit = Some(i);
        if !p.command.is_empty() {
            self.x
                .queued
                .extend(p.command.split(';').map(|c| c.trim().to_string()));
        }
        if p.once {
            let _ = self.remove_point(i);
        }
        true
    }

    /// Run the commands a breakpoint asked for, now that it has paused.
    pub(super) fn after_pause(&mut self) -> Result<(), String> {
        if self.status != Status::Stopped {
            return Ok(());
        }
        for c in std::mem::take(&mut self.x.queued) {
            if c.is_empty() {
                continue;
            }
            match self.command(None, &c) {
                Ok(said) if !said.is_empty() => self.x.log(said),
                Ok(_) => {}
                Err(e) => self.x.log(format!("{c}: {e}")),
            }
        }
        Ok(())
    }

    // ---- why a live process stopped ----

    /// After the process stopped on its own: go on if nothing the analyst
    /// asked for happened. `true` if it was set running again.
    #[cfg(not(target_family = "wasm"))]
    pub(super) fn judge(&mut self) -> Result<bool, String> {
        self.x.hit = None;
        if self.live.is_none() {
            return Err("no program".into());
        }
        // What the debug server said about a watchpoint; other targets
        // report watchpoints as their own stop reasons.
        let (watched, event) = self
            .with_gdb(|r| (r.watched, r.event.clone()))
            .unwrap_or_default();
        let signal = self.x.signal.unwrap_or(5);
        if !matches!(signal, 0 | 5 | 17) {
            let (stop, pass) = self.x.policy(signal);
            self.x.pending = pass.then_some(signal);
            if !stop {
                self.x.log(format!(
                    "{} {}",
                    signal_name(signal),
                    if pass {
                        "passed to the program"
                    } else {
                        "ignored"
                    }
                ));
                return self.resume();
            }
            self.reason = format!("{} ({})", self.reason, signal_name(signal));
            return Ok(false);
        }
        if event.as_deref() == Some("create") {
            if self.x.events.thread {
                self.reason = "a thread started".into();
                return Ok(false);
            }
            return self.resume();
        }
        let rt = self.registers().1;
        if self.x.hooked && self.x.hook == Some(rt) {
            return self.libraries_changed();
        }
        if let Some(addr) = watched {
            if let Some(i) = self
                .points
                .iter()
                .position(|p| p.enabled && p.kind.data() && p.covers(addr, 1))
            {
                if !self.hit(i) {
                    return self.resume();
                }
                self.reason = format!(
                    "0x{addr:x} was {}",
                    match self.points.get(i).map(|p| p.kind) {
                        Some(Kind::Write) => "written",
                        Some(Kind::Read) => "read",
                        _ => "read or written",
                    }
                );
                return Ok(false);
            }
        }
        let at = rt.wrapping_sub(self.slide);
        if let Some(i) = self
            .points
            .iter()
            .position(|p| p.enabled && p.kind.code() && p.at == at)
        {
            if !self.hit(i) {
                return self.resume();
            }
            self.reason = "breakpoint".into();
        }
        Ok(false)
    }

    /// Step off whatever trap is here and continue. `false` if the step
    /// itself stopped for something the analyst wants to see.
    #[cfg(not(target_family = "wasm"))]
    fn resume(&mut self) -> Result<bool, String> {
        let here = self.registers().1;
        if !self.traps_at(here).is_empty() || self.x.on_watch {
            self.cpu_step()?;
            if self.status != Status::Stopped
                || self.x.signal.is_some_and(|s| !matches!(s, 0 | 5 | 17))
            {
                return Ok(false);
            }
            let at = self.pc();
            if let Some(i) = self
                .points
                .iter()
                .position(|p| p.enabled && p.kind.code() && p.at == at)
            {
                if self.hit(i) {
                    self.reason = "breakpoint".into();
                    return Ok(false);
                }
            }
        }
        self.x.take_signal(&mut self.live);
        self.with_remote(|r| r.start_continue())
            .ok_or("no program")??;
        self.status = Status::Running;
        Ok(true)
    }

    /// Trap the loader's report of new libraries, when anything waits for one.
    #[cfg(not(target_family = "wasm"))]
    fn hook_libraries(&mut self) -> Result<(), String> {
        if self.live.is_none() {
            return Ok(());
        }
        let want = self.x.events.library
            || self
                .points
                .iter()
                .any(|p| p.enabled && p.kind == Kind::Library);
        if want == self.x.hooked {
            return Ok(());
        }
        if self.x.hook.is_none() {
            self.x.hook = self.with_gdb(|r| r.library_hook()).flatten();
            let seen: Vec<String> = self.live.as_ref().map_or(vec![], |l| {
                l.modules.iter().map(|m| m.path.clone()).collect()
            });
            self.x.seen.extend(seen);
        }
        let at = self
            .x
            .hook
            .ok_or("the system's loader didn't say where it reports libraries")?;
        let n = self.trap_size();
        self.with_remote(|r| r.point(want, 0, at, n))
            .ok_or("no program")??;
        self.x.hooked = want;
        Ok(())
    }

    #[cfg(not(target_family = "wasm"))]
    fn libraries_changed(&mut self) -> Result<bool, String> {
        let modules = self.with_remote(|r| r.modules()).unwrap_or_default();
        let new: Vec<String> = modules
            .iter()
            .map(|m| m.path.clone())
            .filter(|p| !self.x.seen.contains(p))
            .collect();
        if let Some(l) = &mut self.live {
            l.modules = modules;
        }
        for n in &new {
            self.x.log(format!("loaded {n}"));
            self.x.seen.insert(n.clone());
        }
        let wanted = self.points.iter().position(|p| {
            p.enabled && p.kind == Kind::Library && new.iter().any(|n| n.contains(&p.name))
        });
        if let Some(i) = wanted {
            let name = self.points[i].name.clone();
            if self.hit(i) {
                self.reason = format!(
                    "loaded {}",
                    new.iter()
                        .find(|n| n.contains(&name))
                        .cloned()
                        .unwrap_or(name)
                );
                return Ok(false);
            }
        }
        if self.x.events.library && !new.is_empty() {
            self.reason = format!("loaded {}", new.join(", "));
            return Ok(false);
        }
        self.resume()
    }

    // ---- values for expressions ----

    fn flags_value(&mut self) -> u64 {
        if let Some(m) = &self.machine {
            let [n, z, c, v] = m.nzcv();
            return if self.arch == Arch::AArch64 {
                (n as u64) << 31 | (z as u64) << 30 | (c as u64) << 29 | (v as u64) << 28
            } else {
                (c as u64) | (z as u64) << 6 | (n as u64) << 7 | (v as u64) << 11 | 2
            };
        }
        #[cfg(not(target_family = "wasm"))]
        {
            let arch = self.arch;
            if let Some(v) = self.with_remote(|r| {
                let n = r.known_as(flag_register(arch));
                r.register(&n).ok()
            }) {
                return v.unwrap_or(0) as u64;
            }
        }
        0
    }

    /// A register by any name: `rax`, `eax`, `al`, `w0`, `lr`, `zf`, `pc`.
    pub fn register_value(&mut self, name: &str) -> Option<u64> {
        let (regs, pc) = self.registers();
        let all = names(self.arch);
        if let Some(k) = all.iter().position(|n| n == name) {
            return Some(regs[k]);
        }
        let arm = self.arch == Arch::AArch64;
        match name {
            "pc" | "rip" | "eip" | "ip" => return Some(pc),
            "fp" if arm => return Some(regs[29]),
            "lr" if arm => return Some(regs[30]),
            "xzr" | "wzr" if arm => return Some(0),
            "rflags" | "eflags" | "cpsr" | "nzcv" | "flags" => return Some(self.flags_value()),
            _ => {}
        }
        let f = self.flags_value();
        let bit = |b: u32| Some(f >> b & 1);
        match (name, arm) {
            ("zf", false) => return bit(6),
            ("cf", false) => return bit(0),
            ("sf", false) => return bit(7),
            ("of", false) => return bit(11),
            ("pf", false) => return bit(2),
            ("af", false) => return bit(4),
            ("df", false) => return bit(10),
            ("tf", false) => return bit(8),
            ("if", false) => return bit(9),
            ("nf" | "sf", true) => return bit(31),
            ("zf", true) => return bit(30),
            ("cf", true) => return bit(29),
            ("vf" | "of", true) => return bit(28),
            _ => {}
        }
        if arm {
            if let Some(n) = name.strip_prefix('w').and_then(|n| n.parse::<usize>().ok()) {
                return (n < 31).then(|| regs[n] & 0xffff_ffff);
            }
        } else {
            // Parts of the general registers.
            const LOW: [[&str; 8]; 3] = [
                ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"],
                ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"],
                ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"],
            ];
            for (w, mask) in LOW.iter().zip([0xffff_ffffu64, 0xffff, 0xff]) {
                if let Some(k) = w.iter().position(|n| *n == name) {
                    return Some(regs[k] & mask);
                }
            }
            if let Some(k) = ["ah", "ch", "dh", "bh"].iter().position(|n| *n == name) {
                return Some(regs[k] >> 8 & 0xff);
            }
            if let Some(r) = name.strip_prefix('r') {
                let digits: String = r.chars().take_while(char::is_ascii_digit).collect();
                if let Ok(n) = digits.parse::<usize>() {
                    let mask = match &r[digits.len()..] {
                        "d" => 0xffff_ffff,
                        "w" => 0xffff,
                        "b" => 0xff,
                        _ => return None,
                    };
                    return (8..16).contains(&n).then(|| regs[n] & mask);
                }
            }
        }
        if let Some(m) = &self.machine {
            let v = name
                .strip_prefix("xmm")
                .or(name.strip_prefix('v').filter(|_| arm))
                .and_then(|n| n.parse::<usize>().ok())
                .filter(|&n| n < 32)?;
            return Some(m.vectors[v] as u64);
        }
        #[cfg(not(target_family = "wasm"))]
        if let Some(v) = self.with_remote(|r| r.has(name).then(|| r.register(name).ok()).flatten())
        {
            return v.map(|v| v as u64);
        }
        None
    }

    /// A `$` variable, or the runtime address of a name.
    pub fn symbol_value(&mut self, name: &str) -> Option<u64> {
        match name {
            "$hits" | "$breakpointcounter" => return Some(self.x.hits_now),
            "$slide" => return Some(self.slide),
            "$count" | "$steps" => {
                return Some(
                    self.machine
                        .as_ref()
                        .map(|m| m.count)
                        .or(self.x.trace.as_ref().map(|t| t.steps))
                        .unwrap_or(0),
                )
            }
            "$pid" => return self.pid(),
            "$tid" => return self.thread(),
            "$result" | "$ret" => return Some(self.registers().0[0]),
            "$sp" => return Some(self.stack_pointer()),
            _ => {}
        }
        if let Some(a) = self.x.names.get(name) {
            return Some(a.wrapping_add(self.slide));
        }
        if let Some(a) = self.x.by_name.get(name) {
            return Some(*a);
        }
        let hex = name.strip_prefix("sub_").or(name.strip_prefix("loc_"))?;
        u64::from_str_radix(hex, 16)
            .ok()
            .map(|a| a.wrapping_add(self.slide))
    }

    /// What a runtime address is, for people.
    pub fn describe_value(&mut self, v: u64) -> String {
        let at = v.wrapping_sub(self.slide);
        let near = self
            .x
            .labels
            .range(..=at)
            .rev()
            .take(16)
            .find(|(s, (_, size))| at - **s < *size);
        if let Some((start, (n, _))) = near {
            return if at == *start {
                n.clone()
            } else {
                format!("{n}+0x{:x}", at - start)
            };
        }
        if let Some(n) = self.x.symbolize(v) {
            return n;
        }
        let m = self.module_at(v);
        if !m.is_empty() {
            return m;
        }
        let s = expr::text_at(&mut View(self), v, 48);
        if s.len() >= 4 && s.chars().all(|c| !c.is_control()) {
            return format!("{s:?}");
        }
        String::new()
    }

    /// Evaluate an expression against the process as it is.
    pub fn eval(&mut self, text: &str) -> Result<u64, String> {
        expr::eval(text, &mut View(self))
    }

    /// The process's id, where known.
    pub fn pid(&mut self) -> Option<u64> {
        #[cfg(not(target_family = "wasm"))]
        if self.machine.is_none() {
            return self.with_gdb(|r| r.pid()).flatten();
        }
        None
    }

    fn thread(&mut self) -> Option<u64> {
        #[cfg(not(target_family = "wasm"))]
        if self.machine.is_none() {
            return self.with_gdb(|r| r.thread).flatten();
        }
        None
    }

    // ---- running ----

    /// Step `count` instructions, or trace: step until `until` holds, writing
    /// `log` for each, at most `max` steps.
    pub fn trace(&mut self, over: bool, until: &str, log: &str, max: u64) -> Result<(), String> {
        self.begin()?;
        if !until.trim().is_empty() {
            // Check it can be worked out before running for long.
            self.eval(until)?;
        }
        self.x.trace = Some(Trace {
            over,
            until: until.into(),
            log: log.into(),
            max: max.max(1),
            steps: 0,
        });
        self.x.hit = None;
        self.status = Status::Running;
        self.poll()
    }

    fn end_trace(&mut self, why: String) {
        self.x.trace = None;
        self.status = if self.status == Status::Ended {
            Status::Ended
        } else {
            Status::Stopped
        };
        if self.status == Status::Stopped {
            self.reason = why;
        }
    }

    pub(super) fn poll_trace(&mut self, t: Instant) -> Result<(), String> {
        loop {
            let Some(tr) = self.x.trace.clone() else {
                return Ok(());
            };
            if tr.steps >= tr.max {
                self.status = Status::Stopped;
                self.end_trace(format!("stepped {} times", tr.steps));
                return Ok(());
            }
            if !tr.log.is_empty() {
                let line = expr::interpolate(&tr.log, &mut View(self));
                self.x.log(line);
            }
            let here = self.registers().1;
            self.x.covered.insert(here);
            self.status = Status::Stopped;
            let done = if tr.over { self.over() } else { self.step() };
            if let Err(e) = done {
                self.end_trace(e);
                return Ok(());
            }
            // Stepping over a call runs it; wait for it to come back.
            let deadline = Instant::now();
            while self.status == Status::Running && self.x.trace.is_some() {
                self.x.trace = None;
                let r = self.poll();
                self.x.trace = Some(tr.clone());
                r?;
                if deadline.elapsed() > SLICE * 50 && self.status == Status::Running {
                    break;
                }
            }
            if let Some(x) = &mut self.x.trace {
                x.steps += 1;
            }
            let steps = tr.steps + 1;
            if self.status == Status::Ended {
                self.x.trace = None;
                return Ok(());
            }
            if self.status == Status::Running {
                // A call that hasn't returned yet: it is a run now.
                self.x.trace = None;
                return Ok(());
            }
            if self.reason == "breakpoint"
                || !matches!(&*self.reason, "stepped" | "breakpoint")
                    && !self.reason.starts_with("stepped")
            {
                let why = self.reason.clone();
                self.end_trace(why);
                return Ok(());
            }
            if !tr.until.trim().is_empty() {
                match expr::holds(&tr.until, &mut View(self)) {
                    Ok(true) => {
                        self.end_trace(format!("{} after {steps} steps", tr.until.trim()));
                        return Ok(());
                    }
                    Ok(false) => {}
                    Err(e) => {
                        self.end_trace(e);
                        return Ok(());
                    }
                }
            }
            self.status = Status::Running;
            if t.elapsed() >= SLICE {
                return Ok(());
            }
        }
    }

    /// Move past the instruction here without running it.
    pub fn skip(&mut self) -> Result<(), String> {
        self.begin()?;
        let pc = self.registers().1;
        let mut b = [0u8; 15];
        let n = (1..=15)
            .rev()
            .find(|&n| self.read(pc, &mut b[..n]))
            .unwrap_or(0);
        let i = disasm::decode(self.arch, &b[..n], pc).ok_or("there is no instruction here")?;
        self.set_register("pc", i.next())?;
        self.reason = format!("skipped {i}");
        Ok(())
    }

    /// Make execution continue from a file address.
    pub fn origin(&mut self, at: u64) -> Result<(), String> {
        self.begin()?;
        self.set_register("pc", at.wrapping_add(self.slide))?;
        self.reason = format!("will continue from 0x{at:x}");
        Ok(())
    }

    /// Run until the program is back in its own code: the first place up
    /// the stack that is in the open file, just after a call. At the start
    /// of a library function, before it has a frame, that is in the link
    /// register or on top of the stack.
    pub fn run_to_user(&mut self, a: &Analysis) -> Result<(), String> {
        if a.function_at(self.pc()).is_some() {
            self.reason = "already in the program's own code".into();
            return Ok(());
        }
        let (regs, _) = self.registers();
        let mut maybe = Vec::new();
        if self.arch == Arch::AArch64 {
            maybe.push(regs[30]);
        } else {
            let sp = self.stack_pointer();
            maybe.extend(self.pointer(sp));
        }
        maybe.extend(self.frames(a).into_iter().skip(1));
        let after_call = |at: u64| {
            a.function_at(at).is_some_and(|f| {
                f.blocks.iter().any(|b| {
                    b.start <= at
                        && at <= b.end
                        && a.insns(b)
                            .iter()
                            .any(|i| i.next() == at && i.flow == disasm::Flow::Call)
                })
            })
        };
        let back = maybe
            .into_iter()
            .map(|f| super::strip(f).wrapping_sub(self.slide))
            .find(|&f| after_call(f))
            .ok_or("no frame up the stack is in this program's code")?;
        self.run_to(back)
    }

    /// Start again as this session started, with the same breakpoints.
    pub fn restart(&mut self, a: &Analysis) -> Result<(), String> {
        let mut fresh = match self.x.origin.clone() {
            Origin::Emulated(at, args) => Session::emulate(a, at, &args),
            #[cfg(not(target_family = "wasm"))]
            Origin::Launched(path, args, env) => {
                // The old process must go first: it may hold files or ports.
                self.live = None;
                Session::launch_with(a, &path, &args, &env, self.x.events.entry)?
            }
            _ => return Err("only a session repX started can be restarted".into()),
        };
        fresh.x.events = self.x.events.clone();
        fresh.x.policy = std::mem::take(&mut self.x.policy);
        fresh.x.recording = self.x.recording;
        for mut p in std::mem::take(&mut self.points) {
            p.hits = 0;
            if let Err(e) = fresh.add_point(p.clone()) {
                fresh
                    .x
                    .log(format!("breakpoint 0x{:x} not set again: {e}", p.at));
            }
        }
        #[cfg(not(target_family = "wasm"))]
        fresh.hook_libraries().ok();
        fresh.reason = format!("restarted; {}", fresh.reason);
        // The old session ends here; its process went above.
        self.status = Status::Ended;
        *self = fresh;
        Ok(())
    }

    /// Let a live process go on without the debugger, taking its
    /// breakpoints out first.
    #[cfg(not(target_family = "wasm"))]
    pub fn detach(&mut self) -> Result<(), String> {
        if self.live.is_none() || self.machine.is_some() {
            return Err("only a live process can be let go; rejoin it first".into());
        }
        if self.status == Status::Running {
            self.pause()?;
        }
        self.sync()?;
        for p in self.points.clone() {
            if p.enabled {
                let _ = self.arm(&p, false);
            }
        }
        if self.x.hooked {
            let (at, n) = (self.x.hook.unwrap_or(0), self.trap_size());
            let _ = self.with_remote(|r| r.point(false, 0, at, n));
        }
        self.with_gdb(|r| r.detach()).ok_or("no program")??;
        self.live = None;
        self.status = Status::Ended;
        self.reason = "detached; the process runs on its own".into();
        Ok(())
    }

    // ---- memory ----

    /// The memory map: every mapped region, named where possible.
    pub fn memory_map(&mut self, a: &Analysis) -> Json {
        let mut rows: Vec<(u64, u64, String, String)> = Vec::new();
        if let Some(m) = &self.machine {
            let image = &a.image;
            for (at, size, w) in m.mapped() {
                let name = image
                    .regions
                    .iter()
                    .find(|r| {
                        r.va.wrapping_add(self.slide) <= at
                            && at < r.va.wrapping_add(self.slide) + r.size.max(1)
                    })
                    .map(|r| r.name.clone())
                    .unwrap_or_else(|| {
                        if at >= 0x7ff0_0000_0000 || (0x7f00_0000..0x8000_0000).contains(&at) {
                            "[stack]".into()
                        } else if at >= 0x6000_0000_0000 || (0x6000_0000..0x7000_0000).contains(&at)
                        {
                            "[heap]".into()
                        } else {
                            String::new()
                        }
                    });
                rows.push((at, size, if w { "rw-" } else { "r-x" }.into(), name));
            }
        }
        #[cfg(not(target_family = "wasm"))]
        if self.machine.is_none() {
            let regions = self.live_regions();
            for r in regions.into_iter().filter(Region::mapped) {
                rows.push((r.start, r.size, r.perms, r.name));
            }
        }
        let out: Vec<Json> = rows
            .into_iter()
            .take(20_000)
            .map(|(at, size, perms, name)| {
                let module = self.module_at(at);
                let inside = a
                    .image
                    .regions
                    .iter()
                    .find(|r| {
                        let s = r.va.wrapping_add(self.slide);
                        at < s.wrapping_add(r.size) && s < at.wrapping_add(size)
                    })
                    .map(|r| r.name.clone());
                obj(vec![
                    ("addr", hex(at)),
                    ("size", Json::U64(size)),
                    ("perms", Json::str(perms)),
                    ("name", Json::str(name)),
                    ("module", Json::str(module)),
                    ("file", inside.map_or(Json::Null, Json::str)),
                ])
            })
            .collect();
        obj(vec![("rows", Json::Array(out))])
    }

    #[cfg(not(target_family = "wasm"))]
    fn live_regions(&mut self) -> Vec<Region> {
        let mut v = self.with_gdb(|r| r.regions()).unwrap_or_default();
        if v.is_empty() {
            v = self.with_gdb(|r| r.maps()).unwrap_or_default();
        }
        v
    }

    /// Readable ranges, for searching and snapshots: start, size, writable.
    fn readable(&mut self) -> Vec<(u64, u64, bool)> {
        if let Some(m) = &self.machine {
            return m.mapped();
        }
        #[cfg(not(target_family = "wasm"))]
        return self
            .live_regions()
            .into_iter()
            .filter(Region::readable)
            .map(|r| (r.start, r.size, r.writable()))
            .collect();
        #[cfg(target_family = "wasm")]
        vec![]
    }

    /// Bytes of a range; unreadable pages read as zero, and are counted.
    pub fn read_range(&mut self, at: u64, len: u64) -> (Vec<u8>, u64) {
        let len = len.min(64 << 20) as usize;
        let mut out = vec![0u8; len];
        let mut missing = 0;
        let mut done = 0usize;
        while done < len {
            let a = at.wrapping_add(done as u64);
            let n = (4096 - (a % 4096) as usize).min(len - done);
            if !self.read(a, &mut out[done..done + n]) {
                missing += n as u64;
            }
            done += n;
        }
        (out, missing)
    }

    /// Search memory for a pattern: in one range, in the program and its
    /// libraries, or everywhere readable. At most `limit` places.
    pub fn find(
        &mut self,
        pat: &[Option<u8>],
        scope: Option<(u64, u64)>,
        modules: bool,
        limit: usize,
    ) -> (Vec<u64>, String) {
        let mut ranges: Vec<(u64, u64)> = match scope {
            Some(r) => vec![r],
            None if modules => {
                #[cfg(not(target_family = "wasm"))]
                let v: Vec<(u64, u64)> = self
                    .live
                    .as_ref()
                    .map(|l| l.modules.iter().flat_map(|m| m.ranges.clone()).collect())
                    .unwrap_or_default();
                #[cfg(target_family = "wasm")]
                let v: Vec<(u64, u64)> = Vec::new();
                if v.is_empty() {
                    // Emulation has only the program.
                    self.readable()
                        .into_iter()
                        .filter(|r| !r.2)
                        .map(|r| (r.0, r.1))
                        .collect()
                } else {
                    v
                }
            }
            None => self.readable().into_iter().map(|r| (r.0, r.1)).collect(),
        };
        ranges.sort_unstable();
        let (mut found, mut read, mut skipped) = (Vec::new(), 0u64, 0u64);
        let keep = pat.len() as u64 - 1;
        'all: for (start, size) in ranges {
            let mut at = start;
            let end = start.saturating_add(size);
            while at < end {
                if read >= SEARCH_LIMIT {
                    skipped += end - at;
                    break;
                }
                let n = (end - at).min(1 << 20);
                let mut buf = vec![0u8; (n + keep.min(end - at - n)) as usize];
                if !self.read(at, &mut buf) {
                    // Page by page, skipping what can't be read.
                    let (b, _) = self.read_range(at, buf.len() as u64);
                    buf = b;
                }
                read += n;
                for i in matches(&buf, pat) {
                    if (i as u64) < n {
                        found.push(at + i as u64);
                        if found.len() >= limit {
                            break 'all;
                        }
                    }
                }
                at += n;
            }
        }
        let note = if skipped > 0 {
            format!(
                "searched the first {} MB; {} MB more not searched: narrow the range",
                read >> 20,
                skipped >> 20
            )
        } else {
            format!("searched {} bytes", read)
        };
        (found, note)
    }

    /// Fill memory with a repeating pattern.
    pub fn fill(&mut self, at: u64, len: u64, with: &[u8]) -> Result<(), String> {
        if with.is_empty() || len == 0 || len > 16 << 20 {
            return Err("fill 1 byte to 16 MB with at least one byte".into());
        }
        let b: Vec<u8> = with.iter().copied().cycle().take(len as usize).collect();
        self.write(at, &b)
    }

    /// Map memory in the process: the server's, or the emulator's own.
    pub fn allocate(&mut self, size: u64, perms: &str) -> Result<u64, String> {
        let size = size.clamp(1, 1 << 30).div_ceil(4096) * 4096;
        let narrow = self.word() == 4;
        if let Some(m) = &mut self.machine {
            let taken = m.mapped();
            let mut at = if narrow {
                0x5000_0000
            } else {
                0x5000_0000_0000u64
            };
            while taken.iter().any(|r| at < r.0 + r.1 && r.0 < at + size) {
                at += size.max(1 << 20);
            }
            m.map(at, size, perms.contains('w'));
            return Ok(at);
        }
        #[cfg(not(target_family = "wasm"))]
        if self.live.is_some() {
            return self
                .with_gdb(|r| r.allocate(size, perms))
                .ok_or("no program")?;
        }
        Err("no program".into())
    }

    pub fn free(&mut self, at: u64) -> Result<(), String> {
        let _ = at;
        if self.machine.is_some() {
            return Err("memory the emulator mapped stays until the session ends".into());
        }
        #[cfg(not(target_family = "wasm"))]
        if self.live.is_some() {
            return self.with_gdb(|r| r.deallocate(at)).ok_or("no program")?;
        }
        Err("no program".into())
    }

    /// Instructions at any runtime address, named.
    pub fn disassemble(&mut self, at: u64, count: usize) -> Json {
        let mut b = vec![0u8; count.clamp(1, 512) * 15];
        let n = [b.len(), 256, 64, 16, 4]
            .into_iter()
            .find(|&n| self.read(at, &mut b[..n]))
            .unwrap_or(0);
        let (mut rows, mut off) = (Vec::new(), 0usize);
        while rows.len() < count.clamp(1, 512) {
            let Some(i) = b
                .get(off..n)
                .and_then(|b| disasm::decode(self.arch, b, at + off as u64))
            else {
                break;
            };
            let target = i.target.or_else(|| i.data_ref());
            let note = target.map(|t| self.describe_value(t)).unwrap_or_default();
            let here = self.describe_value(i.addr);
            rows.push(obj(vec![
                ("a", hex(i.addr)),
                ("b", Json::str(bytes_hex(&b[off..off + i.len as usize]))),
                ("t", Json::str(i.to_string())),
                ("at", Json::str(here)),
                ("note", Json::str(note)),
            ]));
            off += i.len as usize;
        }
        obj(vec![("addr", hex(at)), ("rows", Json::Array(rows))])
    }

    /// Words of memory with what each might be: for the stack and the dump
    /// shown as addresses.
    pub fn pointers(&mut self, at: u64, count: usize) -> Json {
        let w = self.word() as u64;
        let mut rows = Vec::new();
        for k in 0..count.clamp(1, 4096) as u64 {
            let p = at.wrapping_add(k * w);
            let Some(v) = self.pointer(p) else {
                rows.push(obj(vec![("addr", hex(p)), ("value", Json::Null)]));
                continue;
            };
            let note = if v < 0x1000 {
                String::new()
            } else {
                self.describe_value(v)
            };
            rows.push(obj(vec![
                ("addr", hex(p)),
                ("value", hex(v)),
                ("note", Json::str(note)),
            ]));
        }
        obj(vec![("addr", hex(at)), ("rows", Json::Array(rows))])
    }

    // ---- registers ----

    /// Every register: the general ones, flags, and on a live process every
    /// one the server describes (x87, SSE, AVX, NEON).
    pub fn all_registers(&mut self) -> Json {
        let mut rows: Vec<Json> = Vec::new();
        let row = |name: &str, size: usize, value: String, group: &str| {
            obj(vec![
                ("name", Json::str(name.to_string())),
                ("size", Json::U64(size as u64)),
                ("value", Json::str(value)),
                ("group", Json::str(group.to_string())),
            ])
        };
        let (regs, pc) = self.registers();
        let word = self.word();
        if let Some(m) = &self.machine {
            for (n, v) in names(self.arch).iter().zip(regs) {
                rows.push(row(n, word, format!("0x{v:x}"), "general"));
            }
            rows.push(row(
                if self.arch == Arch::AArch64 {
                    "pc"
                } else {
                    "rip"
                },
                word,
                format!("0x{pc:x}"),
                "general",
            ));
            let vec: Vec<u128> = m.vectors.to_vec();
            let f = self.flags_value();
            rows.push(row(
                if self.arch == Arch::AArch64 {
                    "cpsr"
                } else {
                    "rflags"
                },
                4,
                format!("0x{f:x}"),
                "flags",
            ));
            let (prefix, count) = if self.arch == Arch::AArch64 {
                ("v", 32)
            } else {
                ("xmm", 16)
            };
            for (k, v) in vec.iter().take(count).enumerate() {
                rows.push(row(
                    &format!("{prefix}{k}"),
                    16,
                    format!("0x{v:032x}"),
                    "vector",
                ));
            }
            return obj(vec![("rows", Json::Array(rows))]);
        }
        #[cfg(not(target_family = "wasm"))]
        if self.live.is_some() {
            self.sync().ok();
            let list = self.with_gdb(|r| {
                r.register_list()
                    .into_iter()
                    .map(|(n, size)| {
                        let b = r.register_bytes(&n).unwrap_or_default();
                        (n, size, b)
                    })
                    .collect::<Vec<_>>()
            });
            for (n, size, b) in list.unwrap_or_default() {
                let group = group_of(&n);
                let value: String = format!(
                    "0x{}",
                    b.iter()
                        .rev()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                );
                rows.push(row(&n, size, value, group));
            }
        }
        obj(vec![("rows", Json::Array(rows))])
    }

    /// Set a register that isn't a general one: vectors, flags.
    pub(super) fn set_other(&mut self, name: &str, v: u64) -> Result<(), String> {
        let arm = self.arch == Arch::AArch64;
        if let Some(m) = &mut self.machine {
            if matches!(name, "rflags" | "eflags" | "cpsr" | "nzcv" | "flags") {
                m.set_flags(v);
                return Ok(());
            }
            let n = name
                .strip_prefix("xmm")
                .or(name.strip_prefix('v').filter(|_| arm))
                .and_then(|n| n.parse::<usize>().ok())
                .filter(|&n| n < 32)
                .ok_or_else(|| format!("no register {name}"))?;
            m.vectors[n] = v as u128;
            return Ok(());
        }
        Err(format!("no register {name}"))
    }

    /// Set any register from a hex value of any width.
    pub fn set_wide(&mut self, name: &str, value: &str) -> Result<(), String> {
        let h = value.trim().trim_start_matches("0x");
        if h.len() <= 16 {
            let v = super::parse_number(value).ok_or("not a number")?;
            return self.set_register(name, v);
        }
        if h.len() > 128 || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
            return Err("give the value in hex, at most 64 bytes".into());
        }
        let padded = format!("{h:0>width$}", width = h.len().div_ceil(2) * 2);
        let mut b: Vec<u8> = (0..padded.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&padded[i..i + 2], 16).unwrap_or(0))
            .collect();
        b.reverse();
        if let Some(m) = &mut self.machine {
            let n = name
                .strip_prefix("xmm")
                .or(name.strip_prefix('v'))
                .and_then(|n| n.parse::<usize>().ok())
                .filter(|&n| n < 32)
                .ok_or_else(|| format!("{name} is not a vector register"))?;
            b.resize(16, 0);
            m.vectors[n] = u128::from_le_bytes(b.try_into().unwrap_or([0; 16]));
            return Ok(());
        }
        #[cfg(not(target_family = "wasm"))]
        if self.live.is_some() {
            self.sync()?;
            return self
                .with_gdb(|r| r.set_register_bytes(name, &b))
                .ok_or("no program")?;
        }
        Err("no program".into())
    }

    /// Flip one flag: `zf`, `cf`, `sf`, `of`, `pf`, `af`, `df`, `tf`, `if`,
    /// or on AArch64 `nf`, `zf`, `cf`, `vf`.
    pub fn flip_flag(&mut self, name: &str) -> Result<(), String> {
        let arm = self.arch == Arch::AArch64;
        let bit = match (name, arm) {
            ("cf", false) => 0,
            ("pf", false) => 2,
            ("af", false) => 4,
            ("zf", false) => 6,
            ("sf", false) => 7,
            ("tf", false) => 8,
            ("if", false) => 9,
            ("df", false) => 10,
            ("of", false) => 11,
            ("nf" | "sf", true) => 31,
            ("zf", true) => 30,
            ("cf", true) => 29,
            ("vf" | "of", true) => 28,
            _ => return Err(format!("no flag {name}")),
        };
        if self.machine.is_some() && !arm && matches!(bit, 2 | 4 | 8 | 9 | 10) {
            return Err(format!(
                "the emulator keeps only the sign, zero, carry and overflow flags, not {name}"
            ));
        }
        let f = self.flags_value() ^ (1 << bit);
        let reg = if arm {
            "cpsr"
        } else {
            flag_register(self.arch)
        };
        if let Some(m) = &mut self.machine {
            self.furthest = m.count;
            m.set_flags(f);
            return Ok(());
        }
        self.set_register(reg, f)
    }

    // ---- threads and libraries ----

    /// Threads, with names and where each is.
    pub fn thread_rows(&mut self) -> Json {
        #[cfg(not(target_family = "wasm"))]
        if self.machine.is_none() && self.live.is_some() {
            let arch = self.arch;
            let rows = self.with_gdb(|r| {
                let current = r.thread;
                r.threads()
                    .into_iter()
                    .map(|t| {
                        let name = r.thread_name(t);
                        let pc = r.register_of(t, counter(arch)).unwrap_or(0) as u64;
                        (t, name, pc, Some(t) == current, r.suspended.contains(&t))
                    })
                    .collect::<Vec<_>>()
            });
            // Other targets know their threads, not their names or where
            // each one is.
            let rows = match rows {
                Some(r) => r,
                None => self
                    .with_remote(|r| r.threads())
                    .unwrap_or_default()
                    .into_iter()
                    .map(|t| (t, String::new(), 0, false, false))
                    .collect(),
            };
            let rows: Vec<Json> = rows
                .into_iter()
                .map(|(t, name, pc, current, suspended)| {
                    let at = self.describe_value(pc);
                    obj(vec![
                        ("id", Json::U64(t)),
                        ("name", Json::str(name)),
                        ("pc", hex(pc)),
                        ("at", Json::str(at)),
                        ("current", Json::Bool(current)),
                        ("suspended", Json::Bool(suspended)),
                    ])
                })
                .collect();
            return obj(vec![
                ("live", Json::Bool(true)),
                ("rows", Json::Array(rows)),
            ]);
        }
        obj(vec![
            ("live", Json::Bool(false)),
            ("rows", Json::Array(vec![])),
        ])
    }

    /// Make a thread the one shown and stepped.
    pub fn switch_thread(&mut self, t: u64) -> Result<(), String> {
        #[cfg(not(target_family = "wasm"))]
        if self.machine.is_none() && self.live.is_some() {
            self.sync()?;
            self.with_gdb(|r| r.select(t)).ok_or("no program")??;
            self.before = vec![];
            self.reason = format!("thread {t}");
            return Ok(());
        }
        let _ = t;
        Err("emulation runs one thread".into())
    }

    /// Keep a thread stopped while the others run, or let it run again.
    pub fn suspend_thread(&mut self, t: u64, on: bool) -> Result<(), String> {
        #[cfg(not(target_family = "wasm"))]
        if self.machine.is_none() && self.live.is_some() {
            let known = self.with_gdb(|r| r.threads().contains(&t)).unwrap_or(false);
            if !known {
                return Err(format!("there is no thread {t}"));
            }
            self.with_gdb(|r| {
                if on {
                    r.suspended.insert(t);
                } else {
                    r.suspended.remove(&t);
                }
            });
            return Ok(());
        }
        let _ = (t, on);
        Err("emulation runs one thread".into())
    }

    /// Read a library's symbols from its file on disk, so addresses in it
    /// have names. Returns how many.
    #[cfg(not(target_family = "wasm"))]
    pub fn load_symbols(&mut self, which: &str) -> Result<usize, String> {
        let m = self
            .live
            .as_ref()
            .and_then(|l| {
                l.modules
                    .iter()
                    .find(|m| {
                        m.path == which
                            || m.path.rsplit('/').next() == Some(which)
                            || super::parse_number(which) == Some(m.base)
                    })
                    .cloned()
            })
            .ok_or_else(|| format!("no library {which:?} is loaded"))?;
        let bytes = std::fs::read(&m.path).map_err(|e| {
            format!(
                "{}: {e}. On macOS, system libraries are only in the shared cache, not as files",
                m.path
            )
        })?;
        let t = repx_core::triage(&bytes);
        let program = if t.detection.format == repx_core::Format::MachOFat {
            (0..t.detection.slices.len())
                .filter_map(|k| repx_core::parse::macho::parse_fat_slice(&bytes, k))
                .find(|p| p.arch == self.arch)
        } else {
            repx_core::parse::parse(&bytes)
        }
        .ok_or("not a library repX can read")?;
        // The file's lowest address is where the system put its start.
        let low = program
            .segments
            .iter()
            .filter(|s| s.vsize > 0 && s.name != "__PAGEZERO")
            .map(|s| s.vaddr)
            .min()
            .unwrap_or(0);
        let bias = m.base.wrapping_sub(low & !0xfff);
        let short = m.path.rsplit('/').next().unwrap_or(&m.path).to_string();
        let lib = short.split('.').next().unwrap_or(&short).to_string();
        let mut n = 0;
        for s in program
            .symbols
            .iter()
            .filter(|s| s.defined && s.value != 0 && !s.name.is_empty())
        {
            let at = s.value.wrapping_add(bias);
            let name = s
                .name
                .strip_prefix('_')
                .filter(|_| program.format == repx_core::Format::MachO)
                .unwrap_or(&s.name);
            self.x.symbols.insert(at, format!("{short}!{name}"));
            self.x.by_name.entry(name.to_string()).or_insert(at);
            self.x.by_name.insert(format!("{lib}!{name}"), at);
            self.x.by_name.insert(format!("{short}!{name}"), at);
            n += 1;
        }
        self.x.loaded.insert(m.path.clone());
        Ok(n)
    }

    /// A breakpoint on a library function by name: in the library where its
    /// symbols are known, else on the program's own stub for it.
    pub fn break_on_import(&mut self, name: &str, a: &Analysis) -> Result<String, String> {
        #[cfg(not(target_family = "wasm"))]
        if self.machine.is_none() && !self.x.by_name.contains_key(name) {
            // Libraries on disk are quick to read; try them all once.
            let paths: Vec<String> = self.live.as_ref().map_or(vec![], |l| {
                l.modules.iter().map(|m| m.path.clone()).collect()
            });
            for p in paths {
                if !self.x.loaded.contains(&p) && std::path::Path::new(&p).is_file() {
                    let _ = self.load_symbols(&p);
                }
                if self.x.by_name.contains_key(name) {
                    break;
                }
            }
        }
        if self.machine.is_none() {
            if let Some(&rt) = self.x.by_name.get(name) {
                let mut p = Point::new(Kind::Software, rt.wrapping_sub(self.slide), 0);
                p.name = name.into();
                self.add_point(p)?;
                return Ok(format!(
                    "{name} at 0x{rt:x} in {}",
                    self.x.symbolize(rt).unwrap_or_default()
                ));
            }
        }
        let plain = |n: &str| n.trim_start_matches('_').to_string();
        let stub = a
            .image
            .imports
            .iter()
            .filter(|(at, n)| plain(n) == plain(name) && a.image.is_code(**at))
            .map(|(at, _)| *at)
            .min()
            .or_else(|| a.image.imports.iter().filter(|(_, n)| plain(n) == plain(name)).map(|(at, _)| *at).min())
            .ok_or_else(|| format!("{name} is neither imported by this program nor in a library whose symbols are loaded"))?;
        let mut p = Point::new(Kind::Software, stub, 0);
        p.name = name.into();
        self.add_point(p)?;
        Ok(format!(
            "{name} at the program's own stub 0x{stub:x}, which catches the program's calls to it"
        ))
    }

    // ---- snapshots ----

    /// Registers and writable memory now.
    pub fn snapshot(&mut self) -> Snapshot {
        let mut s = Snapshot {
            registers: self.named_registers(),
            ..Snapshot::default()
        };
        let mut total = 0u64;
        for (at, size, w) in self.readable() {
            if !w || size > 64 << 20 || total + size > SNAPSHOT_LIMIT {
                continue;
            }
            let (b, missing) = self.read_range(at, size);
            if missing < size {
                total += size;
                s.memory.push((at, b));
            }
        }
        s
    }

    /// What changed since a snapshot: registers, and ranges of memory.
    pub fn diff(&mut self, old: &Snapshot) -> Json {
        let now: BTreeMap<String, u64> = self.named_registers().into_iter().collect();
        let regs: Vec<Json> = old
            .registers
            .iter()
            .filter(|(n, v)| now.get(n).is_some_and(|x| x != v))
            .map(|(n, v)| {
                obj(vec![
                    ("name", Json::str(n.clone())),
                    ("was", hex(*v)),
                    ("now", hex(now[n])),
                ])
            })
            .collect();
        let mut ranges: Vec<Json> = Vec::new();
        for (at, was) in &old.memory {
            if ranges.len() >= 1000 {
                break;
            }
            let (b, _) = self.read_range(*at, was.len() as u64);
            let mut k = 0;
            while k < b.len() && ranges.len() < 1000 {
                if b[k] == was[k] {
                    k += 1;
                    continue;
                }
                let start = k;
                while k < b.len() && b[k] != was[k] && k - start < 256 {
                    k += 1;
                }
                ranges.push(obj(vec![
                    ("addr", hex(at + start as u64)),
                    ("size", Json::U64((k - start) as u64)),
                    ("was", Json::str(bytes_hex(&was[start..k.min(start + 32)]))),
                    ("now", Json::str(bytes_hex(&b[start..k.min(start + 32)]))),
                ]));
            }
        }
        obj(vec![
            ("registers", Json::Array(regs)),
            ("memory", Json::Array(ranges)),
        ])
    }

    /// The decompiler's variables in the function at the program counter,
    /// with the values of those kept on the stack.
    pub fn locals(&mut self, a: &Analysis) -> Result<Json, String> {
        let pc = self.pc();
        let f = a
            .function_at(pc)
            .ok_or("the program counter isn't in this program's code")?
            .clone();
        let d = repx_core::decompile::decompile(a, &f);
        let entry = crate::frame::entry_offset(a, &f, pc)
            .map(|off| self.stack_pointer().wrapping_sub(off as u64));
        let mut rows = Vec::new();
        for v in &d.vars {
            let slot = v
                .key
                .strip_prefix("var_")
                .and_then(|h| i64::from_str_radix(h, 16).ok())
                .map(|n| -n)
                .or_else(|| {
                    v.key
                        .strip_prefix("arg_")
                        .and_then(|h| i64::from_str_radix(h, 16).ok())
                });
            let at = slot.zip(entry).map(|(o, e)| e.wrapping_add(o as u64));
            let size = sized(&v.ty, self.word());
            let value = at.and_then(|p| {
                let mut b = [0u8; 8];
                self.read(p, &mut b[..size]).then(|| u64::from_le_bytes(b))
            });
            rows.push(obj(vec![
                ("name", Json::str(v.name.clone())),
                ("type", Json::str(v.ty.clone())),
                ("param", Json::Bool(v.param)),
                (
                    "where",
                    Json::str(match (slot, at) {
                        (Some(_), Some(p)) => format!("0x{p:x}"),
                        (Some(o), None) => format!("stack {o:+}"),
                        _ => "a register".into(),
                    }),
                ),
                ("value", value.map_or(Json::Null, hex)),
            ]));
        }
        Ok(obj(vec![
            ("function", Json::str(f.name.clone())),
            ("frame", entry.map_or(Json::Null, hex)),
            ("rows", Json::Array(rows)),
        ]))
    }

    // ---- requests ----

    /// Requests beyond stepping; see the module's description.
    pub(super) fn more_request(&mut self, a: &Analysis, r: &Json) -> Result<Json, String> {
        let act = text(r, "act");
        match act {
            "point" => {
                let kind = Kind::parse(text(r, "kind")).ok_or("kind is one of software, hardware, write, read, access, library")?;
                let at = if kind == Kind::Library { 0 } else { self.address(r)? };
                let mut p = Point::new(kind, at, num(r, "size").unwrap_or(if kind.data() { self.word() as u64 } else { 0 }));
                p.edit(r)?;
                let on = p.enabled;
                let i = self.add_point(p.clone())?;
                // Already there: take the fields given.
                if self.points[i] != p {
                    let was = self.points[i].enabled;
                    self.points[i].edit(r)?;
                    self.points[i].enabled = was;
                    self.enable_point(i, on)?;
                }
            }
            "point-edit" => {
                let i = self.find_point(r)?;
                let was = self.points[i].enabled;
                let mut p = self.points[i].clone();
                p.edit(r)?;
                let on = p.enabled;
                p.enabled = was;
                self.points[i] = p;
                self.enable_point(i, on)?;
            }
            "point-remove" => {
                let i = self.find_point(r)?;
                self.remove_point(i)?;
            }
            "points-enable" => {
                let on = flag(r, "on").unwrap_or(true);
                for i in 0..self.points.len() {
                    self.enable_point(i, on)?;
                }
            }
            "points-clear" => {
                while !self.points.is_empty() {
                    self.remove_point(self.points.len() - 1)?;
                }
            }
            "point-import" => {
                let said = self.break_on_import(text(r, "name").trim(), a)?;
                self.x.log(format!("breakpoint on {said}"));
            }
            "step-n" => self.trace(false, "", "", num(r, "count")?.clamp(1, 100_000_000))?,
            "trace" => self.trace(
                flag(r, "over").unwrap_or(false),
                text(r, "until"),
                text(r, "log"),
                num(r, "max").unwrap_or(100_000).clamp(1, 100_000_000),
            )?,
            "until" => {
                let e = text(r, "expr");
                if e.trim().is_empty() {
                    return Err("give a condition to run until".into());
                }
                self.trace(false, e, "", num(r, "max").unwrap_or(10_000_000))?
            }
            "skip" => self.skip()?,
            "origin" => self.origin(num(r, "addr")?)?,
            "user" => self.run_to_user(a)?,
            "restart" => self.restart(a)?,
            #[cfg(not(target_family = "wasm"))]
            "detach" => self.detach()?,
            "record" => {
                self.x.recording = flag(r, "on").unwrap_or(!self.x.recording);
            }
            "coverage" => {
                if flag(r, "clear") == Some(true) {
                    self.x.covered.clear();
                }
                let slide = self.slide;
                let (inside, outside): (Vec<u64>, Vec<u64>) = self
                    .x
                    .covered
                    .iter()
                    .map(|c| c.wrapping_sub(slide))
                    .partition(|c| a.image.is_code(*c));
                return Ok(obj(vec![
                    ("rows", Json::Array(inside.into_iter().take(1_000_000).map(hex).collect())),
                    ("outside", Json::U64(outside.len() as u64)),
                ]));
            }
            "memmap" => return Ok(self.memory_map(a)),
            "read" => {
                let (b, missing) = self.read_range(num(r, "addr")?, num(r, "len")?.min(16 << 20));
                return Ok(obj(vec![
                    ("addr", hex(num(r, "addr")?)),
                    ("bytes", Json::str(bytes_hex(&b))),
                    ("missing", Json::U64(missing)),
                ]));
            }
            "fill" => {
                let with = parse_pattern(text(r, "with"))?;
                let with: Option<Vec<u8>> = with.into_iter().collect();
                self.fill(num(r, "addr")?, num(r, "len")?, &with.ok_or("fill with known bytes, not ??")?)?;
            }
            "find" => {
                let pat = parse_pattern(text(r, "pattern"))?;
                let scope = match (num(r, "addr"), num(r, "len")) {
                    (Ok(a), Ok(n)) => Some((a, n)),
                    _ => None,
                };
                let (rows, note) = self.find(&pat, scope, text(r, "in") == "modules", num(r, "limit").unwrap_or(1000).clamp(1, 100_000) as usize);
                let rows: Vec<Json> = rows
                    .into_iter()
                    .map(|at| {
                        let what = self.describe_value(at);
                        obj(vec![("addr", hex(at)), ("at", Json::str(what))])
                    })
                    .collect();
                return Ok(obj(vec![("rows", Json::Array(rows)), ("note", Json::str(note))]));
            }
            "alloc" => {
                let at = self.allocate(num(r, "size")?, if text(r, "perms").is_empty() { "rw" } else { text(r, "perms") })?;
                self.x.log(format!("allocated 0x{at:x}"));
                return Ok(obj(vec![("addr", hex(at))]));
            }
            "free" => self.free(num(r, "addr")?)?,
            "protect" => {
                return Err("changing protection needs code run in the process; the gdb remote protocol has no request for it, so repX doesn't fake one".into())
            }
            "disasm" => {
                let at = self.address(r)?;
                return Ok(self.disassemble(at, num(r, "count").unwrap_or(32) as usize));
            }
            "pointers" => {
                let at = self.address(r)?;
                return Ok(self.pointers(at, num(r, "count").unwrap_or(64) as usize));
            }
            "eval" => {
                let v = self.eval(text(r, "expr"))?;
                let note = self.describe_value(v);
                return Ok(obj(vec![
                    ("value", hex(v)),
                    ("decimal", Json::str((v as i64).to_string())),
                    ("note", Json::str(note)),
                ]));
            }
            "registers" => return Ok(self.all_registers()),
            "set-wide" => self.set_wide(text(r, "register"), text(r, "value"))?,
            "flag" => self.flip_flag(text(r, "name"))?,
            "thread" => self.switch_thread(num(r, "id")?)?,
            "suspend" => self.suspend_thread(num(r, "id")?, true)?,
            "resume" => self.suspend_thread(num(r, "id")?, false)?,
            "kill-thread" => {
                return Err("the gdb remote protocol has no request to end one thread; suspend it instead".into())
            }
            #[cfg(not(target_family = "wasm"))]
            "symbols" => {
                let n = self.load_symbols(text(r, "module"))?;
                self.x.log(format!("{n} symbols from {}", text(r, "module")));
            }
            "handles" => return self.handle_rows(),
            "locals" => return self.locals(a),
            "events" => {
                if let Some(b) = flag(r, "entry") {
                    self.x.events.entry = b;
                }
                if let Some(b) = flag(r, "library") {
                    self.x.events.library = b;
                    #[cfg(not(target_family = "wasm"))]
                    self.hook_libraries()?;
                }
                if let Some(b) = flag(r, "thread") {
                    #[cfg(not(target_family = "wasm"))]
                    if self.live.is_some() && self.machine.is_none() {
                        let ok = self.with_gdb(|r| r.thread_events(b)).unwrap_or(false);
                        if !ok && b {
                            return Err("this debug server can't report new threads (Apple's can't; gdbserver can)".into());
                        }
                    }
                    self.x.events.thread = b;
                }
            }
            "signals" => {
                if let Ok(s) = num(r, "signal") {
                    let s = s.min(255) as u8;
                    let (mut stop, mut pass) = self.x.policy(s);
                    stop = flag(r, "stop").unwrap_or(stop);
                    pass = flag(r, "pass").unwrap_or(pass);
                    self.x.policy.insert(s, (stop, pass));
                    #[cfg(not(target_family = "wasm"))]
                    {
                        let quiet: Vec<u8> = (1..64u8).filter(|&s| matches!(self.x.policy(s), (false, true))).collect();
                        // A server that takes the list passes them without
                        // telling repX, so say so here.
                        let handed = self.with_gdb(|r| r.pass_signals(&quiet)).unwrap_or(false);
                        if handed && !stop && pass {
                            self.x.log(format!(
                                "{} passed by the debug server itself, without stopping",
                                signal_name(s)
                            ));
                        }
                    }
                }
                let rows: Vec<Json> = (1..32u8)
                    .map(|s| {
                        let (stop, pass) = self.x.policy(s);
                        obj(vec![
                            ("signal", Json::U64(s as u64)),
                            ("name", Json::str(signal_name(s))),
                            ("stop", Json::Bool(stop)),
                            ("pass", Json::Bool(pass)),
                        ])
                    })
                    .collect();
                return Ok(obj(vec![("rows", Json::Array(rows))]));
            }
            "snapshot" => {
                let s = self.snapshot();
                let bytes: usize = s.memory.iter().map(|m| m.1.len()).sum();
                self.x.snapshots.push(s);
                self.x.log(format!("snapshot {} taken: {} ranges, {bytes} bytes", self.x.snapshots.len(), self.x.snapshots.last().map_or(0, |s| s.memory.len())));
            }
            "snapshot-diff" => {
                let k = num(r, "id").unwrap_or(self.x.snapshots.len() as u64);
                let s = self
                    .x
                    .snapshots
                    .get((k as usize).wrapping_sub(1))
                    .cloned()
                    .ok_or("take a snapshot first")?;
                return Ok(self.diff(&s));
            }
            "snapshot-bytes" => {
                let k = num(r, "id").unwrap_or(self.x.snapshots.len() as u64);
                let s = self.x.snapshots.get((k as usize).wrapping_sub(1)).ok_or("take a snapshot first")?;
                return Ok(obj(vec![("bytes", Json::str(bytes_hex(&s.to_bytes())))]));
            }
            "command" => {
                let line = text(r, "line").to_string();
                self.x.log(format!("> {line}"));
                match self.command(Some(a), &line) {
                    Ok(said) if !said.is_empty() => self.x.log(said),
                    Ok(_) => {}
                    Err(e) => {
                        self.x.log(format!("error: {e}"));
                        return Err(e);
                    }
                }
            }
            other => return Err(format!("the debugger has no {other:?}")),
        }
        Ok(self.state(a))
    }

    /// `addr` as a number, or `expr` worked out.
    fn address(&mut self, r: &Json) -> Result<u64, String> {
        if let Ok(a) = num(r, "addr") {
            return Ok(a);
        }
        let e = text(r, "expr");
        if e.is_empty() {
            return Err("addr is missing".into());
        }
        self.eval(e)
    }

    fn handle_rows(&mut self) -> Result<Json, String> {
        #[cfg(not(target_family = "wasm"))]
        if self.machine.is_none() && self.live.is_some() {
            let local = self.with_gdb(|r| r.local()).unwrap_or(false);
            let pid = self
                .pid()
                .filter(|_| local)
                .ok_or("handles can be listed only for a process on this computer")?;
            let rows: Vec<Json> = crate::system::handles(pid as u32)
                .into_iter()
                .map(|h| {
                    obj(vec![
                        ("fd", Json::U64(h.fd as u64)),
                        ("kind", Json::str(h.kind)),
                        ("name", Json::str(h.name)),
                    ])
                })
                .collect();
            return Ok(obj(vec![
                ("pid", Json::U64(pid)),
                ("rows", Json::Array(rows)),
            ]));
        }
        Err("an emulated program has no handles; start the program to see its open files".into())
    }

    // ---- the command line ----

    /// Carry out debugger commands, as typed at x64dbg's command bar, and
    /// say what happened. Several may be separated by `;`. Addresses are the
    /// process's; `$slide` is how far the program was moved from the file's.
    pub fn command(&mut self, a: Option<&Analysis>, line: &str) -> Result<String, String> {
        let mut said = Vec::new();
        for c in line.split(';').map(str::trim).filter(|c| !c.is_empty()) {
            let s = self.one_command(a, c)?;
            if !s.is_empty() {
                said.push(s);
            }
        }
        Ok(said.join("\n"))
    }

    fn one_command(&mut self, a: Option<&Analysis>, c: &str) -> Result<String, String> {
        let (word, rest) = c.split_once(char::is_whitespace).unwrap_or((c, ""));
        let rest = rest.trim();
        let args: Vec<&str> = rest
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let need_a = || {
            a.ok_or(
                "this command needs the open file; use it from the command line, not a breakpoint",
            )
        };
        let at = |s: &mut Session, k: usize| -> Result<u64, String> {
            s.eval(args.get(k).copied().ok_or("give an address")?)
        };
        let point_at = |s: &mut Session, rt: u64| -> Result<usize, String> {
            let file = rt.wrapping_sub(s.slide);
            s.points
                .iter()
                .position(|p| (p.kind.code() && p.at == file) || (p.kind.data() && p.at == rt))
                .ok_or_else(|| format!("there is no breakpoint at 0x{rt:x}"))
        };
        // `rax = 5` and `rax=rax+1`
        if let Some((l, r)) = c.split_once('=').filter(|(l, r)| {
            !l.is_empty()
                && !r.starts_with('=')
                && !l.ends_with(['!', '<', '>', '='])
                && l.trim().chars().all(|c| c.is_ascii_alphanumeric())
        }) {
            let name = l.trim().to_ascii_lowercase();
            let v = self.eval(r)?;
            self.set_register(&name, v)?;
            return Ok(format!("{name} = 0x{v:x}"));
        }
        match word.to_ascii_lowercase().as_str() {
            "help" | "?" if rest.is_empty() => Ok(COMMANDS.into()),
            "?" | "eval" | "print" | "calc" => {
                let v = self.eval(rest)?;
                let d = self.describe_value(v);
                Ok(format!(
                    "0x{v:x} = {}{}",
                    v as i64,
                    if d.is_empty() {
                        String::new()
                    } else {
                        format!("  {d}")
                    }
                ))
            }
            "log" => Ok(expr::interpolate(rest, &mut View(self))),
            "bp" | "bpx" | "break" => {
                let rt = at(self, 0)?;
                let mut p = Point::new(Kind::Software, rt.wrapping_sub(self.slide), 0);
                if let Some(cond) = args.get(1) {
                    p.condition = cond.to_string();
                }
                let i = self.add_point(p)?;
                Ok(format!("breakpoint {i} at 0x{rt:x}"))
            }
            "bph" | "bphws" => {
                let rt = at(self, 0)?;
                let kind = Kind::parse(args.get(1).copied().unwrap_or("x"))
                    .ok_or("the kind is r, w, a or x")?;
                let size = args
                    .get(2)
                    .and_then(|s| super::parse_number(s))
                    .unwrap_or(if kind.data() { 1 } else { 0 });
                let at = if kind.code() {
                    rt.wrapping_sub(self.slide)
                } else {
                    rt
                };
                let i = self.add_point(Point::new(
                    if kind == Kind::Software {
                        Kind::Hardware
                    } else {
                        kind
                    },
                    at,
                    size,
                ))?;
                Ok(format!("hardware breakpoint {i} at 0x{rt:x}"))
            }
            "bpm" | "watch" => {
                let rt = at(self, 0)?;
                let size = args
                    .get(1)
                    .and_then(|s| super::parse_number(s))
                    .unwrap_or(1);
                let kind = Kind::parse(args.get(2).copied().unwrap_or("w"))
                    .filter(|k| k.data())
                    .ok_or("the kind is r, w or a")?;
                let i = self.add_point(Point::new(kind, rt, size))?;
                Ok(format!("memory breakpoint {i} on {size} bytes at 0x{rt:x}"))
            }
            "bpdll" | "bpl" => {
                if rest.is_empty() {
                    return Err("name the library".into());
                }
                let mut p = Point::new(Kind::Library, 0, 0);
                p.name = rest.into();
                let i = self.add_point(p)?;
                Ok(format!("breakpoint {i} when {rest} loads"))
            }
            "bpimport" | "bpi" => Ok(format!(
                "breakpoint on {}",
                self.break_on_import(rest, need_a()?)?
            )),
            "bc" | "bpc" | "delete" => {
                if rest.is_empty() {
                    while !self.points.is_empty() {
                        self.remove_point(self.points.len() - 1)?;
                    }
                    return Ok("all breakpoints removed".into());
                }
                let rt = at(self, 0)?;
                let i = point_at(self, rt)?;
                self.remove_point(i)?;
                Ok(format!("removed the breakpoint at 0x{rt:x}"))
            }
            w @ ("bpe" | "bpd" | "enable" | "disable") => {
                let on = matches!(w, "bpe" | "enable");
                if rest.is_empty() {
                    for i in 0..self.points.len() {
                        self.enable_point(i, on)?;
                    }
                    return Ok(format!(
                        "all breakpoints {}",
                        if on { "enabled" } else { "disabled" }
                    ));
                }
                let rt = at(self, 0)?;
                let i = point_at(self, rt)?;
                self.enable_point(i, on)?;
                Ok(String::new())
            }
            w @ ("bpcond" | "bplog" | "bpcmd" | "bpafter" | "bponce") => {
                let rt = at(self, 0)?;
                let i = point_at(self, rt)?;
                let value = rest.split_once(',').map_or("", |x| x.1).trim().to_string();
                let p = &mut self.points[i];
                match w {
                    "bpcond" => p.condition = value,
                    "bplog" => p.log = value,
                    "bpcmd" => p.command = value,
                    "bpafter" => p.after = super::parse_number(&value).ok_or("give a number")?,
                    _ => p.once = !p.once,
                }
                Ok(String::new())
            }
            "bplist" | "points" => Ok(self
                .points
                .iter()
                .enumerate()
                .map(|(i, p)| {
                    format!(
                        "{i}: {} 0x{:x}{}{} hits {}{}",
                        p.kind.name(),
                        p.at,
                        if p.enabled { "" } else { " (disabled)" },
                        if p.condition.is_empty() {
                            String::new()
                        } else {
                            format!(" if {}", p.condition)
                        },
                        p.hits,
                        if p.name.is_empty() {
                            String::new()
                        } else {
                            format!(" {}", p.name)
                        }
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")),
            "run" | "go" | "g" | "erun" => self.go().map(|_| String::new()),
            "pause" => self.pause().map(|_| String::new()),
            "sti" | "step" | "stepinto" => {
                match args.first().and_then(|n| super::parse_number(n)) {
                    Some(n) if n > 1 => self.trace(false, "", "", n).map(|_| String::new()),
                    _ => self.step().map(|_| String::new()),
                }
            }
            "sto" | "over" | "stepover" => self.over().map(|_| String::new()),
            "rtr" | "out" => self.out(need_a()?).map(|_| String::new()),
            "rtu" => self.run_to_user(need_a()?).map(|_| String::new()),
            "skip" => self.skip().map(|_| self.reason.clone()),
            "origin" | "setip" => {
                let rt = at(self, 0)?;
                self.origin(rt.wrapping_sub(self.slide))?;
                Ok(String::new())
            }
            w @ ("tracein" | "traceinto" | "ticnd" | "traceover" | "tocnd" | "rununtil") => {
                let over = matches!(w, "traceover" | "tocnd");
                let cond = args.first().copied().unwrap_or("");
                let max = args
                    .get(1)
                    .and_then(|s| super::parse_number(s))
                    .unwrap_or(100_000);
                self.trace(over, cond, "", max).map(|_| String::new())
            }
            "tracerecord" | "record" => {
                self.x.recording = !matches!(rest, "off" | "0");
                Ok(format!(
                    "trace record {}",
                    if self.x.recording { "on" } else { "off" }
                ))
            }
            "set" | "mov" => {
                let (name, v) = rest
                    .split_once([' ', ','])
                    .ok_or("usage: set REGISTER VALUE")?;
                let v = self.eval(v)?;
                self.set_register(name.trim(), v)?;
                Ok(String::new())
            }
            "fill" | "memset" => {
                let (addr, len) = (
                    at(self, 0)?,
                    self.eval(args.get(1).copied().ok_or("give a length")?)?,
                );
                let b = args.get(2).map_or(Ok(0), |v| self.eval(v))? as u8;
                self.fill(addr, len, &[b])?;
                Ok(format!("filled {len} bytes at 0x{addr:x} with 0x{b:02x}"))
            }
            "write" => {
                let addr = at(self, 0)?;
                let pat = parse_pattern(rest.split_once(',').map_or("", |x| x.1))?;
                let b: Option<Vec<u8>> = pat.into_iter().collect();
                self.write(addr, &b.ok_or("write known bytes, not ??")?)?;
                Ok(String::new())
            }
            "find" | "findall" => {
                let (scope, pat) = match args.as_slice() {
                    [addr, len, pat] => (Some((self.eval(addr)?, self.eval(len)?)), *pat),
                    _ => (None, rest),
                };
                let (rows, note) = self.find(&parse_pattern(pat)?, scope, false, 50);
                Ok(rows
                    .iter()
                    .map(|r| format!("0x{r:x}"))
                    .chain([format!("{} found; {note}", rows.len())])
                    .collect::<Vec<_>>()
                    .join("\n"))
            }
            "alloc" => {
                let size = args.first().map_or(Ok(4096), |s| self.eval(s))?;
                let a = self.allocate(size, "rwx")?;
                Ok(format!("0x{a:x}"))
            }
            "free" => {
                let a = at(self, 0)?;
                self.free(a)?;
                Ok(String::new())
            }
            #[cfg(not(target_family = "wasm"))]
            "savedata" => {
                let (path, addr, len) = match args.as_slice() {
                    [p, a, l] => (*p, self.eval(a)?, self.eval(l)?),
                    _ => return Err("usage: savedata FILE, ADDR, LEN".into()),
                };
                let (b, missing) = self.read_range(addr, len);
                std::fs::write(path, &b).map_err(|e| format!("{path}: {e}"))?;
                Ok(format!(
                    "wrote {} bytes to {path}{}",
                    b.len(),
                    if missing > 0 {
                        format!(" ({missing} unreadable, written as zero)")
                    } else {
                        String::new()
                    }
                ))
            }
            #[cfg(not(target_family = "wasm"))]
            "loaddata" => {
                let (path, addr) = match args.as_slice() {
                    [p, a] => (*p, self.eval(a)?),
                    _ => return Err("usage: loaddata FILE, ADDR".into()),
                };
                let b = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
                if b.len() > 16 << 20 {
                    return Err("at most 16 MB".into());
                }
                self.write(addr, &b)?;
                Ok(format!("wrote {} bytes at 0x{addr:x}", b.len()))
            }
            "dump" | "d" | "db" => {
                let addr = at(self, 0)?;
                let (b, _) = self.read_range(addr, 64);
                Ok(b.chunks(16)
                    .enumerate()
                    .map(|(k, r)| {
                        format!(
                            "{:x}  {}",
                            addr + k as u64 * 16,
                            r.iter()
                                .map(|b| format!("{b:02x}"))
                                .collect::<Vec<_>>()
                                .join(" ")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n"))
            }
            "dis" | "u" | "disasm" => {
                let addr = if args.is_empty() {
                    self.registers().1
                } else {
                    at(self, 0)?
                };
                let j = self.disassemble(addr, 8);
                Ok(j.get("rows")
                    .and_then(Json::as_array)
                    .unwrap_or(&[])
                    .iter()
                    .map(|r| format!("{}  {}", text(r, "a"), text(r, "t")))
                    .collect::<Vec<_>>()
                    .join("\n"))
            }
            "thread" | "switchthread" => {
                let t = at(self, 0)?;
                self.switch_thread(t)?;
                Ok(String::new())
            }
            "suspendthread" | "suspend" => {
                let t = at(self, 0)?;
                self.suspend_thread(t, true).map(|_| String::new())
            }
            "resumethread" | "resume" => {
                let t = at(self, 0)?;
                self.suspend_thread(t, false).map(|_| String::new())
            }
            #[cfg(not(target_family = "wasm"))]
            "symbols" | "loadsym" => Ok(format!("{} symbols", self.load_symbols(rest)?)),
            #[cfg(not(target_family = "wasm"))]
            "detach" => self.detach().map(|_| self.reason.clone()),
            "snapshot" => {
                let s = self.snapshot();
                #[cfg(not(target_family = "wasm"))]
                if !rest.is_empty() {
                    std::fs::write(rest, s.to_bytes()).map_err(|e| format!("{rest}: {e}"))?;
                }
                self.x.snapshots.push(s);
                Ok(format!("snapshot {}", self.x.snapshots.len()))
            }
            "diff" => {
                #[cfg(not(target_family = "wasm"))]
                let s = if rest.is_empty() {
                    self.x.snapshots.last().cloned()
                } else {
                    Snapshot::from_bytes(&std::fs::read(rest).map_err(|e| format!("{rest}: {e}"))?)
                };
                #[cfg(target_family = "wasm")]
                let s = self.x.snapshots.last().cloned();
                let s = s.ok_or("no snapshot to compare with")?;
                let d = self.diff(&s);
                let regs = d
                    .get("registers")
                    .and_then(Json::as_array)
                    .unwrap_or(&[])
                    .iter()
                    .map(|r| {
                        format!(
                            "{} {} -> {}",
                            text(r, "name"),
                            text(r, "was"),
                            text(r, "now")
                        )
                    });
                let mem = d
                    .get("memory")
                    .and_then(Json::as_array)
                    .unwrap_or(&[])
                    .iter()
                    .map(|r| {
                        format!(
                            "{} {} bytes: {} -> {}",
                            text(r, "addr"),
                            r.get("size").and_then(Json::as_u64).unwrap_or(0),
                            text(r, "was"),
                            text(r, "now")
                        )
                    });
                let all: Vec<String> = regs.chain(mem).collect();
                Ok(if all.is_empty() {
                    "nothing changed".into()
                } else {
                    all.join("\n")
                })
            }
            "signal" => {
                let s = at(self, 0)? as u8;
                let mut p = self.x.policy(s);
                for w in rest.split(|c: char| c == ',' || c.is_whitespace()).skip(1) {
                    match w {
                        "stop" => p.0 = true,
                        "nostop" => p.0 = false,
                        "pass" => p.1 = true,
                        "nopass" => p.1 = false,
                        _ => {}
                    }
                }
                self.x.policy.insert(s, p);
                Ok(format!(
                    "{}: {}, {}",
                    signal_name(s),
                    if p.0 { "stop" } else { "don't stop" },
                    if p.1 { "pass" } else { "don't pass" }
                ))
            }
            other => Err(format!("no command {other:?}; type help")),
        }
    }
}

/// Bytes a declared type takes, for showing a local; a pointer if unknown.
fn sized(ty: &str, word: usize) -> usize {
    let t = ty.trim();
    if t.ends_with('*') {
        return word;
    }
    match t
        .trim_start_matches("unsigned ")
        .trim_start_matches("signed ")
    {
        "char" | "i8" | "u8" | "bool" | "_Bool" => 1,
        "short" | "i16" | "u16" => 2,
        "int" | "i32" | "u32" | "float" | "f32" => 4,
        "long long" | "i64" | "u64" | "double" | "f64" | "size_t" => 8,
        "long" => word,
        _ => word,
    }
}

#[cfg(not(target_family = "wasm"))]
fn group_of(n: &str) -> &'static str {
    if n.starts_with("st")
        || n.starts_with("fp") && n.len() > 2 && n != "fp"
        || matches!(
            n,
            "fctrl"
                | "fstat"
                | "ftag"
                | "fiseg"
                | "fioff"
                | "foseg"
                | "fooff"
                | "fop"
                | "fcw"
                | "fsw"
                | "ftw"
                | "fpsr"
                | "fpcr"
        )
    {
        "fpu"
    } else if n.starts_with("xmm")
        || n.starts_with("ymm")
        || n.starts_with("zmm")
        || n.starts_with('v') && n[1..].parse::<u8>().is_ok()
        || n.starts_with('d') && n[1..].parse::<u8>().is_ok()
        || n.starts_with('s') && n[1..].parse::<u8>().is_ok()
        || n.starts_with('q') && n[1..].parse::<u8>().is_ok()
        || n == "mxcsr"
    {
        "vector"
    } else if matches!(n, "rflags" | "eflags" | "cpsr" | "fpsr") {
        "flags"
    } else if n.ends_with("base") || matches!(n, "cs" | "ss" | "ds" | "es" | "fs" | "gs") {
        "segment"
    } else {
        "general"
    }
}

const COMMANDS: &str = "\
bp ADDR[, COND]        breakpoint             bph ADDR[, r|w|a|x[, SIZE]]  hardware
bpm ADDR[, SIZE[, r|w|a]]  memory range       bpdll NAME    when a library loads
bpimport NAME          on a library function  bc [ADDR]     remove (all)
bpe/bpd [ADDR]         enable/disable (all)   bplist        list them
bpcond/bplog/bpcmd/bpafter ADDR, TEXT         bponce ADDR   one-shot
run  pause  sti [N]  sto  rtr  rtu  skip  origin ADDR
tracein COND[, MAX]  traceover COND[, MAX]  rununtil COND  tracerecord on|off
REG = EXPR  set REG EXPR  ? EXPR  log TEXT with {expr}
dump ADDR  dis [ADDR]  write ADDR, BYTES  fill ADDR, LEN[, BYTE]  find [ADDR, LEN,] PATTERN
alloc [SIZE]  free ADDR  savedata FILE, ADDR, LEN  loaddata FILE, ADDR
thread ID  suspend ID  resume ID  symbols LIBRARY  detach
snapshot [FILE]  diff [FILE]  signal N[, stop|nostop][, pass|nopass]
Addresses are the process's; $slide is how far the program moved from the file's.
Variables: $hits $count $pid $tid $sp $result $slide";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns_and_snapshots_round_trip() {
        assert_eq!(
            parse_pattern("48 8b ?? 05").unwrap(),
            vec![Some(0x48), Some(0x8b), None, Some(5)]
        );
        assert_eq!(parse_pattern("488b??05").unwrap().len(), 4);
        assert_eq!(
            parse_pattern("\"hi\"").unwrap(),
            vec![Some(b'h'), Some(b'i')]
        );
        for bad in ["", "??", "4", "zz", "\"\""] {
            assert!(parse_pattern(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            matches(b"xxhixhi", &parse_pattern("\"hi\"").unwrap()),
            vec![2, 5]
        );
        assert_eq!(
            matches(b"ab", &parse_pattern("61 ?? 63").unwrap()),
            Vec::<usize>::new()
        );
        let s = Snapshot {
            registers: vec![("rax".into(), 5), ("pc".into(), 0x1000)],
            memory: vec![(0x2000, vec![1, 2, 3]), (0x3000, vec![])],
        };
        let b = s.to_bytes();
        assert_eq!(Snapshot::from_bytes(&b), Some(s));
        assert_eq!(Snapshot::from_bytes(&b[..b.len() - 1]), None, "cut short");
        assert_eq!(Snapshot::from_bytes(b"not one"), None);
        assert_eq!(signal_name(11), "SIGSEGV");
        assert_eq!(signal_name(99), "signal 99");
        assert_eq!(
            default_policy(14),
            (false, true),
            "timers go to the program"
        );
        assert_eq!(default_policy(11), (true, true));
    }
}
