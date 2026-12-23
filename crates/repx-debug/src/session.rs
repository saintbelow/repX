//! One debugging session, whichever engine runs it.
//!
//! Addresses in this interface are the file's own, as shown in listings. The
//! difference from where a live process was loaded is applied here.

use crate::points::{Kind, Point};
use repx_core::analysis::Analysis;
use repx_core::disasm::{self, Flow};
use repx_core::emulate::{Machine, Stop, EXIT};
use repx_core::{Arch, Json};
use std::collections::BTreeMap;
use std::time::Duration;
#[cfg(not(target_family = "wasm"))]
use std::time::Instant;

#[cfg(not(target_family = "wasm"))]
use crate::remote::Remote;
#[cfg(not(target_family = "wasm"))]
use crate::target::{Halt, Module, Target};
#[cfg(not(target_family = "wasm"))]
use std::sync::{Arc, Mutex};

mod more;
pub use more::Snapshot;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Stopped,
    Running,
    Ended,
}

#[cfg(not(target_family = "wasm"))]
struct Live {
    remote: Arc<Mutex<Box<dyn Target>>>,
    modules: Vec<Module>,
    /// The stopped process one or more steps ahead: worked out here, not yet
    /// written back.
    shadow: Option<Machine>,
    /// Memory the shadow wrote: start and size.
    written: Vec<(u64, u8)>,
    /// Steps taken since the process itself last moved.
    ahead: u32,
}

/// Steps worked out here before the CPU takes one, so that memory shared with
/// other processes is looked at again.
#[cfg(not(target_family = "wasm"))]
const AHEAD: u32 = 256;

pub struct Session {
    pub arch: Arch,
    /// Runtime address minus file address.
    slide: u64,
    machine: Option<Machine>,
    #[cfg(not(target_family = "wasm"))]
    live: Option<Live>,
    pub status: Status,
    pub reason: String,
    /// Breakpoints of every kind, in the order they were made.
    points: Vec<Point>,
    /// Everything beyond stepping: logs, traces, events, symbols.
    x: more::Extra,
    /// Temporary stop for step-over, step-out and run-to: the file address,
    /// and the stack depth it must have returned to.
    goal: Option<(u64, u64)>,
    before: Vec<(String, u64)>,
    output: String,
    /// A library function the emulator stopped at.
    wants: Option<String>,
    /// The most instructions an emulated run has reached.
    furthest: u64,
    /// Work out steps of a live process here where the result is certain.
    /// Otherwise the CPU takes every step.
    pub quick: bool,
    /// Time the last command took, for display.
    took: Duration,
}

/// WebAssembly has no clock, so there one slice is one burst of instructions.
#[cfg(target_family = "wasm")]
#[derive(Clone, Copy)]
struct Instant;

#[cfg(target_family = "wasm")]
impl Instant {
    fn now() -> Instant {
        Instant
    }
    fn elapsed(&self) -> Duration {
        SLICE
    }
}

/// How long one call may keep a program running before reporting back.
const SLICE: Duration = Duration::from_millis(40);

fn names(arch: Arch) -> Vec<String> {
    match arch {
        Arch::AArch64 => (0..31)
            .map(|n| format!("x{n}"))
            .chain(["sp".into()])
            .collect(),
        Arch::X86 => ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"]
            .map(String::from)
            .to_vec(),
        _ => ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]
            .map(String::from)
            .into_iter()
            .chain((8..16).map(|n| format!("r{n}")))
            .collect(),
    }
}

fn explain(s: &Stop) -> String {
    match s {
        Stop::Step => "stepped".into(),
        Stop::Breakpoint => "breakpoint".into(),
        Stop::Watch { addr, write } => {
            format!("0x{addr:x} was {}", if *write { "written" } else { "read" })
        }
        Stop::Returned(v) => format!("returned 0x{v:x}"),
        Stop::Fault { addr, write } => format!(
            "{} unmapped memory at 0x{addr:x}",
            if *write { "wrote to" } else { "read" }
        ),
        Stop::Import(n) => {
            format!("needs {n}, which is in another library; give it a return value to go on")
        }
        Stop::Unsupported(i) => format!("can't emulate {i}"),
        Stop::Trap(t) => t.clone(),
        Stop::Limit => "still running".into(),
    }
}

impl Session {
    fn with(arch: Arch) -> Session {
        Session {
            arch,
            slide: 0,
            machine: None,
            #[cfg(not(target_family = "wasm"))]
            live: None,
            status: Status::Stopped,
            reason: String::new(),
            points: Vec::new(),
            x: more::Extra::default(),
            goal: None,
            before: Vec::new(),
            output: String::new(),
            wants: None,
            furthest: 0,
            quick: false,
            took: Duration::ZERO,
        }
    }

    /// Emulate one function. Nothing from the file runs on this computer.
    pub fn emulate(a: &Analysis, addr: u64, args: &[u64]) -> Session {
        let mut s = Session::with(a.image.arch());
        s.machine = Some(Machine::call(&a.image, addr, args));
        s.reason = "ready to emulate".into();
        s.x.learn(a);
        s.x.origin = more::Origin::Emulated(addr, args.to_vec());
        s
    }

    /// Start a real program and stop it at its entry point.
    #[cfg(not(target_family = "wasm"))]
    pub fn launch(a: &Analysis, path: &str, args: &[String]) -> Result<Session, String> {
        Session::launch_with(a, path, args, &[], true)
    }

    /// [`launch`](Self::launch) with environment variables, stopping at the
    /// entry point or, if `entry` is false, where the system first stops it.
    #[cfg(not(target_family = "wasm"))]
    pub fn launch_with(
        a: &Analysis,
        path: &str,
        args: &[String],
        env: &[(String, String)],
        entry: bool,
    ) -> Result<Session, String> {
        // Windows' own interface, or a debug server; variables go through the
        // server only.
        let r: Box<dyn Target> = if env.is_empty() {
            crate::target::launch(path, args, a.image.arch())?
        } else {
            Box::new(Remote::launch_with(path, args, env, a.image.arch())?)
        };
        let mut s = Session::live(a, r)?;
        s.x.origin = more::Origin::Launched(path.into(), args.to_vec(), env.to_vec());
        s.x.events.entry = entry;
        if !entry {
            s.reason = "stopped by the system, before the program's own code".into();
        }
        // Servers stop in the loader; go on to the program's own code.
        if let Some(e) = a.image.entry.filter(|_| entry) {
            s.run_to(e)?;
            let end = Instant::now() + Duration::from_secs(20);
            while s.status == Status::Running && Instant::now() < end {
                s.poll()?;
            }
            if let Some(l) = &mut s.live {
                l.modules = l
                    .remote
                    .lock()
                    .map_err(|_| "the session is broken")?
                    .modules();
            }
            if s.status == Status::Stopped {
                s.reason = "at the entry point".into();
            }
        }
        Ok(s)
    }

    /// Use a debug server that is already running.
    #[cfg(not(target_family = "wasm"))]
    pub fn connect(a: &Analysis, address: &str) -> Result<Session, String> {
        let mut s = Session::live(a, Box::new(Remote::connect(address, a.image.arch())?))?;
        s.x.origin = more::Origin::Connected(address.into());
        Ok(s)
    }

    /// Take over a process already running on this computer.
    #[cfg(not(target_family = "wasm"))]
    pub fn attach(a: &Analysis, pid: u32) -> Result<Session, String> {
        // Windows' own interface there; a debug server elsewhere.
        let r: Box<dyn Target> = if cfg!(windows) {
            crate::target::attach(pid)?
        } else {
            Box::new(Remote::attach(pid, a.image.arch())?)
        };
        let mut s = Session::live(a, r)?;
        s.x.origin = more::Origin::Attached(pid);
        s.reason = format!("attached to process {pid}");
        Ok(s)
    }

    /// Debug a process through any [`Target`], such as one attached to with
    /// [`target::attach`](crate::target::attach).
    #[cfg(not(target_family = "wasm"))]
    pub fn live(a: &Analysis, mut r: Box<dyn Target>) -> Result<Session, String> {
        if r.arch() != a.image.arch() {
            return Err(format!(
                "the process is {}, but the open file is {}",
                r.arch(),
                a.image.arch()
            ));
        }
        let mut s = Session::with(r.arch());
        let modules = r.modules();
        s.slide = find_slide(a, &mut *r, &modules);
        // On a bare machine, reading memory can change a device.
        s.quick = !modules.is_empty() || r.auxv(9).is_some();
        s.live = Some(Live {
            remote: Arc::new(Mutex::new(r)),
            modules,
            shadow: None,
            written: Vec::new(),
            ahead: 0,
        });
        s.reason = "connected".into();
        s.x.learn(a);
        Ok(s)
    }

    // ---- state ----

    /// `live`, `emulated`, or `forked` from a live process.
    pub fn mode(&self) -> &'static str {
        #[cfg(not(target_family = "wasm"))]
        if self.live.is_some() {
            return if self.machine.is_some() {
                "forked"
            } else {
                "live"
            };
        }
        "emulated"
    }

    #[cfg(not(target_family = "wasm"))]
    fn with_remote<T>(&mut self, f: impl FnOnce(&mut dyn Target) -> T) -> Option<T> {
        let l = self.live.as_ref()?;
        l.remote.lock().ok().map(|mut r| f(&mut **r))
    }

    /// The debug-server client, for what only it can do: `None` for a
    /// process debugged through Windows' own interface.
    #[cfg(not(target_family = "wasm"))]
    pub(crate) fn with_gdb<T>(&mut self, f: impl FnOnce(&mut Remote) -> T) -> Option<T> {
        let l = self.live.as_ref()?;
        l.remote.lock().ok().and_then(|mut r| r.as_remote().map(f))
    }

    /// Names for [`registers`](Self::registers), in the same order.
    pub fn register_names(&self) -> Vec<String> {
        names(self.arch)
    }

    /// Registers in the machine's numbering, then the program counter.
    pub fn registers(&mut self) -> ([u64; 32], u64) {
        if let Some(m) = &self.machine {
            return (m.regs, m.pc);
        }
        #[cfg(not(target_family = "wasm"))]
        if let Some(m) = self.live.as_ref().and_then(|l| l.shadow.as_ref()) {
            return (m.regs, m.pc);
        }
        #[cfg(not(target_family = "wasm"))]
        {
            let (arch, names) = (self.arch, names(self.arch));
            let read = |r: &mut dyn Target| {
                let mut v = [0u64; 32];
                for (k, n) in names.iter().enumerate() {
                    let n = r.known_as(n);
                    v[k] = r.register(&n).unwrap_or(0) as u64;
                }
                (v, r.register(counter(arch)).unwrap_or(0) as u64)
            };
            if let Some(x) = self.with_remote(read) {
                return x;
            }
        }
        ([0; 32], 0)
    }

    /// The program counter as a file address.
    pub fn pc(&mut self) -> u64 {
        self.registers().1.wrapping_sub(self.slide)
    }

    fn stack_pointer(&mut self) -> u64 {
        self.registers().0[if self.arch == Arch::AArch64 { 31 } else { 4 }]
    }

    /// Read runtime memory.
    pub fn read(&mut self, at: u64, out: &mut [u8]) -> bool {
        if let Some(m) = &mut self.machine {
            return m.peek(at, out);
        }
        #[cfg(not(target_family = "wasm"))]
        if let Some(m) = self.live.as_mut().and_then(|l| l.shadow.as_mut()) {
            return m.peek(at, out);
        }
        #[cfg(not(target_family = "wasm"))]
        if let Some(x) = self.with_remote(|r| r.read(at, out)) {
            return x;
        }
        false
    }

    fn word(&self) -> usize {
        if self.arch == Arch::X86 {
            4
        } else {
            8
        }
    }

    fn pointer(&mut self, at: u64) -> Option<u64> {
        let n = self.word();
        let mut b = [0u8; 8];
        self.read(at, &mut b[..n]).then(|| u64::from_le_bytes(b))
    }

    // ---- control ----

    fn begin(&mut self) -> Result<Instant, String> {
        match self.status {
            Status::Ended => Err("the program has ended".into()),
            Status::Running => Err("the program is running".into()),
            Status::Stopped => {
                self.before = self.named_registers();
                Ok(Instant::now())
            }
        }
    }

    fn after_machine(&mut self, s: Stop, t: Instant) {
        self.status = match s {
            Stop::Limit => Status::Running,
            Stop::Returned(_) => Status::Ended,
            _ => Status::Stopped,
        };
        self.reason = explain(&s);
        self.wants = match s {
            Stop::Import(n) => Some(n),
            _ => None,
        };
        self.took = t.elapsed();
        if let Some(m) = &mut self.machine {
            let new = std::mem::take(&mut m.output);
            self.output.push_str(&new);
        }
    }

    pub fn step(&mut self) -> Result<(), String> {
        let t = self.begin()?;
        if let Some(m) = &mut self.machine {
            let s = m.step();
            self.after_machine(s, t);
            return Ok(());
        }
        #[cfg(not(target_family = "wasm"))]
        {
            if !self.quick_step() {
                self.cpu_step()?;
            }
            self.took = t.elapsed();
        }
        Ok(())
    }

    /// Have the CPU take one step.
    #[cfg(not(target_family = "wasm"))]
    fn cpu_step(&mut self) -> Result<(), String> {
        self.sync()?;
        let here = self.registers().1;
        let traps = self.traps_at(here);
        let size = self.trap_size();
        // Some CPUs report a write before making it: step past it unwatched.
        let watches = if self.x.on_watch {
            self.watch_pieces()
        } else {
            vec![]
        };
        self.x.take_signal(&mut self.live);
        let halt = self
            .with_remote(|r| {
                for &k in &traps {
                    r.point(false, k, here, size)?;
                }
                for &(k, a, n) in &watches {
                    r.point(false, k, a, n)?;
                }
                r.start_step()?;
                let h = r.wait(Duration::from_secs(10))?;
                if matches!(h, Some(Halt::Signal(_))) {
                    for &k in &traps {
                        r.point(true, k, here, size)?;
                    }
                    for &(k, a, n) in &watches {
                        r.point(true, k, a, n)?;
                    }
                }
                Ok::<_, String>(h)
            })
            .ok_or("no program")??;
        self.halted(halt);
        Ok(())
    }

    /// Work out the next step here. `false`, with nothing changed, if only the
    /// CPU can say what it does.
    #[cfg(not(target_family = "wasm"))]
    fn quick_step(&mut self) -> bool {
        if !self.quick {
            return false;
        }
        let arch = self.arch;
        let (regs, pc) = self.registers();
        let Some(l) = &mut self.live else {
            return false;
        };
        if l.ahead >= AHEAD {
            return false;
        }
        if l.shadow.is_none() {
            let Ok(mut r) = l.remote.lock() else {
                return false;
            };
            // Without the real flags, a conditional jump could go either way.
            let name = r.known_as(flag_register(arch));
            if !r.has(&name) {
                return false;
            }
            let Ok(flags) = r.register(&name) else {
                return false;
            };
            drop(r);
            let remote = l.remote.clone();
            let reader = move |at: u64, page: &mut [u8; 4096]| {
                remote.lock().is_ok_and(|mut r| r.read(at, page))
            };
            l.shadow = Some(Machine::shadow(
                arch,
                pc,
                regs,
                flags as u64,
                Box::new(reader),
            ));
            l.written.clear();
        }
        let Some(m) = &mut l.shadow else { return false };
        if m.step() != Stop::Step {
            return false;
        }
        let c = m.changes();
        // x86 has flags the emulator doesn't compute.
        let sure = !(c.flags && arch != Arch::AArch64)
            && c.memory.iter().all(|&(a, n)| {
                let end = a.wrapping_add(n as u64 - 1);
                l.remote
                    .lock()
                    .is_ok_and(|mut r| r.writable(a) && r.writable(end))
            });
        if !sure {
            m.back();
            return false;
        }
        l.written.extend(c.memory);
        l.ahead += 1;
        let here = self.pc();
        self.reason = if self.armed(here) {
            "breakpoint"
        } else {
            "stepped"
        }
        .into();
        true
    }

    /// Bring the process to where the steps worked out here have got to.
    #[cfg(not(target_family = "wasm"))]
    fn sync(&mut self) -> Result<(), String> {
        let (arch, names) = (self.arch, names(self.arch));
        let Some(l) = &mut self.live else {
            return Ok(());
        };
        let (shadow, mut written) = (l.shadow.take(), std::mem::take(&mut l.written));
        if std::mem::take(&mut l.ahead) == 0 {
            return Ok(());
        }
        let Some(mut m) = shadow else { return Ok(()) };
        // Merge neighbouring writes, so a filled buffer is one request.
        written.sort_unstable();
        let mut ranges: Vec<(u64, u64)> = Vec::new();
        for (a, n) in written {
            match ranges.last_mut() {
                Some(r) if a <= r.1 => r.1 = r.1.max(a.saturating_add(n as u64)),
                _ => ranges.push((a, a.saturating_add(n as u64))),
            }
        }
        let mut r = l.remote.lock().map_err(|_| "the session is broken")?;
        for (a, end) in ranges {
            let mut b = vec![0u8; (end - a) as usize];
            if m.peek(a, &mut b) {
                r.write(a, &b)?;
            }
        }
        for (k, n) in names.iter().enumerate() {
            let n = r.known_as(n);
            if r.register(&n)? as u64 != m.regs[k] {
                r.set_register(&n, m.regs[k])?;
            }
        }
        if arch == Arch::AArch64 {
            let old = r.register(flag_register(arch))? as u64;
            let new = m.nzcv().iter().fold(0, |v, &b| v << 1 | b as u64) << 28 | old & 0x0fff_ffff;
            if new != old {
                r.set_register(flag_register(arch), new)?;
            }
        }
        r.set_register(counter(arch), m.pc)
    }

    /// Work a step out here, have the CPU take it too, and describe any
    /// difference. `None` if only the CPU could take it.
    #[cfg(not(target_family = "wasm"))]
    pub fn audit_step(&mut self) -> Result<Option<Result<(), String>>, String> {
        self.sync()?;
        self.quick = true;
        let at = self.registers().1;
        if !self.quick_step() {
            self.cpu_step()?;
            return Ok(None);
        }
        let l = self.live.as_mut().ok_or("no program")?;
        let mut m = l.shadow.take().ok_or("no shadow")?;
        let written = std::mem::take(&mut l.written);
        l.ahead = 0;
        self.cpu_step()?;
        let (regs, pc) = self.registers();
        let mut wrong = Vec::new();
        if pc != m.pc {
            wrong.push(format!("went to {pc:#x}, expected {:#x}", m.pc));
        }
        for (k, n) in names(self.arch).iter().enumerate() {
            if regs[k] != m.regs[k] {
                wrong.push(format!("{n} is {:#x}, expected {:#x}", regs[k], m.regs[k]));
            }
        }
        if self.arch == Arch::AArch64 {
            let f = self
                .with_remote(|r| r.register("cpsr"))
                .ok_or("no program")?? as u64;
            let real = [31, 30, 29, 28].map(|b| f >> b & 1 != 0);
            if real != m.nzcv() {
                wrong.push(format!("flags are {real:?}, expected {:?}", m.nzcv()));
            }
        }
        for (a, n) in written {
            let (mut x, mut y) = ([0u8; 16], [0u8; 16]);
            self.read(a, &mut x[..n as usize]);
            m.peek(a, &mut y[..n as usize]);
            if x != y {
                wrong.push(format!("memory at {a:#x} differs"));
            }
        }
        if wrong.is_empty() {
            return Ok(Some(Ok(())));
        }
        let mut b = [0u8; 15];
        let n = if self.arch == Arch::AArch64 { 4 } else { 15 };
        self.read(at, &mut b[..n]);
        let what = disasm::decode(self.arch, &b[..n], at).map_or(String::new(), |i| i.to_string());
        Ok(Some(Err(format!("{at:#x} {what}: {}", wrong.join(", ")))))
    }

    #[cfg(not(target_family = "wasm"))]
    fn trap_size(&self) -> u8 {
        if self.arch == Arch::AArch64 {
            4
        } else {
            1
        }
    }

    /// Undo one instruction. Only an emulated session can.
    pub fn back(&mut self) -> Result<(), String> {
        let t = Instant::now();
        let m = self
            .machine
            .as_mut()
            .ok_or("a live process can't go back; fork it first")?;
        self.before = vec![];
        let ok = m.back();
        self.status = Status::Stopped;
        self.reason = if ok {
            "stepped back"
        } else {
            "this is the start"
        }
        .into();
        self.took = t.elapsed();
        Ok(())
    }

    /// Go to a point in an emulated run, counted in instructions.
    pub fn seek(&mut self, count: u64) -> Result<(), String> {
        let t = Instant::now();
        let furthest = self.furthest;
        let m = self
            .machine
            .as_mut()
            .ok_or("a live process can't go back; fork it first")?;
        while m.count > count && m.back() {}
        // Forwards only over ground already covered, and not past an obstacle.
        let want = count.min(furthest);
        while m.count < want && m.step() == Stop::Step {}
        self.status = Status::Stopped;
        self.reason = format!("at step {}", m.count);
        self.goal = None;
        self.took = t.elapsed();
        Ok(())
    }

    /// Run backwards to the last breakpoint passed, or the start.
    pub fn run_back(&mut self) -> Result<(), String> {
        let t = Instant::now();
        let m = self
            .machine
            .as_mut()
            .ok_or("a live process can't go back; fork it first")?;
        let s = m.run_back();
        self.status = Status::Stopped;
        self.reason = if s == Stop::Breakpoint {
            "breakpoint, going back"
        } else {
            "back at the start"
        }
        .into();
        self.took = t.elapsed();
        Ok(())
    }

    /// Continue. Returns after at most a moment; while [`Status::Running`],
    /// call [`poll`](Self::poll).
    pub fn go(&mut self) -> Result<(), String> {
        let _t = self.begin()?;
        if self.machine.is_some() {
            self.status = Status::Running;
            return self.poll();
        }
        #[cfg(not(target_family = "wasm"))]
        {
            // Step off a breakpoint here before running on.
            let here = self.registers().1;
            if !self.traps_at(here).is_empty() || self.x.on_watch {
                if !self.quick_step() {
                    self.cpu_step()?;
                }
                if self.status != Status::Stopped || self.at_goal()? {
                    return Ok(());
                }
            }
            self.sync()?;
            self.x.take_signal(&mut self.live);
            self.with_remote(|r| r.start_continue())
                .ok_or("no program")??;
            self.status = Status::Running;
            self.poll()?;
            self.took = _t.elapsed();
        }
        Ok(())
    }

    /// Give a running program a moment and see whether it has stopped.
    pub fn poll(&mut self) -> Result<(), String> {
        if self.status != Status::Running {
            return Ok(());
        }
        let t = Instant::now();
        if self.x.trace.is_some() {
            return self.poll_trace(t);
        }
        if self.machine.is_some() {
            self.poll_machine(t);
            return self.after_pause();
        }
        #[cfg(not(target_family = "wasm"))]
        loop {
            let left = SLICE.saturating_sub(t.elapsed());
            let halt = self.with_remote(|r| r.wait(left)).ok_or("no program")??;
            if halt.is_none() {
                return Ok(());
            }
            self.halted(halt);
            if self.status != Status::Stopped {
                return Ok(());
            }
            if self.goal.is_some() && self.at_goal()? {
                return Ok(());
            }
            let here = self.pc();
            if self.goal.map(|g| g.0) == Some(here) && !self.armed(here) {
                // Reached the temporary point, but in a deeper call: go on.
                self.pass_goal()?;
                continue;
            }
            if self.judge()? {
                if t.elapsed() >= SLICE {
                    return Ok(());
                }
                continue;
            }
            self.clear_goal()?; // stopped for another reason
            self.after_pause()?;
            if self.status != Status::Running || t.elapsed() >= SLICE {
                return Ok(());
            }
        }
        #[cfg(target_family = "wasm")]
        Ok(())
    }

    fn poll_machine(&mut self, t: Instant) {
        let slide = self.slide;
        let goal = self.goal.map(|g| (g.0.wrapping_add(slide), g.1));
        let own = goal.is_some_and(|g| self.armed(g.0.wrapping_sub(slide)));
        if let (Some(g), Some(m)) = (goal, &mut self.machine) {
            m.breakpoints.insert(g.0);
        }
        let mut s;
        let mut reached = false;
        loop {
            let Some(m) = &mut self.machine else { return };
            s = if self.x.recording {
                // One at a time, to see every address run.
                let mut s = Stop::Limit;
                for _ in 0..20_000 {
                    let pc = m.pc;
                    s = m.run(1);
                    if s == Stop::Limit || s == Stop::Breakpoint {
                        self.x.covered.insert(pc);
                    }
                    if s != Stop::Limit {
                        break;
                    }
                }
                s
            } else {
                m.run(200_000)
            };
            let pc = m.pc;
            let depth = m.stack_pointer();
            if let (Stop::Breakpoint, Some(g)) = (&s, goal) {
                if pc == g.0 {
                    reached = depth >= g.1;
                    if !reached && !own {
                        s = Stop::Limit; // a deeper call of the same code
                    }
                }
            }
            if s == Stop::Breakpoint && !reached {
                let at = pc.wrapping_sub(slide);
                if let Some(i) = self
                    .points
                    .iter()
                    .position(|p| p.enabled && p.kind.code() && p.at == at)
                {
                    if !self.hit(i) {
                        s = Stop::Limit; // not this time
                    }
                }
            }
            if let Stop::Watch { addr, write } = s {
                let i = self.points.iter().position(|p| {
                    p.enabled
                        && p.kind.data()
                        && p.covers(addr, 1)
                        && !(p.kind == Kind::Read && write)
                });
                match i {
                    Some(i) if self.hit(i) => {}
                    _ => s = Stop::Limit,
                }
            }
            if s != Stop::Limit || t.elapsed() >= SLICE {
                break;
            }
        }
        if let (Some(g), Some(m)) = (goal.filter(|_| !own), &mut self.machine) {
            m.breakpoints.remove(&g.0);
        }
        self.after_machine(s, t);
        if reached {
            self.reason = "stepped".into();
        } else if let Some(r) = self.x.hit_reason.take() {
            self.reason = r;
        }
        if self.status != Status::Running {
            self.goal = None;
        }
    }

    #[cfg(not(target_family = "wasm"))]
    fn halted(&mut self, h: Option<Halt>) {
        let out = self.with_remote(|r| r.take_output()).unwrap_or_default();
        self.output.push_str(&out);
        // A Windows exception says more than the signal nearest to it.
        let told = self.with_remote(|r| r.stop_reason()).flatten();
        self.x.signal = match h {
            Some(Halt::Signal(s)) => Some(s),
            _ => None,
        };
        self.x.on_watch = self
            .with_gdb(|r| r.watched.is_some() || r.event.as_deref() == Some("watchpoint"))
            .unwrap_or(false);
        (self.status, self.reason) = match h {
            None => (Status::Running, "running".into()),
            Some(Halt::Exited(c)) => (Status::Ended, format!("exited with code {c}")),
            Some(Halt::Killed(s)) => (Status::Ended, format!("killed by signal {s}")),
            // Apple's server stops for a watchpoint with no signal at all.
            Some(Halt::Signal(0 | 5 | 17)) => {
                let pc = self.pc();
                (
                    Status::Stopped,
                    if self.armed(pc) {
                        "breakpoint"
                    } else {
                        "stopped"
                    }
                    .into(),
                )
            }
            Some(Halt::Signal(s)) => {
                let n = match s {
                    2 => "interrupted",
                    4 => "illegal instruction",
                    6 => "aborted",
                    8 => "arithmetic error",
                    10 => "bus error",
                    11 | 145 | 146 => "bad memory access",
                    _ => "",
                };
                (
                    Status::Stopped,
                    if n.is_empty() {
                        format!("signal {s}")
                    } else {
                        n.into()
                    },
                )
            }
        };
        if let Some(t) = told.filter(|_| self.reason != "breakpoint") {
            self.reason = t;
        }
    }

    #[cfg(not(target_family = "wasm"))]
    fn at_goal(&mut self) -> Result<bool, String> {
        let Some((at, depth)) = self.goal else {
            return Ok(false);
        };
        if self.pc() != at || self.stack_pointer() < depth {
            return Ok(false);
        }
        self.clear_goal()?;
        self.reason = "stepped".into();
        Ok(true)
    }

    #[cfg(not(target_family = "wasm"))]
    fn clear_goal(&mut self) -> Result<(), String> {
        let goal = self.goal.take();
        if let Some((at, _)) = goal.filter(|g| !self.armed(g.0)) {
            let (p, n) = (at.wrapping_add(self.slide), self.trap_size());
            self.with_remote(|r| r.point(false, 0, p, n))
                .ok_or("no program")??;
        }
        Ok(())
    }

    #[cfg(not(target_family = "wasm"))]
    fn pass_goal(&mut self) -> Result<(), String> {
        let (here, n) = (self.registers().1, self.trap_size());
        self.with_remote(|r| {
            r.point(false, 0, here, n)?;
            r.start_step()?;
            let h = r.wait(Duration::from_secs(10))?;
            r.point(true, 0, here, n)?;
            if matches!(h, Some(Halt::Signal(_))) {
                r.start_continue()?;
            }
            Ok::<_, String>(())
        })
        .ok_or("no program")??;
        self.status = Status::Running;
        Ok(())
    }

    /// Run until a file address is reached at this stack depth or shallower.
    fn run_until(&mut self, at: u64, depth: u64) -> Result<(), String> {
        #[cfg(not(target_family = "wasm"))]
        if self.machine.is_none() && !self.armed(at) {
            let (p, n) = (at.wrapping_add(self.slide), self.trap_size());
            self.with_remote(|r| r.point(true, 0, p, n))
                .ok_or("no program")??;
        }
        self.goal = Some((at, depth));
        self.go()
    }

    /// Run to an address, wherever the stack is.
    pub fn run_to(&mut self, at: u64) -> Result<(), String> {
        self.begin()?;
        self.run_until(at, 0)
    }

    /// Step, but treat a call as one step.
    pub fn over(&mut self) -> Result<(), String> {
        self.begin()?;
        let pc = self.registers().1;
        let mut b = [0u8; 15];
        let n = (1..=15)
            .rev()
            .find(|&n| self.read(pc, &mut b[..n]))
            .unwrap_or(0);
        match disasm::decode(self.arch, &b[..n], pc).filter(|i| i.flow == Flow::Call) {
            None => self.step(),
            Some(i) => {
                let depth = self.stack_pointer();
                self.run_until(i.next().wrapping_sub(self.slide), depth)
            }
        }
    }

    /// Run until this function returns.
    pub fn out(&mut self, a: &Analysis) -> Result<(), String> {
        self.begin()?;
        let to = self
            .return_address(a)
            .ok_or("can't find where this function returns to")?;
        let depth = self.stack_pointer();
        if to
            == EXIT
                & if self.word() == 4 {
                    u32::MAX as u64
                } else {
                    u64::MAX
                }
        {
            return self.go(); // the function emulation started with
        }
        self.run_until(to.wrapping_sub(self.slide), depth)
    }

    /// Before the frame is set up it is in the link register or on top of the
    /// stack; afterwards it sits beside the saved frame pointer.
    fn return_address(&mut self, a: &Analysis) -> Option<u64> {
        let (r, pc) = self.registers();
        let at = pc.wrapping_sub(self.slide);
        let start = a.function_at(at).map(|f| f.addr);
        let arm = self.arch == Arch::AArch64;
        let early = start.is_some_and(|s| at.wrapping_sub(s) < if arm { 8 } else { 4 });
        let leaf = arm
            && start.and_then(|s| a.functions.get(&s)).is_some_and(|f| {
                !f.refs
                    .iter()
                    .any(|x| x.kind == repx_core::analysis::RefKind::Call)
            });
        if early || leaf {
            return if arm {
                Some(r[30])
            } else if start == Some(at) {
                self.pointer(r[4])
            } else {
                self.pointer(r[4] + self.word() as u64)
            };
        }
        let fp = r[if arm { 29 } else { 5 }];
        self.pointer(fp.wrapping_add(self.word() as u64)).map(strip)
    }

    /// Add a breakpoint at a file address, or remove it. Returns whether it is
    /// now set.
    pub fn toggle_breakpoint(&mut self, at: u64) -> Result<bool, String> {
        if self.status == Status::Running {
            return Err("pause the program first".into());
        }
        if let Some(i) = self.points.iter().position(|p| p.kind.code() && p.at == at) {
            self.remove_point(i)?;
            return Ok(false);
        }
        self.add_point(Point::new(Kind::Software, at, 0))?;
        Ok(true)
    }

    /// Stop when a runtime address is written, or also when it is read.
    pub fn watch(&mut self, at: u64, size: u8, reads: bool) -> Result<(), String> {
        let kind = if reads { Kind::Access } else { Kind::Write };
        self.add_point(Point::new(kind, at, size as u64))
            .map(|_| ())
    }

    /// Ask a running program to stop.
    pub fn pause(&mut self) -> Result<(), String> {
        if self.status != Status::Running {
            return Ok(());
        }
        if let Some(t) = self.x.trace.take() {
            // Tracing steps one at a time, so nothing is running between them.
            self.status = Status::Stopped;
            self.reason = format!("stopped tracing after {} steps", t.steps);
            self.goal = None;
            return Ok(());
        }
        if self.machine.is_some() {
            self.status = Status::Stopped;
            self.reason = "paused".into();
            self.goal = None;
            return Ok(());
        }
        #[cfg(not(target_family = "wasm"))]
        {
            let halt = self
                .with_remote(|r| {
                    r.interrupt()?;
                    r.wait(Duration::from_secs(5))
                })
                .ok_or("no program")??;
            self.halted(halt);
            self.clear_goal()?;
            if self.status == Status::Stopped {
                self.reason = "paused".into();
            }
        }
        Ok(())
    }

    /// Change a register by name; `pc` works on either engine.
    pub fn set_register(&mut self, name: &str, v: u64) -> Result<(), String> {
        let n = names(self.arch).iter().position(|x| x == name);
        if let Some(m) = &mut self.machine {
            self.furthest = m.count;
            match n {
                Some(n) => m.set_reg(n, v),
                None if matches!(name, "pc" | "rip" | "eip") => m.pc = v,
                None => return self.set_other(name, v),
            }
            return Ok(());
        }
        #[cfg(not(target_family = "wasm"))]
        if self.live.is_some() {
            self.sync()?;
            let arch = self.arch;
            return self
                .with_remote(|r| {
                    let name = if matches!(name, "pc" | "rip" | "eip") {
                        counter(arch).to_string()
                    } else {
                        r.known_as(name)
                    };
                    r.set_register(&name, v)
                })
                .ok_or("no program")?;
        }
        Err("no program".into())
    }

    pub fn write(&mut self, at: u64, b: &[u8]) -> Result<(), String> {
        if let Some(m) = &mut self.machine {
            self.furthest = m.count;
            return if m.poke(at, b) {
                Ok(())
            } else {
                Err(format!("nothing is mapped at 0x{at:x}"))
            };
        }
        #[cfg(not(target_family = "wasm"))]
        if self.live.is_some() {
            self.sync()?;
            return self.with_remote(|r| r.write(at, b)).ok_or("no program")?;
        }
        Err("no program".into())
    }

    /// Answer a library call the emulator stopped at.
    pub fn answer_import(&mut self, value: u64) -> Result<(), String> {
        let t = self.begin()?;
        let m = self.machine.as_mut().ok_or("only needed when emulating")?;
        let s = m.skip_import(value);
        self.after_machine(s, t);
        Ok(())
    }

    /// Carry on from this exact point in the emulator. The process stays
    /// where it is until [`rejoin`](Self::rejoin).
    #[cfg(not(target_family = "wasm"))]
    pub fn fork(&mut self) -> Result<(), String> {
        if self.machine.is_some() {
            return Err("already emulating".into());
        }
        self.begin()?;
        self.sync()?;
        let (regs, pc) = self.registers();
        let arm = self.arch == Arch::AArch64;
        let arch = self.arch;
        let (vectors, flags) = self
            .with_remote(|r| {
                let v = std::array::from_fn(|n| {
                    if !arm && n > 15 {
                        0
                    } else {
                        r.register(&format!("{}{n}", if arm { "v" } else { "xmm" }))
                            .unwrap_or(0)
                    }
                });
                let name = r.known_as(flag_register(arch));
                let f = if r.has(&name) {
                    r.register(&name).ok()
                } else {
                    None
                };
                (v, f)
            })
            .ok_or("no program")?;
        let remote = self.live.as_ref().ok_or("no program")?.remote.clone();
        let reader =
            move |at: u64, page: &mut [u8; 4096]| remote.lock().is_ok_and(|mut r| r.read(at, page));
        let mut m = Machine::fork(self.arch, pc, regs, vectors, Box::new(reader));
        let flags =
            flags.ok_or("this server doesn't show the CPU's flags, so a fork couldn't be exact")?;
        m.set_flags(flags as u64);
        self.machine = Some(m);
        self.arm_machine();
        self.furthest = 0;
        self.reason = "forked: the process is paused, and you can step both ways from here".into();
        Ok(())
    }

    /// Drop the fork and return to the waiting process.
    #[cfg(not(target_family = "wasm"))]
    pub fn rejoin(&mut self) -> Result<(), String> {
        if self.mode() != "forked" {
            return Err("there is no fork to leave".into());
        }
        self.machine = None;
        self.goal = None;
        self.before = vec![];
        self.status = Status::Stopped;
        self.took = Duration::ZERO;
        self.reason = "back with the live process, exactly where it was".into();
        Ok(())
    }

    // ---- for display ----

    fn named_registers(&mut self) -> Vec<(String, u64)> {
        let (r, pc) = self.registers();
        let mut v: Vec<(String, u64)> = names(self.arch).into_iter().zip(r).collect();
        v.push(("pc".into(), pc));
        v
    }

    /// What a value might mean: a name, text, or a place in the program.
    fn meaning(&mut self, a: &Analysis, v: u64) -> String {
        let at = v.wrapping_sub(self.slide);
        if v < 0x1000 {
            return String::new();
        }
        if a.image.region(at).is_some() {
            if let Some(n) = a.name_of(at) {
                return n.to_string();
            }
            if let Some(f) = a.function_at(at) {
                return format!("{}+0x{:x}", f.name, at - f.addr);
            }
        }
        let mut b = [0u8; 48];
        let n = [48, 16, 8].into_iter().find(|&n| self.read(v, &mut b[..n]));
        if let Some(n) = n {
            let text: Vec<u8> = b[..n]
                .iter()
                .copied()
                .take_while(|c| (0x20..0x7f).contains(c))
                .collect();
            if text.len() >= 4 {
                return format!("{:?}", String::from_utf8_lossy(&text));
            }
        }
        if let Some(n) = self.x.symbolize(v) {
            return n;
        }
        self.module_at(v)
    }

    #[cfg(not(target_family = "wasm"))]
    fn module_at(&self, v: u64) -> String {
        let Some(l) = &self.live else {
            return String::new();
        };
        l.modules
            .iter()
            .find(|m| m.ranges.iter().any(|r| v.wrapping_sub(r.0) < r.1))
            .map_or(String::new(), |m| {
                let name = m.path.rsplit(['/', '\\']).next().unwrap_or("");
                // Data is placed far from the code, so an offset says little.
                let code = m.ranges.iter().find(|r| r.0 == m.base);
                if code.is_some_and(|r| v.wrapping_sub(r.0) < r.1) {
                    format!("{name}+0x{:x}", v - m.base)
                } else {
                    format!("{name} data")
                }
            })
    }

    #[cfg(target_family = "wasm")]
    fn module_at(&self, _: u64) -> String {
        String::new()
    }

    /// Return addresses up the stack, innermost first, as runtime addresses.
    pub fn frames(&mut self, a: &Analysis) -> Vec<u64> {
        let (r, pc) = self.registers();
        let mut out = vec![pc];
        let arm = self.arch == Arch::AArch64;
        if let Some(first) = self.return_address(a) {
            out.push(strip(first));
        }
        let mut fp = r[if arm { 29 } else { 5 }];
        while out.len() < 64 {
            let (Some(next), Some(ret)) = (
                self.pointer(fp),
                self.pointer(fp.wrapping_add(self.word() as u64)),
            ) else {
                break;
            };
            let ret = strip(ret);
            if ret < 0x1000 {
                break;
            }
            if !out.contains(&ret) {
                out.push(ret);
            }
            if next <= fp {
                break;
            }
            fp = next;
        }
        out.retain(|&x| x != EXIT);
        out
    }

    /// Everything a debugger view shows, in one reply.
    pub fn state(&mut self, a: &Analysis) -> Json {
        let hex = |v: u64| Json::str(format!("0x{v:x}"));
        let obj = |v: Vec<(&str, Json)>| {
            Json::Object(v.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
        };
        let mut v = vec![
            ("mode", Json::str(self.mode())),
            (
                "status",
                Json::str(match self.status {
                    Status::Stopped => "stopped",
                    Status::Running => "running",
                    Status::Ended => "ended",
                }),
            ),
            ("reason", Json::str(self.reason.clone())),
            ("output", Json::str(std::mem::take(&mut self.output))),
            ("took_us", Json::U64(self.took.as_micros() as u64)),
            (
                "breakpoints",
                Json::Array(
                    self.points
                        .iter()
                        .filter(|p| p.kind.code())
                        .map(|p| hex(p.at))
                        .collect(),
                ),
            ),
            (
                "points",
                Json::Array(self.points.iter().map(Point::to_json).collect()),
            ),
        ];
        v.extend(self.x.state());
        if let Some(n) = &self.wants {
            v.push(("import", Json::str(n.clone())));
        }
        if let Some(m) = &self.machine {
            self.furthest = self.furthest.max(m.count);
            v.push(("count", Json::U64(m.count)));
            v.push(("furthest", Json::U64(self.furthest)));
        }
        // A running process has no registers to show.
        let readable = self.status == Status::Stopped
            || (self.machine.is_some() && self.status == Status::Ended);
        if readable {
            let regs = self.named_registers();
            let old: BTreeMap<String, u64> = std::mem::take(&mut self.before).into_iter().collect();
            self.before = regs.clone();
            let rows = regs
                .iter()
                .map(|(n, x)| {
                    let note = self.meaning(a, *x);
                    obj(vec![
                        ("name", Json::str(n.clone())),
                        ("value", hex(*x)),
                        ("changed", Json::Bool(old.get(n).is_some_and(|o| o != x))),
                        ("note", Json::str(note)),
                    ])
                })
                .collect();
            let pc = regs.last().map_or(0, |r| r.1);
            let at = pc.wrapping_sub(self.slide);
            let sp = self.stack_pointer();
            let word = self.word() as u64;
            let stack = (0..32)
                .map_while(|k| {
                    let p = sp + k * word;
                    let x = self.pointer(p)?;
                    let note = self.meaning(a, x);
                    Some(obj(vec![
                        ("addr", hex(p)),
                        ("value", hex(x)),
                        ("note", Json::str(note)),
                    ]))
                })
                .collect();
            let frames = self.frames(a);
            let frames = frames
                .into_iter()
                .map(|f| {
                    let at = f.wrapping_sub(self.slide);
                    let known = a.function_at(at).is_some();
                    let name = self.meaning(a, f);
                    obj(vec![
                        ("addr", hex(if known { at } else { f })),
                        ("name", Json::str(name)),
                        ("here", Json::Bool(known)),
                    ])
                })
                .collect();
            let inside = a.function_at(at).is_some();
            v.extend([
                ("pc", hex(if inside { at } else { pc })),
                ("inside", Json::Bool(inside)),
                ("registers", Json::Array(rows)),
                ("stack", Json::Array(stack)),
                ("frames", Json::Array(frames)),
            ]);
            if let Some(m) = &self.machine {
                let f = m.nzcv();
                let n = if self.arch == Arch::AArch64 {
                    ["n", "z", "c", "v"]
                } else {
                    ["sign", "zero", "carry", "overflow"]
                };
                v.push((
                    "flags",
                    Json::Object(
                        n.iter()
                            .zip(f)
                            .map(|(n, f)| (n.to_string(), Json::Bool(f)))
                            .collect(),
                    ),
                ));
            }
            if !inside {
                v.push(("code", self.code_at(pc)));
            }
        }
        obj(v)
    }

    /// Instructions at a runtime address outside the open file.
    fn code_at(&mut self, pc: u64) -> Json {
        let mut b = [0u8; 256];
        let n = [256, 64, 16, 4]
            .into_iter()
            .find(|&n| self.read(pc, &mut b[..n]))
            .unwrap_or(0);
        let (mut rows, mut at) = (Vec::new(), 0usize);
        while let Some(i) = b
            .get(at..n)
            .and_then(|b| disasm::decode(self.arch, b, pc + at as u64))
            .filter(|_| rows.len() < 24)
        {
            rows.push(Json::Object(vec![
                ("a".into(), Json::str(format!("0x{:x}", i.addr))),
                ("t".into(), Json::str(i.to_string())),
            ]));
            at += i.len as usize;
        }
        Json::Array(rows)
    }

    /// Act on one request, `{"act":"step"}` and so on, and describe the result.
    /// Addresses in code are the file's; memory addresses are the process's.
    pub fn request(&mut self, a: &Analysis, r: &Json) -> Result<Json, String> {
        let word = |k: &str| r.get(k).and_then(Json::as_str).unwrap_or("");
        let number = |k: &str| match r.get(k) {
            Some(Json::U64(n)) => Ok(*n),
            Some(v) => v
                .as_str()
                .and_then(parse_number)
                .ok_or_else(|| format!("{k} is not a number")),
            None => Err(format!("{k} is missing")),
        };
        match word("act") {
            "state" => {}
            "step" => self.step()?,
            "over" => self.over()?,
            "out" => self.out(a)?,
            "go" => self.go()?,
            "poll" => self.poll()?,
            "pause" => self.pause()?,
            "back" => self.back()?,
            "rewind" => self.run_back()?,
            "seek" => self.seek(number("count")?)?,
            "to" => self.run_to(number("addr")?)?,
            "break" => {
                self.toggle_breakpoint(number("addr")?)?;
            }
            "watch" => self.watch(
                number("addr")?,
                number("size").unwrap_or(8).clamp(1, 8) as u8,
                word("on") == "any",
            )?,
            "set" => self.set_register(word("register"), number("value")?)?,
            "write" => {
                let t: String = word("bytes").split_whitespace().collect();
                let b: Option<Vec<u8>> = (0..t.len())
                    .step_by(2)
                    .map(|i| u8::from_str_radix(t.get(i..i + 2)?, 16).ok())
                    .collect();
                let b = b
                    .filter(|b| !b.is_empty() && b.len() <= 16 << 20)
                    .ok_or("bytes must be pairs of hex digits")?;
                self.write(number("addr")?, &b)?;
            }
            "answer" => self.answer_import(number("value")?)?,
            #[cfg(not(target_family = "wasm"))]
            "fork" => self.fork()?,
            #[cfg(not(target_family = "wasm"))]
            "rejoin" => self.rejoin()?,
            "threads" => return Ok(self.thread_rows()),
            // What only Windows' own interface does.
            #[cfg(not(target_family = "wasm"))]
            "seh" | "hide" | "swallow" => return self.inspect(r),
            // Windows answers these itself; a debug server or the emulator
            // through the requests below.
            #[cfg(not(target_family = "wasm"))]
            "regions" | "handles" | "events" | "alloc" | "free" | "protect" | "detach"
                if self.native_target() =>
            {
                return self.inspect(r)
            }
            "modules" => return Ok(self.module_list()),
            "memory" => {
                return self.memory(
                    number("addr")?,
                    number("len").unwrap_or(256).min(4096) as usize,
                )
            }
            _ => return self.more_request(a, r),
        }
        Ok(self.state(a))
    }

    /// Runtime memory in rows of 16 bytes; unmapped rows are null.
    fn memory(&mut self, at: u64, len: usize) -> Result<Json, String> {
        if self.status == Status::Running {
            return Err("pause the program first".into());
        }
        let at = at & !15;
        let rows = (0..len.div_ceil(16) as u64)
            .map(|k| {
                let mut b = [0u8; 16];
                if self.read(at.wrapping_add(k * 16), &mut b) {
                    Json::str(b.iter().map(|b| format!("{b:02x}")).collect::<String>())
                } else {
                    Json::Null
                }
            })
            .collect();
        Ok(Json::Object(vec![
            ("addr".into(), Json::str(format!("0x{at:x}"))),
            ("rows".into(), Json::Array(rows)),
        ]))
    }

    /// Whether the process is debugged through the system's own interface
    /// (Windows), not a debug server.
    #[cfg(not(target_family = "wasm"))]
    fn native_target(&mut self) -> bool {
        self.with_remote(|t| t.as_remote().is_none())
            .unwrap_or(false)
    }

    /// Views and actions only some targets have; see [`Target::inspect`].
    #[cfg(not(target_family = "wasm"))]
    fn inspect(&mut self, r: &Json) -> Result<Json, String> {
        if self.status == Status::Running {
            return Err("pause the program first".into());
        }
        if self.live.is_none() {
            return Err("this needs a live process".into());
        }
        if self.machine.is_some() {
            return Err("this shows the live process; rejoin it first".into());
        }
        self.sync()?;
        let j = self
            .with_remote(|t| t.inspect(r))
            .ok_or("this needs a live process")??;
        if matches!(j.get("detached"), Some(Json::Bool(true))) {
            self.status = Status::Ended;
            self.reason = "detached; the program runs on by itself".into();
        }
        Ok(j)
    }

    #[cfg(not(target_family = "wasm"))]
    pub fn threads(&mut self) -> Vec<u64> {
        self.with_remote(|r| r.threads()).unwrap_or_default()
    }

    /// What the process has loaded, and where.
    fn module_list(&self) -> Json {
        #[cfg(not(target_family = "wasm"))]
        let rows = self
            .live
            .as_ref()
            .map(|l| {
                l.modules
                    .iter()
                    .map(|m| {
                        let size: u64 = m.ranges.iter().map(|r| r.1).sum();
                        Json::Object(vec![
                            ("base".into(), Json::str(format!("0x{:x}", m.base))),
                            ("path".into(), Json::str(m.path.clone())),
                            ("size".into(), Json::U64(size)),
                            ("segments".into(), Json::U64(m.ranges.len() as u64)),
                            ("symbols".into(), Json::Bool(self.x.has_symbols(&m.path))),
                        ])
                    })
                    .collect()
            })
            .unwrap_or_default();
        #[cfg(target_family = "wasm")]
        let rows = Vec::new();
        Json::Object(vec![("rows".into(), Json::Array(rows))])
    }
}

/// Leave a process repX attached to exactly where the session got to.
impl Drop for Session {
    fn drop(&mut self) {
        #[cfg(not(target_family = "wasm"))]
        if self.status == Status::Stopped {
            let _ = self.sync();
        }
    }
}

fn flag_register(arch: Arch) -> &'static str {
    match arch {
        Arch::AArch64 => "cpsr",
        Arch::X86 => "eflags",
        _ => "rflags",
    }
}

#[cfg(not(target_family = "wasm"))]
fn counter(arch: Arch) -> &'static str {
    match arch {
        Arch::AArch64 => "pc",
        Arch::X86 => "eip",
        _ => "rip",
    }
}

/// `0x1f`, `31` or `-1`.
pub fn parse_number(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(n) = s.strip_prefix('-') {
        return parse_number(n).map(u64::wrapping_neg);
    }
    match s.strip_prefix("0x").or(s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    }
}

/// Remove pointer-authentication bits from a return address.
fn strip(v: u64) -> u64 {
    v & 0x0000_7fff_ffff_ffff
}

/// Where the program was loaded, relative to its own addresses.
#[cfg(not(target_family = "wasm"))]
fn find_slide(a: &Analysis, r: &mut dyn Target, modules: &[Module]) -> u64 {
    let p = &a.image.program;
    if p.format == repx_core::Format::Pe {
        if let (Some(real), Some(file)) = (r.program_base(), p.image_base) {
            return real.wrapping_sub(file);
        }
    }
    if matches!(
        p.format,
        repx_core::Format::MachO | repx_core::Format::MachOFat
    ) {
        let Some(text) = p
            .segments
            .iter()
            .find(|s| s.name == "__TEXT")
            .map(|s| s.vaddr)
        else {
            return 0;
        };
        let is_program = |r: &mut dyn Target, at: u64| {
            // mach_header_64 with filetype MH_EXECUTE.
            let mut h = [0u8; 16];
            r.read(at, &mut h) && h[..4] == [0xcf, 0xfa, 0xed, 0xfe] && h[12] == 2
        };
        // At a process's very first instruction, the stack starts with the
        // address of the program's header.
        let sp = r
            .register(if r.arch() == Arch::AArch64 {
                "sp"
            } else {
                "rsp"
            })
            .unwrap_or(0) as u64;
        let mut b = [0u8; 8];
        if r.read(sp, &mut b) {
            let h = u64::from_le_bytes(b);
            if h % 4096 == 0 && is_program(r, h) {
                return h.wrapping_sub(text);
            }
        }
        for m in modules {
            if is_program(r, m.base) {
                return m.base.wrapping_sub(text);
            }
        }
        return 0;
    }
    if p.format == repx_core::Format::Elf {
        if let (Some(e), Some(real)) = (p.entry, r.auxv(9)) {
            return real.wrapping_sub(e);
        }
    }
    0
}
