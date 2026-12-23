//! Ported from Ghidra 12.0.3's emulate.cc and emulate.hh (`Emulate`,
//! `EmulateMemory`, `EmulatePcodeCache`, `BreakTable`), and from its Java
//! PcodeExecutor.java, PcodeFrame.java and DefaultPcodeThread.java
//! (Apache-2.0; see third_party/ghidra/NOTICE).
//!
//! [`Machine`] runs p-code: it asks its [`PcodeSource`] for the instruction
//! at the program counter, executes its operations one by one over a
//! [`MemoryState`], and moves on to the fall-through address or wherever a
//! branch sends it. Branches whose target is a constant move within the
//! instruction's own p-code, as in `EmulatePcodeCache::executeBranch`.
//!
//! As in Ghidra:
//! - user-defined operations (`CALLOTHER`) run only if a hook is
//!   registered for their name ([`Machine::userop`]); otherwise the machine
//!   stops, as Ghidra's "Userop not hooked" does;
//! - an address hook runs before the instruction there and may replace it
//!   (`BreakCallBack::addressCallback`, Java's injects);
//! - `MULTIEQUAL`, `INDIRECT` and the decompiler's other operations stop the
//!   machine: they never appear in an instruction's p-code.
//!
//! Hostile p-code can't make it panic or run away: varnodes larger than
//! [`MAX_VARNODE`] bytes, bad intra-instruction branches and unknown spaces
//! are errors, and every run has an operation budget.

use super::arith;
use super::behavior::{kind, Kind};
use super::lang::Lang;
use super::memstate::{LoadImage, MemoryState};
use super::source::{CodeBytes, PcodeSource};
use crate::pcode::{Insn, Op, Opcode, SpaceId, Varnode, CONST};
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::Arc;

/// The largest varnode the machine reads or writes, in bytes. Ghidra's
/// widest registers are 64 bytes (AVX-512) and 256 (SVE).
pub const MAX_VARNODE: u32 = 1024;

/// P-code operations one instruction may run before the machine gives up
/// on it (a loop within one instruction, such as `REP` or a bit scan, runs
/// many).
pub const MAX_OPS_PER_INSN: u64 = 1 << 22;

/// Why the machine stopped.
#[derive(Clone, PartialEq, Debug)]
pub enum Stop {
    /// Finished the step that was asked for.
    Step,
    /// About to execute the instruction at a breakpoint.
    Breakpoint(u64),
    /// Control reached one of the [`stop_at`](Machine::stop_at) addresses
    /// (a called function returning to its sentinel).
    Reached(u64),
    /// An address hook or a user-defined operation asked to stop.
    Hook(u64),
    /// Ran the instruction budget given to [`run`](Machine::run); run again
    /// to continue.
    Limit,
    Error(Fault),
}

/// What went wrong, and where.
#[derive(Clone, PartialEq, Debug)]
pub struct Fault {
    /// The instruction's address.
    pub addr: u64,
    /// The p-code operation within it, if one was running.
    pub op: Option<usize>,
    pub what: String,
}

impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.op {
            Some(k) => write!(f, "0x{:x} (p-code op {k}): {}", self.addr, self.what),
            None => write!(f, "0x{:x}: {}", self.addr, self.what),
        }
    }
}

/// What an address hook wants done with the instruction it ran before.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Hook {
    /// Execute the instruction as usual.
    Continue,
    /// The hook did the instruction's work and set the program counter.
    Replace,
    /// Stop before the instruction.
    Stop,
}

/// What a user-defined operation's hook did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Userop {
    /// Go on to the next operation.
    Continue,
    /// Go to this address instead.
    Goto(u64),
    /// Stop the machine.
    Stop,
}

pub type AddressHook = Box<dyn FnMut(&mut Machine) -> Hook + Send>;
pub type UseropHook = Box<dyn FnMut(&mut Machine, &Op) -> Result<Userop, String> + Send>;

/// Where control goes after an operation.
enum Flow {
    Next,
    /// To operation `k` of this instruction (or past its end).
    Within(usize),
    To(u64),
    Stop(Stop),
}

/// A p-code machine: memory, registers, and where it is.
pub struct Machine {
    pub lang: Arc<Lang>,
    pub mem: MemoryState,
    source: Box<dyn PcodeSource + Send>,
    /// The address of the instruction executing or about to.
    pub pc: u64,
    insn: Option<Arc<Insn>>,
    /// The next operation of `insn` to run.
    op: usize,
    ops_in_insn: u64,
    /// Instructions completed.
    pub count: u64,
    /// P-code operations executed.
    pub ops: u64,
    breakpoints: BTreeSet<u64>,
    stops: BTreeSet<u64>,
    hooks: HashMap<u64, AddressHook>,
    userops: HashMap<String, UseropHook>,
    /// Set after stopping at a stop address or breakpoint, and after a hook
    /// stopped, so continuing executes the instruction instead of stopping
    /// again.
    past_break: bool,
    past_hook: bool,
    /// Context variables changed while running, by name.
    context: Vec<(String, u64)>,
}

struct Code<'a>(&'a MemoryState, SpaceId, &'a [(String, u64)]);

impl CodeBytes for Code<'_> {
    fn code(&self, addr: u64, buf: &mut [u8]) {
        self.0.get_chunk(self.1, addr, buf);
    }

    fn context(&self, name: &str) -> Option<u64> {
        self.2.iter().find(|c| c.0 == name).map(|c| c.1)
    }
}

fn mask(size: u32) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (8 * size)) - 1
    }
}

impl Machine {
    pub fn new(lang: Arc<Lang>, source: Box<dyn PcodeSource + Send>) -> Machine {
        let mem = MemoryState::new(&lang.spaces);
        let mut m = Machine {
            lang,
            mem,
            source,
            pc: 0,
            insn: None,
            op: 0,
            ops_in_insn: 0,
            count: 0,
            ops: 0,
            breakpoints: BTreeSet::new(),
            stops: BTreeSet::new(),
            hooks: HashMap::new(),
            userops: HashMap::new(),
            past_break: false,
            past_hook: false,
            context: Vec::new(),
        };
        m.default_userops();
        super::procs::install(&mut m);
        m
    }

    /// Java's `PcodeEmulationLibrary`: `emu_swi` interrupts the machine, and
    /// `emu_injection_err` reports a hook that couldn't be set up.
    fn default_userops(&mut self) {
        self.userop("emu_swi", |_, _| Ok(Userop::Stop));
        self.userop("emu_injection_err", |_, _| {
            Err("an injected hook failed to compile".into())
        });
    }

    /// Put the program's bytes under the code space.
    pub fn load(&mut self, image: Arc<dyn LoadImage>) {
        self.mem.set_image(self.lang.code, image);
    }

    /// Continue at `addr`, at the start of its instruction.
    pub fn jump(&mut self, addr: u64) {
        self.pc = addr;
        self.insn = None;
        self.op = 0;
        self.past_break = false;
        self.past_hook = false;
    }

    pub fn breakpoint(&mut self, addr: u64, on: bool) {
        if on {
            self.breakpoints.insert(addr);
        } else {
            self.breakpoints.remove(&addr);
        }
    }

    pub fn breakpoints(&self) -> impl Iterator<Item = &u64> {
        self.breakpoints.iter()
    }

    /// Stop with [`Stop::Reached`] when control comes to `addr`.
    pub fn stop_at(&mut self, addr: u64) {
        self.stops.insert(addr);
    }

    /// Run `f` before each execution of the instruction at `addr`.
    pub fn hook(&mut self, addr: u64, f: impl FnMut(&mut Machine) -> Hook + Send + 'static) {
        self.hooks.insert(addr, Box::new(f));
    }

    pub fn unhook(&mut self, addr: u64) {
        self.hooks.remove(&addr);
    }

    /// Define the user-defined operation `name` (a `CALLOTHER`).
    pub fn userop(
        &mut self,
        name: &str,
        f: impl FnMut(&mut Machine, &Op) -> Result<Userop, String> + Send + 'static,
    ) {
        self.userops.insert(name.to_string(), Box::new(f));
    }

    /// Treat these user-defined operations as doing nothing: right for
    /// fences, lock prefixes and hints when one thread runs alone.
    pub fn nop_userops(&mut self, names: &[&str]) {
        for n in names {
            self.userop(n, |_, _| Ok(Userop::Continue));
        }
    }

    /// Set a context variable for the translator (Ghidra's
    /// `setContextRegisterValue`).
    pub fn set_context(&mut self, name: &str, value: u64) {
        match self.context.iter_mut().find(|c| c.0 == name) {
            Some(c) => c.1 = value,
            None => self.context.push((name.to_string(), value)),
        }
    }

    pub fn context(&self, name: &str) -> Option<u64> {
        self.context.iter().find(|c| c.0 == name).map(|c| c.1)
    }

    pub fn has_userop(&self, name: &str) -> bool {
        self.userops.contains_key(name)
    }

    // ---- values ----

    /// A varnode's value, up to 8 bytes.
    pub fn read(&self, v: &Varnode) -> u64 {
        if v.space == CONST {
            v.offset & mask(v.size)
        } else {
            self.mem.get_value(v.space, v.offset, v.size as usize)
        }
    }

    pub fn write(&mut self, v: &Varnode, value: u64) {
        if v.space != CONST {
            self.mem
                .set_value(v.space, v.offset, v.size as usize, value & mask(v.size));
        }
    }

    /// A varnode's value of any size, as little-endian bytes of the number.
    pub fn read_le(&self, v: &Varnode) -> Vec<u8> {
        if v.space == CONST {
            let mut b = v.offset.to_le_bytes().to_vec();
            b.resize(v.size as usize, 0);
            b.truncate(v.size as usize);
            b
        } else {
            self.mem.get_le(v.space, v.offset, v.size as usize)
        }
    }

    pub fn write_le(&mut self, v: &Varnode, value: &[u8]) {
        if v.space != CONST {
            self.mem.set_le(v.space, v.offset, value);
        }
    }

    pub fn reg(&self, name: &str) -> Option<u64> {
        self.lang.register(name).map(|v| self.read(&v))
    }

    /// Set a register by name; false if there is no such register.
    pub fn set_reg(&mut self, name: &str, value: u64) -> bool {
        match self.lang.register(name) {
            Some(v) => {
                self.write(&v, value);
                true
            }
            None => false,
        }
    }

    /// Bytes of the code space (`ram`).
    pub fn peek(&self, addr: u64, out: &mut [u8]) {
        self.mem.get_chunk(self.lang.code, addr, out);
    }

    pub fn poke(&mut self, addr: u64, data: &[u8]) {
        self.mem.set_chunk(self.lang.code, addr, data);
    }

    /// The instruction at the program counter, translated if need be.
    pub fn current(&mut self) -> Result<Arc<Insn>, String> {
        if let Some(i) = &self.insn {
            return Ok(i.clone());
        }
        let i = self
            .source
            .insn(self.pc, &Code(&self.mem, self.lang.code, &self.context))?;
        self.insn = Some(i.clone());
        self.op = 0;
        self.ops_in_insn = 0;
        Ok(i)
    }

    /// Where execution is within the current instruction's p-code.
    pub fn op_index(&self) -> usize {
        self.op
    }

    fn fault(&self, op: Option<usize>, what: impl Into<String>) -> Stop {
        Stop::Error(Fault {
            addr: self.pc,
            op,
            what: what.into(),
        })
    }

    // ---- execution ----

    /// At an instruction's start: stops, breakpoints and hooks.
    fn arrive(&mut self) -> Option<Stop> {
        if !self.past_break {
            if self.stops.contains(&self.pc) {
                self.past_break = true;
                return Some(Stop::Reached(self.pc));
            }
            if self.breakpoints.contains(&self.pc) {
                self.past_break = true;
                return Some(Stop::Breakpoint(self.pc));
            }
        }
        let at = self.pc;
        if !self.past_hook {
            if let Some(mut h) = self.hooks.remove(&at) {
                let r = h(self);
                self.hooks.entry(at).or_insert(h);
                match r {
                    Hook::Continue => {}
                    Hook::Replace => {
                        self.insn = None;
                        self.count += 1;
                        if self.pc == at {
                            // Nothing moved: don't run the hook again at once.
                            self.past_break = true;
                            self.past_hook = true;
                        }
                        return Some(Stop::Step);
                    }
                    Hook::Stop => {
                        self.past_break = true;
                        self.past_hook = true;
                        return Some(Stop::Hook(at));
                    }
                }
            }
        }
        self.past_break = false;
        self.past_hook = false;
        if let Some(pc) = self.lang.pc {
            let v = self.pc;
            self.write(&pc, v);
        }
        None
    }

    /// Execute one p-code operation (Ghidra's `stepPcodeOp`). At the start
    /// of an instruction this first checks for stops, breakpoints and hooks.
    pub fn step_op(&mut self) -> Stop {
        if self.insn.is_none() {
            if let Some(s) = self.arrive() {
                return s;
            }
        }
        let insn = match self.current() {
            Ok(i) => i,
            Err(e) => return self.fault(None, e),
        };
        if self.op >= insn.ops.len() {
            return self.fall(&insn);
        }
        let k = self.op;
        self.ops += 1;
        self.ops_in_insn += 1;
        if self.ops_in_insn > MAX_OPS_PER_INSN {
            return self.fault(Some(k), "p-code loop within one instruction ran too long");
        }
        match self.execute(&insn.ops[k], k, &insn) {
            Ok(Flow::Next) => {
                self.op = k + 1;
                if self.op >= insn.ops.len() {
                    return self.fall(&insn);
                }
                Stop::Step
            }
            Ok(Flow::Within(j)) => {
                if j >= insn.ops.len() {
                    return self.fall(&insn);
                }
                self.op = j;
                Stop::Step
            }
            Ok(Flow::To(addr)) => {
                self.count += 1;
                self.jump(addr);
                Stop::Step
            }
            Ok(Flow::Stop(s)) => {
                // Continuing resumes after the operation that stopped.
                self.op = k + 1;
                if self.op >= insn.ops.len() {
                    self.fall(&insn);
                }
                s
            }
            Err(e) => self.fault(Some(k), e),
        }
    }

    /// Fall through to the next instruction.
    fn fall(&mut self, insn: &Insn) -> Stop {
        self.count += 1;
        let next = insn.addr.wrapping_add(insn.len as u64);
        self.jump(next);
        Stop::Step
    }

    /// Execute up to the end of the current instruction, or one whole
    /// instruction (Ghidra's `executeInstruction`).
    pub fn step(&mut self) -> Stop {
        let start = self.count;
        loop {
            let s = self.step_op();
            if s != Stop::Step {
                return s;
            }
            if self.count != start {
                return Stop::Step;
            }
        }
    }

    /// Run until something stops the machine, or `limit` instructions.
    pub fn run(&mut self, limit: u64) -> Stop {
        let end = self.count.saturating_add(limit);
        while self.count < end {
            match self.step() {
                Stop::Step => {}
                s => return s,
            }
        }
        Stop::Limit
    }

    fn check(&self, v: &Varnode) -> Result<(), String> {
        if v.size > MAX_VARNODE {
            return Err(format!("a varnode of {} bytes is too large", v.size));
        }
        if v.space != CONST && self.lang.spaces.get(v.space).is_none() {
            return Err(format!("unknown space {}", v.space));
        }
        Ok(())
    }

    fn execute(&mut self, op: &Op, k: usize, insn: &Insn) -> Result<Flow, String> {
        for v in op.out.iter().chain(&op.ins) {
            self.check(v)?;
        }
        let input = |n: usize| {
            op.ins
                .get(n)
                .copied()
                .ok_or_else(|| format!("{} needs input {n}", op.code))
        };
        let output = || op.out.ok_or_else(|| format!("{} needs an output", op.code));
        use Opcode::*;
        match op.code {
            Load => {
                let space = input(0)?.offset as SpaceId;
                if self.lang.spaces.get(space).is_none() {
                    return Err(format!("LOAD from unknown space {space}"));
                }
                let out = output()?;
                if space == CONST {
                    // The constant space holds its own addresses: SLEIGH
                    // specifications use `*[const]` to turn a value into a
                    // varnode (MemoryState::getValue returns the offset).
                    let mut v = self.read_le(&input(1)?);
                    v.resize(out.size as usize, 0);
                    self.write_le(&out, &v);
                    return Ok(Flow::Next);
                }
                let off = self
                    .read(&input(1)?)
                    .wrapping_mul(self.mem.word_size(space));
                let v = self.mem.get_le(space, off, out.size as usize);
                self.write_le(&out, &v);
                Ok(Flow::Next)
            }
            Store => {
                let space = input(0)?.offset as SpaceId;
                if space == CONST {
                    return Err("STORE to the constant space".into());
                }
                if self.lang.spaces.get(space).is_none() {
                    return Err(format!("STORE to unknown space {space}"));
                }
                let off = self
                    .read(&input(1)?)
                    .wrapping_mul(self.mem.word_size(space));
                let v = self.read_le(&input(2)?);
                self.mem.set_le(space, off, &v);
                Ok(Flow::Next)
            }
            Branch | Call => self.branch(&input(0)?, k, insn.ops.len()),
            CBranch => {
                if self.read(&input(1)?) != 0 {
                    self.branch(&input(0)?, k, insn.ops.len())
                } else {
                    Ok(Flow::Next)
                }
            }
            BranchInd | CallInd | Return => Ok(Flow::To(self.read(&input(0)?))),
            CallOther => self.callother(op),
            MultiEqual | Indirect | Cast | SegmentOp | CPoolRef | New => Err(format!(
                "{} doesn't appear in an instruction's p-code and can't be emulated",
                op.code
            )),
            _ => {
                let out = output()?;
                let a = input(0)?;
                match kind(op.code) {
                    Kind::Unary => {
                        if a.size <= 8 && out.size <= 8 {
                            let v = arith::unary64(
                                op.code,
                                out.size as usize,
                                a.size as usize,
                                self.read(&a),
                            )
                            .map_err(|e| e.to_string())?;
                            self.write(&out, v);
                        } else {
                            let v = arith::unary(
                                op.code,
                                out.size as usize,
                                a.size as usize,
                                &self.read_le(&a),
                            )
                            .map_err(|e| e.to_string())?;
                            self.write_le(&out, &v);
                        }
                    }
                    _ => {
                        let b = input(1)?;
                        if a.size <= 8 && b.size <= 8 && out.size <= 8 {
                            let v = arith::binary64(
                                op.code,
                                out.size as usize,
                                a.size as usize,
                                self.read(&a),
                                self.read(&b),
                            )
                            .map_err(|e| e.to_string())?;
                            self.write(&out, v);
                        } else {
                            let v = arith::binary(
                                op.code,
                                out.size as usize,
                                a.size as usize,
                                &self.read_le(&a),
                                b.size as usize,
                                &self.read_le(&b),
                            )
                            .map_err(|e| e.to_string())?;
                            self.write_le(&out, &v);
                        }
                    }
                }
                Ok(Flow::Next)
            }
        }
    }

    /// A branch to an address, or, for a constant, to another operation of
    /// this instruction (`EmulatePcodeCache::executeBranch`).
    fn branch(&self, dest: &Varnode, k: usize, len: usize) -> Result<Flow, String> {
        if dest.space != CONST {
            return Ok(Flow::To(dest.offset));
        }
        // Ghidra adds the offset to the current index as a 32-bit unsigned
        // number.
        let id = (dest.offset as u32).wrapping_add(k as u32) as usize;
        if id > len {
            return Err("bad intra-instruction branch".into());
        }
        Ok(Flow::Within(id))
    }

    fn callother(&mut self, op: &Op) -> Result<Flow, String> {
        let n = op
            .ins
            .first()
            .ok_or("CALLOTHER without an operation number")?
            .offset;
        let name = self
            .lang
            .userop(n)
            .map(str::to_string)
            .unwrap_or_else(|| format!("userop{n}"));
        let Some(mut h) = self.userops.remove(&name) else {
            return Err(format!(
                "user-defined operation {name} has no definition here"
            ));
        };
        let r = h(self, op);
        self.userops.entry(name).or_insert(h);
        match r? {
            Userop::Continue => Ok(Flow::Next),
            Userop::Goto(a) => Ok(Flow::To(a)),
            Userop::Stop => Ok(Flow::Stop(Stop::Hook(self.pc))),
        }
    }
}
