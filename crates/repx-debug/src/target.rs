//! What a session needs from a live process, however it is reached.
//!
//! [`Remote`] reaches one through a debug server that speaks the GDB remote
//! protocol: Apple's `debugserver`, `gdbserver`, QEMU. On Windows, the
//! [`windows`](crate::windows) module's `Process` drives the system's own
//! debugging interface. A [`Session`](crate::Session) holds either as a
//! `Box<dyn Target>`, so the command line, the terminal interface and the GUI
//! work the same way with both.

use repx_core::{Arch, Json};
use std::time::Duration;

use crate::remote::Remote;

/// Why the process is stopped, in the remote protocol's terms: a signal
/// number, or how it ended. Windows exceptions are given the nearest signal,
/// and [`Target::stop_reason`] says exactly what happened.
#[derive(Clone, Debug, PartialEq)]
pub enum Halt {
    Signal(u8),
    Exited(u8),
    Killed(u8),
}

/// A loaded library or program.
#[derive(Clone, Debug)]
pub struct Module {
    pub base: u64,
    pub path: String,
    /// Where its segments are: start and size.
    pub ranges: Vec<(u64, u64)>,
}

/// A live process, stopped or running.
///
/// Registers are named as GDB names them (`rax`, `rip`, `rflags`, `x0`, `pc`,
/// `cpsr`, `xmm0`); [`known_as`](Target::known_as) maps a name to this
/// target's own. Addresses are the process's.
pub trait Target: Send {
    /// What the process runs. A 32-bit program on 64-bit Windows is x86.
    fn arch(&self) -> Arch;

    /// This target's name for a register, which may differ: Apple's server
    /// calls `x29` `fp`, and GDB's calls `rflags` `eflags`.
    fn known_as(&self, name: &str) -> String;

    /// Whether the target has a register of this name.
    fn has(&self, name: &str) -> bool;

    /// Read a register of the current thread; 0 if there is none.
    fn register(&mut self, name: &str) -> Result<u128, String>;

    fn set_register(&mut self, name: &str, v: u64) -> Result<(), String>;

    /// Copy memory out; `false` if any of it can't be read. Breakpoints the
    /// target has set are not seen: the bytes they replaced are.
    fn read(&mut self, at: u64, out: &mut [u8]) -> bool;

    fn write(&mut self, at: u64, b: &[u8]) -> Result<(), String>;

    /// Whether the process itself could write here. `false` if unknown.
    fn writable(&mut self, at: u64) -> bool;

    /// Set or clear a stop, numbered as the remote protocol's `Z` packets:
    /// 0 a breakpoint in memory, 1 one in the CPU's debug registers, 2 a
    /// watchpoint on writes, 3 on reads, 4 on any access.
    fn point(&mut self, set: bool, kind: u8, at: u64, size: u8) -> Result<(), String>;

    /// Let the current thread take one instruction; [`wait`](Target::wait)
    /// says when it has.
    fn start_step(&mut self) -> Result<(), String>;

    fn start_continue(&mut self) -> Result<(), String>;

    /// Wait for a running process to stop. `None` if it is still running.
    fn wait(&mut self, time: Duration) -> Result<Option<Halt>, String>;

    /// Ask a running process to stop; [`wait`](Target::wait) reports when it
    /// has.
    fn interrupt(&mut self) -> Result<(), String>;

    /// What the program printed, or sent to a debugger, since last taken.
    fn take_output(&mut self) -> String;

    fn threads(&mut self) -> Vec<u64>;

    /// Loaded libraries and the program, where the target can list them.
    fn modules(&mut self) -> Vec<Module>;

    /// An entry of the ELF auxiliary vector, e.g. 9 for the entry point.
    fn auxv(&mut self, _want: u64) -> Option<u64> {
        None
    }

    /// Where the program itself was loaded, if the target was told.
    fn program_base(&mut self) -> Option<u64> {
        None
    }

    /// The last stop in words, where a signal number would say too little: an
    /// exception and its address, a watchpoint, an exit code over 255.
    fn stop_reason(&mut self) -> Option<String> {
        None
    }

    /// What only some targets can show or do, by request: `regions` (the
    /// memory map), `seh`, `handles`, `hide`, `events`, `alloc`, `protect`,
    /// `free`, `swallow` and `detach` on Windows.
    fn inspect(&mut self, r: &Json) -> Result<Json, String> {
        let act = r.get("act").and_then(Json::as_str).unwrap_or("");
        Err(format!("this debug server can't show {act:?}"))
    }

    /// End the program if repX started it, else leave it running.
    fn finish(&mut self);

    /// The debug-server client behind this target, for what only the gdb
    /// remote protocol offers; `None` for Windows' own interface.
    fn as_remote(&mut self) -> Option<&mut Remote> {
        None
    }
}

/// Start a program, stopped before its first instruction: with the system's
/// own debugger on Windows, else through a debug server.
pub fn launch(path: &str, args: &[String], arch: Arch) -> Result<Box<dyn Target>, String> {
    // `REPX_DEBUGSERVER` still chooses a server, for one that is wanted.
    #[cfg(all(windows, target_arch = "x86_64"))]
    if std::env::var_os("REPX_DEBUGSERVER").is_none() {
        return Ok(Box::new(crate::windows::Process::launch(path, args)?));
    }
    Ok(Box::new(Remote::launch(path, args, arch)?))
}

/// Debug a program that is already running, by its process id.
pub fn attach(pid: u32) -> Result<Box<dyn Target>, String> {
    #[cfg(all(windows, target_arch = "x86_64"))]
    {
        Ok(Box::new(crate::windows::Process::attach(pid)?))
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        Err(format!(
            "attaching to process {pid} works on Windows; elsewhere start `gdbserver --attach :PORT {pid}` and use --connect"
        ))
    }
}

impl Target for Remote {
    fn arch(&self) -> Arch {
        self.arch
    }
    fn known_as(&self, name: &str) -> String {
        Remote::known_as(self, name)
    }
    fn has(&self, name: &str) -> bool {
        Remote::has(self, name)
    }
    fn register(&mut self, name: &str) -> Result<u128, String> {
        Remote::register(self, name)
    }
    fn set_register(&mut self, name: &str, v: u64) -> Result<(), String> {
        Remote::set_register(self, name, v)
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> bool {
        Remote::read(self, at, out)
    }
    fn write(&mut self, at: u64, b: &[u8]) -> Result<(), String> {
        Remote::write(self, at, b)
    }
    fn writable(&mut self, at: u64) -> bool {
        Remote::writable(self, at)
    }
    fn point(&mut self, set: bool, kind: u8, at: u64, size: u8) -> Result<(), String> {
        Remote::point(self, set, kind, at, size)
    }
    fn start_step(&mut self) -> Result<(), String> {
        Remote::start_step(self)
    }
    fn start_continue(&mut self) -> Result<(), String> {
        Remote::start_continue(self)
    }
    fn wait(&mut self, time: Duration) -> Result<Option<Halt>, String> {
        Remote::wait(self, time)
    }
    fn interrupt(&mut self) -> Result<(), String> {
        Remote::interrupt(self)
    }
    fn take_output(&mut self) -> String {
        std::mem::take(&mut self.output)
    }
    fn threads(&mut self) -> Vec<u64> {
        Remote::threads(self)
    }
    fn modules(&mut self) -> Vec<Module> {
        Remote::modules(self)
    }
    fn auxv(&mut self, want: u64) -> Option<u64> {
        Remote::auxv(self, want)
    }
    fn as_remote(&mut self) -> Option<&mut Remote> {
        Some(self)
    }

    fn finish(&mut self) {
        Remote::finish(self)
    }
}
