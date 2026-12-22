//! The process itself, through kernel32 and ntdll.

use super::*;
use crate::target::{Halt, Module, Target};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::c_void;
use std::sync::mpsc;
use std::time::{Duration, Instant};

type Handle = isize;

const DEBUG_ONLY_THIS_PROCESS: u32 = 0x2;
/// Ctrl C in repX's console is for repX, as on macOS and Linux.
const CREATE_NEW_PROCESS_GROUP: u32 = 0x200;
const PROCESS_ALL_ACCESS: u32 = 0x001F_FFFF;
const ERROR_SEM_TIMEOUT: i32 = 121;
const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;
const OBJECT_NAME_INFORMATION: u32 = 1;
const OBJECT_TYPE_INFORMATION: u32 = 2;
const PROCESS_BASIC_INFORMATION: u32 = 0;
const PROCESS_WOW64_INFORMATION: u32 = 26;
const THREAD_BASIC_INFORMATION: u32 = 0;
const DUPLICATE_SAME_ACCESS: u32 = 2;
const FILE_TYPE_DISK: u32 = 1;
const STARTF_USESTDHANDLES: u32 = 0x100;
/// STD_INPUT_HANDLE, STD_OUTPUT_HANDLE and STD_ERROR_HANDLE.
const STD_HANDLES: [u32; 3] = [-10i32 as u32, -11i32 as u32, -12i32 as u32];
const INT3: u8 = 0xCC;

#[link(name = "kernel32")]
extern "system" {
    fn CreateProcessW(
        application: *const u16,
        command_line: *mut u16,
        process_attributes: *const c_void,
        thread_attributes: *const c_void,
        inherit_handles: i32,
        flags: u32,
        environment: *const c_void,
        directory: *const u16,
        startup: *const StartupInfo,
        information: *mut ProcessInformation,
    ) -> i32;
    fn CloseHandle(h: Handle) -> i32;
    fn WaitForDebugEvent(event: *mut DebugEvent, milliseconds: u32) -> i32;
    fn ContinueDebugEvent(process: u32, thread: u32, status: u32) -> i32;
    fn DebugActiveProcess(process: u32) -> i32;
    fn DebugActiveProcessStop(process: u32) -> i32;
    fn DebugSetProcessKillOnExit(kill: i32) -> i32;
    fn DebugBreakProcess(process: Handle) -> i32;
    fn OpenProcess(access: u32, inherit: i32, process: u32) -> Handle;
    fn TerminateProcess(process: Handle, code: u32) -> i32;
    fn ReadProcessMemory(
        process: Handle,
        at: *const c_void,
        buffer: *mut c_void,
        size: usize,
        done: *mut usize,
    ) -> i32;
    fn WriteProcessMemory(
        process: Handle,
        at: *mut c_void,
        buffer: *const c_void,
        size: usize,
        done: *mut usize,
    ) -> i32;
    fn FlushInstructionCache(process: Handle, at: *const c_void, size: usize) -> i32;
    fn VirtualQueryEx(
        process: Handle,
        at: *const c_void,
        info: *mut MemoryInfo,
        size: usize,
    ) -> usize;
    fn VirtualAllocEx(
        process: Handle,
        at: *const c_void,
        size: usize,
        kind: u32,
        protect: u32,
    ) -> *mut c_void;
    fn VirtualProtectEx(
        process: Handle,
        at: *const c_void,
        size: usize,
        protect: u32,
        old: *mut u32,
    ) -> i32;
    fn VirtualFreeEx(process: Handle, at: *mut c_void, size: usize, kind: u32) -> i32;
    fn GetThreadContext(thread: Handle, context: *mut Context64) -> i32;
    fn SetThreadContext(thread: Handle, context: *const Context64) -> i32;
    fn Wow64GetThreadContext(thread: Handle, context: *mut Wow64Context) -> i32;
    fn Wow64SetThreadContext(thread: Handle, context: *const Wow64Context) -> i32;
    fn Wow64GetThreadSelectorEntry(thread: Handle, selector: u32, entry: *mut LdtEntry) -> i32;
    fn SuspendThread(thread: Handle) -> u32;
    fn ResumeThread(thread: Handle) -> u32;
    fn IsWow64Process(process: Handle, wow64: *mut i32) -> i32;
    fn GetFinalPathNameByHandleW(file: Handle, path: *mut u16, size: u32, flags: u32) -> u32;
    fn GetProcessHandleCount(process: Handle, count: *mut u32) -> i32;
    fn DuplicateHandle(
        from: Handle,
        handle: Handle,
        to: Handle,
        copy: *mut Handle,
        access: u32,
        inherit: i32,
        options: u32,
    ) -> i32;
    fn GetCurrentProcess() -> Handle;
    fn GetStdHandle(which: u32) -> Handle;
    fn GetFileType(file: Handle) -> u32;
    fn GetProcessId(process: Handle) -> u32;
    fn GetThreadId(thread: Handle) -> u32;
    fn K32GetMappedFileNameW(process: Handle, at: *const c_void, name: *mut u16, size: u32) -> u32;
}

#[link(name = "ntdll")]
extern "system" {
    fn NtQueryInformationProcess(
        process: Handle,
        class: u32,
        info: *mut c_void,
        size: u32,
        returned: *mut u32,
    ) -> i32;
    fn NtQueryInformationThread(
        thread: Handle,
        class: u32,
        info: *mut c_void,
        size: u32,
        returned: *mut u32,
    ) -> i32;
    fn NtQuerySystemInformation(
        class: u32,
        info: *mut c_void,
        size: u32,
        returned: *mut u32,
    ) -> i32;
    fn NtQueryObject(
        handle: Handle,
        class: u32,
        info: *mut c_void,
        size: u32,
        returned: *mut u32,
    ) -> i32;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn last_error() -> String {
    std::io::Error::last_os_error().to_string()
}

/// The last part of a path.
fn short(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// Where a file handle points, as a plain path.
fn file_path(h: Handle) -> Option<String> {
    if h == 0 || h == -1 {
        return None;
    }
    let mut buf = vec![0u16; 1024];
    for _ in 0..2 {
        // SAFETY: `buf` has room for the number of characters given.
        let n =
            unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
        if n == 0 {
            return None;
        }
        if n < buf.len() {
            return Some(plain_path(&String::from_utf16_lossy(&buf[..n])));
        }
        buf.resize(n + 1, 0);
    }
    None
}

/// The path of a file the system handed over with an event, which the
/// debugger must close.
fn take_file_path(h: Handle) -> Option<String> {
    let p = file_path(h);
    if h != 0 && h != -1 {
        // SAFETY: the debug event gave this handle to repX to close.
        unsafe { CloseHandle(h) };
    }
    p
}

/// `UNICODE_STRING` that `NtQueryObject` puts at the start of its answer.
fn object_query(h: Handle, class: u32) -> Option<String> {
    const SIZE: usize = 8192;
    // Words, so the system's structure is aligned.
    let mut buf = vec![0u64; SIZE / 8];
    let mut need = 0u32;
    // SAFETY: the buffer is SIZE bytes, as said.
    let s = unsafe { NtQueryObject(h, class, buf.as_mut_ptr().cast(), SIZE as u32, &mut need) };
    if s < 0 {
        return None;
    }
    let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_le_bytes()).collect();
    let len = u16::from_le_bytes([bytes[0], bytes[1]]) as usize;
    let ptr = u64::from_le_bytes(bytes[8..16].try_into().ok()?) as usize;
    if len == 0 || ptr == 0 {
        return Some(String::new());
    }
    // The text is in the same buffer; nothing outside it is read.
    let off = ptr.checked_sub(buf.as_ptr() as usize)?;
    let text = bytes.get(off..off.checked_add(len)?)?;
    let w: Vec<u16> = text
        .chunks(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Some(String::from_utf16_lossy(&w))
}

/// What a handle names, where asking can't hang.
fn object_name(h: Handle, kind: &str) -> String {
    match kind {
        // Asking a pipe its name can wait for ever; files on disk say theirs.
        // SAFETY (each call): `h` is a handle of repX's own, open until the
        // caller closes it.
        "File" if unsafe { GetFileType(h) } == FILE_TYPE_DISK => file_path(h).unwrap_or_default(),
        "File" => String::new(),
        "Process" => format!("process {}", unsafe { GetProcessId(h) }),
        "Thread" => format!("thread {}", unsafe { GetThreadId(h) }),
        _ => object_query(h, OBJECT_NAME_INFORMATION).unwrap_or_default(),
    }
}

/// Every open handle on the system, `SYSTEM_HANDLE_INFORMATION_EX`.
fn system_handles() -> Option<Vec<u8>> {
    let mut size = 1usize << 20;
    for _ in 0..8 {
        let mut buf = vec![0u64; size / 8];
        let mut need = 0u32;
        // SAFETY: the buffer is `size` bytes, as said.
        let s = unsafe {
            NtQuerySystemInformation(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buf.as_mut_ptr().cast(),
                size as u32,
                &mut need,
            )
        };
        if s == STATUS_INFO_LENGTH_MISMATCH {
            size = (need as usize + (1 << 16)).max(size * 2).min(1 << 30);
            continue;
        }
        return (s >= 0).then(|| buf.iter().flat_map(|w| w.to_le_bytes()).collect());
    }
    None
}

fn store(h: Handle, c: &Ctx) -> Result<(), String> {
    // SAFETY: each context is the layout its call takes, with its flags set.
    let ok = match c {
        Ctx::X64(c) => unsafe { SetThreadContext(h, &**c) },
        Ctx::X86(c) => unsafe { Wow64SetThreadContext(h, &**c) },
    };
    if ok == 0 {
        return Err(format!(
            "could not change the thread's registers: {}",
            last_error()
        ));
    }
    Ok(())
}

fn load(wow64: bool, h: Handle) -> Result<Ctx, String> {
    let ok;
    let c = if wow64 {
        let mut c = Box::new(Wow64Context::zeroed());
        c.context_flags = WOW64_CONTEXT_ALL;
        // SAFETY: `c` is a WOW64_CONTEXT whose flags say what to fill in.
        ok = unsafe { Wow64GetThreadContext(h, &mut *c) };
        Ctx::X86(c)
    } else {
        let mut c = Box::new(Context64::zeroed());
        c.context_flags = CONTEXT_ALL;
        // SAFETY: `c` is a 16-byte aligned CONTEXT whose flags say what to
        // fill in.
        ok = unsafe { GetThreadContext(h, &mut *c) };
        Ctx::X64(c)
    };
    if ok == 0 {
        return Err(format!(
            "could not read the thread's registers: {}",
            last_error()
        ));
    }
    Ok(c)
}

struct Thread {
    id: u32,
    handle: Handle,
    /// Its 64-bit TEB.
    teb: u64,
}

/// A stop taken out for the one step that runs the instruction under it.
#[derive(Clone, Copy)]
enum Lift {
    Soft(u64),
    Hard(usize),
}

struct Step {
    thread: u32,
    lifted: Option<Lift>,
    /// Stepping off a stop to continue: go on once the step is taken.
    then_continue: bool,
}

/// The event the stopped process waits on, and how to answer it.
struct Pending {
    thread: u32,
    status: u32,
}

enum Next {
    Go(u32),
    Stop(Halt, u32),
}

/// The debugged process, owned by the one thread that may wait on it.
struct Debuggee {
    process: Handle,
    pid: u32,
    wow64: bool,
    /// Started by repX, so ended by it; else detached from at the end.
    launched: bool,
    threads: Vec<Thread>,
    /// Whose registers are shown and stepped.
    current: u32,
    pending: Option<Pending>,
    running: bool,
    exited: bool,
    done: bool,
    /// Before the first stop: the system's breakpoint, or attaching's.
    initial: bool,
    /// The 32-bit loader's breakpoint is still to come.
    wx86_initial: bool,
    interrupting: bool,
    image_base: u64,
    image_path: String,
    modules: Vec<Module>,
    /// Breakpoints in memory: address and the byte under the int3.
    soft: BTreeMap<u64, u8>,
    hard: [Option<Slot>; 4],
    /// One thread's registers, read once per stop.
    context: Option<(u32, Ctx)>,
    /// Writable or not, by region, until the process moves.
    regions: Vec<(u64, u64, bool)>,
    output: String,
    reason: Option<String>,
    events: VecDeque<String>,
    step: Option<Step>,
    /// Threads given the trap flag whose single step hasn't come.
    traced: BTreeSet<u32>,
    /// Threads held while another takes a step.
    suspended: Vec<Handle>,
}

impl Debuggee {
    fn new(process: Handle, pid: u32, launched: bool) -> Debuggee {
        Debuggee {
            process,
            pid,
            wow64: false,
            launched,
            threads: Vec::new(),
            current: 0,
            pending: None,
            running: true,
            exited: false,
            done: false,
            initial: true,
            wx86_initial: false,
            interrupting: false,
            image_base: 0,
            image_path: String::new(),
            modules: Vec::new(),
            soft: BTreeMap::new(),
            hard: [None; 4],
            context: None,
            regions: Vec::new(),
            output: String::new(),
            reason: None,
            events: VecDeque::new(),
            step: None,
            traced: BTreeSet::new(),
            suspended: Vec::new(),
        }
    }

    fn launch(path: &str, args: &[String]) -> Result<Debuggee, String> {
        let full = std::fs::canonicalize(path)
            .map_or_else(|_| path.to_string(), |p| p.to_string_lossy().into_owned());
        let exe = plain_path(&full);
        let app = wide(&exe);
        let mut line = wide(&command_line(&exe, args));
        let mut si = StartupInfo::zeroed();
        si.cb = std::mem::size_of::<StartupInfo>() as u32;
        // The program gets repX's input and output, as copies it inherits,
        // whatever they are: a console, a pipe or a file.
        // SAFETY: plain calls on repX's own handles.
        let me = unsafe { GetCurrentProcess() };
        let mut copies = [0 as Handle; 3];
        for (k, which) in STD_HANDLES.iter().enumerate() {
            // SAFETY: as above; a missing handle stays 0.
            let h = unsafe { GetStdHandle(*which) };
            if h != 0 && h != -1 {
                // SAFETY: an inheritable copy, closed below.
                unsafe { DuplicateHandle(me, h, me, &mut copies[k], 0, 1, DUPLICATE_SAME_ACCESS) };
            }
        }
        si.flags = STARTF_USESTDHANDLES;
        (si.std_input, si.std_output, si.std_error) =
            (copies[0] as u64, copies[1] as u64, copies[2] as u64);
        let mut pi = ProcessInformation::zeroed();
        // SAFETY: the strings end in NUL, the command line is writable as
        // CreateProcessW needs, and the structures have the system's layout.
        let ok = unsafe {
            CreateProcessW(
                app.as_ptr(),
                line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
                DEBUG_ONLY_THIS_PROCESS | CREATE_NEW_PROCESS_GROUP,
                std::ptr::null(),
                std::ptr::null(),
                &si,
                &mut pi,
            )
        };
        let e = last_error();
        for h in copies.into_iter().filter(|h| *h != 0) {
            // SAFETY: the copies made above; the program has its own.
            unsafe { CloseHandle(h) };
        }
        if ok == 0 {
            return Err(format!("could not start {exe}: {e}"));
        }
        // SAFETY: CreateProcessW gave this handle; the debug events give
        // another for the thread.
        unsafe { CloseHandle(pi.thread as Handle) };
        let mut d = Debuggee::new(pi.process as Handle, pi.process_id, true);
        d.image_path = exe;
        d.first_stop()?;
        Ok(d)
    }

    fn attach(pid: u32) -> Result<Debuggee, String> {
        // SAFETY: plain calls; the handle is closed when the session ends.
        let h = unsafe { OpenProcess(PROCESS_ALL_ACCESS, 0, pid) };
        if h == 0 {
            return Err(format!("could not open process {pid}: {}", last_error()));
        }
        // SAFETY: as above.
        if unsafe { DebugActiveProcess(pid) } == 0 {
            let e = last_error();
            // SAFETY: the handle just opened.
            unsafe { CloseHandle(h) };
            return Err(format!("could not attach to process {pid}: {e}"));
        }
        // If repX ends, the program it attached to goes on.
        // SAFETY: a plain call about this thread's debugging.
        unsafe { DebugSetProcessKillOnExit(0) };
        let mut d = Debuggee::new(h, pid, false);
        d.first_stop()?;
        Ok(d)
    }

    fn first_stop(&mut self) -> Result<(), String> {
        match self.wait(Duration::from_secs(30))? {
            Some(Halt::Signal(_)) => {
                self.initial = false;
                Ok(())
            }
            Some(h) => Err(format!(
                "the program ended before it could be stopped ({h:?})"
            )),
            None => Err("the program did not stop at the system's breakpoint".into()),
        }
    }

    fn arch(&self) -> Arch {
        if self.wow64 {
            Arch::X86
        } else {
            Arch::X86_64
        }
    }

    fn log(&mut self, s: String) {
        if self.events.len() >= 2000 {
            self.events.pop_front();
        }
        self.events.push_back(s);
    }

    // ---- events ----

    fn wait(&mut self, time: Duration) -> Result<Option<Halt>, String> {
        if !self.running {
            return Err("the program isn't running".into());
        }
        let end = Instant::now() + time;
        loop {
            let ms = end
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(0xffff_0000) as u32;
            let mut ev = DebugEvent::zeroed();
            // SAFETY: `ev` is a DEBUG_EVENT for the call to fill in.
            if unsafe { WaitForDebugEvent(&mut ev, ms) } == 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(ERROR_SEM_TIMEOUT) {
                    return Ok(None);
                }
                return Err(format!("waiting for the program failed: {e}"));
            }
            let (pid, tid) = (ev.process_id, ev.thread_id);
            match self.event(&ev) {
                Next::Go(status) => {
                    // Registers read for this event are stale once it runs.
                    self.context = None;
                    // SAFETY: answers the event just received.
                    if unsafe { ContinueDebugEvent(pid, tid, status) } == 0 {
                        return Err(format!("could not let the program go on: {}", last_error()));
                    }
                }
                Next::Stop(h, status) => {
                    self.pending = Some(Pending {
                        thread: tid,
                        status,
                    });
                    self.running = false;
                    self.stop_stepping();
                    return Ok(Some(h));
                }
            }
            if Instant::now() >= end {
                return Ok(None);
            }
        }
    }

    fn event(&mut self, ev: &DebugEvent) -> Next {
        let tid = ev.thread_id;
        // SAFETY (each read of `ev.info`): the event's code says which member
        // the system filled in, and every member is plain data.
        match ev.code {
            CREATE_PROCESS_DEBUG_EVENT => {
                let i = unsafe { ev.info.create_process };
                self.image_base = i.base;
                let mut wow = 0i32;
                // SAFETY: `wow` receives a BOOL.
                unsafe { IsWow64Process(self.process, &mut wow) };
                self.wow64 = wow != 0;
                self.wx86_initial = self.wow64;
                self.threads.push(Thread {
                    id: tid,
                    handle: i.thread as Handle,
                    teb: i.thread_local_base,
                });
                self.current = tid;
                let path =
                    take_file_path(i.file as Handle).unwrap_or_else(|| self.image_path.clone());
                if self.image_path.is_empty() {
                    self.image_path = path.clone();
                }
                self.log(format!(
                    "process {} started: {path} at 0x{:x}{}",
                    self.pid,
                    i.base,
                    if self.wow64 { ", 32-bit" } else { "" }
                ));
                self.add_module(i.base, path);
                Next::Go(DBG_CONTINUE)
            }
            CREATE_THREAD_DEBUG_EVENT => {
                let i = unsafe { ev.info.create_thread };
                self.threads.push(Thread {
                    id: tid,
                    handle: i.thread as Handle,
                    teb: i.thread_local_base,
                });
                if self.hard.iter().any(Option::is_some) {
                    let _ = self.apply_hard(tid, None);
                }
                self.log(format!("thread {tid} started at 0x{:x}", i.start));
                Next::Go(DBG_CONTINUE)
            }
            EXIT_THREAD_DEBUG_EVENT => {
                let code = unsafe { ev.info.exit_code };
                self.threads.retain(|t| t.id != tid);
                self.traced.remove(&tid);
                if self.context.as_ref().is_some_and(|c| c.0 == tid) {
                    self.context = None;
                }
                if self.current == tid {
                    self.current = self.threads.first().map_or(0, |t| t.id);
                }
                self.log(format!("thread {tid} ended with code {code}"));
                Next::Go(DBG_CONTINUE)
            }
            EXIT_PROCESS_DEBUG_EVENT => {
                let code = unsafe { ev.info.exit_code };
                self.exited = true;
                if code > 255 {
                    let name = exception_name(code).map_or(String::new(), |n| format!(" ({n})"));
                    self.reason = Some(format!("exited with code 0x{code:x}{name}"));
                }
                self.log(format!("process ended with code {code}"));
                Next::Stop(Halt::Exited(code as u8), DBG_CONTINUE)
            }
            LOAD_DLL_DEBUG_EVENT => {
                let i = unsafe { ev.info.load_dll };
                let path = take_file_path(i.file as Handle)
                    .or_else(|| self.image_name(i.image_name, i.unicode != 0))
                    .or_else(|| self.mapped_name(i.base))
                    .unwrap_or_else(|| format!("module at 0x{:x}", i.base));
                self.log(format!("loaded {path} at 0x{:x}", i.base));
                self.add_module(i.base, path);
                Next::Go(DBG_CONTINUE)
            }
            UNLOAD_DLL_DEBUG_EVENT => {
                let base = unsafe { ev.info.unload_base };
                if let Some(k) = self.modules.iter().position(|m| m.base == base) {
                    let m = self.modules.remove(k);
                    self.log(format!("unloaded {}", m.path));
                }
                Next::Go(DBG_CONTINUE)
            }
            OUTPUT_DEBUG_STRING_EVENT => {
                let i = unsafe { ev.info.output };
                let text = self.debug_string(i);
                self.log(format!("debug string: {}", text.trim_end()));
                self.output.push_str(&text);
                if !text.ends_with('\n') {
                    self.output.push('\n');
                }
                Next::Go(DBG_CONTINUE)
            }
            EXCEPTION_DEBUG_EVENT => {
                let x = unsafe { ev.info.exception };
                self.exception(tid, &x)
            }
            RIP_EVENT => {
                let [error, kind] = unsafe { ev.info.rip };
                self.log(format!("the system reported error {error} (kind {kind})"));
                Next::Go(DBG_CONTINUE)
            }
            c => {
                self.log(format!("debug event {c}"));
                Next::Go(DBG_CONTINUE)
            }
        }
    }

    fn exception(&mut self, tid: u32, x: &ExceptionInfo) -> Next {
        let r = &x.record;
        let (code, at, first) = (r.code, r.address, x.first_chance != 0);
        match code {
            STATUS_BREAKPOINT | STATUS_WX86_BREAKPOINT => return self.breakpoint(tid, code, at),
            STATUS_SINGLE_STEP | STATUS_WX86_SINGLE_STEP => return self.single_step(tid),
            // For a debugger to note; the program handles them itself.
            MS_VC_THREAD_NAME | DBG_PRINTEXCEPTION_C | DBG_PRINTEXCEPTION_WIDE_C => {
                return Next::Go(DBG_EXCEPTION_NOT_HANDLED)
            }
            _ => {}
        }
        let n = (r.parameters as usize).min(r.information.len());
        let what = describe_exception(code, at, &r.information[..n], first);
        self.log(format!("thread {tid}: {what}"));
        self.current = tid;
        self.reason = Some(what);
        // Going on passes it to the program's own handlers.
        Next::Stop(Halt::Signal(signal_of(code)), DBG_EXCEPTION_NOT_HANDLED)
    }

    fn breakpoint(&mut self, tid: u32, code: u32, at: u64) -> Next {
        if self.soft.contains_key(&at) {
            // The CPU has gone past the int3: put the thread back on it.
            let _ = self.edit(tid, |c| c.set_pc(at));
            self.current = tid;
            return Next::Stop(Halt::Signal(5), DBG_CONTINUE);
        }
        if self.initial {
            // Attaching breaks in on a thread of its own; show the program's.
            self.current = self.threads.first().map_or(tid, |t| t.id);
            self.wx86_initial &= code != STATUS_WX86_BREAKPOINT;
            self.log(format!("the system's breakpoint at 0x{at:x}"));
            return Next::Stop(Halt::Signal(5), DBG_CONTINUE);
        }
        if code == STATUS_WX86_BREAKPOINT && self.wx86_initial {
            // The 32-bit loader's own, after the system's.
            self.wx86_initial = false;
            self.log(format!("the 32-bit loader's breakpoint at 0x{at:x}"));
            return Next::Go(DBG_CONTINUE);
        }
        if std::mem::take(&mut self.interrupting) {
            // Windows made a thread to break in; show the program's own.
            self.current = self.threads.first().map_or(tid, |t| t.id);
            self.log("paused".into());
            return Next::Stop(Halt::Signal(2), DBG_CONTINUE);
        }
        self.current = tid;
        let what = format!("the program's own breakpoint (int3) at 0x{at:x}");
        self.log(format!("thread {tid}: {what}"));
        self.reason = Some(what);
        Next::Stop(Halt::Signal(5), DBG_CONTINUE)
    }

    fn single_step(&mut self, tid: u32) -> Next {
        let dr6 = match self.ctx(tid) {
            Ok(c) => c.take_dr6(),
            Err(_) => 0,
        };
        if dr6 != 0 {
            let _ = self.edit(tid, |_| {});
        }
        let ours = self.step.as_ref().is_some_and(|s| s.thread == tid);
        let lifted = match self.step.as_ref().filter(|_| ours).and_then(|s| s.lifted) {
            Some(Lift::Hard(i)) => Some(i),
            _ => None,
        };
        let hit = (0..4).find(|&i| dr6 & 1 << i != 0 && Some(i) != lifted);
        if let Some(s) = hit.and_then(|i| self.hard[i]) {
            self.current = tid;
            self.log(format!("thread {tid}: {}", s.describe()));
            self.reason = Some(s.describe());
            return Next::Stop(Halt::Signal(5), DBG_CONTINUE);
        }
        if ours {
            let Some(step) = self.step.take() else {
                return Next::Go(DBG_CONTINUE);
            };
            self.traced.remove(&tid);
            self.clear_trap(tid);
            self.relift(step.lifted);
            self.resume_suspended();
            if step.then_continue {
                return Next::Go(DBG_CONTINUE);
            }
            self.current = tid;
            return Next::Stop(Halt::Signal(5), DBG_CONTINUE);
        }
        if self.traced.remove(&tid) {
            // A step given before something else stopped the program.
            self.clear_trap(tid);
            return Next::Go(DBG_CONTINUE);
        }
        self.log(format!(
            "thread {tid} raised a single step of its own; passed on"
        ));
        Next::Go(DBG_EXCEPTION_NOT_HANDLED)
    }

    // ---- modules and names ----

    fn add_module(&mut self, base: u64, path: String) {
        let size = self.headers(base).map_or(0x1000, |h| h.size.max(0x1000));
        self.modules.retain(|m| m.base != base);
        self.modules.push(Module {
            base,
            path,
            ranges: vec![(base, size)],
        });
        self.modules.sort_by_key(|m| m.base);
    }

    fn headers(&self, base: u64) -> Option<PeHeaders> {
        pe_headers(base, &mut |a, b| self.read_into(a, b))
    }

    /// The name a load event points to: a pointer to a string, in the program.
    fn image_name(&self, ptr: u64, unicode: bool) -> Option<String> {
        let at = self.u64_at(ptr).filter(|_| ptr != 0 && !self.wow64)?;
        let mut b = vec![0u8; 520];
        let n = [520, 128, 32]
            .into_iter()
            .find(|&n| self.read_into(at, &mut b[..n]))?;
        let s = if unicode {
            let w: Vec<u16> = b[..n]
                .chunks(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&c| c != 0)
                .collect();
            String::from_utf16_lossy(&w)
        } else {
            let end = b[..n].iter().position(|&c| c == 0).unwrap_or(n);
            String::from_utf8_lossy(&b[..end]).into_owned()
        };
        (!s.is_empty()).then(|| plain_path(&s))
    }

    /// The file mapped at an address, as a device path.
    fn mapped_name(&self, at: u64) -> Option<String> {
        let mut buf = vec![0u16; 1024];
        // SAFETY: `buf` has room for the characters given.
        let n = unsafe {
            K32GetMappedFileNameW(
                self.process,
                at as usize as *const c_void,
                buf.as_mut_ptr(),
                buf.len() as u32,
            )
        } as usize;
        (n > 0 && n < buf.len()).then(|| String::from_utf16_lossy(&buf[..n]))
    }

    fn debug_string(&self, i: OutputStringInfo) -> String {
        let n = i.length as usize;
        if i.unicode != 0 {
            let Some(b) = self.read_raw(i.data, n * 2) else {
                return String::new();
            };
            let w: Vec<u16> = b
                .chunks(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&c| c != 0)
                .collect();
            String::from_utf16_lossy(&w)
        } else {
            let Some(b) = self.read_raw(i.data, n) else {
                return String::new();
            };
            let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
            String::from_utf8_lossy(&b[..end]).into_owned()
        }
    }

    fn module_at(&self, at: u64) -> Option<&Module> {
        self.modules
            .iter()
            .find(|m| m.ranges.iter().any(|r| at.wrapping_sub(r.0) < r.1))
    }

    /// `ntdll.dll+0x1234`, or the address alone.
    fn place(&self, at: u64) -> String {
        match self.module_at(at) {
            Some(m) => format!("{}+0x{:x}", short(&m.path), at - m.base),
            None => format!("0x{at:x}"),
        }
    }

    // ---- memory ----

    fn raw_into(&self, at: u64, out: &mut [u8]) -> bool {
        if out.is_empty() {
            return true;
        }
        let mut got = 0usize;
        // SAFETY: `out` has room for the bytes asked for.
        let ok = unsafe {
            ReadProcessMemory(
                self.process,
                at as usize as *const c_void,
                out.as_mut_ptr().cast(),
                out.len(),
                &mut got,
            )
        };
        ok != 0 && got == out.len()
    }

    fn read_raw(&self, at: u64, n: usize) -> Option<Vec<u8>> {
        let mut v = vec![0u8; n];
        self.raw_into(at, &mut v).then_some(v)
    }

    /// Memory as the program has it: breakpoints show the bytes they replaced.
    fn read_into(&self, at: u64, out: &mut [u8]) -> bool {
        if !self.raw_into(at, out) {
            return false;
        }
        for (&a, &orig) in self.soft.range(at..at.saturating_add(out.len() as u64)) {
            out[(a - at) as usize] = orig;
        }
        true
    }

    fn read(&self, at: u64, n: usize) -> Option<Vec<u8>> {
        let mut v = vec![0u8; n];
        self.read_into(at, &mut v).then_some(v)
    }

    fn u32_at(&self, at: u64) -> Option<u32> {
        let mut b = [0u8; 4];
        self.read_into(at, &mut b).then(|| u32::from_le_bytes(b))
    }

    fn u64_at(&self, at: u64) -> Option<u64> {
        let mut b = [0u8; 8];
        self.read_into(at, &mut b).then(|| u64::from_le_bytes(b))
    }

    /// Write, making read-only pages writable for the moment if need be,
    /// and make sure the CPU runs the new code.
    fn poke(&mut self, at: u64, b: &[u8]) -> Result<(), String> {
        let put = |p: Handle| {
            let mut done = 0usize;
            // SAFETY: `b` is the bytes given, of the length given.
            let ok = unsafe {
                WriteProcessMemory(
                    p,
                    at as usize as *mut c_void,
                    b.as_ptr().cast(),
                    b.len(),
                    &mut done,
                )
            };
            ok != 0 && done == b.len()
        };
        if !put(self.process) {
            let mut old = 0u32;
            // SAFETY: changes the protection of the pages written, then puts
            // it back.
            let opened = unsafe {
                VirtualProtectEx(
                    self.process,
                    at as usize as *const c_void,
                    b.len(),
                    PAGE_EXECUTE_READWRITE,
                    &mut old,
                )
            } != 0;
            let ok = opened && put(self.process);
            if opened {
                let mut ignored = 0u32;
                // SAFETY: as above.
                unsafe {
                    VirtualProtectEx(
                        self.process,
                        at as usize as *const c_void,
                        b.len(),
                        old,
                        &mut ignored,
                    )
                };
            }
            if !ok {
                return Err(format!("could not write to 0x{at:x}: {}", last_error()));
            }
        }
        // SAFETY: a plain call about the bytes just written.
        unsafe { FlushInstructionCache(self.process, at as usize as *const c_void, b.len()) };
        Ok(())
    }

    /// Write as the program would see it: under a breakpoint the new byte is
    /// kept for when the breakpoint goes.
    fn write(&mut self, at: u64, b: &[u8]) -> Result<(), String> {
        let mut data = b.to_vec();
        let end = at.saturating_add(b.len() as u64);
        let under: Vec<u64> = self.soft.range(at..end).map(|(a, _)| *a).collect();
        for a in under {
            let k = (a - at) as usize;
            self.soft.insert(a, data[k]);
            data[k] = INT3;
        }
        self.poke(at, &data)
    }

    fn query(&self, at: u64) -> Option<MemoryInfo> {
        let mut m = MemoryInfo::zeroed();
        // SAFETY: `m` is a MEMORY_BASIC_INFORMATION of the size given.
        let n = unsafe {
            VirtualQueryEx(
                self.process,
                at as usize as *const c_void,
                &mut m,
                std::mem::size_of::<MemoryInfo>(),
            )
        };
        (n != 0).then_some(m)
    }

    fn writable(&mut self, at: u64) -> bool {
        if let Some(r) = self.regions.iter().find(|r| at.wrapping_sub(r.0) < r.1) {
            return r.2;
        }
        let Some(m) = self.query(at) else {
            return false;
        };
        let w = m.state == MEM_COMMIT && writable_protection(m.protect);
        self.regions.push((m.base, m.size, w));
        w
    }

    // ---- threads and registers ----

    fn thread_handle(&self, tid: u32) -> Option<Handle> {
        self.threads.iter().find(|t| t.id == tid).map(|t| t.handle)
    }

    fn ctx(&mut self, tid: u32) -> Result<&mut Ctx, String> {
        if self.context.as_ref().map(|c| c.0) != Some(tid) {
            let h = self
                .thread_handle(tid)
                .ok_or_else(|| format!("there is no thread {tid}"))?;
            self.context = Some((tid, load(self.wow64, h)?));
        }
        match &mut self.context {
            Some((_, c)) => Ok(c),
            None => Err("no registers".into()),
        }
    }

    /// Change a thread's registers, and write them back.
    fn edit(&mut self, tid: u32, f: impl FnOnce(&mut Ctx)) -> Result<(), String> {
        let h = self
            .thread_handle(tid)
            .ok_or_else(|| format!("there is no thread {tid}"))?;
        let c = self.ctx(tid)?;
        f(c);
        let r = store(h, c);
        if r.is_err() {
            self.context = None;
        }
        r
    }

    fn pc(&mut self, tid: u32) -> Result<u64, String> {
        Ok(self.ctx(tid)?.pc())
    }

    fn clear_trap(&mut self, tid: u32) {
        let _ = self.edit(tid, |c| c.set_flags(c.flags() & !TRAP_FLAG));
    }

    fn teb(&self, tid: u32) -> Option<u64> {
        let t = self.threads.iter().find(|t| t.id == tid)?;
        if t.teb != 0 {
            return Some(t.teb);
        }
        let mut b = [0u64; 6];
        let mut n = 0u32;
        // SAFETY: THREAD_BASIC_INFORMATION is 48 bytes.
        let s = unsafe {
            NtQueryInformationThread(
                t.handle,
                THREAD_BASIC_INFORMATION,
                b.as_mut_ptr().cast(),
                48,
                &mut n,
            )
        };
        (s >= 0 && b[1] != 0).then_some(b[1])
    }

    /// The 32-bit TEB, where FS points for a thread's 32-bit code.
    fn teb32(&mut self, tid: u32) -> Option<u64> {
        let fs = self.ctx(tid).ok().and_then(|c| c.get("fs")).unwrap_or(0) as u32;
        let h = self.thread_handle(tid)?;
        let mut e = LdtEntry::default();
        // SAFETY: `e` receives an LDT_ENTRY.
        if fs != 0 && unsafe { Wow64GetThreadSelectorEntry(h, fs, &mut e) } != 0 && e.base() != 0 {
            return Some(e.base() as u64);
        }
        Some(self.teb(tid)? + TEB32_AFTER_TEB64)
    }

    fn peb(&self) -> Option<u64> {
        let mut b = [0u64; 6];
        let mut n = 0u32;
        // SAFETY: PROCESS_BASIC_INFORMATION is 48 bytes.
        let s = unsafe {
            NtQueryInformationProcess(
                self.process,
                PROCESS_BASIC_INFORMATION,
                b.as_mut_ptr().cast(),
                48,
                &mut n,
            )
        };
        (s >= 0 && b[1] != 0).then_some(b[1])
    }

    fn peb32(&self) -> Option<u64> {
        if !self.wow64 {
            return None;
        }
        let mut v = 0u64;
        let mut n = 0u32;
        // SAFETY: the answer is one pointer-sized value.
        let s = unsafe {
            NtQueryInformationProcess(
                self.process,
                PROCESS_WOW64_INFORMATION,
                (&mut v as *mut u64).cast(),
                8,
                &mut n,
            )
        };
        (s >= 0 && v != 0).then_some(v)
    }

    fn register(&mut self, name: &str) -> Result<u128, String> {
        let tid = self.current;
        match name {
            "gs_base" if !self.wow64 => Ok(self.teb(tid).unwrap_or(0) as u128),
            "fs_base" if self.wow64 => Ok(self.teb32(tid).unwrap_or(0) as u128),
            _ => Ok(self.ctx(tid)?.get(name).unwrap_or(0)),
        }
    }

    fn set_register(&mut self, name: &str, v: u64) -> Result<(), String> {
        let tid = self.current;
        let mut known = false;
        self.edit(tid, |c| known = c.set(name, v))?;
        if known {
            Ok(())
        } else {
            Err(format!("no register {name} to change"))
        }
    }

    fn apply_hard(&mut self, tid: u32, without: Option<usize>) -> Result<(), String> {
        let slots = self.hard;
        self.edit(tid, |c| c.set_debug(&slots, without))
    }

    /// Every thread's debug registers as the slots say. A thread with no
    /// 32-bit context in a 32-bit program is passed over.
    fn apply_hard_all(&mut self) -> Result<(), String> {
        let ids: Vec<u32> = self.threads.iter().map(|t| t.id).collect();
        let mut last = Ok(());
        let mut any = ids.is_empty();
        for id in ids {
            match self.apply_hard(id, None) {
                Ok(()) => any = true,
                Err(e) => last = Err(e),
            }
        }
        if any {
            Ok(())
        } else {
            last
        }
    }

    // ---- control ----

    fn stopped(&self) -> Result<(), String> {
        if self.done {
            return Err("the process has been let go".into());
        }
        if self.exited {
            return Err("the program has ended".into());
        }
        if self.running || self.pending.is_none() {
            return Err("the program is running".into());
        }
        Ok(())
    }

    fn point(&mut self, set: bool, kind: u8, at: u64, size: u8) -> Result<(), String> {
        self.stopped()?;
        if kind == 0 {
            if set {
                if self.soft.contains_key(&at) {
                    return Ok(());
                }
                let orig = self
                    .read_raw(at, 1)
                    .ok_or_else(|| format!("nothing is mapped at 0x{at:x}"))?[0];
                self.poke(at, &[INT3])?;
                self.soft.insert(at, orig);
            } else if let Some(orig) = self.soft.remove(&at) {
                self.poke(at, &[orig])?;
            }
            return Ok(());
        }
        let slot = Slot::new(kind, at, size)?;
        if set {
            if self.hard.contains(&Some(slot)) {
                return Ok(());
            }
            let i = self
                .hard
                .iter()
                .position(Option::is_none)
                .ok_or("all four debug registers are in use; clear one first")?;
            self.hard[i] = Some(slot);
        } else {
            let Some(i) = self
                .hard
                .iter()
                .position(|s| s.is_some_and(|s| s.at == slot.at && s.access == slot.access))
            else {
                return Ok(());
            };
            self.hard[i] = None;
        }
        self.apply_hard_all()
    }

    /// Give a thread the trap flag, first lifting a stop it stands on; hold
    /// the other threads meanwhile. `false` if continuing needs no step.
    fn begin_step(&mut self, tid: u32, then_continue: bool) -> Result<bool, String> {
        let pc = self.pc(tid).ok();
        let soft = pc.filter(|p| self.soft.contains_key(p));
        let hard = pc.and_then(|p| {
            self.hard
                .iter()
                .position(|s| s.is_some_and(|s| s.access == Access::Execute && s.at == p))
        });
        if then_continue && soft.is_none() && hard.is_none() {
            return Ok(false);
        }
        self.edit(tid, |c| c.set_flags(c.flags() | TRAP_FLAG))?;
        let lifted = if let Some(p) = soft {
            let orig = self.soft[&p];
            if let Err(e) = self.poke(p, &[orig]) {
                self.clear_trap(tid);
                return Err(e);
            }
            Some(Lift::Soft(p))
        } else if let Some(i) = hard {
            if let Err(e) = self.apply_hard(tid, Some(i)) {
                self.clear_trap(tid);
                return Err(e);
            }
            Some(Lift::Hard(i))
        } else {
            None
        };
        self.traced.insert(tid);
        for t in &self.threads {
            // SAFETY: a thread handle the debug events gave.
            if t.id != tid && unsafe { SuspendThread(t.handle) } != u32::MAX {
                self.suspended.push(t.handle);
            }
        }
        self.step = Some(Step {
            thread: tid,
            lifted,
            then_continue,
        });
        Ok(true)
    }

    fn relift(&mut self, l: Option<Lift>) {
        match l {
            Some(Lift::Soft(at)) if self.soft.contains_key(&at) => {
                let _ = self.poke(at, &[INT3]);
            }
            Some(Lift::Hard(_)) => {
                let _ = self.apply_hard_all();
            }
            _ => {}
        }
    }

    fn resume_suspended(&mut self) {
        for h in std::mem::take(&mut self.suspended) {
            // SAFETY: a thread repX suspended.
            unsafe { ResumeThread(h) };
        }
    }

    /// A stop that cut a step short: put things back as they were.
    fn stop_stepping(&mut self) {
        if let Some(s) = self.step.take() {
            self.clear_trap(s.thread);
            self.relift(s.lifted);
        }
        self.resume_suspended();
    }

    fn resume(&mut self) -> Result<(), String> {
        let Some(p) = self.pending.take() else {
            return Err("the program is running".into());
        };
        self.context = None;
        self.regions.clear();
        self.reason = None;
        // SAFETY: answers the event the program is stopped at.
        if unsafe { ContinueDebugEvent(self.pid, p.thread, p.status) } == 0 {
            let e = last_error();
            self.pending = Some(p);
            return Err(format!("could not let the program go on: {e}"));
        }
        self.running = true;
        Ok(())
    }

    fn start_step(&mut self) -> Result<(), String> {
        self.stopped()?;
        let tid = self.current;
        self.begin_step(tid, false)?;
        self.resume().inspect_err(|_| self.stop_stepping())
    }

    fn start_continue(&mut self) -> Result<(), String> {
        self.stopped()?;
        let tid = self.pending.as_ref().map_or(self.current, |p| p.thread);
        self.begin_step(tid, true)?;
        self.resume().inspect_err(|_| self.stop_stepping())
    }

    fn interrupt(&mut self) -> Result<(), String> {
        if !self.running {
            return Ok(());
        }
        // SAFETY: a plain call; Windows starts a thread that breaks in.
        if unsafe { DebugBreakProcess(self.process) } == 0 {
            return Err(format!("could not pause the program: {}", last_error()));
        }
        self.interrupting = true;
        Ok(())
    }

    /// Leave no trace and let the program run on by itself.
    fn detach(&mut self) -> Result<(), String> {
        if self.done {
            return Err("the process has been let go".into());
        }
        if self.exited {
            return Err("the program has ended".into());
        }
        for (at, orig) in std::mem::take(&mut self.soft) {
            let _ = self.poke(at, &[orig]);
        }
        self.hard = [None; 4];
        self.step = None;
        let running = self.running;
        let threads: Vec<(u32, Handle)> = self.threads.iter().map(|t| (t.id, t.handle)).collect();
        for (id, h) in threads {
            // A running thread is held while its registers change.
            // SAFETY: thread handles the debug events gave.
            if running {
                unsafe { SuspendThread(h) };
            }
            self.context = None;
            let _ = self.edit(id, |c| {
                c.set_debug(&[None; 4], None);
                c.set_flags(c.flags() & !TRAP_FLAG);
            });
            if running {
                unsafe { ResumeThread(h) };
            }
        }
        self.context = None;
        self.resume_suspended();
        if let Some(p) = self.pending.take() {
            // SAFETY: answers the event the program is stopped at.
            unsafe { ContinueDebugEvent(self.pid, p.thread, p.status) };
        }
        // SAFETY: a plain call; the program goes on undebugged.
        if unsafe { DebugActiveProcessStop(self.pid) } == 0 {
            return Err(format!("could not detach: {}", last_error()));
        }
        self.log("detached".into());
        self.done = true;
        self.running = false;
        self.close();
        Ok(())
    }

    /// End the program if repX started it, else detach.
    fn finish(&mut self) {
        if self.done {
            return;
        }
        if self.exited {
            if let Some(p) = self.pending.take() {
                // SAFETY: answers the program's last event.
                unsafe { ContinueDebugEvent(self.pid, p.thread, DBG_CONTINUE) };
            }
        } else if self.launched {
            // SAFETY: ends the program repX started.
            unsafe { TerminateProcess(self.process, 1) };
            self.drain();
        } else if self.detach().is_ok() {
            return;
        }
        self.done = true;
        self.close();
    }

    /// Answer what a terminated program still reports, up to its end.
    fn drain(&mut self) {
        self.resume_suspended();
        if let Some(p) = self.pending.take() {
            // SAFETY: answers the event the program is stopped at.
            unsafe { ContinueDebugEvent(self.pid, p.thread, DBG_CONTINUE) };
        }
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            let mut ev = DebugEvent::zeroed();
            // SAFETY: `ev` is a DEBUG_EVENT for the call to fill in.
            if unsafe { WaitForDebugEvent(&mut ev, 200) } == 0 {
                continue;
            }
            // SAFETY: the code says which member is filled in; the system
            // hands file handles to the debugger to close.
            match ev.code {
                CREATE_PROCESS_DEBUG_EVENT => {
                    take_file_path(unsafe { ev.info.create_process.file } as Handle);
                }
                LOAD_DLL_DEBUG_EVENT => {
                    take_file_path(unsafe { ev.info.load_dll.file } as Handle);
                }
                _ => {}
            }
            // SAFETY: answers the event just received.
            unsafe { ContinueDebugEvent(ev.process_id, ev.thread_id, DBG_CONTINUE) };
            if ev.code == EXIT_PROCESS_DEBUG_EVENT {
                break;
            }
        }
    }

    fn close(&mut self) {
        if self.process != 0 {
            // SAFETY: the process handle repX opened or was given by
            // CreateProcessW.
            unsafe { CloseHandle(self.process) };
            self.process = 0;
        }
    }

    // ---- views ----

    fn inspect(&mut self, r: &Json) -> Result<Json, String> {
        let act = r.get("act").and_then(Json::as_str).unwrap_or("");
        if self.done {
            return Err("the process has been let go".into());
        }
        let protect = |r: &Json, default: u32| match r.get("protect").and_then(Json::as_str) {
            None => Ok(default),
            Some(p) => parse_protection(p).ok_or("protect is r, rw, rx, rwx, x or none"),
        };
        match act {
            "regions" => Ok(self.regions_view()),
            "seh" => self.seh_view(),
            "handles" => Ok(self.handles_view()),
            "hide" => self.hide(),
            "events" => Ok(obj(vec![(
                "rows",
                Json::Array(self.events.iter().map(|e| Json::str(e.clone())).collect()),
            )])),
            "alloc" => {
                let size = number(r, "size").unwrap_or(0x1000).max(1);
                let p = protect(r, PAGE_EXECUTE_READWRITE)?;
                // SAFETY: asks for new pages in the program; nothing is read
                // or written here.
                let at = unsafe {
                    VirtualAllocEx(
                        self.process,
                        std::ptr::null(),
                        size as usize,
                        MEM_COMMIT | MEM_RESERVE,
                        p,
                    )
                } as u64;
                if at == 0 {
                    return Err(format!("could not allocate {size} bytes: {}", last_error()));
                }
                self.regions.clear();
                self.log(format!("allocated {size} bytes at 0x{at:x}"));
                Ok(obj(vec![
                    ("addr", hex(at)),
                    ("size", Json::U64(size)),
                    ("protect", Json::str(protection(p))),
                ]))
            }
            "protect" => {
                let at = number(r, "addr")?;
                let size = number(r, "size").unwrap_or(1).max(1);
                let p = protect(r, PAGE_READONLY)?;
                let mut old = 0u32;
                // SAFETY: `old` receives the protection the pages had.
                if unsafe {
                    VirtualProtectEx(
                        self.process,
                        at as usize as *const c_void,
                        size as usize,
                        p,
                        &mut old,
                    )
                } == 0
                {
                    return Err(format!("could not protect 0x{at:x}: {}", last_error()));
                }
                self.regions.clear();
                Ok(obj(vec![
                    ("addr", hex(at)),
                    ("old", Json::str(protection(old))),
                    ("protect", Json::str(protection(p))),
                ]))
            }
            "free" => {
                let at = number(r, "addr")?;
                // SAFETY: releases pages of the program; nothing of repX's.
                if unsafe {
                    VirtualFreeEx(self.process, at as usize as *mut c_void, 0, MEM_RELEASE)
                } == 0
                {
                    return Err(format!("could not free 0x{at:x}: {}", last_error()));
                }
                self.regions.clear();
                Ok(obj(vec![("freed", hex(at))]))
            }
            "swallow" => {
                let p = self.pending.as_mut().ok_or("the program is running")?;
                if p.status != DBG_EXCEPTION_NOT_HANDLED {
                    return Err("the program isn't stopped at an exception".into());
                }
                p.status = DBG_CONTINUE;
                Ok(obj(vec![("swallowed", Json::Bool(true))]))
            }
            "detach" => {
                self.detach()?;
                Ok(obj(vec![("detached", Json::Bool(true))]))
            }
            other => Err(format!("Windows has no {other:?} to show")),
        }
    }

    /// Names for parts of the address space: sections, stacks, TEBs, heaps.
    fn labels(&mut self) -> Vec<(u64, u64, String)> {
        let mut v = Vec::new();
        for m in self.modules.clone() {
            let name = short(&m.path).to_string();
            if let Some(h) = self.headers(m.base) {
                v.push((m.base, m.base + 1, format!("{name} headers")));
                for (s, va, size) in &h.sections {
                    let at = m.base + *va as u64;
                    v.push((at, at + (*size as u64).max(1), format!("{name} {s}")));
                }
            }
            v.push((m.base, m.base + m.ranges.first().map_or(1, |r| r.1), name));
        }
        if let Some(peb) = self.peb() {
            v.push((peb, peb + 1, "PEB".into()));
            let n = self.u32_at(peb + 0xE8).unwrap_or(0).min(64) as u64;
            let list = self.u64_at(peb + 0xF0).unwrap_or(0);
            for k in 0..n {
                if let Some(h) = self.u64_at(list + 8 * k).filter(|h| *h != 0) {
                    v.push((h, h + 1, "heap".into()));
                }
            }
        }
        if let Some(peb) = self.peb32() {
            v.push((peb, peb + 1, "32-bit PEB".into()));
            let n = self.u32_at(peb + 0x88).unwrap_or(0).min(64) as u64;
            let list = self.u32_at(peb + 0x90).unwrap_or(0) as u64;
            for k in 0..n {
                if let Some(h) = self.u32_at(list + 4 * k).filter(|h| *h != 0) {
                    v.push((h as u64, h as u64 + 1, "32-bit heap".into()));
                }
            }
        }
        let threads: Vec<(u32, Option<u64>)> = self
            .threads
            .iter()
            .map(|t| (t.id, self.teb(t.id)))
            .collect();
        for (id, teb) in threads {
            let Some(teb) = teb else { continue };
            v.push((teb, teb + 1, format!("TEB of thread {id}")));
            // NT_TIB: the stack's top, then its committed bottom.
            if let (Some(top), Some(bottom)) = (self.u64_at(teb + 8), self.u64_at(teb + 16)) {
                let start = self.query(bottom).map_or(bottom, |m| m.allocation_base);
                v.push((start, top, format!("stack of thread {id}")));
            }
            if self.wow64 {
                let t32 = teb + TEB32_AFTER_TEB64;
                v.push((t32, t32 + 1, format!("32-bit TEB of thread {id}")));
                if let (Some(top), Some(bottom)) = (self.u32_at(t32 + 4), self.u32_at(t32 + 8)) {
                    let start = self
                        .query(bottom as u64)
                        .map_or(bottom as u64, |m| m.allocation_base);
                    v.push((start, top as u64, format!("32-bit stack of thread {id}")));
                }
            }
        }
        v
    }

    /// The memory map: every region that isn't free, x64dbg's Memory Map.
    fn regions_view(&mut self) -> Json {
        let labels = self.labels();
        let mut rows = Vec::new();
        let mut at = 0u64;
        while rows.len() < 100_000 {
            let Some(m) = self.query(at) else { break };
            let end = m.base.wrapping_add(m.size);
            if m.state != MEM_FREE {
                let label = labels
                    .iter()
                    .find(|l| l.0 < end && m.base < l.1)
                    .map(|l| l.2.clone())
                    .or_else(|| {
                        (m.kind == MEM_MAPPED)
                            .then(|| self.mapped_name(m.base))
                            .flatten()
                    })
                    .unwrap_or_default();
                rows.push(obj(vec![
                    ("start", hex(m.base)),
                    ("size", hex(m.size)),
                    (
                        "state",
                        Json::str(if m.state == MEM_COMMIT {
                            "committed"
                        } else {
                            "reserved"
                        }),
                    ),
                    ("protect", Json::str(protection(m.protect))),
                    ("initial", Json::str(protection(m.allocation_protect))),
                    (
                        "type",
                        Json::str(match m.kind {
                            MEM_IMAGE => "image",
                            MEM_MAPPED => "mapped",
                            MEM_PRIVATE => "private",
                            _ => "",
                        }),
                    ),
                    ("label", Json::str(label)),
                ]));
            }
            if end <= at {
                break;
            }
            at = end;
        }
        obj(vec![("rows", Json::Array(rows))])
    }

    /// A handler's name: through an import's jump to the module that exports it.
    fn handler_name(&self, at: u64) -> String {
        let mut target = at;
        let mut b = [0u8; 6];
        if self.read_into(at, &mut b) && b[0] == 0xff && b[1] == 0x25 {
            let disp = i32::from_le_bytes([b[2], b[3], b[4], b[5]]) as i64 as u64;
            if let Some(t) = self.u64_at(at.wrapping_add(6).wrapping_add(disp)) {
                target = t;
            }
        }
        let Some(m) = self.module_at(target) else {
            return format!("0x{target:x}");
        };
        let name = short(&m.path);
        let base = m.base;
        if let Some(e) = self
            .headers(base)
            .and_then(|h| export_name(base, &h, target, &mut |a, b| self.read_into(a, b)))
        {
            return format!("{name}!{e}");
        }
        format!("{name}+0x{:x}", target - base)
    }

    fn seh_view(&mut self) -> Result<Json, String> {
        let tid = self.current;
        if self.wow64 {
            let teb = self.teb32(tid).ok_or("could not find the thread's TEB")?;
            let first = self.u32_at(teb).ok_or("could not read FS:[0]")?;
            let (chain, end) = seh_chain(first, &mut |a| self.u32_at(a));
            let rows = chain
                .iter()
                .map(|&(record, handler)| {
                    obj(vec![
                        ("record", hex(record as u64)),
                        ("handler", hex(handler as u64)),
                        ("name", Json::str(self.handler_name(handler as u64))),
                    ])
                })
                .collect();
            let end = match end {
                ChainEnd::Complete => "the end of the chain".to_string(),
                ChainEnd::Unreadable(a) => format!("a record that can't be read at 0x{a:x}"),
                ChainEnd::Loop(a) => format!("a loop back to 0x{a:x}"),
                ChainEnd::TooLong => "too many records".into(),
            };
            return Ok(obj(vec![
                ("kind", Json::str("x86")),
                (
                    "note",
                    Json::str("the EXCEPTION_REGISTRATION records from FS:[0], innermost first"),
                ),
                ("thread", Json::U64(tid as u64)),
                ("rows", Json::Array(rows)),
                ("end", Json::str(end)),
            ]));
        }
        let c = self.ctx(tid)?;
        let (pc, regs) = (c.pc(), c.integers());
        let tables: Vec<(u64, u64, (u32, u32))> = self
            .modules
            .clone()
            .iter()
            .filter_map(|m| {
                let pdata = *self.headers(m.base)?.directories.get(3)?;
                Some((m.base, m.base + m.ranges.first()?.1, pdata))
            })
            .collect();
        let frames = unwind_x64(
            pc,
            regs,
            &mut |a| {
                tables
                    .iter()
                    .find(|t| a >= t.0 && a < t.1)
                    .map(|t| (t.0, t.2))
            },
            &mut |a, b| self.read_into(a, b),
            64,
        );
        let rows = frames
            .iter()
            .map(|f| {
                let (handler, name, kinds) = match f.handler {
                    Some((h, k)) => (
                        hex(h),
                        self.handler_name(h),
                        match k {
                            1 => "exceptions",
                            2 => "unwinding",
                            _ => "exceptions and unwinding",
                        },
                    ),
                    None => (Json::Null, String::new(), ""),
                };
                obj(vec![
                    ("pc", hex(f.pc)),
                    ("at", Json::str(self.place(f.pc))),
                    ("sp", hex(f.sp)),
                    ("function", f.function.map_or(Json::Null, hex)),
                    ("handler", handler),
                    ("name", Json::str(name)),
                    ("for", Json::str(kinds)),
                ])
            })
            .collect();
        Ok(obj(vec![
            ("kind", Json::str("x64")),
            (
                "note",
                Json::str("x64 keeps no chain in memory: each function's handler is in its module's exception directory (.pdata); these are the frames on this thread's stack, innermost first, found by unwinding with it"),
            ),
            ("thread", Json::U64(tid as u64)),
            ("rows", Json::Array(rows)),
        ]))
    }

    /// The process's open handles, from the system's table of all of them.
    fn handles_view(&mut self) -> Json {
        let mut count = 0u32;
        // SAFETY: `count` receives a DWORD.
        unsafe { GetProcessHandleCount(self.process, &mut count) };
        let Some(buf) = system_handles() else {
            return obj(vec![
                ("count", Json::U64(count as u64)),
                ("rows", Json::Array(vec![])),
                (
                    "note",
                    Json::str("this Windows gave only the number of handles"),
                ),
            ]);
        };
        let entries = handles_of(&buf, self.pid as u64);
        let mut types: BTreeMap<u16, String> = BTreeMap::new();
        // SAFETY: a pseudo-handle for repX itself, which needs no closing.
        let me = unsafe { GetCurrentProcess() };
        let mut rows = Vec::new();
        for e in entries.iter().take(10_000) {
            let mut dup: Handle = 0;
            // SAFETY: copies a handle of the program into repX, with no more
            // access than it has; closed below.
            let ok = unsafe {
                DuplicateHandle(
                    self.process,
                    e.handle as Handle,
                    me,
                    &mut dup,
                    0,
                    0,
                    DUPLICATE_SAME_ACCESS,
                )
            } != 0;
            let kind = match types.get(&e.type_index) {
                Some(t) => t.clone(),
                None => {
                    let t = if ok {
                        object_query(dup, OBJECT_TYPE_INFORMATION)
                    } else {
                        None
                    };
                    if let Some(t) = &t {
                        types.insert(e.type_index, t.clone());
                    }
                    t.unwrap_or_default()
                }
            };
            let name = if ok {
                object_name(dup, &kind)
            } else {
                String::new()
            };
            if ok {
                // SAFETY: the copy made above.
                unsafe { CloseHandle(dup) };
            }
            rows.push(obj(vec![
                ("handle", hex(e.handle)),
                ("type", Json::str(kind)),
                ("access", hex(e.access as u64)),
                ("name", Json::str(name)),
            ]));
        }
        obj(vec![
            ("count", Json::U64(count as u64)),
            ("rows", Json::Array(rows)),
        ])
    }

    /// Clear what tells a program it is being debugged: the PEB's
    /// BeingDebugged, and the heap checks in NtGlobalFlag, in both PEBs of a
    /// 32-bit program.
    fn hide(&mut self) -> Result<Json, String> {
        let mut rows = Vec::new();
        for (peb, flag_at, bits) in [
            (self.peb(), PEB64_NT_GLOBAL_FLAG, 64),
            (self.peb32(), PEB32_NT_GLOBAL_FLAG, 32),
        ] {
            let Some(peb) = peb else { continue };
            let was = self
                .read_raw(peb + PEB_BEING_DEBUGGED, 1)
                .ok_or("could not read the PEB")?[0];
            self.poke(peb + PEB_BEING_DEBUGGED, &[0])?;
            let flags = self
                .u32_at(peb + flag_at)
                .ok_or("could not read NtGlobalFlag")?;
            let now = flags & !DEBUG_HEAP_FLAGS;
            if now != flags {
                self.poke(peb + flag_at, &now.to_le_bytes())?;
            }
            rows.push(obj(vec![
                ("peb", hex(peb)),
                ("bits", Json::U64(bits)),
                ("being_debugged", Json::U64(was as u64)),
                ("nt_global_flag", hex(flags as u64)),
                ("nt_global_flag_now", hex(now as u64)),
            ]));
        }
        if rows.is_empty() {
            return Err("could not find the program's PEB".into());
        }
        self.log("hid the debugger: BeingDebugged and NtGlobalFlag's heap checks cleared".into());
        Ok(obj(vec![
            ("rows", Json::Array(rows)),
            (
                "note",
                Json::str("IsDebuggerPresent and the PEB now say there is no debugger; heaps made before this keep their checks, and CheckRemoteDebuggerPresent still sees one"),
            ),
        ]))
    }
}

impl Drop for Debuggee {
    fn drop(&mut self) {
        self.finish();
    }
}

type Job = Box<dyn FnOnce(&mut Debuggee) + Send>;

const GONE: &str = "the debugger's own thread has stopped";

/// A Windows process under repX's debugger.
///
/// Every request goes to a thread of repX's own, the only one Windows lets
/// wait for this process's debug events.
pub struct Process {
    jobs: Option<mpsc::Sender<Job>>,
    worker: Option<std::thread::JoinHandle<()>>,
    arch: Arch,
    pid: u32,
    names: Vec<String>,
}

impl Process {
    /// Start a program, stopped at the system's breakpoint in the loader.
    pub fn launch(path: &str, args: &[String]) -> Result<Process, String> {
        let (path, args) = (path.to_string(), args.to_vec());
        Process::start(move || Debuggee::launch(&path, &args))
    }

    /// Debug a running program, stopped where attaching breaks in.
    pub fn attach(pid: u32) -> Result<Process, String> {
        Process::start(move || Debuggee::attach(pid))
    }

    fn start(
        open: impl FnOnce() -> Result<Debuggee, String> + Send + 'static,
    ) -> Result<Process, String> {
        let (jobs, inbox) = mpsc::channel::<Job>();
        let (tell, ready) = mpsc::channel();
        let worker = std::thread::Builder::new()
            .name("repx-debugger".into())
            .spawn(move || {
                let mut d = match open() {
                    Ok(d) => d,
                    Err(e) => {
                        let _ = tell.send(Err(e));
                        return;
                    }
                };
                let _ = tell.send(Ok((d.arch(), d.pid)));
                for job in inbox {
                    job(&mut d);
                }
                d.finish();
            })
            .map_err(|e| format!("could not start the debugger's thread: {e}"))?;
        match ready.recv() {
            Ok(Ok((arch, pid))) => Ok(Process {
                jobs: Some(jobs),
                worker: Some(worker),
                arch,
                pid,
                names: register_names(arch),
            }),
            Ok(Err(e)) => {
                let _ = worker.join();
                Err(e)
            }
            Err(_) => {
                let _ = worker.join();
                Err(GONE.into())
            }
        }
    }

    /// The process id.
    pub fn id(&self) -> u32 {
        self.pid
    }

    fn call<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Debuggee) -> T + Send + 'static,
    ) -> Result<T, String> {
        let jobs = self.jobs.as_ref().ok_or(GONE)?;
        let (tx, rx) = mpsc::channel();
        jobs.send(Box::new(move |d| {
            let _ = tx.send(f(d));
        }))
        .map_err(|_| GONE.to_string())?;
        rx.recv().map_err(|_| GONE.to_string())
    }
}

impl Drop for Process {
    fn drop(&mut self) {
        // The thread's queue closes; it ends or detaches from the program.
        self.jobs.take();
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

impl Target for Process {
    fn arch(&self) -> Arch {
        self.arch
    }
    fn known_as(&self, name: &str) -> String {
        if self.has(name) {
            return name.into();
        }
        let x86 = self.arch == Arch::X86;
        match name {
            "pc" if x86 => "eip",
            "pc" => "rip",
            "sp" if x86 => "esp",
            "sp" => "rsp",
            "fp" if x86 => "ebp",
            "fp" => "rbp",
            "rflags" => "eflags",
            n => n,
        }
        .into()
    }
    fn has(&self, name: &str) -> bool {
        self.names.iter().any(|n| n == name)
    }
    fn register(&mut self, name: &str) -> Result<u128, String> {
        let n = name.to_string();
        self.call(move |d| d.register(&n))?
    }
    fn set_register(&mut self, name: &str, v: u64) -> Result<(), String> {
        let n = name.to_string();
        self.call(move |d| d.set_register(&n, v))?
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> bool {
        let n = out.len();
        match self.call(move |d| d.read(at, n)) {
            Ok(Some(v)) if v.len() == n => {
                out.copy_from_slice(&v);
                true
            }
            _ => false,
        }
    }
    fn write(&mut self, at: u64, b: &[u8]) -> Result<(), String> {
        let b = b.to_vec();
        self.call(move |d| d.write(at, &b))?
    }
    fn writable(&mut self, at: u64) -> bool {
        self.call(move |d| d.writable(at)).unwrap_or(false)
    }
    fn point(&mut self, set: bool, kind: u8, at: u64, size: u8) -> Result<(), String> {
        self.call(move |d| d.point(set, kind, at, size))?
    }
    fn start_step(&mut self) -> Result<(), String> {
        self.call(|d| d.start_step())?
    }
    fn start_continue(&mut self) -> Result<(), String> {
        self.call(|d| d.start_continue())?
    }
    fn wait(&mut self, time: Duration) -> Result<Option<Halt>, String> {
        self.call(move |d| d.wait(time))?
    }
    fn interrupt(&mut self) -> Result<(), String> {
        self.call(|d| d.interrupt())?
    }
    fn take_output(&mut self) -> String {
        self.call(|d| std::mem::take(&mut d.output))
            .unwrap_or_default()
    }
    fn threads(&mut self) -> Vec<u64> {
        self.call(|d| d.threads.iter().map(|t| t.id as u64).collect())
            .unwrap_or_default()
    }
    fn modules(&mut self) -> Vec<Module> {
        self.call(|d| d.modules.clone()).unwrap_or_default()
    }
    fn program_base(&mut self) -> Option<u64> {
        self.call(|d| d.image_base).ok().filter(|b| *b != 0)
    }
    fn stop_reason(&mut self) -> Option<String> {
        self.call(|d| d.reason.clone()).ok().flatten()
    }
    fn inspect(&mut self, r: &Json) -> Result<Json, String> {
        let r = r.clone();
        self.call(move |d| d.inspect(&r))?
    }
    fn finish(&mut self) {
        let _ = self.call(|d| d.finish());
    }
}

#[cfg(test)]
mod tests;
