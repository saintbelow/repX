//! Debugging on Windows through the system's own interface.
//!
//! [`Process`] starts a program with `CreateProcessW` and
//! `DEBUG_ONLY_THIS_PROCESS`, or attaches with `DebugActiveProcess`, and then
//! owns its debug events. Windows hands those only to the thread that started
//! debugging, so one thread of repX's own does all of it and every request is
//! passed to that thread.
//!
//! - **Stops**: breakpoints are `int3` bytes, hidden from reads and lifted for
//!   the one step that runs the instruction under them; steps use the trap
//!   flag; up to four stops on execution, writes or any access use the CPU's
//!   debug registers, DR0 to DR3, enabled in DR7.
//! - **Registers** come from `CONTEXT`, or `WOW64_CONTEXT` for a 32-bit program,
//!   with the XMM registers.
//! - **Exceptions** stop the program where they happen. Going on passes one to
//!   the program's own handlers (`DBG_EXCEPTION_NOT_HANDLED`) unless it was
//!   swallowed (`DBG_CONTINUE`).
//! - **Views**: the memory map from `VirtualQueryEx`, labelled with modules,
//!   sections, stacks and heaps; handles from the system's handle table; the
//!   SEH chain; the debug event log.
//!
//! The structures and decoders below build on every system, so their layouts
//! and logic are tested everywhere; only [`Process`] needs Windows.

// Off Windows the decoders are used by tests alone.
#![cfg_attr(not(all(windows, target_arch = "x86_64")), allow(dead_code))]

use repx_core::{Arch, Json};

// ---- the system's constants ----

const DBG_CONTINUE: u32 = 0x0001_0002;
const DBG_EXCEPTION_NOT_HANDLED: u32 = 0x8001_0001;

const EXCEPTION_DEBUG_EVENT: u32 = 1;
const CREATE_THREAD_DEBUG_EVENT: u32 = 2;
const CREATE_PROCESS_DEBUG_EVENT: u32 = 3;
const EXIT_THREAD_DEBUG_EVENT: u32 = 4;
const EXIT_PROCESS_DEBUG_EVENT: u32 = 5;
const LOAD_DLL_DEBUG_EVENT: u32 = 6;
const UNLOAD_DLL_DEBUG_EVENT: u32 = 7;
const OUTPUT_DEBUG_STRING_EVENT: u32 = 8;
const RIP_EVENT: u32 = 9;

const STATUS_BREAKPOINT: u32 = 0x8000_0003;
const STATUS_SINGLE_STEP: u32 = 0x8000_0004;
const STATUS_WX86_SINGLE_STEP: u32 = 0x4000_001E;
const STATUS_WX86_BREAKPOINT: u32 = 0x4000_001F;
const STATUS_ACCESS_VIOLATION: u32 = 0xC000_0005;
const STATUS_IN_PAGE_ERROR: u32 = 0xC000_0006;
/// Raised by `SetThreadDescription`'s older cousin, for a debugger to read.
const MS_VC_THREAD_NAME: u32 = 0x406D_1388;
const DBG_PRINTEXCEPTION_C: u32 = 0x4001_0006;
const DBG_PRINTEXCEPTION_WIDE_C: u32 = 0x4001_000A;

const CONTEXT_AMD64: u32 = 0x0010_0000;
/// Control, integer, segment, floating-point and debug registers.
const CONTEXT_ALL: u32 = CONTEXT_AMD64 | 0x1F;
const WOW64_CONTEXT_I386: u32 = 0x0001_0000;
/// The same, and the extended (FXSAVE) area with the XMM registers.
const WOW64_CONTEXT_ALL: u32 = WOW64_CONTEXT_I386 | 0x3F;

/// The trap flag: one instruction, then a single-step exception.
const TRAP_FLAG: u32 = 0x100;

const MEM_COMMIT: u32 = 0x1000;
const MEM_RESERVE: u32 = 0x2000;
const MEM_RELEASE: u32 = 0x8000;
const MEM_FREE: u32 = 0x1_0000;
const MEM_PRIVATE: u32 = 0x2_0000;
const MEM_MAPPED: u32 = 0x4_0000;
const MEM_IMAGE: u32 = 0x100_0000;

const PAGE_NOACCESS: u32 = 0x01;
const PAGE_READONLY: u32 = 0x02;
const PAGE_READWRITE: u32 = 0x04;
const PAGE_WRITECOPY: u32 = 0x08;
const PAGE_EXECUTE: u32 = 0x10;
const PAGE_EXECUTE_READ: u32 = 0x20;
const PAGE_EXECUTE_READWRITE: u32 = 0x40;
const PAGE_EXECUTE_WRITECOPY: u32 = 0x80;
const PAGE_GUARD: u32 = 0x100;
const PAGE_NOCACHE: u32 = 0x200;
const PAGE_WRITECOMBINE: u32 = 0x400;

/// PEB fields that tell a program it is being debugged.
const PEB_BEING_DEBUGGED: u64 = 2;
const PEB64_NT_GLOBAL_FLAG: u64 = 0xBC;
const PEB32_NT_GLOBAL_FLAG: u64 = 0x68;
/// Heap tail, free and parameter checking, which the loader turns on for a
/// debugged program.
const DEBUG_HEAP_FLAGS: u32 = 0x70;
/// A WOW64 thread's 32-bit TEB follows its 64-bit one.
const TEB32_AFTER_TEB64: u64 = 0x2000;

// ---- structures, as the system lays them out on 64-bit Windows ----

/// `CONTEXT` for x86-64.
#[repr(C, align(16))]
#[derive(Clone, Copy)]
pub struct Context64 {
    pub p_home: [u64; 6],
    pub context_flags: u32,
    pub mx_csr: u32,
    pub seg_cs: u16,
    pub seg_ds: u16,
    pub seg_es: u16,
    pub seg_fs: u16,
    pub seg_gs: u16,
    pub seg_ss: u16,
    pub eflags: u32,
    pub dr0: u64,
    pub dr1: u64,
    pub dr2: u64,
    pub dr3: u64,
    pub dr6: u64,
    pub dr7: u64,
    /// RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8 to R15: the CPU's own order.
    pub gpr: [u64; 16],
    pub rip: u64,
    /// `XMM_SAVE_AREA32`, as FXSAVE writes it.
    pub flt_save: [u8; 512],
    pub vector_register: [u8; 26 * 16],
    pub vector_control: u64,
    pub debug_control: u64,
    pub last_branch_to_rip: u64,
    pub last_branch_from_rip: u64,
    pub last_exception_to_rip: u64,
    pub last_exception_from_rip: u64,
}

/// `WOW64_CONTEXT`: a 32-bit program's registers.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Wow64Context {
    pub context_flags: u32,
    pub dr0: u32,
    pub dr1: u32,
    pub dr2: u32,
    pub dr3: u32,
    pub dr6: u32,
    pub dr7: u32,
    /// `WOW64_FLOATING_SAVE_AREA`.
    pub float_save: [u8; 112],
    pub seg_gs: u32,
    pub seg_fs: u32,
    pub seg_es: u32,
    pub seg_ds: u32,
    pub edi: u32,
    pub esi: u32,
    pub ebx: u32,
    pub edx: u32,
    pub ecx: u32,
    pub eax: u32,
    pub ebp: u32,
    pub eip: u32,
    pub seg_cs: u32,
    pub eflags: u32,
    pub esp: u32,
    pub seg_ss: u32,
    /// FXSAVE's area, with the XMM registers.
    pub extended_registers: [u8; 512],
}

macro_rules! zeroed {
    ($($t:ty),*) => {$(
        impl $t {
            pub fn zeroed() -> Self {
                // SAFETY: plain integers and byte arrays, for which all zeros
                // is a value.
                unsafe { std::mem::zeroed() }
            }
        }
    )*};
}

/// `EXCEPTION_RECORD`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExceptionRecord {
    pub code: u32,
    pub flags: u32,
    pub record: u64,
    pub address: u64,
    pub parameters: u32,
    pub information: [u64; 15],
}

/// `EXCEPTION_DEBUG_INFO`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExceptionInfo {
    pub record: ExceptionRecord,
    pub first_chance: u32,
}

/// `CREATE_PROCESS_DEBUG_INFO`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CreateProcessInfo {
    pub file: u64,
    pub process: u64,
    pub thread: u64,
    pub base: u64,
    pub debug_info_offset: u32,
    pub debug_info_size: u32,
    pub thread_local_base: u64,
    pub start: u64,
    pub image_name: u64,
    pub unicode: u16,
}

/// `CREATE_THREAD_DEBUG_INFO`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CreateThreadInfo {
    pub thread: u64,
    pub thread_local_base: u64,
    pub start: u64,
}

/// `LOAD_DLL_DEBUG_INFO`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LoadDllInfo {
    pub file: u64,
    pub base: u64,
    pub debug_info_offset: u32,
    pub debug_info_size: u32,
    pub image_name: u64,
    pub unicode: u16,
}

/// `OUTPUT_DEBUG_STRING_INFO`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OutputStringInfo {
    pub data: u64,
    pub unicode: u16,
    pub length: u16,
}

/// What a `DEBUG_EVENT` carries, by its code.
#[repr(C)]
#[derive(Clone, Copy)]
pub union EventInfo {
    pub exception: ExceptionInfo,
    pub create_thread: CreateThreadInfo,
    pub create_process: CreateProcessInfo,
    /// `EXIT_THREAD_DEBUG_INFO` and `EXIT_PROCESS_DEBUG_INFO`.
    pub exit_code: u32,
    pub load_dll: LoadDllInfo,
    /// `UNLOAD_DLL_DEBUG_INFO`.
    pub unload_base: u64,
    pub output: OutputStringInfo,
    /// `RIP_INFO`: error and kind.
    pub rip: [u32; 2],
}

/// `DEBUG_EVENT`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DebugEvent {
    pub code: u32,
    pub process_id: u32,
    pub thread_id: u32,
    pub info: EventInfo,
}

/// `MEMORY_BASIC_INFORMATION`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MemoryInfo {
    pub base: u64,
    pub allocation_base: u64,
    pub allocation_protect: u32,
    pub partition: u16,
    pub size: u64,
    pub state: u32,
    pub protect: u32,
    pub kind: u32,
}

/// `STARTUPINFOW`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct StartupInfo {
    pub cb: u32,
    pub reserved: u64,
    pub desktop: u64,
    pub title: u64,
    pub x: u32,
    pub y: u32,
    pub x_size: u32,
    pub y_size: u32,
    pub x_count_chars: u32,
    pub y_count_chars: u32,
    pub fill_attribute: u32,
    pub flags: u32,
    pub show_window: u16,
    pub reserved2_size: u16,
    pub reserved2: u64,
    pub std_input: u64,
    pub std_output: u64,
    pub std_error: u64,
}

/// `PROCESS_INFORMATION`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcessInformation {
    pub process: u64,
    pub thread: u64,
    pub process_id: u32,
    pub thread_id: u32,
}

/// `LDT_ENTRY`: where a 32-bit segment, such as FS, starts.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct LdtEntry {
    pub limit_low: u16,
    pub base_low: u16,
    pub base_mid: u8,
    pub flags1: u8,
    pub flags2: u8,
    pub base_high: u8,
}

impl LdtEntry {
    pub fn base(&self) -> u32 {
        self.base_low as u32 | (self.base_mid as u32) << 16 | (self.base_high as u32) << 24
    }
}

/// `SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX`, one open handle anywhere.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HandleEntry {
    pub object: u64,
    pub process_id: u64,
    pub handle: u64,
    pub access: u32,
    pub creator_back_trace: u16,
    pub type_index: u16,
    pub attributes: u32,
    pub reserved: u32,
}

zeroed!(
    Context64,
    Wow64Context,
    DebugEvent,
    MemoryInfo,
    StartupInfo,
    ProcessInformation
);

// ---- registers ----

/// The registers repX names, as GDB names them.
pub fn register_names(arch: Arch) -> Vec<String> {
    let mut v: Vec<String> = if arch == Arch::X86 {
        [
            "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "eip", "eflags",
        ]
        .map(String::from)
        .to_vec()
    } else {
        ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]
            .map(String::from)
            .into_iter()
            .chain((8..16).map(|n| format!("r{n}")))
            .chain(["rip".into(), "rflags".into(), "eflags".into()])
            .collect()
    };
    v.extend(["cs", "ds", "es", "fs", "gs", "ss"].map(String::from));
    v.extend(["dr0", "dr1", "dr2", "dr3", "dr6", "dr7", "mxcsr"].map(String::from));
    let xmm = if arch == Arch::X86 { 8 } else { 16 };
    v.extend((0..xmm).map(|n| format!("xmm{n}")));
    v.push(
        if arch == Arch::X86 {
            "fs_base"
        } else {
            "gs_base"
        }
        .into(),
    );
    v
}

const X86_ORDER: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];

/// One thread's registers, in either layout.
#[derive(Clone)]
pub enum Ctx {
    X64(Box<Context64>),
    X86(Box<Wow64Context>),
}

fn bytes16(b: &[u8], at: usize) -> u128 {
    b.get(at..at + 16)
        .map_or(0, |s| u128::from_le_bytes(s.try_into().unwrap_or([0; 16])))
}

fn u32_in(b: &[u8], at: usize) -> u32 {
    b.get(at..at + 4)
        .map_or(0, |s| u32::from_le_bytes(s.try_into().unwrap_or([0; 4])))
}

impl Ctx {
    /// A register by name; `None` if this layout has none of that name.
    pub fn get(&self, name: &str) -> Option<u128> {
        let xmm = name
            .strip_prefix("xmm")
            .and_then(|n| n.parse::<usize>().ok());
        match self {
            Ctx::X64(c) => {
                let gpr = match name {
                    "rax" => Some(0),
                    "rcx" => Some(1),
                    "rdx" => Some(2),
                    "rbx" => Some(3),
                    "rsp" => Some(4),
                    "rbp" => Some(5),
                    "rsi" => Some(6),
                    "rdi" => Some(7),
                    n => n
                        .strip_prefix('r')
                        .and_then(|k| k.parse::<usize>().ok())
                        .filter(|k| (8..16).contains(k)),
                };
                if let Some(k) = gpr {
                    return Some(c.gpr[k] as u128);
                }
                // The XMM registers follow FXSAVE's header and x87 registers.
                if let Some(n) = xmm.filter(|n| *n < 16) {
                    return Some(bytes16(&c.flt_save, 160 + 16 * n));
                }
                Some(match name {
                    "rip" => c.rip as u128,
                    "rflags" | "eflags" => c.eflags as u128,
                    "cs" => c.seg_cs as u128,
                    "ds" => c.seg_ds as u128,
                    "es" => c.seg_es as u128,
                    "fs" => c.seg_fs as u128,
                    "gs" => c.seg_gs as u128,
                    "ss" => c.seg_ss as u128,
                    "dr0" => c.dr0 as u128,
                    "dr1" => c.dr1 as u128,
                    "dr2" => c.dr2 as u128,
                    "dr3" => c.dr3 as u128,
                    "dr6" => c.dr6 as u128,
                    "dr7" => c.dr7 as u128,
                    "mxcsr" => c.mx_csr as u128,
                    _ => return None,
                })
            }
            Ctx::X86(c) => {
                if let Some(n) = xmm.filter(|n| *n < 8) {
                    return Some(bytes16(&c.extended_registers, 160 + 16 * n));
                }
                Some(match name {
                    "eax" => c.eax,
                    "ecx" => c.ecx,
                    "edx" => c.edx,
                    "ebx" => c.ebx,
                    "esp" => c.esp,
                    "ebp" => c.ebp,
                    "esi" => c.esi,
                    "edi" => c.edi,
                    "eip" => c.eip,
                    "eflags" => c.eflags,
                    "cs" => c.seg_cs,
                    "ds" => c.seg_ds,
                    "es" => c.seg_es,
                    "fs" => c.seg_fs,
                    "gs" => c.seg_gs,
                    "ss" => c.seg_ss,
                    "dr0" => c.dr0,
                    "dr1" => c.dr1,
                    "dr2" => c.dr2,
                    "dr3" => c.dr3,
                    "dr6" => c.dr6,
                    "dr7" => c.dr7,
                    "mxcsr" => u32_in(&c.extended_registers, 24),
                    _ => return None,
                } as u128)
            }
        }
    }

    /// Change a register; `false` if there is none of that name.
    pub fn set(&mut self, name: &str, v: u64) -> bool {
        let xmm = name
            .strip_prefix("xmm")
            .and_then(|n| n.parse::<usize>().ok());
        match self {
            Ctx::X64(c) => {
                if let Some(k) = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]
                    .iter()
                    .position(|r| *r == name)
                    .or_else(|| {
                        name.strip_prefix('r')
                            .and_then(|k| k.parse::<usize>().ok())
                            .filter(|k| (8..16).contains(k))
                    })
                {
                    c.gpr[k] = v;
                    return true;
                }
                if let Some(n) = xmm.filter(|n| *n < 16) {
                    let at = 160 + 16 * n;
                    c.flt_save[at..at + 16].copy_from_slice(&(v as u128).to_le_bytes());
                    return true;
                }
                match name {
                    "rip" => c.rip = v,
                    "rflags" | "eflags" => c.eflags = v as u32,
                    "dr0" => c.dr0 = v,
                    "dr1" => c.dr1 = v,
                    "dr2" => c.dr2 = v,
                    "dr3" => c.dr3 = v,
                    "dr6" => c.dr6 = v,
                    "dr7" => c.dr7 = v,
                    "mxcsr" => c.mx_csr = v as u32,
                    _ => return false,
                }
            }
            Ctx::X86(c) => {
                if let Some(n) = xmm.filter(|n| *n < 8) {
                    let at = 160 + 16 * n;
                    c.extended_registers[at..at + 16].copy_from_slice(&(v as u128).to_le_bytes());
                    return true;
                }
                let v32 = v as u32;
                let slot = match name {
                    "eax" => &mut c.eax,
                    "ecx" => &mut c.ecx,
                    "edx" => &mut c.edx,
                    "ebx" => &mut c.ebx,
                    "esp" => &mut c.esp,
                    "ebp" => &mut c.ebp,
                    "esi" => &mut c.esi,
                    "edi" => &mut c.edi,
                    "eip" => &mut c.eip,
                    "eflags" => &mut c.eflags,
                    "dr0" => &mut c.dr0,
                    "dr1" => &mut c.dr1,
                    "dr2" => &mut c.dr2,
                    "dr3" => &mut c.dr3,
                    "dr6" => &mut c.dr6,
                    "dr7" => &mut c.dr7,
                    "mxcsr" => {
                        c.extended_registers[24..28].copy_from_slice(&v32.to_le_bytes());
                        return true;
                    }
                    _ => return false,
                };
                *slot = v32;
            }
        }
        true
    }

    pub fn pc(&self) -> u64 {
        match self {
            Ctx::X64(c) => c.rip,
            Ctx::X86(c) => c.eip as u64,
        }
    }

    pub fn set_pc(&mut self, v: u64) {
        match self {
            Ctx::X64(c) => c.rip = v,
            Ctx::X86(c) => c.eip = v as u32,
        }
    }

    pub fn flags(&self) -> u32 {
        match self {
            Ctx::X64(c) => c.eflags,
            Ctx::X86(c) => c.eflags,
        }
    }

    pub fn set_flags(&mut self, v: u32) {
        match self {
            Ctx::X64(c) => c.eflags = v,
            Ctx::X86(c) => c.eflags = v,
        }
    }

    /// The integer registers in the CPU's order, as unwinding numbers them.
    pub fn integers(&self) -> [u64; 16] {
        match self {
            Ctx::X64(c) => c.gpr,
            Ctx::X86(_) => {
                let mut v = [0u64; 16];
                for (k, n) in X86_ORDER.iter().enumerate() {
                    v[k] = self.get(n).unwrap_or(0) as u64;
                }
                v
            }
        }
    }

    /// Point the debug registers at these slots.
    pub fn set_debug(&mut self, slots: &[Option<Slot>; 4], without: Option<usize>) {
        let at = |i: usize| slots[i].filter(|_| without != Some(i)).map_or(0, |s| s.at);
        let dr7 = dr7(slots, without);
        match self {
            Ctx::X64(c) => {
                (c.dr0, c.dr1, c.dr2, c.dr3) = (at(0), at(1), at(2), at(3));
                c.dr7 = dr7;
            }
            Ctx::X86(c) => {
                (c.dr0, c.dr1, c.dr2, c.dr3) =
                    (at(0) as u32, at(1) as u32, at(2) as u32, at(3) as u32);
                c.dr7 = dr7 as u32;
            }
        }
    }

    /// DR6, which says which debug register fired, and clear it: the CPU
    /// never does.
    pub fn take_dr6(&mut self) -> u64 {
        match self {
            Ctx::X64(c) => std::mem::take(&mut c.dr6),
            Ctx::X86(c) => std::mem::take(&mut c.dr6) as u64,
        }
    }
}

// ---- debug registers ----

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Access {
    Execute,
    Write,
    /// x86 can't stop on reads alone.
    ReadWrite,
}

/// One debug register's stop.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Slot {
    pub at: u64,
    pub len: u8,
    pub access: Access,
}

impl Slot {
    /// A stop of the remote protocol's `kind`: 1 execution, 2 writes, 3 reads
    /// and 4 any access, which x86 treat alike.
    pub fn new(kind: u8, at: u64, size: u8) -> Result<Slot, String> {
        let access = match kind {
            1 => Access::Execute,
            2 => Access::Write,
            3 | 4 => Access::ReadWrite,
            k => return Err(format!("the CPU has no stop of kind {k}")),
        };
        let len = if access == Access::Execute { 1 } else { size };
        if !matches!(len, 1 | 2 | 4 | 8) {
            return Err(format!(
                "a watchpoint covers 1, 2, 4 or 8 bytes, not {size}"
            ));
        }
        if at % len as u64 != 0 {
            return Err(format!(
                "a watchpoint of {len} bytes must start at a multiple of {len}, and 0x{at:x} doesn't"
            ));
        }
        Ok(Slot { at, len, access })
    }

    pub fn describe(&self) -> String {
        match self.access {
            Access::Execute => format!("hardware breakpoint at 0x{:x}", self.at),
            Access::Write => format!("0x{:x} was written", self.at),
            Access::ReadWrite => format!("0x{:x} was read or written", self.at),
        }
    }
}

/// DR7 for these slots: each enabled for this thread (L0 to L3), with what
/// it stops on (R/W) and how many bytes it covers (LEN). `without` leaves one
/// out, to step over it.
pub fn dr7(slots: &[Option<Slot>; 4], without: Option<usize>) -> u64 {
    let mut v = 0u64;
    for (i, s) in slots.iter().enumerate() {
        let Some(s) = s.filter(|_| without != Some(i)) else {
            continue;
        };
        let rw = match s.access {
            Access::Execute => 0b00,
            Access::Write => 0b01,
            Access::ReadWrite => 0b11,
        };
        let len = match s.len {
            1 => 0b00,
            2 => 0b01,
            8 => 0b10,
            _ => 0b11,
        };
        v |= 1 << (2 * i) | (rw | len << 2) << (16 + 4 * i);
    }
    v
}

// ---- exceptions ----

/// What an exception code means, for the common ones.
pub fn exception_name(code: u32) -> Option<&'static str> {
    Some(match code {
        0x8000_0001 => "guard page",
        0x8000_0002 => "misaligned data",
        STATUS_BREAKPOINT => "breakpoint",
        STATUS_SINGLE_STEP => "single step",
        STATUS_ACCESS_VIOLATION => "access violation",
        STATUS_IN_PAGE_ERROR => "in-page error",
        0xC000_0008 => "invalid handle",
        0xC000_001D => "illegal instruction",
        0xC000_0025 => "noncontinuable exception",
        0xC000_008C => "array bounds exceeded",
        0xC000_008D => "float denormal operand",
        0xC000_008E => "float divide by zero",
        0xC000_008F => "float inexact result",
        0xC000_0090 => "float invalid operation",
        0xC000_0091 => "float overflow",
        0xC000_0092 => "float stack check",
        0xC000_0093 => "float underflow",
        0xC000_0094 => "integer divide by zero",
        0xC000_0095 => "integer overflow",
        0xC000_0096 => "privileged instruction",
        0xC000_00FD => "stack overflow",
        0xC000_0135 => "DLL not found",
        0xC000_0139 => "entry point not found",
        0xC000_0142 => "DLL initialization failed",
        0xC000_0374 => "heap corruption",
        0xC000_0409 => "stack buffer overrun",
        0xC000_0417 => "invalid C runtime parameter",
        0xC000_0420 => "assertion failure",
        0xC000_0602 => "fail fast",
        0x4001_0005 => "Ctrl C",
        0x4001_0008 => "Ctrl Break",
        STATUS_WX86_SINGLE_STEP => "32-bit single step",
        STATUS_WX86_BREAKPOINT => "32-bit breakpoint",
        MS_VC_THREAD_NAME => "thread name",
        0xE06D_7363 => "C++ exception",
        _ => return None,
    })
}

/// The signal nearest to an exception, for the remote protocol's terms.
pub fn signal_of(code: u32) -> u8 {
    match code {
        STATUS_BREAKPOINT
        | STATUS_SINGLE_STEP
        | STATUS_WX86_BREAKPOINT
        | STATUS_WX86_SINGLE_STEP => 5,
        STATUS_ACCESS_VIOLATION | 0xC000_00FD | 0x8000_0001 => 11,
        STATUS_IN_PAGE_ERROR | 0x8000_0002 => 10,
        0xC000_001D | 0xC000_0096 => 4,
        0xC000_008C..=0xC000_0095 => 8,
        0x4001_0005 | 0x4001_0008 => 2,
        _ => 6,
    }
}

/// An exception in words: what, where, and for a bad access, of what.
pub fn describe_exception(code: u32, at: u64, info: &[u64], first: bool) -> String {
    let name = exception_name(code).map_or_else(
        || format!("exception 0x{code:08x}"),
        |n| format!("{n} (0x{code:08x})"),
    );
    let mut s = format!(
        "{} {name} at 0x{at:x}",
        if first { "first-chance" } else { "unhandled" }
    );
    if matches!(code, STATUS_ACCESS_VIOLATION | STATUS_IN_PAGE_ERROR) && info.len() >= 2 {
        let how = match info[0] {
            0 => "reading",
            1 => "writing",
            8 => "running code at",
            _ => "touching",
        };
        s += &format!(", {how} 0x{:x}", info[1]);
    }
    if !first {
        s += "; going on ends the program";
    }
    s
}

// ---- memory protection ----

/// A protection as letters: `r-x`, `rw-` with ` copy`, ` guard` and so on.
pub fn protection(p: u32) -> String {
    let base = p & 0xff;
    let mut s = match base {
        PAGE_NOACCESS => "---",
        PAGE_READONLY => "r--",
        PAGE_READWRITE => "rw-",
        PAGE_WRITECOPY => "rw- copy",
        PAGE_EXECUTE => "--x",
        PAGE_EXECUTE_READ => "r-x",
        PAGE_EXECUTE_READWRITE => "rwx",
        PAGE_EXECUTE_WRITECOPY => "rwx copy",
        0 => "",
        _ => "?",
    }
    .to_string();
    for (bit, name) in [
        (PAGE_GUARD, "guard"),
        (PAGE_NOCACHE, "nocache"),
        (PAGE_WRITECOMBINE, "writecombine"),
    ] {
        if p & bit != 0 {
            s += &format!(" {name}");
        }
    }
    s
}

/// `r`, `rw`, `rx`, `rwx`, `x` or `none` as a page protection.
pub fn parse_protection(s: &str) -> Option<u32> {
    let s: String = s.chars().filter(|c| *c != '-').collect();
    Some(match s.as_str() {
        "" | "none" => PAGE_NOACCESS,
        "r" => PAGE_READONLY,
        "rw" => PAGE_READWRITE,
        "x" => PAGE_EXECUTE,
        "rx" => PAGE_EXECUTE_READ,
        "rwx" => PAGE_EXECUTE_READWRITE,
        _ => return None,
    })
}

fn writable_protection(p: u32) -> bool {
    p & PAGE_GUARD == 0
        && p & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)
            != 0
}

// ---- command lines ----

/// One argument quoted as the C runtime splits a command line: in quotes if
/// it has spaces, tabs or quotes, with backslashes doubled before a quote.
pub fn quote(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\u{b}', '"']) {
        return arg.into();
    }
    let mut s = String::from("\"");
    let mut slashes = 0;
    for c in arg.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                s.extend(std::iter::repeat('\\').take(slashes * 2 + 1));
                s.push('"');
                slashes = 0;
                continue;
            }
            _ => {}
        }
        if c != '\\' {
            s.extend(std::iter::repeat('\\').take(slashes));
            slashes = 0;
            s.push(c);
        }
    }
    s.extend(std::iter::repeat('\\').take(slashes * 2));
    s.push('"');
    s
}

pub fn command_line(path: &str, args: &[String]) -> String {
    std::iter::once(path)
        .chain(args.iter().map(String::as_str))
        .map(quote)
        .collect::<Vec<_>>()
        .join(" ")
}

/// A path without the `\\?\` that `canonicalize` adds, which some programs
/// can't take as their own name.
pub fn plain_path(p: &str) -> String {
    if let Some(rest) = p.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{rest}");
    }
    match p.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => rest.into(),
        _ => p.into(),
    }
}

// ---- reading a program's headers out of memory ----

/// What a loaded module's headers say.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PeHeaders {
    pub size: u64,
    pub wide: bool,
    /// Data directories: start (relative to the base) and size.
    pub directories: Vec<(u32, u32)>,
    /// Sections: name, start (relative) and size.
    pub sections: Vec<(String, u32, u32)>,
}

fn read_u16(read: &mut dyn FnMut(u64, &mut [u8]) -> bool, at: u64) -> Option<u16> {
    let mut b = [0u8; 2];
    read(at, &mut b).then(|| u16::from_le_bytes(b))
}

fn read_u32(read: &mut dyn FnMut(u64, &mut [u8]) -> bool, at: u64) -> Option<u32> {
    let mut b = [0u8; 4];
    read(at, &mut b).then(|| u32::from_le_bytes(b))
}

fn read_u64(read: &mut dyn FnMut(u64, &mut [u8]) -> bool, at: u64) -> Option<u64> {
    let mut b = [0u8; 8];
    read(at, &mut b).then(|| u64::from_le_bytes(b))
}

/// The headers of the PE image loaded at `base`.
pub fn pe_headers(base: u64, read: &mut dyn FnMut(u64, &mut [u8]) -> bool) -> Option<PeHeaders> {
    if read_u16(read, base)? != 0x5a4d {
        return None;
    }
    let nt = base + read_u32(read, base + 0x3c)? as u64;
    if read_u32(read, nt)? != 0x4550 {
        return None;
    }
    let sections = read_u16(read, nt + 6)?.min(96);
    let optional_size = read_u16(read, nt + 20)? as u64;
    let opt = nt + 24;
    let wide = match read_u16(read, opt)? {
        0x10b => false,
        0x20b => true,
        _ => return None,
    };
    let size = read_u32(read, opt + 56)? as u64;
    let (count_at, dirs_at) = if wide {
        (opt + 108, opt + 112)
    } else {
        (opt + 92, opt + 96)
    };
    let count = read_u32(read, count_at)?.min(16) as u64;
    let directories = (0..count)
        .map(|k| {
            Some((
                read_u32(read, dirs_at + 8 * k)?,
                read_u32(read, dirs_at + 8 * k + 4)?,
            ))
        })
        .collect::<Option<Vec<_>>>()?;
    let table = opt + optional_size;
    let sections = (0..sections as u64)
        .map_while(|k| {
            let at = table + 40 * k;
            let mut name = [0u8; 8];
            if !read(at, &mut name) {
                return None;
            }
            let end = name.iter().position(|&c| c == 0).unwrap_or(8);
            Some((
                String::from_utf8_lossy(&name[..end]).into_owned(),
                read_u32(read, at + 12)?,
                read_u32(read, at + 8)?,
            ))
        })
        .collect();
    Some(PeHeaders {
        size,
        wide,
        directories,
        sections,
    })
}

/// The name a module exports at `target`, if it does.
pub fn export_name(
    base: u64,
    headers: &PeHeaders,
    target: u64,
    read: &mut dyn FnMut(u64, &mut [u8]) -> bool,
) -> Option<String> {
    let (dir, _) = *headers.directories.first().filter(|d| d.0 != 0)?;
    let d = base + dir as u64;
    let functions = read_u32(read, d + 20)?.min(65_536) as usize;
    let names = read_u32(read, d + 24)?.min(65_536) as usize;
    let (f_at, n_at, o_at) = (
        base + read_u32(read, d + 28)? as u64,
        base + read_u32(read, d + 32)? as u64,
        base + read_u32(read, d + 36)? as u64,
    );
    let want = u32::try_from(target.checked_sub(base)?).ok()?;
    let mut f = vec![0u8; functions * 4];
    if !read(f_at, &mut f) {
        return None;
    }
    let index = f
        .chunks(4)
        .position(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]) == want)?;
    let mut o = vec![0u8; names * 2];
    if !read(o_at, &mut o) {
        return None;
    }
    let k = o
        .chunks(2)
        .position(|c| u16::from_le_bytes([c[0], c[1]]) as usize == index)?;
    let name_at = base + read_u32(read, n_at + 4 * k as u64)? as u64;
    let mut b = [0u8; 128];
    let n = (1..=128)
        .rev()
        .step_by(16)
        .find(|&n| read(name_at, &mut b[..n]))?;
    let end = b[..n].iter().position(|&c| c == 0).unwrap_or(n);
    Some(String::from_utf8_lossy(&b[..end]).into_owned())
}

// ---- exception handlers ----

/// How a chain of 32-bit SEH records ended.
#[derive(Clone, Debug, PartialEq)]
pub enum ChainEnd {
    /// At `0xffffffff`, as every complete chain does.
    Complete,
    Unreadable(u32),
    Loop(u32),
    TooLong,
}

/// The x86 chain of `EXCEPTION_REGISTRATION_RECORD`s that starts at FS:[0]:
/// each record's address and handler, innermost first.
pub fn seh_chain(
    first: u32,
    read32: &mut dyn FnMut(u64) -> Option<u32>,
) -> (Vec<(u32, u32)>, ChainEnd) {
    let mut out: Vec<(u32, u32)> = Vec::new();
    let mut at = first;
    loop {
        if at == u32::MAX {
            return (out, ChainEnd::Complete);
        }
        if out.iter().any(|r| r.0 == at) {
            return (out, ChainEnd::Loop(at));
        }
        if out.len() >= 1024 {
            return (out, ChainEnd::TooLong);
        }
        let (Some(next), Some(handler)) = (read32(at as u64), read32(at as u64 + 4)) else {
            return (out, ChainEnd::Unreadable(at));
        };
        out.push((at, handler));
        at = next;
    }
}

/// One frame found by unwinding x64 code with its tables.
#[derive(Clone, Debug, PartialEq)]
pub struct Frame64 {
    pub pc: u64,
    pub sp: u64,
    /// The start of the function, from its `RUNTIME_FUNCTION`; `None` for a
    /// leaf function, which has none.
    pub function: Option<u64>,
    /// The language handler and its flags: 1 for exceptions, 2 for unwinding.
    pub handler: Option<(u64, u8)>,
}

const UNW_FLAG_EHANDLER: u8 = 1;
const UNW_FLAG_UHANDLER: u8 = 2;
const UNW_FLAG_CHAININFO: u8 = 4;

/// The `RUNTIME_FUNCTION` covering `rva`: start, end and unwind information.
fn runtime_function(
    base: u64,
    pdata: (u32, u32),
    rva: u32,
    read: &mut dyn FnMut(u64, &mut [u8]) -> bool,
) -> Option<(u32, u32, u32)> {
    let count = (pdata.1 / 12).min(1 << 20) as u64;
    let entry = |k: u64, read: &mut dyn FnMut(u64, &mut [u8]) -> bool| {
        let mut b = [0u8; 12];
        let at = base + pdata.0 as u64 + 12 * k;
        read(at, &mut b).then(|| {
            let w = |i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
            (w(0), w(4), w(8))
        })
    };
    // The table is sorted, so search it.
    let (mut lo, mut hi) = (0u64, count);
    while lo < hi {
        let mid = (lo + hi) / 2;
        let e = entry(mid, read)?;
        if rva < e.0 {
            hi = mid;
        } else if rva >= e.1 {
            lo = mid + 1;
        } else {
            return Some(e);
        }
    }
    None
}

/// Undo an epilog the thread stands in: `add rsp`, `pop`s, then `ret` or a
/// jump. `false`, with nothing changed, if this isn't one.
fn unwind_epilog(
    pc: u64,
    regs: &mut [u64; 16],
    read: &mut dyn FnMut(u64, &mut [u8]) -> bool,
) -> Option<u64> {
    let mut b = [0u8; 32];
    let n = [32, 16, 8].into_iter().find(|&n| read(pc, &mut b[..n]))?;
    let b = &b[..n];
    let (mut k, mut sp) = (0usize, regs[4]);
    let mut pops: Vec<usize> = Vec::new();
    match b {
        [0x48, 0x83, 0xc4, imm, ..] => {
            sp = sp.wrapping_add(*imm as i8 as i64 as u64);
            k = 4;
        }
        [0x48, 0x81, 0xc4, a, b1, c, d, ..] => {
            sp = sp.wrapping_add(i32::from_le_bytes([*a, *b1, *c, *d]) as i64 as u64);
            k = 7;
        }
        _ => {}
    }
    loop {
        match b.get(k..) {
            Some([r @ 0x58..=0x5f, ..]) => {
                pops.push((r - 0x58) as usize);
                k += 1;
            }
            Some([0x41, r @ 0x58..=0x5f, ..]) => {
                pops.push((r - 0x58) as usize + 8);
                k += 2;
            }
            _ => break,
        }
    }
    let ends = matches!(
        b.get(k..),
        Some(
            [0xc3, ..]
                | [0xc2, ..]
                | [0xe9, ..]
                | [0xeb, ..]
                | [0xff, 0x25, ..]
                | [0x48, 0xff, 0x25, ..]
        )
    );
    if !ends || (k == 0 && b.first() != Some(&0xc3)) {
        return None;
    }
    let mut r = *regs;
    for p in pops {
        r[p] = read_u64(read, sp)?;
        sp = sp.wrapping_add(8);
    }
    let ret = read_u64(read, sp)?;
    r[4] = sp.wrapping_add(8);
    *regs = r;
    Some(ret)
}

/// What undoing one function's prolog found.
enum Unwound {
    /// Its language handler, if it has one; the return address is on top.
    Handler(Option<(u64, u8)>),
    /// An interrupt or exception frame, which gives the next address itself.
    Machine(u64),
}

/// Apply one function's unwind codes, and give its handler if it has one.
fn unwind_codes(
    base: u64,
    mut info: u32,
    offset: u32,
    regs: &mut [u64; 16],
    read: &mut dyn FnMut(u64, &mut [u8]) -> bool,
) -> Option<Unwound> {
    let mut first = true;
    for _ in 0..32 {
        let at = base + info as u64;
        let mut head = [0u8; 4];
        if !read(at, &mut head) {
            return None;
        }
        let flags = head[0] >> 3;
        let (prolog, count) = (head[1] as u32, head[2] as usize);
        let (frame_reg, frame_off) = ((head[3] & 15) as usize, (head[3] >> 4) as u64);
        let mut codes = vec![0u8; count * 2];
        if !read(at + 4, &mut codes) {
            return None;
        }
        let slot = |i: usize| u16::from_le_bytes([codes[2 * i], codes[2 * i + 1]]) as u64;
        let mut i = 0;
        while i < count {
            let (code_off, op, op_info) = (
                codes[2 * i] as u32,
                codes[2 * i + 1] & 15,
                (codes[2 * i + 1] >> 4) as usize,
            );
            let size = match op {
                1 if op_info == 0 => 2,
                1 => 3,
                4 | 7 | 8 => 2,
                5 | 9 => 3,
                _ => 1,
            };
            // Inside the prolog, only what has run is undone.
            let ran = !first || offset >= prolog || code_off <= offset;
            if ran && i + size <= count {
                let far = || slot(i + 1) | slot(i + 2) << 16;
                match op {
                    0 => {
                        regs[op_info] = read_u64(read, regs[4])?;
                        regs[4] = regs[4].wrapping_add(8);
                    }
                    1 if op_info == 0 => regs[4] = regs[4].wrapping_add(slot(i + 1) * 8),
                    1 => regs[4] = regs[4].wrapping_add(far()),
                    2 => regs[4] = regs[4].wrapping_add(op_info as u64 * 8 + 8),
                    3 => regs[4] = regs[frame_reg].wrapping_sub(frame_off * 16),
                    4 => regs[op_info] = read_u64(read, regs[4].wrapping_add(slot(i + 1) * 8))?,
                    5 => regs[op_info] = read_u64(read, regs[4].wrapping_add(far()))?,
                    10 => {
                        // A machine frame: an interrupt's return address and stack.
                        let sp = regs[4].wrapping_add(op_info as u64 * 8);
                        let pc = read_u64(read, sp)?;
                        regs[4] = read_u64(read, sp + 24)?;
                        return Some(Unwound::Machine(pc));
                    }
                    _ => {} // XMM saves and epilog markers move no stack
                }
            }
            i += size;
        }
        let after = at + 4 + 2 * ((count as u64 + 1) & !1);
        if flags & UNW_FLAG_CHAININFO != 0 {
            let mut b = [0u8; 12];
            if !read(after, &mut b) {
                return None;
            }
            info = u32::from_le_bytes([b[8], b[9], b[10], b[11]]);
            first = false;
            continue;
        }
        if flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER) != 0 {
            let h = read_u32(read, after)?;
            return Some(Unwound::Handler(Some((base + h as u64, flags & 3))));
        }
        return Some(Unwound::Handler(None));
    }
    None
}

/// Take the return address off the top of the stack.
fn pop(regs: &mut [u64; 16], read: &mut dyn FnMut(u64, &mut [u8]) -> bool) -> Option<u64> {
    let r = read_u64(read, regs[4]);
    regs[4] = regs[4].wrapping_add(8);
    r
}

/// Walk an x64 thread's stack with the unwind tables of its modules, the way
/// Windows finds exception handlers: x64 keeps no chain of them in memory.
/// `regs` are the integer registers in the CPU's order; `module` gives the
/// base, headers' exception directory, of the module holding an address.
pub fn unwind_x64(
    pc: u64,
    mut regs: [u64; 16],
    module: &mut dyn FnMut(u64) -> Option<(u64, (u32, u32))>,
    read: &mut dyn FnMut(u64, &mut [u8]) -> bool,
    limit: usize,
) -> Vec<Frame64> {
    let mut out = Vec::new();
    let mut pc = pc;
    while out.len() < limit && pc != 0 {
        let sp = regs[4];
        let found = module(pc).and_then(|(base, pdata)| {
            let rva = u32::try_from(pc.checked_sub(base)?).ok()?;
            Some((base, runtime_function(base, pdata, rva, read)?))
        });
        let mut frame = Frame64 {
            pc,
            sp,
            function: found.map(|(b, f)| b + f.0 as u64),
            handler: None,
        };
        // Only the innermost frame can be part way through an epilog.
        let epilog = if out.is_empty() && found.is_some() {
            let mut r = regs;
            unwind_epilog(pc, &mut r, read).map(|n| (n, r))
        } else {
            None
        };
        let next = match (epilog, found) {
            (Some((n, r)), _) => {
                regs = r;
                Some(n)
            }
            // A leaf function: its return address is on top.
            (None, None) => pop(&mut regs, read),
            (None, Some((base, f))) => {
                let offset = (pc - base) as u32 - f.0;
                match unwind_codes(base, f.2, offset, &mut regs, read) {
                    None => None,
                    Some(Unwound::Machine(p)) => Some(p),
                    Some(Unwound::Handler(h)) => {
                        frame.handler = h;
                        pop(&mut regs, read)
                    }
                }
            }
        };
        out.push(frame);
        match next {
            Some(n) if regs[4] > sp => pc = n,
            _ => break,
        }
    }
    out
}

// ---- the system's handle table ----

/// Handles of one process in `SYSTEM_HANDLE_INFORMATION_EX`: a count, a
/// reserved word, then the entries.
pub fn handles_of(buf: &[u8], pid: u64) -> Vec<HandleEntry> {
    const SIZE: usize = std::mem::size_of::<HandleEntry>();
    let Some(n) = buf
        .get(..8)
        .map(|b| u64::from_le_bytes(b.try_into().unwrap_or([0; 8])))
    else {
        return vec![];
    };
    let n = (n as usize).min(buf.len().saturating_sub(16) / SIZE);
    (0..n)
        .filter_map(|k| {
            let b = buf.get(16 + k * SIZE..16 + (k + 1) * SIZE)?;
            let q = |i: usize| u64::from_le_bytes(b[i..i + 8].try_into().unwrap_or([0; 8]));
            let d = |i: usize| u32::from_le_bytes(b[i..i + 4].try_into().unwrap_or([0; 4]));
            let w = |i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
            Some(HandleEntry {
                object: q(0),
                process_id: q(8),
                handle: q(16),
                access: d(24),
                creator_back_trace: w(28),
                type_index: w(30),
                attributes: d(32),
                reserved: d(36),
            })
        })
        .filter(|e| e.process_id == pid)
        .collect()
}

fn hex(v: u64) -> Json {
    Json::str(format!("0x{v:x}"))
}

fn obj(v: Vec<(&str, Json)>) -> Json {
    Json::Object(v.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

/// A number from a request: JSON, or text such as `0x1000`.
fn number(r: &Json, k: &str) -> Result<u64, String> {
    match r.get(k) {
        Some(Json::U64(n)) => Ok(*n),
        Some(v) => v
            .as_str()
            .and_then(crate::session::parse_number)
            .ok_or_else(|| format!("{k} is not a number")),
        None => Err(format!("{k} is missing")),
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
mod live;
#[cfg(all(windows, target_arch = "x86_64"))]
pub use live::Process;

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{offset_of, size_of};

    #[test]
    fn windows_structures_have_the_systems_layout() {
        // Offsets as winnt.h, minwinbase.h and WinDbg's `dt` give them.
        assert_eq!(size_of::<Context64>(), 0x4d0);
        assert_eq!(std::mem::align_of::<Context64>(), 16);
        assert_eq!(offset_of!(Context64, context_flags), 0x30);
        assert_eq!(offset_of!(Context64, mx_csr), 0x34);
        assert_eq!(offset_of!(Context64, seg_cs), 0x38);
        assert_eq!(offset_of!(Context64, eflags), 0x44);
        assert_eq!(offset_of!(Context64, dr0), 0x48);
        assert_eq!(offset_of!(Context64, dr7), 0x70);
        assert_eq!(offset_of!(Context64, gpr), 0x78);
        assert_eq!(offset_of!(Context64, rip), 0xf8);
        assert_eq!(offset_of!(Context64, flt_save), 0x100);
        assert_eq!(offset_of!(Context64, vector_register), 0x300);
        assert_eq!(offset_of!(Context64, debug_control), 0x4a8);
        assert_eq!(size_of::<Wow64Context>(), 0x2cc);
        assert_eq!(offset_of!(Wow64Context, float_save), 0x1c);
        assert_eq!(offset_of!(Wow64Context, seg_gs), 0x8c);
        assert_eq!(offset_of!(Wow64Context, edi), 0x9c);
        assert_eq!(offset_of!(Wow64Context, eax), 0xb0);
        assert_eq!(offset_of!(Wow64Context, eip), 0xb8);
        assert_eq!(offset_of!(Wow64Context, eflags), 0xc0);
        assert_eq!(offset_of!(Wow64Context, esp), 0xc4);
        assert_eq!(offset_of!(Wow64Context, extended_registers), 0xcc);
        assert_eq!(size_of::<ExceptionRecord>(), 152);
        assert_eq!(offset_of!(ExceptionRecord, address), 16);
        assert_eq!(offset_of!(ExceptionRecord, information), 32);
        assert_eq!(offset_of!(ExceptionInfo, first_chance), 152);
        assert_eq!(offset_of!(CreateProcessInfo, base), 24);
        assert_eq!(offset_of!(CreateProcessInfo, thread_local_base), 40);
        assert_eq!(offset_of!(CreateProcessInfo, image_name), 56);
        assert_eq!(offset_of!(LoadDllInfo, image_name), 24);
        assert_eq!(offset_of!(OutputStringInfo, length), 10);
        assert_eq!(size_of::<DebugEvent>(), 176);
        assert_eq!(offset_of!(DebugEvent, info), 16);
        assert_eq!(size_of::<MemoryInfo>(), 48);
        assert_eq!(offset_of!(MemoryInfo, size), 24);
        assert_eq!(offset_of!(MemoryInfo, kind), 40);
        assert_eq!(size_of::<StartupInfo>(), 104);
        assert_eq!(offset_of!(StartupInfo, show_window), 64);
        assert_eq!(offset_of!(StartupInfo, std_error), 96);
        assert_eq!(size_of::<ProcessInformation>(), 24);
        assert_eq!(size_of::<LdtEntry>(), 8);
        assert_eq!(size_of::<HandleEntry>(), 40);
        assert_eq!(offset_of!(HandleEntry, type_index), 30);
    }

    #[test]
    fn registers_are_read_and_changed_by_name() {
        let mut c = Ctx::X64(Box::new(Context64::zeroed()));
        assert!(c.set("rax", 7) && c.set("r15", 9) && c.set("rip", 0x1000));
        assert!(c.set("xmm3", 0x1122) && c.set("rflags", 0x246));
        assert_eq!(c.get("rax"), Some(7));
        assert_eq!(c.integers()[15], 9);
        assert_eq!((c.pc(), c.flags()), (0x1000, 0x246));
        assert_eq!(c.get("eflags"), Some(0x246));
        assert_eq!(c.get("xmm3"), Some(0x1122));
        if let Ctx::X64(x) = &c {
            // XMM3 sits 0x1a0 + 3 * 16 into CONTEXT.
            assert_eq!(x.flt_save[160 + 48], 0x22);
        }
        assert_eq!(c.get("eax"), None);
        assert!(!c.set("nope", 1));
        let mut w = Ctx::X86(Box::new(Wow64Context::zeroed()));
        assert!(w.set("esp", 0x0019_ff00) && w.set("eip", 0x40_1000) && w.set("xmm7", 5));
        assert_eq!(w.integers()[4], 0x0019_ff00);
        assert_eq!((w.pc(), w.get("xmm7")), (0x40_1000, Some(5)));
        assert_eq!(w.get("rax"), None);
        let slots = [Slot::new(2, 0x1000, 4).ok(), None, None, None];
        w.set_debug(&slots, None);
        assert_eq!((w.get("dr0"), w.get("dr7")), (Some(0x1000), Some(0xd_0001)));
        assert!(register_names(Arch::X86_64).contains(&"r12".to_string()));
        assert!(!register_names(Arch::X86).contains(&"xmm8".to_string()));
    }

    #[test]
    fn debug_registers_encode_breakpoints_and_watchpoints() {
        let exec = Slot::new(1, 0x40_1000, 8).unwrap();
        assert_eq!(exec.len, 1, "an execution stop is always one byte");
        let write4 = Slot::new(2, 0x2000, 4).unwrap();
        let any8 = Slot::new(4, 0x3000, 8).unwrap();
        assert_eq!(dr7(&[Some(exec), None, None, None], None), 0x1);
        // L1, R/W 01 and LEN 11 at bits 20 to 23.
        assert_eq!(dr7(&[None, Some(write4), None, None], None), 0xd0_0004);
        // L3, R/W 11 and LEN 10 at bits 28 to 31.
        assert_eq!(dr7(&[None, None, None, Some(any8)], None), 0xb000_0040);
        let all = [Some(exec), Some(write4), None, Some(any8)];
        assert_eq!(dr7(&all, None), 0xb0d0_0045);
        assert_eq!(dr7(&all, Some(0)), 0xb0d0_0044, "stepping over the first");
        assert_eq!(Slot::new(3, 0x10, 2).unwrap().access, Access::ReadWrite);
        assert!(Slot::new(2, 0x1001, 4).is_err(), "misaligned");
        assert!(Slot::new(2, 0x1000, 3).is_err(), "no such length");
        assert!(Slot::new(9, 0x1000, 1).is_err());
        assert_eq!(write4.describe(), "0x2000 was written");
    }

    #[test]
    fn exceptions_are_named_and_given_a_signal() {
        let av = describe_exception(STATUS_ACCESS_VIOLATION, 0x1234, &[1, 0x10], true);
        assert_eq!(
            av,
            "first-chance access violation (0xc0000005) at 0x1234, writing 0x10"
        );
        let odd = describe_exception(0xE000_0001, 0x99, &[], false);
        assert!(
            odd.starts_with("unhandled exception 0xe0000001 at 0x99"),
            "{odd}"
        );
        assert!(odd.ends_with("going on ends the program"));
        assert_eq!(signal_of(STATUS_ACCESS_VIOLATION), 11);
        assert_eq!(signal_of(STATUS_WX86_BREAKPOINT), 5);
        assert_eq!(signal_of(0xC000_0094), 8);
        assert_eq!(signal_of(0xC000_001D), 4);
        assert_eq!(signal_of(0xE06D_7363), 6);
    }

    #[test]
    fn protections_and_command_lines() {
        assert_eq!(protection(PAGE_EXECUTE_READ), "r-x");
        assert_eq!(protection(PAGE_READWRITE | PAGE_GUARD), "rw- guard");
        assert_eq!(protection(PAGE_EXECUTE_WRITECOPY), "rwx copy");
        assert_eq!(parse_protection("r-x"), Some(PAGE_EXECUTE_READ));
        assert_eq!(parse_protection("rw"), Some(PAGE_READWRITE));
        assert_eq!(parse_protection("none"), Some(PAGE_NOACCESS));
        assert_eq!(parse_protection("w"), None);
        assert!(writable_protection(PAGE_WRITECOPY) && !writable_protection(PAGE_READONLY));
        assert!(!writable_protection(PAGE_READWRITE | PAGE_GUARD));
        // As the C runtime's argument splitting reads them back.
        assert_eq!(quote("plain"), "plain");
        assert_eq!(quote(""), "\"\"");
        assert_eq!(quote("two words"), "\"two words\"");
        assert_eq!(quote(r#"say "hi""#), r#""say \"hi\"""#);
        assert_eq!(quote(r"C:\dir with space\"), r#""C:\dir with space\\""#);
        assert_eq!(quote(r#"a\"b"#), r#""a\\\"b""#);
        assert_eq!(
            command_line(r"C:\p q\a.exe", &["-x".into(), "1 2".into()]),
            r#""C:\p q\a.exe" -x "1 2""#
        );
        assert_eq!(plain_path(r"\\?\C:\a\b.exe"), r"C:\a\b.exe");
        assert_eq!(plain_path(r"\\?\UNC\srv\share\b.exe"), r"\\srv\share\b.exe");
        assert_eq!(plain_path(r"C:\a.exe"), r"C:\a.exe");
    }

    /// Sparse memory for the decoders: address and bytes.
    struct Memory(Vec<(u64, Vec<u8>)>);

    impl Memory {
        fn put(&mut self, at: u64, b: &[u8]) {
            self.0.push((at, b.to_vec()));
        }
        fn read(&self, at: u64, out: &mut [u8]) -> bool {
            out.iter_mut().enumerate().all(|(k, o)| {
                let a = at + k as u64;
                self.0
                    .iter()
                    .rev()
                    .find(|(s, b)| a >= *s && a < s + b.len() as u64)
                    .map(|(s, b)| *o = b[(a - s) as usize])
                    .is_some()
            })
        }
    }

    #[test]
    fn the_x86_seh_chain_is_followed_to_its_end() {
        let mut m = Memory(vec![]);
        // FS:[0] -> 0x19ff00 -> 0x19ffcc -> end.
        m.put(0x19ff00, &[0xcc, 0xff, 0x19, 0, 0x10, 0x10, 0x40, 0]);
        m.put(0x19ffcc, &[0xff, 0xff, 0xff, 0xff, 0x20, 0x30, 0x70, 0x77]);
        let mut r = |a: u64| {
            let mut b = [0u8; 4];
            m.read(a, &mut b).then(|| u32::from_le_bytes(b))
        };
        let (chain, end) = seh_chain(0x19ff00, &mut r);
        assert_eq!(chain, vec![(0x19ff00, 0x401010), (0x19ffcc, 0x7770_3020)]);
        assert_eq!(end, ChainEnd::Complete);
        assert_eq!(seh_chain(0x5000, &mut r).1, ChainEnd::Unreadable(0x5000));
        let mut looped = Memory(vec![]);
        looped.put(0x1000, &[0, 0x10, 0, 0, 1, 0, 0, 0]);
        let mut r = |a: u64| {
            let mut b = [0u8; 4];
            looped.read(a, &mut b).then(|| u32::from_le_bytes(b))
        };
        assert_eq!(seh_chain(0x1000, &mut r).1, ChainEnd::Loop(0x1000));
    }

    /// A module at 0x10000 with headers, an export, and an exception
    /// directory of three functions.
    fn module() -> Memory {
        let base = 0x10000u64;
        let mut m = Memory(vec![]);
        let mut h = vec![0u8; 0x400];
        h[0..2].copy_from_slice(b"MZ");
        h[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        h[0x80..0x84].copy_from_slice(b"PE\0\0");
        h[0x86..0x88].copy_from_slice(&1u16.to_le_bytes()); // one section
        h[0x94..0x96].copy_from_slice(&240u16.to_le_bytes()); // optional header size
        let opt = 0x98;
        h[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        h[opt + 56..opt + 60].copy_from_slice(&0x5000u32.to_le_bytes());
        h[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        let dir = |h: &mut Vec<u8>, k: usize, rva: u32, size: u32| {
            h[opt + 112 + 8 * k..opt + 116 + 8 * k].copy_from_slice(&rva.to_le_bytes());
            h[opt + 116 + 8 * k..opt + 120 + 8 * k].copy_from_slice(&size.to_le_bytes());
        };
        dir(&mut h, 0, 0x3000, 0x100);
        dir(&mut h, 3, 0x2000, 36);
        let sec = opt + 240;
        h[sec..sec + 5].copy_from_slice(b".text");
        h[sec + 8..sec + 12].copy_from_slice(&0x1000u32.to_le_bytes());
        h[sec + 12..sec + 16].copy_from_slice(&0x1000u32.to_le_bytes());
        m.put(base, &h);
        // .pdata: f1 0x1000-0x1040, f2 0x1040-0x1080, f3 0x1080-0x10c0.
        let mut p = vec![];
        for (s, e, u) in [
            (0x1000u32, 0x1040u32, 0x2100u32),
            (0x1040, 0x1080, 0x2110),
            (0x1080, 0x10c0, 0x2130),
        ] {
            p.extend(s.to_le_bytes());
            p.extend(e.to_le_bytes());
            p.extend(u.to_le_bytes());
        }
        m.put(base + 0x2000, &p);
        // f1: push rbx (at 1), sub rsp 0x20 (at 5); an exception handler at 0x1800.
        m.put(
            base + 0x2100,
            &[
                1 | (UNW_FLAG_EHANDLER << 3),
                5,
                2,
                0,
                5,
                0x32,
                1,
                0x30,
                0x00,
                0x18,
                0,
                0,
            ],
        );
        // f2: sub rsp 0x28, no handler.
        m.put(base + 0x2110, &[1, 4, 1, 0, 4, 0x42, 0, 0]);
        // f3: chained to f1's information.
        m.put(
            base + 0x2130,
            &[
                1 | (UNW_FLAG_CHAININFO << 3),
                0,
                0,
                0,
                0,
                0x10,
                0,
                0,
                0x40,
                0x10,
                0,
                0,
                0x00,
                0x21,
                0,
                0,
            ],
        );
        // Exports: one function, `handler`, at 0x1800.
        let mut e = vec![0u8; 0x100];
        e[20..24].copy_from_slice(&1u32.to_le_bytes());
        e[24..28].copy_from_slice(&1u32.to_le_bytes());
        e[28..32].copy_from_slice(&0x3040u32.to_le_bytes());
        e[32..36].copy_from_slice(&0x3050u32.to_le_bytes());
        e[36..40].copy_from_slice(&0x3060u32.to_le_bytes());
        e[0x40..0x44].copy_from_slice(&0x1800u32.to_le_bytes());
        e[0x50..0x54].copy_from_slice(&0x3070u32.to_le_bytes());
        e[0x70..0x78].copy_from_slice(b"handler\0");
        m.put(base + 0x3000, &e);
        m
    }

    #[test]
    fn x64_frames_unwind_through_pdata_to_their_handlers() {
        let mut m = module();
        let h = pe_headers(0x10000, &mut |a, b| m.read(a, b)).expect("headers");
        assert_eq!((h.size, h.wide), (0x5000, true));
        assert_eq!(h.sections, vec![(".text".to_string(), 0x1000, 0x1000)]);
        assert_eq!(h.directories[3], (0x2000, 36));
        assert_eq!(
            export_name(0x10000, &h, 0x11800, &mut |a, b| m.read(a, b)).as_deref(),
            Some("handler")
        );
        // f2, after its prolog, called from f1, called from f3, which
        // returns to 0: the end.
        let sp = 0x8000u64;
        let mut stack = vec![];
        let mut q = |v: u64| stack.extend(v.to_le_bytes());
        for _ in 0..5 {
            q(0); // f2's 0x28 bytes
        }
        q(0x11020); // into f1, after its prolog
        for _ in 0..4 {
            q(0); // f1's 0x20 bytes
        }
        q(0x5a5a); // the RBX f1 saved
        q(0x11090); // into f3, which shares f1's unwinding
        for _ in 0..4 {
            q(0);
        }
        q(0x7777);
        q(0);
        m.put(sp, &stack);
        let mut regs = [0u64; 16];
        regs[4] = sp;
        let mut where_ = |pc: u64| {
            (0x10000..0x15000)
                .contains(&pc)
                .then_some((0x10000, (0x2000, 36)))
        };
        let frames = unwind_x64(0x11050, regs, &mut where_, &mut |a, b| m.read(a, b), 16);
        let pcs: Vec<u64> = frames.iter().map(|f| f.pc).collect();
        assert_eq!(pcs, vec![0x11050, 0x11020, 0x11090], "{frames:?}");
        assert_eq!(frames[0].function, Some(0x11040));
        assert_eq!(frames[0].handler, None);
        assert_eq!(frames[1].handler, Some((0x11800, UNW_FLAG_EHANDLER)));
        assert_eq!(frames[2].function, Some(0x11080));
        assert_eq!(
            frames[2].handler,
            Some((0x11800, UNW_FLAG_EHANDLER)),
            "chained"
        );
        // At f1's first instruction nothing has been pushed yet.
        let mut m2 = module();
        m2.put(0x9000, &0x7777u64.to_le_bytes());
        let mut regs = [0u64; 16];
        regs[4] = 0x9000;
        let f = unwind_x64(0x11000, regs, &mut where_, &mut |a, b| m2.read(a, b), 2);
        assert_eq!(
            f.iter().map(|f| f.pc).collect::<Vec<_>>(),
            vec![0x11000, 0x7777]
        );
        // In an epilog: `add rsp, 0x28; ret` is undone, not the prolog.
        let mut m3 = module();
        m3.put(0x11060, &[0x48, 0x83, 0xc4, 0x28, 0xc3, 0xcc, 0xcc, 0xcc]);
        m3.put(0xa000, &[0u8; 0x28]);
        m3.put(0xa028, &0x6666u64.to_le_bytes());
        let mut regs = [0u64; 16];
        regs[4] = 0xa000;
        let f = unwind_x64(0x11060, regs, &mut where_, &mut |a, b| m3.read(a, b), 2);
        assert_eq!(
            f.iter().map(|f| f.pc).collect::<Vec<_>>(),
            vec![0x11060, 0x6666]
        );
    }

    #[test]
    fn the_handle_table_is_filtered_by_process() {
        let entry = |pid: u64, handle: u64, kind: u16| {
            let mut b = vec![0u8; 40];
            b[0..8].copy_from_slice(&0xffff_8000_0000_1000u64.to_le_bytes());
            b[8..16].copy_from_slice(&pid.to_le_bytes());
            b[16..24].copy_from_slice(&handle.to_le_bytes());
            b[24..28].copy_from_slice(&0x1f_0003u32.to_le_bytes());
            b[30..32].copy_from_slice(&kind.to_le_bytes());
            b
        };
        let mut buf = 3u64.to_le_bytes().to_vec();
        buf.extend([0u8; 8]);
        buf.extend(entry(4, 0x4, 7));
        buf.extend(entry(1234, 0x40, 37));
        buf.extend(entry(1234, 0x44, 16));
        let mine = handles_of(&buf, 1234);
        assert_eq!(mine.len(), 2);
        assert_eq!(
            (mine[0].handle, mine[0].type_index, mine[0].access),
            (0x40, 37, 0x1f_0003)
        );
        // A count larger than the buffer is not believed.
        buf[0] = 200;
        assert_eq!(handles_of(&buf, 1234).len(), 2);
        assert!(handles_of(&[1, 2], 1).is_empty());
    }
}
