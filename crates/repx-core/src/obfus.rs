//! What malware does to hide what it does, found in its code, as FLARE's
//! FLOSS and shellcode_hashes find it:
//!
//! - stack strings: text written into a stack buffer a piece at a time
//!   (bytes, words or whole registers of characters), so it is nowhere in
//!   the file's data;
//! - API hashing: functions found at run time by a hash of their name
//!   rather than imported, so the import table doesn't show them.

use crate::analysis::Analysis;
use crate::consts::Regs;
use crate::disasm::{Insn, Operand, Reg, RegClass};
use std::collections::{BTreeMap, HashMap};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StackString {
    pub function: u64,
    /// The first instruction that writes it.
    pub addr: u64,
    pub text: String,
    /// UTF-16 rather than bytes.
    pub wide: bool,
}

/// Registers that point into the stack: the stack and frame pointers, and
/// what `lea r, [sp + d]` (x86) or `add r, sp, #d` (AArch64) set.
#[derive(Default)]
struct Stack {
    alias: Vec<(u8, u8, i64)>,
}

fn is_sp(r: &Reg) -> bool {
    match r.class {
        RegClass::Gp64 | RegClass::Gp32 => r.num == 4 || r.num == 5,
        // AArch64: sp is 32 here, the frame pointer x29.
        RegClass::X => r.num == 32 || r.num == 29,
        _ => false,
    }
}

impl Stack {
    /// The stack slot a register points at: (stack register, offset).
    fn of(&self, r: &Reg) -> Option<(u8, i64)> {
        if is_sp(r) {
            return Some((r.num, 0));
        }
        if !matches!(r.class, RegClass::Gp64 | RegClass::Gp32 | RegClass::X) {
            return None;
        }
        self.alias.iter().find(|a| a.0 == r.num).map(|a| (a.1, a.2))
    }

    /// Where a memory operand is in the stack.
    fn at(&self, m: &crate::disasm::Mem) -> Option<(u8, i64)> {
        if m.index.is_some() || m.segment.is_some() {
            return None;
        }
        let (b, off) = self.of(m.base.as_ref()?)?;
        Some((b, off + m.disp))
    }

    fn step(&mut self, i: &Insn) {
        if i.flow == crate::disasm::Flow::Call {
            self.alias.clear();
            return;
        }
        let Some(Operand::Reg(d)) = i.ops.first() else {
            return;
        };
        let m = i.mnemonic.as_ref();
        if m.starts_with("st")
            || matches!(m, "cmp" | "cmn" | "tst" | "test" | "push" | "cbz" | "cbnz")
            || is_sp(d)
        {
            return;
        }
        let to = match (m, &i.ops[1..]) {
            ("lea", [Operand::Mem(x)]) => self.at(x),
            ("mov", [Operand::Reg(r)]) => self.of(r),
            ("add", [Operand::Reg(r), Operand::Imm(k)]) => self.of(r).map(|(b, o)| (b, o + k)),
            _ => None,
        };
        self.alias.retain(|a| a.0 != d.num);
        if let Some((b, o)) = to {
            self.alias.push((d.num, b, o));
        }
    }
}

/// The bytes an instruction writes to the stack: (base, offset, value, size).
fn stores(i: &Insn, regs: &Regs, stack: &Stack) -> Vec<(u8, i64, u64, u8)> {
    let m = i.mnemonic.as_ref();
    let mut out = Vec::new();
    match &i.ops[..] {
        // x86: mov [sp + d], imm | reg
        [Operand::Mem(mem), src] if m == "mov" => {
            let Some((base, off)) = stack.at(mem) else {
                return out;
            };
            let size = mem.size;
            let v = match src {
                Operand::Imm(v) => Some(*v as u64),
                Operand::Reg(r) => regs.get(r, size),
                _ => None,
            };
            if let Some(v) = v {
                out.push((base, off, v, size));
            }
        }
        // AArch64: str/strb/strh/stur reg, [sp, #d]
        [Operand::Reg(r), Operand::Mem(mem)] if m.starts_with("st") && !m.starts_with("stp") => {
            let Some((base, off)) = stack.at(mem) else {
                return out;
            };
            let size = match m {
                "strb" | "sturb" => 1,
                "strh" | "sturh" => 2,
                _ => r.size(),
            };
            if let Some(v) = regs.get(r, size) {
                out.push((base, off, v, size));
            }
        }
        // AArch64: stp a, b, [sp, #d]
        [Operand::Reg(a), Operand::Reg(b), Operand::Mem(mem)] if m == "stp" => {
            let Some((base, off)) = stack.at(mem) else {
                return out;
            };
            let size = a.size();
            for (k, r) in [a, b].into_iter().enumerate() {
                if let Some(v) = regs.get(r, size) {
                    out.push((base, off + k as i64 * size as i64, v, size));
                }
            }
        }
        _ => {}
    }
    out
}

const LEAST: usize = 4;

fn printable(c: u8) -> bool {
    (0x20..0x7f).contains(&c) || c == b'\t' || c == b'\r' || c == b'\n'
}

/// Text in a run of bytes: ASCII, then UTF-16, of at least LEAST characters.
fn texts(run: &[(u8, u64)]) -> Vec<(u64, String, bool)> {
    let mut out = Vec::new();
    let mut k = 0;
    while k < run.len() {
        // UTF-16: printable, zero, printable, zero …
        let mut w = k;
        while w + 1 < run.len() && printable(run[w].0) && run[w + 1].0 == 0 {
            w += 2;
        }
        if (w - k) / 2 >= LEAST {
            let text: String = run[k..w].iter().step_by(2).map(|b| b.0 as char).collect();
            let first = run[k..w].iter().map(|b| b.1).min().unwrap_or(0);
            out.push((first, text, true));
            k = w;
            continue;
        }
        let mut e = k;
        while e < run.len() && printable(run[e].0) {
            e += 1;
        }
        if e - k >= LEAST {
            let text: String = run[k..e].iter().map(|b| b.0 as char).collect();
            let first = run[k..e].iter().map(|b| b.1).min().unwrap_or(0);
            out.push((first, text, false));
            k = e;
        } else {
            k = e.max(k + 1);
        }
    }
    out
}

/// Strings each function writes into its stack a piece at a time.
pub fn stack_strings(a: &Analysis) -> Vec<StackString> {
    let mut out = Vec::new();
    for f in a.functions.values() {
        // Each stack byte's last value, and the instruction that wrote it.
        let mut mem: BTreeMap<(u8, i64), (u8, u64)> = BTreeMap::new();
        let mut blocks: Vec<_> = f.blocks.iter().collect();
        blocks.sort_by_key(|b| b.start);
        for b in blocks {
            let (mut regs, mut stack) = (Regs::default(), Stack::default());
            for i in a.insns(b) {
                for (base, off, v, size) in stores(&i, &regs, &stack) {
                    for k in 0..size.min(8) {
                        mem.insert(
                            (base, off + k as i64),
                            ((v >> (8 * k as u32)) as u8, i.addr),
                        );
                    }
                }
                regs.step(&i);
                stack.step(&i);
            }
        }
        // Runs of bytes at consecutive offsets.
        let mut run: Vec<(u8, u64)> = Vec::new();
        let mut last: Option<(u8, i64)> = None;
        let mut flush = |run: &mut Vec<(u8, u64)>| {
            for (at, text, wide) in texts(run) {
                out.push(StackString {
                    function: f.addr,
                    addr: at,
                    text,
                    wide,
                });
            }
            run.clear();
        };
        for (&(base, off), &byte) in &mem {
            if last.is_some_and(|l| l != (base, off - 1)) {
                flush(&mut run);
            }
            run.push(byte);
            last = Some((base, off));
        }
        flush(&mut run);
    }
    out.sort_by_key(|s| (s.function, s.addr));
    out
}

/// Windows functions malware resolves by hash.
const APIS: &str = "LoadLibraryA LoadLibraryW LoadLibraryExA LoadLibraryExW GetProcAddress GetModuleHandleA \
GetModuleHandleW FreeLibrary VirtualAlloc VirtualAllocEx VirtualProtect VirtualProtectEx VirtualFree \
VirtualQuery VirtualQueryEx HeapAlloc HeapCreate GetProcessHeap CreateProcessA CreateProcessW \
CreateProcessInternalW OpenProcess TerminateProcess ExitProcess ExitThread GetCurrentProcess \
GetCurrentProcessId CreateThread CreateRemoteThread CreateRemoteThreadEx ResumeThread SuspendThread \
GetThreadContext SetThreadContext Wow64GetThreadContext Wow64SetThreadContext QueueUserAPC \
WriteProcessMemory ReadProcessMemory CreateToolhelp32Snapshot Process32First Process32FirstW \
Process32Next Process32NextW Module32First Module32Next Thread32First Thread32Next WinExec ShellExecuteA \
ShellExecuteW ShellExecuteExA ShellExecuteExW system CreateFileA CreateFileW ReadFile WriteFile \
CloseHandle DeleteFileA DeleteFileW CopyFileA CopyFileW MoveFileA MoveFileExA MoveFileExW \
GetTempPathA GetTempPathW GetTempFileNameA GetWindowsDirectoryA GetSystemDirectoryA FindFirstFileA \
FindFirstFileW FindNextFileA FindNextFileW FindClose SetFileAttributesA CreateDirectoryA \
GetFileSize MapViewOfFile CreateFileMappingA CreateFileMappingW UnmapViewOfFile Sleep SleepEx \
WaitForSingleObject WaitForMultipleObjects CreateMutexA CreateMutexW OpenMutexA ReleaseMutex \
CreateEventA SetEvent GetTickCount GetTickCount64 QueryPerformanceCounter GetSystemTime \
GetLocalTime GetComputerNameA GetComputerNameW GetUserNameA GetUserNameW GetVersionExA \
GetSystemInfo GetNativeSystemInfo IsDebuggerPresent CheckRemoteDebuggerPresent OutputDebugStringA \
GetLastError SetLastError GetCommandLineA GetCommandLineW GetEnvironmentVariableA \
ExpandEnvironmentStringsA GetStartupInfoA CreatePipe PeekNamedPipe ConnectNamedPipe \
CreateNamedPipeA DuplicateHandle DeviceIoControl lstrlenA lstrlenW lstrcpyA lstrcatA lstrcmpiA \
MultiByteToWideChar WideCharToMultiByte RegOpenKeyExA RegOpenKeyExW RegCreateKeyExA RegCreateKeyExW \
RegSetValueExA RegSetValueExW RegQueryValueExA RegQueryValueExW RegDeleteKeyA RegDeleteValueA \
RegCloseKey RegEnumKeyExA OpenProcessToken OpenThreadToken AdjustTokenPrivileges \
LookupPrivilegeValueA LookupPrivilegeValueW GetTokenInformation DuplicateTokenEx \
ImpersonateLoggedOnUser CreateProcessAsUserA CreateProcessWithTokenW OpenSCManagerA OpenSCManagerW \
CreateServiceA CreateServiceW OpenServiceA OpenServiceW StartServiceA StartServiceW \
ControlService DeleteService CloseServiceHandle CryptAcquireContextA CryptAcquireContextW \
CryptCreateHash CryptHashData CryptDeriveKey CryptEncrypt CryptDecrypt CryptGenKey CryptImportKey \
CryptReleaseContext CryptGenRandom BCryptOpenAlgorithmProvider BCryptEncrypt BCryptDecrypt \
BCryptGenerateSymmetricKey WSAStartup WSACleanup WSASocketA WSASocketW socket connect bind listen \
accept send recv sendto recvfrom closesocket gethostbyname getaddrinfo inet_addr inet_ntoa htons \
ioctlsocket select InternetOpenA InternetOpenW InternetConnectA InternetConnectW InternetOpenUrlA \
InternetOpenUrlW InternetReadFile InternetWriteFile InternetCloseHandle HttpOpenRequestA \
HttpOpenRequestW HttpSendRequestA HttpSendRequestW HttpQueryInfoA InternetSetOptionA \
URLDownloadToFileA URLDownloadToFileW WinHttpOpen WinHttpConnect WinHttpOpenRequest \
WinHttpSendRequest WinHttpReceiveResponse WinHttpReadData MessageBoxA MessageBoxW FindWindowA \
FindWindowW GetForegroundWindow GetWindowTextA SetWindowsHookExA SetWindowsHookExW \
UnhookWindowsHookEx CallNextHookEx GetAsyncKeyState GetKeyState GetKeyboardState \
GetClipboardData OpenClipboard SetClipboardData ShowWindow GetDC BitBlt CreateCompatibleDC \
CreateCompatibleBitmap NtAllocateVirtualMemory NtProtectVirtualMemory NtWriteVirtualMemory \
NtReadVirtualMemory NtCreateThreadEx NtQueueApcThread NtResumeThread NtUnmapViewOfSection \
NtMapViewOfSection NtCreateSection NtQueryInformationProcess NtQuerySystemInformation \
NtSetInformationThread NtClose NtOpenProcess NtDelayExecution ZwUnmapViewOfSection \
RtlMoveMemory RtlCopyMemory RtlZeroMemory RtlCreateUserThread RtlDecompressBuffer \
RtlGetVersion LdrLoadDll LdrGetProcedureAddress EtwEventWrite AmsiScanBuffer AmsiInitialize \
CoInitialize CoInitializeEx CoCreateInstance SHGetFolderPathA SHGetFolderPathW \
SHGetSpecialFolderPathA SHCreateDirectoryExA PathFileExistsA";

/// A hash of a name.
type Hash = fn(&[u8]) -> u32;

/// The hash algorithms resolvers use, by the name FLARE's
/// shellcode_hashes gives them.
const ALGORITHMS: &[(&str, Hash)] = &[
    ("ror13", |s| {
        s.iter()
            .fold(0u32, |h, &c| h.rotate_right(13).wrapping_add(c as u32))
    }),
    // Metasploit's block_api: the terminating NUL is hashed too.
    ("ror13, with NUL", |s| {
        s.iter()
            .fold(0u32, |h, &c| h.rotate_right(13).wrapping_add(c as u32))
            .rotate_right(13)
    }),
    ("djb2", |s| {
        s.iter()
            .fold(5381u32, |h, &c| h.wrapping_mul(33).wrapping_add(c as u32))
    }),
    ("sdbm", |s| {
        s.iter().fold(0u32, |h, &c| {
            (c as u32)
                .wrapping_add(h << 6)
                .wrapping_add(h << 16)
                .wrapping_sub(h)
        })
    }),
    ("FNV-1a", |s| {
        s.iter().fold(0x811c_9dc5u32, |h, &c| {
            (h ^ c as u32).wrapping_mul(0x0100_0193)
        })
    }),
    ("CRC-32", |s| crate::container::crc32(s)),
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiHash {
    pub addr: u64,
    pub value: u32,
    pub algorithm: &'static str,
    pub api: &'static str,
}

/// Constants in code that are a hash of a Windows function's name.
pub fn api_hashes(a: &Analysis) -> Vec<ApiHash> {
    let mut table: HashMap<u32, (&'static str, &'static str)> = HashMap::new();
    for api in APIS.split_ascii_whitespace() {
        for &(algorithm, h) in ALGORITHMS {
            table.entry(h(api.as_bytes())).or_insert((algorithm, api));
        }
    }
    let mut out: Vec<ApiHash> = crate::consts::values(a)
        .into_iter()
        .filter_map(|(at, v)| {
            // A 32-bit immediate may be sign-extended.
            let v32 = if v >> 32 == 0 || v >> 32 == 0xffff_ffff {
                v as u32
            } else {
                return None;
            };
            // Small numbers collide with too much else.
            if v32 < 0x1_0000 {
                return None;
            }
            let &(algorithm, api) = table.get(&v32)?;
            Some(ApiHash {
                addr: at,
                value: v32,
                algorithm,
                api,
            })
        })
        .collect();
    out.sort_by_key(|h| h.addr);
    out.dedup();
    out
}

/// How a byte was hidden: XOR with a key, ADD of a key, or rotated left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Xor(u8),
    Add(u8),
    Rol(u8),
}

impl Encoding {
    pub fn encode(self, b: u8) -> u8 {
        match self {
            Encoding::Xor(k) => b ^ k,
            Encoding::Add(k) => b.wrapping_add(k),
            Encoding::Rol(n) => b.rotate_left(n as u32),
        }
    }

    pub fn decode(self, b: u8) -> u8 {
        match self {
            Encoding::Xor(k) => b ^ k,
            Encoding::Add(k) => b.wrapping_sub(k),
            Encoding::Rol(n) => b.rotate_right(n as u32),
        }
    }

    pub fn name(self) -> String {
        match self {
            Encoding::Xor(k) => format!("XOR 0x{k:02x}"),
            Encoding::Add(k) => format!("ADD 0x{k:02x}"),
            Encoding::Rol(n) => format!("ROL {n}"),
        }
    }

    /// Every encoding XORSearch tries, but none that leaves bytes as they are.
    pub fn all() -> impl Iterator<Item = Encoding> {
        (1..=255u8)
            .map(Encoding::Xor)
            .chain((1..=255u8).map(Encoding::Add))
            .chain((1..8u8).map(Encoding::Rol))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XorHit {
    /// Where the text starts in the file.
    pub offset: usize,
    pub encoding: Encoding,
    /// The text around the match, decoded.
    pub text: String,
}

/// Text hidden in a file by a one-byte key, as Didier Stevens' XORSearch
/// finds it: `needle` encoded every way, searched for, and each hit decoded
/// as far as it stays printable either side. At most `limit` hits.
pub fn xor_search(data: &[u8], needle: &[u8], limit: usize) -> Vec<XorHit> {
    let mut out = Vec::new();
    if needle.len() < 3 {
        return out;
    }
    for e in Encoding::all() {
        let enc: Vec<u8> = needle.iter().map(|&b| e.encode(b)).collect();
        let mut from = 0;
        while let Some(k) = data[from..].windows(enc.len()).position(|w| w == enc) {
            let at = from + k;
            // Raw zeros are padding, whatever they decode to.
            let ok = |b: u8| b != 0 && printable(e.decode(b));
            let mut s = at;
            while s > 0 && at - s < 256 && ok(data[s - 1]) {
                s -= 1;
            }
            let mut t = at + enc.len();
            while t < data.len() && t - at < 512 && ok(data[t]) {
                t += 1;
            }
            out.push(XorHit {
                offset: s,
                encoding: e,
                text: data[s..t].iter().map(|&b| e.decode(b) as char).collect(),
            });
            if out.len() >= limit {
                return out;
            }
            from = t.max(at + 1);
        }
    }
    out
}
