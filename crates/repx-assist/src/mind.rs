//! repX's reasoning engine.
//!
//! Every fact repX states about a file comes from here. There are no trained
//! weights and no network in it. It works the way an analyst does:
//!
//! 1. **Observe.** [`Profile`] records what a function's decoded code does:
//!    which APIs it calls and with what constant arguments, which strings and
//!    constants it uses, and what its loops do.
//! 2. **Infer.** Rules turn observations into [`Belief`]s. Each piece of
//!    evidence has a weight, and independent pieces combine as
//!    `1 - Π(1 - wᵢ)`, so several weak signs can outweigh one strong one, and
//!    nothing reaches certainty.
//! 3. **Explain.** Every belief lists the evidence and addresses behind it, so
//!    it can be checked against the listing.
//!
//! Weights are judgements written down in this file, not measurements. They
//! order beliefs by how much to trust them; they are not probabilities.

use repx_core::analysis::{Analysis, Function, RefKind};
use repx_core::decompile;
use repx_core::disasm::{Insn, Operand, RegClass};
use repx_core::Json;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::Arc;

/// Something observed, and where.
#[derive(Clone, Debug, PartialEq)]
pub struct Evidence {
    pub addr: u64,
    pub text: String,
}

/// A conclusion with the reasons for it.
#[derive(Clone, Debug, PartialEq)]
pub struct Belief {
    /// Stable identifier, e.g. `xor-loop`.
    pub id: &'static str,
    /// What the function (or program) does, as a verb phrase.
    pub claim: String,
    /// 0..1; see the module docs for what it means.
    pub confidence: f64,
    pub evidence: Vec<Evidence>,
    pub topic: Topic,
}

impl Belief {
    pub fn to_json(&self) -> Json {
        Json::Object(vec![
            ("id".into(), Json::str(self.id)),
            ("claim".into(), Json::str(self.claim.clone())),
            (
                "confidence".into(),
                Json::F64((self.confidence * 100.0).round() / 100.0),
            ),
            ("topic".into(), Json::str(self.topic.label())),
            (
                "evidence".into(),
                Json::Array(
                    self.evidence
                        .iter()
                        .map(|e| {
                            Json::Object(vec![
                                ("addr".into(), Json::str(format!("0x{:x}", e.addr))),
                                ("text".into(), Json::str(e.text.clone())),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }

    /// How sure to sound.
    pub fn certainty(&self) -> &'static str {
        match self.confidence {
            c if c >= 0.9 => "almost certainly",
            c if c >= 0.7 => "very likely",
            c if c >= 0.5 => "probably",
            _ => "possibly",
        }
    }
}

/// What an API or belief is about.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, PartialOrd, Ord)]
pub enum Topic {
    Network,
    Files,
    Processes,
    Memory,
    Crypto,
    AntiDebug,
    Loading,
    Injection,
    Persistence,
    Input,
    Output,
    Errors,
    Threads,
    Structure,
}

impl Topic {
    pub const ALL: [Topic; 14] = [
        Topic::Network,
        Topic::Files,
        Topic::Processes,
        Topic::Memory,
        Topic::Crypto,
        Topic::AntiDebug,
        Topic::Loading,
        Topic::Injection,
        Topic::Persistence,
        Topic::Input,
        Topic::Output,
        Topic::Errors,
        Topic::Threads,
        Topic::Structure,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Topic::Network => "network",
            Topic::Files => "files",
            Topic::Processes => "processes",
            Topic::Memory => "memory",
            Topic::Crypto => "crypto",
            Topic::AntiDebug => "anti-debugging",
            Topic::Loading => "dynamic loading",
            Topic::Injection => "process injection",
            Topic::Persistence => "persistence",
            Topic::Input => "input",
            Topic::Output => "output",
            Topic::Errors => "errors",
            Topic::Threads => "threads",
            Topic::Structure => "structure",
        }
    }
}

/// What library functions are about. Names are matched without leading
/// underscores and without `_chk`, `$VARIANT`, or the Win32 `A`/`W` suffix.
const APIS: &[(Topic, &[&str])] = &[
    (
        Topic::Network,
        &[
            "socket",
            "connect",
            "bind",
            "listen",
            "accept",
            "accept4",
            "send",
            "recv",
            "sendto",
            "recvfrom",
            "sendmsg",
            "recvmsg",
            "getaddrinfo",
            "gethostbyname",
            "inet_addr",
            "inet_pton",
            "inet_ntop",
            "setsockopt",
            "getpeername",
            "shutdown",
            "WSAStartup",
            "WSASocket",
            "InternetOpen",
            "InternetOpenUrl",
            "InternetConnect",
            "InternetReadFile",
            "HttpOpenRequest",
            "HttpSendRequest",
            "WinHttpOpen",
            "WinHttpConnect",
            "WinHttpSendRequest",
            "URLDownloadToFile",
            "curl_easy_init",
            "curl_easy_perform",
            "SSL_connect",
            "SSL_read",
            "SSL_write",
        ],
    ),
    (
        Topic::Files,
        &[
            "open",
            "openat",
            "fopen",
            "fdopen",
            "read",
            "write",
            "pread",
            "pwrite",
            "fread",
            "fwrite",
            "fgets",
            "lseek",
            "fseek",
            "stat",
            "lstat",
            "fstat",
            "unlink",
            "rename",
            "mkdir",
            "rmdir",
            "opendir",
            "readdir",
            "chmod",
            "chown",
            "ftruncate",
            "access",
            "readlink",
            "symlink",
            "mkstemp",
            "CreateFile",
            "ReadFile",
            "WriteFile",
            "DeleteFile",
            "MoveFile",
            "CopyFile",
            "FindFirstFile",
            "FindNextFile",
            "GetTempPath",
            "CreateDirectory",
            "SetFilePointer",
        ],
    ),
    (
        Topic::Processes,
        &[
            "fork",
            "vfork",
            "execve",
            "execv",
            "execvp",
            "execl",
            "execlp",
            "execle",
            "posix_spawn",
            "posix_spawnp",
            "system",
            "popen",
            "waitpid",
            "wait4",
            "kill",
            "CreateProcess",
            "ShellExecute",
            "ShellExecuteEx",
            "WinExec",
            "TerminateProcess",
            "CreateToolhelp32Snapshot",
            "Process32First",
            "Process32Next",
            "getpid",
        ],
    ),
    (
        Topic::Memory,
        &[
            "malloc",
            "calloc",
            "realloc",
            "free",
            "mmap",
            "munmap",
            "mprotect",
            "memcpy",
            "memmove",
            "memset",
            "vm_allocate",
            "mach_vm_protect",
            "VirtualAlloc",
            "VirtualFree",
            "VirtualProtect",
            "HeapAlloc",
            "HeapFree",
            "HeapCreate",
        ],
    ),
    (
        Topic::Crypto,
        &[
            "CCCrypt",
            "CCCryptorCreate",
            "CC_SHA256",
            "CC_SHA1",
            "CC_MD5",
            "SecRandomCopyBytes",
            "CryptEncrypt",
            "CryptDecrypt",
            "CryptAcquireContext",
            "CryptHashData",
            "CryptGenRandom",
            "BCryptEncrypt",
            "BCryptDecrypt",
            "BCryptGenRandom",
            "EVP_EncryptInit_ex",
            "EVP_DecryptInit_ex",
            "EVP_DigestInit_ex",
            "SHA256_Update",
            "MD5_Update",
            "AES_encrypt",
            "AES_set_encrypt_key",
            "RAND_bytes",
            "getentropy",
            "arc4random",
            "arc4random_buf",
        ],
    ),
    (
        Topic::AntiDebug,
        &[
            "ptrace",
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
            "OutputDebugString",
            "NtSetInformationThread",
            "csops",
        ],
    ),
    (
        Topic::Loading,
        &[
            "dlopen",
            "dlsym",
            "dladdr",
            "LoadLibrary",
            "LoadLibraryEx",
            "GetProcAddress",
            "GetModuleHandle",
            "LdrLoadDll",
            "objc_getClass",
            "NSClassFromString",
        ],
    ),
    (
        Topic::Injection,
        &[
            "OpenProcess",
            "VirtualAllocEx",
            "WriteProcessMemory",
            "ReadProcessMemory",
            "CreateRemoteThread",
            "QueueUserAPC",
            "SetThreadContext",
            "NtUnmapViewOfSection",
            "SetWindowsHookEx",
            "process_vm_writev",
            "process_vm_readv",
            "task_for_pid",
            "mach_vm_write",
            "mach_vm_read",
            "thread_create_running",
        ],
    ),
    (
        Topic::Persistence,
        &[
            "RegSetValueEx",
            "RegCreateKeyEx",
            "RegOpenKeyEx",
            "CreateService",
            "OpenSCManager",
            "StartService",
            "SMJobBless",
            "LSSharedFileListInsertItemURL",
        ],
    ),
    (
        Topic::Input,
        &[
            "getopt",
            "getopt_long",
            "scanf",
            "sscanf",
            "fscanf",
            "gets",
            "getline",
            "getchar",
            "readline",
            "GetCommandLine",
            "CommandLineToArgvW",
            "getenv",
            "strtol",
            "strtoul",
            "atoi",
        ],
    ),
    (
        Topic::Output,
        &[
            "printf",
            "fprintf",
            "puts",
            "putchar",
            "fputs",
            "fputc",
            "vprintf",
            "vfprintf",
            "syslog",
            "WriteConsole",
            "MessageBox",
            "NSLog",
            "os_log",
        ],
    ),
    (
        Topic::Errors,
        &[
            "perror",
            "err",
            "errx",
            "warn",
            "warnx",
            "abort",
            "exit",
            "assert_rtn",
            "assert_fail",
            "strerror",
            "GetLastError",
            "ExitProcess",
            "FormatMessage",
        ],
    ),
    (
        Topic::Threads,
        &[
            "pthread_create",
            "pthread_join",
            "pthread_mutex_lock",
            "pthread_cond_wait",
            "dispatch_async",
            "CreateThread",
            "WaitForSingleObject",
            "CreateMutex",
            "EnterCriticalSection",
        ],
    ),
];

/// Constants that identify an algorithm: (value, name, weight).
const CONSTANTS: &[(u64, &str, f64)] = &[
    (0xcbf2_9ce4_8422_2325, "FNV-1a 64-bit offset basis", 0.9),
    (0x0100_0000_01b3, "FNV 64-bit prime", 0.85),
    (0x811c_9dc5, "FNV-1a 32-bit offset basis", 0.9),
    (0x0100_0193, "FNV 32-bit prime", 0.8),
    (0xedb8_8320, "CRC-32 polynomial (reflected)", 0.95),
    (0x04c1_1db7, "CRC-32 polynomial", 0.9),
    (0x82f6_3b78, "CRC-32C polynomial", 0.95),
    (0x6a09_e667, "SHA-256 initial state", 0.85),
    (0x510e_527f, "SHA-256 initial state", 0.85),
    (0xc1d0_5cbb, "SHA-384 initial state", 0.5),
    (0xc3d2_e1f0, "SHA-1 initial state", 0.9),
    (0x5a82_7999, "SHA-1 round constant", 0.85),
    (0x6ed9_eba1, "SHA-1 round constant", 0.85),
    (
        0x9e37_79b9,
        "golden-ratio constant (TEA, or a hash mixer)",
        0.6,
    ),
    (0xcc9e_2d51, "MurmurHash3 constant", 0.9),
    (0x5bd1_e995, "MurmurHash2 constant", 0.9),
    (0x9e37_79b1, "xxHash32 prime", 0.9),
    (0x9e37_79b1_85eb_ca87, "xxHash64 prime", 0.9),
    (0x41c6_4e6d, "ANSI C rand() multiplier", 0.8),
    (0x5851_f42d_4c95_7f2d, "PCG/MMIX random multiplier", 0.85),
    (0x6170_7865, "ChaCha/Salsa20 constant \"expa\"", 0.9),
];

const MASK: u32 = 0x5a5a_5a5a;

const fn masked(w: [u32; 4]) -> [u32; 4] {
    [w[0] ^ MASK, w[1] ^ MASK, w[2] ^ MASK, w[3] ^ MASK]
}

/// How well-known lookup tables begin: (first words, name, weight). Compilers
/// turn bitwise loops into these, so the table can be the only trace. Stored
/// masked: in plain form they would make repX identify itself as containing
/// AES and the rest.
const TABLES: &[([u32; 4], &str, f64)] = &[
    (
        masked([0, 0x7707_3096, 0xee0e_612c, 0x9909_51ba]),
        "CRC-32 lookup table",
        0.97,
    ),
    (
        masked([0, 0xf26b_8303, 0xe13b_70f7, 0x1350_f3f4]),
        "CRC-32C lookup table",
        0.97,
    ),
    (
        masked([0, 0x04c1_1db7, 0x0982_3b6e, 0x0d43_26d9]),
        "CRC-32 lookup table (unreflected)",
        0.97,
    ),
    (
        masked([0x7b77_7c63, 0xc56f_6bf2, 0x2b67_0130, 0x76ab_d7fe]),
        "AES S-box",
        0.97,
    ),
    (
        masked([0xd56a_0952, 0x38a5_3630, 0x9ea3_40bf, 0xfbd7_f381]),
        "AES inverse S-box",
        0.97,
    ),
    (
        masked([0x428a_2f98, 0x7137_4491, 0xb5c0_fbcf, 0xe9b5_dba5]),
        "SHA-256 round constants",
        0.97,
    ),
    (
        masked([0xd728_ae22, 0x428a_2f98, 0x23ef_65cd, 0x7137_4491]),
        "SHA-512 round constants",
        0.97,
    ),
    (
        masked([0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee]),
        "MD5 round constants",
        0.97,
    ),
    (
        masked([0x243f_6a88, 0x85a3_08d3, 0x1319_8a2e, 0x0370_7344]),
        "Blowfish P-array",
        0.97,
    ),
    (
        masked([0x4443_4241, 0x4847_4645, 0x4c4b_4a49, 0x504f_4e4d]),
        "Base64 alphabet",
        0.6,
    ),
];

/// An API call with the arguments that were constant.
#[derive(Clone, Debug)]
pub struct ApiCall {
    pub addr: u64,
    pub name: String,
    pub topic: Option<Topic>,
}

/// What one function's code was seen to do.
#[derive(Clone, Debug, Default)]
pub struct Profile {
    pub apis: Vec<ApiCall>,
    pub strings: Vec<(u64, String)>,
    pub constants: Vec<(u64, u64)>,
    pub internal_calls: Vec<u64>,
    pub loops: u32,
    pub recursive: bool,
    pub switch_cases: usize,
    pub insns: usize,
    pub vector_crypto: Option<(u64, &'static str)>,
    /// Known tables the code refers to: (address, name, weight).
    pub tables: Vec<(u64, &'static str, f64)>,
    /// The small loop that looks most like it transforms data.
    pub tight: Loop,
    pub stores: u32,
    pub loads: u32,
    /// Normalized instruction features, for comparing functions.
    pub shape: Vec<f32>,
    /// Hash of the code with addresses removed: equal for identical code.
    pub exact: u64,
}

const DIMENSIONS: usize = 128;

/// `__fprintf_chk`, `_open$NOCANCEL`, `CreateFileW` -> the name in [`APIS`].
pub fn api_name(raw: &str) -> &str {
    let n = raw
        .split(['$', '@'])
        .next()
        .unwrap_or(raw)
        .trim_start_matches('_');
    n.strip_suffix("_chk").unwrap_or(n)
}

fn topic_of(name: &str) -> Option<Topic> {
    let n = api_name(name);
    let plain = n
        .strip_suffix(['A', 'W'])
        .filter(|p| p.chars().next().is_some_and(char::is_uppercase));
    APIS.iter()
        .find(|(_, names)| names.contains(&n) || plain.is_some_and(|p| names.contains(&p)))
        .map(|(t, _)| *t)
}

fn mix(h: u64, v: u64) -> u64 {
    (h ^ v).wrapping_mul(0x2127_599b_f432_5c37).rotate_left(29)
}

fn hash_str(s: &str) -> u64 {
    s.bytes().fold(0x51_7cc1_b727_220a, |h, b| mix(h, b as u64))
}

pub struct Mind<'a> {
    pub a: &'a Analysis,
    pub profiles: Arc<BTreeMap<u64, Profile>>,
    beliefs: RefCell<HashMap<u64, Vec<Belief>>>,
}

impl<'a> Mind<'a> {
    pub fn new(a: &'a Analysis) -> Mind<'a> {
        let profiles = a
            .functions
            .values()
            .map(|f| (f.addr, observe(a, f)))
            .collect();
        Self::resume(a, Arc::new(profiles))
    }

    /// Continue with observations made earlier on the same code. Renaming
    /// functions doesn't change them.
    pub fn resume(a: &'a Analysis, profiles: Arc<BTreeMap<u64, Profile>>) -> Mind<'a> {
        Mind {
            a,
            profiles,
            beliefs: RefCell::default(),
        }
    }

    pub fn function(&self, addr: u64) -> Option<(&'a Function, &Profile)> {
        Some((self.a.functions.get(&addr)?, self.profiles.get(&addr)?))
    }

    /// Everything believed about a function, most certain first.
    pub fn beliefs(&self, addr: u64) -> Vec<Belief> {
        if let Some(b) = self.beliefs.borrow().get(&addr) {
            return b.clone();
        }
        let Some((f, p)) = self.function(addr) else {
            return vec![];
        };
        let mut out = infer(self.a, f, p);
        out.sort_by(|a, b| b.confidence.total_cmp(&a.confidence).then(a.id.cmp(b.id)));
        self.beliefs.borrow_mut().insert(addr, out.clone());
        out
    }

    /// Beliefs about the whole program: for each claim, the function that
    /// supports it best.
    pub fn program(&self) -> Vec<(u64, Belief)> {
        let mut best: BTreeMap<(Topic, &'static str), (u64, Belief)> = BTreeMap::new();
        for &addr in self.profiles.keys() {
            for b in self.beliefs(addr) {
                if b.topic == Topic::Structure {
                    continue;
                }
                let slot = best.entry((b.topic, b.id));
                let e = slot.or_insert_with(|| (addr, b.clone()));
                if b.confidence > e.1.confidence {
                    *e = (addr, b);
                }
            }
        }
        let mut out: Vec<_> = best.into_values().collect();
        out.sort_by(|a, b| {
            b.1.confidence
                .total_cmp(&a.1.confidence)
                .then(a.0.cmp(&b.0))
        });
        out
    }

    /// A name for a function that has none, with the belief behind it.
    pub fn suggest_name(&self, addr: u64) -> Option<(String, Belief)> {
        let (f, p) = self.function(addr)?;
        if f.named {
            return None;
        }
        let b = self
            .beliefs(addr)
            .into_iter()
            .find(|b| b.confidence >= 0.5 && b.id != "recursive")?;
        let stem = match b.id {
            "wrapper" => format!("call_{}", api_name(&p.apis.first()?.name)),
            "constant" => b
                .claim
                .strip_prefix("computes ")?
                .to_lowercase()
                .replace(['-', '/'], "_"),
            id => id.replace('-', "_"),
        };
        Some((format!("{stem}_{addr:x}"), b))
    }

    /// Functions that call `addr` or tail-call it.
    pub fn callers(&self, addr: u64) -> Vec<u64> {
        let mut v: Vec<u64> = self
            .a
            .xrefs_to(addr)
            .iter()
            .filter(|x| matches!(x.kind, RefKind::Call | RefKind::TailCall))
            .map(|x| x.func)
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// The shortest chain of calls from one function to another.
    pub fn path(&self, from: u64, to: &BTreeSet<u64>) -> Option<Vec<u64>> {
        let mut prev: HashMap<u64, u64> = HashMap::new();
        let mut queue = VecDeque::from([from]);
        while let Some(n) = queue.pop_front() {
            if to.contains(&n) {
                let mut path = vec![n];
                let mut at = n;
                while let Some(&p) = prev.get(&at) {
                    path.push(p);
                    at = p;
                }
                path.reverse();
                return Some(path);
            }
            let Some(f) = self.a.functions.get(&n) else {
                continue;
            };
            for r in f
                .refs
                .iter()
                .filter(|r| matches!(r.kind, RefKind::Call | RefKind::TailCall))
            {
                if r.to != from && !prev.contains_key(&r.to) {
                    prev.insert(r.to, n);
                    queue.push_back(r.to);
                }
            }
        }
        None
    }

    /// Functions whose code is most like this one's, with similarity 0..1.
    pub fn similar(&self, addr: u64, n: usize) -> Vec<(u64, f32)> {
        let Some(me) = self.profiles.get(&addr) else {
            return vec![];
        };
        let mut out: Vec<(u64, f32)> = self
            .profiles
            .iter()
            .filter(|(a, p)| **a != addr && p.insns >= 6)
            .map(|(a, p)| (*a, similarity(me, p)))
            .collect();
        out.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        out.truncate(n);
        out.retain(|x| x.1 >= 0.6);
        out
    }

    /// Where to start reading: functions ranked by how much they would tell
    /// you, from what they do and how central they are.
    pub fn worth_reading(&self, n: usize) -> Vec<(u64, f64, String)> {
        let mut out: Vec<(u64, f64, String, &'static str)> = Vec::new();
        for (&addr, p) in self.profiles.iter() {
            let Some(f) = self.a.functions.get(&addr).filter(|f| f.thunk.is_none()) else {
                continue;
            };
            let best = self
                .beliefs(addr)
                .into_iter()
                .find(|b| b.topic != Topic::Structure);
            let topic = best.as_ref().map_or(0.0, |b| {
                let interest = match b.topic {
                    Topic::Injection | Topic::AntiDebug | Topic::Persistence => 3.0,
                    Topic::Network | Topic::Crypto | Topic::Processes => 2.0,
                    Topic::Loading | Topic::Input => 1.2,
                    _ => 0.5,
                };
                interest * b.confidence
            });
            let best_id = best.as_ref().map_or("", |b| b.id);
            let central = (self.callers(addr).len() as f64 + 1.0).ln() * 0.25;
            let size = (p.insns as f64 + 1.0).ln() * 0.15;
            let entry = if self.a.image.entry == Some(addr) || f.name == "main" {
                2.0
            } else {
                0.0
            };
            let why = if entry > 0.0 {
                "execution starts here".into()
            } else {
                match best {
                    Some(b) => format!("{} {}", b.certainty(), b.claim),
                    None => format!(
                        "{} callers, {} instructions",
                        self.callers(addr).len(),
                        p.insns
                    ),
                }
            };
            let kind = best_id;
            out.push((addr, topic + central + size + entry, why, kind));
        }
        out.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        // Two examples of the same behaviour are enough to start with.
        let mut shown: HashMap<&str, u32> = HashMap::new();
        out.retain(|x| {
            let k = shown.entry(x.3).or_insert(0);
            *k += 1;
            x.3.is_empty() || *k <= 2
        });
        out.truncate(n);
        out.into_iter().map(|(a, s, w, _)| (a, s, w)).collect()
    }
}

/// Cosine similarity of shape; identical code is exactly 1.
pub fn similarity(a: &Profile, b: &Profile) -> f32 {
    if a.exact == b.exact {
        return 1.0;
    }
    let dot: f32 = a.shape.iter().zip(&b.shape).map(|(x, y)| x * y).sum();
    // Very different sizes are different functions, however alike the mix.
    let (small, large) = (
        a.insns.min(b.insns) as f32,
        a.insns.max(b.insns).max(1) as f32,
    );
    (dot * (small / large).sqrt()).min(0.999)
}

fn observe(a: &Analysis, f: &Function) -> Profile {
    let mut p = Profile {
        insns: f.insn_count(),
        shape: vec![0.0; DIMENSIONS],
        exact: 0x9ae1_6a3b_2f90_404f,
        ..Profile::default()
    };
    // Blocks inside a loop: between a back edge's target and its source.
    let backs: Vec<(u64, u64)> = f
        .blocks
        .iter()
        .flat_map(|b| {
            b.succ
                .iter()
                .filter(|s| s.0 <= b.start)
                .map(|s| (s.0, b.start))
        })
        .collect();
    p.loops = backs.iter().map(|b| b.0).collect::<BTreeSet<_>>().len() as u32;
    p.switch_cases = f.switches.iter().map(|s| s.1.len()).max().unwrap_or(0);
    let mut bump = |h: u64, w: f32| {
        let i = (h % DIMENSIONS as u64) as usize;
        p.shape[i] += if h >> 32 & 1 == 0 { w } else { -w };
    };
    for r in &f.refs {
        match r.kind {
            RefKind::Call | RefKind::TailCall => {
                let api = a
                    .image
                    .imports
                    .get(&r.to)
                    .or_else(|| a.functions.get(&r.to).and_then(|g| g.thunk.as_ref()));
                match api {
                    Some(n) => {
                        bump(hash_str(n), 3.0);
                        p.apis.push(ApiCall {
                            addr: r.from,
                            name: n.clone(),
                            topic: topic_of(n),
                        });
                    }
                    None => {
                        p.recursive |= r.to == f.addr;
                        p.internal_calls.push(r.to);
                    }
                }
            }
            _ => {
                let word = |k: usize| a.image.u32(r.to.wrapping_add(k as u64 * 4));
                let table = TABLES.iter().find(|t| {
                    t.0.iter()
                        .enumerate()
                        .all(|(k, w)| word(k).map(|v| v ^ MASK) == Some(*w))
                });
                if let Some((_, n, w)) = table.filter(|t| !p.tables.iter().any(|x| x.1 == t.1)) {
                    p.tables.push((r.from, n, *w));
                }
                if let Some(s) = a.image.string(r.to).filter(|s| s.chars().count() >= 3) {
                    if !a.image.is_code(r.to) && !p.strings.iter().any(|x| x.1 == s) {
                        bump(hash_str(&s), 2.0);
                        p.strings.push((r.from, s));
                    }
                }
            }
        }
    }
    let mut previous = 0;
    let mut building: HashMap<u8, usize> = HashMap::new();
    let mut loops: BTreeMap<(u64, u64), Loop> = BTreeMap::new();
    for b in &f.blocks {
        // Only the innermost loop counts: an outer loop spans unrelated code.
        let inner = backs
            .iter()
            .filter(|(from, to)| (*from..=*to).contains(&b.start))
            .min_by_key(|(from, to)| to - from);
        let mut body = inner.map(|l| loops.entry(*l).or_default());
        bump(mix(0x10, b.succ.len() as u64), 1.0);
        for i in a.insns(b) {
            let m = &*i.mnemonic;
            let class = hash_str(m);
            bump(class, 1.0);
            bump(mix(previous, class), 0.7);
            previous = class;
            p.exact = mix(p.exact, class);
            look(
                &i,
                body.as_deref_mut(),
                &mut p.exact,
                &mut Seen {
                    constants: &mut p.constants,
                    building: &mut building,
                    loads: &mut p.loads,
                    stores: &mut p.stores,
                    crypto: &mut p.vector_crypto,
                },
            );
        }
    }
    // A tight loop that XORs says more than a page of code that happens to.
    p.tight = loops
        .into_values()
        .filter(|l| l.insns <= 80)
        .max_by_key(|l| l.score())
        .unwrap_or_default();
    let norm = p.shape.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-6);
    p.shape.iter_mut().for_each(|x| *x /= norm);
    p
}

/// What one innermost loop does, with the first address of each operation.
#[derive(Clone, Debug, Default)]
pub struct Loop {
    pub insns: u32,
    /// `xor` of two different values.
    pub xor: Option<u64>,
    pub byte_store: Option<u64>,
    pub byte_load: Option<u64>,
    pub shift: Option<u64>,
    pub multiply: Option<u64>,
}

impl Loop {
    fn score(&self) -> usize {
        let parts = [self.byte_store, self.byte_load, self.shift, self.multiply];
        10 * self.xor.is_some() as usize + parts.iter().flatten().count()
    }
}

struct Seen<'p> {
    constants: &'p mut Vec<(u64, u64)>,
    /// AArch64 register -> the constant being assembled in it.
    building: &'p mut HashMap<u8, usize>,
    loads: &'p mut u32,
    stores: &'p mut u32,
    crypto: &'p mut Option<(u64, &'static str)>,
}

fn look(i: &Insn, mut body: Option<&mut Loop>, exact: &mut u64, s: &mut Seen) {
    let m = &*i.mnemonic;
    if let Some(l) = &mut body {
        l.insns += 1;
    }
    for (k, o) in i.ops.iter().enumerate() {
        match o {
            Operand::Imm(v) => {
                let v = *v as u64;
                *exact = mix(*exact, v);
                if v > 0xff && v < u64::MAX - 0xffff {
                    s.constants.push((i.addr, v));
                }
            }
            Operand::Bits(v) => {
                *exact = mix(*exact, *v);
                s.constants.push((i.addr, *v));
            }
            Operand::Reg(r) => *exact = mix(*exact, (r.class as u64) << 8 | r.num as u64),
            Operand::Mem(x) => {
                // rip-relative displacements are addresses; leave them out.
                let d = if x.addr.is_some() { 0 } else { x.disp as u64 };
                *exact = mix(*exact, mix(d, x.size as u64));
                let store = m.starts_with("st")
                    || (k == 0 && !matches!(m, "cmp" | "test" | "push" | "call" | "jmp"));
                if store {
                    *s.stores += 1;
                } else {
                    *s.loads += 1;
                }
                if let (Some(l), 1) = (&mut body, x.size) {
                    let slot = if store {
                        &mut l.byte_store
                    } else {
                        &mut l.byte_load
                    };
                    slot.get_or_insert(i.addr);
                }
            }
            _ => {}
        }
    }
    // AArch64 builds wide constants from 16-bit pieces, often interleaving
    // several registers.
    match (m, &i.ops[..]) {
        ("mov", [Operand::Reg(r), Operand::Imm(v)])
            if matches!(r.class, RegClass::W | RegClass::X) =>
        {
            s.constants.push((i.addr, *v as u64));
            s.building.insert(r.num, s.constants.len() - 1);
        }
        ("movk", [Operand::Reg(r), Operand::Imm(v), rest @ ..]) => {
            let shift = match rest {
                [Operand::Shift(_, Some(n))] => *n as u32,
                _ => 0,
            };
            if let Some(c) = s.building.get(&r.num).and_then(|&k| s.constants.get_mut(k)) {
                c.1 = c.1 & !(0xffff << shift) | (*v as u64) << shift;
            }
        }
        _ => {}
    }
    let crypto = match m {
        _ if m.starts_with("aes") || m.starts_with("vaes") => Some("AES instructions"),
        _ if m.starts_with("sha1") => Some("SHA-1 instructions"),
        _ if m.starts_with("sha256") => Some("SHA-256 instructions"),
        "crc32" | "crc32b" | "crc32h" | "crc32w" | "crc32x" | "crc32cb" | "crc32cx" => {
            Some("CRC-32 instructions")
        }
        _ => None,
    };
    if let Some(c) = crypto {
        s.crypto.get_or_insert((i.addr, c));
    }
    let Some(l) = body else { return };
    match m {
        "xor" | "eor" => {
            // `xor r, r` is a zero, not an operation.
            let n = i.ops.len();
            let vector = matches!(i.ops.first(), Some(Operand::Reg(r)) if matches!(r.class, RegClass::Xmm | RegClass::Ymm));
            if n >= 2 && i.ops[n - 1] != i.ops[n - 2] && !vector {
                l.xor.get_or_insert(i.addr);
            }
        }
        "shl" | "shr" | "rol" | "ror" | "lsl" | "lsr" => {
            l.shift.get_or_insert(i.addr);
        }
        "imul" | "mul" | "madd" => {
            l.multiply.get_or_insert(i.addr);
        }
        _ => {}
    }
}

/// Collects weighted evidence for one claim.
struct Case {
    id: &'static str,
    topic: Topic,
    doubt: f64,
    evidence: Vec<Evidence>,
}

impl Case {
    fn new(id: &'static str, topic: Topic) -> Case {
        Case {
            id,
            topic,
            doubt: 1.0,
            evidence: Vec::new(),
        }
    }

    fn add(&mut self, weight: f64, addr: u64, text: impl Into<String>) {
        self.doubt *= 1.0 - weight;
        if self.evidence.len() < 8 {
            self.evidence.push(Evidence {
                addr,
                text: text.into(),
            });
        }
    }

    fn maybe(&mut self, weight: f64, at: Option<u64>, text: &str) -> bool {
        if let Some(a) = at {
            self.add(weight, a, text);
        }
        at.is_some()
    }

    fn conclude(self, out: &mut Vec<Belief>, at_least: f64, claim: impl Into<String>) {
        let confidence = (1.0 - self.doubt).min(0.99);
        if !self.evidence.is_empty() && confidence >= at_least {
            out.push(Belief {
                id: self.id,
                claim: claim.into(),
                confidence,
                evidence: self.evidence,
                topic: self.topic,
            });
        }
    }
}

fn infer(a: &Analysis, f: &Function, p: &Profile) -> Vec<Belief> {
    let mut out = Vec::new();
    let called = |names: &[&str]| {
        p.apis.iter().find(|c| {
            let n = api_name(&c.name);
            names
                .iter()
                .any(|x| n == *x || n.strip_suffix(['A', 'W']) == Some(x))
        })
    };

    // --- algorithms, from constants and loop bodies ---
    let mut seen = BTreeSet::new();
    let mut named = Case::new("constant", Topic::Crypto);
    let mut label = String::new();
    for &(at, v) in &p.constants {
        // x86 sign-extends 32-bit immediates in 64-bit instructions.
        let narrow = if v >> 32 == 0xffff_ffff {
            v & 0xffff_ffff
        } else {
            v
        };
        let hit = CONSTANTS.iter().find(|c| c.0 == v || c.0 == narrow);
        if let Some((value, what, w)) = hit {
            if seen.insert(*what) {
                if label.is_empty() {
                    label = what.split(' ').next().unwrap_or(what).to_string();
                }
                named.add(*w, at, format!("{what} 0x{value:x}"));
            }
        }
    }
    for &(at, what, w) in &p.tables {
        if label.is_empty() {
            label = what.split(' ').next().unwrap_or(what).to_string();
        }
        named.add(w, at, format!("refers to the {what}"));
    }
    if let Some((at, what)) = p.vector_crypto {
        if label.is_empty() {
            label = what.split(' ').next().unwrap_or(what).to_string();
        }
        named.add(0.95, at, what);
    }
    let algorithm = !named.evidence.is_empty();
    named.conclude(&mut out, 0.5, format!("computes {label}"));

    if p.loops > 0 && p.tight.xor.is_some() && !algorithm {
        let mut c = Case::new("xor-loop", Topic::Crypto);
        c.maybe(0.35, p.tight.xor, "XORs two different values inside a loop");
        let writes = c.maybe(
            0.3,
            p.tight.byte_store,
            "writes one byte at a time in that loop",
        );
        c.maybe(0.2, p.tight.byte_load, "reads one byte at a time");
        if writes {
            c.conclude(
                &mut out,
                0.5,
                "transforms a buffer by XOR, as simple encoders and decoders do",
            );
        } else if p.tight.shift.is_some() || p.tight.multiply.is_some() {
            let mut h = Case::new("hash-loop", Topic::Crypto);
            h.maybe(0.35, p.tight.xor, "XORs inside a loop");
            h.maybe(0.25, p.tight.shift, "shifts or rotates in that loop");
            h.maybe(0.3, p.tight.multiply, "multiplies in that loop");
            h.conclude(
                &mut out,
                0.5,
                "mixes input into an accumulator, like a hash or checksum",
            );
        }
    }
    if p.constants.iter().any(|c| c.1 == 5381) && p.loops > 0 {
        let at = p.constants.iter().find(|c| c.1 == 5381).map(|c| c.0);
        let mut c = Case::new("djb2-hash", Topic::Crypto);
        c.maybe(0.6, at, "starts from 5381, the djb2 seed");
        c.maybe(0.3, p.tight.shift, "shifts inside a loop");
        c.conclude(&mut out, 0.6, "computes a djb2 string hash");
    }

    // --- behaviour, from what it calls and with which arguments ---
    let interesting = p.apis.iter().any(|c| {
        matches!(
            c.topic,
            Some(
                Topic::Network
                    | Topic::Processes
                    | Topic::Memory
                    | Topic::AntiDebug
                    | Topic::Files
                    | Topic::Loading
                    | Topic::Injection
            )
        )
    });
    let calls = if interesting && f.blocks.len() <= 1500 {
        decompile::calls(a, f)
    } else {
        vec![]
    };
    let args = |names: &'static [&'static str]| {
        calls
            .iter()
            .filter(move |(_, n, _)| names.contains(&api_name(n)))
    };
    let number = |s: &str| -> Option<u64> {
        s.strip_prefix("0x")
            .map_or_else(|| s.parse().ok(), |h| u64::from_str_radix(h, 16).ok())
    };

    let mut c = Case::new("network-client", Topic::Network);
    let mut proto = "a network connection";
    for (at, _, v) in args(&["socket"]) {
        match v.get(1).and_then(|t| number(t)) {
            Some(1) => proto = "a TCP connection",
            Some(2) => proto = "a UDP socket",
            Some(3) => proto = "a raw socket",
            _ => {}
        }
        c.add(0.3, *at, format!("socket({})", v.join(", ")));
    }
    for n in [
        "connect",
        "InternetConnect",
        "InternetOpenUrl",
        "WinHttpConnect",
        "curl_easy_perform",
        "SSL_connect",
        "URLDownloadToFile",
    ] {
        if let Some(x) = called(&[n]) {
            c.add(0.6, x.addr, format!("calls {}", x.name));
        }
    }
    if let Some(x) = called(&["getaddrinfo", "gethostbyname"]) {
        c.add(0.3, x.addr, format!("resolves a host name with {}", x.name));
    }
    if let Some(x) = called(&["send", "recv", "SSL_write", "SSL_read", "InternetReadFile"]) {
        c.add(0.35, x.addr, format!("transfers data with {}", x.name));
    }
    let server = called(&["listen", "accept", "accept4"]).is_some();
    if !server {
        c.conclude(&mut out, 0.5, format!("opens {proto} to another host"));
    } else {
        let mut s = Case::new("network-server", Topic::Network);
        for n in ["bind", "listen", "accept", "accept4"] {
            if let Some(x) = called(&[n]) {
                s.add(0.45, x.addr, format!("calls {}", x.name));
            }
        }
        s.conclude(&mut out, 0.5, "waits for incoming network connections");
    }

    let mut c = Case::new("run-program", Topic::Processes);
    let mut what = "another program".to_string();
    for (at, n, v) in args(&[
        "system",
        "popen",
        "WinExec",
        "execl",
        "execlp",
        "execv",
        "execvp",
        "execve",
        "posix_spawn",
        "ShellExecute",
        "CreateProcess",
    ]) {
        if let Some(s) = v.iter().find(|s| s.starts_with('"')) {
            what = s.clone();
        }
        c.add(0.75, *at, format!("{n}({})", v.join(", ")));
    }
    c.conclude(&mut out, 0.5, format!("runs {what}"));

    let mut c = Case::new("executable-memory", Topic::Memory);
    for (at, n, v) in args(&[
        "mprotect",
        "mmap",
        "VirtualProtect",
        "VirtualAlloc",
        "VirtualAllocEx",
    ]) {
        let i = match api_name(n) {
            "VirtualAlloc" => 3,
            "VirtualAllocEx" => 4,
            _ => 2,
        };
        let prot = v.get(i).and_then(|x| number(x)).unwrap_or(0);
        let windows = n.contains("Virtual");
        // PROT_EXEC is bit 2; PAGE_EXECUTE* are 0x10..0x80.
        if (!windows && prot & 4 != 0) || (windows && prot & 0xf0 != 0) {
            c.add(
                0.8,
                *at,
                format!("{n}({}) asks for executable memory", v.join(", ")),
            );
        }
    }
    c.conclude(
        &mut out,
        0.5,
        "creates executable memory at run time, as JITs, unpackers and shellcode loaders do",
    );

    let mut c = Case::new("anti-debug", Topic::AntiDebug);
    for (at, _, v) in args(&["ptrace"]) {
        match v.first().and_then(|x| number(x)) {
            Some(31) => c.add(
                0.95,
                *at,
                "ptrace(PT_DENY_ATTACH): refuses debuggers on macOS",
            ),
            Some(0) => c.add(0.7, *at, "ptrace(PTRACE_TRACEME): fails if already traced"),
            _ => c.add(0.3, *at, format!("ptrace({})", v.join(", "))),
        }
    }
    for n in ["IsDebuggerPresent", "CheckRemoteDebuggerPresent"] {
        if let Some(x) = called(&[n]) {
            c.add(0.8, x.addr, format!("calls {}", x.name));
        }
    }
    if let Some(x) = called(&["NtQueryInformationProcess", "NtSetInformationThread"]) {
        c.add(0.4, x.addr, format!("calls {}", x.name));
    }
    c.conclude(&mut out, 0.5, "checks whether it is being debugged");

    let mut c = Case::new("process-injection", Topic::Injection);
    for (n, w) in [
        ("OpenProcess", 0.15),
        ("task_for_pid", 0.3),
        ("VirtualAllocEx", 0.4),
        ("WriteProcessMemory", 0.45),
        ("mach_vm_write", 0.4),
        ("CreateRemoteThread", 0.5),
        ("QueueUserAPC", 0.4),
        ("SetThreadContext", 0.4),
        ("process_vm_writev", 0.45),
    ] {
        if let Some(x) = called(&[n]) {
            c.add(w, x.addr, format!("calls {}", x.name));
        }
    }
    c.conclude(
        &mut out,
        0.6,
        "writes into another process and may run code there",
    );

    let mut c = Case::new("load-code", Topic::Loading);
    for (at, n, v) in args(&[
        "dlopen",
        "dlsym",
        "LoadLibrary",
        "LoadLibraryA",
        "LoadLibraryW",
        "GetProcAddress",
    ]) {
        c.add(0.6, *at, format!("{n}({})", v.join(", ")));
    }
    c.conclude(
        &mut out,
        0.5,
        "finds library code at run time, which hides it from the import table",
    );

    let mut c = Case::new("registry-or-service", Topic::Persistence);
    for x in p
        .apis
        .iter()
        .filter(|x| x.topic == Some(Topic::Persistence))
    {
        c.add(0.4, x.addr, format!("calls {}", x.name));
    }
    if let Some((at, s)) = p.strings.iter().find(|s| {
        s.1.contains("CurrentVersion\\Run")
            || s.1.contains("LaunchAgents")
            || s.1.contains("LaunchDaemons")
    }) {
        c.add(0.7, *at, format!("refers to {s:?}"));
    }
    c.conclude(
        &mut out,
        0.5,
        "changes what starts automatically on this machine",
    );

    let mut c = Case::new("read-file", Topic::Files);
    let mut path = "files".to_string();
    for (at, n, v) in args(&[
        "open",
        "fopen",
        "openat",
        "CreateFile",
        "CreateFileA",
        "CreateFileW",
    ]) {
        if let Some(s) = v.iter().find(|s| s.starts_with('"')) {
            path = s.clone();
        }
        c.add(0.6, *at, format!("{n}({})", v.join(", ")));
    }
    if let Some(x) = called(&[
        "read",
        "fread",
        "fgets",
        "write",
        "fwrite",
        "ReadFile",
        "WriteFile",
    ]) {
        c.add(0.3, x.addr, format!("calls {}", x.name));
    }
    c.conclude(&mut out, 0.6, format!("opens {path}"));

    // --- roles, from structure and text ---
    if let Some(x) = called(&["getopt", "getopt_long", "GetCommandLine"]) {
        let mut c = Case::new("parse-options", Topic::Input);
        c.add(0.9, x.addr, format!("calls {}", x.name));
        c.conclude(&mut out, 0.5, "parses command-line options");
    }
    if let Some((at, s)) = p
        .strings
        .iter()
        .find(|s| s.1.trim_start().to_ascii_lowercase().starts_with("usage"))
    {
        let mut c = Case::new("print-usage", Topic::Output);
        c.add(0.75, *at, format!("prints {:?}", clip(s, 60)));
        c.conclude(&mut out, 0.5, "prints the help text");
    }
    if f.noreturn && p.insns < 80 {
        let mut c = Case::new("fatal-error", Topic::Errors);
        c.add(0.5, f.addr, "never returns to its caller");
        if let Some(x) = p
            .apis
            .iter()
            .find(|x| matches!(x.topic, Some(Topic::Output | Topic::Errors)))
        {
            c.add(0.4, x.addr, format!("calls {}", x.name));
        }
        c.conclude(&mut out, 0.6, "reports a problem and ends the program");
    }
    if p.switch_cases >= 6 {
        let mut c = Case::new("dispatcher", Topic::Structure);
        c.add(
            0.6,
            f.switches[0].0,
            format!("jumps through a table of {} cases", p.switch_cases),
        );
        if p.switch_cases >= 20 {
            c.add(
                0.3,
                f.switches[0].0,
                "far more cases than ordinary code needs, as in parsers and interpreters",
            );
        }
        c.conclude(
            &mut out,
            0.5,
            format!("picks one of {} actions from a value", p.switch_cases),
        );
    }
    let real: Vec<&ApiCall> = p
        .apis
        .iter()
        .filter(|x| !x.name.contains("stack_chk"))
        .collect();
    if let ([x], true, true) = (
        &real[..],
        p.internal_calls.is_empty() && p.loops == 0,
        p.insns <= 24 && f.thunk.is_none(),
    ) {
        let mut c = Case::new("wrapper", Topic::Structure);
        c.add(
            0.75,
            x.addr,
            format!("does little besides calling {}", x.name),
        );
        c.conclude(&mut out, 0.5, format!("wraps {}", api_name(&x.name)));
    }
    if p.recursive {
        let mut c = Case::new("recursive", Topic::Structure);
        let at = f
            .refs
            .iter()
            .find(|r| r.to == f.addr)
            .map_or(f.addr, |r| r.from);
        c.add(0.95, at, "calls itself");
        c.conclude(
            &mut out,
            0.5,
            "works recursively, as tree and list walks do",
        );
    }
    if p.insns <= 5
        && p.apis.is_empty()
        && p.internal_calls.is_empty()
        && f.thunk.is_none()
        && f.blocks.len() == 1
    {
        let mut c = Case::new("accessor", Topic::Structure);
        match (p.loads, p.stores) {
            (1, 0) => c.add(0.7, f.addr, "one memory read, then returns"),
            (0, 1) => c.add(0.7, f.addr, "one memory write, then returns"),
            _ => {}
        }
        c.conclude(
            &mut out,
            0.5,
            if p.stores == 1 {
                "stores one field"
            } else {
                "returns one field"
            },
        );
    }
    out
}

pub(crate) fn clip(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n - 1).chain(['…']).collect()
    }
}

/// One function matched between two versions of a program.
#[derive(Clone, Debug, PartialEq)]
pub struct Match {
    pub old: Option<u64>,
    pub new: Option<u64>,
    /// 1.0 is identical code.
    pub similarity: f32,
}

/// Match the functions of two programs: first identical code, then names,
/// then the most similar of what is left.
pub fn diff(old: &Mind, new: &Mind) -> Vec<Match> {
    let mut left: BTreeSet<u64> = old.profiles.keys().copied().collect();
    let mut right: BTreeSet<u64> = new.profiles.keys().copied().collect();
    let mut out = Vec::new();
    let mut pair = |o: u64, n: u64, left: &mut BTreeSet<u64>, right: &mut BTreeSet<u64>| {
        left.remove(&o);
        right.remove(&n);
        out.push(Match {
            old: Some(o),
            new: Some(n),
            similarity: similarity(&old.profiles[&o], &new.profiles[&n]),
        });
    };
    let names = |m: &Mind| -> HashMap<String, u64> {
        m.a.functions
            .values()
            .filter(|f| f.named)
            .map(|f| (f.name.clone(), f.addr))
            .collect()
    };
    let by_name = names(new);
    for (n, o) in names(old) {
        if let Some(&x) = by_name.get(&n) {
            pair(o, x, &mut left, &mut right);
        }
    }
    let mut exact: HashMap<u64, Vec<u64>> = HashMap::new();
    for &n in right.iter().rev() {
        exact.entry(new.profiles[&n].exact).or_default().push(n);
    }
    for o in left.clone() {
        if let Some(n) = exact.get_mut(&old.profiles[&o].exact).and_then(Vec::pop) {
            pair(o, n, &mut left, &mut right);
        }
    }
    // What's left is compared pairwise, best pairs first.
    let mut close: Vec<(f32, u64, u64)> = Vec::new();
    if left.len() * right.len() <= 4_000_000 {
        for &o in &left {
            for &n in &right {
                let s = similarity(&old.profiles[&o], &new.profiles[&n]);
                if s >= 0.7 {
                    close.push((s, o, n));
                }
            }
        }
    }
    close.sort_by(|a, b| b.0.total_cmp(&a.0).then((a.1, a.2).cmp(&(b.1, b.2))));
    for (_, o, n) in close {
        if left.contains(&o) && right.contains(&n) {
            pair(o, n, &mut left, &mut right);
        }
    }
    out.extend(left.into_iter().map(|o| Match {
        old: Some(o),
        new: None,
        similarity: 0.0,
    }));
    out.extend(right.into_iter().map(|n| Match {
        old: None,
        new: Some(n),
        similarity: 0.0,
    }));
    out.sort_by(|a, b| {
        a.similarity
            .total_cmp(&b.similarity)
            .then((a.old, a.new).cmp(&(b.old, b.new)))
    });
    out
}
