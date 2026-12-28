//! Pseudo-C from native functions.
//!
//! The pipeline is the textbook one, kept small:
//!
//! 1. [`lift`](crate::lift) every block, then track stack-relative and
//!    constant values so `[rbp-0x18]` becomes a variable and `adrp`+`add` a
//!    name or string.
//! 2. Recover call arguments from the calling convention and the callee.
//! 3. Remove dead writes, split registers into independent variables, and fold
//!    single-use values into the expressions that use them.
//! 4. Turn the control-flow graph into `if`/`while`/`switch` by dominance.
//!    Every block is emitted (tiny `return` blocks may be repeated); edges that
//!    don't fit a structure become `goto`, so nothing is hidden.
//!
//! The output is for reading, not recompiling. See [`crate::lift`] for the two
//! approximations it makes.

use crate::analysis::{Analysis, Function, RefKind};
use crate::arch::Arch;
use crate::disasm::{Flow, Insn, Operand};
use crate::format::Format;
use crate::ir::EdgeKind;
use crate::lift::{condition, Cc, Expr, Kind, Lifter, Loc, Op, Stmt, Target};
use crate::types::{Prim, Proto, Step, Type, Types};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// One line of output, tied to the instruction it came from.
#[derive(Clone, Debug, PartialEq)]
pub struct Line {
    pub addr: Option<u64>,
    pub indent: u16,
    pub text: String,
}

#[derive(Clone, Debug)]
pub struct Decompiled {
    pub name: String,
    pub params: usize,
    pub lines: Vec<Line>,
    /// Local variables as `(type, name)`.
    pub locals: Vec<(String, String)>,
    /// Every variable shown, parameters included.
    pub vars: Vec<VarInfo>,
    /// What limits how far this output can be trusted.
    pub notes: Vec<String>,
    /// Each field of a structure the lines use, for cross-references.
    pub fields: Vec<FieldUse>,
}

/// What printing makes: lines, locals as (type, name), every variable, and
/// the fields used.
type Printed = (
    Vec<Line>,
    Vec<(String, String)>,
    Vec<VarInfo>,
    Vec<FieldUse>,
);

/// A field of a structure or union, used on a line of output.
#[derive(Clone, Debug, PartialEq)]
pub struct FieldUse {
    /// Index into [`Decompiled::lines`].
    pub line: usize,
    /// The structure's or union's tag.
    pub record: String,
    pub field: String,
}

/// A variable as shown, for interfaces that rename or retype it.
#[derive(Clone, Debug, PartialEq)]
pub struct VarInfo {
    /// What the decompiler calls it before any renaming: the key in
    /// [`Typing::locals`](crate::types::Typing::locals).
    pub key: String,
    pub name: String,
    pub ty: String,
    pub param: bool,
}

impl Decompiled {
    pub fn text(&self) -> String {
        self.lines
            .iter()
            .map(|l| format!("{}{}\n", "    ".repeat(l.indent as usize), l.text))
            .collect()
    }
}

/// Functions past this many blocks are listed, not decompiled.
const MAX_BLOCKS: usize = 4000;
const MAX_WEIGHT: usize = 40;
/// Past this many locals, declaring them all buries the code.
const MAX_DECLARED: usize = 60;

/// Argument counts of common library functions. `-n` means variadic with `n`
/// fixed arguments, the last of which is the format string.
fn arity(name: &str) -> Option<i32> {
    let name = name.trim_start_matches("__").trim_end_matches("_chk");
    Some(match name {
        "printf" => -1,
        "fprintf" | "sprintf" | "asprintf" | "dprintf" | "syslog" | "sscanf" | "fscanf" => -2,
        "snprintf" => -3,
        "scanf" => -1,
        "err" | "errx" => -2,
        "warn" | "warnx" => -1,
        "abort"
        | "getpid"
        | "getppid"
        | "getuid"
        | "geteuid"
        | "getgid"
        | "getegid"
        | "fork"
        | "rand"
        | "random"
        | "clock"
        | "error"
        | "errno_location"
        | "stack_chk_fail"
        | "GetLastError"
        | "GetCurrentProcess"
        | "GetCurrentThreadId"
        | "GetCurrentProcessId"
        | "IsDebuggerPresent"
        | "GetTickCount" => 0,
        "malloc"
        | "free"
        | "strlen"
        | "strdup"
        | "puts"
        | "putchar"
        | "exit"
        | "_exit"
        | "close"
        | "fclose"
        | "fflush"
        | "atoi"
        | "atol"
        | "getenv"
        | "unsetenv"
        | "perror"
        | "time"
        | "localtime"
        | "gmtime"
        | "isatty"
        | "fileno"
        | "feof"
        | "ferror"
        | "fgetc"
        | "getc"
        | "ungetc"
        | "rewind"
        | "unlink"
        | "rmdir"
        | "chdir"
        | "system"
        | "popen"
        | "pclose"
        | "opendir"
        | "readdir"
        | "closedir"
        | "toupper"
        | "tolower"
        | "strerror"
        | "srand"
        | "sleep"
        | "usleep"
        | "dlerror"
        | "dlclose"
        | "umask"
        | "pipe"
        | "dup"
        | "wait"
        | "atexit"
        | "wcslen"
        | "basename"
        | "dirname"
        | "Sleep"
        | "ExitProcess"
        | "CloseHandle"
        | "FreeLibrary"
        | "LoadLibraryA"
        | "LoadLibraryW"
        | "GetModuleHandleA"
        | "GetModuleHandleW"
        | "WSACleanup"
        | "closesocket"
        | "objc_release"
        | "objc_retain"
        | "objc_autoreleaseReturnValue"
        | "objc_retainAutoreleasedReturnValue" => 1,
        "calloc"
        | "realloc"
        | "reallocf"
        | "strcmp"
        | "strcpy"
        | "strcat"
        | "strchr"
        | "strrchr"
        | "strstr"
        | "strtok"
        | "strspn"
        | "strcspn"
        | "strpbrk"
        | "fopen"
        | "freopen"
        | "fputs"
        | "fputc"
        | "putc"
        | "access"
        | "stat"
        | "lstat"
        | "fstat"
        | "mkdir"
        | "chmod"
        | "rename"
        | "link"
        | "symlink"
        | "dup2"
        | "kill"
        | "signal"
        | "dlopen"
        | "dlsym"
        | "execv"
        | "execvp"
        | "munmap"
        | "listen"
        | "shutdown"
        | "strcasecmp"
        | "strcoll"
        | "getcwd"
        | "setlocale"
        | "gettimeofday"
        | "ftruncate"
        | "clock_gettime"
        | "GetProcAddress"
        | "TerminateProcess"
        | "bzero"
        | "WaitForSingleObject"
        | "WSAStartup"
        | "WinExec" => 2,
        "memcpy" | "memmove" | "memset" | "memcmp" | "memchr" | "strncpy" | "strncat"
        | "strncmp" | "strncasecmp" | "strlcpy" | "strlcat" | "read" | "write" | "lseek"
        | "fgets" | "fseek" | "socket" | "connect" | "bind" | "accept" | "strtol" | "strtoul"
        | "strtoll" | "strtoull" | "waitpid" | "execve" | "chown" | "readlink" | "mprotect"
        | "poll" | "setenv" | "sigaction" | "sigprocmask" | "writev" | "readv" | "strtok_r"
        | "OpenProcess" | "memset_pattern16" => 3,
        "open" | "fcntl" | "ioctl" => 3,
        "fread" | "fwrite" | "send" | "recv" | "ptrace" | "qsort" | "pthread_create"
        | "getaddrinfo" | "pread" | "pwrite" | "wait4" | "VirtualAlloc" | "VirtualProtect"
        | "setvbuf" | "assert_rtn" | "assert_fail" => 4,
        "setsockopt" | "getsockopt" | "select" | "bsearch" | "sysctlbyname" | "ReadFile"
        | "WriteFile" | "ReadProcessMemory" | "WriteProcessMemory" | "VirtualAllocEx" | "prctl" => {
            5
        }
        "mmap" | "sendto" | "recvfrom" | "sysctl" | "posix_spawn" | "posix_spawnp" => 6,
        "CreateFileA" | "CreateFileW" | "CreateRemoteThread" => 7,
        _ => return None,
    })
}

/// Arguments a printf/scanf format string consumes.
fn format_args(s: &str) -> usize {
    let mut n = 0;
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '%' {
            continue;
        }
        let mut skip = false;
        for c in it.by_ref() {
            match c {
                '%' => skip = true,
                '*' => {
                    n += 1;
                    continue;
                }
                '0'..='9'
                | '.'
                | '-'
                | '+'
                | ' '
                | '#'
                | 'l'
                | 'h'
                | 'z'
                | 'j'
                | 't'
                | 'q'
                | 'L' => continue,
                _ => {}
            }
            break;
        }
        n += !skip as usize;
    }
    n
}

struct Abi {
    args: &'static [u8],
    saved: &'static [u8],
    /// Arguments are pushed on the stack instead.
    stack: bool,
    /// Apple's arm64 ABI passes every variadic argument on the stack.
    stack_varargs: bool,
}

fn abi(arch: Arch, format: Format) -> Abi {
    // Ghidra's compiler specification for the target, where it is bundled;
    // the tables below agree with it (spec::tests check) and stand in when
    // it isn't.
    if let Some(c) = crate::spec::abi::of(arch, format) {
        return Abi {
            args: &c.args,
            saved: &c.saved,
            stack: c.args.is_empty(),
            stack_varargs: arch == Arch::AArch64
                && matches!(format, Format::MachO | Format::MachOFat),
        };
    }
    abi_table(arch, format)
}

/// The conventions written out, for builds without the bundled specs.
fn abi_table(arch: Arch, format: Format) -> Abi {
    match arch {
        Arch::AArch64 => Abi {
            args: &[0, 1, 2, 3, 4, 5, 6, 7],
            saved: &[18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30],
            stack: false,
            stack_varargs: matches!(format, Format::MachO | Format::MachOFat),
        },
        Arch::X86_64 if matches!(format, Format::Pe | Format::Coff) => Abi {
            args: &[1, 2, 8, 9],
            saved: &[3, 5, 6, 7, 12, 13, 14, 15],
            stack: false,
            stack_varargs: false,
        },
        Arch::X86_64 => Abi {
            args: &[7, 6, 2, 1, 8, 9],
            saved: &[3, 5, 12, 13, 14, 15],
            stack: false,
            stack_varargs: false,
        },
        _ => Abi {
            args: &[],
            saved: &[3, 5, 6, 7],
            stack: true,
            stack_varargs: false,
        },
    }
}

/// A basic block while it is being rewritten. The last statement decides the
/// exit: `Branch` goes to `succ[0]` when true and `succ[1]` when false.
#[derive(Clone, Debug, Default)]
struct Node {
    stmts: Vec<Stmt>,
    succ: Vec<usize>,
    /// For `Switch`: the case values of each successor.
    cases: Vec<Vec<u64>>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Abs {
    Stack(i64),
    Const(u64),
}

type State = HashMap<Loc, Abs>;

/// Live locations and which of their bits are read.
type Live = HashMap<Loc, u64>;

/// A mask of the low `n` bytes.
fn ones(n: u8) -> u64 {
    if n >= 8 {
        u64::MAX
    } else {
        (1 << (n as u32 * 8)) - 1
    }
}

fn sext(v: u64, from: u8, to: u8) -> u64 {
    if from == 0 || from >= 8 {
        return v;
    }
    let sh = 64 - from as u32 * 8;
    (((v << sh) as i64) >> sh) as u64 & ones(to)
}

#[derive(Clone, Debug)]
struct Var {
    name: String,
    size: u8,
    defs: u32,
    uses: u32,
    pointer: bool,
    /// Its address is taken, or it outlives what this pass can see.
    pinned: bool,
    flags: bool,
    /// Lives in a vector register: never cast as an integer.
    float: bool,
    /// Its value on entry is an input.
    input: bool,
    /// Holds whatever was left in a register nobody set.
    undefined: bool,
    /// Its declared or inferred C type.
    ty: Option<Type>,
    /// A name from a signature or the analyst.
    given: Option<String>,
    /// Its name before renaming.
    key: String,
    /// For a pointer into an array of structures: the structure, whose
    /// size it steps by.
    container: Option<Type>,
    /// A stack slot inside a structure or array the analyst put on the
    /// stack: shown as its member, and not declared on its own.
    member: bool,
    /// How its value is read and written, when that isn't its name: the
    /// first member of a structure on the stack.
    shown: Option<String>,
}

impl Var {
    fn shown(&self) -> &str {
        self.shown.as_deref().unwrap_or(&self.name)
    }
}

/// The offset of a stack slot from its variable's key.
fn slot_of(key: &str) -> Option<i64> {
    if let Some(h) = key.strip_prefix("var_") {
        return i64::from_str_radix(h, 16).ok().map(|v| -v);
    }
    i64::from_str_radix(key.strip_prefix("arg_")?, 16).ok()
}

struct Work<'a> {
    a: &'a Analysis,
    f: &'a Function,
    lifter: Lifter,
    abi: Abi,
    nodes: Vec<Node>,
    escaped: BTreeSet<i64>,
    slot_size: BTreeMap<i64, u8>,
    vars: Vec<Var>,
    notes: Vec<String>,
    /// How far to look into callees for their argument counts.
    depth: u8,
    params: usize,
    ret_size: u8,
    /// The signature this function was given, or declared by name.
    sig: Option<Proto>,
    /// Some types are declared or applied.
    typed: bool,
    /// Typed globals: address, type, size.
    globals: Vec<(u64, Type, u64)>,
}

/// Decompile one function.
pub fn decompile(a: &Analysis, f: &Function) -> Decompiled {
    if !crate::disasm::lifts(a.image.arch()) {
        return Decompiled {
            name: f.name.clone(),
            params: 0,
            lines: vec![],
            locals: vec![],
            vars: vec![],
            fields: vec![],
            notes: vec![format!(
                "not yet for this CPU: repX decompiles x86, x86-64 and AArch64; {} code has a listing, graph and cross-references",
                a.image.arch()
            )],
        };
    }
    let mut w = Work::new(a, f, 1);
    if f.blocks.is_empty() || f.blocks.len() > MAX_BLOCKS {
        let note = match f.blocks.len() {
            0 => "nothing here decodes as an instruction".into(),
            n => format!("{n} blocks: too large to decompile, read the listing instead"),
        };
        return Decompiled {
            name: f.name.clone(),
            params: 0,
            lines: vec![],
            locals: vec![],
            vars: vec![],
            notes: vec![note],
            fields: vec![],
        };
    }
    if w.typed {
        w.globals = typed_globals(a);
    }
    w.build();
    w.resolve_memory();
    w.simplify_all();
    w.dead_code();
    w.params = w.live_params();
    let ret = w.sig.as_ref().map(|s| s.ret.clone());
    match ret.as_ref().map(|t| w.lib().resolve(t).clone()) {
        Some(Type::Prim(Prim::Void)) => w.clear_returns(),
        Some(_) => {}
        None => w.decide_returns(),
    }
    w.dead_code();
    w.rename();
    w.drop_unset_arguments();
    w.fold();
    w.name_conditions();
    w.fold();
    w.shrink_inputs();
    w.short_circuit();
    if let Some(t) = &ret {
        if let Some(size) = w.lib().size_of(t) {
            w.ret_size = (size as u8).clamp(1, w.lifter.word());
        }
    }
    let (lines, locals, vars, fields) = w.print();
    Decompiled {
        name: f.name.clone(),
        params: w.params,
        lines,
        locals,
        vars,
        notes: w.notes,
        fields,
    }
}

/// Globals with a type: given one by address, or a symbol whose name the
/// library declares as a variable.
fn typed_globals(a: &Analysis) -> Vec<(u64, Type, u64)> {
    let t = &a.types;
    let mut m: BTreeMap<u64, Type> = t.data.clone();
    if t.lib.has_variables() {
        for (addr, name) in &a.image.names {
            if let Some(ty) = t.lib.variable(name) {
                m.entry(*addr).or_insert_with(|| ty.clone());
            }
        }
    }
    m.into_iter()
        .filter_map(|(at, ty)| {
            let size = t.lib.size_of(&ty)?.max(1);
            Some((at, ty, size))
        })
        .collect()
}

/// How many register arguments a function reads.
fn param_count(a: &Analysis, f: &Function, depth: u8) -> usize {
    if f.blocks.is_empty() || f.blocks.len() > 400 {
        return 0;
    }
    let mut w = Work::new(a, f, depth);
    w.build();
    w.resolve_memory();
    w.simplify_all();
    w.dead_code();
    w.live_params()
}

impl<'a> Work<'a> {
    fn new(a: &'a Analysis, f: &'a Function, depth: u8) -> Self {
        let arch = a.image.arch();
        let t = &a.types;
        let sig = t
            .signatures
            .get(&f.addr)
            .or_else(|| t.lib.function(&f.name))
            .cloned();
        Work {
            a,
            f,
            lifter: Lifter { arch },
            abi: abi(arch, a.image.program.format),
            nodes: Vec::new(),
            escaped: BTreeSet::new(),
            slot_size: BTreeMap::new(),
            vars: Vec::new(),
            notes: Vec::new(),
            depth,
            params: 0,
            ret_size: 4,
            sig,
            typed: !t.is_empty(),
            globals: Vec::new(),
        }
    }

    // ---- 1. blocks to statements ----

    fn build(&mut self) {
        let mut index: HashMap<u64, usize> = HashMap::new();
        // The entry block must be node 0.
        let mut order: Vec<usize> = (0..self.f.blocks.len()).collect();
        order.sort_by_key(|&i| (self.f.blocks[i].start != self.f.addr, i));
        for (n, &i) in order.iter().enumerate() {
            index.insert(self.f.blocks[i].start, n);
        }
        let mut extra: Vec<Node> = Vec::new();
        let total = order.len();
        for &bi in &order {
            let b = &self.f.blocks[bi];
            let insns = self.a.insns(b);
            let mut node = Node::default();
            let last = insns.len().saturating_sub(1);
            let jumps = b.succ.iter().any(|s| s.1 == EdgeKind::Jump);
            // The register that indexes a jump table, captured before the
            // load that usually overwrites it.
            let table = (jumps && insns.last().is_some_and(|i| i.target.is_none()))
                .then(|| {
                    insns.iter().rposition(|i| {
                        i.ops
                            .iter()
                            .any(|o| matches!(o, Operand::Mem(m) if m.index.is_some()))
                    })
                })
                .flatten();
            for (k, i) in insns.iter().enumerate() {
                if Some(k) == table {
                    if let Some((r, _)) = i.ops.iter().find_map(|o| match o {
                        Operand::Mem(m) => m.index,
                        _ => None,
                    }) {
                        let value = Expr::Loc(Loc::Gpr(r.num));
                        node.stmts.push(Stmt {
                            addr: i.addr,
                            kind: Kind::Set(Loc::Mask(30), r.size(), value),
                        });
                    }
                }
                if k == last && i.flow == Flow::Jump && jumps {
                    if table.is_some() {
                        node.stmts.push(Stmt {
                            addr: i.addr,
                            kind: Kind::Switch(Expr::Loc(Loc::Mask(30))),
                        });
                    }
                    continue;
                }
                let wants = self.flag_reader(&insns, k);
                node.stmts.extend(self.lifter.lift(i, &insns[..k], wants));
            }
            let raw = insns
                .last()
                .and_then(|i| self.f.switches.iter().find(|s| s.0 == i.addr))
                .map(|s| &s.1);
            for (t, _) in &b.succ {
                let Some(&n) = index.get(t) else { continue };
                if !node.succ.contains(&n) {
                    node.succ.push(n);
                    let cases = raw.map_or(vec![], |r| {
                        r.iter()
                            .enumerate()
                            .filter(|(_, a)| *a == t)
                            .map(|(i, _)| i as u64)
                            .collect()
                    });
                    node.cases.push(cases);
                }
            }
            match node.stmts.last().map(|s| (s.addr, s.kind.clone())) {
                Some((addr, Kind::Branch(_))) => {
                    let target = insns.last().and_then(|i| i.target);
                    if let Some(t) = target.filter(|t| !b.succ.iter().any(|s| s.0 == *t)) {
                        // A conditional tail call: give it a block of its own.
                        let mut tail = Node::default();
                        tail.stmts.push(Stmt {
                            addr,
                            kind: Kind::Call {
                                target: Target::Addr(t),
                                args: vec![],
                                tail: true,
                            },
                        });
                        tail.stmts.push(Stmt {
                            addr,
                            kind: Kind::Return(None),
                        });
                        node.succ.insert(0, total + extra.len());
                        extra.push(tail);
                    }
                    if node.succ.len() < 2 {
                        node.stmts.pop(); // both ways lead to the same place
                    }
                }
                Some((addr, Kind::Call { tail: true, .. })) if node.succ.is_empty() => {
                    node.stmts.push(Stmt {
                        addr,
                        kind: Kind::Return(None),
                    });
                }
                _ => {}
            }
            self.nodes.push(node);
        }
        self.nodes.extend(extra);
        self.merge_chains();
        if self.f.bad.is_some() {
            self.notes
                .push("some bytes did not decode, so part of the function is missing".into());
        }
        if self.f.unresolved_jumps > 0 {
            self.notes.push(format!(
                "{} indirect jump(s) could not be resolved",
                self.f.unresolved_jumps
            ));
        }
    }

    /// Which condition reads the flags instruction `k` sets.
    fn flag_reader(&self, insns: &[Insn], k: usize) -> Option<Cc> {
        for i in &insns[k + 1..] {
            if let Some(c) = self.lifter.tests(i) {
                return Some(c);
            }
            if self.lifter.sets_flags(i) || i.flow == Flow::Call {
                return None;
            }
        }
        // May be read in a later block: ask for the exact form.
        Some(Cc::Ult)
    }

    fn preds(&self) -> Vec<Vec<usize>> {
        let mut p = vec![Vec::new(); self.nodes.len()];
        for (i, n) in self.nodes.iter().enumerate() {
            for &s in &n.succ {
                p[s].push(i);
            }
        }
        p
    }

    /// Join blocks that always run one after the other.
    fn merge_chains(&mut self) {
        let mut preds: Vec<usize> = self.preds().iter().map(Vec::len).collect();
        preds[0] += 1; // entered from outside
        for i in 0..self.nodes.len() {
            while let [s] = self.nodes[i].succ[..] {
                if s == i
                    || preds[s] != 1
                    || matches!(
                        self.nodes[i].stmts.last().map(|s| &s.kind),
                        Some(Kind::Switch(_))
                    )
                {
                    break;
                }
                let next = std::mem::take(&mut self.nodes[s]);
                preds[s] = 0;
                let n = &mut self.nodes[i];
                n.stmts.extend(next.stmts);
                n.succ = next.succ;
                n.cases = next.cases;
            }
        }
    }

    /// Reachable blocks in reverse postorder.
    fn rpo(&self) -> Vec<usize> {
        let mut seen = vec![false; self.nodes.len()];
        let mut out = Vec::new();
        let mut stack = vec![(0usize, 0usize)];
        seen[0] = true;
        while let Some((n, k)) = stack.pop() {
            // Visit the false edge first so the true branch comes earlier.
            let succ = &self.nodes[n].succ;
            if k < succ.len() {
                stack.push((n, k + 1));
                let s = succ[succ.len() - 1 - k];
                if !seen[s] {
                    seen[s] = true;
                    stack.push((s, 0));
                }
            } else {
                out.push(n);
            }
        }
        out.reverse();
        out
    }

    // ---- 2. stack, constants, arguments ----

    fn eval(&self, e: &Expr, st: &State) -> Option<Abs> {
        let both = |x: &Expr, y: &Expr| Some((self.eval(x, st)?, self.eval(y, st)?));
        Some(match e {
            Expr::Const(v) => Abs::Const(*v),
            Expr::Loc(l) => *st.get(l)?,
            Expr::SlotAddr(o) => Abs::Stack(*o),
            Expr::Load(p, size) if *size == self.lifter.word() => match self.eval(p, st)? {
                Abs::Stack(o) => *st.get(&Loc::Slot(o))?,
                Abs::Const(c) => Abs::Const(*self.a.image.bound.get(&c)?),
            },
            Expr::Sext(f, t, x) => match self.eval(x, st)? {
                Abs::Const(v) => Abs::Const(sext(v, *f, *t)),
                _ => return None,
            },
            Expr::Cast(s, x) => match self.eval(x, st)? {
                Abs::Const(v) => Abs::Const(if *s < 8 {
                    v & ((1 << (*s as u32 * 8)) - 1)
                } else {
                    v
                }),
                Abs::Stack(o) if *s == self.lifter.word() => Abs::Stack(o),
                _ => return None,
            },
            Expr::Bin(op, x, y, s) => {
                let (x, y) = both(x, y)?;
                let word = self.lifter.word();
                let signed = |v: u64| {
                    if word == 4 {
                        v as u32 as i32 as i64
                    } else {
                        v as i64
                    }
                };
                match (op, x, y) {
                    (Op::Add, Abs::Stack(o), Abs::Const(c))
                    | (Op::Add, Abs::Const(c), Abs::Stack(o)) => {
                        Abs::Stack(o.wrapping_add(signed(c)))
                    }
                    (Op::Sub, Abs::Stack(o), Abs::Const(c)) => {
                        Abs::Stack(o.wrapping_sub(signed(c)))
                    }
                    // Aligning the stack pointer only moves it down a little.
                    (Op::And, Abs::Stack(o), Abs::Const(_)) => Abs::Stack(o),
                    (_, Abs::Const(a), Abs::Const(b)) => {
                        let v = match op {
                            Op::Add => a.wrapping_add(b),
                            Op::Sub => a.wrapping_sub(b),
                            Op::And => a & b,
                            Op::Or => a | b,
                            Op::Xor => a ^ b,
                            Op::Mul => a.wrapping_mul(b),
                            Op::Shl if b < 64 => a << b,
                            Op::Shr if b < 64 => a >> b,
                            _ => return None,
                        };
                        Abs::Const(if *s < 8 {
                            v & ((1 << (*s as u32 * 8)) - 1)
                        } else {
                            v
                        })
                    }
                    _ => return None,
                }
            }
            _ => return None,
        })
    }

    fn volatile(&self, l: &Loc) -> bool {
        match l {
            Loc::Gpr(n) => Loc::Gpr(*n) != self.lifter.sp() && !self.abi.saved.contains(n),
            Loc::Vec(n) => !(self.lifter.arch == Arch::AArch64 && (8..16).contains(n)),
            Loc::Flags | Loc::X87(_) | Loc::Mask(_) => true,
            Loc::Slot(_) | Loc::Var(_) => false,
        }
    }

    fn step(&self, s: &Stmt, st: &mut State) {
        match &s.kind {
            Kind::Set(l, _, e) => match self.eval(e, st) {
                Some(v) => {
                    st.insert(*l, v);
                }
                None => {
                    st.remove(l);
                }
            },
            // A callee may write through any frame address it was given.
            Kind::Call { .. } => st.retain(|l, _| !self.volatile(l) && !matches!(l, Loc::Slot(_))),
            Kind::Store(at, size, v) => {
                if let Some(Abs::Stack(o)) = self.eval(at, st) {
                    match self.eval(v, st).filter(|_| *size == self.lifter.word()) {
                        Some(v) => st.insert(Loc::Slot(o), v),
                        None => st.remove(&Loc::Slot(o)),
                    };
                }
            }
            _ => {}
        }
    }

    /// Give every stack access a slot and every constant address its value,
    /// and fill in call arguments.
    fn resolve_memory(&mut self) {
        let order = self.rpo();
        let mut entry: Vec<Option<State>> = vec![None; self.nodes.len()];
        entry[0] = Some(State::from([(self.lifter.sp(), Abs::Stack(0))]));
        let mut changed = true;
        for _ in 0..20 {
            if !std::mem::take(&mut changed) {
                break;
            }
            for &n in &order {
                let Some(mut st) = entry[n].clone() else {
                    continue;
                };
                for s in &self.nodes[n].stmts {
                    self.step(s, &mut st);
                }
                for &t in &self.nodes[n].succ {
                    match &mut entry[t] {
                        None => {
                            entry[t] = Some(st.clone());
                            changed = true;
                        }
                        Some(old) => {
                            let before = old.len();
                            old.retain(|l, v| st.get(l) == Some(v));
                            changed |= old.len() != before;
                        }
                    }
                }
            }
        }

        // Callee-saved registers stored on entry are bookkeeping, not code.
        let mut saves: HashMap<i64, Loc> = HashMap::new();
        for &n in &order {
            let Some(mut st) = entry[n].clone() else {
                continue;
            };
            let mut written: HashSet<Loc> = HashSet::new();
            let stmts = std::mem::take(&mut self.nodes[n].stmts);
            let mut out: Vec<Stmt> = Vec::with_capacity(stmts.len());
            for s in stmts {
                let before = st.clone();
                self.step(&s, &mut st);
                let kind = match s.kind {
                    Kind::Set(l, ..) if l == self.lifter.sp() => continue,
                    Kind::Set(l, size, e) => {
                        let e = self.place(e, &before);
                        if matches!(&e, Expr::Loc(Loc::Slot(o)) if saves.get(o) == Some(&l)) {
                            continue;
                        }
                        written.insert(l);
                        Kind::Set(l, size, e)
                    }
                    Kind::Store(at, size, v) => {
                        let raw = v.clone();
                        let v = self.place(v, &before);
                        match self.eval(&at, &before) {
                            Some(Abs::Stack(o)) => {
                                if let (0, r) = (n, strip(&raw)) {
                                    let keep = matches!(r, Loc::Gpr(g) if self.abi.saved.contains(g))
                                        || matches!(r, Loc::Vec(8..=15));
                                    if keep && !written.contains(r) {
                                        saves.insert(o, *r);
                                        continue;
                                    }
                                }
                                let w = self.slot_size.entry(o).or_insert(size);
                                *w = (*w).max(size);
                                Kind::Set(Loc::Slot(o), size, v)
                            }
                            _ => Kind::Store(self.place(at, &before), size, v),
                        }
                    }
                    Kind::Call { target, args, tail } => {
                        let target = match target {
                            Target::Expr(e) => match self.place(e, &before) {
                                Expr::Const(c) => Target::Addr(c),
                                // A call through an import slot.
                                Expr::Load(p, _) if matches!(&*p, Expr::Const(c) if self.a.image.imports.contains_key(c)) => {
                                    match *p {
                                        Expr::Const(c) => Target::Addr(c),
                                        p => Target::Expr(p),
                                    }
                                }
                                e => Target::Expr(e),
                            },
                            t => t,
                        };
                        let args = if args.is_empty() {
                            self.arguments(&target, &out, &before)
                        } else {
                            args.into_iter().map(|e| self.place(e, &before)).collect()
                        };
                        // A floating-point result comes back in a vector
                        // register (x87's st(0) on 32-bit x86).
                        let float = self.proto(&target).and_then(|p| self.float_ret(p));
                        let call = Expr::Call(Box::new(target), args);
                        let _ = tail;
                        match float {
                            Some((l, size)) => Kind::Set(l, size, call),
                            None => Kind::Set(self.lifter.ret(), self.lifter.word(), call),
                        }
                    }
                    Kind::Return(_) => {
                        let l = self
                            .sig
                            .as_ref()
                            .and_then(|p| self.float_ret(p))
                            .map_or_else(|| self.lifter.ret(), |r| r.0);
                        Kind::Return(Some(Expr::Loc(l)))
                    }
                    Kind::Branch(e) => Kind::Branch(self.place(e, &before)),
                    Kind::Switch(e) => Kind::Switch(self.place(e, &before)),
                    k @ Kind::Trap(_) => k,
                };
                out.push(Stmt { addr: s.addr, kind });
            }
            self.nodes[n].stmts = out;
        }
        self.overlay_slots();
    }

    /// Stack accesses of different widths can touch the same bytes. Give each
    /// group one variable, the widest, and make narrower accesses extract
    /// from it or insert into it.
    fn overlay_slots(&mut self) {
        let all: Vec<(i64, u8)> = self.slot_size.iter().map(|(o, s)| (*o, *s)).collect();
        let mut inside: HashMap<i64, (i64, u8)> = HashMap::new();
        let mut straddles = false;
        for &(o, s) in &all {
            let end = o + s as i64;
            for &(p, t) in all
                .iter()
                .filter(|&&(p, t)| p <= o && o < p + t as i64 && (p, t) != (o, s))
            {
                if end <= p + t as i64 && t <= 8 {
                    let best = inside.entry(o).or_insert((p, t));
                    if t > best.1 {
                        *best = (p, t);
                    }
                } else {
                    straddles = true;
                }
            }
        }
        if straddles {
            self.notes
                .push("some stack accesses overlap in ways shown as separate variables".into());
        }
        let home = |o: i64| inside.get(&o).copied().unwrap_or((o, 0));
        for s in self.nodes.iter_mut().flat_map(|n| &mut n.stmts) {
            map_kind(&mut s.kind, &mut |e| match e {
                Expr::Loc(Loc::Slot(o)) if inside.contains_key(&o) => {
                    let (p, t) = home(o);
                    let v = Expr::Loc(Loc::Slot(p));
                    if p == o {
                        v
                    } else {
                        Expr::bin(Op::Shr, v, Expr::Const((o - p) as u64 * 8), t)
                    }
                }
                e => e,
            });
            if let Kind::Set(l @ Loc::Slot(_), size, e) = &mut s.kind {
                let Loc::Slot(o) = *l else { continue };
                let (p, wide) = match home(o) {
                    (_, 0) => (o, self.slot_size[&o]),
                    h => h,
                };
                if *size >= wide || wide > 8 {
                    continue;
                }
                let shift = (o - p) as u64 * 8;
                let keep = !(ones(*size) << shift) & ones(wide);
                let old = Expr::bin(Op::And, Expr::Loc(Loc::Slot(p)), Expr::Const(keep), wide);
                let mut new = Expr::Cast(*size, Box::new(std::mem::replace(e, Expr::zero())));
                if shift > 0 {
                    new = Expr::bin(Op::Shl, new, Expr::Const(shift), wide);
                }
                *e = Expr::bin(Op::Or, old, new, wide);
                *l = Loc::Slot(p);
                *size = wide;
            }
        }
    }

    /// Replace memory and registers whose value is known.
    fn place(&mut self, e: Expr, st: &State) -> Expr {
        let mut sizes: Vec<(i64, u8)> = Vec::new();
        let out = e.map(&mut |e| match e {
            Expr::Load(p, size) => match self.eval(&p, st) {
                Some(Abs::Stack(o)) => {
                    sizes.push((o, size));
                    let v = Expr::Loc(Loc::Slot(o));
                    if size < 8 {
                        Expr::Cast(size, Box::new(v))
                    } else {
                        v
                    }
                }
                Some(Abs::Const(c)) => match self.a.image.bound.get(&c) {
                    Some(to) if size == self.lifter.word() => Expr::Const(*to),
                    _ => Expr::Load(Box::new(Expr::Const(c)), size),
                },
                None => Expr::Load(p, size),
            },
            e @ (Expr::Loc(_) | Expr::Bin(..)) => match self.eval(&e, st) {
                Some(Abs::Stack(o)) => Expr::SlotAddr(o),
                Some(Abs::Const(c)) => Expr::Const(c),
                None => e,
            },
            e => e,
        });
        for (o, s) in sizes {
            let w = self.slot_size.entry(o).or_insert(s);
            *w = (*w).max(s);
        }
        out
    }

    /// The expressions passed to a call, from the convention, the callee, and
    /// what the block set up since the previous call.
    fn arguments(&mut self, target: &Target, before: &[Stmt], st: &State) -> Vec<Expr> {
        let start = before
            .iter()
            .rposition(|s| matches!(&s.kind, Kind::Set(_, _, Expr::Call(..))))
            .map_or(0, |i| i + 1);
        let recent = &before[start..];
        let was_set = |l: Loc| {
            recent
                .iter()
                .any(|s| matches!(&s.kind, Kind::Set(x, ..) if *x == l))
        };
        let (name, callee) = match target {
            Target::Addr(t) => {
                let f = self.a.functions.get(t);
                let import = f
                    .and_then(|f| f.thunk.as_deref())
                    .or_else(|| self.a.image.imports.get(t).map(String::as_str));
                (
                    import.or_else(|| f.map(|f| f.name.as_str())),
                    f.filter(|f| f.thunk.is_none()),
                )
            }
            Target::Expr(_) => (None, None),
        };
        let sp = match st.get(&self.lifter.sp()) {
            Some(Abs::Stack(o)) => Some(*o),
            _ => None,
        };
        let word = self.lifter.word() as i64;
        let proto = self.proto(target);
        let known = proto
            .map(|p| self.proto_arity(p))
            .or_else(|| name.and_then(arity));
        let slots = |n: usize, sizes: &mut BTreeMap<i64, u8>| -> Vec<Expr> {
            let Some(sp) = sp else { return vec![] };
            (0..n as i64)
                .map(|i| {
                    sizes.entry(sp + i * word).or_insert(word as u8);
                    Expr::Loc(Loc::Slot(sp + i * word))
                })
                .collect()
        };
        // printf-style: the format string says how many follow.
        let extra = |fmt: Option<&Expr>| -> Option<usize> {
            let Some(Expr::Const(c)) = fmt else {
                return None;
            };
            self.a.image.string(*c).map(|s| format_args(&s))
        };
        let value = |l: Loc| match st.get(&l) {
            Some(Abs::Const(c)) => Expr::Const(*c),
            Some(Abs::Stack(o)) => Expr::SlotAddr(*o),
            None => Expr::Loc(l),
        };
        if self.abi.stack {
            let Some(base) = sp else { return vec![] };
            let pushed = (0..12)
                .take_while(|i| was_set(Loc::Slot(base + i * word)))
                .count();
            let n = match known {
                Some(k) if k >= 0 => k as usize,
                Some(k) => {
                    let fixed = k.unsigned_abs() as usize;
                    let at = Loc::Slot(base + (fixed as i64 - 1) * word);
                    let fmt = recent.iter().rev().find_map(|s| match &s.kind {
                        Kind::Set(l, _, e) if *l == at => Some(e.clone()),
                        _ => None,
                    });
                    fixed + extra(fmt.as_ref()).unwrap_or(pushed.saturating_sub(fixed))
                }
                None => match callee {
                    Some(f) if self.depth > 0 && f.addr != self.f.addr => {
                        param_count(self.a, f, self.depth - 1)
                    }
                    _ => pushed,
                },
            };
            return slots(n, &mut self.slot_size);
        }
        let regs: Vec<Loc> = self.abi.args.iter().map(|&r| Loc::Gpr(r)).collect();
        let set_prefix = regs.iter().take_while(|l| was_set(**l)).count();
        if let Some(p) = proto.filter(|p| self.in_registers(p)) {
            // Each in the register its type travels in.
            let win = self.abi.args.len() == 4;
            let lib = self.lib();
            let (mut out, mut gi, mut fi) = (Vec::new(), 0, 0);
            for (i, prm) in p.params.iter().enumerate() {
                if lib.is_float(&prm.ty) {
                    out.push(Expr::Loc(Loc::Vec(if win { i } else { fi } as u8)));
                    fi += 1;
                } else {
                    let Some(l) = regs.get(if win { i } else { gi }) else {
                        break;
                    };
                    out.push(value(*l));
                    gi += 1;
                }
            }
            if p.variadic && p.params.last().is_some_and(|a| self.is_text(&a.ty)) {
                let more = extra(out.last());
                if self.abi.stack_varargs {
                    out.extend(slots(more.unwrap_or(0), &mut self.slot_size));
                } else {
                    let n = more.map_or(gi, |m| gi + m).min(regs.len());
                    out.extend(regs.iter().take(n).skip(gi).map(|l| value(*l)));
                }
            }
            return out;
        }
        let mut out: Vec<Expr>;
        match known {
            Some(k) if k >= 0 => out = regs.iter().take(k as usize).map(|l| value(*l)).collect(),
            Some(k) => {
                let fixed = k.unsigned_abs() as usize;
                out = regs.iter().take(fixed).map(|l| value(*l)).collect();
                let more = extra(out.last());
                if self.abi.stack_varargs {
                    out.extend(slots(more.unwrap_or(0), &mut self.slot_size));
                } else {
                    let n = more.map_or(set_prefix, |m| fixed + m).min(regs.len());
                    out.extend(regs.iter().take(n).skip(fixed).map(|l| value(*l)));
                }
            }
            None => {
                let n = match callee {
                    Some(f) if self.depth > 0 && f.addr != self.f.addr => {
                        param_count(self.a, f, self.depth - 1)
                    }
                    _ => set_prefix,
                };
                out = regs.iter().take(n).map(|l| value(*l)).collect();
            }
        }
        // Floating-point arguments travel separately.
        let floats = (0..8).take_while(|&n| was_set(Loc::Vec(n))).count() as u8;
        if known.map_or(true, |k| k < 0) {
            out.extend((0..floats).map(|n| Expr::Loc(Loc::Vec(n))));
        }
        out
    }

    // ---- 3. liveness, variables, folding ----

    fn pinned(&self, l: &Loc) -> bool {
        // Anything at or above an escaping slot may be part of that buffer.
        matches!(l, Loc::Slot(o) if self.escaped.range(..=*o).next().is_some())
    }

    /// Mark what `e` reads, given which bits of its value matter.
    fn reads(&self, e: &Expr, mask: u64, live: &mut Live) {
        if mask == 0 && !e.has_load() {
            return;
        }
        // Carries only travel upward.
        let below = u64::MAX >> mask.leading_zeros().min(63);
        match e {
            Expr::Loc(l) => *live.entry(*l).or_insert(0) |= mask,
            Expr::Cast(s, x) => self.reads(x, mask & ones(*s), live),
            Expr::Sext(f, _, x) => {
                let sign = if mask & !ones(*f) != 0 {
                    1 << (*f as u32 * 8 - 1)
                } else {
                    0
                };
                self.reads(x, mask & ones(*f) | sign, live);
            }
            Expr::Bin(op, a, b, s) => {
                let (ma, mb) = match (op, &**b) {
                    (Op::And, Expr::Const(c)) => (mask & c, 0),
                    (Op::Or, Expr::Const(c)) => (mask & !c, 0),
                    (Op::And | Op::Or | Op::Xor, _) => (mask, mask),
                    (Op::Add | Op::Sub | Op::Mul, _) => (below & ones(*s), below & ones(*s)),
                    (Op::Shl, Expr::Const(c @ 0..=63)) => ((mask & ones(*s)) >> c, 0),
                    (Op::Shr, Expr::Const(c @ 0..=63)) => (mask << c & ones(*s), 0),
                    (Op::Shl | Op::Shr | Op::Sar, _) => (ones(*s), 0xff),
                    _ => (ones(*s), ones(*s)),
                };
                self.reads(a, ma, live);
                self.reads(b, mb, live);
            }
            Expr::Select(c, a, b) => {
                self.reads(c, u64::MAX, live);
                self.reads(a, mask, live);
                self.reads(b, mask, live);
            }
            Expr::Not(a) => self.reads(a, mask, live),
            Expr::Neg(a) => self.reads(a, below, live),
            Expr::Flags(_, a, b, s) => {
                self.reads(a, ones(*s), live);
                self.reads(b, ones(*s), live);
            }
            Expr::Load(a, _) | Expr::LNot(a) | Expr::Cond(_, a) => self.reads(a, u64::MAX, live),
            Expr::CondFlags(a, b, _) => {
                self.reads(a, u64::MAX, live);
                self.reads(b, u64::MAX, live);
            }
            Expr::Opaque(_, v) => v.iter().for_each(|x| self.reads(x, u64::MAX, live)),
            Expr::Call(t, v) => {
                if let Target::Expr(x) = &**t {
                    self.reads(x, u64::MAX, live);
                }
                v.iter().for_each(|x| self.reads(x, u64::MAX, live));
            }
            Expr::Const(_) | Expr::SlotAddr(_) => {}
        }
    }

    fn transfer(&self, s: &Stmt, live: &mut Live) {
        match &s.kind {
            Kind::Set(l, size, e) => {
                let mut mask = live.remove(l).unwrap_or(0);
                if self.pinned(l) {
                    mask = u64::MAX;
                }
                if matches!(e, Expr::Call(..)) {
                    live.retain(|l, _| !self.volatile(l));
                }
                self.reads(
                    e,
                    if *size > 8 {
                        u64::MAX
                    } else {
                        mask & ones(*size)
                    },
                    live,
                );
            }
            Kind::Store(a, size, v) => {
                self.reads(a, u64::MAX, live);
                self.reads(v, ones(*size), live);
            }
            Kind::Return(Some(e)) | Kind::Branch(e) | Kind::Switch(e) => {
                self.reads(e, u64::MAX, live)
            }
            _ => {}
        }
    }

    fn live_out(&self, n: usize, live: &[Live]) -> Live {
        let mut out = Live::new();
        for &s in &self.nodes[n].succ {
            for (l, m) in &live[s] {
                *out.entry(*l).or_insert(0) |= m;
            }
        }
        out
    }

    fn live_in(&self) -> Vec<Live> {
        let mut order = self.rpo();
        order.reverse();
        let mut live: Vec<Live> = vec![Live::new(); self.nodes.len()];
        loop {
            let mut changed = false;
            for &n in &order {
                let mut l = self.live_out(n, &live);
                for s in self.nodes[n].stmts.iter().rev() {
                    self.transfer(s, &mut l);
                }
                l.retain(|_, m| *m != 0);
                if l != live[n] {
                    live[n] = l;
                    changed = true;
                }
            }
            if !changed {
                return live;
            }
        }
    }

    fn dead_code(&mut self) {
        for _ in 0..8 {
            // Frame addresses still in use decide which slots may be aliased.
            let mut escaped = BTreeSet::new();
            for s in self.nodes.iter().flat_map(|n| &n.stmts) {
                each_expr(&s.kind, &mut |e| {
                    e.walk(&mut |e| {
                        if let Expr::SlotAddr(o) = e {
                            escaped.insert(*o);
                        }
                    })
                });
            }
            self.escaped = escaped;
            let live = self.live_in();
            let mut changed = false;
            for n in 0..self.nodes.len() {
                let mut l = self.live_out(n, &live);
                let stmts = std::mem::take(&mut self.nodes[n].stmts);
                let mut out = Vec::with_capacity(stmts.len());
                for mut s in stmts.into_iter().rev() {
                    if let Kind::Set(d, size, e) = &mut s.kind {
                        let mask = l.get(d).copied().unwrap_or(0);
                        if !self.pinned(d) {
                            if mask == 0 && !matches!(e, Expr::Call(..)) {
                                changed = true;
                                continue;
                            }
                            // Drop the parts of the value nobody reads.
                            if mask != 0 && *size <= 8 {
                                let before = e.weight();
                                let v = std::mem::replace(e, Expr::zero());
                                *e = self.trim(v, mask & ones(*size));
                                changed |= e.weight() != before;
                            }
                        }
                    }
                    self.transfer(&s, &mut l);
                    out.push(s);
                }
                out.reverse();
                self.nodes[n].stmts = out;
            }
            if !changed {
                break;
            }
        }
    }

    /// Whether every bit of `mask` is known to be zero in `e`.
    fn zero(&self, e: &Expr, mask: u64) -> bool {
        mask == 0
            || match e {
                Expr::Const(c) => c & mask == 0,
                Expr::Cast(s, x) => self.zero(x, mask & ones(*s)),
                Expr::Load(_, s) => mask & ones(*s) == 0,
                Expr::Loc(Loc::Var(v)) => mask & ones(self.vars[*v as usize].size) == 0,
                Expr::Bin(op, a, b, s) => match (op, &**b) {
                    (Op::And, b) => self.zero(a, mask) || self.zero(b, mask),
                    (Op::Or | Op::Xor, b) => self.zero(a, mask) && self.zero(b, mask),
                    (Op::Shl, Expr::Const(c @ 0..=63)) => self.zero(a, (mask & ones(*s)) >> c),
                    (Op::Shr, Expr::Const(c @ 0..=63)) => self.zero(a, mask << c & ones(*s)),
                    _ if is_bool(e) => mask & 1 == 0,
                    _ => mask & ones(*s) == 0,
                },
                Expr::LNot(_) | Expr::Cond(..) => mask & 1 == 0,
                _ => false,
            }
    }

    /// A simpler expression that agrees with `e` on the bits of `mask`.
    fn trim(&self, e: Expr, mask: u64) -> Expr {
        match e {
            Expr::Bin(Op::Or, a, b, _) if self.zero(&a, mask) => self.trim(*b, mask),
            Expr::Bin(Op::Or, a, b, _) if self.zero(&b, mask) => self.trim(*a, mask),
            Expr::Bin(Op::And, a, b, _) if matches!(*b, Expr::Const(c) if c & mask == mask) => {
                self.trim(*a, mask)
            }
            Expr::Bin(Op::Shr, a, b, s) if matches!(*b, Expr::Const(0..=63)) => {
                let Expr::Const(c) = *b else {
                    unreachable!("matched")
                };
                let moved = mask << c & ones(s);
                match self.trim(*a, moved) {
                    // Extracting a byte that was just inserted.
                    Expr::Bin(Op::Shl, x, d, _) if *d == Expr::Const(c) && moved >> c == mask => {
                        self.trim(*x, mask)
                    }
                    a => Expr::bin(
                        Op::Shr,
                        if moved >> c == mask {
                            a
                        } else {
                            Expr::Cast(s, Box::new(a))
                        },
                        *b,
                        s,
                    ),
                }
            }
            Expr::Cast(s, x) if mask & ones(s) == mask => self.trim(*x, mask),
            e => e,
        }
    }

    /// Arguments read before being written.
    fn live_params(&self) -> usize {
        let live = &self.live_in()[0];
        if self.abi.stack {
            return live
                .keys()
                .filter_map(|l| match l {
                    Loc::Slot(o) if *o >= 4 && *o < 64 => Some(*o as usize / 4),
                    _ => None,
                })
                .max()
                .unwrap_or(0);
        }
        self.abi
            .args
            .iter()
            .rposition(|&r| live.contains_key(&Loc::Gpr(r)))
            .map_or(0, |i| i + 1)
    }

    /// Keep `return x` only if the function really produces a value: some
    /// return must see an explicit write of the result register, or a call
    /// whose result is what every path returns.
    fn decide_returns(&mut self) {
        const NOTHING: u8 = 1;
        const CALLED: u8 = 2;
        const WRITTEN: u8 = 4;
        let ret = self.lifter.ret();
        let last = |n: &Node| {
            n.stmts.iter().rev().find_map(|s| match &s.kind {
                Kind::Set(l, _, Expr::Call(..)) if *l == ret => Some(CALLED),
                Kind::Set(l, ..) if *l == ret => Some(WRITTEN),
                _ => None,
            })
        };
        let order = self.rpo();
        let mut seen = vec![0u8; self.nodes.len()];
        seen[0] = NOTHING;
        let mut changed = true;
        while std::mem::take(&mut changed) {
            for &n in &order {
                let out = last(&self.nodes[n]).unwrap_or(seen[n]);
                for &s in &self.nodes[n].succ {
                    changed |= seen[s] | out != seen[s];
                    seen[s] |= out;
                }
            }
        }
        let at_return: Vec<u8> = order
            .iter()
            .filter(|&&n| {
                self.nodes[n]
                    .stmts
                    .iter()
                    .any(|s| matches!(s.kind, Kind::Return(_)))
            })
            .map(|&n| last(&self.nodes[n]).unwrap_or(seen[n]))
            .collect();
        let produces = at_return.iter().any(|r| r & WRITTEN != 0)
            || (!at_return.is_empty() && at_return.iter().all(|&r| r == CALLED));
        if !produces {
            self.clear_returns();
        }
    }

    /// The function returns nothing.
    fn clear_returns(&mut self) {
        for s in self.nodes.iter_mut().flat_map(|n| &mut n.stmts) {
            if let Kind::Return(e) = &mut s.kind {
                *e = None;
            }
        }
    }

    /// Split each location into the independent variables that share it: two
    /// writes are one variable only if some read can see both.
    fn rename(&mut self) {
        let order = self.rpo();
        // Definition ids: one per location at entry, one per write, one per
        // clobber.
        let mut parent: Vec<usize> = Vec::new();
        let mut origin: Vec<(Loc, bool)> = Vec::new(); // (location, is entry value)
        fn find(p: &mut [usize], mut x: usize) -> usize {
            while p[x] != x {
                p[x] = p[p[x]];
                x = p[x];
            }
            x
        }
        let mut fresh = |l: Loc, entry: bool, origin: &mut Vec<(Loc, bool)>| {
            parent.push(parent.len());
            origin.push((l, entry));
            parent.len() - 1
        };
        let mut locs: BTreeSet<Loc> = BTreeSet::new();
        for n in &self.nodes {
            for s in &n.stmts {
                each_expr(&s.kind, &mut |e| {
                    e.walk(&mut |e| {
                        if let Expr::Loc(l) = e {
                            locs.insert(*l);
                        }
                    })
                });
                if let Kind::Set(l, ..) = &s.kind {
                    locs.insert(*l);
                }
            }
        }
        let entry_defs: BTreeMap<Loc, usize> = locs
            .iter()
            .map(|l| (*l, fresh(*l, true, &mut origin)))
            .collect();
        // Definitions the analyst split off: by the address that makes them.
        let split_at: BTreeSet<u64> = self
            .a
            .types
            .splits
            .get(&self.f.addr)
            .cloned()
            .unwrap_or_default();
        let mut def_of: HashMap<(usize, usize), usize> = HashMap::new();
        let mut clobber: HashMap<(usize, usize, Loc), usize> = HashMap::new();
        for &n in &order {
            for (k, s) in self.nodes[n].stmts.iter().enumerate() {
                if let Kind::Set(l, _, e) = &s.kind {
                    if matches!(e, Expr::Call(..)) {
                        for c in locs.iter().filter(|c| self.volatile(c) && *c != l) {
                            clobber.insert((n, k, *c), fresh(*c, false, &mut origin));
                        }
                    }
                    def_of.insert((n, k), fresh(*l, false, &mut origin));
                }
            }
        }
        type Reach = BTreeMap<Loc, BTreeSet<usize>>;
        let apply = |w: &Self, n: usize, k: usize, s: &Stmt, r: &mut Reach| {
            if let Kind::Set(l, _, e) = &s.kind {
                if matches!(e, Expr::Call(..)) {
                    for c in locs.iter().filter(|c| w.volatile(c) && *c != l) {
                        r.insert(*c, BTreeSet::from([clobber[&(n, k, *c)]]));
                    }
                }
                r.insert(*l, BTreeSet::from([def_of[&(n, k)]]));
            }
        };
        let mut reach: Vec<Reach> = vec![Reach::new(); self.nodes.len()];
        reach[0] = entry_defs
            .iter()
            .map(|(l, d)| (*l, BTreeSet::from([*d])))
            .collect();
        loop {
            let mut changed = false;
            for &n in &order {
                let mut r = reach[n].clone();
                for (k, s) in self.nodes[n].stmts.iter().enumerate() {
                    apply(self, n, k, s, &mut r);
                }
                for &t in &self.nodes[n].succ {
                    for (l, d) in &r {
                        let slot = reach[t].entry(*l).or_default();
                        let before = slot.len();
                        slot.extend(d);
                        changed |= slot.len() != before;
                    }
                }
            }
            if !changed {
                break;
            }
        }
        let split_defs: HashMap<usize, u64> = def_of
            .iter()
            .filter_map(|(&(n, k), &d)| {
                let a = self.nodes[n].stmts[k].addr;
                split_at.contains(&a).then_some((d, a))
            })
            .collect();
        for a in &split_at {
            if !split_defs.values().any(|x| x == a) {
                self.notes.push(format!(
                    "nothing is set at 0x{a:x}, so there is no value there to split off: can't split"
                ));
            }
        }
        let mut refused: BTreeSet<u64> = BTreeSet::new();
        // A read joins every definition that reaches it.
        for &n in &order {
            let mut r = reach[n].clone();
            for (k, s) in self.nodes[n].stmts.iter().enumerate() {
                each_expr(&s.kind, &mut |e| {
                    e.walk(&mut |e| {
                        if let Expr::Loc(l) = e {
                            if r[l].len() > 1 {
                                for d in &r[l] {
                                    if let Some(a) = split_defs.get(d) {
                                        refused.insert(*a);
                                    }
                                }
                            }
                            let mut ds = r[l].iter();
                            if let Some(&first) = ds.next() {
                                for &d in ds {
                                    let (a, b) = (find(&mut parent, first), find(&mut parent, d));
                                    parent[a.max(b)] = a.min(b);
                                }
                            }
                        }
                    })
                });
                apply(self, n, k, s, &mut r);
            }
        }
        // A slot whose address escapes is memory: every access is the same
        // variable. Others behave like registers.
        let mut first_slot: HashMap<i64, usize> = HashMap::new();
        for a in &refused {
            self.notes.push(format!(
                "the value set at 0x{a:x} can't be split off: a later read sees it and another value too"
            ));
        }
        let kept_apart: HashSet<usize> = split_defs
            .iter()
            .filter(|(_, a)| !refused.contains(a))
            .map(|(d, _)| *d)
            .collect();
        for (d, &(l, _)) in origin.iter().enumerate() {
            if let Loc::Slot(o) = l {
                // Split by hand: the analyst's word that it is apart.
                if !self.pinned(&l) || kept_apart.contains(&d) {
                    continue;
                }
                let a = *first_slot.entry(o).or_insert(d);
                let (a, b) = (find(&mut parent, a), find(&mut parent, d));
                parent[a.max(b)] = a.min(b);
            }
        }

        let clobbers: HashSet<usize> = clobber.values().map(|&d| find(&mut parent, d)).collect();
        let apart: HashSet<usize> = kept_apart.iter().map(|&d| find(&mut parent, d)).collect();
        let mut ids: HashMap<usize, u32> = HashMap::new();
        let mut names = 0;
        let mut used: HashSet<String> = HashSet::new();
        let mut vars: Vec<Var> = Vec::new();
        let word = self.lifter.word();
        let mut var = |w: &Self, root: usize, vars: &mut Vec<Var>| -> u32 {
            *ids.entry(root).or_insert_with(|| {
                let (l, entry) = origin[root];
                let param = match l {
                    Loc::Gpr(r) if entry => w.abi.args.iter().position(|&a| a == r),
                    Loc::Slot(o) if w.abi.stack && o >= 4 => Some(o as usize / 4 - 1),
                    _ => None,
                };
                let name = match (l, param) {
                    (_, Some(i)) => format!("a{}", i + 1),
                    (Loc::Slot(o), _)
                        if (w.pinned(&l) && !apart.contains(&root))
                            || !used.contains(&slot_name(o)) =>
                    {
                        used.insert(slot_name(o));
                        slot_name(o)
                    }
                    (Loc::Vec(n), _) if entry => format!("fa{}", n + 1),
                    (Loc::Gpr(r), _) if entry => format!(
                        "in_{}",
                        if w.lifter.arch == Arch::AArch64 {
                            format!("x{r}")
                        } else {
                            crate::disasm::Reg::new(
                                if word == 8 {
                                    crate::disasm::RegClass::Gp64
                                } else {
                                    crate::disasm::RegClass::Gp32
                                },
                                r,
                            )
                            .to_string()
                        }
                    ),
                    _ => {
                        names += 1;
                        format!("v{names}")
                    }
                };
                let size = match l {
                    Loc::Slot(o) => w.slot_size.get(&o).copied().unwrap_or(word),
                    _ => 0,
                };
                vars.push(Var {
                    name,
                    size,
                    defs: entry as u32,
                    uses: 0,
                    pointer: false,
                    pinned: w.pinned(&l),
                    flags: l == Loc::Flags,
                    float: matches!(l, Loc::Vec(_) | Loc::X87(_)),
                    input: entry,
                    undefined: clobbers.contains(&root) || (entry && l == w.lifter.ret()),
                    ty: None,
                    given: None,
                    key: String::new(),
                    container: None,
                    member: false,
                    shown: None,
                });
                vars.len() as u32 - 1
            })
        };
        for &n in &order {
            let mut r = reach[n].clone();
            let mut stmts = std::mem::take(&mut self.nodes[n].stmts);
            for (k, s) in stmts.iter_mut().enumerate() {
                let original = s.clone();
                map_kind(&mut s.kind, &mut |e| match e {
                    Expr::Loc(l) => {
                        let root = r[&l]
                            .iter()
                            .next()
                            .map(|&d| find(&mut parent, d))
                            .unwrap_or(0);
                        Expr::Loc(Loc::Var(var(self, root, &mut vars)))
                    }
                    e => e,
                });
                if let Kind::Set(l, size, _) = &mut s.kind {
                    let root = find(&mut parent, def_of[&(n, k)]);
                    let id = var(self, root, &mut vars);
                    vars[id as usize].defs += 1;
                    vars[id as usize].size = vars[id as usize].size.max(*size);
                    *l = Loc::Var(id);
                }
                apply(self, n, k, &original, &mut r);
            }
            self.nodes[n].stmts = stmts;
        }
        for v in &mut vars {
            if v.size == 0 {
                v.size = word;
            }
        }
        self.vars = vars;
        self.count_uses();
    }

    fn count_uses(&mut self) {
        for v in &mut self.vars {
            v.uses = 0;
        }
        let vars = &mut self.vars;
        for n in &self.nodes {
            for s in &n.stmts {
                each_expr(&s.kind, &mut |e| {
                    e.walk(&mut |e| {
                        if let Expr::Loc(Loc::Var(v)) = e {
                            vars[*v as usize].uses += 1;
                        }
                    })
                });
            }
        }
    }

    fn fold(&mut self) {
        for _ in 0..12 {
            let mut changed = self.propagate();
            for n in 0..self.nodes.len() {
                changed |= self.inline_block(n);
            }
            self.simplify_all();
            self.clean_returns();
            self.count_uses();
            changed |= self.drop_unused();
            if !changed {
                break;
            }
        }
        // Mark what is used as a pointer, for nicer declarations.
        let mut pointers: HashSet<u32> = HashSet::new();
        let mut note = |p: &Expr| match p {
            Expr::Loc(Loc::Var(v)) => {
                pointers.insert(*v);
            }
            Expr::Bin(Op::Add, a, b, _) => {
                if let (Expr::Loc(Loc::Var(v)), Expr::Const(_)) = (&**a, &**b) {
                    pointers.insert(*v);
                }
            }
            _ => {}
        };
        for n in &self.nodes {
            for s in &n.stmts {
                if let Kind::Store(a, ..) = &s.kind {
                    note(a);
                }
                each_expr(&s.kind, &mut |e| {
                    e.walk(&mut |e| {
                        if let Expr::Load(p, _) = e {
                            note(p);
                        }
                    })
                });
            }
        }
        for v in pointers {
            self.vars[v as usize].pointer = true;
        }
    }

    fn drop_unused(&mut self) -> bool {
        let vars = &self.vars;
        let mut changed = false;
        for n in &mut self.nodes {
            n.stmts.retain(|s| {
                let dead = matches!(&s.kind, Kind::Set(Loc::Var(v), _, e) if vars[*v as usize].uses == 0 && !vars[*v as usize].pinned && !matches!(e, Expr::Call(..)));
                changed |= dead;
                !dead
            });
        }
        changed
    }

    /// Constants and plain copies of values that never change can replace
    /// their variable everywhere.
    fn propagate(&mut self) -> bool {
        let mut known: HashMap<u32, Expr> = HashMap::new();
        for n in &self.nodes {
            for s in &n.stmts {
                if let Kind::Set(Loc::Var(v), size, e) = &s.kind {
                    let var = &self.vars[*v as usize];
                    let stable = match e {
                        Expr::Const(_) | Expr::SlotAddr(_) => true,
                        Expr::Loc(Loc::Var(w)) => {
                            let w = &self.vars[*w as usize];
                            w.defs == 1 && !w.pinned && w.size <= *size
                        }
                        _ => false,
                    };
                    if var.defs == 1 && !var.pinned && stable {
                        known.insert(*v, e.clone());
                    }
                }
            }
        }
        if known.is_empty() {
            return false;
        }
        // Follow chains (`b = a; c = b`) to the end before dropping any link.
        let chased: HashMap<u32, Expr> = known
            .keys()
            .map(|v| {
                let mut e = &known[v];
                for _ in 0..known.len() {
                    match e {
                        Expr::Loc(Loc::Var(w)) if known.contains_key(w) => e = &known[w],
                        _ => break,
                    }
                }
                (*v, e.clone())
            })
            .collect();
        let known = chased;
        for n in &mut self.nodes {
            n.stmts.retain(
                |s| !matches!(&s.kind, Kind::Set(Loc::Var(v), ..) if known.contains_key(v)),
            );
            for s in &mut n.stmts {
                map_kind(&mut s.kind, &mut |e| match e {
                    Expr::Loc(Loc::Var(v)) => {
                        known.get(&v).cloned().unwrap_or(Expr::Loc(Loc::Var(v)))
                    }
                    e => e,
                });
            }
        }
        true
    }

    /// Fold a value into its only use when nothing in between can change it.
    fn inline_block(&mut self, n: usize) -> bool {
        self.count_uses();
        let mut stmts = std::mem::take(&mut self.nodes[n].stmts);
        let mut changed = false;
        let mut i = 0;
        while i < stmts.len() {
            let Kind::Set(Loc::Var(v), size, e) = &stmts[i].kind else {
                i += 1;
                continue;
            };
            let (v, size) = (*v, *size);
            let var = &self.vars[v as usize];
            let flags = var.flags;
            if var.defs != 1
                || var.pinned
                || var.uses == 0
                || (var.uses > 1 && !flags)
                || e.weight() > MAX_WEIGHT
            {
                i += 1;
                continue;
            }
            let call = matches!(e, Expr::Call(..));
            let mut reads: HashSet<u32> = HashSet::new();
            e.walk(&mut |e| {
                if let Expr::Loc(Loc::Var(r)) = e {
                    reads.insert(*r);
                }
            });
            let touches_memory =
                e.has_load() || reads.iter().any(|r| self.vars[*r as usize].pinned);
            let mut sites = Vec::new();
            let mut found = 0;
            for (j, s) in stmts.iter().enumerate().skip(i + 1) {
                let mut here = 0;
                each_expr(&s.kind, &mut |e| {
                    e.walk(&mut |e| here += matches!(e, Expr::Loc(Loc::Var(r)) if *r == v) as u32)
                });
                if here > 0 {
                    // A call result only moves into the very next statement,
                    // and never into another call's arguments.
                    if call && !(j == i + 1 && matches!(s.kind, Kind::Return(_))) {
                        break;
                    }
                    sites.push(j);
                    found += here;
                    if found == var.uses {
                        break;
                    }
                }
                let effect = matches!(&s.kind, Kind::Store(..) | Kind::Set(_, _, Expr::Call(..)));
                let writes = match &s.kind {
                    Kind::Set(Loc::Var(w), ..) => {
                        reads.contains(w) || (touches_memory && self.vars[*w as usize].pinned)
                    }
                    _ => false,
                };
                if writes || (effect && touches_memory) || call {
                    break;
                }
            }
            if found != var.uses {
                i += 1;
                continue;
            }
            let value = match stmts.remove(i).kind {
                Kind::Set(_, _, e) => narrow(e, size, self),
                _ => unreachable!("checked above"),
            };
            for j in sites {
                map_kind(&mut stmts[j - 1].kind, &mut |e| match e {
                    Expr::Loc(Loc::Var(r)) if r == v => value.clone(),
                    e => e,
                });
            }
            changed = true;
            self.vars[v as usize].uses = 0;
            // The statement now at `i` is new; an earlier one may now fold.
            i = i.saturating_sub(1);
        }
        self.nodes[n].stmts = stmts;
        changed
    }

    /// A comparison whose operands change before it is tested is computed
    /// where it was made: `flags = a ? b` becomes `t = a < b`.
    fn name_conditions(&mut self) {
        let mut wanted: BTreeMap<u32, Vec<Cc>> = BTreeMap::new();
        for s in self.nodes.iter().flat_map(|n| &n.stmts) {
            each_expr(&s.kind, &mut |e| {
                e.walk(&mut |e| {
                    if let Expr::Cond(cc, f) = e {
                        if let Expr::Loc(Loc::Var(v)) = **f {
                            let l = wanted.entry(v).or_default();
                            if !l.contains(cc) {
                                l.push(*cc);
                            }
                        }
                    }
                })
            });
        }
        let mut names: HashMap<(u32, u8), u32> = HashMap::new();
        for (v, ccs) in wanted {
            for cc in ccs {
                let name = format!("c{}", names.len() + 1);
                let base = self.vars[v as usize].clone();
                self.vars.push(Var {
                    name,
                    size: 1,
                    flags: false,
                    ..base
                });
                names.insert((v, cc as u8), self.vars.len() as u32 - 1);
            }
        }
        if names.is_empty() {
            return;
        }
        for n in &mut self.nodes {
            let stmts = std::mem::take(&mut n.stmts);
            for mut s in stmts {
                map_kind(&mut s.kind, &mut |e| match e {
                    Expr::Cond(cc, f) => match *f {
                        Expr::Loc(Loc::Var(v)) => Expr::Loc(Loc::Var(names[&(v, cc as u8)])),
                        f => Expr::Cond(cc, Box::new(f)),
                    },
                    e => e,
                });
                if let Kind::Set(Loc::Var(v), _, e) = &s.kind {
                    for (&(_, cc), &id) in names.iter().filter(|(k, _)| k.0 == *v) {
                        let cc = ALL_CC[cc as usize];
                        let c = match e {
                            Expr::Flags(..) | Expr::CondFlags(..) => condition(cc, e),
                            e => Expr::Cond(cc, Box::new(e.clone())),
                        };
                        n.stmts.push(Stmt {
                            addr: s.addr,
                            kind: Kind::Set(Loc::Var(id), 1, c),
                        });
                    }
                }
                n.stmts.push(s);
            }
        }
    }

    /// An input only ever read as 32 bits is a 32-bit parameter.
    fn shrink_inputs(&mut self) {
        let word = self.lifter.word();
        let mut need: HashMap<u32, u8> = HashMap::new();
        for s in self.nodes.iter().flat_map(|n| &n.stmts) {
            match &s.kind {
                Kind::Set(_, size, e) => self.demand(e, *size, &mut need),
                Kind::Store(a, size, v) => {
                    self.demand(a, word, &mut need);
                    self.demand(v, *size, &mut need);
                }
                k => each_expr(k, &mut |e| self.demand(e, word, &mut need)),
            }
        }
        for (v, size) in need {
            let var = &mut self.vars[v as usize];
            if var.input && var.defs == 1 && !var.float && size < var.size {
                var.size = size.max(4);
            }
        }
        self.simplify_all();
        let mut size = 4;
        for s in self.nodes.iter().flat_map(|n| &n.stmts) {
            if let Kind::Return(Some(e)) = &s.kind {
                size = size.max(match e {
                    Expr::Const(c) if *c > 0xffff_ffff => word,
                    e => self.size_of(e),
                });
            }
        }
        self.ret_size = size.min(word);
    }

    fn demand(&self, e: &Expr, need: u8, out: &mut HashMap<u32, u8>) {
        match e {
            Expr::Loc(Loc::Var(v)) => {
                let n = out.entry(*v).or_insert(0);
                *n = (*n).max(need);
            }
            Expr::Cast(s, x) => self.demand(x, need.min(*s), out),
            Expr::Sext(f, _, x) => self.demand(x, *f, out),
            Expr::Bin(op, a, b, s) => {
                let n = if matches!(op, Op::Add | Op::Sub | Op::Mul | Op::And | Op::Or | Op::Xor) {
                    need.min(*s)
                } else {
                    *s
                };
                self.demand(a, n, out);
                self.demand(b, n, out);
            }
            Expr::Select(c, a, b) => {
                self.demand(c, 8, out);
                self.demand(a, need, out);
                self.demand(b, need, out);
            }
            Expr::Neg(a) | Expr::Not(a) => self.demand(a, need, out),
            Expr::Flags(_, a, b, s) => {
                self.demand(a, *s, out);
                self.demand(b, *s, out);
            }
            Expr::Load(a, _) | Expr::LNot(a) | Expr::Cond(_, a) => self.demand(a, 8, out),
            Expr::CondFlags(a, b, _) => {
                self.demand(a, 8, out);
                self.demand(b, 8, out);
            }
            Expr::Opaque(_, v) => v.iter().for_each(|x| self.demand(x, 8, out)),
            Expr::Call(t, v) => {
                if let Target::Expr(x) = &**t {
                    self.demand(x, 8, out);
                }
                v.iter().for_each(|x| self.demand(x, 8, out));
            }
            _ => {}
        }
    }

    /// `al = x; ret` leaves old bits above the result. They mean nothing.
    fn clean_returns(&mut self) {
        let vars = &self.vars;
        let stale = |e: &Expr| matches!(e, Expr::Bin(Op::And, v, m, _) if matches!(**m, Expr::Const(_)) && matches!(**v, Expr::Loc(Loc::Var(v)) if vars[v as usize].undefined));
        for s in self.nodes.iter_mut().flat_map(|n| &mut n.stmts) {
            if let Kind::Return(Some(e)) = &mut s.kind {
                *e = match std::mem::replace(e, Expr::zero()) {
                    Expr::Bin(Op::Or, a, b, _) if stale(&a) => *b,
                    Expr::Bin(Op::Or, a, b, _) if stale(&b) => *a,
                    x => x,
                };
            }
        }
    }

    /// Arguments nobody set are guesses about the callee, not values passed.
    fn drop_unset_arguments(&mut self) {
        let vars = &self.vars;
        let unset = |e: &Expr| matches!(strip(e), Loc::Var(v) if vars[*v as usize].undefined && !vars[*v as usize].input);
        for s in self.nodes.iter_mut().flat_map(|n| &mut n.stmts) {
            map_kind(&mut s.kind, &mut |e| match e {
                Expr::Call(t, mut args) => {
                    while args.last().is_some_and(unset) {
                        args.pop();
                    }
                    Expr::Call(t, args)
                }
                e => e,
            });
        }
    }

    fn simplify_all(&mut self) {
        let mut nodes = std::mem::take(&mut self.nodes);
        for n in &mut nodes {
            for s in &mut n.stmts {
                map_kind(&mut s.kind, &mut |e| self.simplify(e));
            }
        }
        self.nodes = nodes;
    }

    /// Bytes an expression can occupy; 0 for constants, which fit anywhere.
    fn size_of(&self, e: &Expr) -> u8 {
        match e {
            Expr::Const(_) => 0,
            Expr::Loc(Loc::Var(v)) => self.vars[*v as usize].size,
            Expr::Load(_, s) => *s,
            Expr::Bin(op, _, _, _) if op.is_compare() || matches!(op, Op::LAnd | Op::LOr) => 1,
            Expr::Bin(Op::And, a, b, s) => match (&**a, &**b) {
                (_, Expr::Const(c)) if *c <= 0xff => 1,
                (_, Expr::Const(c)) if *c <= 0xffff => 2,
                _ => *s,
            },
            Expr::Bin(_, _, _, s) | Expr::Cast(s, _) | Expr::Sext(_, s, _) => *s,
            Expr::LNot(_) | Expr::Cond(..) => 1,
            Expr::Neg(a) | Expr::Not(a) => self.size_of(a).max(4),
            Expr::Select(_, a, b) => self.size_of(a).max(self.size_of(b)),
            _ => self.lifter.word(),
        }
    }

    fn simplify(&self, e: Expr) -> Expr {
        let trunc = |v: u64, s: u8| {
            if s < 8 {
                v & ((1 << (s as u32 * 8)) - 1)
            } else {
                v
            }
        };
        match e {
            Expr::Cond(cc, f) if matches!(*f, Expr::Flags(..) | Expr::CondFlags(..)) => {
                let c = condition(cc, &f);
                if matches!(c, Expr::Cond(..)) {
                    c
                } else {
                    c.map(&mut |e| self.simplify(e))
                }
            }
            Expr::Cast(s, x) => match self.trim(*x, ones(s)) {
                Expr::Const(v) => Expr::Const(trunc(v, s)),
                // Truncating an extension gives back the original bits, if
                // the extended ones aren't part of what is kept.
                Expr::Sext(f, _, y) if f >= s => self.simplify(Expr::Cast(s, y)),
                x if self.size_of(&x) <= s => x,
                x => Expr::Cast(s, Box::new(x)),
            },
            Expr::Sext(f, t, x) => match self.trim(*x, ones(f)) {
                Expr::Const(v) => Expr::Const(sext(v, f, t)),
                Expr::Sext(g, _, y) if g <= f => Expr::Sext(g, t, y),
                x if f >= t => self.simplify(Expr::Cast(t, Box::new(x))),
                x => Expr::Sext(f, t, Box::new(x)),
            },
            Expr::Bin(op, a, b, s) => match (op, *a, *b) {
                (_, Expr::Const(x), Expr::Const(y)) if !op.is_compare() => {
                    let v = match op {
                        Op::Add => x.wrapping_add(y),
                        Op::Sub => x.wrapping_sub(y),
                        Op::Mul => x.wrapping_mul(y),
                        Op::And => x & y,
                        Op::Or => x | y,
                        Op::Xor => x ^ y,
                        Op::Shl if y < 64 => x << y,
                        Op::Shr if y < 64 => x >> y,
                        _ => return Expr::bin(op, Expr::Const(x), Expr::Const(y), s),
                    };
                    Expr::Const(trunc(v, s))
                }
                // Constants go on the right.
                (
                    Op::Add | Op::Mul | Op::And | Op::Or | Op::Xor | Op::Eq | Op::Ne,
                    a @ Expr::Const(_),
                    b,
                ) if !matches!(b, Expr::Const(_)) => self.simplify(Expr::bin(op, b, a, s)),
                (
                    Op::Add | Op::Sub | Op::Or | Op::Xor | Op::Shl | Op::Shr | Op::Sar,
                    a,
                    Expr::Const(0),
                ) => a,
                (Op::Mul | Op::SDiv | Op::UDiv, a, Expr::Const(1)) => a,
                (Op::And, _, Expr::Const(0)) => Expr::zero(),
                (Op::And, a, Expr::Const(m)) if m == trunc(u64::MAX, self.size_of(&a).max(1)) => a,
                (Op::Add, Expr::Bin(Op::Add, x, y, _), Expr::Const(c))
                    if matches!(*y, Expr::Const(_)) =>
                {
                    let Expr::Const(d) = *y else {
                        unreachable!("matched")
                    };
                    self.simplify(Expr::bin(
                        Op::Add,
                        *x,
                        Expr::Const(trunc(c.wrapping_add(d), s)),
                        s,
                    ))
                }
                (Op::Add, a, Expr::Bin(Op::Shl, x, n, t)) if matches!(*n, Expr::Const(1..=6)) => {
                    // Array indexing reads better as a multiply.
                    let Expr::Const(k) = *n else {
                        unreachable!("matched")
                    };
                    Expr::bin(
                        Op::Add,
                        a,
                        Expr::bin(Op::Mul, *x, Expr::Const(1 << k), t),
                        s,
                    )
                }
                // (c ? 1 : 0) != 0, and comparisons of comparisons.
                (Op::Ne, a, Expr::Const(0)) if is_bool(&a) => a,
                (Op::Eq, a, Expr::Const(0)) if is_bool(&a) => a.negate(),
                (Op::Eq | Op::Ne, Expr::Bin(Op::Sub, x, y, t), Expr::Const(0)) => {
                    Expr::Bin(op, x, y, t)
                }
                // A sign-bit test is a comparison with zero.
                (Op::Eq | Op::Ne, Expr::Bin(Op::And, x, m, t), Expr::Const(0)) if matches!(*m, Expr::Const(m) if t <= 8 && m == 1 << (t as u32 * 8 - 1)) => {
                    Expr::bin(
                        if op == Op::Eq { Op::SGe } else { Op::SLt },
                        *x,
                        Expr::zero(),
                        t,
                    )
                }
                (op, a, b) => Expr::bin(op, a, b, s),
            },
            Expr::LNot(a) if is_bool(&a) && !matches!(*a, Expr::Cond(..) | Expr::Opaque(..)) => {
                a.negate()
            }
            Expr::Not(a) => match *a {
                Expr::Not(b) => *b,
                a => Expr::Not(Box::new(a)),
            },
            Expr::Select(c, a, b) => match (&*a, &*b) {
                (Expr::Const(1), Expr::Const(0)) => *c,
                (Expr::Const(0), Expr::Const(1)) => c.negate(),
                _ if a == b => *a,
                _ => Expr::Select(c, a, b),
            },
            e => e,
        }
    }

    /// `if (a) if (b)` to the same place is `if (a && b)`.
    fn short_circuit(&mut self) {
        loop {
            let preds = self.preds();
            let mut changed = false;
            for a in 0..self.nodes.len() {
                let Some((c1, [t1, f1])) = self.cond(a) else {
                    continue;
                };
                for (b, via_true) in [(f1, false), (t1, true)] {
                    if b == a
                        || b == 0
                        || preds[b].len() != 1
                        || self.nodes[b].stmts.len() != 1
                        || t1 == f1
                    {
                        continue;
                    }
                    let Some((c2, [t2, f2])) = self.cond(b) else {
                        continue;
                    };
                    if t2 == b || f2 == b || c1.weight() + c2.weight() > MAX_WEIGHT {
                        continue;
                    }
                    let (cond, t, f) = if !via_true && t2 == t1 {
                        (Expr::bin(Op::LOr, c1.clone(), c2, 1), t1, f2)
                    } else if !via_true && f2 == t1 {
                        (Expr::bin(Op::LOr, c1.clone(), c2.negate(), 1), t1, t2)
                    } else if via_true && f2 == f1 {
                        (Expr::bin(Op::LAnd, c1.clone(), c2, 1), t2, f1)
                    } else if via_true && t2 == f1 {
                        (Expr::bin(Op::LAnd, c1.clone(), c2.negate(), 1), f2, f1)
                    } else {
                        continue;
                    };
                    let n = &mut self.nodes[a];
                    n.succ = vec![t, f];
                    if let Some(s) = n.stmts.last_mut() {
                        s.kind = Kind::Branch(cond);
                    }
                    self.nodes[b] = Node::default();
                    changed = true;
                    break;
                }
            }
            if !changed {
                break;
            }
        }
    }

    fn cond(&self, n: usize) -> Option<(Expr, [usize; 2])> {
        let node = &self.nodes[n];
        match (node.stmts.last().map(|s| &s.kind), node.succ[..].try_into()) {
            (Some(Kind::Branch(c)), Ok(s)) => Some((c.clone(), s)),
            _ => None,
        }
    }

    // ---- 4. structure and text ----

    fn print(&mut self) -> Printed {
        let tree = Structure::new(self).build();
        let mut gotos = BTreeSet::new();
        let tree = settle(tree, &[], None, None, &mut gotos);
        let tree = tidy(tree, &gotos);
        // Parameters, by their names before any renaming.
        let sig = self.sig.clone();
        let keys: Vec<Option<String>> = match &sig {
            Some(p) => self.param_names(p),
            None => (1..=self.params).map(|i| Some(format!("a{i}"))).collect(),
        };
        for v in &mut self.vars {
            v.key = v.name.clone();
        }
        if self.typed {
            self.apply_types();
        }
        let param_vars: Vec<Option<usize>> = keys
            .iter()
            .map(|k| {
                k.as_ref()
                    .and_then(|k| self.vars.iter().position(|v| &v.key == k))
            })
            .collect();
        let mut p = Printer {
            w: self,
            out: Vec::new(),
            labels: gotos,
            used: Default::default(),
            fields: Vec::new(),
        };
        let header = match &sig {
            Some(s) => {
                let mut s = s.clone();
                for (i, prm) in s.params.iter_mut().enumerate() {
                    let shown = param_vars[i].map(|v| self.vars[v].name.clone());
                    prm.name = Some(
                        shown
                            .or_else(|| prm.name.clone())
                            .unwrap_or_else(|| format!("p{}", i + 1)),
                    );
                }
                let d = self
                    .lib()
                    .declarator(&Type::Func(Box::new(s)), &self.f.name);
                if self.f.noreturn {
                    format!("noreturn {d}")
                } else {
                    d
                }
            }
            None => {
                let returns = self
                    .nodes
                    .iter()
                    .flat_map(|n| &n.stmts)
                    .any(|s| matches!(s.kind, Kind::Return(Some(_))));
                let params: Vec<String> = param_vars
                    .iter()
                    .enumerate()
                    .map(|(i, v)| {
                        let v = v.map(|v| &self.vars[v]);
                        let name = v.map_or_else(|| format!("a{}", i + 1), |v| v.name.clone());
                        match v {
                            Some(Var { ty: Some(t), .. }) => self.lib().declarator(t, &name),
                            Some(v) if v.pointer => format!("char *{name}"),
                            v => format!(
                                "{} {name}",
                                int_type(v.map_or(self.lifter.word(), |v| v.size), true)
                            ),
                        }
                    })
                    .collect();
                let params = if params.is_empty() {
                    "void".into()
                } else {
                    params.join(", ")
                };
                let ty = if returns {
                    int_type(self.ret_size, true)
                } else if self.f.noreturn {
                    "noreturn void"
                } else {
                    "void"
                };
                format!("{ty} {}({params})", self.f.name)
            }
        };
        p.line(Some(self.f.addr), 0, header);
        p.line(None, 0, "{".into());
        let mut shown: BTreeSet<u32> = BTreeSet::new();
        for s in self.nodes.iter().flat_map(|n| &n.stmts) {
            if let Kind::Set(Loc::Var(v), ..) = &s.kind {
                shown.insert(*v);
            }
            each_expr(&s.kind, &mut |e| {
                e.walk(&mut |e| {
                    if let Expr::Loc(Loc::Var(v)) = e {
                        shown.insert(*v);
                    }
                })
            });
        }
        let mut locals: Vec<(String, String)> = Vec::new();
        let mut typed: Vec<String> = Vec::new();
        let mut typed_names: HashSet<String> = HashSet::new();
        let mut vars: Vec<VarInfo> = Vec::new();
        for &i in param_vars.iter().flatten() {
            let v = &self.vars[i];
            vars.push(VarInfo {
                key: v.key.clone(),
                name: v.name.clone(),
                ty: self.declared(v),
                param: true,
            });
        }
        for (i, v) in shown.iter().map(|&i| (i as usize, &self.vars[i as usize])) {
            // A parameter may be several variables, one per value it holds.
            let param = param_vars.contains(&Some(i)) || keys.iter().flatten().any(|k| *k == v.key);
            if param || v.member || v.uses == 0 && !v.pinned || locals.iter().any(|l| l.1 == v.name)
            {
                continue;
            }
            locals.push((self.declared(v), v.name.clone()));
            if let Some(t) = &v.ty {
                typed.push(self.lib().declarator(t, &v.name));
                typed_names.insert(v.name.clone());
            }
            vars.push(VarInfo {
                key: v.key.clone(),
                name: v.name.clone(),
                ty: self.declared(v),
                param: false,
            });
        }
        // Slots known only by address.
        for o in &self.escaped {
            let name = self.slot(*o);
            if !locals.iter().any(|l| l.1 == name) {
                let ty = self
                    .vars
                    .iter()
                    .find(|v| v.name == name)
                    .and_then(|v| v.ty.clone());
                match ty {
                    Some(t) => {
                        locals.push((self.lib().name(&t), name.clone()));
                        typed.push(self.lib().declarator(&t, &name));
                        typed_names.insert(name.clone());
                    }
                    None => locals.push(("u8".into(), name.clone())),
                }
            }
        }
        let mut by_type: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for (t, n) in &locals {
            if typed_names.contains(n) {
                continue;
            }
            let (t, star) = t.strip_suffix(" *").map_or((t.as_str(), ""), |t| (t, "*"));
            by_type.entry(t).or_default().push(format!("{star}{n}"));
        }
        if locals.len() > MAX_DECLARED {
            p.line(None, 1, format!("// {} local variables", locals.len()));
            by_type.clear();
            typed.clear();
        }
        for d in &typed {
            p.line(None, 1, format!("{d};"));
        }
        for (t, names) in &by_type {
            for chunk in names.chunks(12) {
                p.line(None, 1, format!("{t} {};", chunk.join(", ")));
            }
        }
        p.block(&tree, 1);
        // A trailing bare `return;` says nothing.
        if p.out
            .last()
            .is_some_and(|l| l.indent == 1 && l.text == "return;")
        {
            p.out.pop();
        }
        p.line(None, 0, "}".into());
        (p.out, locals, vars, p.fields)
    }

    fn declared(&self, v: &Var) -> String {
        match (v.float, v.size) {
            _ if v.ty.is_some() => {
                v.ty.as_ref()
                    .map_or_else(String::new, |t| self.lib().name(t))
            }
            _ if v.pointer => "char *".into(),
            (true, 4) => "f32".into(),
            (true, 8) => "f64".into(),
            (_, s) => int_type(s, true).into(),
        }
    }
}

// ---- types ----

/// Where a typed memory access starts.
#[derive(Clone, Copy)]
enum Root<'e> {
    Ptr(&'e Expr),
    Global(u64),
}

/// One step into it.
enum Path<'e> {
    Field(String),
    Index(u64),
    /// `[index + n]`
    At(&'e Expr, i64),
}

/// Pointer arithmetic as C writes it.
struct Arith<'e> {
    ptr: &'e Expr,
    other: &'e Expr,
    /// The offset in elements, when it is a whole number of them.
    count: Option<Count<'e>>,
    /// The result's type.
    ty: Type,
    /// The distance between two pointers.
    distance: bool,
}

enum Count<'e> {
    Const(i64),
    /// `x * n` elements.
    Scaled(&'e Expr, u64),
}

/// `e` as a multiple of something: `(i + i * 4) * 8` is `i` times 40.
fn factor(e: &Expr) -> (&Expr, u64) {
    let bare = |e: &Expr| -> Expr {
        let mut e = e;
        while let Expr::Cast(_, x) | Expr::Sext(_, _, x) = e {
            e = x;
        }
        e.clone()
    };
    match e {
        Expr::Bin(Op::Mul, x, k, _) => match **k {
            Expr::Const(k) if k > 0 && k < 1 << 32 => {
                let (b, f) = factor(x);
                (b, f.saturating_mul(k))
            }
            _ => (e, 1),
        },
        Expr::Bin(Op::Shl, x, k, _) => match **k {
            Expr::Const(k @ 1..=16) => {
                let (b, f) = factor(x);
                (b, f << k)
            }
            _ => (e, 1),
        },
        Expr::Bin(Op::Add, x, y, _) => {
            let ((bx, fx), (by, fy)) = (factor(x), factor(y));
            if bare(bx) == bare(by) {
                (bx, fx + fy)
            } else {
                (e, 1)
            }
        }
        _ => (e, 1),
    }
}

/// A memory access read through types: `p->items[i].len`.
struct Access<'e> {
    root: Root<'e>,
    /// `[index + n]` on the root pointer itself.
    element: Option<(Option<&'e Expr>, i64)>,
    steps: Vec<Path<'e>>,
    /// The member's type; `None` when only part of the member is read.
    ty: Option<Type>,
    size: u8,
    /// For an address: the array element it lies in.
    container: Option<Type>,
    /// The type the first step is taken in.
    base: Option<Type>,
}

impl<'a> Work<'a> {
    fn lib(&self) -> &'a Types {
        &self.a.types.lib
    }

    /// The prototype of what a call reaches: a signature, or one declared
    /// under its name.
    fn proto(&self, t: &Target) -> Option<&'a Proto> {
        let Target::Addr(addr) = t else { return None };
        let types = &self.a.types;
        if let Some(p) = types.signatures.get(addr) {
            return Some(p);
        }
        if types.lib.is_empty() {
            return None;
        }
        let f = self.a.functions.get(addr);
        let name = f
            .and_then(|f| f.thunk.as_deref())
            .or_else(|| self.a.image.imports.get(addr).map(String::as_str))
            .or_else(|| f.map(|f| f.name.as_str()))?;
        let name = name.split('@').next().unwrap_or(name);
        types.lib.function(name)
    }

    /// Where a prototype's floating-point result comes back, and its size.
    fn float_ret(&self, p: &Proto) -> Option<(Loc, u8)> {
        let lib = self.lib();
        if !lib.is_float(&p.ret) {
            return None;
        }
        let size = lib.size_of(&p.ret).unwrap_or(8).min(16) as u8;
        Some(if self.lifter.arch == Arch::X86 {
            (Loc::X87(0), size)
        } else {
            (Loc::Vec(0), size)
        })
    }

    /// Each parameter travels in one register.
    fn in_registers(&self, p: &Proto) -> bool {
        let lib = self.lib();
        !self.abi.stack
            && p.params.iter().all(|a| match lib.resolve(&a.ty) {
                Type::Ptr(_) | Type::Enum(_) => true,
                Type::Prim(x) => !matches!(
                    x,
                    Prim::Void | Prim::Int128 | Prim::UInt128 | Prim::LongDouble
                ),
                _ => false,
            })
    }

    /// A pointer to characters: a format string, when it ends a variadic
    /// prototype.
    fn is_text(&self, t: &Type) -> bool {
        let lib = self.lib();
        lib.pointee(t).is_some_and(|t| {
            matches!(
                lib.resolve(&t),
                Type::Prim(Prim::Char | Prim::SChar | Prim::UChar)
            )
        })
    }

    /// Argument count in the convention of [`arity`]: stack slots where
    /// arguments are pushed.
    fn proto_arity(&self, p: &Proto) -> i32 {
        let lib = self.lib();
        let n: usize = if self.abi.stack {
            p.params
                .iter()
                .map(|a| lib.size_of(&a.ty).unwrap_or(4).div_ceil(4).max(1) as usize)
                .sum()
        } else {
            p.params.len()
        };
        if p.variadic && p.params.last().is_some_and(|a| self.is_text(&a.ty)) {
            -(n as i32)
        } else {
            n as i32
        }
    }

    /// Where each parameter of `p` arrives, as the decompiler names it, as
    /// far as that can be known.
    fn param_names(&self, p: &Proto) -> Vec<Option<String>> {
        let lib = self.lib();
        let win = self.abi.args.len() == 4;
        let (mut gi, mut fi, mut slot) = (0usize, 0usize, 4u64);
        let mut out = Vec::new();
        for (i, a) in p.params.iter().enumerate() {
            let simple = match lib.resolve(&a.ty) {
                Type::Ptr(_) | Type::Enum(_) => true,
                Type::Prim(x) => !matches!(
                    x,
                    Prim::Void | Prim::Int128 | Prim::UInt128 | Prim::LongDouble
                ),
                _ => false,
            };
            if !simple {
                // Structures by value: where the rest arrive isn't modelled.
                out.resize(p.params.len(), None);
                break;
            }
            if self.abi.stack {
                out.push(Some(format!("a{}", slot / 4)));
                slot += lib.size_of(&a.ty).unwrap_or(4).div_ceil(4).max(1) * 4;
            } else if lib.is_float(&a.ty) {
                let n = if win { i } else { fi };
                fi += 1;
                out.push((n < 8).then(|| format!("fa{}", n + 1)));
            } else {
                let n = if win { i } else { gi };
                gi += 1;
                out.push((n < self.abi.args.len()).then(|| format!("a{}", n + 1)));
            }
        }
        out
    }

    /// The name shown for a stack slot.
    fn slot(&self, o: i64) -> String {
        let key = slot_name(o);
        self.vars
            .iter()
            .find(|v| v.key == key)
            .map_or(key, |v| v.name.clone())
    }

    /// Types from the signature, the analyst and what flows between
    /// variables; then the names given.
    fn apply_types(&mut self) {
        if let Some(p) = self.sig.clone() {
            for (key, prm) in self.param_names(&p).iter().zip(&p.params) {
                let Some(key) = key else { continue };
                for v in self.vars.iter_mut().filter(|v| &v.key == key) {
                    v.ty = Some(prm.ty.clone());
                    v.given = prm.name.clone();
                }
            }
        }
        if let Some(m) = self.a.types.locals.get(&self.f.addr) {
            for v in &mut self.vars {
                if let Some(l) = m.get(&v.key) {
                    if l.ty.is_some() {
                        v.ty = l.ty.clone();
                    }
                    if l.name.is_some() {
                        v.given = l.name.clone();
                    }
                }
            }
        }
        self.infer_types();
        // A pointer set once to a member inside an array of structures.
        let mut containers: HashMap<u32, Option<Type>> = HashMap::new();
        for s in self.nodes.iter().flat_map(|n| &n.stmts) {
            if let Kind::Set(Loc::Var(v), _, e) = &s.kind {
                if matches!(e, Expr::Bin(Op::Add | Op::Sub, x, _, _) if **x == Expr::Loc(Loc::Var(*v)))
                {
                    continue;
                }
                let c = self.address_of(e).and_then(|a| a.container);
                let slot = containers.entry(*v).or_insert_with(|| c.clone());
                if *slot != c {
                    *slot = None;
                }
            }
        }
        for (v, c) in containers {
            self.vars[v as usize].container = c;
        }
        let lib = self.lib();
        for v in &mut self.vars {
            if v.ty.as_ref().is_some_and(|t| lib.is_pointer(t)) {
                v.pointer = true;
            }
        }
        let mut taken: HashSet<String> = self
            .vars
            .iter()
            .filter(|v| v.given.is_none())
            .map(|v| v.name.clone())
            .collect();
        // Variables that share a name (values of one parameter) share the
        // new one too.
        let mut chosen: HashMap<String, String> = HashMap::new();
        for v in &mut self.vars {
            let Some(g) = v.given.clone() else { continue };
            if let Some(n) = chosen.get(&v.key) {
                v.name = n.clone();
                continue;
            }
            let mut n = g.clone();
            let mut k = 2;
            while taken.contains(&n) {
                n = format!("{g}_{k}");
                k += 1;
            }
            taken.insert(n.clone());
            chosen.insert(v.key.clone(), n.clone());
            v.name = n;
        }
        self.map_variables();
        self.stack_members();
    }

    /// Variables the analyst says are one with another: shown by its name
    /// and type, and declared once.
    fn map_variables(&mut self) {
        let Some(m) = self.a.types.locals.get(&self.f.addr) else {
            return;
        };
        let pairs: Vec<(String, String)> = m
            .iter()
            .filter_map(|(k, l)| Some((k.clone(), l.map.clone()?)))
            .collect();
        for (from, to) in pairs {
            let Some(target) = self.vars.iter().find(|v| v.key == to) else {
                self.notes.push(format!(
                    "{from} is mapped to {to}, which isn't here any more"
                ));
                continue;
            };
            let (name, ty, pointer) = (target.name.clone(), target.ty.clone(), target.pointer);
            for v in self.vars.iter_mut().filter(|v| v.key == from) {
                v.name = name.clone();
                if ty.is_some() {
                    v.ty = ty.clone();
                }
                v.pointer |= pointer;
            }
        }
    }

    /// A structure or array the analyst put on the stack, by typing the
    /// slot it starts at: the slots inside it are its members.
    fn stack_members(&mut self) {
        let lib = self.lib();
        let wide: Vec<(i64, u64, Type, String)> = self
            .vars
            .iter()
            .filter_map(|v| {
                let o = slot_of(&v.key)?;
                let t = v.ty.clone()?;
                if !matches!(lib.resolve(&t), Type::Record(_) | Type::Array(..)) {
                    return None;
                }
                let size = lib.size_of(&t)?;
                (size > u64::from(v.size)).then(|| (o, size, t, v.name.clone()))
            })
            .collect();
        for (base, size, t, name) in wide {
            if let Some(v) = self
                .vars
                .iter_mut()
                .find(|v| v.name == name && slot_of(&v.key) == Some(base))
            {
                let ms = lib.members_at(&t, 0, u64::from(v.size.max(1)));
                if let Some(m) = ms
                    .iter()
                    .rev()
                    .find(|m| m.offset == 0 && lib.size_of(&m.ty) == Some(u64::from(v.size)))
                {
                    let mut path = name.clone();
                    for st in &m.path {
                        match st {
                            Step::Field(f) => path.push_str(&format!(".{f}")),
                            Step::Index(i) => path.push_str(&format!("[{i}]")),
                        }
                    }
                    v.shown = Some(path);
                }
            }
            for v in &mut self.vars {
                let Some(o) = slot_of(&v.key) else { continue };
                if o <= base || o >= base + size as i64 {
                    continue;
                }
                let off = (o - base) as u64;
                let ms = lib.members_at(&t, off, u64::from(v.size.max(1)));
                let Some(m) = ms
                    .iter()
                    .rev()
                    .find(|m| m.offset == off)
                    .or_else(|| ms.last())
                else {
                    continue;
                };
                let mut path = name.clone();
                for st in &m.path {
                    match st {
                        Step::Field(f) => path.push_str(&format!(".{f}")),
                        Step::Index(i) => path.push_str(&format!("[{i}]")),
                    }
                }
                if m.offset < off {
                    path = format!("*(u8 *)((char *)&{path} + {})", off - m.offset);
                }
                v.name = path;
                v.ty = Some(m.ty.clone());
                v.member = true;
            }
        }
    }

    /// Give a variable the pointer or enum type of what is assigned to it,
    /// or of the parameter it is passed as. Assignments whose type isn't
    /// known yet don't count against it, so a type can flow around a loop
    /// (`p = p->next`); a variable given two different types gets none.
    fn infer_types(&mut self) {
        let lib = self.lib();
        let worth = |t: &Type| match lib.resolve(t) {
            Type::Enum(_) => true,
            Type::Ptr(p) => !matches!(lib.resolve(p), Type::Prim(Prim::Void | Prim::Char)),
            _ => false,
        };
        let fixed: HashSet<u32> = (0..self.vars.len() as u32)
            .filter(|&v| self.vars[v as usize].ty.is_some())
            .collect();
        let mut refused: HashSet<u32> = HashSet::new();
        for _ in 0..6 {
            // A variable's candidate type, or None when two disagree.
            let mut found: HashMap<u32, Option<Type>> = HashMap::new();
            let offer = |v: u32, t: Type, found: &mut HashMap<u32, Option<Type>>| {
                let slot = found.entry(v).or_insert_with(|| Some(t.clone()));
                if slot.as_ref().is_some_and(|s| *s != t) {
                    *slot = None;
                }
            };
            for s in self.nodes.iter().flat_map(|n| &n.stmts) {
                if let Kind::Set(Loc::Var(v), _, e) = &s.kind {
                    if !fixed.contains(v) && *e != Expr::zero() {
                        if let Some(t) = self.etype(e) {
                            if worth(&t) {
                                offer(*v, t, &mut found);
                            } else if self.vars[*v as usize].ty.is_some() {
                                // Known now, and something else.
                                found.insert(*v, None);
                            }
                        }
                    }
                }
                each_expr(&s.kind, &mut |e| {
                    e.walk(&mut |e| {
                        let Expr::Call(t, args) = e else { return };
                        let Some(p) = self.proto(t) else { return };
                        for (a, prm) in args.iter().zip(&p.params) {
                            if let Expr::Loc(Loc::Var(v)) = a {
                                if !fixed.contains(v) && worth(&prm.ty) {
                                    offer(*v, prm.ty.clone(), &mut found);
                                }
                            }
                        }
                    })
                });
            }
            let mut changed = false;
            for (v, t) in found {
                let var = &mut self.vars[v as usize];
                match t {
                    _ if var.float || refused.contains(&v) => {}
                    Some(t) if var.ty.as_ref() != Some(&t) => {
                        var.ty = Some(t);
                        changed = true;
                    }
                    None => {
                        refused.insert(v);
                        if var.ty.take().is_some() {
                            changed = true;
                        }
                    }
                    _ => {}
                }
            }
            if !changed {
                break;
            }
        }
    }

    /// The C type of an expression, where types say.
    fn etype(&self, e: &Expr) -> Option<Type> {
        match e {
            Expr::Loc(Loc::Var(v)) => self.vars[*v as usize].ty.clone(),
            Expr::Load(p, s) => self.access(p, *s)?.ty,
            Expr::Call(t, _) => self
                .proto(t)
                .map(|p| p.ret.clone())
                .filter(|t| !matches!(self.lib().resolve(t), Type::Prim(Prim::Void))),
            Expr::Cast(s, x) if *s == self.lifter.word() => self.etype(x),
            Expr::Const(c) => self
                .globals
                .iter()
                .find(|g| g.0 == *c)
                .map(|g| Type::ptr(g.1.clone())),
            Expr::Bin(op @ (Op::Add | Op::Sub), x, y, size) => {
                if let Some(a) = self.address_of(e) {
                    return a.ty.map(|t| match self.lib().resolve(&t) {
                        Type::Array(el, _) => Type::ptr((**el).clone()),
                        _ => Type::ptr(t),
                    });
                }
                self.arith(*op, x, y, *size).map(|a| a.ty)
            }
            _ => None,
        }
    }

    /// `a + b` or `a - b` where a typed pointer is involved, the way C
    /// reads it: counted in elements where the offset is a whole number of
    /// them, otherwise in bytes through `char *`.
    fn arith<'e>(&self, op: Op, a: &'e Expr, b: &'e Expr, size: u8) -> Option<Arith<'e>> {
        if !self.typed {
            return None;
        }
        let lib = self.lib();
        let pointer = |e: &Expr| self.etype(e).filter(|t| lib.is_pointer(t));
        let (ptr, other, t) = match (pointer(a), op) {
            (Some(t), _) => (a, b, t),
            (None, Op::Add) => (b, a, pointer(b)?),
            _ => return None,
        };
        if op == Op::Sub && pointer(other).is_some() {
            return Some(Arith {
                ptr,
                other,
                count: None,
                ty: Type::Prim(Prim::Long),
                distance: true,
            });
        }
        let es = lib
            .pointee(&t)
            .and_then(|p| lib.size_of(&p))
            .unwrap_or(1)
            .max(1);
        let count = if es == 1 {
            None
        } else {
            match other {
                Expr::Const(c) => {
                    let c = sext(*c, size, 8) as i64;
                    let c = if op == Op::Sub { -c } else { c };
                    (c % es as i64 == 0).then_some(Count::Const(c / es as i64))
                }
                _ => {
                    let (x, f) = factor(other);
                    (f % es == 0).then_some(Count::Scaled(x, f / es))
                }
            }
        };
        let ty = if es == 1 || count.is_some() {
            t
        } else {
            Type::ptr(Type::Prim(Prim::Char))
        };
        Some(Arith {
            ptr,
            other,
            count,
            ty,
            distance: false,
        })
    }

    /// A typed pointer to something bigger than a byte, and that size: C
    /// counts its arithmetic in elements. (For finding member accesses.)
    fn stride(&self, e: &Expr) -> Option<(Type, u64)> {
        if !self.typed {
            return None;
        }
        let t = self.etype(e)?;
        let lib = self.lib();
        let es = lib.size_of(&lib.pointee(&t)?)?;
        (es > 1).then_some((t, es))
    }

    /// An address as pointers, one scaled index and a constant.
    #[allow(clippy::type_complexity)]
    fn split<'e>(&self, p: &'e Expr) -> Option<(Vec<&'e Expr>, Option<(&'e Expr, u64)>, i64)> {
        let word = self.lifter.word();
        let (mut terms, mut index, mut k) = (Vec::new(), None, 0i64);
        let mut todo = vec![(p, false)];
        while let Some((e, neg)) = todo.pop() {
            if todo.len() > 32 {
                return None;
            }
            match e {
                Expr::Bin(Op::Add, a, b, s) if *s == word => {
                    todo.push((a, neg));
                    todo.push((b, neg));
                }
                Expr::Bin(Op::Sub, a, b, s) if *s == word && matches!(**b, Expr::Const(_)) => {
                    todo.push((a, neg));
                    todo.push((b, !neg));
                }
                Expr::Const(c) => {
                    let c = if word == 4 {
                        *c as u32 as i32 as i64
                    } else {
                        *c as i64
                    };
                    k = if neg {
                        k.wrapping_sub(c)
                    } else {
                        k.wrapping_add(c)
                    };
                }
                _ if neg => return None,
                Expr::Bin(Op::Mul | Op::Shl, _, c, _) if matches!(**c, Expr::Const(_)) => {
                    if index.is_some() {
                        return None;
                    }
                    let (x, f) = factor(e);
                    if f <= 1 {
                        return None;
                    }
                    index = Some((x, f));
                }
                e => terms.push(e),
            }
        }
        Some((terms, index, k))
    }

    /// A load or store of `size` bytes at `p`, read through types.
    fn access<'e>(&self, p: &'e Expr, size: u8) -> Option<Access<'e>> {
        if !self.typed {
            return None;
        }
        let lib = self.lib();
        let (mut terms, mut index, k) = self.split(p)?;
        let at = terms
            .iter()
            .position(|t| self.etype(t).is_some_and(|t| lib.is_pointer(&t)));
        let (root, pointee) = match at {
            Some(i) => {
                let r = terms.remove(i);
                (Root::Ptr(r), lib.pointee(&self.etype(r)?)?)
            }
            None if terms.is_empty() => {
                let g = self
                    .globals
                    .iter()
                    .find(|g| (g.0 as i64) <= k && k < g.0.saturating_add(g.2) as i64)?;
                let (steps, ty) = self.path_in(&g.1, k - g.0 as i64, size as u64, index)?;
                return Some(Access {
                    root: Root::Global(g.0),
                    element: None,
                    steps,
                    ty,
                    size,
                    container: None,
                    base: Some(g.1.clone()),
                });
            }
            None => return None,
        };
        match (terms.as_slice(), index) {
            ([], _) => {}
            ([x], None) => index = Some((x, 1)),
            _ => return None,
        }
        let es = lib.size_of(&pointee).filter(|&s| s > 0)? as i64;
        let record = matches!(lib.resolve(&pointee), Type::Record(_));
        let size64 = size as u64;
        let (element, (steps, ty)) = match index {
            Some((x, s)) if s as i64 == es => (
                Some((Some(x), k.div_euclid(es))),
                self.path_in(&pointee, k.rem_euclid(es), size64, None)?,
            ),
            Some(ix) => (None, self.path_in(&pointee, k, size64, Some(ix))?),
            None if k >= es || (k < 0 && !record) => (
                Some((None, k.div_euclid(es))),
                self.path_in(&pointee, k.rem_euclid(es), size64, None)?,
            ),
            None => (None, self.path_in(&pointee, k, size64, None)?),
        };
        if element.is_none() && steps.is_empty() && ty.is_none() {
            return None;
        }
        Some(Access {
            root,
            element,
            steps,
            ty,
            size,
            container: None,
            base: Some(pointee),
        })
    }

    /// The member of `t` that `size` bytes at `k` are, indexed by `index`
    /// where an array of its scale contains `k`.
    fn path_in<'e>(
        &self,
        t: &Type,
        k: i64,
        size: u64,
        index: Option<(&'e Expr, u64)>,
    ) -> Option<(Vec<Path<'e>>, Option<Type>)> {
        let lib = self.lib();
        let steps = |p: &[Step]| -> Vec<Path<'e>> {
            p.iter()
                .map(|s| match s {
                    Step::Field(f) => Path::Field(f.clone()),
                    Step::Index(i) => Path::Index(*i),
                })
                .collect()
        };
        if let Some((x, s)) = index {
            let mut best: Option<(Vec<Path<'e>>, i64, Type)> = None;
            if let Type::Array(e, _) = lib.resolve(t) {
                if lib.size_of(e) == Some(s) {
                    best = Some((vec![], 0, (**e).clone()));
                }
            }
            if k >= 0 {
                for m in lib.members_at(t, k as u64, s) {
                    if let Type::Array(e, _) = lib.resolve(&m.ty) {
                        if lib.size_of(e) == Some(s) {
                            best = Some((steps(&m.path), m.offset as i64, (**e).clone()));
                        }
                    }
                }
            }
            let (mut out, at, e) = best?;
            let s = s as i64;
            let (q, r) = ((k - at).div_euclid(s), (k - at).rem_euclid(s));
            out.push(Path::At(x, q));
            let (more, ty) = self.path_in(&e, r, size, None)?;
            out.extend(more);
            return Some((out, ty));
        }
        if k < 0 {
            return None;
        }
        let k = k as u64;
        if !matches!(lib.resolve(t), Type::Record(_) | Type::Array(..)) {
            return (k == 0 && lib.size_of(t) == Some(size)).then(|| (vec![], Some(t.clone())));
        }
        let ms = lib.members_at(t, k, size);
        if let Some(m) = ms.iter().rev().find(|m| m.offset == k && m.size == size) {
            return Some((steps(&m.path), Some(m.ty.clone())));
        }
        let scalar = |t: &Type| !matches!(lib.resolve(t), Type::Record(_) | Type::Array(..));
        if let Some(m) = ms
            .iter()
            .rev()
            .find(|m| m.offset == k && m.size > size && scalar(&m.ty))
        {
            return Some((steps(&m.path), None));
        }
        // The whole object, read as a number.
        (k == 0 && lib.size_of(t) == Some(size)).then(|| (vec![], None))
    }

    /// `e` as the address of a member: `&p->hdr`.
    fn address_of<'e>(&self, e: &'e Expr) -> Option<Access<'e>> {
        if !self.typed {
            return None;
        }
        let lib = self.lib();
        let (mut terms, index, k) = self.split(e)?;
        if index.is_some() || k <= 0 {
            return None;
        }
        let i = terms
            .iter()
            .position(|t| self.etype(t).is_some_and(|t| lib.is_pointer(&t)))?;
        let r = terms.remove(i);
        if !terms.is_empty() {
            return None;
        }
        let t = lib.pointee(&self.etype(r)?)?;
        if !matches!(lib.resolve(&t), Type::Record(_)) {
            return None;
        }
        let members = lib.members_at(&t, k as u64, 1);
        let at = members.iter().position(|m| m.offset == k as u64)?;
        let container = members[..at]
            .iter()
            .rev()
            .find(|m| matches!(m.path.last(), Some(Step::Index(_))))
            .map(|m| m.ty.clone());
        let m = members[at].clone();
        let steps = m
            .path
            .iter()
            .map(|s| match s {
                Step::Field(f) => Path::Field(f.clone()),
                Step::Index(i) => Path::Index(*i),
            })
            .collect();
        Some(Access {
            root: Root::Ptr(r),
            element: None,
            steps,
            ty: Some(m.ty),
            size: 0,
            container,
            base: Some(t),
        })
    }

    /// The enumerator a constant is, for a value of type `t`.
    fn enumerator(&self, t: &Type, v: u64, size: u8) -> Option<String> {
        let v = sext(v, size.min(8), 8) as i64;
        // Members of a bit-field enum, combined, bind looser than `==`.
        self.lib()
            .enum_text(t, v)
            .map(|n| if n.contains(' ') { format!("({n})") } else { n })
    }

    /// The type a typed expression prints as, in [`Printer::ty`]'s terms.
    fn shape(&self, t: &Type) -> (u8, bool) {
        let lib = self.lib();
        match lib.resolve(t) {
            // Signed or not depends on the compiler: taken as signed, so
            // that widening it is always spelled out.
            Type::Prim(Prim::Char) => (1, true),
            Type::Prim(p) if !p.is_float() && *p != Prim::Void => {
                (lib.size_of(t).unwrap_or(8).min(8) as u8, lib.is_signed(t))
            }
            Type::Enum(_) => (lib.size_of(t).unwrap_or(4).min(8) as u8, true),
            _ => (0, true),
        }
    }

    /// A global's name.
    fn global(&self, at: u64) -> String {
        self.a
            .name_of(at)
            .map_or_else(|| format!("g_{at:x}"), str::to_string)
    }
}

const ALL_CC: [Cc; 16] = [
    Cc::Eq,
    Cc::Ne,
    Cc::Ult,
    Cc::Uge,
    Cc::Ule,
    Cc::Ugt,
    Cc::Slt,
    Cc::Sge,
    Cc::Sle,
    Cc::Sgt,
    Cc::Neg,
    Cc::Pos,
    Cc::Overflow,
    Cc::NoOverflow,
    Cc::Parity,
    Cc::NoParity,
];

/// The location under any truncations.
fn strip(e: &Expr) -> &Loc {
    const NONE: Loc = Loc::Flags;
    match e {
        Expr::Loc(l) => l,
        Expr::Cast(_, e) => strip(e),
        _ => &NONE,
    }
}

fn slot_name(o: i64) -> String {
    if o < 0 {
        format!("var_{:x}", -o)
    } else {
        format!("arg_{o:x}")
    }
}

fn is_bool(e: &Expr) -> bool {
    match e {
        Expr::Bin(op, ..) => op.is_compare() || matches!(op, Op::LAnd | Op::LOr),
        Expr::LNot(_) | Expr::Cond(..) => true,
        _ => false,
    }
}

/// A value stored in `size` bytes and read back.
fn narrow(e: Expr, size: u8, w: &Work) -> Expr {
    if matches!(e, Expr::Flags(..) | Expr::CondFlags(..) | Expr::Call(..))
        || w.size_of(&e) <= size
        || size > 8
    {
        e
    } else {
        Expr::Cast(size, Box::new(e))
    }
}

/// Visit the expressions a statement reads.
fn each_expr(k: &Kind, f: &mut impl FnMut(&Expr)) {
    match k {
        Kind::Set(_, _, e) | Kind::Branch(e) | Kind::Switch(e) | Kind::Return(Some(e)) => f(e),
        Kind::Store(a, _, v) => {
            f(a);
            f(v);
        }
        Kind::Call { args, .. } => args.iter().for_each(f),
        Kind::Return(None) | Kind::Trap(_) => {}
    }
}

fn map_kind(k: &mut Kind, f: &mut impl FnMut(Expr) -> Expr) {
    let mut go = |e: &mut Expr| *e = std::mem::replace(e, Expr::Const(0)).map(f);
    match k {
        Kind::Set(_, _, e) | Kind::Branch(e) | Kind::Switch(e) | Kind::Return(Some(e)) => go(e),
        Kind::Store(a, _, v) => {
            go(a);
            go(v);
        }
        Kind::Call { args, .. } => args.iter_mut().for_each(go),
        Kind::Return(None) | Kind::Trap(_) => {}
    }
}

#[derive(Clone, Debug, PartialEq)]
enum Ast {
    Stmt(Stmt),
    If(u64, Expr, Vec<Ast>, Vec<Ast>),
    Loop(usize, Vec<Ast>),
    While(u64, Expr, Vec<Ast>),
    DoWhile(Vec<Ast>, Expr),
    Switch(u64, Expr, Vec<(Vec<u64>, Vec<Ast>)>),
    Label(usize),
    Goto(usize),
    Break,
    Continue,
}

/// Dominator-tree structuring: each block is emitted once, inside the block
/// that dominates it; blocks with several ways in are placed after it.
struct Structure<'w, 'a> {
    w: &'w Work<'a>,
    /// Position in reverse postorder.
    pos: Vec<usize>,
    /// Blocks to emit after `n`'s own code, inside its loop or after it.
    inside: Vec<Vec<usize>>,
    after: Vec<Vec<usize>>,
    merge: Vec<bool>,
    header: Vec<bool>,
    /// Copied to wherever it is reached from.
    copy: Vec<bool>,
    /// Jumped back to without being a loop header, as in a loop with two ways
    /// in. Needs a label even though only one forward path reaches it.
    landing: Vec<bool>,
    /// (blocks of a loop, the exit that follows it)
    exits: Vec<(BTreeSet<usize>, usize)>,
}

impl<'w, 'a> Structure<'w, 'a> {
    fn new(w: &'w Work<'a>) -> Self {
        let n = w.nodes.len();
        let order = w.rpo();
        let mut pos = vec![usize::MAX; n];
        for (i, &b) in order.iter().enumerate() {
            pos[b] = i;
        }
        let preds = w.preds();
        // Cooper–Harvey–Kennedy dominators.
        let mut idom = vec![usize::MAX; n];
        idom[0] = 0;
        let meet = |idom: &[usize], mut a: usize, mut b: usize| {
            while a != b {
                while pos[a] > pos[b] {
                    a = idom[a];
                }
                while pos[b] > pos[a] {
                    b = idom[b];
                }
            }
            a
        };
        loop {
            let mut changed = false;
            for &b in order.iter().skip(1) {
                let mut new = usize::MAX;
                for &p in preds[b]
                    .iter()
                    .filter(|&&p| pos[p] != usize::MAX && idom[p] != usize::MAX)
                {
                    new = if new == usize::MAX {
                        p
                    } else {
                        meet(&idom, p, new)
                    };
                }
                if idom[b] != new {
                    idom[b] = new;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        let dominates = |a: usize, mut b: usize| {
            while pos[b] > pos[a] {
                b = idom[b];
            }
            a == b
        };
        // Natural loops.
        let mut header = vec![false; n];
        let mut loops: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
        for &u in &order {
            for &h in &w.nodes[u].succ {
                if pos[h] <= pos[u] && dominates(h, u) {
                    header[h] = true;
                    let body = loops.entry(h).or_insert_with(|| BTreeSet::from([h]));
                    let mut stack = vec![u];
                    while let Some(x) = stack.pop() {
                        if body.insert(x) {
                            stack.extend(preds[x].iter().filter(|&&p| pos[p] != usize::MAX));
                        }
                    }
                }
            }
        }
        // Each loop's main exit follows it in the text; the header's own exit
        // if it has one (a `while`), else the bottom test's (a `do`).
        let mut exits: Vec<(BTreeSet<usize>, usize)> = Vec::new();
        for (h, body) in &loops {
            let leaving = |u: usize| w.nodes[u].succ.iter().copied().find(|t| !body.contains(t));
            let latch = body
                .iter()
                .copied()
                .filter(|&u| w.nodes[u].succ.contains(h))
                .max_by_key(|&u| pos[u]);
            let exit = leaving(*h)
                .or_else(|| latch.and_then(leaving))
                .or_else(|| body.iter().copied().find_map(leaving));
            if let Some(e) = exit {
                exits.push((body.clone(), e));
            }
        }
        let tiny = |v: usize| {
            let s = &w.nodes[v].stmts;
            w.nodes[v].succ.is_empty()
                && s.len() <= 2
                && matches!(s.last().map(|s| &s.kind), Some(Kind::Return(_)))
        };
        let mut copy = vec![false; n];
        let landing = (0..n)
            .map(|v| {
                !header[v]
                    && preds[v]
                        .iter()
                        .any(|&p| pos[p] != usize::MAX && pos[p] >= pos[v])
            })
            .collect();
        let mut inside = vec![Vec::new(); n];
        let mut after = vec![Vec::new(); n];
        let mut merge = vec![false; n];
        for &v in order.iter().skip(1) {
            let forward = preds[v].iter().filter(|&&p| pos[p] < pos[v]).count();
            let d = idom[v];
            merge[v] = forward > 1;
            // The outermost loop that contains the dominator but not `v`.
            let left = loops
                .iter()
                .filter(|(_, b)| b.contains(&d) && !b.contains(&v))
                .max_by_key(|(_, b)| b.len());
            let main = exits.iter().any(|(_, e)| *e == v);
            copy[v] = tiny(v) && !main;
            if copy[v] {
                merge[v] = false;
                continue;
            }
            let node = &w.nodes[v];
            let small_exit = !main && forward == 1 && node.succ.is_empty() && node.stmts.len() <= 3;
            match left {
                Some((&h, _)) if !small_exit => {
                    merge[v] = true;
                    after[h].push(v);
                }
                _ if merge[v] => inside[d].push(v),
                _ => {}
            }
        }
        for v in inside.iter_mut().chain(&mut after) {
            v.sort_by_key(|&b| pos[b]);
        }
        Structure {
            w,
            pos,
            inside,
            after,
            merge,
            header,
            copy,
            landing,
            exits,
        }
    }

    fn build(&self) -> Vec<Ast> {
        self.tree(0)
    }

    fn tree(&self, n: usize) -> Vec<Ast> {
        let node = &self.w.nodes[n];
        let mut body: Vec<Ast> = Vec::new();
        if self.landing[n] && !self.merge[n] {
            body.push(Ast::Label(n));
        }
        let (last, rest) = match node.stmts.split_last() {
            Some((l, r)) if matches!(l.kind, Kind::Branch(_) | Kind::Switch(_)) => (Some(l), r),
            _ => (None, &node.stmts[..]),
        };
        body.extend(rest.iter().cloned().map(Ast::Stmt));
        match last.map(|s| (s.addr, &s.kind)) {
            Some((at, Kind::Branch(c))) if node.succ.len() == 2 => {
                body.push(Ast::If(
                    at,
                    c.clone(),
                    self.edge(n, node.succ[0]),
                    self.edge(n, node.succ[1]),
                ));
            }
            Some((at, Kind::Switch(e))) => {
                let cases = node
                    .succ
                    .iter()
                    .zip(&node.cases)
                    .map(|(&t, c)| (c.clone(), self.edge(n, t)))
                    .collect();
                body.push(Ast::Switch(at, e.clone(), cases));
            }
            _ => {
                if let Some(&t) = node.succ.first() {
                    body.extend(self.edge(n, t));
                }
            }
        }
        let place = |body: &mut Vec<Ast>, list: &[usize]| {
            for &m in list {
                body.push(Ast::Label(m));
                body.extend(self.tree(m));
            }
        };
        place(&mut body, &self.inside[n]);
        if self.header[n] {
            body = vec![Ast::Loop(n, body)];
        }
        place(&mut body, &self.after[n]);
        body
    }

    fn tiny(&self, v: usize) -> bool {
        let n = &self.w.nodes[v];
        n.succ.is_empty()
            && n.stmts.len() <= 2
            && matches!(n.stmts.last().map(|s| &s.kind), Some(Kind::Return(_)))
    }

    fn edge(&self, from: usize, to: usize) -> Vec<Ast> {
        let leaves_loop = self
            .exits
            .iter()
            .any(|(b, e)| *e == to && b.contains(&from));
        if self.copy[to] {
            return self.tree(to);
        }
        // A main exit that is also reached from outside its loop.
        if self.merge[to] && !leaves_loop && self.tiny(to) {
            return self.tree(to);
        }
        if self.pos[to] <= self.pos[from] || self.merge[to] {
            vec![Ast::Goto(to)]
        } else {
            self.tree(to)
        }
    }
}

/// Drop jumps to what comes next anyway, and use `break`/`continue` where they
/// mean the same. Remaining targets are collected in `gotos`.
fn settle(
    seq: Vec<Ast>,
    next: &[usize],
    brk: Option<&[usize]>,
    cont: Option<usize>,
    gotos: &mut BTreeSet<usize>,
) -> Vec<Ast> {
    let n = seq.len();
    // Labels reached by falling off the end of item `i`.
    let mut follow: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, follow) in follow.iter_mut().enumerate() {
        let mut j = i + 1;
        while let Some(Ast::Label(l)) = seq.get(j) {
            follow.push(*l);
            j += 1;
        }
        if j == n {
            follow.extend(next);
        }
    }
    let mut out = Vec::with_capacity(n);
    for (i, a) in seq.into_iter().enumerate() {
        let f = &follow[i];
        match a {
            Ast::Goto(t) if f.contains(&t) => {}
            Ast::Goto(t) if cont == Some(t) => out.push(Ast::Continue),
            Ast::Goto(t) if brk.is_some_and(|b| b.contains(&t)) => out.push(Ast::Break),
            Ast::Goto(t) => {
                gotos.insert(t);
                out.push(Ast::Goto(t));
            }
            Ast::If(at, c, a, b) => {
                let a = settle(a, f, brk, cont, gotos);
                let b = settle(b, f, brk, cont, gotos);
                out.push(Ast::If(at, c, a, b));
            }
            Ast::Loop(h, b) => out.push(Ast::Loop(h, settle(b, &[h], Some(f), Some(h), gotos))),
            Ast::Switch(at, e, cases) => {
                let cases = cases
                    .into_iter()
                    .map(|(v, b)| (v, settle(b, f, Some(f), cont, gotos)))
                    .collect();
                out.push(Ast::Switch(at, e, cases));
            }
            a => out.push(a),
        }
    }
    out
}

fn leaves(seq: &[Ast]) -> bool {
    match seq.last() {
        Some(Ast::Goto(_) | Ast::Break | Ast::Continue) => true,
        Some(Ast::Stmt(s)) => matches!(s.kind, Kind::Return(_) | Kind::Trap(_)),
        Some(Ast::If(_, _, a, b)) => leaves(a) && leaves(b),
        _ => false,
    }
}

/// Cosmetic rewrites that don't change meaning.
fn tidy(seq: Vec<Ast>, labels: &BTreeSet<usize>) -> Vec<Ast> {
    let mut out: Vec<Ast> = Vec::with_capacity(seq.len());
    for a in seq {
        match a {
            Ast::Label(l) if !labels.contains(&l) => {}
            Ast::If(at, c, a, b) => {
                let (mut c, mut a, mut b) = (c, tidy(a, labels), tidy(b, labels));
                if a.is_empty()
                    || (leaves(&b) && !leaves(&a))
                    || (leaves(&a) && leaves(&b) && b.len() < a.len())
                {
                    (c, a, b) = (c.negate(), b, a);
                }
                if a.is_empty() {
                    continue;
                }
                // `if (c) { …; return } else { rest }` needs no else.
                if leaves(&a) {
                    out.push(Ast::If(at, c, a, vec![]));
                    out.extend(b);
                } else {
                    out.push(Ast::If(at, c, a, b));
                }
            }
            Ast::Loop(h, b) => {
                let mut b = tidy(b, labels);
                if labels.contains(&h) {
                    out.push(Ast::Label(h));
                }
                match b.first() {
                    Some(Ast::If(_, _, x, y)) if x == &[Ast::Break] && y.is_empty() => {
                        let Ast::If(at, c, ..) = b.remove(0) else {
                            unreachable!("matched")
                        };
                        out.push(Ast::While(at, c.negate(), b));
                        continue;
                    }
                    _ => {}
                }
                let has_continue = contains_continue(&b);
                match b.last() {
                    Some(Ast::Break) => {
                        // A loop that never repeats on this path: `while (1)`
                        // ending in break, left as is.
                        out.push(Ast::Loop(h, b));
                    }
                    Some(Ast::If(_, _, x, y))
                        if x == &[Ast::Break] && y.is_empty() && !has_continue =>
                    {
                        let Some(Ast::If(_, c, ..)) = b.pop() else {
                            unreachable!("matched")
                        };
                        out.push(Ast::DoWhile(b, c.negate()));
                    }
                    _ => out.push(Ast::Loop(h, b)),
                }
            }
            Ast::Switch(at, e, cases) => {
                let cases = cases
                    .into_iter()
                    .map(|(v, b)| (v, tidy(b, labels)))
                    .collect();
                out.push(Ast::Switch(at, e, cases));
            }
            a => out.push(a),
        }
    }
    out
}

fn contains_continue(seq: &[Ast]) -> bool {
    seq.iter().any(|a| match a {
        Ast::Continue => true,
        Ast::If(_, _, a, b) => contains_continue(a) || contains_continue(b),
        Ast::Switch(_, _, c) => c.iter().any(|c| contains_continue(&c.1)),
        _ => false,
    })
}

fn int_type(size: u8, signed: bool) -> &'static str {
    match (size, signed) {
        (1, true) => "i8",
        (2, true) => "i16",
        (3 | 4, true) => "i32",
        (1, false) => "u8",
        (2, false) => "u16",
        (3 | 4, false) => "u32",
        (16, _) => "v128",
        (32, _) => "v256",
        (64, _) => "v512",
        (_, true) => "i64",
        (_, false) => "u64",
    }
}

struct Printer<'w, 'a> {
    w: &'w Work<'a>,
    out: Vec<Line>,
    labels: BTreeSet<usize>,
    /// Fields rendered since the last line: (structure, field).
    used: std::cell::RefCell<Vec<(String, String)>>,
    fields: Vec<FieldUse>,
}

impl Printer<'_, '_> {
    fn line(&mut self, addr: Option<u64>, indent: u16, text: String) {
        let line = self.out.len();
        let mut seen = BTreeSet::new();
        for (record, field) in self.used.borrow_mut().drain(..) {
            if text.contains(&*field) && seen.insert((record.clone(), field.clone())) {
                self.fields.push(FieldUse {
                    line,
                    record,
                    field,
                });
            }
        }
        self.out.push(Line { addr, indent, text });
    }

    /// Note the fields an access goes through, from the type it starts in.
    fn note_fields(&self, a: &Access) {
        let lib = self.w.lib();
        let Some(mut cur) = a.base.clone() else {
            return;
        };
        for st in &a.steps {
            let t = lib.resolve(&cur).clone();
            match (st, t) {
                (Path::Field(f), Type::Record(i)) => {
                    let rec = &lib.records[i];
                    if let Some(tag) = rec.name.clone().or_else(|| rec.alias.clone()) {
                        self.used.borrow_mut().push((tag, f.clone()));
                    }
                    let Some(field) = rec.fields.iter().find(|x| x.name.as_deref() == Some(f))
                    else {
                        return;
                    };
                    cur = field.ty.clone();
                }
                (Path::Index(_) | Path::At(..), Type::Array(e, _)) => cur = *e,
                _ => return,
            }
        }
    }

    /// A typed access as C: `p->items[i].len`, `g_cfg.port`.
    fn render(&self, a: &Access) -> String {
        self.note_fields(a);
        let (mut s, mut pending) = match a.root {
            Root::Ptr(e) => (self.expr(e, 13), true),
            Root::Global(g) => (self.w.global(g), false),
        };
        if let Some((x, q)) = a.element {
            s = format!("{s}[{}]", self.index(x, q));
            pending = false;
        }
        for st in &a.steps {
            match st {
                Path::Field(f) if pending => s = format!("{s}->{f}"),
                Path::Field(f) => s = format!("{s}.{f}"),
                Path::Index(i) if pending => s = format!("(*{s})[{i}]"),
                Path::Index(i) => s = format!("{s}[{i}]"),
                Path::At(x, q) if pending => s = format!("(*{s})[{}]", self.index(Some(x), *q)),
                Path::At(x, q) => s = format!("{s}[{}]", self.index(Some(x), *q)),
            }
            pending = false;
        }
        if pending {
            s = format!("*{s}");
        }
        if a.ty.is_none() {
            s = format!("*({} *)&{s}", int_type(a.size, false));
        }
        s
    }

    /// `p + 2` for a typed pointer, counted in elements as C counts it; in
    /// bytes through `char *` when the offset isn't a whole element.
    fn pointer_arithmetic(&self, op: Op, a: &Expr, b: &Expr, size: u8) -> Option<String> {
        let ar = self.w.arith(op, a, b, size)?;
        let sym = op.symbol();
        if ar.distance {
            return Some(format!(
                "(char *){} - (char *){}",
                self.expr(ar.ptr, 12),
                self.expr(ar.other, 12)
            ));
        }
        let es = {
            let lib = self.w.lib();
            let t = self.w.etype(ar.ptr)?;
            lib.pointee(&t).and_then(|p| lib.size_of(&p)).unwrap_or(1)
        };
        if es <= 1 {
            // Bytes already: print as it is.
            return None;
        }
        let left = self.expr(ar.ptr, 10);
        Some(match ar.count {
            Some(Count::Const(q)) if q < 0 => format!("{left} - {}", number(q.unsigned_abs())),
            Some(Count::Const(q)) => format!("{left} + {}", number(q as u64)),
            Some(Count::Scaled(x, 1)) => format!("{left} {sym} {}", self.expr(x, 11)),
            Some(Count::Scaled(x, n)) => {
                format!("{left} {sym} {} * {}", self.expr(x, 12), number(n))
            }
            None => format!(
                "(char *){} {sym} {}",
                self.expr(ar.ptr, 12),
                self.want(ar.other, size, None, 11)
            ),
        })
    }

    /// `i + 2` inside brackets.
    fn index(&self, x: Option<&Expr>, q: i64) -> String {
        let Some(x) = x else { return q.to_string() };
        // A sign extension is what C does to an int index anyway.
        let x = match x {
            Expr::Sext(_, _, y) => &**y,
            x => x,
        };
        let x = self.expr(x, 10);
        match q {
            0 => x,
            q if q < 0 => format!("{x} - {}", q.unsigned_abs()),
            q => format!("{x} + {q}"),
        }
    }

    fn block(&mut self, seq: &[Ast], d: u16) {
        for a in seq {
            match a {
                Ast::Stmt(s) => {
                    let t = self.stmt(&s.kind);
                    self.line(Some(s.addr), d, t);
                }
                Ast::If(at, c, a, b) => {
                    let c = self.expr(c, 0);
                    self.line(Some(*at), d, format!("if ({c}) {{"));
                    self.block(a, d + 1);
                    let mut rest = b;
                    while let [Ast::If(at, c, a, b)] = &rest[..] {
                        let c = self.expr(c, 0);
                        self.line(Some(*at), d, format!("}} else if ({c}) {{"));
                        self.block(a, d + 1);
                        rest = b;
                    }
                    if !rest.is_empty() {
                        self.line(None, d, "} else {".into());
                        self.block(rest, d + 1);
                    }
                    self.line(None, d, "}".into());
                }
                Ast::Loop(_, b) => {
                    self.line(None, d, "while (1) {".into());
                    self.block(b, d + 1);
                    self.line(None, d, "}".into());
                }
                Ast::While(at, c, b) => {
                    let c = self.expr(c, 0);
                    self.line(Some(*at), d, format!("while ({c}) {{"));
                    self.block(b, d + 1);
                    self.line(None, d, "}".into());
                }
                Ast::DoWhile(b, c) => {
                    self.line(None, d, "do {".into());
                    self.block(b, d + 1);
                    let c = self.expr(c, 0);
                    self.line(None, d, format!("}} while ({c});"));
                }
                Ast::Switch(at, e, cases) => {
                    // The index is often clamped (`x <= n ? x : 0`) against
                    // speculation; the clamp is noise here.
                    let e = match e {
                        Expr::Select(_, a, b) if matches!(**b, Expr::Const(0)) => a,
                        e => e,
                    };
                    let e = self.expr(e, 0);
                    self.line(Some(*at), d, format!("switch ({e}) {{"));
                    for (v, b) in cases {
                        let v: Vec<String> = v.iter().map(|v| format!("case {v}:")).collect();
                        self.line(
                            None,
                            d,
                            if v.is_empty() {
                                "case ?:".into()
                            } else {
                                v.join(" ")
                            },
                        );
                        self.block(b, d + 1);
                        if !leaves(b) {
                            self.line(None, d + 1, "break;".into());
                        }
                    }
                    self.line(None, d, "}".into());
                }
                Ast::Label(l) => {
                    if self.labels.contains(l) {
                        self.line(None, d.saturating_sub(1), format!("L{l}:"));
                    }
                }
                Ast::Goto(l) => self.line(None, d, format!("goto L{l};")),
                Ast::Break => self.line(None, d, "break;".into()),
                Ast::Continue => self.line(None, d, "continue;".into()),
            }
        }
    }

    fn stmt(&self, k: &Kind) -> String {
        match k {
            Kind::Set(Loc::Var(v), _, e) => {
                let var = &self.w.vars[*v as usize];
                if matches!(e, Expr::Call(..)) && var.uses == 0 {
                    return format!("{};", self.expr(e, 0));
                }
                if let (Some(t), Expr::Const(c)) = (&var.ty, e) {
                    if let Some(n) = self.w.enumerator(t, *c, var.size) {
                        return format!("{} = {n};", var.shown());
                    }
                }
                // A typed pointer steps in elements.
                if let (Some((_, es)), Expr::Bin(op @ (Op::Add | Op::Sub), a, b, size)) =
                    (self.w.stride(&Expr::Loc(Loc::Var(*v))), e)
                {
                    if **a == Expr::Loc(Loc::Var(*v)) {
                        if let Expr::Const(c) = **b {
                            let c = sext(c, *size, 8) as i64;
                            let c = if *op == Op::Sub { -c } else { c };
                            let lib = self.w.lib();
                            if let Some(t) = var
                                .container
                                .as_ref()
                                .filter(|t| lib.size_of(t).is_some_and(|n| n as i64 == c.abs()))
                            {
                                // A step of one structure, whatever its size.
                                return format!(
                                    "{} = ({})((char *){} {} sizeof({}));",
                                    var.shown(),
                                    var.ty
                                        .as_ref()
                                        .map_or_else(|| "char *".into(), |t| lib.name(t)),
                                    var.shown(),
                                    if c < 0 { "-" } else { "+" },
                                    lib.name(t)
                                );
                            }
                            if c % es as i64 == 0 {
                                let q = c / es as i64;
                                return match q {
                                    1 => format!("{}++;", var.shown()),
                                    -1 => format!("{}--;", var.shown()),
                                    q if q < 0 => {
                                        format!("{} -= {};", var.shown(), q.unsigned_abs())
                                    }
                                    q => format!("{} += {q};", var.shown()),
                                };
                            }
                        }
                    }
                    return format!("{} = {};", var.shown(), self.expr(e, 0));
                }
                // x = x + 1 becomes x += 1 when the widths agree.
                if let Expr::Bin(op, a, b, size) = e {
                    let update = !op.is_compare()
                        && !matches!(op, Op::LAnd | Op::LOr | Op::Shr | Op::UDiv | Op::URem);
                    if update && **a == Expr::Loc(Loc::Var(*v)) && (*size == var.size || var.float)
                    {
                        if let (Op::Add, Expr::Const(c)) = (op, &**b) {
                            if let Some(n) = small_negative(*c, var.size) {
                                return format!("{} -= {};", var.shown(), number(n));
                            }
                        }
                        let sign = matches!(op, Op::SDiv | Op::SRem).then_some(true);
                        return format!(
                            "{} {}= {};",
                            var.shown(),
                            op.symbol(),
                            self.want(b, *size, sign, 0)
                        );
                    }
                }
                format!("{} = {};", var.shown(), self.assigned(e, var.size))
            }
            Kind::Set(l, _, e) => format!("{l:?} = {};", self.expr(e, 0)),
            Kind::Store(a, s, v) => {
                if let Some(acc) = self.w.access(a, *s) {
                    let named = match (&acc.ty, v) {
                        (Some(t), Expr::Const(c)) => self.w.enumerator(t, *c, *s),
                        _ => None,
                    };
                    let value = named.unwrap_or_else(|| self.assigned(v, *s));
                    return format!("{} = {value};", self.render(&acc));
                }
                format!("{} = {};", self.deref(a, *s, true), self.assigned(v, *s))
            }
            Kind::Call { .. } => String::new(),
            Kind::Return(None) => "return;".into(),
            Kind::Return(Some(e)) => {
                let named = match (&self.w.sig, e) {
                    (Some(p), Expr::Const(c)) => self.w.enumerator(&p.ret, *c, self.w.ret_size),
                    _ => None,
                };
                let value = named.unwrap_or_else(|| self.assigned(e, self.w.ret_size));
                format!("return {value};")
            }
            Kind::Branch(e) => format!("if ({}) …", self.expr(e, 0)),
            Kind::Switch(e) => format!("switch ({}) …", self.expr(e, 0)),
            Kind::Trap(t) => format!("__trap(); // {t}"),
        }
    }

    /// Assignment narrows by itself; widening still has to be spelled out.
    fn assigned(&self, e: &Expr, size: u8) -> String {
        if self.ty(e).0 > size {
            self.expr(e, 0)
        } else {
            self.want(e, size, None, 0)
        }
    }

    /// `*(i32 *)(p + 8)`, or a global's name.
    fn deref(&self, p: &Expr, size: u8, signed: bool) -> String {
        let t = int_type(size, signed);
        if let Expr::Const(a) = p {
            let name = match self.w.a.name_of(*a) {
                Some(n) => Some(n.to_string()),
                None => self.w.a.image.region(*a).map(|_| format!("g_{a:x}")),
            };
            if let Some(n) = name {
                return format!("*({t} *)&{n}");
            }
        }
        format!("*({t} *){}", self.want(p, self.w.lifter.word(), None, 13))
    }

    fn constant(&self, v: u64, size: u8) -> String {
        let im = &self.w.a.image;
        if size >= self.w.lifter.word() && v >= 0x1000 && !self.w.globals.is_empty() {
            if let Some(g) = self.w.globals.iter().find(|g| g.0 < v && v < g.0 + g.2) {
                let lib = self.w.lib();
                if let Some(m) = lib
                    .members_at(&g.1, v - g.0, 1)
                    .into_iter()
                    .find(|m| m.offset == v - g.0)
                {
                    let mut s = self.w.global(g.0);
                    for st in &m.path {
                        match st {
                            Step::Field(f) => s = format!("{s}.{f}"),
                            Step::Index(i) => s = format!("{s}[{i}]"),
                        }
                    }
                    return format!("&{s}");
                }
            }
        }
        if size >= self.w.lifter.word() && v >= 0x1000 {
            if let Some(f) = self.w.a.functions.get(&v) {
                return f.name.clone();
            }
            if im.region(v).is_some_and(|r| !r.code) {
                if let Some(s) = im.string(v) {
                    return format!("{:?}", s.chars().take(120).collect::<String>());
                }
                let n = self
                    .w
                    .a
                    .name_of(v)
                    .map_or_else(|| format!("g_{v:x}"), str::to_string);
                return format!("&{n}");
            }
        }
        match small_negative(v, size) {
            Some(n) => format!("-{}", number(n)),
            None => number(v),
        }
    }

    /// The C type `expr` prints with, as (bytes, signed). Zero bytes means it
    /// needs no conversions: constants, truth values, pointers, floats.
    fn ty(&self, e: &Expr) -> (u8, bool) {
        let word = self.w.lifter.word();
        let int = |s: u8| if s > 8 { 0 } else { s };
        if self.w.typed {
            if matches!(e, Expr::Bin(Op::Add | Op::Sub, ..))
                && self.w.etype(e).is_some_and(|t| self.w.lib().is_pointer(&t))
            {
                return (0, true);
            }
            match e {
                Expr::Loc(Loc::Var(v)) => {
                    let var = &self.w.vars[*v as usize];
                    if let Some(t) = &var.ty {
                        let (size, signed) = self.w.shape(t);
                        // The code reads no more of it than this.
                        return (if size > var.size { var.size } else { size }, signed);
                    }
                }
                Expr::Load(p, s) => {
                    if let Some(t) = self.w.access(p, *s).and_then(|a| a.ty) {
                        let (size, signed) = self.w.shape(&t);
                        return (if size == 0 { 0 } else { *s }, signed);
                    }
                }
                Expr::Call(t, _) => {
                    if let Some(t) = self.w.proto(t).map(|p| &p.ret) {
                        if !matches!(self.w.lib().resolve(t), Type::Prim(Prim::Void)) {
                            return self.w.shape(t);
                        }
                    }
                }
                _ => {}
            }
        }
        match e {
            Expr::Loc(Loc::Var(v)) => {
                let v = &self.w.vars[*v as usize];
                if v.float || v.pointer {
                    (0, true)
                } else {
                    (int(v.size), true)
                }
            }
            Expr::Load(_, s) => (int(*s), false),
            Expr::Cast(to, _) => (int(*to), false),
            Expr::Sext(_, to, _) => (int(*to), true),
            Expr::Bin(op, a, b, s) => match op {
                _ if is_bool(e) => (0, true),
                Op::FAdd | Op::FSub | Op::FMul | Op::FDiv => (0, true),
                _ if *s < 4 => (*s, false),
                Op::Shr | Op::UDiv | Op::URem => (int(*s), false),
                Op::Sar | Op::SDiv | Op::SRem => (int(*s), true),
                Op::Shl => (int(*s), self.ty(a).1),
                _ => (int(*s), self.ty(a).1 && self.ty(b).1),
            },
            Expr::Neg(a) | Expr::Not(a) => {
                let t = self.ty(a);
                if t.0 == 0 {
                    t
                } else {
                    (t.0.max(4), t.1 || t.0 < 4)
                }
            }
            Expr::Select(_, a, b) => {
                let (x, y) = (self.ty(a), self.ty(b));
                (x.0.max(y.0), x.1 && y.1)
            }
            Expr::Call(..) => (word, true),
            _ => (0, true),
        }
    }

    /// Print `e` for a context that reads `size` bytes of it, as signed or
    /// unsigned when that matters. Values are zero-extended unless an explicit
    /// cast says otherwise, so a signed C type must not widen silently.
    fn want(&self, e: &Expr, size: u8, sign: Option<bool>, prec: u8) -> String {
        let wrap = |s: String| if prec > 12 { format!("({s})") } else { s };
        if let Expr::Const(v) = e {
            if sign == Some(true) && size < 8 {
                let sh = 64 - size as u32 * 8;
                let n = ((*v << sh) as i64) >> sh;
                return if n < 0 {
                    wrap(format!("-{}", number(n.unsigned_abs())))
                } else {
                    number(n as u64)
                };
            }
            return if sign == Some(false) && size < 8 {
                number(*v)
            } else {
                wrap(self.constant(*v, size))
            };
        }
        let (have, signed) = self.ty(e);
        if have == 0 || size > 8 {
            return self.expr(e, prec);
        }
        let cast = |to: u8, signed: bool| {
            let inner = match e {
                Expr::Load(p, s) if *s == to => {
                    if let Some(acc) = self.w.access(p, *s) {
                        let lib = self.w.lib();
                        let same = acc.ty.as_ref().map_or(!signed, |t| {
                            lib.is_pointer(t)
                                || (lib.is_signed(t) == signed
                                    && !matches!(lib.resolve(t), Type::Prim(Prim::Char)))
                        });
                        let text = self.render(&acc);
                        return if same {
                            text
                        } else {
                            wrap(format!("({}){text}", int_type(to, signed)))
                        };
                    }
                    return self.deref(p, *s, signed);
                }
                Expr::Cast(s, x) if *s >= to => &**x,
                e => e,
            };
            wrap(format!(
                "({}){}",
                int_type(to, signed),
                self.expr(inner, 12)
            ))
        };
        if have > size {
            cast(size, sign.unwrap_or(true))
        } else if have < size && signed {
            cast(have, false)
        } else if have == size && sign.is_some_and(|s| s != signed) {
            cast(size, !signed)
        } else {
            self.expr(e, prec)
        }
    }

    /// `prec` is the binding strength of the context: parenthesize below it.
    fn expr(&self, e: &Expr, prec: u8) -> String {
        let word = self.w.lifter.word();
        let wrap = |p: u8, s: String| if p < prec { format!("({s})") } else { s };
        match e {
            Expr::Const(v) => self.constant(*v, word),
            Expr::Loc(Loc::Var(v)) => self.w.vars[*v as usize].shown().to_string(),
            Expr::Loc(l) => format!("{l:?}"),
            Expr::SlotAddr(o) => format!("&{}", self.w.slot(*o)),
            Expr::Load(p, s) => match self.w.access(p, *s) {
                Some(acc) => {
                    let t = self.render(&acc);
                    if t.starts_with('*') && prec > 12 {
                        format!("({t})")
                    } else {
                        t
                    }
                }
                None => self.deref(p, *s, false),
            },
            Expr::Not(a) => wrap(12, format!("~{}", self.expr(a, 12))),
            Expr::LNot(a) => wrap(12, format!("!{}", self.expr(a, 12))),
            Expr::Neg(a) => wrap(12, format!("-{}", self.expr(a, 12))),
            Expr::Cast(to, a) => wrap(
                12,
                format!("({}){}", int_type(*to, false), self.expr(a, 12)),
            ),
            Expr::Sext(from, to, a) => {
                let inner = self.want(a, *from, Some(true), 12);
                wrap(12, format!("({}){inner}", int_type(*to, true)))
            }
            Expr::Select(c, a, b) => {
                let size = self.ty(e).0;
                let arm = |x: &Expr, p| {
                    if size == 0 {
                        self.expr(x, p)
                    } else {
                        self.want(x, size, None, p)
                    }
                };
                wrap(
                    1,
                    format!("{} ? {} : {}", self.expr(c, 2), arm(a, 2), arm(b, 1)),
                )
            }
            Expr::Bin(op, a, b, size) => self.binary(*op, a, b, *size, prec),
            Expr::Call(t, args) => {
                let params = self.w.proto(t).map(|p| &p.params[..]).unwrap_or(&[]);
                let args: Vec<String> = args
                    .iter()
                    .enumerate()
                    .map(|(i, a)| {
                        let named = match (params.get(i), a) {
                            (Some(p), Expr::Const(c)) => self.w.enumerator(&p.ty, *c, 4),
                            _ => None,
                        };
                        named.unwrap_or_else(|| self.expr(a, 1))
                    })
                    .collect();
                let name = match &**t {
                    Target::Addr(a) => self
                        .w
                        .a
                        .name_of(*a)
                        .map_or_else(|| format!("sub_{a:x}"), str::to_string),
                    Target::Expr(Expr::Opaque(n, v)) if v.is_empty() => n.clone(),
                    Target::Expr(e) => format!("({})", self.expr(e, 0)),
                };
                format!("{name}({})", args.join(", "))
            }
            Expr::Flags(_, a, b, _) => {
                format!("__compare({}, {})", self.expr(a, 1), self.expr(b, 1))
            }
            Expr::CondFlags(c, f, n) => format!(
                "__compare_if({}, {}, {n})",
                self.expr(c, 1),
                self.expr(f, 1)
            ),
            Expr::Cond(cc, f) => format!(
                "__flag_{}({})",
                format!("{cc:?}").to_lowercase(),
                self.expr(f, 1)
            ),
            Expr::Opaque(n, v) if v.is_empty() => n.clone(),
            Expr::Opaque(n, v) => {
                let v: Vec<String> = v.iter().map(|a| self.expr(a, 1)).collect();
                format!("{n}({})", v.join(", "))
            }
        }
    }

    fn binary(&self, op: Op, a: &Expr, b: &Expr, size: u8, prec: u8) -> String {
        if op == Op::Add && self.w.typed {
            let whole = Expr::bin(op, a.clone(), b.clone(), size);
            if let Some(acc) = self.w.address_of(&whole) {
                // An array member decays to a pointer to its first element.
                let array = acc
                    .ty
                    .as_ref()
                    .is_some_and(|t| matches!(self.w.lib().resolve(t), Type::Array(..)));
                let t = self.render(&acc);
                if array {
                    return t;
                }
                let t = format!("&{t}");
                return if prec > 12 { format!("({t})") } else { t };
            }
        }
        if matches!(op, Op::Add | Op::Sub) && self.w.typed {
            if let Some(text) = self.pointer_arithmetic(op, a, b, size) {
                return if prec > 10 { format!("({text})") } else { text };
            }
        }
        if let (true, Expr::Const(c), true) = (op.is_compare(), b, self.w.typed) {
            if let Some(n) = self
                .w
                .etype(a)
                .and_then(|t| self.w.enumerator(&t, *c, size))
            {
                let p = if matches!(op, Op::Eq | Op::Ne) { 7 } else { 8 };
                let text = format!("{} {} {n}", self.expr(a, p), op.symbol());
                return if p < prec { format!("({text})") } else { text };
            }
        }
        let p = match op {
            Op::LOr => 2,
            Op::LAnd => 3,
            Op::Or => 4,
            Op::Xor => 5,
            Op::And => 6,
            Op::Eq | Op::Ne => 7,
            Op::SLt | Op::SLe | Op::SGt | Op::SGe | Op::ULt | Op::ULe | Op::UGt | Op::UGe => 8,
            Op::Shl | Op::Shr | Op::Sar => 9,
            Op::Add | Op::Sub | Op::FAdd | Op::FSub => 10,
            _ => 11,
        };
        let shift = matches!(op, Op::Shl | Op::Shr | Op::Sar);
        // C promotes narrow operands to int, so equality on them has to agree
        // on signedness too.
        let sign = match op {
            Op::SLt | Op::SLe | Op::SGt | Op::SGe | Op::SDiv | Op::SRem | Op::Sar => Some(true),
            Op::ULt | Op::ULe | Op::UGt | Op::UGe | Op::UDiv | Op::URem | Op::Shr => Some(false),
            Op::Eq | Op::Ne if size < 4 => Some(false),
            _ => None,
        };
        if matches!(op, Op::LAnd | Op::LOr) {
            let s = format!(
                "{} {} {}",
                self.expr(a, p),
                op.symbol(),
                self.expr(b, p + 1)
            );
            return if p < prec { format!("({s})") } else { s };
        }
        let mut left = self.want(a, size, sign, p);
        // Two 32-bit operands of a 64-bit operation would be computed in 32.
        let (ta, tb) = (self.ty(a).0, self.ty(b).0);
        if size == 8 && (1..8).contains(&ta) && (shift || tb < 8) && !op.is_compare() {
            left = format!("({}){}", int_type(8, false), self.want(a, size, None, 12));
        }
        let text = match (op, b) {
            (Op::Add, Expr::Const(c)) if small_negative(*c, size).is_some() => {
                format!("{left} - {}", number(small_negative(*c, size).unwrap_or(0)))
            }
            (_, Expr::Const(c @ 0x20..=0x7e)) if op.is_compare() && self.w.size_of(a) == 1 => {
                format!("{left} {} {:?}", op.symbol(), *c as u8 as char)
            }
            (Op::And | Op::Or | Op::Xor, Expr::Const(c)) => {
                format!("{left} {} {}", op.symbol(), number(*c))
            }
            (_, Expr::Const(c))
                if !op.is_compare()
                    && !shift
                    && size == self.w.lifter.word()
                    && self.w.a.image.region(*c).is_some()
                    && *c >= 0x1000 =>
            {
                // Byte arithmetic on an object's address.
                let t = int_type(size, true);
                format!("{left} {} ({t}){}", op.symbol(), self.constant(*c, size))
            }
            _ if shift => format!("{left} {} {}", op.symbol(), self.expr(b, p + 1)),
            _ => format!("{left} {} {}", op.symbol(), self.want(b, size, sign, p + 1)),
        };
        // Arithmetic narrower than int has to wrap explicitly.
        if size < 4 && !op.is_compare() && !matches!(op, Op::FAdd | Op::FSub | Op::FMul | Op::FDiv)
        {
            return format!("({})({text})", int_type(size, false));
        }
        if p < prec {
            format!("({text})")
        } else {
            text
        }
    }
}

/// The magnitude, if `v` is a small negative number at this width.
fn small_negative(v: u64, size: u8) -> Option<u64> {
    let s = match size {
        1 => v as u8 as i8 as i64,
        2 => v as u16 as i16 as i64,
        4 => v as u32 as i32 as i64,
        _ => v as i64,
    };
    (s < 0 && s > -0x10000 && v > 0xff).then(|| s.unsigned_abs())
}

fn number(v: u64) -> String {
    if v < 10 {
        v.to_string()
    } else {
        format!("0x{v:x}")
    }
}

/// Every call a function makes with its arguments as text, in address order.
pub fn calls(a: &Analysis, f: &Function) -> Vec<(u64, String, Vec<String>)> {
    if f.blocks.is_empty()
        || f.blocks.len() > MAX_BLOCKS
        || !f
            .refs
            .iter()
            .any(|r| matches!(r.kind, RefKind::Call | RefKind::TailCall))
    {
        return Vec::new();
    }
    let mut w = Work::new(a, f, 0);
    w.build();
    w.resolve_memory();
    w.dead_code();
    w.rename();
    w.fold();
    let p = Printer {
        w: &w,
        out: Vec::new(),
        labels: BTreeSet::new(),
        used: Default::default(),
        fields: Vec::new(),
    };
    let mut out = Vec::new();
    for s in w.nodes.iter().flat_map(|n| &n.stmts) {
        each_expr(&s.kind, &mut |e| {
            e.walk(&mut |e| {
                if let Expr::Call(t, args) = e {
                    let name = match &**t {
                        Target::Addr(x) => a
                            .name_of(*x)
                            .map_or_else(|| format!("sub_{x:x}"), str::to_string),
                        Target::Expr(e) => p.expr(e, 0),
                    };
                    out.push((s.addr, name, args.iter().map(|a| p.expr(a, 1)).collect()));
                }
            })
        });
    }
    out.sort_by_key(|c| c.0);
    out
}

#[cfg(test)]
mod abi_tests {
    use super::*;

    #[test]
    fn conventions_come_from_ghidras_cspecs() {
        // Ghidra's .cspec gives the same conventions the tables write out.
        for arch in [Arch::X86_64, Arch::X86, Arch::AArch64] {
            for format in [Format::Elf, Format::Pe, Format::MachO] {
                let c = crate::spec::abi::of(arch, format).expect("bundled cspec");
                let t = abi_table(arch, format);
                assert_eq!(
                    (c.args.as_slice(), c.saved.as_slice(), c.args.is_empty()),
                    (t.args, t.saved, t.stack),
                    "{arch:?} {format:?}"
                );
            }
        }
    }
}
