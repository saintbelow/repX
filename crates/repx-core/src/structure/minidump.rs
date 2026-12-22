//! Windows minidumps: the stream directory and the streams an analyst
//! reads first: system information, threads with their registers, modules
//! with versions and PDB records, memory ranges and the exception.

use super::{date, hex, le16, le32, le64, printable, Node, MAX_ITEMS};

const MDMP: u64 = super::masked(b"MDMP");

pub fn is_minidump(b: &[u8]) -> bool {
    super::has_magic(b, 0, MDMP, 4)
}

fn string(b: &[u8], rva: u32) -> String {
    let n = le32(b, rva as usize).unwrap_or(0) as usize / 2;
    printable(&super::utf16n(b, rva as usize + 4, n.min(4096)).unwrap_or_default())
}

fn stream_name(t: u32) -> &'static str {
    match t {
        3 => "ThreadList",
        4 => "ModuleList",
        5 => "MemoryList",
        6 => "Exception",
        7 => "SystemInfo",
        8 => "ThreadExList",
        9 => "Memory64List",
        10 => "CommentA",
        11 => "CommentW",
        12 => "HandleData",
        13 => "FunctionTable",
        14 => "UnloadedModuleList",
        15 => "MiscInfo",
        16 => "MemoryInfoList",
        17 => "ThreadInfoList",
        18 => "HandleOperationList",
        19 => "Token",
        21 => "SystemMemoryInfo",
        22 => "ProcessVmCounters",
        24 => "ThreadNames",
        _ => "stream",
    }
}

/// The x64 CONTEXT's general registers.
fn context_x64(b: &[u8], at: usize, n: &mut Node) {
    let names = [
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12",
        "r13", "r14", "r15", "rip",
    ];
    for (k, r) in names.iter().enumerate() {
        if let Some(v) = le64(b, at + 120 + 8 * k) {
            n.add(*r, hex(v));
        }
    }
    if let Some(f) = le32(b, at + 68) {
        n.add("eflags", hex(f));
    }
}

/// The x86 CONTEXT's general registers.
fn context_x86(b: &[u8], at: usize, n: &mut Node) {
    for (r, o) in [
        ("edi", 156),
        ("esi", 160),
        ("ebx", 164),
        ("edx", 168),
        ("ecx", 172),
        ("eax", 176),
        ("ebp", 180),
        ("eip", 184),
        ("eflags", 192),
        ("esp", 196),
    ] {
        if let Some(v) = le32(b, at + o) {
            n.add(r, hex(v));
        }
    }
}

fn exception_name(c: u32) -> &'static str {
    match c {
        0x8000_0003 => "breakpoint",
        0x8000_0004 => "single step",
        0xc000_0005 => "access violation",
        0xc000_001d => "illegal instruction",
        0xc000_0094 => "integer divide by zero",
        0xc000_00fd => "stack overflow",
        0xc000_0409 => "stack buffer overrun",
        0xc000_0374 => "heap corruption",
        0xe06d_7363 => "C++ exception",
        _ => "exception",
    }
}

/// The structure of a minidump.
pub fn structure(b: &[u8]) -> Node {
    let g = |o: usize| le32(b, o).unwrap_or(0);
    let mut root = Node::field("Windows minidump", "").at(0, b.len());
    let mut h = Node::new("Header").at(0, 32);
    h.add_at(
        "Version",
        format!("0x{:x}, implementation 0x{:x}", g(4) & 0xffff, g(4) >> 16),
        4,
        4,
    );
    h.add_at("Streams", g(8).to_string(), 8, 4);
    h.add_at("TimeDateStamp", date(g(20) as u64), 20, 4);
    h.add_at("Flags", hex(le64(b, 24).unwrap_or(0)), 24, 8);
    root.push(h);
    let (n, dir) = (g(8) as usize, g(12) as usize);
    let mut arch = 9u16;
    // System info first: the registers' layout depends on the CPU.
    for k in 0..n.min(256) {
        if g(dir + 12 * k) == 7 {
            arch = le16(b, g(dir + 12 * k + 8) as usize).unwrap_or(9);
        }
    }
    let mut d = Node::field("Streams", n.to_string()).at(dir, 12 * n);
    for k in 0..n.min(256) {
        let e = dir + 12 * k;
        let (ty, size, rva) = (g(e), g(e + 4) as usize, g(e + 8) as usize);
        let mut s = Node::field(stream_name(ty), format!("{size} bytes")).at(rva, size);
        match ty {
            7 => {
                let a = le16(b, rva).unwrap_or(0);
                s.value = format!(
                    "{}, Windows {}.{} build {}, {} processors",
                    match a {
                        0 => "x86",
                        5 => "ARM",
                        9 => "x64",
                        12 => "ARM64",
                        _ => "other CPU",
                    },
                    g(rva + 8),
                    g(rva + 12),
                    g(rva + 16),
                    b.get(rva + 6).copied().unwrap_or(0)
                );
                s.add("Service pack", string(b, g(rva + 24)));
            }
            3 => {
                let count = g(rva) as usize;
                s.value = format!("{count} threads");
                for t in 0..count.min(MAX_ITEMS) {
                    let o = rva + 4 + 48 * t;
                    let mut x = Node::field(format!("Thread {}", g(o)), "").at(o, 48);
                    x.add("TEB", hex(le64(b, o + 16).unwrap_or(0)));
                    x.add(
                        "Stack",
                        format!("0x{:x}, {} bytes", le64(b, o + 24).unwrap_or(0), g(o + 32)),
                    );
                    let ctx = g(o + 44) as usize;
                    if arch == 9 {
                        context_x64(b, ctx, &mut x);
                    } else if arch == 0 {
                        context_x86(b, ctx, &mut x);
                    }
                    x.value = x
                        .get(if arch == 9 { "rip" } else { "eip" })
                        .map(|r| format!("at {}", r.value))
                        .unwrap_or_default();
                    s.push(x);
                }
            }
            4 => {
                let count = g(rva) as usize;
                s.value = format!("{count} modules");
                for m in 0..count.min(MAX_ITEMS) {
                    let o = rva + 4 + 108 * m;
                    let base = le64(b, o).unwrap_or(0);
                    let mut x = Node::field(
                        string(b, g(o + 20)),
                        format!("0x{base:x}, {} bytes", g(o + 8)),
                    )
                    .at(o, 108);
                    x.add("TimeDateStamp", date(g(o + 16) as u64));
                    if g(o + 24) == 0xfeef_04bd {
                        let (ms, ls) = (g(o + 32), g(o + 36));
                        x.add(
                            "File version",
                            format!("{}.{}.{}.{}", ms >> 16, ms & 0xffff, ls >> 16, ls & 0xffff),
                        );
                    }
                    let (cvs, cva) = (g(o + 76) as usize, g(o + 80) as usize);
                    if cvs > 0 {
                        let cv = super::pe::codeview(b, cva, cvs);
                        x.push(cv);
                    }
                    s.push(x);
                }
            }
            5 => {
                let count = g(rva) as usize;
                s.value = format!("{count} ranges");
                for m in 0..count.min(MAX_ITEMS) {
                    let o = rva + 4 + 16 * m;
                    s.push(
                        Node::field(
                            format!("0x{:x}", le64(b, o).unwrap_or(0)),
                            format!("{} bytes", g(o + 8)),
                        )
                        .at(g(o + 12) as usize, g(o + 8) as usize),
                    );
                }
            }
            9 => {
                let count = le64(b, rva).unwrap_or(0) as usize;
                let mut data = le64(b, rva + 8).unwrap_or(0);
                s.value = format!("{count} ranges");
                for m in 0..count.min(MAX_ITEMS) {
                    let o = rva + 16 + 16 * m;
                    let size = le64(b, o + 8).unwrap_or(0);
                    s.push(
                        Node::field(
                            format!("0x{:x}", le64(b, o).unwrap_or(0)),
                            format!("{size} bytes"),
                        )
                        .at(data, size),
                    );
                    data = data.saturating_add(size);
                }
            }
            6 => {
                let code = g(rva + 8);
                s.value = format!(
                    "0x{code:08x} ({}) at 0x{:x} in thread {}",
                    exception_name(code),
                    le64(b, rva + 24).unwrap_or(0),
                    g(rva)
                );
                let np = g(rva + 32).min(15) as usize;
                let params: Vec<String> = (0..np)
                    .map(|k| hex(le64(b, rva + 40 + 8 * k).unwrap_or(0)))
                    .collect();
                if !params.is_empty() {
                    s.add("Parameters", params.join(", "));
                }
                if code == 0xc000_0005 && np >= 2 {
                    let what = match le64(b, rva + 40).unwrap_or(9) {
                        0 => "reading",
                        1 => "writing",
                        8 => "executing",
                        _ => "touching",
                    };
                    s.add(
                        "Access",
                        format!("{what} 0x{:x}", le64(b, rva + 48).unwrap_or(0)),
                    );
                }
            }
            _ => {}
        }
        d.push(s);
    }
    root.value = d
        .children
        .iter()
        .find(|s| s.name == "Exception")
        .map(|s| s.value.clone())
        .unwrap_or_else(|| format!("{n} streams"));
    root.push(d);
    root
}
