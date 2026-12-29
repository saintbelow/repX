//! Mach-O: the header and load commands, chained fixups and dyld info
//! opcodes (rebase, bind, lazy and weak), the export trie, function starts,
//! data in code, the symbol table, the code signature (code directory with
//! every page hash checked, requirements, entitlements, CMS), and the
//! Objective-C and Swift metadata through [`super::objc`].

use super::{bytes, cstr, flags, hex, hexdump, printable, uleb, Node, MAX_ITEMS};
use std::collections::BTreeMap;

#[derive(Clone, Debug)]
pub(crate) struct Sect {
    pub seg: String,
    pub name: String,
    pub addr: u64,
    pub size: u64,
    pub offset: u32,
    pub flags: u32,
}

#[derive(Clone, Debug)]
pub(crate) struct Seg {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub sections: Vec<Sect>,
}

/// A fixup: what the loader writes at an address.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Fix {
    Rebase(u64),
    Bind(String, i64),
}

impl std::fmt::Display for Fix {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Fix::Rebase(t) => write!(f, "rebase 0x{t:x}"),
            Fix::Bind(name, 0) => write!(f, "bind {name}"),
            Fix::Bind(name, add) => write!(f, "bind {name} + {add}"),
        }
    }
}

/// One thin image, with its address map.
pub(crate) struct Mo<'a> {
    /// The image, from its mach_header (a slice of a fat file).
    pub b: &'a [u8],
    pub be: bool,
    pub w64: bool,
    pub cputype: u32,
    pub filetype: u32,
    pub segs: Vec<Seg>,
    pub dylibs: Vec<String>,
    /// (cmd, offset, size) of every load command.
    pub cmds: Vec<(u32, usize, usize)>,
    pub fixes: BTreeMap<u64, Fix>,
}

impl<'a> Mo<'a> {
    pub fn u16(&self, o: usize) -> Option<u16> {
        if self.be {
            super::be16(self.b, o)
        } else {
            super::le16(self.b, o)
        }
    }
    pub fn u32(&self, o: usize) -> Option<u32> {
        if self.be {
            super::be32(self.b, o)
        } else {
            super::le32(self.b, o)
        }
    }
    pub fn u64(&self, o: usize) -> Option<u64> {
        if self.be {
            super::be64(self.b, o)
        } else {
            super::le64(self.b, o)
        }
    }

    /// The file offset (in this image) of a virtual address.
    pub fn off(&self, a: u64) -> Option<usize> {
        let s = self
            .segs
            .iter()
            .find(|s| a >= s.vmaddr && a - s.vmaddr < s.filesize)?;
        usize::try_from(s.fileoff.checked_add(a - s.vmaddr)?)
            .ok()
            .filter(|&o| o < self.b.len())
    }

    /// The address `__TEXT` starts at: what offsets in fixups count from.
    pub fn base(&self) -> u64 {
        self.segs
            .iter()
            .find(|s| s.name == "__TEXT")
            .map_or(0, |s| s.vmaddr)
    }

    pub fn section(&self, seg: &str, name: &str) -> Option<&Sect> {
        self.segs
            .iter()
            .flat_map(|s| &s.sections)
            .find(|s| s.name == name && (seg.is_empty() || s.seg == seg))
    }

    /// The pointer stored at an address, with fixups applied: a rebased
    /// address, an imported symbol's name, or the raw value.
    pub fn ptr(&self, a: u64) -> Option<Target> {
        match self.fixes.get(&a) {
            Some(Fix::Rebase(t)) => Some(Target::Addr(*t)),
            Some(Fix::Bind(n, _)) => Some(Target::Import(n.clone())),
            None => {
                let o = self.off(a)?;
                let v = if self.w64 {
                    self.u64(o)?
                } else {
                    self.u32(o)? as u64
                };
                Some(Target::Addr(v))
            }
        }
    }

    pub fn ptr_addr(&self, a: u64) -> Option<u64> {
        match self.ptr(a)? {
            Target::Addr(v) => Some(v),
            Target::Import(_) => None,
        }
    }

    pub fn str_at(&self, a: u64) -> Option<String> {
        cstr(self.b, self.off(a)?, 1024).map(|s| printable(&s))
    }

    pub fn word(&self) -> u64 {
        if self.w64 {
            8
        } else {
            4
        }
    }

    /// The section an address falls in, as "__DATA,__data".
    pub fn where_is(&self, a: u64) -> String {
        self.segs
            .iter()
            .flat_map(|s| &s.sections)
            .find(|s| a >= s.addr && a - s.addr < s.size)
            .map(|s| format!("{},{}", s.seg, s.name))
            .unwrap_or_default()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Target {
    Addr(u64),
    Import(String),
}

const MH_FLAGS: &[(u64, &str)] = &[
    (0x1, "NOUNDEFS"),
    (0x2, "INCRLINK"),
    (0x4, "DYLDLINK"),
    (0x8, "BINDATLOAD"),
    (0x10, "PREBOUND"),
    (0x20, "SPLIT_SEGS"),
    (0x80, "TWOLEVEL"),
    (0x100, "FORCE_FLAT"),
    (0x200, "NOMULTIDEFS"),
    (0x400, "NOFIXPREBINDING"),
    (0x800, "PREBINDABLE"),
    (0x1000, "ALLMODSBOUND"),
    (0x2000, "SUBSECTIONS_VIA_SYMBOLS"),
    (0x4000, "CANONICAL"),
    (0x8000, "WEAK_DEFINES"),
    (0x10000, "BINDS_TO_WEAK"),
    (0x20000, "ALLOW_STACK_EXECUTION"),
    (0x40000, "ROOT_SAFE"),
    (0x80000, "SETUID_SAFE"),
    (0x100000, "NO_REEXPORTED_DYLIBS"),
    (0x200000, "PIE"),
    (0x400000, "DEAD_STRIPPABLE_DYLIB"),
    (0x800000, "HAS_TLV_DESCRIPTORS"),
    (0x1000000, "NO_HEAP_EXECUTION"),
    (0x2000000, "APP_EXTENSION_SAFE"),
    (0x4000000, "NLIST_OUTOFSYNC_WITH_DYLDINFO"),
    (0x8000000, "SIM_SUPPORT"),
    (0x80000000, "DYLIB_IN_CACHE"),
];

fn cpu_name(t: u32) -> &'static str {
    match t {
        7 => "i386",
        0x0100_0007 => "x86-64",
        12 => "ARM",
        0x0100_000c => "arm64",
        0x0200_000c => "arm64_32",
        18 => "PowerPC",
        0x0100_0012 => "PowerPC64",
        _ => "unknown",
    }
}

fn file_type(t: u32) -> &'static str {
    match t {
        1 => "object",
        2 => "executable",
        3 => "fixed VM library",
        4 => "core",
        5 => "preloaded executable",
        6 => "dynamic library",
        7 => "dynamic linker",
        8 => "bundle",
        9 => "dynamic library stub",
        10 => "debug symbols (dSYM)",
        11 => "kernel extension",
        12 => "file set",
        _ => "unknown",
    }
}

pub fn cmd_name(c: u32) -> String {
    let n = match c & 0x7fff_ffff {
        0x1 => "LC_SEGMENT",
        0x2 => "LC_SYMTAB",
        0x4 => "LC_THREAD",
        0x5 => "LC_UNIXTHREAD",
        0xb => "LC_DYSYMTAB",
        0xc => "LC_LOAD_DYLIB",
        0xd => "LC_ID_DYLIB",
        0xe => "LC_LOAD_DYLINKER",
        0xf => "LC_ID_DYLINKER",
        0x11 => "LC_ROUTINES",
        0x12 => "LC_SUB_FRAMEWORK",
        0x14 => "LC_SUB_CLIENT",
        0x18 => "LC_LOAD_WEAK_DYLIB",
        0x19 => "LC_SEGMENT_64",
        0x1a => "LC_ROUTINES_64",
        0x1b => "LC_UUID",
        0x1c => "LC_RPATH",
        0x1d => "LC_CODE_SIGNATURE",
        0x1e => "LC_SEGMENT_SPLIT_INFO",
        0x1f => "LC_REEXPORT_DYLIB",
        0x20 => "LC_LAZY_LOAD_DYLIB",
        0x21 => "LC_ENCRYPTION_INFO",
        0x22 => "LC_DYLD_INFO",
        0x23 => "LC_LOAD_UPWARD_DYLIB",
        0x24 => "LC_VERSION_MIN_MACOSX",
        0x25 => "LC_VERSION_MIN_IPHONEOS",
        0x26 => "LC_FUNCTION_STARTS",
        0x27 => "LC_DYLD_ENVIRONMENT",
        0x28 => "LC_MAIN",
        0x29 => "LC_DATA_IN_CODE",
        0x2a => "LC_SOURCE_VERSION",
        0x2b => "LC_DYLIB_CODE_SIGN_DRS",
        0x2c => "LC_ENCRYPTION_INFO_64",
        0x2d => "LC_LINKER_OPTION",
        0x2e => "LC_LINKER_OPTIMIZATION_HINT",
        0x2f => "LC_VERSION_MIN_TVOS",
        0x30 => "LC_VERSION_MIN_WATCHOS",
        0x31 => "LC_NOTE",
        0x32 => "LC_BUILD_VERSION",
        0x33 => "LC_DYLD_EXPORTS_TRIE",
        0x34 => "LC_DYLD_CHAINED_FIXUPS",
        0x35 => "LC_FILESET_ENTRY",
        0x36 => "LC_ATOM_INFO",
        _ => return format!("0x{c:x}"),
    };
    let mut s = n.to_string();
    if c & 0x8000_0000 != 0
        && !matches!(
            c,
            0x8000_0018
                | 0x8000_001c
                | 0x8000_001f
                | 0x8000_0022
                | 0x8000_0023
                | 0x8000_0028
                | 0x8000_0033
                | 0x8000_0034
                | 0x8000_0035
        )
    {
        s.push_str(" (required)");
    }
    s
}

fn platform(p: u32) -> &'static str {
    match p {
        1 => "macOS",
        2 => "iOS",
        3 => "tvOS",
        4 => "watchOS",
        5 => "bridgeOS",
        6 => "Mac Catalyst",
        7 => "iOS simulator",
        8 => "tvOS simulator",
        9 => "watchOS simulator",
        10 => "DriverKit",
        11 => "visionOS",
        12 => "visionOS simulator",
        _ => "unknown",
    }
}

fn version(v: u32) -> String {
    format!("{}.{}.{}", v >> 16, v >> 8 & 0xff, v & 0xff)
}

/// Read the header and load commands of the image at the start of `b`.
pub(crate) fn open(b: &[u8]) -> Option<Mo<'_>> {
    let magic = super::be32(b, 0)?;
    let (be, w64) = match magic {
        0xfeed_face => (true, false),
        0xfeed_facf => (true, true),
        0xcefa_edfe => (false, false),
        0xcffa_edfe => (false, true),
        _ => return None,
    };
    let mut m = Mo {
        b,
        be,
        w64,
        cputype: 0,
        filetype: 0,
        segs: Vec::new(),
        dylibs: Vec::new(),
        cmds: Vec::new(),
        fixes: BTreeMap::new(),
    };
    m.cputype = m.u32(4)?;
    m.filetype = m.u32(12)?;
    let ncmds = m.u32(16)?.min(10_000);
    let mut at = if w64 { 32 } else { 28 };
    for _ in 0..ncmds {
        let (Some(cmd), Some(size)) = (m.u32(at), m.u32(at + 4)) else {
            break;
        };
        let size = size as usize;
        if size < 8 || at + size > b.len() {
            m.cmds.push((cmd, at, size.min(b.len() - at)));
            break;
        }
        m.cmds.push((cmd, at, size));
        match cmd {
            0x19 | 0x1 => {
                let w = cmd == 0x19;
                let word = |o: usize| {
                    if w {
                        m.u64(o)
                    } else {
                        m.u32(o).map(u64::from)
                    }
                };
                let name = super::cstr(b, at + 8, 16).unwrap_or_default();
                let ws = if w { 8 } else { 4 };
                let v = at + 24;
                let mut seg = Seg {
                    name: printable(&name),
                    vmaddr: word(v).unwrap_or(0),
                    vmsize: word(v + ws).unwrap_or(0),
                    fileoff: word(v + 2 * ws).unwrap_or(0),
                    filesize: word(v + 3 * ws).unwrap_or(0),
                    sections: Vec::new(),
                };
                let nsects = m.u32(v + 4 * ws + 8).unwrap_or(0) as usize;
                let mut s = v + 4 * ws + 16;
                let ssize = if w { 80 } else { 68 };
                for _ in 0..nsects.min(256) {
                    if s + ssize > at + size {
                        break;
                    }
                    let sn = super::cstr(b, s, 16).unwrap_or_default();
                    let sg = super::cstr(b, s + 16, 16).unwrap_or_default();
                    let (addr, sz, rest) = if w {
                        (m.u64(s + 32), m.u64(s + 40), s + 48)
                    } else {
                        (
                            m.u32(s + 32).map(u64::from),
                            m.u32(s + 36).map(u64::from),
                            s + 40,
                        )
                    };
                    seg.sections.push(Sect {
                        seg: printable(&sg),
                        name: printable(&sn),
                        addr: addr.unwrap_or(0),
                        size: sz.unwrap_or(0),
                        offset: m.u32(rest).unwrap_or(0),
                        flags: m.u32(rest + 16).unwrap_or(0),
                    });
                    s += ssize;
                }
                m.segs.push(seg);
            }
            0xc | 0x8000_0018 | 0x8000_001f | 0x20 | 0x8000_0023 => {
                let o = m.u32(at + 8).unwrap_or(0) as usize;
                m.dylibs.push(
                    cstr(b, at + o, size.saturating_sub(o))
                        .map(|s| printable(&s))
                        .unwrap_or_default(),
                );
            }
            _ => {}
        }
        at += size;
    }
    Some(m)
}

/// What the loader writes into a thin image, and where: rebased pointers, and
/// the slots it binds to symbols of other images.
pub(crate) fn fixes(b: &[u8]) -> BTreeMap<u64, Fix> {
    let Some(mut m) = open(b) else {
        return BTreeMap::new();
    };
    fixups(&mut m);
    m.fixes
}

/// Every pointer the loader writes into a thin image, and what it writes.
pub fn pointers(b: &[u8]) -> Vec<(u64, String)> {
    let all = fixes(b).into_iter();
    all.map(|(a, f)| (a, f.to_string())).collect()
}

/// Read an image's fixups, in either form, into its address map.
fn fixups(m: &mut Mo) -> Option<Node> {
    let mut found = None;
    for (cmd, at, _) in m.cmds.clone() {
        match cmd {
            0x8000_0034 => {
                let (o, s) = (m.u32(at + 8).unwrap_or(0), m.u32(at + 12).unwrap_or(0));
                found = Some(chained_fixups(m, o as usize, s as usize));
            }
            0x22 | 0x8000_0022 => found = Some(dyld_info(m, at)),
            _ => {}
        }
    }
    found
}

/// The structure of a thin Mach-O.
pub fn structure(b: &[u8]) -> Node {
    let Some(mut m) = open(b) else {
        return Node::problem("Mach-O", "not a Mach-O image");
    };
    let mut root = Node::field(
        "Mach-O",
        format!(
            "{}-bit {} {}",
            if m.w64 { 64 } else { 32 },
            cpu_name(m.cputype),
            file_type(m.filetype)
        ),
    )
    .at(0, b.len());
    root.push(header(&m));
    root.push(load_commands(&m));
    // Fixups first: the metadata readers below need pointers resolved.
    if let Some(f) = fixups(&mut m) {
        root.push(f);
    }
    for &(cmd, at, _) in &m.cmds {
        let lin = || {
            (
                m.u32(at + 8).unwrap_or(0) as usize,
                m.u32(at + 12).unwrap_or(0) as usize,
            )
        };
        match cmd {
            0x8000_0033 => {
                let (o, s) = lin();
                root.push(exports(&m, o, s));
            }
            0x26 => {
                let (o, s) = lin();
                root.push(function_starts(&m, o, s));
            }
            0x29 => {
                let (o, s) = lin();
                root.push(data_in_code(&m, o, s));
            }
            0x2 => root.push(symtab(&m, at)),
            0x22 | 0x8000_0022 => {
                let (o, s) = (
                    m.u32(at + 40).unwrap_or(0) as usize,
                    m.u32(at + 44).unwrap_or(0) as usize,
                );
                if s > 0 {
                    root.push(exports(&m, o, s));
                }
            }
            0x1d => {
                let (o, s) = lin();
                root.push(code_signature(&m, o, s));
            }
            _ => {}
        }
    }
    if let Some(o) = super::objc::objc(&m) {
        root.push(o);
    }
    if let Some(s) = super::objc::swift(&m) {
        root.push(s);
    }
    root
}

/// A universal binary: its slice table, and each slice's structure.
pub fn fat_structure(b: &[u8]) -> Node {
    let mut root = Node::field("Universal Mach-O", "").at(0, b.len());
    let wide = super::be32(b, 0) == Some(0xcafe_babf);
    let n = super::be32(b, 4).unwrap_or(0).min(64) as usize;
    let each = if wide { 32 } else { 20 };
    for i in 0..n {
        let o = 8 + i * each;
        let (Some(cpu), Some(off), Some(size)) = (
            super::be32(b, o),
            if wide {
                super::be64(b, o + 8)
            } else {
                super::be32(b, o + 8).map(u64::from)
            },
            if wide {
                super::be64(b, o + 16)
            } else {
                super::be32(b, o + 12).map(u64::from)
            },
        ) else {
            root.warn("Slice", "the table is cut short");
            break;
        };
        let start = usize::try_from(off).unwrap_or(usize::MAX);
        let end = start.saturating_add(usize::try_from(size).unwrap_or(usize::MAX));
        let mut s = Node::field(
            format!("Slice {i}"),
            format!("{} at 0x{off:x}, {size} bytes", cpu_name(cpu)),
        )
        .at(o, each);
        match b.get(start..end) {
            Some(img) => s.push(structure(img).at(start, end - start)),
            None => s.warn("Image", "runs past the end of the file"),
        }
        root.push(s);
    }
    root.value = format!("{n} slices");
    root
}

fn header(m: &Mo) -> Node {
    let mut n = Node::field("Header", "").at(0, if m.w64 { 32 } else { 28 });
    n.add_at("magic", hex(super::be32(m.b, 0).unwrap_or(0)), 0, 4);
    n.add_at(
        "cputype",
        format!("0x{:x} ({})", m.cputype, cpu_name(m.cputype)),
        4,
        4,
    );
    n.add_at("cpusubtype", hex(m.u32(8).unwrap_or(0)), 8, 4);
    n.add_at(
        "filetype",
        format!("{} ({})", m.filetype, file_type(m.filetype)),
        12,
        4,
    );
    n.add_at("ncmds", m.u32(16).unwrap_or(0).to_string(), 16, 4);
    n.add_at("sizeofcmds", m.u32(20).unwrap_or(0).to_string(), 20, 4);
    n.add_at(
        "flags",
        flags(m.u32(24).unwrap_or(0) as u64, MH_FLAGS),
        24,
        4,
    );
    n
}

fn load_commands(m: &Mo) -> Node {
    let mut n = Node::field("Load commands", format!("{}", m.cmds.len()));
    let mut seg_i = 0;
    for &(cmd, at, size) in &m.cmds {
        let mut c = Node::field(cmd_name(cmd), format!("{size} bytes")).at(at, size);
        let s = |o: usize| {
            let off = m.u32(at + o).unwrap_or(0) as usize;
            cstr(m.b, at + off, size.saturating_sub(off))
                .map(|x| printable(&x))
                .unwrap_or_default()
        };
        match cmd {
            0x19 | 0x1 => {
                if let Some(seg) = m.segs.get(seg_i) {
                    c.value = format!(
                        "{} 0x{:x}..0x{:x}",
                        seg.name,
                        seg.vmaddr,
                        seg.vmaddr.wrapping_add(seg.vmsize)
                    );
                    c.add(
                        "File",
                        format!("0x{:x}, {} bytes", seg.fileoff, seg.filesize),
                    );
                    for sec in &seg.sections {
                        c.add(
                            sec.name.clone(),
                            format!(
                                "0x{:x}, {} bytes, offset 0x{:x}, flags 0x{:x}",
                                sec.addr, sec.size, sec.offset, sec.flags
                            ),
                        );
                    }
                }
                seg_i += 1;
            }
            0xc | 0xd | 0x8000_0018 | 0x8000_001f | 0x20 | 0x8000_0023 => {
                c.value = s(8);
                c.add("Current version", version(m.u32(at + 16).unwrap_or(0)));
                c.add(
                    "Compatibility version",
                    version(m.u32(at + 20).unwrap_or(0)),
                );
            }
            0xe | 0xf | 0x27 => c.value = s(8),
            0x8000_001c => c.value = s(8),
            0x1b => {
                c.value = bytes(m.b, at + 8, 16)
                    .map(|u| {
                        let h: String = u.iter().map(|x| format!("{x:02X}")).collect();
                        format!(
                            "{}-{}-{}-{}-{}",
                            &h[..8],
                            &h[8..12],
                            &h[12..16],
                            &h[16..20],
                            &h[20..]
                        )
                    })
                    .unwrap_or_default()
            }
            0x8000_0028 => {
                c.value = format!("entry at file offset 0x{:x}", m.u64(at + 8).unwrap_or(0));
                c.add("Stack size", m.u64(at + 16).unwrap_or(0).to_string());
            }
            0x32 => {
                c.value = format!(
                    "{} {}, SDK {}",
                    platform(m.u32(at + 8).unwrap_or(0)),
                    version(m.u32(at + 12).unwrap_or(0)),
                    version(m.u32(at + 16).unwrap_or(0))
                );
                let nt = m.u32(at + 20).unwrap_or(0).min(16) as usize;
                for k in 0..nt {
                    let tool = match m.u32(at + 24 + 8 * k).unwrap_or(0) {
                        1 => "clang",
                        2 => "swift",
                        3 => "ld",
                        4 => "lld",
                        _ => "tool",
                    };
                    c.add(tool, version(m.u32(at + 28 + 8 * k).unwrap_or(0)));
                }
            }
            0x24 | 0x25 | 0x2f | 0x30 => {
                c.value = format!(
                    "minimum {}, SDK {}",
                    version(m.u32(at + 8).unwrap_or(0)),
                    version(m.u32(at + 12).unwrap_or(0))
                )
            }
            0x2a => {
                let v = m.u64(at + 8).unwrap_or(0);
                c.value = format!(
                    "{}.{}.{}.{}.{}",
                    v >> 40,
                    v >> 30 & 0x3ff,
                    v >> 20 & 0x3ff,
                    v >> 10 & 0x3ff,
                    v & 0x3ff
                );
            }
            0x21 | 0x2c => {
                c.value = format!(
                    "{} bytes at 0x{:x}, {}",
                    m.u32(at + 12).unwrap_or(0),
                    m.u32(at + 8).unwrap_or(0),
                    if m.u32(at + 16).unwrap_or(0) != 0 {
                        "encrypted"
                    } else {
                        "not encrypted"
                    }
                )
            }
            0x2 => {
                c.value = format!(
                    "{} symbols at 0x{:x}, strings at 0x{:x}",
                    m.u32(at + 12).unwrap_or(0),
                    m.u32(at + 8).unwrap_or(0),
                    m.u32(at + 16).unwrap_or(0)
                )
            }
            0xb => {
                for (k, name) in [
                    "ilocalsym",
                    "nlocalsym",
                    "iextdefsym",
                    "nextdefsym",
                    "iundefsym",
                    "nundefsym",
                ]
                .iter()
                .enumerate()
                {
                    c.add(*name, m.u32(at + 8 + 4 * k).unwrap_or(0).to_string());
                }
                c.add("indirect symbols", m.u32(at + 60).unwrap_or(0).to_string());
            }
            0x1d | 0x26 | 0x29 | 0x1e | 0x8000_0033 | 0x8000_0034 | 0x2b | 0x2e | 0x36 => {
                c.value = format!(
                    "{} bytes at 0x{:x}",
                    m.u32(at + 12).unwrap_or(0),
                    m.u32(at + 8).unwrap_or(0)
                )
            }
            _ => {}
        }
        n.push(c);
    }
    n
}

fn ptr_format(f: u16) -> &'static str {
    match f {
        1 => "ARM64E",
        2 => "64",
        3 => "32",
        4 => "32_CACHE",
        5 => "32_FIRMWARE",
        6 => "64_OFFSET",
        7 => "ARM64E_KERNEL",
        8 => "64_KERNEL_CACHE",
        9 => "ARM64E_USERLAND",
        10 => "ARM64E_FIRMWARE",
        11 => "X86_64_KERNEL_CACHE",
        12 => "ARM64E_USERLAND24",
        _ => "unknown",
    }
}

fn lib_name(m: &Mo, ordinal: i64) -> String {
    match ordinal {
        0 => "this image".into(),
        -1 => "main executable".into(),
        -2 => "flat lookup".into(),
        -3 => "weak lookup".into(),
        n if n > 0 => m
            .dylibs
            .get(n as usize - 1)
            .map(|d| {
                // The leaf name, as dyld_info writes it.
                let leaf = d.rsplit('/').next().unwrap_or(d);
                leaf.split('.').next().unwrap_or(leaf).to_string()
            })
            .unwrap_or_else(|| format!("library {n}")),
        n => format!("special {n}"),
    }
}

/// LC_DYLD_CHAINED_FIXUPS: imports, starts per segment and page, and every
/// chain walked to the fixups it makes.
fn chained_fixups(m: &mut Mo, off: usize, size: usize) -> Node {
    let mut n = Node::field("Chained fixups", "").at(off, size);
    let b = m.b;
    let Some(d) = bytes(b, off, size) else {
        n.warn("Data", "outside the file");
        return n;
    };
    let le = |o: usize| super::le32(d, o).unwrap_or(0);
    let (version_, starts, imports_off, symbols_off, count, ifmt, sfmt) = (
        le(0),
        le(4) as usize,
        le(8) as usize,
        le(12) as usize,
        le(16) as usize,
        le(20),
        le(24),
    );
    n.add("fixups_version", version_.to_string());
    n.add(
        "imports_format",
        match ifmt {
            1 => "1 (DYLD_CHAINED_IMPORT)".into(),
            2 => "2 (DYLD_CHAINED_IMPORT_ADDEND)".into(),
            3 => "3 (DYLD_CHAINED_IMPORT_ADDEND64)".into(),
            x => x.to_string(),
        },
    );
    n.add(
        "symbols_format",
        if sfmt == 0 {
            "0 (plain)".into()
        } else {
            format!("{sfmt} (compressed)")
        },
    );
    // Imports.
    let mut imports: Vec<(String, i64)> = Vec::new();
    let mut inode = Node::field("Imports", count.to_string());
    for i in 0..count.min(100_000) {
        let (lib, weak, name_off, addend, step) = match ifmt {
            1 => {
                let v = le(imports_off + 4 * i);
                (
                    (v & 0xff) as u8 as i8 as i64,
                    v >> 8 & 1,
                    (v >> 9) as usize,
                    0i64,
                    4,
                )
            }
            2 => {
                let v = le(imports_off + 8 * i);
                (
                    (v & 0xff) as u8 as i8 as i64,
                    v >> 8 & 1,
                    (v >> 9) as usize,
                    le(imports_off + 8 * i + 4) as i32 as i64,
                    8,
                )
            }
            3 => {
                let v = super::le64(d, imports_off + 16 * i).unwrap_or(0);
                (
                    (v & 0xffff) as u16 as i16 as i64,
                    (v >> 16 & 1) as u32,
                    (v >> 32) as usize,
                    super::le64(d, imports_off + 16 * i + 8).unwrap_or(0) as i64,
                    16,
                )
            }
            _ => break,
        };
        let _ = step;
        let name = if sfmt == 0 {
            cstr(d, symbols_off.saturating_add(name_off), 1024)
                .map(|s| printable(&s))
                .unwrap_or_default()
        } else {
            format!("symbol {name_off}")
        };
        let full = format!("{}/{name}", lib_name(m, lib));
        if i < MAX_ITEMS {
            inode.add(
                format!("[{i}]"),
                format!("{full}{}", if weak != 0 { " (weak)" } else { "" }),
            );
        }
        imports.push((full, addend));
    }
    inode.capped(count);
    n.push(inode);
    // Starts in the image, then in each segment.
    let segs = le(starts) as usize;
    let mut snode = Node::field("Starts", format!("{segs} segments"));
    let mut fixes: Vec<(u64, Fix)> = Vec::new();
    let base = m.base();
    for s in 0..segs.min(64) {
        let so = le(starts + 4 + 4 * s) as usize;
        if so == 0 {
            continue;
        }
        let at = starts + so;
        let page_size = super::le16(d, at + 4).unwrap_or(0) as u64;
        let fmt = super::le16(d, at + 6).unwrap_or(0);
        let seg_off = super::le64(d, at + 8).unwrap_or(0);
        let pages = super::le16(d, at + 20).unwrap_or(0) as usize;
        let seg_name = m
            .segs
            .get(s)
            .map_or_else(|| format!("segment {s}"), |g| g.name.clone());
        let mut g = Node::field(
            seg_name,
            format!(
                "pointer format {fmt} ({}), {pages} pages of 0x{page_size:x}",
                ptr_format(fmt)
            ),
        );
        for p in 0..pages.min(65_536) {
            let start = super::le16(d, at + 22 + 2 * p).unwrap_or(0xffff);
            if start == 0xffff {
                continue;
            }
            if start & 0x8000 != 0 {
                g.warn(
                    format!("page {p}"),
                    "several chains (DYLD_CHAINED_PTR_START_MULTI); not walked",
                );
                continue;
            }
            g.add(format!("page {p}"), format!("chain starts at +0x{start:x}"));
            let mut addr = base
                .wrapping_add(seg_off)
                .wrapping_add(p as u64 * page_size)
                .wrapping_add(start as u64);
            for _ in 0..1_000_000 {
                let Some(o) = m.off(addr) else { break };
                let Some(v) = m.u64(o) else { break };
                let (fix, next, stride) = decode_chained(v, fmt, base, &imports);
                if let Some(f) = fix {
                    fixes.push((addr, f));
                }
                if next == 0 || fixes.len() >= 1_000_000 {
                    break;
                }
                addr = addr.wrapping_add(next * stride);
            }
        }
        snode.push(g);
    }
    n.push(snode);
    let mut list = Node::field("Fixups", fixes.len().to_string());
    for (a, f) in fixes.iter().take(MAX_ITEMS) {
        list.push(Node::field(format!("0x{a:x}"), fix_text(m, *a, f)));
    }
    list.capped(fixes.len());
    n.value = format!("{} imports, {} fixups", count, fixes.len());
    n.push(list);
    m.fixes.extend(fixes);
    n
}

fn fix_text(m: &Mo, a: u64, f: &Fix) -> String {
    let w = m.where_is(a);
    let w = if w.is_empty() {
        String::new()
    } else {
        format!("{w}: ")
    };
    format!("{w}{f}")
}

/// One chained pointer: its fixup, the next link, and the stride.
fn decode_chained(
    v: u64,
    fmt: u16,
    base: u64,
    imports: &[(String, i64)],
) -> (Option<Fix>, u64, u64) {
    let import = |i: u64, add: i64| {
        imports
            .get(i as usize)
            .map(|(n, a)| Fix::Bind(n.clone(), a.wrapping_add(add)))
            .unwrap_or_else(|| Fix::Bind(format!("import {i}"), add))
    };
    match fmt {
        2 | 6 => {
            let next = v >> 51 & 0xfff;
            let fix = if v >> 63 == 1 {
                import(v & 0xff_ffff, (v >> 24 & 0xff) as i64)
            } else {
                let target = v & 0xf_ffff_ffff;
                let high8 = (v >> 36 & 0xff) << 56;
                Fix::Rebase(
                    if fmt == 6 {
                        base.wrapping_add(target)
                    } else {
                        target
                    } | high8,
                )
            };
            (Some(fix), next, 4)
        }
        1 | 9 | 12 => {
            let next = v >> 51 & 0x7ff;
            let (auth, bind) = (v >> 63 == 1, v >> 62 & 1 == 1);
            let ord_mask = if fmt == 12 { 0xff_ffff } else { 0xffff };
            let fix = match (auth, bind) {
                (_, true) => {
                    let add = if auth {
                        0
                    } else {
                        // 19-bit signed addend.
                        ((v >> 32 & 0x7_ffff) << 45) as i64 >> 45
                    };
                    import(v & ord_mask, add)
                }
                (true, false) => Fix::Rebase(base.wrapping_add(v & 0xffff_ffff)),
                (false, false) => {
                    let target = v & 0x7ff_ffff_ffff;
                    let high8 = (v >> 43 & 0xff) << 56;
                    Fix::Rebase(
                        if fmt == 1 {
                            target
                        } else {
                            base.wrapping_add(target)
                        } | high8,
                    )
                }
            };
            (Some(fix), next, 8)
        }
        _ => (None, 0, 4),
    }
}

/// LC_DYLD_INFO(_ONLY): the rebase, bind, lazy-bind and weak-bind opcode
/// streams, run into the fixups they make.
fn dyld_info(m: &mut Mo, at: usize) -> Node {
    let f = |k: usize| m.u32(at + 8 + 4 * k).unwrap_or(0) as usize;
    let (ro, rs, bo, bs, wo, ws, lo, ls, eo, es) =
        (f(0), f(1), f(2), f(3), f(4), f(5), f(6), f(7), f(8), f(9));
    let mut n = Node::field("Dyld info", "").at(at, 48);
    let mut fixes = Vec::new();
    let rebases = rebase_ops(m, ro, rs);
    let mut r = Node::field("Rebase", format!("{} pointers", rebases.len())).at(ro, rs);
    for (k, (a, kind)) in rebases.iter().enumerate() {
        let word = |o: usize| {
            if m.w64 {
                m.u64(o)
            } else {
                m.u32(o).map(u64::from)
            }
        };
        let raw = m.off(*a).and_then(word).unwrap_or(0);
        if k < MAX_ITEMS {
            r.add(
                format!("0x{a:x}"),
                format!("{}: {kind}, holds 0x{raw:x}", m.where_is(*a)),
            );
        }
        fixes.push((*a, Fix::Rebase(raw)));
    }
    r.capped(rebases.len());
    n.push(r);
    for (title, o, s, lazy, weak) in [
        ("Bind", bo, bs, false, false),
        ("Weak bind", wo, ws, false, true),
        ("Lazy bind", lo, ls, true, false),
    ] {
        let binds = bind_ops(m, o, s, lazy, weak);
        let mut x = Node::field(title, format!("{} symbols", binds.len())).at(o, s);
        for (k, (a, lib, name, add, strong)) in binds.iter().enumerate() {
            if !*strong {
                fixes.push((*a, Fix::Bind(format!("{lib}/{name}"), *add)));
            }
            if k >= MAX_ITEMS {
                continue;
            }
            let label = if *strong {
                format!("{name} (strong definition)")
            } else if weak {
                format!("{}: {name}", m.where_is(*a))
            } else {
                format!("{}: {lib}/{name}", m.where_is(*a))
            };
            x.add(
                if *strong {
                    "strong".to_string()
                } else {
                    format!("0x{a:x}")
                },
                if *add != 0 {
                    format!("{label} + {add}")
                } else {
                    label
                },
            );
        }
        x.capped(binds.len());
        n.push(x);
    }
    n.value = format!(
        "{} rebases, {} binds",
        rebases.len(),
        fixes.len() - rebases.len()
    );
    let _ = (eo, es);
    m.fixes.extend(fixes);
    n
}

fn seg_addr(m: &Mo, seg: usize, off: u64) -> u64 {
    m.segs.get(seg).map_or(0, |s| s.vmaddr).wrapping_add(off)
}

fn rebase_ops(m: &Mo, off: usize, size: usize) -> Vec<(u64, &'static str)> {
    let mut out = Vec::new();
    let Some(d) = bytes(m.b, off, size) else {
        return out;
    };
    let (mut p, mut seg, mut addr, mut kind) = (0usize, 0usize, 0u64, "pointer");
    let w = m.word();
    let mut steps = 0;
    while p < d.len() && steps < 1_000_000 && out.len() < 1_000_000 {
        steps += 1;
        let op = d[p];
        p += 1;
        let imm = (op & 15) as u64;
        let mut u = || uleb(d, &mut p).unwrap_or(0);
        match op & 0xf0 {
            0x00 => break,
            0x10 => {
                kind = match imm {
                    1 => "pointer",
                    2 => "absolute 32",
                    3 => "PC-relative 32",
                    _ => "other",
                }
            }
            0x20 => {
                seg = imm as usize;
                addr = u();
            }
            0x30 => addr = addr.wrapping_add(u()),
            0x40 => addr = addr.wrapping_add(imm * w),
            0x50 | 0x60 => {
                let times = if op & 0xf0 == 0x50 { imm } else { u() };
                for _ in 0..times.min(1_000_000) {
                    out.push((seg_addr(m, seg, addr), kind));
                    addr = addr.wrapping_add(w);
                }
            }
            0x70 => {
                out.push((seg_addr(m, seg, addr), kind));
                addr = addr.wrapping_add(w).wrapping_add(u());
            }
            0x80 => {
                let times = u();
                let skip = u();
                for _ in 0..times.min(1_000_000) {
                    out.push((seg_addr(m, seg, addr), kind));
                    addr = addr.wrapping_add(w).wrapping_add(skip);
                }
            }
            _ => break,
        }
    }
    out
}

/// (address, library, symbol, addend, a strong-definition marker).
type Bound = (u64, String, String, i64, bool);

fn bind_ops(m: &Mo, off: usize, size: usize, lazy: bool, weak: bool) -> Vec<Bound> {
    let mut out = Vec::new();
    let Some(d) = bytes(m.b, off, size) else {
        return out;
    };
    let (mut p, mut seg, mut addr, mut ord, mut name, mut add) =
        (0usize, 0usize, 0u64, 0i64, String::new(), 0i64);
    let w = m.word();
    let mut steps = 0;
    while p < d.len() && steps < 1_000_000 && out.len() < 1_000_000 {
        steps += 1;
        let op = d[p];
        p += 1;
        let imm = (op & 15) as u64;
        match op & 0xf0 {
            0x00 => {
                if !lazy {
                    break;
                }
            }
            0x10 => ord = imm as i64,
            0x20 => ord = uleb(d, &mut p).unwrap_or(0) as i64,
            0x30 => {
                ord = if imm == 0 {
                    0
                } else {
                    (imm | 0xf0) as u8 as i8 as i64
                }
            }
            0x40 => {
                let s = cstr(d, p, 1024).unwrap_or_default();
                p += s.len() + 1;
                let strong = imm & 8 != 0;
                name = printable(&s);
                if weak && strong {
                    out.push((0, String::new(), name.clone(), 0, true));
                }
            }
            0x50 => {}
            0x60 => add = super::sleb(d, &mut p).unwrap_or(0),
            0x70 => {
                seg = imm as usize;
                addr = uleb(d, &mut p).unwrap_or(0);
            }
            0x80 => addr = addr.wrapping_add(uleb(d, &mut p).unwrap_or(0)),
            0x90 | 0xa0 | 0xb0 => {
                out.push((
                    seg_addr(m, seg, addr),
                    lib_name(m, ord),
                    name.clone(),
                    add,
                    false,
                ));
                addr = addr.wrapping_add(w);
                match op & 0xf0 {
                    0xa0 => addr = addr.wrapping_add(uleb(d, &mut p).unwrap_or(0)),
                    0xb0 => addr = addr.wrapping_add(imm * w),
                    _ => {}
                }
            }
            0xc0 => {
                let times = uleb(d, &mut p).unwrap_or(0);
                let skip = uleb(d, &mut p).unwrap_or(0);
                for _ in 0..times.min(1_000_000) {
                    out.push((
                        seg_addr(m, seg, addr),
                        lib_name(m, ord),
                        name.clone(),
                        add,
                        false,
                    ));
                    addr = addr.wrapping_add(w).wrapping_add(skip);
                }
            }
            0xd0 => {
                if imm == 0 {
                    uleb(d, &mut p);
                }
            }
            _ => break,
        }
    }
    out
}

/// The export trie: every name the image exports and how.
fn exports(m: &Mo, off: usize, size: usize) -> Node {
    let mut n = Node::field("Exports", "").at(off, size);
    let Some(d) = bytes(m.b, off, size) else {
        n.warn("Trie", "outside the file");
        return n;
    };
    let mut found = Vec::new();
    let mut visited = Vec::new();
    let mut stack = vec![(0usize, String::new(), 0usize)];
    while let Some((node, prefix, depth)) = stack.pop() {
        if visited.contains(&node) || depth > 128 || visited.len() > 100_000 {
            n.warn("Trie", "loops or nests too deep");
            continue;
        }
        visited.push(node);
        let mut p = node;
        let Some(term) = uleb(d, &mut p) else {
            continue;
        };
        let after_term = p.saturating_add(term as usize);
        if term > 0 {
            let fl = uleb(d, &mut p).unwrap_or(0);
            let text = if fl & 8 != 0 {
                let ord = uleb(d, &mut p).unwrap_or(0);
                let other = cstr(d, p, 1024).unwrap_or_default();
                format!(
                    "re-exported from {}{}",
                    lib_name(m, ord as i64),
                    if other.is_empty() {
                        String::new()
                    } else {
                        format!(" as {}", printable(&other))
                    }
                )
            } else {
                let a = uleb(d, &mut p).unwrap_or(0);
                let kind = match fl & 3 {
                    1 => " thread-local",
                    2 => " absolute",
                    _ => "",
                };
                let mut t = format!("0x{:x}{kind}", m.base().wrapping_add(a));
                if fl & 4 != 0 {
                    t.push_str(" [weak definition]");
                }
                if fl & 0x10 != 0 {
                    let r = uleb(d, &mut p).unwrap_or(0);
                    t.push_str(&format!(
                        " [stub, resolver 0x{:x}]",
                        m.base().wrapping_add(r)
                    ));
                }
                t
            };
            found.push((prefix.clone(), text));
        }
        let mut c = after_term;
        let Some(&kids) = d.get(c) else { continue };
        c += 1;
        let mut children = Vec::new();
        for _ in 0..kids {
            let Some(edge) = cstr(d, c, 4096) else { break };
            c += edge.len() + 1;
            let Some(child) = uleb(d, &mut c) else { break };
            children.push((child as usize, format!("{prefix}{edge}"), depth + 1));
        }
        stack.extend(children.into_iter().rev());
    }
    found.sort();
    for (name, v) in found.iter().take(MAX_ITEMS) {
        n.add(printable(name), v.clone());
    }
    n.capped(found.len());
    n.value = format!("{} symbols", found.len());
    n
}

fn function_starts(m: &Mo, off: usize, size: usize) -> Node {
    let mut n = Node::field("Function starts", "").at(off, size);
    let Some(d) = bytes(m.b, off, size) else {
        n.warn("Data", "outside the file");
        return n;
    };
    let names = symbol_names(m);
    let mut p = 0;
    let mut a = m.base();
    let mut count = 0;
    while p < d.len() && count < 1_000_000 {
        let Some(delta) = uleb(d, &mut p) else { break };
        if delta == 0 {
            break;
        }
        a = a.wrapping_add(delta);
        if count < MAX_ITEMS {
            n.add(
                format!("0x{a:x}"),
                names.get(&a).cloned().unwrap_or_default(),
            );
        }
        count += 1;
    }
    n.capped(count);
    n.value = format!("{count} functions");
    n
}

/// Defined symbols by address.
fn symbol_names(m: &Mo) -> BTreeMap<u64, String> {
    let mut out = BTreeMap::new();
    let Some(&(_, at, _)) = m.cmds.iter().find(|c| c.0 == 2) else {
        return out;
    };
    let (so, ns, st, ss) = (
        m.u32(at + 8).unwrap_or(0) as usize,
        m.u32(at + 12).unwrap_or(0) as usize,
        m.u32(at + 16).unwrap_or(0) as usize,
        m.u32(at + 20).unwrap_or(0) as usize,
    );
    let each = if m.w64 { 16 } else { 12 };
    let strs = bytes(m.b, st, ss).unwrap_or(&[]);
    for i in 0..ns.min(500_000) {
        let o = so + i * each;
        let (Some(sx), Some(&ty)) = (m.u32(o), m.b.get(o + 4)) else {
            break;
        };
        if ty & 0xe0 != 0 || ty & 0x0e != 0x0e {
            continue;
        }
        let v = if m.w64 {
            m.u64(o + 8).unwrap_or(0)
        } else {
            m.u32(o + 8).unwrap_or(0) as u64
        };
        let name = cstr(strs, sx as usize, 1024).unwrap_or_default();
        out.entry(v).or_insert_with(|| printable(&name));
    }
    out
}

fn data_in_code(m: &Mo, off: usize, size: usize) -> Node {
    let mut n = Node::field("Data in code", format!("{} entries", size / 8)).at(off, size);
    for k in 0..(size / 8).min(MAX_ITEMS) {
        let o = off + 8 * k;
        let (Some(at), Some(len), Some(kind)) = (m.u32(o), m.u16(o + 4), m.u16(o + 6)) else {
            n.warn("Entry", "cut short");
            break;
        };
        let kind = match kind {
            1 => "DATA",
            2 => "JUMP_TABLE8",
            3 => "JUMP_TABLE16",
            4 => "JUMP_TABLE32",
            5 => "ABS_JUMP_TABLE32",
            _ => "unknown",
        };
        n.push(Node::field(format!("0x{at:x}"), format!("{len} bytes, {kind}")).at(o, 8));
    }
    n
}

fn symtab(m: &Mo, at: usize) -> Node {
    let (so, ns, st, ss) = (
        m.u32(at + 8).unwrap_or(0) as usize,
        m.u32(at + 12).unwrap_or(0) as usize,
        m.u32(at + 16).unwrap_or(0) as usize,
        m.u32(at + 20).unwrap_or(0) as usize,
    );
    let each = if m.w64 { 16 } else { 12 };
    let mut n =
        Node::field("Symbol table", format!("{ns} symbols")).at(so, ns.saturating_mul(each));
    let strs = bytes(m.b, st, ss).unwrap_or(&[]);
    for i in 0..ns.min(MAX_ITEMS) {
        let o = so + i * each;
        let (Some(sx), Some(&ty), Some(&sect), Some(desc)) =
            (m.u32(o), m.b.get(o + 4), m.b.get(o + 5), m.u16(o + 6))
        else {
            n.warn("Entry", "cut short");
            break;
        };
        let v = if m.w64 {
            m.u64(o + 8)
        } else {
            m.u32(o + 8).map(u64::from)
        }
        .unwrap_or(0);
        let name = cstr(strs, sx as usize, 1024)
            .map(|s| printable(&s))
            .unwrap_or_default();
        let kind = if ty & 0xe0 != 0 {
            format!("debug 0x{ty:02x}")
        } else {
            match ty & 0x0e {
                0x0 => "undefined".into(),
                0x2 => "absolute".into(),
                0xe => format!("section {sect}"),
                0xc => "prebound".into(),
                0xa => "indirect".into(),
                _ => "?".into(),
            }
        };
        let lib = if ty & 0x0e == 0 && desc >> 8 != 0 {
            format!(", from {}", lib_name(m, (desc >> 8) as i8 as i64))
        } else {
            String::new()
        };
        n.push(
            Node::field(
                if name.is_empty() {
                    format!("[{i}]")
                } else {
                    name
                },
                format!(
                    "0x{v:x}, {kind}{}{lib}",
                    if ty & 1 != 0 { ", external" } else { "" }
                ),
            )
            .at(o, each),
        );
    }
    n.capped(ns);
    n
}

const CS_FLAGS: &[(u64, &str)] = &[
    (0x1, "VALID"),
    (0x2, "ADHOC"),
    (0x4, "GET_TASK_ALLOW"),
    (0x8, "INSTALLER"),
    (0x10, "FORCED_LV"),
    (0x20, "INVALID_ALLOWED"),
    (0x100, "HARD"),
    (0x200, "KILL"),
    (0x400, "CHECK_EXPIRATION"),
    (0x800, "RESTRICT"),
    (0x1000, "ENFORCEMENT"),
    (0x2000, "REQUIRE_LV"),
    (0x4000, "ENTITLEMENTS_VALIDATED"),
    (0x8000, "NVRAM_UNRESTRICTED"),
    (0x10000, "RUNTIME"),
    (0x20000, "LINKER_SIGNED"),
];

fn hash_of(kind: u8, data: &[u8]) -> Option<Vec<u8>> {
    let hexs = match kind {
        1 => crate::hash::sha1(data),
        2 | 3 => crate::hash::sha256(data),
        _ => return None,
    };
    let mut v: Vec<u8> = (0..hexs.len() / 2)
        .filter_map(|i| u8::from_str_radix(&hexs[2 * i..2 * i + 2], 16).ok())
        .collect();
    if kind == 3 {
        v.truncate(20);
    }
    Some(v)
}

/// LC_CODE_SIGNATURE: the superblob and what is in it, with the code
/// directory's page hashes recomputed from the file.
fn code_signature(m: &Mo, off: usize, size: usize) -> Node {
    let mut n = Node::field("Code signature", "").at(off, size);
    let Some(d) = bytes(m.b, off, size) else {
        n.warn("Superblob", "outside the file");
        return n;
    };
    let be = |o: usize| super::be32(d, o).unwrap_or(0);
    if be(0) != 0xfade_0cc0 {
        n.warn(
            "Superblob",
            format!("magic 0x{:08x}, not an embedded signature", be(0)),
        );
        return n;
    }
    let count = be(8) as usize;
    n.value = format!("{count} blobs");
    let mut blobs: Vec<(u32, usize, usize)> = Vec::new();
    for i in 0..count.min(64) {
        let (ty, bo) = (be(12 + 8 * i), be(16 + 8 * i) as usize);
        let len = be(bo + 4) as usize;
        if bo + 8 > d.len() || len < 8 || bo + len > d.len() {
            n.warn(format!("Blob {i}"), "runs past the signature");
            continue;
        }
        blobs.push((ty, bo, len));
    }
    for &(ty, bo, len) in &blobs {
        let blob = &d[bo..bo + len];
        let magic = super::be32(blob, 0).unwrap_or(0);
        let slot = match ty {
            0 => "code directory",
            1 => "Info.plist",
            2 => "requirements",
            3 => "resource directory",
            4 => "application",
            5 => "entitlements",
            7 => "DER entitlements",
            0x1000..=0x1004 => "alternate code directory",
            0x10000 => "CMS signature",
            _ => "slot",
        };
        let mut x = Node::field(format!("Blob {ty}"), slot).at(off + bo, len);
        match magic {
            0xfade_0c02 => code_directory(m, blob, &blobs, d, &mut x),
            0xfade_7171 => {
                let t = String::from_utf8_lossy(&blob[8..]);
                x.value = format!("entitlements, {} bytes of XML", len - 8);
                let keys: Vec<String> = t
                    .split("<key>")
                    .skip(1)
                    .filter_map(|k| k.split("</key>").next())
                    .map(printable)
                    .collect();
                x.add("Keys", keys.join(", "));
                x = x.text(printable(t.trim_end_matches('\0')));
            }
            0xfade_7172 => {
                x.value = format!("DER entitlements, {} bytes", len - 8);
                let mut keys = Vec::new();
                der_keys(&blob[8..], 0, &mut keys);
                x.add("Keys", keys.join(", "));
            }
            0xfade_0c01 => {
                let k = super::be32(blob, 8).unwrap_or(0);
                x.value = format!("{k} requirements");
                for i in 0..k.min(16) as usize {
                    let t = super::be32(blob, 12 + 8 * i).unwrap_or(0);
                    let o = super::be32(blob, 16 + 8 * i).unwrap_or(0) as usize;
                    let rl = super::be32(blob, o + 4).unwrap_or(0);
                    let kind = match t {
                        1 => "host",
                        2 => "guest",
                        3 => "designated",
                        4 => "library",
                        5 => "plug-in",
                        _ => "other",
                    };
                    x.add(kind, format!("{rl} bytes of requirement expression"));
                }
            }
            0xfade_0b01 => {
                x.value = format!("CMS signature, {} bytes", len - 8);
                if len > 8 {
                    x.push(super::der::pkcs7(&blob[8..], off + bo + 8));
                } else {
                    x.add("Signer", "none: signed ad hoc");
                }
            }
            other => x.add("Magic", hex(other)),
        }
        n.push(x);
    }
    n
}

/// The keys of DER entitlements, depth first.
fn der_keys(b: &[u8], depth: usize, out: &mut Vec<String>) {
    if depth > 8 || out.len() > 256 {
        return;
    }
    let mut at = 0;
    while at < b.len() {
        let Some(t) = super::der::parse(&b[at..]) else {
            break;
        };
        at += t.len;
        if t.tag == 0x30 {
            let k = t.kids();
            if let (Some(key), Some(_)) = (k.first().filter(|k| k.tag == 0x0c), k.get(1)) {
                out.push(printable(&key.string()));
                continue;
            }
        }
        if t.constructed() {
            der_keys(t.body, depth + 1, out);
        }
    }
}

fn code_directory(m: &Mo, cd: &[u8], blobs: &[(u32, usize, usize)], sig: &[u8], x: &mut Node) {
    let be = |o: usize| super::be32(cd, o).unwrap_or(0);
    let ver = be(8);
    let fl = be(12);
    let hash_off = be(16) as usize;
    let ident_off = be(20) as usize;
    let nspecial = be(24) as usize;
    let ncode = be(28) as usize;
    let limit = be(32) as u64;
    let (hsize, htype, page) = (
        cd.get(36).copied().unwrap_or(0) as usize,
        cd.get(37).copied().unwrap_or(0),
        cd.get(39).copied().unwrap_or(0),
    );
    let ident = cstr(cd, ident_off, 256).unwrap_or_default();
    x.value = format!("code directory, {}", printable(&ident));
    x.add("Version", format!("0x{ver:x}"));
    x.add("Flags", flags(fl as u64, CS_FLAGS));
    x.add("Identifier", printable(&ident));
    if ver >= 0x20200 {
        let team = be(48) as usize;
        if team != 0 {
            x.add("Team", printable(&cstr(cd, team, 64).unwrap_or_default()));
        }
    }
    let hname = match htype {
        1 => "SHA-1",
        2 => "SHA-256",
        3 => "SHA-256, truncated",
        4 => "SHA-384",
        _ => "unknown",
    };
    x.add("Hash", format!("{hname}, {hsize} bytes"));
    x.add(
        "Page size",
        if page == 0 {
            "none".into()
        } else {
            format!("{}", 1u64 << page.min(32))
        },
    );
    x.add("Code limit", hex(limit));
    if ver >= 0x20400 {
        x.add(
            "Executable segment",
            format!(
                "0x{:x}, {} bytes",
                super::be64(cd, 64).unwrap_or(0),
                super::be64(cd, 72).unwrap_or(0)
            ),
        );
    }
    if let Some(cdh) = hash_of(htype.max(1), cd) {
        x.add(
            "CDHash",
            cdh.iter()
                .take(20)
                .map(|b| format!("{b:02x}"))
                .collect::<String>(),
        );
    }
    // Every page of the image, hashed again and compared.
    if page > 0 && page < 32 && hsize > 0 && hsize <= 64 {
        let ps = 1usize << page;
        let (mut good, mut bad) = (0, Vec::new());
        for i in 0..ncode.min(1_000_000) {
            let start = i * ps;
            let end = ((i + 1) * ps).min(limit as usize).min(m.b.len());
            let (Some(want), Some(data)) = (
                bytes(cd, hash_off + i * hsize, hsize),
                m.b.get(start..end.max(start)),
            ) else {
                bad.push(i);
                continue;
            };
            match hash_of(htype, data) {
                Some(h) if h[..hsize.min(h.len())] == *want => good += 1,
                _ => bad.push(i),
            }
        }
        if bad.is_empty() {
            x.add("Page hashes", format!("all {good} match the file"));
        } else {
            x.warn(
                "Page hashes",
                format!(
                    "{} of {ncode} differ from the file (first: page {})",
                    bad.len(),
                    bad[0]
                ),
            );
        }
        // Special slots: the blobs this directory vouches for.
        for (slot, name) in [
            (5usize, "entitlements"),
            (7, "DER entitlements"),
            (2, "requirements"),
        ] {
            if slot > nspecial {
                continue;
            }
            let Some(want) = hash_off
                .checked_sub(slot * hsize)
                .and_then(|o| bytes(cd, o, hsize))
            else {
                continue;
            };
            if want.iter().all(|&b| b == 0) {
                continue;
            }
            let got = blobs
                .iter()
                .find(|b| b.0 == slot as u32)
                .and_then(|&(_, o, l)| hash_of(htype, &sig[o..o + l]));
            match got {
                Some(h) if h[..hsize.min(h.len())] == *want => {
                    x.add(format!("Slot -{slot}"), format!("{name} hash matches"))
                }
                Some(_) => x.warn(format!("Slot -{slot}"), format!("{name} hash differs")),
                None => x.warn(
                    format!("Slot -{slot}"),
                    format!("{name} hashed, but missing"),
                ),
            }
        }
    }
    x.add("Code slots", ncode.to_string());
    x.add("Special slots", nspecial.to_string());
    let _ = hexdump;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chained_pointer_formats_decode() {
        let imports = vec![("libSystem/_printf".to_string(), 0i64)];
        // 64_OFFSET rebase: offset 0x8430, next 3 words on.
        let v = 3u64 << 51 | 0x8430;
        assert_eq!(
            decode_chained(v, 6, 0x1_0000_0000, &imports),
            (Some(Fix::Rebase(0x1_0000_8430)), 3, 4)
        );
        // 64 bind with an 8-bit addend.
        let v = 1u64 << 63 | 5 << 24;
        assert_eq!(
            decode_chained(v, 2, 0, &imports),
            (Some(Fix::Bind("libSystem/_printf".into(), 5)), 0, 4)
        );
        // ARM64E: an authenticated rebase is an offset from the base.
        let v = 1u64 << 63 | 2 << 51 | 0x1234;
        assert_eq!(
            decode_chained(v, 1, 0x1000, &imports),
            (Some(Fix::Rebase(0x2234)), 2, 8)
        );
        // ARM64E plain bind with a negative 19-bit addend.
        let v = 1u64 << 62 | (0x7_fffe << 32);
        assert_eq!(
            decode_chained(v, 9, 0, &imports),
            (Some(Fix::Bind("libSystem/_printf".into(), -2)), 0, 8)
        );
    }
}
