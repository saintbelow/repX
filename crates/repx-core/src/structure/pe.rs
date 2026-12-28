//! PE: the headers and every data directory of a Windows image.
//!
//! The DOS header and stub with its Rich header, the COFF and optional
//! headers (with the checksum checked), sections, imports by name and by
//! ordinal, delay-load and bound imports, exports and forwarders, base
//! relocations, TLS and its callbacks, the load configuration with Control
//! Flow Guard's tables, x64 unwind information, the debug directory (CodeView
//! PDB path and GUID), Authenticode certificates (the image digest checked),
//! resources, the CLR header of a .NET assembly, and overlay data.

use super::{
    bytes, cstr, date, der, dotnet, flags, guid, hex, hexdump, le16, le32, le64, resources, Node,
    MAX_ITEMS,
};

#[derive(Clone, Debug)]
pub(crate) struct Sect {
    pub name: String,
    pub va: u32,
    pub vsize: u32,
    pub raw_ptr: u32,
    pub raw_size: u32,
    pub chars: u32,
}

/// The facts every directory reader needs.
pub(crate) struct Pe<'a> {
    pub b: &'a [u8],
    pub plus: bool,
    pub machine: u16,
    pub image_base: u64,
    pub headers_size: u32,
    pub sections: Vec<Sect>,
    pub dirs: Vec<(u32, u32)>,
    pub dirs_off: usize,
    pub csum_off: usize,
}

impl<'a> Pe<'a> {
    /// Read the headers far enough to map addresses; `None` if there is no PE
    /// signature.
    pub fn new(b: &'a [u8]) -> Option<Pe<'a>> {
        let lfanew = le32(b, 0x3c)? as usize;
        if bytes(b, lfanew, 4)? != b"PE\0\0" {
            return None;
        }
        let coff = lfanew + 4;
        let nsect = le16(b, coff + 2)? as usize;
        let optsize = le16(b, coff + 16)? as usize;
        let opt = coff + 20;
        let plus = le16(b, opt)? == 0x20b;
        let image_base = if plus {
            le64(b, opt + 24).unwrap_or(0)
        } else {
            le32(b, opt + 28).unwrap_or(0) as u64
        };
        let (ndirs_off, dirs_off) = if plus {
            (opt + 108, opt + 112)
        } else {
            (opt + 92, opt + 96)
        };
        let ndirs = le32(b, ndirs_off).unwrap_or(0).min(16) as usize;
        let dirs = (0..ndirs)
            .map_while(|i| Some((le32(b, dirs_off + 8 * i)?, le32(b, dirs_off + 8 * i + 4)?)))
            .collect();
        let st = opt + optsize;
        let sections = (0..nsect.min(96))
            .map_while(|i| {
                let o = st + 40 * i;
                Some(Sect {
                    name: super::cstr(bytes(b, o, 8)?, 0, 8)?,
                    vsize: le32(b, o + 8)?,
                    va: le32(b, o + 12)?,
                    raw_size: le32(b, o + 16)?,
                    raw_ptr: le32(b, o + 20)?,
                    chars: le32(b, o + 36)?,
                })
            })
            .collect();
        Some(Pe {
            b,
            plus,
            machine: le16(b, coff)?,
            image_base,
            headers_size: le32(b, opt + 60).unwrap_or(0),
            sections,
            dirs,
            dirs_off,
            csum_off: opt + 64,
        })
    }

    /// A directory's (RVA, size), if set.
    pub fn dir(&self, i: usize) -> Option<(u32, u32)> {
        self.dirs.get(i).copied().filter(|d| d.0 != 0)
    }

    /// The file offset of an RVA.
    pub fn off(&self, rva: u32) -> Option<usize> {
        for s in &self.sections {
            let span = s.vsize.max(s.raw_size);
            if rva >= s.va && rva - s.va < span {
                let delta = rva - s.va;
                return (delta < s.raw_size)
                    .then(|| (s.raw_ptr as usize).checked_add(delta as usize))
                    .flatten()
                    .filter(|&o| o < self.b.len());
            }
        }
        // Headers map one to one.
        let first = self.sections.iter().map(|s| s.va).min().unwrap_or(u32::MAX);
        (rva < self.headers_size.max(1).min(first) && (rva as usize) < self.b.len())
            .then_some(rva as usize)
    }

    /// The file offset of a virtual address.
    pub fn va_off(&self, va: u64) -> Option<usize> {
        self.off(u32::try_from(va.checked_sub(self.image_base)?).ok()?)
    }

    pub fn ptr_size(&self) -> usize {
        if self.plus {
            8
        } else {
            4
        }
    }

    /// A pointer-sized value.
    pub fn ptr(&self, o: usize) -> Option<u64> {
        if self.plus {
            le64(self.b, o)
        } else {
            le32(self.b, o).map(u64::from)
        }
    }

    pub fn str_at(&self, rva: u32) -> Option<String> {
        cstr(self.b, self.off(rva)?, 512)
    }

    /// The section an RVA is in.
    pub fn section_of(&self, rva: u32) -> Option<&Sect> {
        self.sections
            .iter()
            .find(|s| rva >= s.va && rva - s.va < s.vsize.max(s.raw_size))
    }

    /// An RVA, with the section it falls in.
    pub fn rva(&self, rva: u32) -> String {
        match self.section_of(rva) {
            Some(s) => format!("0x{rva:x} ({})", s.name),
            None => format!("0x{rva:x}"),
        }
    }
}

const DIR_NAMES: [&str; 16] = [
    "Export",
    "Import",
    "Resource",
    "Exception",
    "Certificate",
    "Base relocation",
    "Debug",
    "Architecture",
    "Global pointer",
    "TLS",
    "Load configuration",
    "Bound import",
    "Import address table",
    "Delay import",
    "CLR runtime",
    "Reserved",
];

pub fn machine_name(m: u16) -> &'static str {
    match m {
        0x0 => "any",
        0x14c => "i386",
        0x8664 => "x86-64",
        0xaa64 => "ARM64",
        0xa641 => "ARM64EC",
        0xa64e => "ARM64X",
        0x1c0 => "ARM",
        0x1c2 => "Thumb",
        0x1c4 => "ARMv7 (Thumb-2)",
        0x200 => "IA-64",
        0x166 => "MIPS R4000",
        0x169 => "MIPS WCE v2",
        0x266 => "MIPS16",
        0x1f0 => "PowerPC",
        0x1f1 => "PowerPC with FPU",
        0x5032 => "RISC-V 32",
        0x5064 => "RISC-V 64",
        0x5128 => "RISC-V 128",
        0x6232 => "LoongArch 32",
        0x6264 => "LoongArch 64",
        0xebc => "EFI byte code",
        0x9041 => "M32R",
        0x1a2 => "SH3",
        0x1a6 => "SH4",
        _ => "unknown",
    }
}

pub(crate) const FILE_FLAGS: &[(u64, &str)] = &[
    (0x1, "RELOCS_STRIPPED"),
    (0x2, "EXECUTABLE_IMAGE"),
    (0x4, "LINE_NUMS_STRIPPED"),
    (0x8, "LOCAL_SYMS_STRIPPED"),
    (0x10, "AGGRESSIVE_WS_TRIM"),
    (0x20, "LARGE_ADDRESS_AWARE"),
    (0x80, "BYTES_REVERSED_LO"),
    (0x100, "32BIT_MACHINE"),
    (0x200, "DEBUG_STRIPPED"),
    (0x400, "REMOVABLE_RUN_FROM_SWAP"),
    (0x800, "NET_RUN_FROM_SWAP"),
    (0x1000, "SYSTEM"),
    (0x2000, "DLL"),
    (0x4000, "UP_SYSTEM_ONLY"),
    (0x8000, "BYTES_REVERSED_HI"),
];

const DLL_FLAGS: &[(u64, &str)] = &[
    (0x20, "HIGH_ENTROPY_VA"),
    (0x40, "DYNAMIC_BASE"),
    (0x80, "FORCE_INTEGRITY"),
    (0x100, "NX_COMPAT"),
    (0x200, "NO_ISOLATION"),
    (0x400, "NO_SEH"),
    (0x800, "NO_BIND"),
    (0x1000, "APPCONTAINER"),
    (0x2000, "WDM_DRIVER"),
    (0x4000, "GUARD_CF"),
    (0x8000, "TERMINAL_SERVER_AWARE"),
];

pub(crate) const SECTION_FLAGS: &[(u64, &str)] = &[
    (0x8, "TYPE_NO_PAD"),
    (0x20, "CODE"),
    (0x40, "INITIALIZED_DATA"),
    (0x80, "UNINITIALIZED_DATA"),
    (0x200, "LNK_INFO"),
    (0x800, "LNK_REMOVE"),
    (0x1000, "LNK_COMDAT"),
    (0x8000, "GPREL"),
    (0x0100_0000, "LNK_NRELOC_OVFL"),
    (0x0200_0000, "DISCARDABLE"),
    (0x0400_0000, "NOT_CACHED"),
    (0x0800_0000, "NOT_PAGED"),
    (0x1000_0000, "SHARED"),
    (0x2000_0000, "EXECUTE"),
    (0x4000_0000, "READ"),
    (0x8000_0000, "WRITE"),
];

fn subsystem(v: u16) -> &'static str {
    match v {
        1 => "native",
        2 => "Windows GUI",
        3 => "Windows console",
        5 => "OS/2 console",
        7 => "POSIX console",
        8 => "native Windows 9x driver",
        9 => "Windows CE GUI",
        10 => "EFI application",
        11 => "EFI boot service driver",
        12 => "EFI runtime driver",
        13 => "EFI ROM",
        14 => "Xbox",
        16 => "Windows boot application",
        _ => "unknown",
    }
}

/// The structure of a PE file.
pub fn structure(b: &[u8]) -> Node {
    let mut root = Node::field("PE", format!("{} bytes", b.len())).at(0, b.len());
    root.push(dos(b));
    let Some(pe) = Pe::new(b) else {
        root.warn("PE signature", "missing: an MZ file without a PE header");
        return root;
    };
    if let Some(r) = rich(b) {
        root.push(r);
    }
    root.value = format!(
        "{} {} {}",
        if pe.plus { "PE32+" } else { "PE32" },
        machine_name(pe.machine),
        if le16(b, le32(b, 0x3c).unwrap_or(0) as usize + 22).unwrap_or(0) & 0x2000 != 0 {
            "DLL"
        } else {
            "executable"
        }
    );
    headers(&pe, &mut root);
    type Reader = fn(&Pe, u32, u32) -> Node;
    let dirs: [(usize, Reader); 13] = [
        (1, imports),
        (13, delay_imports),
        (11, bound_imports),
        (0, exports),
        (5, relocations),
        (9, tls),
        (10, load_config),
        (3, exceptions),
        (6, debug),
        (14, clr),
        (2, resource_tree),
        (4, certificates),
        (12, iat),
    ];
    for (i, f) in dirs {
        if let Some((rva, size)) = pe.dir(i) {
            root.push(f(&pe, rva, size));
        }
    }
    root.push(overlay(&pe));
    root.push(checksum_node(&pe));
    root
}

fn dos(b: &[u8]) -> Node {
    let mut n = Node::field("DOS header", "MZ").at(0, 64usize.min(b.len()));
    let names = [
        "e_cblp",
        "e_cp",
        "e_crlc",
        "e_cparhdr",
        "e_minalloc",
        "e_maxalloc",
        "e_ss",
        "e_sp",
        "e_csum",
        "e_ip",
        "e_cs",
        "e_lfarlc",
        "e_ovno",
    ];
    for (i, name) in names.iter().enumerate() {
        if let Some(v) = le16(b, 2 + 2 * i) {
            n.add_at(name, hex(v), 2 + 2 * i, 2);
        }
    }
    if let Some(v) = le32(b, 0x3c) {
        n.add_at("e_lfanew", hex(v), 0x3c, 4);
        if v as usize > 64 && (v as usize) <= b.len() {
            let stub = &b[64..v as usize];
            let mut s = Node::field("DOS stub", format!("{} bytes", stub.len())).at(64, stub.len());
            if let Some(p) = stub.windows(4).position(|w| w == b"This") {
                let end = stub[p..]
                    .iter()
                    .position(|&c| c == b'$' || c == 0)
                    .unwrap_or(stub.len() - p);
                s.add(
                    "Message",
                    String::from_utf8_lossy(&stub[p..p + end])
                        .trim()
                        .to_string(),
                );
            }
            n.push(s);
        }
    }
    n
}

/// Product names of the comp.id product field, Visual Studio 2015 and later.
fn rich_product(id: u16) -> Option<&'static str> {
    Some(match id {
        0x0001 => "Import0 (imports without a comp.id)",
        0x00fd => "AliasObj 14.x",
        0x00fe => "Cvtpgd 14.x",
        0x00ff => "Cvtres 14.x",
        0x0100 => "Export 14.x",
        0x0101 => "Implib 14.x",
        0x0102 => "Linker 14.x",
        0x0103 => "MASM 14.x",
        0x0104 => "C compiler 19.x (Utc1900_C)",
        0x0105 => "C++ compiler 19.x (Utc1900_CPP)",
        0x0106 => "C compiler 19.x, CIL (Utc1900_CVTCIL_C)",
        0x0107 => "C++ compiler 19.x, CIL (Utc1900_CVTCIL_CPP)",
        0x0108 => "C compiler 19.x, LTCG (Utc1900_LTCG_C)",
        0x0109 => "C++ compiler 19.x, LTCG (Utc1900_LTCG_CPP)",
        0x010a => "MSIL compiler 19.x, LTCG (Utc1900_LTCG_MSIL)",
        0x010b => "C compiler 19.x, PGO instrumented (Utc1900_POGO_I_C)",
        0x010c => "C++ compiler 19.x, PGO instrumented (Utc1900_POGO_I_CPP)",
        0x010d => "C compiler 19.x, PGO optimized (Utc1900_POGO_O_C)",
        0x010e => "C++ compiler 19.x, PGO optimized (Utc1900_POGO_O_CPP)",
        _ => return None,
    })
}

/// The Rich header: the Microsoft tools that built the file, XOR-masked in
/// the DOS stub, with a checksum over the DOS header and the entries.
pub(crate) fn rich(b: &[u8]) -> Option<Node> {
    let lfanew = (le32(b, 0x3c)? as usize).min(b.len());
    let at = (0x40..lfanew.saturating_sub(7))
        .step_by(4)
        .find(|&i| b.get(i..i + 4) == Some(b"Rich"))?;
    let key = le32(b, at + 4)?;
    let dans = (0x40..at)
        .step_by(4)
        .rev()
        .find(|&i| le32(b, i) == Some(0x536e_6144 ^ key))?;
    let mut n = Node::field("Rich header", format!("key 0x{key:08x}")).at(dans, at + 8 - dans);
    let mut sum = dans as u32;
    for (i, &c) in b[..dans].iter().enumerate() {
        if !(0x3c..0x40).contains(&i) {
            sum = sum.wrapping_add((c as u32).rotate_left(i as u32 & 31));
        }
    }
    let mut entries = Vec::new();
    let mut o = dans + 16;
    while o + 8 <= at {
        let id = le32(b, o)? ^ key;
        let count = le32(b, o + 4)? ^ key;
        sum = sum.wrapping_add(id.rotate_left(count & 31));
        entries.push((o, id, count));
        o += 8;
    }
    if sum == key {
        n.add("Checksum", format!("0x{sum:08x} (matches the key)"));
    } else {
        n.warn(
            "Checksum",
            format!("0x{sum:08x}, but the key is 0x{key:08x}: the header was edited"),
        );
    }
    for (o, id, count) in entries {
        let (prod, build) = ((id >> 16) as u16, id as u16);
        n.push(
            Node::field(
                format!("0x{prod:04x}"),
                format!(
                    "{}, build {build}, used {}",
                    rich_product(prod).unwrap_or("unknown product"),
                    if count == 1 {
                        "once".to_string()
                    } else {
                        format!("{count} times")
                    }
                ),
            )
            .at(o, 8),
        );
    }
    Some(n)
}

fn headers(pe: &Pe, root: &mut Node) {
    let b = pe.b;
    let lfanew = le32(b, 0x3c).unwrap_or(0) as usize;
    let coff = lfanew + 4;
    root.push(Node::field("PE signature", "PE\\0\\0").at(lfanew, 4));
    let mut f = Node::field("File header", machine_name(pe.machine)).at(coff, 20);
    let w16 = |o| le16(b, o).unwrap_or(0);
    let w32 = |o| le32(b, o).unwrap_or(0);
    f.add_at(
        "Machine",
        format!("0x{:04x} ({})", pe.machine, machine_name(pe.machine)),
        coff,
        2,
    );
    f.add_at("NumberOfSections", w16(coff + 2).to_string(), coff + 2, 2);
    f.add_at("TimeDateStamp", date(w32(coff + 4) as u64), coff + 4, 4);
    f.add_at("PointerToSymbolTable", hex(w32(coff + 8)), coff + 8, 4);
    f.add_at("NumberOfSymbols", w32(coff + 12).to_string(), coff + 12, 4);
    f.add_at(
        "SizeOfOptionalHeader",
        w16(coff + 16).to_string(),
        coff + 16,
        2,
    );
    f.add_at(
        "Characteristics",
        flags(w16(coff + 18) as u64, FILE_FLAGS),
        coff + 18,
        2,
    );
    root.push(f);

    let opt = coff + 20;
    let optsize = w16(coff + 16) as usize;
    let mut o =
        Node::field("Optional header", if pe.plus { "PE32+" } else { "PE32" }).at(opt, optsize);
    let p = pe.plus;
    o.add_at("Magic", hex(w16(opt)), opt, 2);
    o.add_at(
        "LinkerVersion",
        format!(
            "{}.{}",
            b.get(opt + 2).copied().unwrap_or(0),
            b.get(opt + 3).copied().unwrap_or(0)
        ),
        opt + 2,
        2,
    );
    for (name, off) in [
        ("SizeOfCode", 4),
        ("SizeOfInitializedData", 8),
        ("SizeOfUninitializedData", 12),
    ] {
        o.add_at(name, hex(w32(opt + off)), opt + off, 4);
    }
    o.add_at("AddressOfEntryPoint", pe.rva(w32(opt + 16)), opt + 16, 4);
    o.add_at("BaseOfCode", hex(w32(opt + 20)), opt + 20, 4);
    if !p {
        o.add_at("BaseOfData", hex(w32(opt + 24)), opt + 24, 4);
    }
    o.add_at(
        "ImageBase",
        hex(pe.image_base),
        opt + if p { 24 } else { 28 },
        if p { 8 } else { 4 },
    );
    o.add_at("SectionAlignment", hex(w32(opt + 32)), opt + 32, 4);
    o.add_at("FileAlignment", hex(w32(opt + 36)), opt + 36, 4);
    for (name, off) in [
        ("OperatingSystemVersion", 40),
        ("ImageVersion", 44),
        ("SubsystemVersion", 48),
    ] {
        o.add_at(
            name,
            format!("{}.{}", w16(opt + off), w16(opt + off + 2)),
            opt + off,
            4,
        );
    }
    o.add_at("Win32VersionValue", hex(w32(opt + 52)), opt + 52, 4);
    o.add_at("SizeOfImage", hex(w32(opt + 56)), opt + 56, 4);
    o.add_at("SizeOfHeaders", hex(w32(opt + 60)), opt + 60, 4);
    o.add_at("CheckSum", hex(w32(opt + 64)), opt + 64, 4);
    let ss = w16(opt + 68);
    o.add_at(
        "Subsystem",
        format!("{ss} ({})", subsystem(ss)),
        opt + 68,
        2,
    );
    o.add_at(
        "DllCharacteristics",
        flags(w16(opt + 70) as u64, DLL_FLAGS),
        opt + 70,
        2,
    );
    let w = pe.ptr_size();
    for (i, name) in [
        "SizeOfStackReserve",
        "SizeOfStackCommit",
        "SizeOfHeapReserve",
        "SizeOfHeapCommit",
    ]
    .iter()
    .enumerate()
    {
        let at = opt + 72 + i * w;
        o.add_at(name, hex(pe.ptr(at).unwrap_or(0)), at, w);
    }
    let lf = opt + if p { 104 } else { 88 };
    o.add_at("LoaderFlags", hex(w32(lf)), lf, 4);
    o.add_at("NumberOfRvaAndSizes", w32(lf + 4).to_string(), lf + 4, 4);
    root.push(o);

    let mut d = Node::field("Data directories", format!("{} entries", pe.dirs.len()))
        .at(pe.dirs_off, pe.dirs.len() * 8);
    for (i, &(rva, size)) in pe.dirs.iter().enumerate() {
        let name = DIR_NAMES.get(i).copied().unwrap_or("?");
        let value = if rva == 0 && size == 0 {
            "none".to_string()
        } else if i == 4 {
            format!("file offset 0x{rva:x}, {size} bytes")
        } else {
            format!("{}, {size} bytes", pe.rva(rva))
        };
        d.add_at(name, value, pe.dirs_off + 8 * i, 8);
    }
    root.push(d);

    let st = opt + optsize;
    let mut s = Node::field("Section table", format!("{} sections", pe.sections.len()))
        .at(st, pe.sections.len() * 40);
    for (i, sec) in pe.sections.iter().enumerate() {
        let mut n = Node::field(
            sec.name.clone(),
            format!(
                "{}{}{}",
                if sec.chars & 0x4000_0000 != 0 {
                    'r'
                } else {
                    '-'
                },
                if sec.chars & 0x8000_0000 != 0 {
                    'w'
                } else {
                    '-'
                },
                if sec.chars & 0x2000_0000 != 0 {
                    'x'
                } else {
                    '-'
                },
            ),
        )
        .at(st + 40 * i, 40);
        n.add("VirtualSize", hex(sec.vsize));
        n.add("VirtualAddress", hex(sec.va));
        n.add("SizeOfRawData", hex(sec.raw_size));
        n.add("PointerToRawData", hex(sec.raw_ptr));
        let align = (sec.chars >> 20) & 0xf;
        let mut c = flags(sec.chars as u64 & !0x00f0_0000, SECTION_FLAGS);
        if align != 0 {
            c.push_str(&format!(", aligned to {}", 1u32 << (align - 1)));
        }
        n.add("Characteristics", c);
        if sec.raw_size > 0 {
            let end = sec.raw_ptr as u64 + sec.raw_size as u64;
            if end > b.len() as u64 {
                n.warn("Data", "runs past the end of the file");
            } else {
                let data = &b[sec.raw_ptr as usize..end as usize];
                n.add(
                    "Entropy",
                    format!("{:.2} bits a byte", crate::entropy::shannon(data)),
                );
            }
        }
        s.push(n);
    }
    root.push(s);
}

/// One import thunk: by name with its hint, or by ordinal.
fn thunk(pe: &Pe, v: u64, dll: &str) -> (String, String) {
    let ord_bit = if pe.plus { 1u64 << 63 } else { 1 << 31 };
    if v & ord_bit != 0 {
        (
            format!("#{}", v & 0xffff),
            format!("by ordinal {} of {dll}", v & 0xffff),
        )
    } else {
        let rva = (v & 0x7fff_ffff) as u32;
        match pe.off(rva) {
            Some(o) => (
                cstr(pe.b, o + 2, 512).unwrap_or_default(),
                format!("hint {}", le16(pe.b, o).unwrap_or(0)),
            ),
            None => (format!("?{rva:x}"), "name outside the file".into()),
        }
    }
}

/// The entries of an import name table, with their address-table slots.
fn thunks(pe: &Pe, names: u32, iat: u32, dll: &str, n: &mut Node) -> usize {
    let w = pe.ptr_size();
    let mut count = 0;
    for k in 0..MAX_ITEMS * 4 {
        let Some(o) = names.checked_add((k * w) as u32).and_then(|r| pe.off(r)) else {
            n.warn("Entries", "the name table leaves the file");
            break;
        };
        let Some(v) = pe.ptr(o).filter(|&v| v != 0) else {
            break;
        };
        count += 1;
        if k < MAX_ITEMS {
            let (name, how) = thunk(pe, v, dll);
            let slot = pe.image_base + iat as u64 + (k * w) as u64;
            n.push(Node::field(name, format!("{how}, slot 0x{slot:x}")).at(o, w));
        }
    }
    n.capped(count);
    count
}

fn imports(pe: &Pe, rva: u32, size: u32) -> Node {
    let mut root = Node::field("Imports", "").at(pe.off(rva).unwrap_or(0), size);
    let mut dlls = 0;
    for i in 0..4096u32 {
        let Some(d) = pe.off(rva.wrapping_add(i * 20)) else {
            root.warn("Descriptor", "outside the file");
            break;
        };
        let f = |k: usize| le32(pe.b, d + 4 * k).unwrap_or(0);
        let (ilt, stamp, fwd, name, iat) = (f(0), f(1), f(2), f(3), f(4));
        if ilt == 0 && name == 0 && iat == 0 {
            break;
        }
        let dll = pe.str_at(name).unwrap_or_else(|| "?".into());
        let mut n = Node::field(dll.clone(), "").at(d, 20);
        n.add("OriginalFirstThunk", hex(ilt));
        n.add(
            "TimeDateStamp",
            match stamp {
                0 => "0 (not bound)".into(),
                u32::MAX => "-1 (bound; see the bound import directory)".into(),
                s => date(s as u64),
            },
        );
        n.add("ForwarderChain", hex(fwd));
        n.add("FirstThunk", hex(iat));
        let count = thunks(pe, if ilt != 0 { ilt } else { iat }, iat, &dll, &mut n);
        n.value = format!("{count} functions");
        root.push(n);
        dlls += 1;
    }
    root.value = format!("{dlls} libraries");
    root
}

fn delay_imports(pe: &Pe, rva: u32, size: u32) -> Node {
    let mut root = Node::field("Delay-load imports", "").at(pe.off(rva).unwrap_or(0), size);
    let mut dlls = 0;
    for i in 0..1024u32 {
        let Some(d) = pe.off(rva.wrapping_add(i * 32)) else {
            break;
        };
        let f = |k: usize| le32(pe.b, d + 4 * k).unwrap_or(0);
        let attrs = f(0);
        if (0..8).all(|k| f(k) == 0) {
            break;
        }
        // Version 1 descriptors hold RVAs; the old kind held addresses.
        let fix = |v: u32| -> u32 {
            if attrs & 1 != 0 || v == 0 {
                v
            } else {
                (v as u64).wrapping_sub(pe.image_base) as u32
            }
        };
        let dll = pe.str_at(fix(f(1))).unwrap_or_else(|| "?".into());
        let mut n = Node::field(dll.clone(), "").at(d, 32);
        n.add(
            "Attributes",
            if attrs & 1 != 0 {
                "1 (RVAs)".into()
            } else {
                format!("{attrs} (virtual addresses)")
            },
        );
        n.add("ModuleHandle", pe.rva(fix(f(2))));
        n.add("ImportAddressTable", pe.rva(fix(f(3))));
        n.add("ImportNameTable", pe.rva(fix(f(4))));
        n.add("BoundImportAddressTable", hex(fix(f(5))));
        n.add("UnloadInformationTable", hex(fix(f(6))));
        n.add("TimeDateStamp", date(f(7) as u64));
        let count = thunks(pe, fix(f(4)), fix(f(3)), &dll, &mut n);
        n.value = format!("{count} functions, loaded on first call");
        root.push(n);
        dlls += 1;
    }
    root.value = format!("{dlls} libraries");
    root
}

fn bound_imports(pe: &Pe, rva: u32, size: u32) -> Node {
    let Some(start) = pe.off(rva) else {
        return Node::problem("Bound imports", "outside the file");
    };
    let mut root = Node::field("Bound imports", "").at(start, size);
    let name = |off: u16| cstr(pe.b, start + off as usize, 256).unwrap_or_default();
    let mut at = start;
    let mut n = 0;
    while n < 1024 {
        let (Some(stamp), Some(noff), Some(refs)) =
            (le32(pe.b, at), le16(pe.b, at + 4), le16(pe.b, at + 6))
        else {
            root.warn("Descriptor", "cut short");
            break;
        };
        if stamp == 0 && noff == 0 {
            break;
        }
        let mut d = Node::field(name(noff), format!("bound to {}", date(stamp as u64))).at(at, 8);
        at += 8;
        for _ in 0..refs.min(256) {
            let (Some(s), Some(o)) = (le32(pe.b, at), le16(pe.b, at + 4)) else {
                break;
            };
            d.push(
                Node::field(
                    format!("forwards to {}", name(o)),
                    format!("bound to {}", date(s as u64)),
                )
                .at(at, 8),
            );
            at += 8;
        }
        root.push(d);
        n += 1;
    }
    root.value = format!("{n} libraries");
    root
}

fn exports(pe: &Pe, rva: u32, size: u32) -> Node {
    let Some(d) = pe.off(rva) else {
        return Node::problem("Exports", "outside the file");
    };
    let f = |k: usize| le32(pe.b, d + 4 * k).unwrap_or(0);
    let (stamp, name, base, nfuncs, nnames, funcs, names, ords) =
        (f(1), f(3), f(4), f(5), f(6), f(7), f(8), f(9));
    let mut root = Node::field("Exports", "").at(d, size);
    root.add("Name", pe.str_at(name).unwrap_or_default());
    root.add("TimeDateStamp", date(stamp as u64));
    root.add(
        "Version",
        format!(
            "{}.{}",
            le16(pe.b, d + 8).unwrap_or(0),
            le16(pe.b, d + 10).unwrap_or(0)
        ),
    );
    root.add("OrdinalBase", base.to_string());
    root.add("NumberOfFunctions", nfuncs.to_string());
    root.add("NumberOfNames", nnames.to_string());
    // Index into the address table -> its name.
    let mut named: Vec<Option<String>> = vec![None; (nfuncs as usize).min(65_536)];
    for i in 0..(nnames as usize).min(65_536) {
        let (Some(no), Some(oo)) = (
            pe.off(names.wrapping_add(4 * i as u32)),
            pe.off(ords.wrapping_add(2 * i as u32)),
        ) else {
            root.warn("Names", "the name table leaves the file");
            break;
        };
        let (Some(nr), Some(ord)) = (le32(pe.b, no), le16(pe.b, oo)) else {
            break;
        };
        if let Some(slot) = named.get_mut(ord as usize) {
            *slot = pe.str_at(nr);
        }
    }
    let mut shown = 0;
    for (i, nm) in named.iter().enumerate() {
        let Some(o) = pe.off(funcs.wrapping_add(4 * i as u32)) else {
            root.warn("Functions", "the address table leaves the file");
            break;
        };
        let Some(addr) = le32(pe.b, o).filter(|&a| a != 0) else {
            continue;
        };
        let ord = base.wrapping_add(i as u32);
        let label = nm.clone().unwrap_or_else(|| format!("#{ord}"));
        let forwarded = addr >= rva && addr - rva < size;
        let value = if forwarded {
            format!(
                "ordinal {ord}, forwarded to {}",
                pe.str_at(addr).unwrap_or_default()
            )
        } else if nm.is_none() {
            format!("ordinal {ord} only, {}", pe.rva(addr))
        } else {
            format!("ordinal {ord}, {}", pe.rva(addr))
        };
        shown += 1;
        if shown <= MAX_ITEMS {
            root.push(Node::field(label, value).at(o, 4));
        }
    }
    root.capped(shown);
    root.value = format!("{shown} functions");
    root
}

fn reloc_type(machine: u16, t: u16) -> &'static str {
    match (t, machine) {
        (0, _) => "ABSOLUTE",
        (1, _) => "HIGH",
        (2, _) => "LOW",
        (3, _) => "HIGHLOW",
        (4, _) => "HIGHADJ",
        (5, 0x166 | 0x169 | 0x266) => "MIPS_JMPADDR",
        (5, 0x1c0 | 0x1c2 | 0x1c4) => "ARM_MOV32",
        (5, 0x5032 | 0x5064 | 0x5128) => "RISCV_HIGH20",
        (7, 0x1c0 | 0x1c2 | 0x1c4) => "THUMB_MOV32",
        (7, 0x5032 | 0x5064 | 0x5128) => "RISCV_LOW12I",
        (8, 0x5032 | 0x5064 | 0x5128) => "RISCV_LOW12S",
        (8, 0x6232 | 0x6264) => "LOONGARCH_MARK_LA",
        (9, 0x166 | 0x169 | 0x266) => "MIPS_JMPADDR16",
        (10, _) => "DIR64",
        _ => "reserved",
    }
}

fn relocations(pe: &Pe, rva: u32, size: u32) -> Node {
    let Some(start) = pe.off(rva) else {
        return Node::problem("Base relocations", "outside the file");
    };
    let end = start.saturating_add(size as usize).min(pe.b.len());
    let mut root = Node::field("Base relocations", "").at(start, end - start);
    let (mut at, mut total, mut blocks, mut shown) = (start, 0usize, 0, 0);
    while at + 8 <= end {
        let page = le32(pe.b, at).unwrap_or(0);
        let bsize = le32(pe.b, at + 4).unwrap_or(0) as usize;
        if bsize < 8 || at + bsize > end {
            root.warn("Block", format!("at 0x{at:x} has a bad size {bsize}"));
            break;
        }
        let mut blk = Node::field(format!("Page 0x{page:x}"), "").at(at, bsize);
        let mut kinds: Vec<(&str, usize)> = Vec::new();
        let mut k = at + 8;
        while k + 2 <= at + bsize {
            let e = le16(pe.b, k).unwrap_or(0);
            let (t, off) = (e >> 12, (e & 0xfff) as u32);
            let name = reloc_type(pe.machine, t);
            match kinds.iter_mut().find(|x| x.0 == name) {
                Some(x) => x.1 += 1,
                None => kinds.push((name, 1)),
            }
            total += 1;
            if t != 0 && shown < MAX_ITEMS {
                let target = page.wrapping_add(off);
                let points = match t {
                    3 => pe.off(target).and_then(|o| le32(pe.b, o)).map(u64::from),
                    10 => pe.off(target).and_then(|o| le64(pe.b, o)),
                    _ => None,
                };
                let v = match points {
                    Some(p) => format!("{name}, holds 0x{p:x}"),
                    None => name.to_string(),
                };
                blk.push(Node::field(format!("0x{target:x}"), v).at(k, 2));
                shown += 1;
            }
            // HIGHADJ takes the next entry as its low half.
            k += if t == 4 { 4 } else { 2 };
        }
        blk.value = kinds
            .iter()
            .map(|(n, c)| format!("{n} ×{c}"))
            .collect::<Vec<_>>()
            .join(", ");
        root.push(blk);
        blocks += 1;
        at += bsize;
        if blocks >= MAX_ITEMS {
            root.warn("…", "more blocks not shown");
            break;
        }
    }
    root.value = format!("{total} entries in {blocks} pages");
    root
}

fn tls(pe: &Pe, rva: u32, size: u32) -> Node {
    let Some(d) = pe.off(rva) else {
        return Node::problem("TLS directory", "outside the file");
    };
    let w = pe.ptr_size();
    let mut root = Node::field("TLS directory", "").at(d, size);
    let p = |k: usize| pe.ptr(d + k * w).unwrap_or(0);
    root.add_at("StartAddressOfRawData", hex(p(0)), d, w);
    root.add_at("EndAddressOfRawData", hex(p(1)), d + w, w);
    root.add_at("AddressOfIndex", hex(p(2)), d + 2 * w, w);
    root.add_at("AddressOfCallBacks", hex(p(3)), d + 3 * w, w);
    let zf = le32(pe.b, d + 4 * w).unwrap_or(0);
    root.add_at("SizeOfZeroFill", hex(zf), d + 4 * w, 4);
    let ch = le32(pe.b, d + 4 * w + 4).unwrap_or(0);
    root.add_at("Characteristics", hex(ch), d + 4 * w + 4, 4);
    let mut cbs = Node::field("Callbacks", "");
    let mut n = 0;
    if let Some(list) = pe.va_off(p(3)).filter(|_| p(3) != 0) {
        while n < 256 {
            let Some(cb) = pe.ptr(list + n * w).filter(|&v| v != 0) else {
                break;
            };
            cbs.push(
                Node::field(
                    format!("Callback {n}"),
                    format!(
                        "0x{cb:x}{}",
                        cb.checked_sub(pe.image_base)
                            .and_then(|r| u32::try_from(r).ok())
                            .map(|r| format!(" (RVA {})", pe.rva(r)))
                            .unwrap_or_default()
                    ),
                )
                .at(list + n * w, w),
            );
            n += 1;
        }
    }
    cbs.value = if n == 0 {
        "none".into()
    } else {
        format!("{n}, run before the entry point")
    };
    root.push(cbs);
    root.value = format!("{n} callbacks");
    root
}

const GUARD_FLAGS: &[(u64, &str)] = &[
    (0x100, "CF_INSTRUMENTED"),
    (0x200, "CFW_INSTRUMENTED"),
    (0x400, "CF_FUNCTION_TABLE_PRESENT"),
    (0x800, "SECURITY_COOKIE_UNUSED"),
    (0x1000, "PROTECT_DELAYLOAD_IAT"),
    (0x2000, "DELAYLOAD_IAT_IN_ITS_OWN_SECTION"),
    (0x4000, "CF_EXPORT_SUPPRESSION_INFO_PRESENT"),
    (0x8000, "CF_ENABLE_EXPORT_SUPPRESSION"),
    (0x10000, "CF_LONGJUMP_TABLE_PRESENT"),
    (0x20000, "RF_INSTRUMENTED"),
    (0x40000, "RF_ENABLE"),
    (0x80000, "RF_STRICT"),
    (0x100000, "RETPOLINE_PRESENT"),
    (0x400000, "EH_CONTINUATION_TABLE_PRESENT"),
    (0x800000, "XFG_ENABLED"),
    (0x1000000, "CASTGUARD_PRESENT"),
    (0x2000000, "MEMCPY_PRESENT"),
];

/// Load configuration fields in order: (name, width) where width 0 means
/// pointer-sized. The 32- and 64-bit layouts order two fields differently.
fn load_config_fields(plus: bool) -> Vec<(&'static str, usize)> {
    let mut v = vec![
        ("Size", 4),
        ("TimeDateStamp", 4),
        ("MajorVersion", 2),
        ("MinorVersion", 2),
        ("GlobalFlagsClear", 4),
        ("GlobalFlagsSet", 4),
        ("CriticalSectionDefaultTimeout", 4),
        ("DeCommitFreeBlockThreshold", 0),
        ("DeCommitTotalFreeThreshold", 0),
        ("LockPrefixTable", 0),
        ("MaximumAllocationSize", 0),
        ("VirtualMemoryThreshold", 0),
    ];
    if plus {
        v.extend([("ProcessAffinityMask", 0), ("ProcessHeapFlags", 4)]);
    } else {
        v.extend([("ProcessHeapFlags", 4), ("ProcessAffinityMask", 4)]);
    }
    v.extend([
        ("CSDVersion", 2),
        ("DependentLoadFlags", 2),
        ("EditList", 0),
        ("SecurityCookie", 0),
        ("SEHandlerTable", 0),
        ("SEHandlerCount", 0),
        ("GuardCFCheckFunctionPointer", 0),
        ("GuardCFDispatchFunctionPointer", 0),
        ("GuardCFFunctionTable", 0),
        ("GuardCFFunctionCount", 0),
        ("GuardFlags", 4),
        ("CodeIntegrity.Flags", 2),
        ("CodeIntegrity.Catalog", 2),
        ("CodeIntegrity.CatalogOffset", 4),
        ("CodeIntegrity.Reserved", 4),
        ("GuardAddressTakenIatEntryTable", 0),
        ("GuardAddressTakenIatEntryCount", 0),
        ("GuardLongJumpTargetTable", 0),
        ("GuardLongJumpTargetCount", 0),
        ("DynamicValueRelocTable", 0),
        ("CHPEMetadataPointer", 0),
        ("GuardRFFailureRoutine", 0),
        ("GuardRFFailureRoutineFunctionPointer", 0),
        ("DynamicValueRelocTableOffset", 4),
        ("DynamicValueRelocTableSection", 2),
        ("Reserved2", 2),
        ("GuardRFVerifyStackPointerFunctionPointer", 0),
        ("HotPatchTableOffset", 4),
        ("Reserved3", 4),
        ("EnclaveConfigurationPointer", 0),
        ("VolatileMetadataPointer", 0),
        ("GuardEHContinuationTable", 0),
        ("GuardEHContinuationCount", 0),
        ("GuardXFGCheckFunctionPointer", 0),
        ("GuardXFGDispatchFunctionPointer", 0),
        ("GuardXFGTableDispatchFunctionPointer", 0),
        ("CastGuardOsDeterminedFailureMode", 0),
        ("GuardMemcpyFunctionPointer", 0),
    ]);
    v
}

fn load_config(pe: &Pe, rva: u32, _size: u32) -> Node {
    let Some(d) = pe.off(rva) else {
        return Node::problem("Load configuration", "outside the file");
    };
    let size = le32(pe.b, d).unwrap_or(0) as usize;
    let mut root = Node::field("Load configuration", format!("{size} bytes")).at(d, size);
    let mut vals: Vec<(&str, u64)> = Vec::new();
    let mut at = 0usize;
    for (name, w) in load_config_fields(pe.plus) {
        let w = if w == 0 { pe.ptr_size() } else { w };
        if at + w > size.max(4) {
            break;
        }
        let v = match w {
            2 => le16(pe.b, d + at).map(u64::from),
            4 => le32(pe.b, d + at).map(u64::from),
            _ => le64(pe.b, d + at),
        };
        let Some(v) = v else {
            root.warn(name, "cut short by the end of the file");
            break;
        };
        let shown = match name {
            "GuardFlags" => {
                let stride = v >> 28 & 0xf;
                format!(
                    "{}{}",
                    flags(v & 0x0fff_ffff, GUARD_FLAGS),
                    if stride != 0 {
                        format!(", {stride} extra bytes a table entry")
                    } else {
                        String::new()
                    }
                )
            }
            "TimeDateStamp" => date(v),
            n if n.ends_with("Count") || n == "Size" => v.to_string(),
            _ => hex(v),
        };
        root.add_at(name, shown, d + at, w);
        vals.push((name, v));
        at += w;
    }
    let get = |n: &str| vals.iter().find(|x| x.0 == n).map_or(0, |x| x.1);
    let stride = 4 + (get("GuardFlags") >> 28 & 0xf) as usize;
    for (table, count, label, entry) in [
        (
            "GuardCFFunctionTable",
            "GuardCFFunctionCount",
            "CFG function table",
            stride,
        ),
        (
            "GuardAddressTakenIatEntryTable",
            "GuardAddressTakenIatEntryCount",
            "CFG address-taken IAT entries",
            stride,
        ),
        (
            "GuardLongJumpTargetTable",
            "GuardLongJumpTargetCount",
            "CFG longjmp targets",
            stride,
        ),
        (
            "GuardEHContinuationTable",
            "GuardEHContinuationCount",
            "EH continuation targets",
            stride,
        ),
        ("SEHandlerTable", "SEHandlerCount", "Safe SEH handlers", 4),
    ] {
        let (va, n) = (get(table), get(count) as usize);
        if va == 0 || (table == "SEHandlerTable" && pe.plus) {
            continue;
        }
        let mut t = Node::field(label, format!("{n} entries"));
        match pe.va_off(va) {
            Some(o) => {
                t = t.at(o, n.saturating_mul(entry));
                for i in 0..n.min(MAX_ITEMS) {
                    let Some(r) = le32(pe.b, o + i * entry) else {
                        t.warn("Entries", "cut short by the end of the file");
                        break;
                    };
                    let extra = if entry > 4 {
                        pe.b.get(o + i * entry + 4)
                            .map(|f| format!(", flags 0x{f:x}"))
                            .unwrap_or_default()
                    } else {
                        String::new()
                    };
                    t.push(
                        Node::field(format!("0x{r:x}"), format!("{}{extra}", pe.rva(r)))
                            .at(o + i * entry, entry),
                    );
                }
                t.capped(n);
            }
            None => t.warn("Table", "outside the file"),
        }
        root.push(t);
    }
    root
}

const X64_REGS: [&str; 16] = [
    "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13",
    "r14", "r15",
];

/// One x64 UNWIND_INFO, its codes in words.
pub(crate) fn unwind_x64(pe: &Pe, rva: u32, depth: usize) -> Node {
    let Some(u) = pe.off(rva) else {
        return Node::problem("Unwind info", format!("0x{rva:x} is outside the file"));
    };
    let b = pe.b;
    let (Some(&vf), Some(&prolog), Some(&ncodes), Some(&frame)) =
        (b.get(u), b.get(u + 1), b.get(u + 2), b.get(u + 3))
    else {
        return Node::problem("Unwind info", "cut short");
    };
    let (version, fl) = (vf & 7, vf >> 3);
    let mut n = Node::field(
        "Unwind info",
        format!("version {version}, prolog {prolog} bytes, {ncodes} code slots"),
    )
    .at(u, 4 + 2 * ((ncodes as usize + 1) & !1));
    n.add(
        "Flags",
        flags(
            fl as u64,
            &[(1, "EHANDLER"), (2, "UHANDLER"), (4, "CHAININFO")],
        ),
    );
    let (freg, foff) = (frame & 15, (frame >> 4) as u32 * 16);
    if freg != 0 {
        n.add(
            "Frame register",
            format!("{} at rsp+0x{foff:x}", X64_REGS[freg as usize]),
        );
    }
    let slot = |i: usize| le16(b, u + 4 + 2 * i);
    let mut i = 0usize;
    while i < ncodes as usize {
        let Some(code) = slot(i) else {
            n.warn("Codes", "cut short");
            break;
        };
        let (at, op, info) = (code & 0xff, (code >> 8) & 15, (code >> 12) as usize);
        let next = |k: usize| slot(i + k).unwrap_or(0) as u32;
        let next32 = |k: usize| next(k) | next(k + 1) << 16;
        let (text, used) = match op {
            0 => (format!("push {}", X64_REGS[info]), 1),
            1 if info == 0 => (format!("sub rsp, 0x{:x}", next(1) * 8), 2),
            1 => (format!("sub rsp, 0x{:x}", next32(1)), 3),
            2 => (format!("sub rsp, 0x{:x}", info * 8 + 8), 1),
            3 => (
                format!(
                    "lea {}, [rsp+0x{foff:x}] (frame pointer)",
                    X64_REGS[freg as usize]
                ),
                1,
            ),
            4 => (
                format!("mov [rsp+0x{:x}], {}", next(1) * 8, X64_REGS[info]),
                2,
            ),
            5 => (
                format!("mov [rsp+0x{:x}], {}", next32(1), X64_REGS[info]),
                3,
            ),
            6 if version >= 2 => (format!("epilog at {}", info), 2),
            8 => (format!("movaps [rsp+0x{:x}], xmm{info}", next(1) * 16), 2),
            9 => (format!("movaps [rsp+0x{:x}], xmm{info}", next32(1)), 3),
            10 => (
                format!(
                    "push machine frame{}",
                    if info == 1 { " with error code" } else { "" }
                ),
                1,
            ),
            _ => (format!("unknown operation {op}"), 1),
        };
        n.push(Node::field(format!("+0x{at:x}"), text).at(u + 4 + 2 * i, 2 * used));
        i += used;
    }
    let tail = u + 4 + 2 * ((ncodes as usize + 1) & !1);
    if fl & 4 != 0 {
        // A chained entry: the unwind of the function this fragment is part of.
        if let (Some(begin), Some(end), Some(info)) =
            (le32(b, tail), le32(b, tail + 4), le32(b, tail + 8))
        {
            let mut c = Node::field("Chained to", format!("0x{begin:x}..0x{end:x}")).at(tail, 12);
            if depth < 8 {
                c.push(unwind_x64(pe, info, depth + 1));
            }
            n.push(c);
        }
    } else if fl & 3 != 0 {
        if let Some(h) = le32(b, tail) {
            n.push(Node::field("Exception handler", pe.rva(h)).at(tail, 4));
        }
    }
    n
}

fn exceptions(pe: &Pe, rva: u32, size: u32) -> Node {
    let Some(start) = pe.off(rva) else {
        return Node::problem("Exception directory", "outside the file");
    };
    let mut root = Node::field("Exception directory", "").at(start, size);
    match pe.machine {
        0x8664 => {
            let n = size as usize / 12;
            for i in 0..n.min(MAX_ITEMS) {
                let o = start + 12 * i;
                let (Some(begin), Some(end), Some(info)) =
                    (le32(pe.b, o), le32(pe.b, o + 4), le32(pe.b, o + 8))
                else {
                    root.warn("Entries", "cut short by the end of the file");
                    break;
                };
                let mut f = Node::field(
                    format!("0x{begin:x}"),
                    format!("{} bytes of code", end.wrapping_sub(begin)),
                )
                .at(o, 12);
                f.add("BeginAddress", pe.rva(begin));
                f.add("EndAddress", hex(end));
                f.add("UnwindInfoAddress", hex(info));
                f.push(unwind_x64(pe, info & !1, 0));
                root.push(f);
            }
            root.capped(n);
            root.value = format!("{n} functions");
        }
        0xaa64 | 0xa641 | 0x1c4 => {
            let n = size as usize / 8;
            for i in 0..n.min(MAX_ITEMS) {
                let o = start + 8 * i;
                let (Some(begin), Some(data)) = (le32(pe.b, o), le32(pe.b, o + 4)) else {
                    break;
                };
                let mut f = Node::field(format!("0x{begin:x}"), "").at(o, 8);
                let arm64 = pe.machine != 0x1c4;
                match data & 3 {
                    0 => {
                        f.value = format!("unwind data at {}", pe.rva(data));
                        if let Some(x) = pe.off(data).and_then(|x| le32(pe.b, x)) {
                            let len = (x & 0x3ffff) * if arm64 { 4 } else { 2 };
                            f.add("Function length", format!("{len} bytes"));
                            f.add("Version", (x >> 18 & 3).to_string());
                            f.add("Has exception data", (x >> 20 & 1 == 1).to_string());
                            f.add("Epilog count", (x >> 22 & 31).to_string());
                            f.add("Code words", (x >> 27 & 31).to_string());
                        }
                    }
                    kind if arm64 => {
                        let len = (data >> 2 & 0x7ff) * 4;
                        f.value = format!(
                            "packed unwind{}, {len} bytes of code",
                            if kind == 2 { " (fragment)" } else { "" }
                        );
                        f.add("RegF", (data >> 13 & 7).to_string());
                        f.add("RegI", (data >> 16 & 15).to_string());
                        f.add("H (homes parameters)", (data >> 20 & 1).to_string());
                        f.add("CR", (data >> 21 & 3).to_string());
                        f.add("Frame size", format!("{} bytes", (data >> 23 & 0x1ff) * 16));
                    }
                    _ => {
                        f.value =
                            format!("packed unwind, {} bytes of code", (data >> 2 & 0x7ff) * 2);
                    }
                }
                root.push(f);
            }
            root.capped(n);
            root.value = format!("{n} functions");
        }
        _ => {
            root.value = format!("{size} bytes, not decoded for this machine");
        }
    }
    root
}

fn debug_type(t: u32) -> &'static str {
    match t {
        0 => "UNKNOWN",
        1 => "COFF",
        2 => "CODEVIEW",
        3 => "FPO",
        4 => "MISC",
        5 => "EXCEPTION",
        6 => "FIXUP",
        7 => "OMAP_TO_SRC",
        8 => "OMAP_FROM_SRC",
        9 => "BORLAND",
        11 => "CLSID",
        12 => "VC_FEATURE",
        13 => "POGO",
        14 => "ILTCG",
        15 => "MPX",
        16 => "REPRO",
        17 => "EMBEDDED_PORTABLE_PDB",
        19 => "PDBCHECKSUM",
        20 => "EX_DLLCHARACTERISTICS",
        _ => "?",
    }
}

/// A CodeView record: where the PDB is, and the GUID and age that match it.
pub(crate) fn codeview(b: &[u8], o: usize, size: usize) -> Node {
    let mut n = Node::field("CodeView", "").at(o, size);
    match bytes(b, o, 4) {
        Some(b"RSDS") => {
            let g = guid(b, o + 4).unwrap_or_default();
            let age = le32(b, o + 20).unwrap_or(0);
            let path = cstr(b, o + 24, size.saturating_sub(24).min(1024)).unwrap_or_default();
            n.value = format!("RSDS {path}");
            n.add("GUID", g.clone());
            n.add("Age", age.to_string());
            n.add("PDB", path);
            // How symbol servers name it.
            n.add(
                "Symbol server key",
                format!("{}{age:X}", g.replace('-', "")),
            );
        }
        Some(b"NB10") => {
            let sig = le32(b, o + 8).unwrap_or(0);
            let age = le32(b, o + 12).unwrap_or(0);
            let path = cstr(b, o + 16, size.saturating_sub(16).min(1024)).unwrap_or_default();
            n.value = format!("NB10 {path}");
            n.add("Signature", date(sig as u64));
            n.add("Age", age.to_string());
            n.add("PDB", path);
        }
        Some(s) => n.value = format!("signature {}", hexdump(s, 4)),
        None => n.warn = true,
    }
    n
}

fn debug(pe: &Pe, rva: u32, size: u32) -> Node {
    let Some(start) = pe.off(rva) else {
        return Node::problem("Debug directory", "outside the file");
    };
    let n = size as usize / 28;
    let mut root = Node::field("Debug directory", format!("{n} entries")).at(start, size);
    for i in 0..n.min(64) {
        let o = start + 28 * i;
        let f = |k: usize| le32(pe.b, o + k).unwrap_or(0);
        let (t, dsize, ptr) = (f(12), f(16) as usize, f(24) as usize);
        let mut e = Node::field(debug_type(t), format!("{dsize} bytes")).at(o, 28);
        e.add("TimeDateStamp", date(f(4) as u64));
        e.add(
            "Version",
            format!(
                "{}.{}",
                le16(pe.b, o + 8).unwrap_or(0),
                le16(pe.b, o + 10).unwrap_or(0)
            ),
        );
        e.add("AddressOfRawData", hex(f(20)));
        e.add("PointerToRawData", hex(ptr as u64));
        let data = bytes(pe.b, ptr, dsize);
        match (t, data) {
            (_, None) if dsize > 0 => e.warn("Data", "outside the file"),
            (2, Some(_)) => {
                let cv = codeview(pe.b, ptr, dsize);
                e.value = cv.value.clone();
                e.push(cv);
            }
            (16, Some(d)) if d.len() >= 4 => {
                let len = le32(d, 0).unwrap_or(0) as usize;
                e.add(
                    "Hash",
                    hexdump(d.get(4..4 + len.min(d.len() - 4)).unwrap_or(&[]), 64),
                );
            }
            (16, _) => e.add("Hash", "none: the time stamp is a hash of the file"),
            (12, Some(d)) => {
                for (k, name) in ["pre-VC++ 11.0", "C/C++", "/GS", "/sdl", "guardN"]
                    .iter()
                    .enumerate()
                {
                    if let Some(v) = le32(d, 4 * k) {
                        e.add(*name, v.to_string());
                    }
                }
            }
            (13, Some(d)) => {
                let mut k = 4;
                let mut count = 0;
                while k + 8 < d.len() && count < 512 {
                    let (r, s) = (le32(d, k).unwrap_or(0), le32(d, k + 4).unwrap_or(0));
                    let name = cstr(d, k + 8, 256).unwrap_or_default();
                    k += (8 + name.len() + 1 + 3) & !3;
                    e.add(name, format!("{}, {s} bytes", pe.rva(r)));
                    count += 1;
                }
            }
            (20, Some(d)) => {
                if let Some(v) = le32(d, 0) {
                    e.add(
                        "Flags",
                        flags(
                            v as u64,
                            &[
                                (1, "CET_COMPAT"),
                                (2, "CET_COMPAT_STRICT_MODE"),
                                (4, "CET_SET_CONTEXT_IP_VALIDATION_RELAXED_MODE"),
                                (8, "CET_DYNAMIC_APIS_ALLOW_IN_PROC"),
                                (0x40, "FORWARD_CFI_COMPAT"),
                                (0x80, "HOTPATCH_COMPATIBLE"),
                            ],
                        ),
                    );
                }
            }
            (19, Some(d)) => {
                let alg = cstr(d, 0, 64).unwrap_or_default();
                e.add("Algorithm", alg.clone());
                e.add(
                    "Checksum",
                    hexdump(d.get(alg.len() + 1..).unwrap_or(&[]), 64),
                );
            }
            _ => {}
        }
        root.push(e);
    }
    root
}

fn clr(pe: &Pe, rva: u32, size: u32) -> Node {
    dotnet::clr(pe, rva, size)
}

fn resource_tree(pe: &Pe, rva: u32, size: u32) -> Node {
    resources::tree(pe, rva, size)
}

fn iat(pe: &Pe, rva: u32, size: u32) -> Node {
    Node::field(
        "Import address table",
        format!("{} slots", size as usize / pe.ptr_size()),
    )
    .at(pe.off(rva).unwrap_or(0), size)
}

/// The image digest Authenticode signs: the whole file but the checksum,
/// the certificate directory entry and the certificates themselves.
pub(crate) fn authenticode_digest(pe: &Pe, alg: &str) -> Option<String> {
    let (cert_off, cert_size) = pe.dir(4).unwrap_or((pe.b.len() as u32, 0));
    let dir4 = pe.dirs_off + 4 * 8;
    let (c, s) = (cert_off as usize, cert_size as usize);
    if c > pe.b.len() || dir4 + 8 > pe.b.len() || pe.csum_off + 4 > dir4 {
        return None;
    }
    let mut data = Vec::with_capacity(pe.b.len());
    data.extend_from_slice(&pe.b[..pe.csum_off]);
    data.extend_from_slice(&pe.b[pe.csum_off + 4..dir4]);
    data.extend_from_slice(&pe.b[dir4 + 8..c.max(dir4 + 8)]);
    if let Some(rest) = pe.b.get(c.saturating_add(s)..) {
        data.extend_from_slice(rest);
    }
    Some(match alg {
        "SHA-256" => crate::hash::sha256(&data),
        "SHA-1" => crate::hash::sha1(&data),
        "MD5" => crate::hash::md5(&data),
        _ => return None,
    })
}

fn certificates(pe: &Pe, off: u32, size: u32) -> Node {
    let start = off as usize;
    let end = start.saturating_add(size as usize);
    let mut root = Node::field("Certificates", format!("{size} bytes")).at(start, size);
    if end > pe.b.len() {
        root.warn("Table", "runs past the end of the file");
    }
    let end = end.min(pe.b.len());
    let mut at = start;
    let mut n = 0;
    while at + 8 <= end && n < 64 {
        let len = le32(pe.b, at).unwrap_or(0) as usize;
        let rev = le16(pe.b, at + 4).unwrap_or(0);
        let kind = le16(pe.b, at + 6).unwrap_or(0);
        if len < 8 || at + len > end {
            root.warn("WIN_CERTIFICATE", format!("bad length {len} at 0x{at:x}"));
            break;
        }
        let kname = match kind {
            1 => "X.509",
            2 => "PKCS #7 SignedData (Authenticode)",
            3 => "reserved",
            4 => "terminal server protocol stack",
            _ => "unknown",
        };
        let mut c = Node::field("WIN_CERTIFICATE", kname).at(at, len);
        c.add(
            "Revision",
            format!(
                "0x{rev:04x}{}",
                match rev {
                    0x100 => " (1.0)",
                    0x200 => " (2.0)",
                    _ => "",
                }
            ),
        );
        let blob = &pe.b[at + 8..at + len];
        if kind == 2 {
            let sig = der::pkcs7(blob, at + 8);
            if let Some((alg, digest)) = der::authenticode_digest_of(blob) {
                match authenticode_digest(pe, &alg) {
                    Some(mine) if mine == digest => c.add(
                        "Image digest",
                        format!("{alg} {digest} (matches the file)"),
                    ),
                    Some(mine) => c.warn(
                        "Image digest",
                        format!("{alg} {digest} is signed, but the file's is {mine}: it was changed after signing"),
                    ),
                    None => c.add("Image digest", format!("{alg} {digest} (not checked)")),
                }
            }
            c.push(sig);
        }
        root.push(c);
        at += (len + 7) & !7;
        n += 1;
    }
    root.value = format!("{n} signatures, {size} bytes");
    root
}

/// The end of what the image's headers and sections account for.
pub(crate) fn image_end(pe: &Pe) -> usize {
    pe.sections
        .iter()
        .filter(|s| s.raw_size > 0)
        .map(|s| s.raw_ptr as usize + s.raw_size as usize)
        .max()
        .unwrap_or(0)
        .max(pe.headers_size as usize)
}

fn overlay(pe: &Pe) -> Node {
    let end = image_end(pe);
    let len = pe.b.len();
    if end >= len {
        return Node::field("Overlay", "none");
    }
    // The certificate table lives past the sections but isn't overlay.
    let (cert, csize) = pe
        .dir(4)
        .map_or((len, 0), |(o, s)| (o as usize, s as usize));
    let stop = if cert >= end && cert < len { cert } else { len };
    let size = stop - end;
    let mut n =
        Node::field("Overlay", format!("{size} bytes after the last section")).at(end, size);
    if size == 0 {
        n.value = "none besides the certificates".into();
        return n;
    }
    let data = &pe.b[end..stop];
    let what = super::kind(data).unwrap_or("data");
    n.add("Holds", what.to_string());
    n.add(
        "Entropy",
        format!("{:.2} bits a byte", crate::entropy::shannon(data)),
    );
    n.add("Starts", hexdump(data, 32));
    if cert >= end && cert < len && cert + csize < len {
        n.add(
            "After the certificates",
            format!("{} more bytes", len - cert - csize),
        );
    }
    n
}

/// The PE checksum: 16-bit one's-complement sum of the file, skipping the
/// checksum field, plus the file's length.
pub fn checksum(b: &[u8], csum_off: usize) -> u32 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i < b.len() {
        if i == csum_off || i == csum_off + 2 {
            i += 2;
            continue;
        }
        let w = b[i] as u32 | (*b.get(i + 1).unwrap_or(&0) as u32) << 8;
        sum += w;
        sum = (sum & 0xffff) + (sum >> 16);
        i += 2;
    }
    sum = (sum & 0xffff) + (sum >> 16);
    sum.wrapping_add(b.len() as u32)
}

fn checksum_node(pe: &Pe) -> Node {
    let stored = le32(pe.b, pe.csum_off).unwrap_or(0);
    let mine = checksum(pe.b, pe.csum_off);
    let n = if stored == mine {
        Node::field("Checksum", format!("0x{stored:x} (matches the file)"))
    } else if stored == 0 {
        Node::field(
            "Checksum",
            format!(
                "not set; the file's would be 0x{mine:x} (only drivers and system DLLs need one)"
            ),
        )
    } else {
        Node::problem(
            "Checksum",
            format!(
                "0x{stored:x} stored, but the file's is 0x{mine:x}: it was changed after linking"
            ),
        )
    };
    n.at(pe.csum_off, 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pe_checksum_of_a_tiny_buffer() {
        // Words 0x0201 and 0x0403 around a skipped checksum field.
        let b = [1u8, 2, 0xff, 0xff, 0xff, 0xff, 3, 4];
        assert_eq!(checksum(&b, 2), 0x0201 + 0x0403 + 8);
    }
}
