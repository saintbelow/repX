//! ELF: headers, the dynamic section, symbol versions, hash tables, notes,
//! relocations per CPU, init and fini arrays, `.eh_frame` with its rules per
//! address, core dumps and Linux kernel modules.

use super::cfi::{self, Layout};
use super::{bytes, cstr, elf_reloc, flags, hex, hexdump, printable, Node, MAX_ITEMS};

#[derive(Clone, Debug)]
struct Sh {
    name: String,
    ty: u32,
    flags: u64,
    addr: u64,
    off: u64,
    size: u64,
    link: u32,
    info: u32,
    align: u64,
    entsize: u64,
}

#[derive(Clone, Debug)]
struct Ph {
    ty: u32,
    flags: u32,
    off: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

#[derive(Clone, Debug, Default)]
struct Sym {
    name: String,
    value: u64,
    size: u64,
    info: u8,
    other: u8,
    shndx: u16,
}

struct Elf<'a> {
    b: &'a [u8],
    w64: bool,
    be: bool,
    machine: u16,
    etype: u16,
    sections: Vec<Sh>,
    segments: Vec<Ph>,
}

impl<'a> Elf<'a> {
    fn u16(&self, o: usize) -> Option<u16> {
        if self.be {
            super::be16(self.b, o)
        } else {
            super::le16(self.b, o)
        }
    }
    fn u32(&self, o: usize) -> Option<u32> {
        if self.be {
            super::be32(self.b, o)
        } else {
            super::le32(self.b, o)
        }
    }
    fn u64(&self, o: usize) -> Option<u64> {
        if self.be {
            super::be64(self.b, o)
        } else {
            super::le64(self.b, o)
        }
    }
    /// An address-sized word.
    fn word(&self, o: usize) -> Option<u64> {
        if self.w64 {
            self.u64(o)
        } else {
            self.u32(o).map(u64::from)
        }
    }
    fn ws(&self) -> usize {
        if self.w64 {
            8
        } else {
            4
        }
    }

    /// A section's bytes, if it has any in the file.
    fn data(&self, s: &Sh) -> Option<&'a [u8]> {
        if s.ty == 8 {
            return None;
        }
        bytes(
            self.b,
            usize::try_from(s.off).ok()?,
            usize::try_from(s.size).ok()?,
        )
    }

    /// The file offset of a virtual address, through the loaded segments,
    /// else the sections.
    fn addr_off(&self, a: u64) -> Option<usize> {
        for p in self.segments.iter().filter(|p| p.ty == 1) {
            if a >= p.vaddr && a - p.vaddr < p.filesz {
                return usize::try_from(p.off.checked_add(a - p.vaddr)?).ok();
            }
        }
        for s in self.sections.iter().filter(|s| s.addr != 0 && s.ty != 8) {
            if a >= s.addr && a - s.addr < s.size {
                return usize::try_from(s.off.checked_add(a - s.addr)?).ok();
            }
        }
        None
    }

    fn section_name(&self, i: u16) -> String {
        match i {
            0 => "UND".into(),
            0xfff1 => "ABS".into(),
            0xfff2 => "COMMON".into(),
            _ => self
                .sections
                .get(i as usize)
                .map_or_else(|| format!("section {i}"), |s| s.name.clone()),
        }
    }

    /// The symbols of a SYMTAB or DYNSYM section.
    fn symbols(&self, idx: usize) -> Vec<Sym> {
        let Some(s) = self.sections.get(idx) else {
            return Vec::new();
        };
        let (Some(d), Some(strs)) = (
            self.data(s),
            self.sections
                .get(s.link as usize)
                .and_then(|t| self.data(t)),
        ) else {
            return Vec::new();
        };
        let size = if self.w64 { 24 } else { 16 };
        let base = s.off as usize;
        (0..(d.len() / size).min(200_000))
            .map(|i| {
                let o = base + i * size;
                let (value, sz, info, other, shndx) = if self.w64 {
                    (
                        self.u64(o + 8).unwrap_or(0),
                        self.u64(o + 16).unwrap_or(0),
                        self.b.get(o + 4).copied().unwrap_or(0),
                        self.b.get(o + 5).copied().unwrap_or(0),
                        self.u16(o + 6).unwrap_or(0),
                    )
                } else {
                    (
                        self.u32(o + 4).unwrap_or(0) as u64,
                        self.u32(o + 8).unwrap_or(0) as u64,
                        self.b.get(o + 12).copied().unwrap_or(0),
                        self.b.get(o + 13).copied().unwrap_or(0),
                        self.u16(o + 14).unwrap_or(0),
                    )
                };
                let n = self.u32(o).unwrap_or(0) as usize;
                Sym {
                    name: cstr(strs, n, 1024)
                        .map(|s| printable(&s))
                        .unwrap_or_default(),
                    value,
                    size: sz,
                    info,
                    other,
                    shndx,
                }
            })
            .collect()
    }

    fn find(&self, ty: u32) -> Option<usize> {
        self.sections.iter().position(|s| s.ty == ty)
    }

    fn named(&self, name: &str) -> Option<&Sh> {
        self.sections.iter().find(|s| s.name == name)
    }
}

pub fn machine_name(m: u16) -> &'static str {
    match m {
        0 => "none",
        2 => "SPARC",
        3 => "i386",
        4 => "m68k",
        8 => "MIPS",
        10 => "MIPS (little-endian RS3000)",
        20 => "PowerPC",
        21 => "PowerPC64",
        22 => "S/390",
        40 => "ARM",
        42 => "SuperH",
        43 => "SPARC V9",
        50 => "IA-64",
        62 => "x86-64",
        83 => "AVR",
        92 => "OpenRISC",
        94 => "Xtensa",
        105 => "MSP430",
        164 => "Hexagon",
        183 => "AArch64",
        190 => "CUDA",
        224 => "AMDGPU",
        243 => "RISC-V",
        247 => "BPF",
        258 => "LoongArch",
        _ => "unknown",
    }
}

fn type_name(t: u16) -> &'static str {
    match t {
        0 => "none",
        1 => "relocatable",
        2 => "executable",
        3 => "shared object",
        4 => "core dump",
        _ => "OS or processor specific",
    }
}

fn ph_type(machine: u16, t: u32) -> String {
    match (t, machine) {
        (0, _) => "NULL".into(),
        (1, _) => "LOAD".into(),
        (2, _) => "DYNAMIC".into(),
        (3, _) => "INTERP".into(),
        (4, _) => "NOTE".into(),
        (5, _) => "SHLIB".into(),
        (6, _) => "PHDR".into(),
        (7, _) => "TLS".into(),
        (0x6474_e550, _) => "GNU_EH_FRAME".into(),
        (0x6474_e551, _) => "GNU_STACK".into(),
        (0x6474_e552, _) => "GNU_RELRO".into(),
        (0x6474_e553, _) => "GNU_PROPERTY".into(),
        (0x6474_e554, _) => "GNU_SFRAME".into(),
        (0x7000_0001, 40) => "ARM_EXIDX".into(),
        (0x7000_0000, 8) => "MIPS_REGINFO".into(),
        (0x7000_0003, 8) => "MIPS_ABIFLAGS".into(),
        (0x7000_0003, 243) => "RISCV_ATTRIBUTES".into(),
        (0x7000_0002, 183) => "AARCH64_MEMTAG_MTE".into(),
        _ => format!("0x{t:x}"),
    }
}

fn sh_type(machine: u16, t: u32) -> String {
    match (t, machine) {
        (0, _) => "NULL".into(),
        (1, _) => "PROGBITS".into(),
        (2, _) => "SYMTAB".into(),
        (3, _) => "STRTAB".into(),
        (4, _) => "RELA".into(),
        (5, _) => "HASH".into(),
        (6, _) => "DYNAMIC".into(),
        (7, _) => "NOTE".into(),
        (8, _) => "NOBITS".into(),
        (9, _) => "REL".into(),
        (10, _) => "SHLIB".into(),
        (11, _) => "DYNSYM".into(),
        (14, _) => "INIT_ARRAY".into(),
        (15, _) => "FINI_ARRAY".into(),
        (16, _) => "PREINIT_ARRAY".into(),
        (17, _) => "GROUP".into(),
        (18, _) => "SYMTAB_SHNDX".into(),
        (19, _) => "RELR".into(),
        (0x6fff_fff6, _) => "GNU_HASH".into(),
        (0x6fff_fffd, _) => "GNU_verdef".into(),
        (0x6fff_fffe, _) => "GNU_verneed".into(),
        (0x6fff_ffff, _) => "GNU_versym".into(),
        (0x6fff_fff5, _) => "GNU_ATTRIBUTES".into(),
        (0x6fff_4c00..=0x6fff_4c1f, _) => format!("LLVM_0x{t:x}"),
        (0x7000_0001, 40) => "ARM_EXIDX".into(),
        (0x7000_0001, 62) => "X86_64_UNWIND".into(),
        (0x7000_0003, 40) => "ARM_ATTRIBUTES".into(),
        (0x7000_0003, 243) => "RISCV_ATTRIBUTES".into(),
        (0x7000_0006, 8) => "MIPS_REGINFO".into(),
        (0x7000_000d, 8) => "MIPS_OPTIONS".into(),
        (0x7000_002a, 8) => "MIPS_ABIFLAGS".into(),
        _ => format!("0x{t:x}"),
    }
}

const SH_FLAGS: &[(u64, &str)] = &[
    (0x1, "WRITE"),
    (0x2, "ALLOC"),
    (0x4, "EXECINSTR"),
    (0x10, "MERGE"),
    (0x20, "STRINGS"),
    (0x40, "INFO_LINK"),
    (0x80, "LINK_ORDER"),
    (0x100, "OS_NONCONFORMING"),
    (0x200, "GROUP"),
    (0x400, "TLS"),
    (0x800, "COMPRESSED"),
    (0x20_0000, "GNU_RETAIN"),
    (0x8000_0000, "EXCLUDE"),
];

/// Read the headers; `None` when it isn't an ELF file at all.
fn open(b: &[u8]) -> Option<Elf<'_>> {
    if b.get(..4)? != b"\x7fELF" {
        return None;
    }
    let w64 = *b.get(4)? == 2;
    let be = *b.get(5)? == 2;
    let mut e = Elf {
        b,
        w64,
        be,
        machine: 0,
        etype: 0,
        sections: Vec::new(),
        segments: Vec::new(),
    };
    e.etype = e.u16(16)?;
    e.machine = e.u16(18)?;
    let (phoff, shoff) = if w64 {
        (e.u64(32)?, e.u64(40)?)
    } else {
        (e.u32(28)? as u64, e.u32(32)? as u64)
    };
    let h = if w64 { 52 } else { 40 };
    let (phent, phnum, shent, mut shnum, mut shstr) = (
        e.u16(h + 2)? as usize,
        e.u16(h + 4)? as usize,
        e.u16(h + 6)? as usize,
        e.u16(h + 8)? as usize,
        e.u16(h + 10)? as usize,
    );
    let shoff = usize::try_from(shoff).ok();
    if let Some(so) = shoff.filter(|&o| o != 0) {
        // Extended numbering: section 0 holds the real counts.
        if shnum == 0 {
            shnum = if w64 {
                e.u64(so + 32).unwrap_or(0) as usize
            } else {
                e.u32(so + 20).unwrap_or(0) as usize
            };
        }
        if shstr == 0xffff {
            shstr = e.u32(so + if w64 { 40 } else { 24 }).unwrap_or(0) as usize;
        }
        let shent = if shent == 0 { 64 } else { shent };
        for i in 0..shnum.min(65_536) {
            let Some(o) = i.checked_mul(shent).and_then(|x| x.checked_add(so)) else {
                break;
            };
            let sh = if w64 {
                (|| {
                    Some(Sh {
                        name: e.u32(o)?.to_string(),
                        ty: e.u32(o + 4)?,
                        flags: e.u64(o + 8)?,
                        addr: e.u64(o + 16)?,
                        off: e.u64(o + 24)?,
                        size: e.u64(o + 32)?,
                        link: e.u32(o + 40)?,
                        info: e.u32(o + 44)?,
                        align: e.u64(o + 48)?,
                        entsize: e.u64(o + 56)?,
                    })
                })()
            } else {
                (|| {
                    Some(Sh {
                        name: e.u32(o)?.to_string(),
                        ty: e.u32(o + 4)?,
                        flags: e.u32(o + 8)? as u64,
                        addr: e.u32(o + 12)? as u64,
                        off: e.u32(o + 16)? as u64,
                        size: e.u32(o + 20)? as u64,
                        link: e.u32(o + 24)?,
                        info: e.u32(o + 28)?,
                        align: e.u32(o + 32)? as u64,
                        entsize: e.u32(o + 36)? as u64,
                    })
                })()
            };
            match sh {
                Some(s) => e.sections.push(s),
                None => break,
            }
        }
        // Names, from the section-name string table.
        let names = e.sections.get(shstr).and_then(|s| e.data(s));
        for s in &mut e.sections {
            let n: usize = s.name.parse().unwrap_or(0);
            s.name = names
                .and_then(|t| cstr(t, n, 256))
                .map(|x| printable(&x))
                .unwrap_or_default();
        }
    }
    if let Some(po) = usize::try_from(phoff).ok().filter(|&o| o != 0) {
        let phent = if phent == 0 { 56 } else { phent };
        for i in 0..phnum.min(65_536) {
            let Some(o) = i.checked_mul(phent).and_then(|x| x.checked_add(po)) else {
                break;
            };
            let ph = if w64 {
                (|| {
                    Some(Ph {
                        ty: e.u32(o)?,
                        flags: e.u32(o + 4)?,
                        off: e.u64(o + 8)?,
                        vaddr: e.u64(o + 16)?,
                        filesz: e.u64(o + 32)?,
                        memsz: e.u64(o + 40)?,
                        align: e.u64(o + 48)?,
                    })
                })()
            } else {
                (|| {
                    Some(Ph {
                        ty: e.u32(o)?,
                        off: e.u32(o + 4)? as u64,
                        vaddr: e.u32(o + 8)? as u64,
                        filesz: e.u32(o + 16)? as u64,
                        memsz: e.u32(o + 20)? as u64,
                        flags: e.u32(o + 24)?,
                        align: e.u32(o + 28)? as u64,
                    })
                })()
            };
            match ph {
                Some(p) => e.segments.push(p),
                None => break,
            }
        }
    }
    Some(e)
}

/// The structure of an ELF file.
pub fn structure(b: &[u8]) -> Node {
    let Some(e) = open(b) else {
        return Node::problem("ELF", "not an ELF file");
    };
    let mut root = Node::field(
        "ELF",
        format!(
            "ELF{} {} {}, {}",
            if e.w64 { 64 } else { 32 },
            if e.be { "MSB" } else { "LSB" },
            type_name(e.etype),
            machine_name(e.machine)
        ),
    )
    .at(0, b.len());
    root.push(header(&e));
    root.push(program_headers(&e));
    root.push(section_headers(&e));
    let versions = versions(&e, &mut root);
    if let Some(d) = dynamic(&e) {
        root.push(d);
    }
    for (ty, title) in [(11u32, "Dynamic symbols"), (2, "Symbols")] {
        if let Some(i) = e.find(ty) {
            root.push(symbols(
                &e,
                i,
                title,
                if ty == 11 { &versions } else { &[] },
            ));
        }
    }
    if let Some(i) = e.find(0x6fff_fff6) {
        root.push(gnu_hash(&e, i));
    }
    if let Some(i) = e.find(5) {
        root.push(sysv_hash(&e, i));
    }
    let notes = notes(&e);
    if !notes.children.is_empty() {
        root.push(notes);
    }
    let rel = relocations(&e, &versions);
    if !rel.children.is_empty() {
        root.push(rel);
    }
    let arrays = init_arrays(&e);
    if !arrays.children.is_empty() {
        root.push(arrays);
    }
    if let Some(n) = eh_frame(&e) {
        root.push(n);
    }
    if let Some(n) = arm_exidx(&e) {
        root.push(n);
    }
    if e.etype == 4 {
        root.push(core(&e));
    }
    if let Some(k) = kernel_module(&e) {
        root.push(k);
    }
    root
}

fn header(e: &Elf) -> Node {
    let b = e.b;
    let mut n = Node::field("ELF header", "").at(0, if e.w64 { 64 } else { 52 });
    n.add_at("Class", if e.w64 { "ELF64" } else { "ELF32" }, 4, 1);
    n.add_at(
        "Data",
        if e.be { "big-endian" } else { "little-endian" },
        5,
        1,
    );
    n.add_at("Version", b.get(6).copied().unwrap_or(0).to_string(), 6, 1);
    let abi = b.get(7).copied().unwrap_or(0);
    n.add_at(
        "OS/ABI",
        format!(
            "{abi} ({})",
            match abi {
                0 => "System V",
                3 => "Linux",
                6 => "Solaris",
                9 => "FreeBSD",
                12 => "OpenBSD",
                97 => "ARM",
                255 => "standalone",
                _ => "other",
            }
        ),
        7,
        1,
    );
    n.add_at(
        "ABI version",
        b.get(8).copied().unwrap_or(0).to_string(),
        8,
        1,
    );
    n.add_at(
        "Type",
        format!("{} ({})", e.etype, type_name(e.etype)),
        16,
        2,
    );
    n.add_at(
        "Machine",
        format!("{} ({})", e.machine, machine_name(e.machine)),
        18,
        2,
    );
    let w = e.ws();
    n.add_at("Entry", hex(e.word(24).unwrap_or(0)), 24, w);
    n.add_at(
        "Program headers at",
        hex(e.word(24 + w).unwrap_or(0)),
        24 + w,
        w,
    );
    n.add_at(
        "Section headers at",
        hex(e.word(24 + 2 * w).unwrap_or(0)),
        24 + 2 * w,
        w,
    );
    let fo = 24 + 3 * w;
    let fl = e.u32(fo).unwrap_or(0);
    n.add_at("Flags", elf_flags(e.machine, fl), fo, 4);
    for (k, name) in [
        "Header size",
        "Program header size",
        "Program headers",
        "Section header size",
        "Sections",
        "Section names in",
    ]
    .iter()
    .enumerate()
    {
        let o = fo + 4 + 2 * k;
        n.add_at(name, e.u16(o).unwrap_or(0).to_string(), o, 2);
    }
    n
}

fn elf_flags(machine: u16, f: u32) -> String {
    match machine {
        40 => format!(
            "0x{f:x} (EABI version {}{})",
            f >> 24,
            if f & 0x400 != 0 {
                ", hard float"
            } else if f & 0x200 != 0 {
                ", soft float"
            } else {
                ""
            }
        ),
        243 => {
            let fabi = ["soft", "single", "double", "quad"][(f >> 1 & 3) as usize];
            format!(
                "0x{f:x} ({fabi} float ABI{}{})",
                if f & 1 != 0 { ", compressed" } else { "" },
                if f & 8 != 0 { ", RVE" } else { "" }
            )
        }
        8 | 10 => {
            let arch = match f >> 28 {
                0 => "MIPS I",
                1 => "MIPS II",
                2 => "MIPS III",
                3 => "MIPS IV",
                4 => "MIPS V",
                5 => "MIPS32",
                6 => "MIPS64",
                7 => "MIPS32r2",
                8 => "MIPS64r2",
                9 => "MIPS32r6",
                10 => "MIPS64r6",
                _ => "MIPS",
            };
            let abi = match f >> 12 & 0xf {
                1 => ", o32",
                2 => ", o64",
                3 => ", eabi32",
                4 => ", eabi64",
                _ => "",
            };
            format!(
                "0x{f:x} ({arch}{abi}{}{})",
                if f & 0x20 != 0 { ", n32" } else { "" },
                if f & 4 != 0 { ", PIC" } else { "" }
            )
        }
        _ => hex(f),
    }
}

fn program_headers(e: &Elf) -> Node {
    let mut n = Node::field("Program headers", format!("{} segments", e.segments.len()));
    for p in &e.segments {
        let perms = format!(
            "{}{}{}",
            if p.flags & 4 != 0 { 'r' } else { '-' },
            if p.flags & 2 != 0 { 'w' } else { '-' },
            if p.flags & 1 != 0 { 'x' } else { '-' }
        );
        let mut s = Node::field(
            ph_type(e.machine, p.ty),
            format!("{perms} 0x{:x}, {} bytes in memory", p.vaddr, p.memsz),
        )
        .at(p.off, p.filesz);
        s.add("Offset", hex(p.off));
        s.add("VirtAddr", hex(p.vaddr));
        s.add("FileSiz", hex(p.filesz));
        s.add("MemSiz", hex(p.memsz));
        s.add("Align", hex(p.align));
        if p.ty == 3 {
            if let Some(i) = usize::try_from(p.off).ok().and_then(|o| cstr(e.b, o, 512)) {
                s.add("Interpreter", printable(&i));
            }
        }
        if p.off.saturating_add(p.filesz) > e.b.len() as u64 {
            s.warn("Data", "runs past the end of the file");
        }
        n.push(s);
    }
    n
}

fn section_headers(e: &Elf) -> Node {
    let mut n = Node::field("Section headers", format!("{} sections", e.sections.len()));
    for (i, s) in e.sections.iter().enumerate() {
        let mut x = Node::field(
            if s.name.is_empty() {
                format!("[{i}]")
            } else {
                s.name.clone()
            },
            sh_type(e.machine, s.ty),
        );
        if s.ty != 8 && s.size > 0 {
            x = x.at(s.off, s.size);
        }
        x.add("Type", sh_type(e.machine, s.ty));
        x.add("Flags", flags(s.flags, SH_FLAGS));
        x.add("Address", hex(s.addr));
        x.add("Offset", hex(s.off));
        x.add("Size", hex(s.size));
        x.add("Link", s.link.to_string());
        x.add("Info", s.info.to_string());
        x.add("Align", s.align.to_string());
        x.add("Entry size", s.entsize.to_string());
        if s.ty != 8 && s.off.saturating_add(s.size) > e.b.len() as u64 {
            x.warn("Data", "runs past the end of the file");
        }
        n.push(x);
    }
    n
}

fn dyn_tag(machine: u16, t: u64) -> String {
    let s = match (t, machine) {
        (0, _) => "NULL",
        (1, _) => "NEEDED",
        (2, _) => "PLTRELSZ",
        (3, _) => "PLTGOT",
        (4, _) => "HASH",
        (5, _) => "STRTAB",
        (6, _) => "SYMTAB",
        (7, _) => "RELA",
        (8, _) => "RELASZ",
        (9, _) => "RELAENT",
        (10, _) => "STRSZ",
        (11, _) => "SYMENT",
        (12, _) => "INIT",
        (13, _) => "FINI",
        (14, _) => "SONAME",
        (15, _) => "RPATH",
        (16, _) => "SYMBOLIC",
        (17, _) => "REL",
        (18, _) => "RELSZ",
        (19, _) => "RELENT",
        (20, _) => "PLTREL",
        (21, _) => "DEBUG",
        (22, _) => "TEXTREL",
        (23, _) => "JMPREL",
        (24, _) => "BIND_NOW",
        (25, _) => "INIT_ARRAY",
        (26, _) => "FINI_ARRAY",
        (27, _) => "INIT_ARRAYSZ",
        (28, _) => "FINI_ARRAYSZ",
        (29, _) => "RUNPATH",
        (30, _) => "FLAGS",
        (32, _) => "PREINIT_ARRAY",
        (33, _) => "PREINIT_ARRAYSZ",
        (34, _) => "SYMTAB_SHNDX",
        (35, _) => "RELRSZ",
        (36, _) => "RELR",
        (37, _) => "RELRENT",
        (0x6fff_fef5, _) => "GNU_HASH",
        (0x6fff_fef6, _) => "TLSDESC_PLT",
        (0x6fff_fef7, _) => "TLSDESC_GOT",
        (0x6fff_fff0, _) => "VERSYM",
        (0x6fff_fff9, _) => "RELACOUNT",
        (0x6fff_fffa, _) => "RELCOUNT",
        (0x6fff_fffb, _) => "FLAGS_1",
        (0x6fff_fffc, _) => "VERDEF",
        (0x6fff_fffd, _) => "VERDEFNUM",
        (0x6fff_fffe, _) => "VERNEED",
        (0x6fff_ffff, _) => "VERNEEDNUM",
        (0x7fff_fffd, _) => "AUXILIARY",
        (0x7fff_ffff, _) => "FILTER",
        (0x7000_0001, 183) => "AARCH64_BTI_PLT",
        (0x7000_0003, 183) => "AARCH64_PAC_PLT",
        (0x7000_0005, 183) => "AARCH64_VARIANT_PCS",
        (0x7000_0001, 8) => "MIPS_RLD_VERSION",
        (0x7000_0005, 8) => "MIPS_FLAGS",
        (0x7000_0006, 8) => "MIPS_BASE_ADDRESS",
        (0x7000_000a, 8) => "MIPS_LOCAL_GOTNO",
        (0x7000_0011, 8) => "MIPS_SYMTABNO",
        (0x7000_0012, 8) => "MIPS_UNREFEXTNO",
        (0x7000_0013, 8) => "MIPS_GOTSYM",
        (0x7000_0016, 8) => "MIPS_RLD_MAP",
        (0x7000_0035, 8) => "MIPS_RLD_MAP_REL",
        (0x7000_0001, 243) => "RISCV_VARIANT_CC",
        _ => return format!("0x{t:x}"),
    };
    s.to_string()
}

const DT_FLAGS: &[(u64, &str)] = &[
    (1, "ORIGIN"),
    (2, "SYMBOLIC"),
    (4, "TEXTREL"),
    (8, "BIND_NOW"),
    (0x10, "STATIC_TLS"),
];

const DT_FLAGS_1: &[(u64, &str)] = &[
    (0x1, "NOW"),
    (0x2, "GLOBAL"),
    (0x4, "GROUP"),
    (0x8, "NODELETE"),
    (0x10, "LOADFLTR"),
    (0x20, "INITFIRST"),
    (0x40, "NOOPEN"),
    (0x80, "ORIGIN"),
    (0x100, "DIRECT"),
    (0x400, "INTERPOSE"),
    (0x800, "NODEFLIB"),
    (0x1000, "NODUMP"),
    (0x2000, "CONFALT"),
    (0x4000, "ENDFILTEE"),
    (0x8000, "DISPRELDNE"),
    (0x1_0000, "DISPRELPND"),
    (0x2_0000, "NODIRECT"),
    (0x800_0000, "PIE"),
];

/// The dynamic section: what the loader reads.
fn dynamic(e: &Elf) -> Option<Node> {
    let (off, size) = match e.find(6).and_then(|i| e.sections.get(i)) {
        Some(s) => (s.off, s.size),
        None => {
            let p = e.segments.iter().find(|p| p.ty == 2)?;
            (p.off, p.filesz)
        }
    };
    let off = usize::try_from(off).ok()?;
    let ent = 2 * e.ws();
    let n = usize::try_from(size).ok()? / ent;
    let mut entries = Vec::new();
    for i in 0..n.min(MAX_ITEMS) {
        let o = off + i * ent;
        let (Some(tag), Some(val)) = (e.word(o), e.word(o + e.ws())) else {
            break;
        };
        entries.push((o, tag, val));
        if tag == 0 {
            break;
        }
    }
    // Strings come from DT_STRTAB, else the section the dynamic one links.
    let strtab = entries
        .iter()
        .find(|x| x.1 == 5)
        .and_then(|x| e.addr_off(x.2))
        .or_else(|| {
            let s = e.sections.iter().find(|s| s.ty == 6)?;
            usize::try_from(e.sections.get(s.link as usize)?.off).ok()
        });
    let string = |v: u64| {
        strtab
            .and_then(|t| cstr(e.b, t.checked_add(usize::try_from(v).ok()?)?, 1024))
            .map(|s| printable(&s))
            .unwrap_or_else(|| format!("string 0x{v:x}"))
    };
    let mut node =
        Node::field("Dynamic section", format!("{} entries", entries.len())).at(off, size);
    for (o, tag, val) in entries {
        let value = match tag {
            1 => format!("needs {}", string(val)),
            14 => string(val),
            15 | 29 => string(val),
            30 => flags(val, DT_FLAGS),
            0x6fff_fffb => flags(val, DT_FLAGS_1),
            20 => match val {
                7 => "RELA".into(),
                17 => "REL".into(),
                v => hex(v),
            },
            2 | 8 | 9 | 10 | 11 | 18 | 19 | 27 | 28 | 33 | 35 | 37 => format!("{val} bytes"),
            0x6fff_fff9 | 0x6fff_fffa | 0x6fff_fffd | 0x6fff_ffff => val.to_string(),
            _ => hex(val),
        };
        node.push(Node::field(dyn_tag(e.machine, tag), value).at(o, ent));
    }
    Some(node)
}

/// Symbol versions: what this file defines and what it needs, by index.
fn versions(e: &Elf, root: &mut Node) -> Vec<String> {
    let mut names: Vec<String> = vec!["*local*".into(), "*global*".into()];
    let mut node = Node::new("Symbol versions");
    let set = |names: &mut Vec<String>, i: usize, s: String| {
        if i < 65_536 {
            if names.len() <= i {
                names.resize(i + 1, String::new());
            }
            names[i] = s;
        }
    };
    if let Some(s) = e.find(0x6fff_fffd).and_then(|i| e.sections.get(i)) {
        let strs = e.sections.get(s.link as usize).and_then(|t| e.data(t));
        let mut d = Node::field("Definitions", "").at(s.off, s.size);
        let mut at = s.off as usize;
        for _ in 0..s.info.clamp(1, 4096) {
            let (Some(ver), Some(fl), Some(ndx), Some(cnt), Some(hash), Some(aux), Some(next)) = (
                e.u16(at),
                e.u16(at + 2),
                e.u16(at + 4),
                e.u16(at + 6),
                e.u32(at + 8),
                e.u32(at + 12),
                e.u32(at + 16),
            ) else {
                d.warn("Entry", "cut short");
                break;
            };
            let mut parents = Vec::new();
            let mut a = at.saturating_add(aux as usize);
            for k in 0..cnt.min(64) {
                let Some(nm) = e.u32(a) else { break };
                let name = strs
                    .and_then(|t| cstr(t, nm as usize, 256))
                    .map(|s| printable(&s))
                    .unwrap_or_default();
                // The BASE entry names the file; its index means "global".
                if k == 0 && fl & 1 == 0 {
                    set(&mut names, (ndx & 0x7fff) as usize, name.clone());
                }
                parents.push(name);
                let Some(an) = e.u32(a + 4) else { break };
                if an == 0 {
                    break;
                }
                a = a.saturating_add(an as usize);
            }
            let name = parents.first().cloned().unwrap_or_default();
            let mut x = Node::field(
                name,
                format!(
                    "index {ndx}{}{}",
                    if fl & 1 != 0 {
                        ", the file itself (BASE)"
                    } else {
                        ""
                    },
                    if fl & 2 != 0 { ", weak" } else { "" }
                ),
            )
            .at(at, 20);
            x.add("Version", ver.to_string());
            x.add("Hash", format!("0x{hash:08x}"));
            if parents.len() > 1 {
                x.add("Inherits", parents[1..].join(", "));
            }
            d.push(x);
            if next == 0 {
                break;
            }
            at = at.saturating_add(next as usize);
        }
        d.value = format!("{} versions", d.children.len());
        node.push(d);
    }
    if let Some(s) = e.find(0x6fff_fffe).and_then(|i| e.sections.get(i)) {
        let strs = e.sections.get(s.link as usize).and_then(|t| e.data(t));
        let str_at = |o: u32| {
            strs.and_then(|t| cstr(t, o as usize, 256))
                .map(|s| printable(&s))
                .unwrap_or_default()
        };
        let mut d = Node::field("Needs", "").at(s.off, s.size);
        let mut at = s.off as usize;
        for _ in 0..s.info.clamp(1, 4096) {
            let (Some(_ver), Some(cnt), Some(file), Some(aux), Some(next)) = (
                e.u16(at),
                e.u16(at + 2),
                e.u32(at + 4),
                e.u32(at + 8),
                e.u32(at + 12),
            ) else {
                d.warn("Entry", "cut short");
                break;
            };
            let mut f = Node::field(str_at(file), format!("{cnt} versions")).at(at, 16);
            let mut a = at.saturating_add(aux as usize);
            for _ in 0..cnt.min(256) {
                let (Some(hash), Some(fl), Some(other), Some(nm), Some(an)) = (
                    e.u32(a),
                    e.u16(a + 4),
                    e.u16(a + 6),
                    e.u32(a + 8),
                    e.u32(a + 12),
                ) else {
                    break;
                };
                let name = str_at(nm);
                set(&mut names, (other & 0x7fff) as usize, name.clone());
                f.push(
                    Node::field(
                        name,
                        format!(
                            "index {other}, hash 0x{hash:08x}{}",
                            if fl & 2 != 0 { ", weak" } else { "" }
                        ),
                    )
                    .at(a, 16),
                );
                if an == 0 {
                    break;
                }
                a = a.saturating_add(an as usize);
            }
            d.push(f);
            if next == 0 {
                break;
            }
            at = at.saturating_add(next as usize);
        }
        d.value = format!("{} libraries", d.children.len());
        node.push(d);
    }
    // Each dynamic symbol's version, by its index into the lists above.
    let mut per_symbol = Vec::new();
    if let Some(s) = e.find(0x6fff_ffff).and_then(|i| e.sections.get(i)) {
        if let Some(d) = e.data(s) {
            for i in 0..(d.len() / 2).min(200_000) {
                let v = e.u16(s.off as usize + 2 * i).unwrap_or(0);
                let name = names
                    .get((v & 0x7fff) as usize)
                    .cloned()
                    .unwrap_or_default();
                per_symbol.push(if v & 0x8000 != 0 {
                    format!("{name} (hidden)")
                } else {
                    name
                });
            }
        }
    }
    if !node.children.is_empty() {
        root.push(node);
    }
    per_symbol
}

fn sym_type(t: u8) -> &'static str {
    match t {
        0 => "NOTYPE",
        1 => "OBJECT",
        2 => "FUNC",
        3 => "SECTION",
        4 => "FILE",
        5 => "COMMON",
        6 => "TLS",
        10 => "IFUNC",
        _ => "?",
    }
}

fn sym_bind(b: u8) -> &'static str {
    match b {
        0 => "LOCAL",
        1 => "GLOBAL",
        2 => "WEAK",
        10 => "UNIQUE",
        _ => "?",
    }
}

fn symbols(e: &Elf, idx: usize, title: &str, versions: &[String]) -> Node {
    let syms = e.symbols(idx);
    let s = &e.sections[idx];
    let mut n = Node::field(title, format!("{} symbols", syms.len())).at(s.off, s.size);
    let size = if e.w64 { 24 } else { 16 };
    for (i, sym) in syms.iter().enumerate().take(MAX_ITEMS) {
        let ver = versions
            .get(i)
            .filter(|v| !v.is_empty() && *v != "*local*" && *v != "*global*")
            .map(|v| format!("@{v}"))
            .unwrap_or_default();
        let name = if sym.name.is_empty() && sym.info & 15 == 3 {
            e.section_name(sym.shndx)
        } else if sym.name.is_empty() {
            format!("[{i}]")
        } else {
            sym.name.clone()
        };
        n.push(
            Node::field(
                format!("{name}{ver}"),
                format!(
                    "0x{:x}, {} bytes, {} {} {}, {}",
                    sym.value,
                    sym.size,
                    sym_type(sym.info & 15),
                    sym_bind(sym.info >> 4),
                    ["DEFAULT", "INTERNAL", "HIDDEN", "PROTECTED"][(sym.other & 3) as usize],
                    e.section_name(sym.shndx)
                ),
            )
            .at(s.off as usize + i * size, size),
        );
    }
    n.capped(syms.len());
    n
}

pub fn gnu_hash_of(name: &[u8]) -> u32 {
    name.iter()
        .fold(5381u32, |h, &c| h.wrapping_mul(33).wrapping_add(c as u32))
}

pub fn sysv_hash_of(name: &[u8]) -> u32 {
    let mut h = 0u32;
    for &c in name {
        h = (h << 4).wrapping_add(c as u32);
        let g = h & 0xf000_0000;
        if g != 0 {
            h ^= g >> 24;
        }
        h &= !g;
    }
    h
}

/// The GNU hash table, and whether every symbol it covers is found by a
/// lookup through its bloom filter, buckets and chains.
fn gnu_hash(e: &Elf, idx: usize) -> Node {
    let s = &e.sections[idx];
    let mut n = Node::field("GNU hash table", "").at(s.off, s.size);
    let o = s.off as usize;
    let (Some(nb), Some(symoff), Some(bloom_n), Some(shift)) =
        (e.u32(o), e.u32(o + 4), e.u32(o + 8), e.u32(o + 12))
    else {
        n.warn("Header", "cut short");
        return n;
    };
    n.add("Buckets", nb.to_string());
    n.add("First hashed symbol", symoff.to_string());
    n.add("Bloom filter", format!("{bloom_n} words, shift {shift}"));
    let syms = e.symbols(s.link as usize);
    let w = e.ws();
    let bloom_at = o + 16;
    let buckets_at = bloom_at.saturating_add((bloom_n as usize).saturating_mul(w));
    let chains_at = buckets_at.saturating_add((nb as usize).saturating_mul(4));
    if nb == 0 || bloom_n == 0 {
        n.warn("Table", "has no buckets or no bloom filter");
        return n;
    }
    let bits = (w * 8) as u32;
    let mut found = 0;
    let mut missing = Vec::new();
    let total = syms.len().saturating_sub(symoff as usize);
    for (i, sym) in syms
        .iter()
        .enumerate()
        .skip(symoff as usize)
        .take(MAX_ITEMS)
    {
        let h = gnu_hash_of(sym.name.as_bytes());
        let word = e
            .word(bloom_at + ((h / bits) % bloom_n) as usize * w)
            .unwrap_or(0);
        let mask = 1u64 << (h % bits) | 1u64 << ((h >> (shift & 31)) % bits);
        let mut ok = word & mask == mask;
        if ok {
            ok = false;
            let first = e.u32(buckets_at + 4 * (h % nb) as usize).unwrap_or(0);
            for j in (first..=u32::MAX).take(syms.len().min(100_000)) {
                if j < symoff {
                    break;
                }
                let Some(ch) = e.u32(chains_at + 4 * (j - symoff) as usize) else {
                    break;
                };
                if ch | 1 == h | 1 && j as usize == i {
                    ok = true;
                    break;
                }
                if ch & 1 != 0 {
                    break;
                }
            }
        }
        if ok {
            found += 1;
        } else if missing.len() < 16 {
            missing.push(sym.name.clone());
        }
    }
    if missing.is_empty() {
        n.value = format!("{total} symbols, every one found by lookup");
    } else {
        n.value = format!("{total} symbols, {} not found by lookup", total - found);
        n.warn("Not found", missing.join(", "));
    }
    n
}

/// The System V hash table, checked the same way.
fn sysv_hash(e: &Elf, idx: usize) -> Node {
    let s = &e.sections[idx];
    let mut n = Node::field("Hash table", "").at(s.off, s.size);
    let o = s.off as usize;
    let (Some(nb), Some(nc)) = (e.u32(o), e.u32(o + 4)) else {
        n.warn("Header", "cut short");
        return n;
    };
    n.add("Buckets", nb.to_string());
    n.add("Chains", nc.to_string());
    if nb == 0 {
        n.warn("Table", "has no buckets");
        return n;
    }
    let syms = e.symbols(s.link as usize);
    let (mut found, mut total) = (0, 0);
    for (i, sym) in syms.iter().enumerate().skip(1).take(MAX_ITEMS) {
        if sym.name.is_empty() {
            continue;
        }
        total += 1;
        let h = sysv_hash_of(sym.name.as_bytes());
        let mut j = e.u32(o + 8 + 4 * (h % nb) as usize).unwrap_or(0);
        for _ in 0..nc.min(100_000) {
            if j == 0 || j >= nc {
                break;
            }
            if j as usize == i {
                found += 1;
                break;
            }
            j = e.u32(o + 8 + 4 * nb as usize + 4 * j as usize).unwrap_or(0);
        }
    }
    n.value = if found == total {
        format!("{total} symbols, every one found by lookup")
    } else {
        n.warn = true;
        format!("{total} symbols, {} not found by lookup", total - found)
    };
    n
}

/// One note: (name, type, descriptor) at a file offset.
fn each_note(e: &Elf, start: usize, size: usize, mut f: impl FnMut(usize, &str, u32, &[u8])) {
    let end = start.saturating_add(size).min(e.b.len());
    let mut at = start;
    let mut n = 0;
    while at + 12 <= end && n < 4096 {
        let (Some(nsz), Some(dsz), Some(ty)) = (e.u32(at), e.u32(at + 4), e.u32(at + 8)) else {
            break;
        };
        let name_at = at + 12;
        let desc_at = name_at.saturating_add((nsz as usize + 3) & !3);
        let next = desc_at.saturating_add((dsz as usize + 3) & !3);
        if next > end || nsz > 4096 {
            break;
        }
        let name = cstr(e.b, name_at, nsz as usize).unwrap_or_default();
        f(at, &name, ty, &e.b[desc_at..desc_at + dsz as usize]);
        at = next;
        n += 1;
    }
}

fn note_node(e: &Elf, at: usize, name: &str, ty: u32, d: &[u8]) -> Node {
    let mut n = Node::new(format!("{name} note")).at(at, 12 + d.len());
    let u32_ = |o: usize| {
        if e.be {
            super::be32(d, o)
        } else {
            super::le32(d, o)
        }
    };
    match (name, ty) {
        ("GNU", 3) => {
            n.name = "Build ID".into();
            n.value = d.iter().map(|x| format!("{x:02x}")).collect();
        }
        ("GNU", 1) => {
            n.name = "ABI tag".into();
            let os = match u32_(0).unwrap_or(99) {
                0 => "Linux",
                1 => "GNU",
                2 => "Solaris",
                3 => "FreeBSD",
                _ => "unknown",
            };
            n.value = format!(
                "{os} {}.{}.{}",
                u32_(4).unwrap_or(0),
                u32_(8).unwrap_or(0),
                u32_(12).unwrap_or(0)
            );
        }
        ("GNU", 5) => {
            n.name = "GNU properties".into();
            let mut p = 0;
            let mut shown = Vec::new();
            let align = e.ws();
            while p + 8 <= d.len() && shown.len() < 64 {
                let (pt, ps) = (u32_(p).unwrap_or(0), u32_(p + 4).unwrap_or(0) as usize);
                let v = u32_(p + 8).unwrap_or(0) as u64;
                let text = match (pt, e.machine) {
                    (0xc000_0002, 62 | 3) => format!(
                        "x86 features: {}",
                        flags(
                            v,
                            &[(1, "IBT"), (2, "SHSTK"), (4, "LAM_U48"), (8, "LAM_U57")]
                        )
                    ),
                    (0xc000_8002, 62 | 3) => format!("x86 ISA needed: 0x{v:x}"),
                    (0xc000_0000, 183) => format!(
                        "AArch64 features: {}",
                        flags(v, &[(1, "BTI"), (2, "PAC"), (4, "GCS")])
                    ),
                    (1, _) => format!("stack size 0x{v:x}"),
                    (2, _) => "no copy relocations on protected symbols".into(),
                    _ => format!("type 0x{pt:x}"),
                };
                shown.push(text.clone());
                n.add("Property", text);
                p = (p + 8 + ps + align - 1) & !(align - 1);
            }
            n.value = shown.join("; ");
        }
        ("Go", 4) => {
            n.name = "Go build ID".into();
            n.value = printable(&String::from_utf8_lossy(d));
        }
        ("Android", 1) => {
            n.name = "Android ident".into();
            n.value = format!("API level {}", u32_(0).unwrap_or(0));
        }
        ("stapsdt", 3) => {
            n.name = "SystemTap probe".into();
            let w = e.ws();
            let provider = cstr(d, 3 * w, 256).unwrap_or_default();
            let probe = cstr(d, 3 * w + provider.len() + 1, 256).unwrap_or_default();
            n.value = format!("{provider}:{probe}");
        }
        ("CORE", t) | ("LINUX", t) => {
            n.name = core_note_name(t).to_string();
            n.value = format!("{} bytes", d.len());
        }
        _ => {
            n.value = format!("type 0x{ty:x}, {}", hexdump(d, 24));
        }
    }
    n
}

fn core_note_name(t: u32) -> &'static str {
    match t {
        1 => "NT_PRSTATUS",
        2 => "NT_FPREGSET",
        3 => "NT_PRPSINFO",
        4 => "NT_TASKSTRUCT",
        6 => "NT_AUXV",
        0x46494c45 => "NT_FILE",
        0x53494749 => "NT_SIGINFO",
        0x202 => "NT_X86_XSTATE",
        0x200 => "NT_386_TLS",
        0x400 => "NT_ARM_VFP",
        0x401 => "NT_ARM_TLS",
        0x402 => "NT_ARM_HW_BREAK",
        0x403 => "NT_ARM_HW_WATCH",
        0x406 => "NT_ARM_PAC_MASK",
        _ => "core note",
    }
}

fn notes(e: &Elf) -> Node {
    let mut n = Node::new("Notes");
    let mut seen = Vec::new();
    let mut add = |n: &mut Node, off: u64, size: u64| {
        let (Ok(o), Ok(s)) = (usize::try_from(off), usize::try_from(size)) else {
            return;
        };
        if seen.contains(&o) {
            return;
        }
        seen.push(o);
        each_note(e, o, s, |at, name, ty, d| {
            n.push(note_node(e, at, name, ty, d))
        });
    };
    for s in e.sections.iter().filter(|s| s.ty == 7) {
        add(&mut n, s.off, s.size);
    }
    for p in e.segments.iter().filter(|p| p.ty == 4) {
        add(&mut n, p.off, p.filesz);
    }
    n.value = format!("{}", n.children.len());
    n
}

/// One relocation: (where in the file, r_offset, types, symbol, addend).
struct Rel {
    at: usize,
    offset: u64,
    types: [u32; 3],
    sym: u32,
    addend: Option<i64>,
}

fn read_relocs(e: &Elf, s: &Sh) -> Vec<Rel> {
    let rela = s.ty == 4;
    let w = e.ws();
    let ent = if rela { 3 * w } else { 2 * w };
    let Some(d) = e.data(s) else {
        return Vec::new();
    };
    let base = s.off as usize;
    let mips64 = e.w64 && matches!(e.machine, 8 | 10);
    (0..(d.len() / ent).min(1_000_000))
        .filter_map(|i| {
            let o = base + i * ent;
            let off = e.word(o)?;
            let info = e.word(o + w)?;
            let (sym, types) = if mips64 && !e.be {
                // Little-endian MIPS64 stores r_sym, r_ssym and three types
                // as bytes, not one word.
                let sym = info as u32;
                (
                    sym,
                    [
                        (info >> 56) as u32 & 0xff,
                        (info >> 48) as u32 & 0xff,
                        (info >> 40) as u32 & 0xff,
                    ],
                )
            } else if mips64 {
                (
                    (info >> 32) as u32,
                    [
                        info as u32 & 0xff,
                        (info >> 8) as u32 & 0xff,
                        (info >> 16) as u32 & 0xff,
                    ],
                )
            } else if e.w64 {
                ((info >> 32) as u32, [info as u32, 0, 0])
            } else {
                ((info >> 8) as u32, [info as u32 & 0xff, 0, 0])
            };
            let addend = if rela {
                Some(e.word(o + 2 * w).map_or(0, |a| {
                    if e.w64 {
                        a as i64
                    } else {
                        a as u32 as i32 as i64
                    }
                }))
            } else {
                None
            };
            Some(Rel {
                at: o,
                offset: off,
                types,
                sym,
                addend,
            })
        })
        .collect()
}

fn reloc_type_text(e: &Elf, types: &[u32; 3]) -> String {
    let mips64 = e.w64 && matches!(e.machine, 8 | 10);
    if mips64 {
        types
            .iter()
            .map(|&t| elf_reloc::full(e.machine, t))
            .collect::<Vec<_>>()
            .join("/")
    } else {
        elf_reloc::full(e.machine, types[0])
    }
}

/// RELR: addresses packed as a bitmap of words to relocate.
fn relr(e: &Elf, s: &Sh) -> Vec<u64> {
    let Some(d) = e.data(s) else {
        return Vec::new();
    };
    let w = e.ws() as u64;
    let mut out = Vec::new();
    let mut base = 0u64;
    for i in 0..(d.len() / w as usize).min(1_000_000) {
        let Some(v) = e.word(s.off as usize + i * w as usize) else {
            break;
        };
        if v & 1 == 0 {
            out.push(v);
            base = v.wrapping_add(w);
        } else {
            for bit in 1..(w * 8) {
                if v >> bit & 1 == 1 && out.len() < 1_000_000 {
                    out.push(base.wrapping_add((bit - 1) * w));
                }
            }
            base = base.wrapping_add((w * 8 - 1) * w);
        }
    }
    out
}

fn relocations(e: &Elf, versions: &[String]) -> Node {
    let mut root = Node::new("Relocations");
    let mut total = 0;
    for (i, s) in e.sections.iter().enumerate() {
        if !matches!(s.ty, 4 | 9 | 19) {
            continue;
        }
        let target = if s.info != 0 && s.flags & 0x40 != 0 || e.etype == 1 {
            e.sections.get(s.info as usize).map(|t| t.name.clone())
        } else {
            None
        };
        let title = match &target {
            Some(t) => format!("{} (for {t})", s.name),
            None => s.name.clone(),
        };
        let mut n = Node::field(title, "").at(s.off, s.size);
        if s.ty == 19 {
            let list = relr(e, s);
            for a in list.iter().take(MAX_ITEMS) {
                n.add(format!("0x{a:x}"), "RELATIVE (packed)");
            }
            n.capped(list.len());
            n.value = format!("{} relative relocations, packed", list.len());
            total += list.len();
            root.push(n);
            continue;
        }
        let syms = e.symbols(s.link as usize);
        let dynamic = e.sections.get(s.link as usize).is_some_and(|l| l.ty == 11);
        let list = read_relocs(e, s);
        let mut counts: Vec<(String, usize)> = Vec::new();
        for r in list.iter() {
            let t = reloc_type_text(e, &r.types);
            match counts.iter_mut().find(|c| c.0 == t) {
                Some(c) => c.1 += 1,
                None => counts.push((t, 1)),
            }
        }
        for r in list.iter().take(MAX_ITEMS) {
            let sym = syms.get(r.sym as usize).map(|x| {
                let ver = if dynamic {
                    versions
                        .get(r.sym as usize)
                        .filter(|v| !v.is_empty() && *v != "*local*" && *v != "*global*")
                        .map(|v| format!("@{v}"))
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                if x.name.is_empty() && x.info & 15 == 3 {
                    e.section_name(x.shndx)
                } else {
                    format!("{}{ver}", x.name)
                }
            });
            let mut v = reloc_type_text(e, &r.types);
            if let Some(sym) = sym.filter(|s| !s.is_empty()) {
                v.push(' ');
                v.push_str(&sym);
            }
            if let Some(a) = r.addend {
                if a != 0 || r.sym == 0 {
                    v.push_str(&if a < 0 {
                        format!(" - 0x{:x}", a.unsigned_abs())
                    } else {
                        format!(" + 0x{a:x}")
                    });
                }
            }
            n.push(
                Node::field(format!("0x{:x}", r.offset), v)
                    .at(r.at, if s.ty == 4 { 3 } else { 2 } * e.ws()),
            );
        }
        n.capped(list.len());
        n.value = format!(
            "{} entries: {}",
            list.len(),
            counts
                .iter()
                .map(|(t, c)| format!("{t} ×{c}"))
                .collect::<Vec<_>>()
                .join(", ")
        );
        total += list.len();
        let _ = i;
        root.push(n);
    }
    root.value = format!("{total} in {} tables", root.children.len());
    root
}

/// .init_array, .fini_array and .preinit_array: what runs before main and
/// after exit, with the relocations that fill them in.
fn init_arrays(e: &Elf) -> Node {
    let mut root = Node::new("Init and fini arrays");
    // Every relocation, by the address or (in an object) section offset it fixes.
    let mut fixes: Vec<(Option<usize>, u64, String)> = Vec::new();
    for s in e.sections.iter().filter(|s| matches!(s.ty, 4 | 9)) {
        let syms = e.symbols(s.link as usize);
        for mut r in read_relocs(e, s) {
            // REL keeps its addend in the word it relocates.
            if r.addend.is_none() {
                let at = if e.etype == 1 {
                    e.sections
                        .get(s.info as usize)
                        .and_then(|t| usize::try_from(t.off.checked_add(r.offset)?).ok())
                } else {
                    e.addr_off(r.offset)
                };
                r.addend = Some(at.and_then(|o| e.word(o)).unwrap_or(0) as i64);
            }
            let sym = syms.get(r.sym as usize).cloned().unwrap_or_default();
            let target = if elf_reloc::is_relative(e.machine, r.types[0]) {
                let v = r.addend.unwrap_or(0) as u64;
                symbol_at(e, v).unwrap_or_else(|| format!("0x{v:x}"))
            } else if sym.name.is_empty() && sym.info & 15 == 3 {
                // A section and an offset into it: find the function there.
                let off = r.addend.unwrap_or(0) as u64;
                symbol_in(e, sym.shndx, off)
                    .unwrap_or_else(|| format!("{}+0x{off:x}", e.section_name(sym.shndx)))
            } else {
                // A symbol plus an addend: the symbol, if the addend is 0.
                match r.addend.unwrap_or(0) {
                    0 => sym.name.clone(),
                    a if e.etype == 1 => symbol_in(e, sym.shndx, sym.value.wrapping_add(a as u64))
                        .unwrap_or_else(|| format!("{}+0x{a:x}", sym.name)),
                    a => format!("{}+0x{a:x}", sym.name),
                }
            };
            let section = (e.etype == 1).then_some(s.info as usize);
            fixes.push((section, r.offset, target));
        }
    }
    for (i, s) in e.sections.iter().enumerate() {
        let kind = match s.ty {
            14 => "runs at load, in order",
            15 => "runs at exit, in reverse",
            16 => "runs before any shared object's initializers",
            _ => continue,
        };
        let w = e.ws();
        let n = (s.size as usize) / w;
        let mut node =
            Node::field(s.name.clone(), format!("{n} functions; {kind}")).at(s.off, s.size);
        for k in 0..n.min(MAX_ITEMS) {
            let slot_addr = s.addr + (k * w) as u64;
            let slot_off = (k * w) as u64;
            let raw = e.word(s.off as usize + k * w).unwrap_or(0);
            let fix = fixes.iter().find(|f| match f.0 {
                Some(sec) => sec == i && f.1 == slot_off,
                None => e.etype != 1 && f.1 == slot_addr,
            });
            let value = match fix {
                Some(f) => f.2.clone(),
                None => symbol_at(e, raw).unwrap_or_else(|| format!("0x{raw:x}")),
            };
            node.push(Node::field(format!("[{k}]"), value).at(s.off as usize + k * w, w));
        }
        root.push(node);
    }
    root
}

/// The function symbol at an address, from either symbol table.
fn symbol_at(e: &Elf, a: u64) -> Option<String> {
    for ty in [2u32, 11] {
        if let Some(i) = e.find(ty) {
            if let Some(s) = e
                .symbols(i)
                .into_iter()
                .find(|s| s.value == a && s.info & 15 == 2 && !s.name.is_empty())
            {
                return Some(format!("{} (0x{a:x})", s.name));
            }
        }
    }
    None
}

/// The function symbol at an offset of a section, in an object file.
fn symbol_in(e: &Elf, shndx: u16, off: u64) -> Option<String> {
    let i = e.find(2)?;
    e.symbols(i)
        .into_iter()
        .find(|s| s.shndx == shndx && s.value == off && s.info & 15 == 2 && !s.name.is_empty())
        .map(|s| s.name)
}

/// `.eh_frame` and `.eh_frame_hdr`.
fn eh_frame(e: &Elf) -> Option<Node> {
    let s = e.named(".eh_frame")?;
    let d = e.data(s)?;
    let layout = Layout {
        addr: s.addr,
        word: e.ws(),
        big: e.be,
    };
    let f = cfi::parse(d, &layout);
    let mut n = Node::field(
        ".eh_frame",
        format!("{} CIEs, {} FDEs", f.cies.len(), f.fdes.len()),
    )
    .at(s.off, s.size);
    for p in &f.problems {
        n.warn("Problem", p.clone());
    }
    let base = s.off as usize;
    for (i, c) in f.cies.iter().enumerate() {
        let mut x = Node::field(
            format!("CIE {i}"),
            format!("augmentation \"{}\"", printable(&c.augmentation)),
        )
        .at(base + c.off, c.len);
        x.add("Version", c.version.to_string());
        x.add("Code alignment", c.code_align.to_string());
        x.add("Data alignment", c.data_align.to_string());
        x.add("Return address", cfi::reg_name(e.machine, c.ra));
        x.add("Pointer encoding", format!("0x{:02x}", c.fde_enc));
        if let Some(p) = c.personality {
            x.add("Personality", hex(p));
        }
        if c.signal {
            x.add("Signal frame", "yes");
        }
        n.push(x);
    }
    for fde in f.fdes.iter().take(MAX_ITEMS) {
        let c = &f.cies[fde.cie];
        let name = symbol_at(e, fde.pc_begin)
            .map(|s| s.split(" (").next().unwrap_or("").to_string())
            .unwrap_or_default();
        let mut x = Node::field(
            format!("FDE 0x{:x}", fde.pc_begin),
            format!(
                "0x{:x}..0x{:x}{}",
                fde.pc_begin,
                fde.pc_end,
                if name.is_empty() {
                    String::new()
                } else {
                    format!(" {name}")
                }
            ),
        )
        .at(base + fde.off, fde.len);
        if let Some(l) = fde.lsda {
            x.add("LSDA", hex(l));
        }
        let rows = cfi::rows(d, c, fde, &layout);
        let text: Vec<String> = rows
            .iter()
            .map(|r| format!("0x{:x}: {}", r.loc, cfi::describe(e.machine, r)))
            .collect();
        x.push(Node::field("Rules", format!("{} rows", rows.len())).text(text.join("\n")));
        n.push(x);
    }
    n.capped(f.fdes.len());
    // The binary-search table the unwinder uses, checked against the FDEs.
    if let Some(h) = e.named(".eh_frame_hdr").filter(|h| h.ty != 8) {
        let mut hn = Node::field(".eh_frame_hdr", "").at(h.off, h.size);
        if let Some(hd) = e.data(h) {
            let hl = Layout {
                addr: h.addr,
                word: e.ws(),
                big: e.be,
            };
            let (ver, ptr_enc, cnt_enc, tab_enc) = (
                hd.first().copied().unwrap_or(0),
                hd.get(1).copied().unwrap_or(0xff),
                hd.get(2).copied().unwrap_or(0xff),
                hd.get(3).copied().unwrap_or(0xff),
            );
            let mut p = 4;
            let frame = cfi::pointer(hd, &mut p, ptr_enc, &hl);
            let count = cfi::pointer(hd, &mut p, cnt_enc, &hl).unwrap_or(0);
            hn.add("Version", ver.to_string());
            hn.add("eh_frame", frame.map_or("?".into(), hex));
            hn.add("Entries", count.to_string());
            let mut bad = 0;
            let mut sorted = true;
            let mut last = 0u64;
            let starts: Vec<(u64, usize)> = f.fdes.iter().map(|x| (x.pc_begin, x.off)).collect();
            for k in 0..count.min(MAX_ITEMS as u64) {
                // Table pointers are relative to the header's start.
                let mut q = p;
                let enc_base = |v: Option<u64>| {
                    v.map(|v| {
                        if tab_enc & 0x70 == 0x30 {
                            h.addr.wrapping_add(v)
                        } else {
                            v
                        }
                    })
                };
                let loc = enc_base(cfi::pointer(hd, &mut q, tab_enc, &hl));
                let fde = enc_base(cfi::pointer(hd, &mut q, tab_enc, &hl));
                p = q;
                let (Some(loc), Some(fde)) = (loc, fde) else {
                    hn.warn("Table", format!("entry {k} cut short"));
                    break;
                };
                if loc < last {
                    sorted = false;
                }
                last = loc;
                let fde_off = fde.wrapping_sub(s.addr) as usize;
                if !starts.contains(&(loc, fde_off)) {
                    bad += 1;
                }
            }
            if bad == 0 && sorted {
                hn.value = format!("{count} entries, sorted, each naming its FDE");
            } else {
                hn.value = format!(
                    "{count} entries, {bad} wrong{}",
                    if sorted { "" } else { ", unsorted" }
                );
                hn.warn = true;
            }
        }
        n.push(hn);
    }
    Some(n)
}

/// ARM's own unwind tables: `.ARM.exidx` and the `.ARM.extab` it points
/// into, with the EHABI unwind opcodes read out.
fn arm_exidx(e: &Elf) -> Option<Node> {
    if e.machine != 40 {
        return None;
    }
    let s = e.sections.iter().find(|s| s.ty == 0x7000_0001)?;
    let d = e.data(s)?;
    let mut n = Node::field(".ARM.exidx", format!("{} functions", d.len() / 8)).at(s.off, s.size);
    let prel31 = |at_addr: u64, v: u32| -> u64 {
        let off = ((v << 1) as i32 >> 1) as i64;
        at_addr.wrapping_add(off as u64) & 0xffff_ffff
    };
    for k in 0..(d.len() / 8).min(MAX_ITEMS) {
        let o = s.off as usize + 8 * k;
        let addr = s.addr + 8 * k as u64;
        let (Some(w0), Some(w1)) = (e.u32(o), e.u32(o + 4)) else {
            break;
        };
        let func = prel31(addr, w0);
        let name = symbol_at(e, func)
            .map(|x| x.split(" (").next().unwrap_or("").to_string())
            .unwrap_or_default();
        let (model, ops) = if w1 == 1 {
            ("can't unwind".to_string(), Vec::new())
        } else if w1 & 0x8000_0000 != 0 {
            (
                format!("compact (inline), personality {}", w1 >> 24 & 15),
                vec![(w1 >> 16) as u8, (w1 >> 8) as u8, w1 as u8],
            )
        } else {
            let tab = prel31(addr + 4, w1);
            match e.addr_off(tab).and_then(|t| Some((t, e.u32(t)?))) {
                Some((t, x)) if x & 0x8000_0000 != 0 => {
                    let pers = x >> 24 & 15;
                    let mut ops = Vec::new();
                    if pers == 0 {
                        ops.extend([(x >> 16) as u8, (x >> 8) as u8, x as u8]);
                    } else {
                        let more = (x >> 16 & 0xff) as usize;
                        ops.extend([(x >> 8) as u8, x as u8]);
                        for i in 0..more.min(64) {
                            if let Some(w) = e.u32(t + 4 + 4 * i) {
                                ops.extend(w.to_be_bytes());
                            }
                        }
                    }
                    (
                        format!("compact (table at 0x{tab:x}), personality {pers}"),
                        ops,
                    )
                }
                Some((t, x)) => (
                    format!(
                        "generic (table at 0x{tab:x}), personality routine 0x{:x}",
                        prel31(tab, x)
                    ),
                    {
                        let _ = t;
                        Vec::new()
                    },
                ),
                None => ("table outside the file".to_string(), Vec::new()),
            }
        };
        let mut x = Node::field(
            format!("0x{func:x}"),
            if name.is_empty() {
                model.clone()
            } else {
                format!("{name}: {model}")
            },
        )
        .at(o, 8);
        if !ops.is_empty() {
            x.add("Unwind", arm_unwind_ops(&ops).join("; "));
        }
        n.push(x);
    }
    n.capped(d.len() / 8);
    Some(n)
}

/// EHABI unwind opcodes, as text.
pub fn arm_unwind_ops(b: &[u8]) -> Vec<String> {
    let reg = |r: usize| match r {
        11 => "fp".to_string(),
        12 => "ip".to_string(),
        13 => "sp".to_string(),
        14 => "lr".to_string(),
        15 => "pc".to_string(),
        r => format!("r{r}"),
    };
    let list = |regs: Vec<usize>| {
        format!(
            "pop {{{}}}",
            regs.into_iter().map(reg).collect::<Vec<_>>().join(", ")
        )
    };
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() && out.len() < 256 {
        let op = b[i];
        i += 1;
        let next = b.get(i).copied();
        let text = match op {
            0x00..=0x3f => format!("vsp = vsp + {}", ((op as u32 & 0x3f) << 2) + 4),
            0x40..=0x7f => format!("vsp = vsp - {}", ((op as u32 & 0x3f) << 2) + 4),
            0x80..=0x8f => {
                let Some(lo) = next else { break };
                i += 1;
                let mask = ((op as u16 & 15) << 8) | lo as u16;
                if mask == 0 {
                    "refuse to unwind".into()
                } else {
                    list(
                        (0..12)
                            .filter(|k| mask >> k & 1 == 1)
                            .map(|k| k + 4)
                            .collect(),
                    )
                }
            }
            0x9d | 0x9f => "reserved".into(),
            0x90..=0x9f => format!("vsp = {}", reg(op as usize & 15)),
            0xa0..=0xa7 => list((4..=4 + (op as usize & 7)).collect()),
            0xa8..=0xaf => {
                let mut r: Vec<usize> = (4..=4 + (op as usize & 7)).collect();
                r.push(14);
                list(r)
            }
            0xb0 => "finish".into(),
            0xb1 => {
                let Some(m) = next else { break };
                i += 1;
                if m == 0 || m & 0xf0 != 0 {
                    "spare".into()
                } else {
                    list((0..4).filter(|k| m >> k & 1 == 1).collect())
                }
            }
            0xb2 => {
                let mut at = i;
                let v = super::uleb(b, &mut at).unwrap_or(0);
                i = at;
                format!("vsp = vsp + {}", 0x204u64.wrapping_add(v << 2))
            }
            0xb3 | 0xc8 | 0xc9 => {
                let Some(x) = next else { break };
                i += 1;
                let base = (x >> 4) as usize + if op == 0xc8 { 16 } else { 0 };
                format!("pop {{d{base}-d{}}}", base + (x & 15) as usize)
            }
            0xb8..=0xbf | 0xd0..=0xd7 => format!("pop {{d8-d{}}}", 8 + (op & 7)),
            0xc0..=0xc5 => format!("pop {{wR10-wR{}}}", 10 + (op & 7)),
            0xc6 => {
                let Some(x) = next else { break };
                i += 1;
                format!("pop {{wR{}-wR{}}}", x >> 4, (x >> 4) + (x & 15))
            }
            0xc7 => {
                let Some(x) = next else { break };
                i += 1;
                format!("pop wCGR mask 0x{x:x}")
            }
            _ => "spare".into(),
        };
        out.push(text);
    }
    out
}

/// Register names in `elf_gregset_t`, per machine.
fn core_regs(machine: u16) -> Option<(&'static [&'static str], usize)> {
    Some(match machine {
        62 => (
            &[
                "r15", "r14", "r13", "r12", "rbp", "rbx", "r11", "r10", "r9", "r8", "rax", "rcx",
                "rdx", "rsi", "rdi", "orig_rax", "rip", "cs", "eflags", "rsp", "ss", "fs_base",
                "gs_base", "ds", "es", "fs", "gs",
            ],
            112,
        ),
        183 => (
            &[
                "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12",
                "x13", "x14", "x15", "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23", "x24",
                "x25", "x26", "x27", "x28", "x29", "x30", "sp", "pc", "pstate",
            ],
            112,
        ),
        3 => (
            &[
                "ebx", "ecx", "edx", "esi", "edi", "ebp", "eax", "ds", "es", "fs", "gs",
                "orig_eax", "eip", "cs", "eflags", "esp", "ss",
            ],
            72,
        ),
        40 => (
            &[
                "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "fp", "ip",
                "sp", "lr", "pc", "cpsr", "orig_r0",
            ],
            72,
        ),
        243 => (
            &[
                "pc", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3",
                "a4", "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10",
                "s11", "t3", "t4", "t5", "t6",
            ],
            112,
        ),
        _ => return None,
    })
}

const AUXV: &[(u64, &str)] = &[
    (3, "AT_PHDR"),
    (4, "AT_PHENT"),
    (5, "AT_PHNUM"),
    (6, "AT_PAGESZ"),
    (7, "AT_BASE"),
    (8, "AT_FLAGS"),
    (9, "AT_ENTRY"),
    (11, "AT_UID"),
    (12, "AT_EUID"),
    (13, "AT_GID"),
    (14, "AT_EGID"),
    (15, "AT_PLATFORM"),
    (16, "AT_HWCAP"),
    (17, "AT_CLKTCK"),
    (23, "AT_SECURE"),
    (24, "AT_BASE_PLATFORM"),
    (25, "AT_RANDOM"),
    (26, "AT_HWCAP2"),
    (31, "AT_EXECFN"),
    (32, "AT_SYSINFO"),
    (33, "AT_SYSINFO_EHDR"),
    (51, "AT_MINSIGSTKSZ"),
];

/// A core dump: the threads' registers, the process, its auxiliary vector,
/// the files it had mapped and the memory saved.
fn core(e: &Elf) -> Node {
    let mut root = Node::field("Core dump", "");
    let w = e.ws();
    let word = |d: &[u8], o: usize| -> u64 {
        match (w, e.be) {
            (8, false) => super::le64(d, o).unwrap_or(0),
            (8, true) => super::be64(d, o).unwrap_or(0),
            (_, false) => super::le32(d, o).unwrap_or(0) as u64,
            (_, true) => super::be32(d, o).unwrap_or(0) as u64,
        }
    };
    let i32_ = |d: &[u8], o: usize| -> u32 {
        if e.be {
            super::be32(d, o).unwrap_or(0)
        } else {
            super::le32(d, o).unwrap_or(0)
        }
    };
    let mut threads = Node::new("Threads");
    let mut files = Node::new("Mapped files");
    let mut file_list: Vec<(u64, u64, String)> = Vec::new();
    for p in e.segments.iter().filter(|p| p.ty == 4) {
        let (Ok(o), Ok(s)) = (usize::try_from(p.off), usize::try_from(p.filesz)) else {
            continue;
        };
        each_note(e, o, s, |at, name, ty, d| {
            if name != "CORE" && name != "LINUX" {
                return;
            }
            match ty {
                1 => {
                    let signal = i32_(d, 0);
                    let pid = i32_(d, if w == 8 { 32 } else { 24 });
                    let mut t = Node::field(
                        format!("Thread {pid}"),
                        format!("signal {signal}{}", signal_name(signal)),
                    )
                    .at(at, 12 + d.len());
                    if let Some((names, regs_at)) = core_regs(e.machine) {
                        for (k, r) in names.iter().enumerate() {
                            if regs_at + (k + 1) * w > d.len() {
                                t.warn("Registers", "cut short");
                                break;
                            }
                            t.add(*r, format!("0x{:x}", word(d, regs_at + k * w)));
                        }
                    }
                    threads.push(t);
                }
                3 => {
                    let (fname_at, args_at) = if w == 8 { (40, 56) } else { (28, 44) };
                    let fname = cstr(d, fname_at, 16).unwrap_or_default();
                    let args = cstr(d, args_at, 80).unwrap_or_default();
                    let mut x = Node::field("Process", printable(&fname)).at(at, 12 + d.len());
                    x.add("Command line", printable(args.trim_end()));
                    x.add(
                        "State",
                        (d.get(1).copied().unwrap_or(b'?') as char).to_string(),
                    );
                    let ids = if w == 8 { 16 } else { 12 };
                    x.add(
                        "User and group",
                        format!("{} {}", i32_(d, ids), i32_(d, ids + 4)),
                    );
                    root.push(x);
                }
                6 => {
                    let mut x = Node::field("Auxiliary vector", "").at(at, 12 + d.len());
                    for k in 0..(d.len() / (2 * w)).min(256) {
                        let (key, val) = (word(d, 2 * k * w), word(d, (2 * k + 1) * w));
                        if key == 0 {
                            break;
                        }
                        let name = AUXV
                            .iter()
                            .find(|a| a.0 == key)
                            .map_or_else(|| format!("AT_{key}"), |a| a.1.to_string());
                        x.add(name, hex(val));
                    }
                    x.value = format!("{} entries", x.children.len());
                    root.push(x);
                }
                0x4649_4c45 => {
                    let count = word(d, 0) as usize;
                    let page = word(d, w);
                    let names_at = (2 + 3 * count.min(100_000)) * w;
                    let mut name_off = names_at;
                    for k in 0..count.min(MAX_ITEMS) {
                        let o = (2 + 3 * k) * w;
                        if o + 3 * w > d.len() {
                            break;
                        }
                        let (start, end, pg) = (word(d, o), word(d, o + w), word(d, o + 2 * w));
                        let name = cstr(d, name_off, 4096).unwrap_or_default();
                        name_off += name.len() + 1;
                        let name = printable(&name);
                        files.push(Node::field(
                            name.clone(),
                            format!(
                                "0x{start:x}..0x{end:x}, from file offset 0x{:x}",
                                pg.wrapping_mul(page)
                            ),
                        ));
                        file_list.push((start, end, name));
                    }
                    files.value = format!("{count}, pages of {page} bytes");
                    files.off = Some(at as u64);
                }
                _ => {}
            }
        });
    }
    threads.value = threads.children.len().to_string();
    root.push(threads);
    if !files.children.is_empty() {
        root.push(files);
    }
    let mut mem = Node::new("Memory");
    for p in e.segments.iter().filter(|p| p.ty == 1) {
        let file = file_list
            .iter()
            .find(|f| p.vaddr >= f.0 && p.vaddr < f.1)
            .map(|f| format!(", {}", f.2))
            .unwrap_or_default();
        let saved = if p.filesz == 0 {
            "not saved".to_string()
        } else {
            format!("{} bytes saved", p.filesz)
        };
        let mut m = Node::field(
            format!("0x{:x}", p.vaddr),
            format!("{} bytes, {saved}{file}", p.memsz),
        );
        if p.filesz > 0 {
            m = m.at(p.off, p.filesz);
        }
        mem.push(m);
    }
    mem.value = format!("{} regions", mem.children.len());
    root.push(mem);
    root.value = format!(
        "{} threads",
        root.get("Threads").map_or(0, |t| t.children.len())
    );
    root
}

fn signal_name(s: u32) -> &'static str {
    match s {
        4 => " (SIGILL)",
        5 => " (SIGTRAP)",
        6 => " (SIGABRT)",
        7 => " (SIGBUS)",
        8 => " (SIGFPE)",
        9 => " (SIGKILL)",
        11 => " (SIGSEGV)",
        _ => "",
    }
}

/// A Linux kernel module: `.modinfo`, the `__versions` table and the
/// module's own name.
fn kernel_module(e: &Elf) -> Option<Node> {
    let mi = e.named(".modinfo")?;
    let d = e.data(mi)?;
    let mut n = Node::field("Kernel module", "").at(mi.off, mi.size);
    let mut info = Node::new(".modinfo").at(mi.off, mi.size);
    let mut name = String::new();
    for part in d
        .split(|&c| c == 0)
        .filter(|p| !p.is_empty())
        .take(MAX_ITEMS)
    {
        let s = String::from_utf8_lossy(part);
        if let Some((k, v)) = s.split_once('=') {
            if k == "name" {
                name = v.to_string();
            }
            info.add(printable(k), printable(v));
        }
    }
    info.value = format!("{} entries", info.children.len());
    n.push(info);
    if let Some(v) = e.named("__versions") {
        if let Some(vd) = e.data(v) {
            let mut x = Node::field("__versions", "").at(v.off, v.size);
            let w = e.ws();
            for k in 0..(vd.len() / 64).min(MAX_ITEMS) {
                let o = k * 64;
                let crc = match (w, e.be) {
                    (8, false) => super::le64(vd, o),
                    (8, true) => super::be64(vd, o),
                    (_, false) => super::le32(vd, o).map(u64::from),
                    (_, true) => super::be32(vd, o).map(u64::from),
                }
                .unwrap_or(0);
                let sym = cstr(vd, o + w, 64 - w).unwrap_or_default();
                x.add(printable(&sym), format!("CRC 0x{crc:08x}"));
            }
            x.value = format!("{} symbols the module expects", x.children.len());
            n.push(x);
        }
    }
    if let Some(m) = e.named(".gnu.linkonce.this_module") {
        if let Some(md) = e.data(m) {
            // struct module: state, then a list_head, then the name.
            let at = 4 + if e.w64 { 4 + 16 } else { 8 };
            let own = cstr(md, at, 56).unwrap_or_default();
            n.add("struct module name", printable(&own));
            if name.is_empty() {
                name = own;
            }
        }
    }
    n.value = printable(&name);
    Some(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf_hash_functions_match_their_references() {
        // Values from the gABI and from glibc's dl-hash.
        assert_eq!(sysv_hash_of(b""), 0);
        assert_eq!(sysv_hash_of(b"printf"), 0x77905a6);
        assert_eq!(gnu_hash_of(b""), 0x1505);
        assert_eq!(gnu_hash_of(b"printf"), 0x156b2bb8);
    }
}
