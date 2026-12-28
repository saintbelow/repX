//! COFF objects: the file header (that of `/bigobj` too), the section table,
//! each section's relocations, and the symbols with what their auxiliary
//! records add. Also the short import stubs import libraries are made of.

use super::pe::{machine_name, FILE_FLAGS, SECTION_FLAGS};
use super::{date, flags, Node, MAX_ITEMS};
use crate::arch::Arch;
use crate::arch::Endianness::Little;
use crate::parse::coff::{self, Layout, Record};
use crate::read::{cstr_at, fixed_name, u16_at, u32_at, u8_at};

/// The most symbols read, so a made-up count can't take the memory.
const MAX_SYMBOLS: usize = 1_000_000;

/// The structure of a COFF object or import stub.
pub fn structure(b: &[u8]) -> Node {
    if let Some(n) = stub(b) {
        return n;
    }
    let Some(l) = coff::layout(b) else {
        return Node::problem("COFF object", "the header doesn't fit the file");
    };
    let what = format!("{}, {} sections", machine_name(l.machine), l.count);
    let mut root = Node::field("COFF object", what).at(0, b.len());
    root.push(header(b, &l));
    let symbols = symbols(b, &l);
    root.push(sections(b, &l));
    root.push(relocations(b, &l));
    root.push(symbols);
    root.push(strings(b, &l));
    root
}

fn w16(b: &[u8], o: usize) -> u16 {
    u16_at(b, o, Little).unwrap_or(0)
}

fn w32(b: &[u8], o: usize) -> u32 {
    u32_at(b, o, Little).unwrap_or(0)
}

fn machine(b: &[u8], at: usize) -> String {
    let m = w16(b, at);
    format!("0x{m:04x} ({})", machine_name(m))
}

fn header(b: &[u8], l: &Layout) -> Node {
    if l.stride == 20 {
        // sizeof(ANON_OBJECT_HEADER_BIGOBJ)
        let mut n = Node::field("File header", "/bigobj").at(0, 56);
        n.add_at("Version", w16(b, 4).to_string(), 4, 2);
        n.add_at("Machine", machine(b, 6), 6, 2);
        n.add_at("TimeDateStamp", date(w32(b, 8) as u64), 8, 4);
        n.add_at("NumberOfSections", l.count.to_string(), 44, 4);
        n.add_at("PointerToSymbolTable", hex(l.symbols), 48, 4);
        n.add_at("NumberOfSymbols", l.symbol_count.to_string(), 52, 4);
        return n;
    }
    let mut n = Node::field("File header", machine_name(l.machine)).at(0, 20);
    n.add_at("Machine", machine(b, 0), 0, 2);
    n.add_at("NumberOfSections", l.count.to_string(), 2, 2);
    n.add_at("TimeDateStamp", date(w32(b, 4) as u64), 4, 4);
    n.add_at("PointerToSymbolTable", hex(l.symbols), 8, 4);
    n.add_at("NumberOfSymbols", l.symbol_count.to_string(), 12, 4);
    n.add_at("SizeOfOptionalHeader", "0", 16, 2);
    n.add_at(
        "Characteristics",
        flags(w16(b, 18) as u64, FILE_FLAGS),
        18,
        2,
    );
    n
}

fn hex(v: usize) -> String {
    format!("0x{v:x}")
}

fn sections(b: &[u8], l: &Layout) -> Node {
    let mut root =
        Node::field("Section table", format!("{} sections", l.count)).at(l.sections, l.count * 40);
    for i in 0..l.count.min(MAX_ITEMS) {
        let h = l.sections + i * 40;
        let c = w32(b, h + 36);
        let bit = |bit: u32, c_: char| if c & bit != 0 { c_ } else { '-' };
        let perms: String = [
            bit(0x4000_0000, 'r'),
            bit(0x8000_0000, 'w'),
            bit(0x2000_0000, 'x'),
        ]
        .iter()
        .collect();
        let (size, data) = (w32(b, h + 16) as usize, w32(b, h + 20) as usize);
        let mut n = Node::field(
            format!("{}: {}", i + 1, l.section(b, i)),
            format!("{perms}, {size} bytes"),
        )
        .at(h, 40);
        n.add_at("SizeOfRawData", hex(size), h + 16, 4);
        n.add_at("PointerToRawData", hex(data), h + 20, 4);
        n.add_at(
            "PointerToRelocations",
            hex(w32(b, h + 24) as usize),
            h + 24,
            4,
        );
        n.add_at(
            "PointerToLinenumbers",
            hex(w32(b, h + 28) as usize),
            h + 28,
            4,
        );
        n.add_at("NumberOfRelocations", w16(b, h + 32).to_string(), h + 32, 2);
        n.add_at("NumberOfLinenumbers", w16(b, h + 34).to_string(), h + 34, 2);
        let align = c >> 20 & 0xf;
        let mut said = flags(u64::from(c & !0x00f0_0000), SECTION_FLAGS);
        if align != 0 {
            said.push_str(&format!(", aligned to {}", 1u32 << (align - 1)));
        }
        n.add_at("Characteristics", said, h + 36, 4);
        // What the compiler asks of the linker, as text.
        let text = (l.section(b, i) == ".drectve" && data != 0)
            .then(|| b.get(data..data.checked_add(size)?))
            .flatten();
        if let Some(t) = text {
            let t = String::from_utf8_lossy(t);
            let t = t.trim_start_matches('\u{feff}').trim();
            n.push(Node::new("Linker directives").at(data, size).text(t));
        }
        root.push(n);
    }
    root.capped(l.count);
    root
}

fn relocations(b: &[u8], l: &Layout) -> Node {
    let mut root = Node::new("Relocations");
    let mut total = 0;
    for i in 0..l.count {
        let list = l.relocations(b, i);
        if list.is_empty() {
            continue;
        }
        let mut n = Node::new(format!("{} (section {})", l.section(b, i), i + 1))
            .at(list[0].at, list.len() * 10);
        let mut counts: Vec<(String, usize)> = Vec::new();
        for (k, r) in list.iter().enumerate() {
            let ty = relocation_name(l.arch, r.ty);
            match counts.iter_mut().find(|c| c.0 == ty) {
                Some(c) => c.1 += 1,
                None => counts.push((ty.clone(), 1)),
            }
            if k < MAX_ITEMS {
                let to = coff::record(b, l, r.symbol as usize)
                    .map_or_else(|| "a symbol that isn't there".to_string(), |s| s.name);
                let row = Node::field(format!("0x{:x}", r.offset), format!("{ty} {to}"));
                n.push(row.at(r.at, 10));
            }
        }
        n.capped(list.len());
        let counts: Vec<String> = counts.iter().map(|(t, c)| format!("{t} ×{c}")).collect();
        n.value = format!("{} entries: {}", list.len(), counts.join(", "));
        total += list.len();
        root.push(n);
    }
    root.value = format!("{total} in {} sections", root.children.len());
    root
}

fn symbols(b: &[u8], l: &Layout) -> Node {
    let mut root = Node::new("Symbols").at(l.symbols, l.symbol_count.saturating_mul(l.stride));
    let (mut i, mut n) = (0, 0);
    while i < l.symbol_count.min(MAX_SYMBOLS) {
        let Some(r) = coff::record(b, l, i) else {
            root.warn("…", format!("symbol {i} can't be read"));
            break;
        };
        if n < MAX_ITEMS {
            root.push(symbol(b, l, i, &r));
        }
        n += 1;
        i += 1 + r.aux;
    }
    root.capped(n);
    root.value = format!("{n} symbols in {} records", l.symbol_count);
    root
}

fn symbol(b: &[u8], l: &Layout, i: usize, r: &Record) -> Node {
    let at = l.symbols + i * l.stride;
    let place = match r.section {
        0 if r.value != 0 && r.class == 2 => format!("common, {} bytes", r.value),
        0 => "undefined".to_string(),
        -1 => format!("absolute 0x{:x}", r.value),
        -2 => "debugging".to_string(),
        n => format!("section {n} + 0x{:x}", r.value),
    };
    let kind = if r.function { ", function" } else { "" };
    let name = if r.name.is_empty() {
        "(no name)"
    } else {
        &r.name
    };
    let mut n = Node::field(name, format!("{place}, {}{kind}", class_name(r.class)))
        .at(at, l.stride * (1 + r.aux));
    let aux = at + l.stride;
    if r.aux == 0 || aux + 18 > b.len() {
        return n;
    }
    match r.class {
        // The name of the source file.
        103 => {
            let len = r.aux * l.stride;
            if let Some(f) = fixed_name(b, aux, len) {
                n.push(Node::field("File", f).at(aux, len));
            }
        }
        // What stands in when nothing else defines it.
        105 => {
            let other = w32(b, aux) as usize;
            let to = coff::record(b, l, other).map_or_else(|| other.to_string(), |s| s.name);
            n.add_at("Default", to, aux, 4);
            let how = match w32(b, aux + 4) {
                1 => "no library is searched",
                2 => "libraries are searched",
                3 => "an alias",
                4 => "an anti-dependency",
                _ => "unknown",
            };
            n.add_at("Search", how, aux + 4, 4);
        }
        // A section's own symbol.
        3 if r.value == 0 && !r.function => {
            n.add_at("Length", w32(b, aux).to_string(), aux, 4);
            n.add_at("Relocations", w16(b, aux + 4).to_string(), aux + 4, 2);
            n.add_at("CheckSum", hex(w32(b, aux + 8) as usize), aux + 8, 4);
            let pick = match u8_at(b, aux + 14).unwrap_or(0) {
                0 => return n,
                1 => "no duplicates",
                2 => "any",
                3 => "same size",
                4 => "exact match",
                5 => "with its section",
                6 => "largest",
                7 => "newest",
                _ => "unknown",
            };
            n.add_at("Of several alike", pick, aux + 14, 1);
            if pick == "with its section" {
                n.add_at("Section", w16(b, aux + 12).to_string(), aux + 12, 2);
            }
        }
        _ if r.function && r.section > 0 => {
            n.add_at("Length", w32(b, aux + 4).to_string(), aux + 4, 4);
        }
        _ => {}
    }
    n
}

fn strings(b: &[u8], l: &Layout) -> Node {
    let at = l.symbols + l.symbol_count * l.stride;
    let size = w32(b, at) as usize;
    if l.symbols == 0 || size < 4 {
        return Node::field("String table", "none");
    }
    let end = at.saturating_add(size);
    let n = Node::field("String table", format!("{size} bytes")).at(at, size);
    if end > b.len() {
        return n.with(Node::problem("Size", "runs past the end of the file"));
    }
    n
}

/// A short import: which library has what, for the linker.
fn stub(b: &[u8]) -> Option<Node> {
    if b.get(..4) != Some(&[0, 0, 0xff, 0xff]) || u16_at(b, 4, Little)? != 0 {
        return None;
    }
    let name = cstr_at(b, 20)?;
    let library = 20 + name.len() + 1;
    let dll = cstr_at(b, library)?;
    let mut n = Node::field("Import stub", format!("{name} from {dll}")).at(0, b.len());
    n.add_at("Machine", machine(b, 6), 6, 2);
    n.add_at("TimeDateStamp", date(w32(b, 8) as u64), 8, 4);
    n.add_at("SizeOfData", w32(b, 12).to_string(), 12, 4);
    let t = w16(b, 18);
    let by = t >> 2 & 7;
    let order = if by == 0 { "Ordinal" } else { "Hint" };
    n.add_at(order, w16(b, 16).to_string(), 16, 2);
    let what = ["code", "data", "constant"].get(usize::from(t & 3));
    n.add_at("Type", *what.unwrap_or(&"unknown"), 18, 2);
    let how = match by {
        0 => "by its ordinal",
        1 => "by its name",
        2 => "by its name without the first ?, @ or _",
        3 => "by its name without the first ?, @ or _, up to the next @",
        4 => "by the name it is exported as",
        _ => "unknown",
    };
    n.add_at("Found", how, 18, 2);
    n.add_at("Symbol", name.clone(), 20, name.len() + 1);
    n.add_at("Library", dll.clone(), library, dll.len() + 1);
    Some(n)
}

fn class_name(c: u8) -> String {
    match c {
        0 => "no class",
        1 => "automatic",
        2 => "external",
        3 => "static",
        4 => "register",
        5 => "defined elsewhere",
        6 => "label",
        7 => "undefined label",
        8 => "structure member",
        9 => "argument",
        10 => "structure",
        11 => "union member",
        12 => "union",
        13 => "typedef",
        15 => "enum",
        16 => "enum member",
        18 => "bit field",
        100 => "block",
        101 => "function bounds",
        102 => "end of a structure",
        103 => "file",
        104 => "section",
        105 => "weak external",
        107 => "CLR token",
        255 => "end of a function",
        _ => return format!("class {c}"),
    }
    .to_string()
}

/// A relocation's name in winnt.h, without its `IMAGE_REL_` prefix.
fn relocation_name(arch: Arch, t: u16) -> String {
    let (of, name) = match arch {
        Arch::X86_64 => (
            "AMD64",
            match t {
                0 => "ABSOLUTE",
                1 => "ADDR64",
                2 => "ADDR32",
                3 => "ADDR32NB",
                4 => "REL32",
                5 => "REL32_1",
                6 => "REL32_2",
                7 => "REL32_3",
                8 => "REL32_4",
                9 => "REL32_5",
                10 => "SECTION",
                11 => "SECREL",
                12 => "SECREL7",
                13 => "TOKEN",
                14 => "SREL32",
                15 => "PAIR",
                16 => "SSPAN32",
                _ => "",
            },
        ),
        Arch::X86 => (
            "I386",
            match t {
                0 => "ABSOLUTE",
                1 => "DIR16",
                2 => "REL16",
                6 => "DIR32",
                7 => "DIR32NB",
                9 => "SEG12",
                10 => "SECTION",
                11 => "SECREL",
                12 => "TOKEN",
                13 => "SECREL7",
                20 => "REL32",
                _ => "",
            },
        ),
        Arch::AArch64 => (
            "ARM64",
            match t {
                0 => "ABSOLUTE",
                1 => "ADDR32",
                2 => "ADDR32NB",
                3 => "BRANCH26",
                4 => "PAGEBASE_REL21",
                5 => "REL21",
                6 => "PAGEOFFSET_12A",
                7 => "PAGEOFFSET_12L",
                8 => "SECREL",
                9 => "SECREL_LOW12A",
                10 => "SECREL_HIGH12A",
                11 => "SECREL_LOW12L",
                12 => "TOKEN",
                13 => "SECTION",
                14 => "ADDR64",
                15 => "BRANCH19",
                16 => "BRANCH14",
                17 => "REL32",
                _ => "",
            },
        ),
        _ => (
            "ARM",
            match t {
                0 => "ABSOLUTE",
                1 => "ADDR32",
                2 => "ADDR32NB",
                3 => "BRANCH24",
                4 => "BRANCH11",
                5 => "TOKEN",
                8 => "BLX24",
                9 => "BLX11",
                10 => "REL32",
                14 => "SECTION",
                15 => "SECREL",
                16 => "MOV32A",
                17 => "MOV32T",
                18 => "BRANCH20T",
                20 => "BRANCH24T",
                21 => "BLX23T",
                22 => "PAIR",
                _ => "",
            },
        ),
    };
    if name.is_empty() {
        format!("{of}_{t}")
    } else {
        format!("{of}_{name}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Against what llvm-readobj prints for the same objects.
    #[test]
    fn objects_show_their_sections_relocations_and_symbols() {
        let x64 = structure(include_bytes!("../../tests/fixtures/panics_x64.obj"));
        assert_eq!(x64.get("Relocations").unwrap().value, "32 in 16 sections");
        let text = x64.get("Relocations/.text (section 5)").unwrap();
        assert_eq!(text.children[0].name, "0x13");
        assert!(text.children[0].value.starts_with("AMD64_REL32 anon."));
        let x86 = structure(include_bytes!("../../tests/fixtures/conv_x86.obj"));
        assert_eq!(x86.value, "i386, 16 sections");
        assert!(x86.get("Relocations").unwrap().value.starts_with("9 in "));
        assert_eq!(x86.get("Symbols").unwrap().off, Some(0x496));
    }

    #[test]
    fn a_cut_object_never_panics() {
        let b = include_bytes!("../../tests/fixtures/panics_x64.obj");
        for n in (0..b.len()).step_by(7) {
            let _ = structure(&b[..n]);
        }
    }
}
