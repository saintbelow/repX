//! What each table of the workspace holds: which rows, which columns, and what
//! memory a row is about. `table` sorts, filters, pages and writes them out,
//! the same way for all of them.

use super::program::{Kind, Program};
use super::table::{column, Cell, Column, Holds};
use super::{addr, bytes_hex, text, Workbench};
use repx_core::analysis::{Function, RefKind};
use repx_core::disasm::{Insn, Operand};
use repx_core::image::Region;
use repx_core::ir::EdgeKind;
use repx_core::types::Type;
use repx_core::{Format, Json};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Rows of one table. What lies past them is found by narrowing the table to
/// a function, a selection or a range of values.
pub(super) const MAX_ROWS: usize = 1_500_000;
/// Bytes of a region looked at for its entropy.
const SAMPLE: usize = 8 << 20;
/// Between the parts of a row's text.
const PART: char = '\u{1f}';

/// One row: where it is, and what its table needs to show it.
#[derive(Clone, Debug)]
pub(super) struct Row {
    pub at: u64,
    /// Where it leads or ends, its value, or its place among what the table
    /// lists: each table says.
    pub to: u64,
    /// What it is, for its picture.
    pub kind: &'static str,
    pub text: Option<Box<str>>,
}

impl Row {
    fn new(at: u64, to: u64, kind: &'static str) -> Row {
        Row {
            at,
            to,
            kind,
            text: None,
        }
    }

    fn with(at: u64, to: u64, kind: &'static str, text: impl Into<String>) -> Row {
        Row {
            text: Some(text.into().into_boxed_str()),
            ..Row::new(at, to, kind)
        }
    }

    pub(super) fn text(&self) -> &str {
        self.text.as_deref().unwrap_or("")
    }

    /// A part of a text that holds several.
    fn part(&self, k: usize) -> &str {
        self.text().split(PART).nth(k).unwrap_or("")
    }
}

pub(super) struct Sheet {
    pub id: &'static str,
    pub name: &'static str,
    /// What one row is.
    pub one: &'static str,
    pub about: &'static str,
    /// The window of another tool that shows the same.
    pub like: &'static str,
    /// Its rows each have an address.
    pub placed: bool,
    /// Its rows each lead to another address, which `Row::to` holds.
    pub leads: bool,
    /// Columns of its own, before those any address has.
    pub own: &'static [Column],
    /// The columns it starts with.
    pub begins: &'static [&'static str],
}

const NAME: Column = column("name", "Name", Holds::Code, "What it is called");
const END: Column = column("end", "End", Holds::Address, "One past its last byte");
const SIZE: Column = column("size", "Size", Holds::Count, "How many bytes it takes");
const TO: Column = column("to", "To", Holds::Address, "The address it leads to");
const TONAME: Column = column("toname", "To what", Holds::Code, "What is at that address");
const ACCESS: Column = column(
    "access",
    "Access",
    Holds::Text,
    "Whether it calls, reads, writes, jumps or only takes the address",
);
const LINE: Column = column("line", "Line", Holds::Count, "The line in the source file");
const COLUMN: Column = column("column", "Column", Holds::Count, "The column in that line");
const FILE: Column = column("file", "File", Holds::Code, "The source file");
const PERMS: Column = column(
    "perms",
    "Access",
    Holds::Code,
    "What may be done to that memory",
);
const ENTROPY: Column = column(
    "entropy",
    "Entropy",
    Holds::Real,
    "Bits of information in each byte: near 8 is packed, compressed or encrypted",
);

/// Every table, in the order menus list them.
#[rustfmt::skip]
pub(super) const SHEETS: &[Sheet] = &[
    Sheet {
        id: "functions", name: "Functions", one: "function", placed: true, leads: false,
        about: "Every function: its prototype, its size and how it is connected",
        like: "Ghidra's Functions, IDA's Functions",
        own: &[
            NAME,
            column("size", "Size", Holds::Count, "Bytes of code"),
            column("blocks", "Blocks", Holds::Count, "Blocks of code without a jump in or out"),
            column("insns", "Instructions", Holds::Count, "How many instructions it has"),
            column("complexity", "Complexity", Holds::Count, "Independent paths through it (McCabe's count)"),
            column("callers", "Callers", Holds::Count, "How many functions call it"),
            column("callees", "Callees", Holds::Count, "How many functions it calls"),
            column("indirect", "Indirect calls", Holds::Count, "Calls whose target isn't a constant"),
            column("frame", "Frame", Holds::Count, "Bytes of stack it uses"),
            column("library", "Library", Holds::Text, "The library a signature found it in"),
            column("mangled", "Mangled name", Holds::Code, "Its name as the file spells it"),
        ],
        begins: &["name", "at", "signature", "size", "refs"],
    },
    Sheet {
        id: "symbols", name: "Symbols", one: "symbol", placed: true, leads: false,
        about: "Every name in the program, whoever gave it",
        like: "Ghidra's Symbol Table, IDA's Names, x64dbg's Symbols",
        own: &[
            NAME,
            column("type", "Type", Holds::Text, "Function, thunk, import, code label, data and so on"),
            column("datatype", "Data type", Holds::Code, "The type of the data there"),
            column("mangled", "Mangled name", Holds::Code, "Its name as the file spells it"),
        ],
        begins: &["name", "at", "type", "namespace", "source", "refs"],
    },
    Sheet {
        id: "strings", name: "Strings", one: "string", placed: true, leads: false,
        about: "Text in the program, and who uses it",
        like: "Ghidra's Defined Strings, IDA's Strings, x64dbg's Memory strings",
        own: &[
            column("text", "Text", Holds::Code, "What it says"),
            column("chars", "Characters", Holds::Count, "How many characters it has"),
            column("encoding", "Encoding", Holds::Text, "ASCII and UTF-8, or UTF-16"),
            column("words", "Words", Holds::Flag, "Whether it reads like words, not like code or noise"),
        ],
        begins: &["at", "text", "chars", "refs", "users"],
    },
    Sheet {
        id: "data", name: "Defined data", one: "piece of data", placed: true, leads: false,
        about: "Data with a type, text and pointers, with their values",
        like: "Ghidra's Defined Data",
        own: &[
            column("type", "Type", Holds::Code, "Its type"),
            column("value", "Value", Holds::Code, "What it holds"),
            SIZE,
        ],
        begins: &["at", "label", "type", "value", "size", "refs"],
    },
    Sheet {
        id: "undefined", name: "Undefined bytes", one: "run of bytes", placed: true, leads: false,
        about: "Bytes that nothing explains yet: what is left to look at",
        like: "Ghidra's Next Undefined",
        own: &[END, SIZE, ENTROPY],
        begins: &["at", "size", "block", "entropy", "bytes", "refs"],
    },
    Sheet {
        id: "refs", name: "References", one: "reference", placed: true, leads: true,
        about: "Everywhere that refers to a place",
        like: "Ghidra's Location References, IDA's Cross references",
        own: &[ACCESS, TO, TONAME],
        begins: &["at", "function", "access", "unit"],
    },
    Sheet {
        id: "refs-from", name: "References from", one: "reference", placed: true, leads: true,
        about: "Everything a function or an instruction refers to; with nothing chosen, every reference there is",
        like: "Ghidra's References From, IDA's Cross references from",
        own: &[ACCESS, TO, TONAME],
        begins: &["at", "access", "to", "toname", "unit"],
    },
    Sheet {
        id: "calls", name: "Calls", one: "call", placed: true, leads: true,
        about: "Every call: who calls, what is called, and from which library",
        like: "Ghidra's Function Call Trees, x64dbg's Intermodular calls",
        own: &[
            column("toname", "Calls", Holds::Code, "What is called"),
            column("library", "Library", Holds::Text, "The library it comes from"),
            TO, ACCESS,
        ],
        begins: &["at", "function", "toname", "library", "unit"],
    },
    Sheet {
        id: "string-refs", name: "String references", one: "use of a string", placed: true, leads: true,
        about: "Every instruction that uses a string",
        like: "x64dbg's String references",
        own: &[column("text", "Text", Holds::Code, "The string it uses"), TO, ACCESS],
        begins: &["at", "function", "text", "unit"],
    },
    Sheet {
        id: "imports", name: "Imports", one: "import", placed: true, leads: false,
        about: "What the program takes from other libraries",
        like: "Ghidra's External Programs, IDA's Imports",
        own: &[
            NAME,
            column("library", "Library", Holds::Text, "The library it comes from, where the file says"),
            column("signature", "Prototype", Holds::Code, "Its prototype, where a type library has it"),
            column("mangled", "Mangled name", Holds::Code, "Its name as the file spells it"),
        ],
        begins: &["name", "library", "refs", "at", "signature"],
    },
    Sheet {
        id: "libraries", name: "Libraries", one: "library", placed: false, leads: false,
        about: "The libraries the program needs, and how much it takes from each",
        like: "Ghidra's External Programs",
        own: &[
            NAME,
            column("count", "Imports", Holds::Count, "How many names the program takes from it"),
            column("refs", "References", Holds::Count, "How often the program refers to those"),
            column("most", "Used most", Holds::Code, "The names referred to most"),
        ],
        begins: &["name", "count", "refs", "most"],
    },
    Sheet {
        id: "exports", name: "Exports", one: "export", placed: true, leads: false,
        about: "What the program offers to others",
        like: "IDA's Exports, Ghidra's Symbol Tree",
        own: &[
            NAME,
            column("type", "Type", Holds::Text, "Function or data"),
            column("mangled", "Mangled name", Holds::Code, "Its name as the file spells it"),
        ],
        begins: &["name", "at", "type", "refs"],
    },
    Sheet {
        id: "entries", name: "Entry points", one: "entry point", placed: true, leads: false,
        about: "Everywhere the system or another program can start running this one",
        like: "Ghidra's Entry Points",
        own: &[
            NAME,
            column("why", "What starts it", Holds::Text, "The program's start, code run before and after it, or an export"),
        ],
        begins: &["at", "name", "why"],
    },
    Sheet {
        id: "memory", name: "Memory map", one: "block", placed: true, leads: false,
        about: "The program as it lies in memory",
        like: "Ghidra's Memory Map, IDA's Segments, x64dbg's Memory Map",
        own: &[
            NAME, END, SIZE, PERMS,
            column("holds", "Holds", Holds::Text, "Code, data, or zeros the file doesn't store"),
            column("read", "Read", Holds::Flag, "Whether it may be read"),
            column("write", "Write", Holds::Flag, "Whether it may be written"),
            column("run", "Run", Holds::Flag, "Whether it may be run"),
            column("stored", "In the file", Holds::Count, "How many of its bytes the file stores"),
            ENTROPY,
            column("functions", "Functions", Holds::Count, "How many functions start in it"),
        ],
        begins: &["name", "at", "end", "size", "perms", "holds", "offset", "entropy"],
    },
    Sheet {
        id: "sections", name: "Sections", one: "section", placed: true, leads: false,
        about: "The sections the file lists, loaded or not",
        like: "IDA's Segments, a section viewer",
        own: &[
            NAME, SIZE,
            column("type", "Type", Holds::Text, "What the file says it is"),
            PERMS,
            column("offset", "File offset", Holds::Address, "Where the file holds it"),
        ],
        begins: &["name", "at", "size", "offset", "type", "perms"],
    },
    Sheet {
        id: "segments", name: "Segments", one: "segment", placed: true, leads: false,
        about: "The segments the loader maps",
        like: "Ghidra's program headers",
        own: &[
            NAME, END, SIZE, PERMS,
            column("offset", "File offset", Holds::Address, "Where the file holds it"),
            column("stored", "In the file", Holds::Count, "How many of its bytes the file stores"),
        ],
        begins: &["name", "at", "end", "size", "offset", "stored", "perms"],
    },
    Sheet {
        id: "relocations", name: "Relocations", one: "relocation", placed: true, leads: false,
        about: "What the loader or the linker changes, and where",
        like: "Ghidra's Relocation Table",
        own: &[
            column("what", "What is written", Holds::Code, "The relocation's type and symbol"),
            column("table", "Table", Holds::Text, "The table it is in"),
            column("stored", "Bytes in the file", Holds::Code, "The bytes there before it is applied"),
        ],
        begins: &["at", "what", "table", "where", "stored"],
    },
    Sheet {
        id: "scalars", name: "Numbers in code", one: "number", placed: true, leads: false,
        about: "Every constant an instruction uses that isn't an address",
        like: "Ghidra's Scalar Table, IDA's Immediate value search",
        own: &[
            column("hex", "Hex", Holds::Code, "The number in hexadecimal"),
            column("value", "Number", Holds::Count, "The number, with its sign"),
            column("chars", "Characters", Holds::Code, "Its bytes as text, where they are"),
            column("kind", "Kind", Holds::Text, "An immediate, or an offset from a register"),
        ],
        begins: &["at", "unit", "hex", "value", "chars", "function"],
    },
    Sheet {
        id: "constants", name: "Known constants", one: "constant", placed: true, leads: false,
        about: "Numbers and tables that known algorithms use: hashes, ciphers, checksums",
        like: "FindCrypt, signsrch",
        own: &[
            column("what", "What it is", Holds::Text, "The algorithm it belongs to"),
            column("hex", "Value", Holds::Code, "The number"),
        ],
        begins: &["at", "what", "hex", "function", "users", "unit"],
    },
    Sheet {
        id: "switches", name: "Switches", one: "switch", placed: true, leads: false,
        about: "Jumps through a table, with the cases found",
        like: "Ghidra's switch analysis",
        own: &[
            column("cases", "Cases", Holds::Count, "Entries of the table"),
            column("targets", "Targets", Holds::Count, "Different places it jumps to"),
        ],
        begins: &["at", "function", "cases", "targets", "unit"],
    },
    Sheet {
        id: "types", name: "Data types", one: "type", placed: false, leads: false,
        about: "Structures, enumerations and other types in use",
        like: "Ghidra's Data Type Manager, IDA's Local Types",
        own: &[
            NAME,
            column("kind", "Kind", Holds::Text, "Structure, union, enumeration, alias, function or variable"),
            SIZE,
            column("align", "Alignment", Holds::Count, "Addresses it starts at are multiples of this"),
            column("members", "Members", Holds::Count, "Its fields, or its values"),
            column("from", "From", Holds::Text, "A type library, or declared here"),
            column("text", "Declaration", Holds::Code, "The type in C"),
        ],
        begins: &["name", "kind", "size", "members", "from"],
    },
    Sheet {
        id: "classes", name: "Classes", one: "class", placed: true, leads: false,
        about: "C++ classes, from the file's run-time type information",
        like: "IDA's ClassInformer, Ghidra's Symbol Tree",
        own: &[
            NAME,
            column("kind", "Kind", Holds::Text, "What its type information says it is"),
            column("bases", "Derives from", Holds::Code, "The classes it derives from"),
            column("methods", "Virtual functions", Holds::Count, "Functions in its main table"),
            column("vtables", "Tables", Holds::Count, "How many tables of virtual functions it has"),
            column("vtable", "Main table", Holds::Address, "Where its main table is"),
        ],
        begins: &["name", "bases", "methods", "vtable", "at"],
    },
    Sheet {
        id: "exceptions", name: "Exception handlers", one: "handler", placed: true, leads: false,
        about: "Code that catches exceptions or cleans up after them",
        like: "Ghidra's exception handler data",
        own: &[
            END,
            column("kind", "Kind", Holds::Text, "Catches, cleans up, filters or always runs"),
            column("catches", "Catches", Holds::Code, "The types it catches"),
            column("handler", "Handler", Holds::Address, "Where control goes"),
        ],
        begins: &["at", "end", "function", "kind", "catches", "handler"],
    },
    Sheet {
        id: "panics", name: "Panic locations", one: "location", placed: true, leads: false,
        about: "Where Rust code can panic, in its own source",
        like: "repX's own",
        own: &[FILE, LINE, COLUMN],
        begins: &["file", "line", "column", "users", "at"],
    },
    Sheet {
        id: "files", name: "Source files", one: "source file", placed: false, leads: false,
        about: "The source files the debug information names",
        like: "Ghidra's Source Files and Transforms",
        own: &[
            NAME,
            column("path", "Path", Holds::Code, "The file with its folders"),
            column("lines", "Lines", Holds::Count, "Places in the code that come from it"),
            column("functions", "Functions", Holds::Count, "Functions declared in it"),
        ],
        begins: &["name", "path", "functions", "lines"],
    },
    Sheet {
        id: "lines", name: "Source lines", one: "line", placed: true, leads: false,
        about: "Which source line each piece of code comes from",
        like: "Ghidra's Source Map",
        own: &[FILE, LINE, COLUMN, SIZE],
        begins: &["at", "file", "line", "size", "function"],
    },
    Sheet {
        id: "bookmarks", name: "Bookmarks", one: "bookmark", placed: true, leads: false,
        about: "The places you marked",
        like: "Ghidra's Bookmarks, IDA's Bookmarks",
        own: &[column("text", "Description", Holds::Text, "What you wrote")],
        begins: &["at", "text", "where", "unit"],
    },
    Sheet {
        id: "comments", name: "Comments", one: "comment", placed: true, leads: false,
        about: "Every comment you wrote, of every kind",
        like: "Ghidra's Comments",
        own: &[
            column("kind", "Kind", Holds::Text, "Where it shows"),
            column("text", "Comment", Holds::Text, "What it says"),
        ],
        begins: &["at", "kind", "text", "where"],
    },
    Sheet {
        id: "equates", name: "Equates", one: "equate", placed: false, leads: false,
        about: "Numbers you gave names to",
        like: "Ghidra's Equates Table, IDA's Enums",
        own: &[
            NAME,
            column("hex", "Value", Holds::Code, "The number in hexadecimal"),
            column("value", "Number", Holds::Count, "The number, with its sign"),
            column("refs", "Uses", Holds::Count, "How many operands show it"),
        ],
        begins: &["name", "hex", "refs"],
    },
    Sheet {
        id: "equate-uses", name: "Equate uses", one: "use", placed: true, leads: false,
        about: "Every operand shown by the name you gave its number",
        like: "Ghidra's Equates Table (References)",
        own: &[
            column("name", "Equate", Holds::Code, "The name it shows"),
            column("hex", "Value", Holds::Code, "The number in hexadecimal"),
        ],
        begins: &["at", "name", "hex", "unit", "function"],
    },
    Sheet {
        id: "tags", name: "Function tags", one: "tag", placed: false, leads: false,
        about: "Tags on functions, and how many functions each has",
        like: "Ghidra's Function Tags",
        own: &[
            NAME,
            column("count", "Functions", Holds::Count, "How many functions have it"),
            SIZE,
        ],
        begins: &["name", "count", "size"],
    },
    Sheet {
        id: "patches", name: "Patched bytes", one: "patch", placed: true, leads: false,
        about: "The bytes you changed; the file on disk stays as it was",
        like: "IDA's Patched bytes, x64dbg's Patches",
        own: &[
            column("old", "Were", Holds::Code, "The bytes before"),
            column("new", "Are", Holds::Code, "The bytes now"),
            SIZE,
        ],
        begins: &["at", "old", "new", "size", "where"],
    },
    Sheet {
        id: "ranges", name: "Selected ranges", one: "range", placed: true, leads: false,
        about: "The pieces of the listing that are selected",
        like: "Ghidra's Selected Ranges",
        own: &[
            END, SIZE,
            column("same", "The same bytes", Holds::Count, "How many of the ranges hold these bytes"),
        ],
        begins: &["at", "end", "size", "where", "same"],
    },
    Sheet {
        id: "problems", name: "Problems", one: "problem", placed: true, leads: false,
        about: "What the analysis couldn't settle",
        like: "IDA's Problems, Ghidra's Bookmarks (Error)",
        own: &[
            column("kind", "Kind", Holds::Text, "Decoding, jumps, calls, operands or the decompiler"),
            column("text", "Problem", Holds::Text, "What went wrong"),
        ],
        begins: &["at", "kind", "text", "where"],
    },
];

/// What tables look up again and again, worked out once for a program.
#[derive(Default)]
pub(super) struct Found {
    /// Every address something refers to, in order, with how often.
    targets: Vec<(u64, u32)>,
    /// The library each import comes from, by its slot or stub, and by name.
    by_slot: HashMap<u64, String>,
    by_name: HashMap<String, String>,
}

impl Found {
    /// References to addresses in `[from, to)`.
    fn within(&self, from: u64, to: u64) -> usize {
        let i = self.targets.partition_point(|t| t.0 < from);
        let hit = self.targets[i..].iter().take_while(|t| t.0 < to);
        hit.map(|t| t.1 as usize).sum()
    }
}

/// Entropy of bytes, in bits a byte.
fn entropy(b: &[u8]) -> f64 {
    let b = &b[..b.len().min(SAMPLE)];
    if b.is_empty() {
        return 0.0;
    }
    let mut count = [0usize; 256];
    for &x in b {
        count[x as usize] += 1;
    }
    let n = b.len() as f64;
    let share = count.iter().filter(|c| **c > 0).map(|&c| c as f64 / n);
    // Taken from 0, so that bytes all alike don't have -0 bits.
    0.0 - share.map(|p| p * p.log2()).sum::<f64>()
}

/// Whether text reads like words: mostly letters and spaces, with vowels where
/// words have them.
fn wordy(s: &str) -> bool {
    let n = s.chars().count();
    let plain = s.chars().filter(|c| c.is_alphabetic() || *c == ' ').count();
    let word = |w: &str| {
        let vowel = |c: char| "aeiouyAEIOUY".contains(c) || !c.is_ascii();
        w.chars().count() < 3 || w.chars().any(vowel)
    };
    // x86-64 functions begin by saving r12 to r15, which spells AT, AU, AV
    // and AW: `AWAVAUATUSH` is code.
    let saves = |b: &[u8]| matches!(b, [b'A', b'T'..=b'W', b'A', b'T'..=b'W', ..]);
    let mut words = s.split(|c: char| !c.is_alphabetic());
    n >= 4 && plain * 4 >= n * 3 && !saves(s.as_bytes()) && words.all(word)
}

/// The namespace of a name: what comes before its last `::` outside brackets.
pub(super) fn namespace(n: &str) -> Option<&str> {
    let (mut depth, mut cut) = (0i32, None);
    let b = n.as_bytes();
    for (i, c) in b.iter().enumerate() {
        match c {
            b'<' | b'(' => depth += 1,
            b'>' | b')' => depth -= 1,
            b':' if depth <= 0 && b.get(i + 1) == Some(&b':') => cut = Some(i),
            _ => {}
        }
    }
    cut.map(|i| &n[..i]).filter(|n| !n.is_empty())
}

/// How many parameters a prototype names, and whether it takes more.
pub(super) fn parameters(proto: &str, name: &str) -> Option<(usize, bool)> {
    let from = proto.find(&format!("{name}("))? + name.len() + 1;
    let (mut depth, mut n, mut some) = (0i32, 1, false);
    let mut last = from;
    for (i, c) in proto[from..].char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' if depth == 0 => {
                let end = proto[last..from + i].trim();
                let more = end == "...";
                let none = !some && (end.is_empty() || end == "void");
                return Some(if none {
                    (0, false)
                } else {
                    (n - usize::from(more), more)
                });
            }
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                n += 1;
                some = true;
                last = from + i + 1;
            }
            _ => {}
        }
    }
    None
}

/// Text on one line, for a cell.
fn flat(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn calls(k: RefKind) -> bool {
    matches!(k, RefKind::Call | RefKind::TailCall)
}

/// What sits at an address: `[start, end)`, and the instruction if it is one.
pub(super) struct Unit {
    start: u64,
    end: u64,
    pub insn: Option<Insn>,
    kind: Option<Kind>,
}

impl Workbench {
    fn found<'p>(&self, p: &'p Program) -> &'p Found {
        p.found.get_or_init(|| {
            let mut targets: Vec<(u64, u32)> = self
                .a
                .xrefs
                .iter()
                .map(|(a, x)| (*a, x.len() as u32))
                .collect();
            targets.sort_unstable();
            let im = &self.a.image;
            let by_slot: HashMap<u64, String> = im
                .import_libraries()
                .into_iter()
                .map(|(a, l)| (a, l.to_string()))
                .collect();
            let by_name = by_slot
                .iter()
                .filter_map(|(a, l)| Some((im.imports.get(a)?.clone(), l.clone())))
                .collect();
            Found {
                targets,
                by_slot,
                by_name,
            }
        })
    }

    /// The library what is at an address comes from: an import's slot, its
    /// stub, or a function that only calls it.
    fn library_at(&self, p: &Program, at: u64) -> Option<String> {
        let found = self.found(p);
        if let Some(l) = found.by_slot.get(&at) {
            return Some(l.clone());
        }
        let imports = &self.a.image.imports;
        let name = imports.get(&at).or_else(|| {
            let f = self.a.functions.get(&at)?;
            f.thunk.as_ref()
        })?;
        found.by_name.get(name).cloned()
    }

    /// The instruction or the data that starts at an address; one byte where
    /// nothing does.
    pub(super) fn unit(&self, p: &Program, at: u64) -> Unit {
        let im = &self.a.image;
        let item = p.at(at).map(|i| p.items[i]);
        if item.is_some_and(|i| i.kind.code()) {
            if let Some(i) = repx_core::disasm::decode(im.arch(), im.bytes(at), at) {
                return Unit {
                    start: at,
                    end: i.next(),
                    insn: Some(i),
                    kind: item.map(|i| i.kind),
                };
            }
        }
        match item.filter(|i| i.at == at && i.kind.solid()) {
            Some(i) => Unit {
                start: at,
                end: i.end,
                insn: None,
                kind: Some(i.kind),
            },
            None => Unit {
                start: at,
                end: at.saturating_add(1),
                insn: None,
                kind: None,
            },
        }
    }

    /// An instruction with names for the addresses in it, and what a string
    /// it uses says.
    fn insn_text(&self, i: &Insn) -> String {
        let mut s = i.to_string();
        let mut to = None;
        for o in &i.ops {
            let (a, inside) = match o {
                // `[rip + 0x2102]`: the place it works out to says more.
                Operand::Mem(m) => (m.addr, m.base.is_some()),
                Operand::Target(a) | Operand::Addr(a) => (Some(*a), false),
                _ => (None, false),
            };
            let Some(a) = a else { continue };
            to = Some(a);
            // A page is not what lies at its start.
            if i.mnemonic == "adrp" {
                continue;
            }
            let name = match self.a.name_of(a) {
                Some(n) => n.to_string(),
                None if self.a.image.is_code(a) => self.label(a),
                None => format!("0x{a:x}"),
            };
            let raw = format!("0x{a:x}");
            // A longer number may start the same.
            let whole = |at: &usize| {
                let next = s.as_bytes().get(at + raw.len());
                !next.is_some_and(u8::is_ascii_hexdigit)
            };
            if inside {
                if let (Some(x), Some(y)) = (s.find('['), s.find(']')) {
                    s.replace_range(x + 1..y, &name);
                }
            } else if let Some(at) = s.find(&raw).filter(whole) {
                s.replace_range(at..at + raw.len(), &name);
            }
        }
        // Code that puts an address together says where it leads at its end.
        let from = self.a.function_at(i.addr).map_or(&[][..], |f| &f.refs);
        let first = from.partition_point(|r| r.from < i.addr);
        let to = from[first..]
            .iter()
            .take_while(|r| r.from == i.addr && !calls(r.kind))
            .map(|r| r.to)
            .next()
            .or(to);
        let Some(to) = to.filter(|a| !self.a.image.is_code(*a)) else {
            return s;
        };
        let said = match self.a.name_of(to) {
            Some(n) if s.contains(n) => return s,
            Some(n) => n.to_string(),
            None => match self.a.image.string(to).filter(|t| t.chars().count() > 2) {
                Some(t) => format!("{:?}", t.chars().take(80).collect::<String>()),
                None => return s,
            },
        };
        s.push_str(&format!("  ; {said}"));
        s
    }

    /// What is at an address in a line: the instruction, or the data's value.
    fn unit_text(&self, p: &Program, at: u64) -> String {
        let u = self.unit(p, at);
        if let Some(i) = &u.insn {
            return self.insn_text(i);
        }
        self.value_text(&u)
    }

    fn value_text(&self, u: &Unit) -> String {
        let im = &self.a.image;
        let raw = im.bytes(u.start);
        let raw = &raw[..raw.len().min((u.end - u.start).min(4096) as usize)];
        match u.kind {
            Some(Kind::Data) => {
                let Some(ty) = self.a.types.data.get(&u.start) else {
                    return bytes_hex(raw);
                };
                let lib = &self.a.types.lib;
                let to = lib.is_pointer(ty).then(|| im.ptr(u.start)).flatten();
                if let Some(t) = to.filter(|t| *t != 0 && im.region(*t).is_some()) {
                    return self.pointed(t);
                }
                let size = lib.size_of(ty).unwrap_or(0).min(4096) as usize;
                let mut b = raw.to_vec();
                b.resize(size, 0);
                flat(&lib.format_value(ty, &b))
            }
            Some(Kind::Text(wide)) => {
                let t = if wide {
                    let units: Vec<u16> = raw
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .take_while(|&u| u != 0)
                        .collect();
                    String::from_utf16_lossy(&units)
                } else {
                    let n = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
                    String::from_utf8_lossy(&raw[..n]).into_owned()
                };
                format!("{}{t:?}", if wide { "L" } else { "" })
            }
            Some(Kind::Pointer) => self.leads(u.start).1,
            Some(Kind::Fill(b)) => format!("{b:02x} × {}", u.end - u.start),
            Some(Kind::Bare) => "zeros".into(),
            Some(Kind::Align) => format!("{} bytes of padding", u.end - u.start),
            _ => bytes_hex(&raw[..raw.len().min(16)]),
        }
    }

    /// What kind of thing a name or a piece of data is.
    fn thing(&self, p: &Program, at: u64) -> &'static str {
        if let Some(f) = self.a.functions.get(&at) {
            return if f.thunk.is_some() {
                "thunk"
            } else {
                "function"
            };
        }
        let im = &self.a.image;
        if im.imports.contains_key(&at) {
            return "import";
        }
        match p.at(at).map(|i| p.items[i].kind) {
            Some(k) if k.code() => "label",
            Some(Kind::Text(_)) => "string",
            Some(Kind::Pointer) => "pointer",
            Some(Kind::Data) => self.shape_of(at),
            _ => "data",
        }
    }

    fn shape_of(&self, at: u64) -> &'static str {
        let lib = &self.a.types.lib;
        let Some(ty) = self.a.types.data.get(&at) else {
            return "data";
        };
        match lib.resolve(ty) {
            Type::Record(_) => "struct",
            Type::Array(..) => "array",
            Type::Enum(_) => "enum",
            Type::Ptr(_) => "pointer",
            _ => "data",
        }
    }

    /// Names the program offers to others, where they are. The file's own
    /// spelling counts, whatever a name is shown as.
    pub(super) fn exported(&self) -> Vec<u64> {
        let im = &self.a.image;
        let fmt = im.program.format;
        let global: BTreeSet<&str> = im
            .program
            .symbols
            .iter()
            .filter(|s| s.global && s.defined)
            .map(|s| repx_core::image::plain_name(fmt, &s.name))
            .collect();
        let spelled = |a: &u64, n: &str| {
            let own = im.renamed.get(a).and_then(Option::as_deref);
            let raw = im.mangled.get(a).map(String::as_str);
            [Some(n), own, raw]
                .into_iter()
                .flatten()
                .any(|n| global.contains(n))
        };
        im.names
            .iter()
            .filter(|(a, n)| spelled(a, n))
            .map(|(a, _)| *a)
            .collect()
    }

    /// Where the system or another program can start this one's code: its
    /// entry point, what the loader runs before and after it, and exports.
    fn entries(&self) -> Vec<Row> {
        let im = &self.a.image;
        let mut rows: BTreeMap<u64, &'static str> = BTreeMap::new();
        let exported = self.exported().into_iter();
        rows.extend(exported.filter(|a| im.is_code(*a)).map(|a| (a, "exported")));
        rows.extend(im.startup());
        rows.extend(im.entry.map(|e| (e, "the program starts here")));
        rows.into_iter()
            .map(|(a, why)| Row::with(a, 0, "entry", why))
            .collect()
    }

    /// The rows of a table, before any filter, in its own order.
    pub(super) fn sheet_rows(&self, p: &Program, id: &str, r: &Json) -> Result<Vec<Row>, String> {
        let im = &self.a.image;
        let on = |k: &str| r.get(k).and_then(Json::as_bool).unwrap_or(false);
        let number = |k: &str| r.get(k).and_then(Json::as_u64);
        let of = r.get("of").map(|_| addr(r, "of")).transpose();
        let functions = || self.a.functions.values();
        let refs = || functions().flat_map(|f| f.refs.iter());
        let mut rows: Vec<Row> = match id {
            "functions" => {
                let tag = text(r, "tag");
                let tagged = |f: &&Function| {
                    tag.is_empty()
                        || self
                            .project
                            .tags
                            .get(&f.addr)
                            .is_some_and(|t| t.contains(tag))
                };
                functions()
                    .filter(tagged)
                    .map(|f| Row::new(f.addr, 0, self.thing(p, f.addr)))
                    .collect()
            }
            "symbols" => {
                let mut at: BTreeSet<u64> = im.names.keys().copied().collect();
                at.extend(im.imports.keys());
                at.extend(self.project.names.keys());
                at.extend(self.a.functions.keys());
                // Labels made up for what is referred to, too.
                if on("all") {
                    let labels = p.items.iter().filter(|i| i.kind == Kind::Label);
                    at.extend(labels.map(|i| i.at));
                }
                at.into_iter()
                    .map(|a| Row::new(a, 0, self.thing(p, a)))
                    .collect()
            }
            "strings" => {
                let min = number("min").unwrap_or(3).clamp(1, 1000) as usize;
                self.found_strings(min, on("all"), on("wide"))
                    .into_iter()
                    .map(|(a, (s, k))| {
                        let (n, kind) = if k == "C" {
                            // A zero ends it, unless its length is known.
                            let own = im.texts.get(&a).map(|t| t.len as usize);
                            (own.unwrap_or(s.len() + 1), "string")
                        } else {
                            (s.encode_utf16().count() * 2 + 2, "wide")
                        };
                        Row::with(a, a.saturating_add(n as u64), kind, s)
                    })
                    .collect()
            }
            "data" => p
                .items
                .iter()
                .filter(|i| i.kind.data())
                .map(|i| Row::new(i.at, i.end, self.thing(p, i.at)))
                .collect(),
            "undefined" => p
                .items
                .iter()
                .filter(|i| matches!(i.kind, Kind::Bytes | Kind::Fill(_)))
                .map(|i| Row::new(i.at, i.end, "bytes"))
                .collect(),
            "refs" => self.refs_to(p, of?.ok_or("of what? give an address")?, on("inside")),
            "refs-from" => match of? {
                None => refs()
                    .copied()
                    .chain(self.a.pointers())
                    .take(MAX_ROWS)
                    .map(|x| Row::new(x.from, x.to, x.kind.label()))
                    .collect(),
                Some(a) => {
                    let f = self
                        .owner(a)
                        .ok_or_else(|| format!("no function contains 0x{a:x}"))?;
                    f.refs
                        .iter()
                        .filter(|x| f.addr == a || x.from == a)
                        .map(|x| Row::new(x.from, x.to, x.kind.label()))
                        .collect()
                }
            },
            "calls" => {
                let of = of?.and_then(|a| self.owner(a)).map(|f| f.addr);
                refs()
                    .filter(|x| calls(x.kind) && of.map_or(true, |f| x.func == f))
                    .take(MAX_ROWS)
                    .map(|x| Row::new(x.from, x.to, x.kind.label()))
                    .collect()
            }
            "string-refs" => {
                let of = of?;
                // Two letters are more often a number.
                let min = number("min").unwrap_or(3).clamp(1, 1000) as usize;
                let long = |t: String| t.chars().count() >= min;
                let mut seen: HashMap<u64, bool> = HashMap::new();
                refs()
                    .filter(|x| !calls(x.kind) && of.map_or(true, |a| x.to == a))
                    .filter(|x| {
                        let text = || !im.is_code(x.to) && im.string(x.to).is_some_and(long);
                        *seen.entry(x.to).or_insert_with(text)
                    })
                    .take(MAX_ROWS)
                    .map(|x| Row::new(x.from, x.to, "string"))
                    .collect()
            }
            "imports" => {
                // Several slots and stubs may stand for one import.
                let mut all: BTreeMap<&String, (usize, u64, u64)> = BTreeMap::new();
                for (&x, n) in &im.imports {
                    let uses = self.a.xrefs_to(x).len();
                    let e = all.entry(n).or_insert((uses, x, 0));
                    e.2 += uses as u64;
                    if (uses, std::cmp::Reverse(x)) > (e.0, std::cmp::Reverse(e.1)) {
                        (e.0, e.1) = (uses, x);
                    }
                }
                all.into_iter()
                    .map(|(n, (_, x, uses))| Row::with(x, uses, "import", n.clone()))
                    .collect()
            }
            "libraries" => {
                let mut all: BTreeMap<&str, u64> = BTreeMap::new();
                for l in &im.program.libraries {
                    all.entry(l).or_insert(0);
                }
                let found = self.found(p);
                for l in found.by_name.values() {
                    *all.entry(l).or_insert(0) += 1;
                }
                all.into_iter()
                    .map(|(l, n)| Row::with(0, n, "library", l))
                    .collect()
            }
            "exports" => self
                .exported()
                .into_iter()
                .map(|a| Row::new(a, 0, self.thing(p, a)))
                .collect(),
            "entries" => self.entries(),
            "memory" => im
                .regions
                .iter()
                .enumerate()
                .map(|(k, g)| Row::new(g.va, k as u64, if g.code { "code" } else { "block" }))
                .collect(),
            "sections" => {
                let base = match im.program.format {
                    Format::Pe => im.program.image_base.unwrap_or(0),
                    _ => 0,
                };
                let object = im.program.segments.is_empty() && base == 0;
                let sections = im.program.sections.iter().enumerate();
                sections
                    .map(|(k, s)| {
                        // An object file's sections lie where repX put them.
                        let laid = || im.regions.iter().find(|g| g.name == s.name);
                        let at = match object.then(laid) {
                            Some(g) => g.map_or(0, |g| g.va),
                            None => base.wrapping_add(s.addr),
                        };
                        Row::new(at, k as u64, if s.perms.x { "code" } else { "block" })
                    })
                    .collect()
            }
            "segments" => im
                .program
                .segments
                .iter()
                .enumerate()
                .map(|(k, s)| Row::new(s.vaddr, k as u64, if s.perms.x { "code" } else { "block" }))
                .collect(),
            "relocations" => self
                .relocated()
                .0
                .into_iter()
                .map(|(a, what, table)| {
                    Row::with(a, 0, "relocation", format!("{what}{PART}{table}"))
                })
                .collect(),
            "scalars" => self.scalars(number("min"), number("max")),
            "constants" => {
                let mut v: Vec<Row> = repx_core::consts::find(&self.a)
                    .into_iter()
                    .map(|(a, n, what)| Row::with(a, n, "constant", what))
                    .collect();
                let tables = repx_core::consts::tables(&self.a);
                v.extend(tables.into_iter().map(|(a, t)| Row::with(a, 0, "table", t)));
                v
            }
            "switches" => functions()
                .flat_map(|f| f.switches.iter())
                .map(|(a, t)| Row::new(*a, t.len() as u64, "switch"))
                .collect(),
            "types" => self
                .a
                .types
                .lib
                .names()
                .into_iter()
                .map(|(k, n)| Row::with(0, 0, k, n))
                .collect(),
            "classes" => self
                .a
                .classes
                .iter()
                .enumerate()
                .map(|(k, c)| Row::with(c.typeinfo, k as u64, "class", c.name.clone()))
                .collect(),
            "exceptions" => {
                let ranges = self.a.tries.iter().enumerate().flat_map(|(k, t)| {
                    let none = t.ranges.is_empty().then_some((t.function, t.function));
                    let all = t.ranges.iter().copied().chain(none);
                    all.map(move |(a, z)| {
                        Row::with(a, k as u64, "exception", format!("{:x}", z.max(a)))
                    })
                });
                ranges.collect()
            }
            "panics" => self
                .a
                .panics
                .iter()
                .enumerate()
                .map(|(k, l)| Row::new(l.addr, k as u64, "panic"))
                .collect(),
            "files" => self.source_files(),
            "lines" => {
                let lines = self.a.debug.as_ref().map_or(&[][..], |d| &d.lines);
                let stmt = lines.iter().enumerate().filter(|(_, l)| l.stmt);
                stmt.map(|(k, l)| Row::new(l.addr, k as u64, "line"))
                    .collect()
            }
            "bookmarks" => self
                .project
                .bookmarks
                .iter()
                .map(|(&a, t)| Row::with(a, 0, "bookmark", t.clone()))
                .collect(),
            "comments" => {
                let mine = self.project.comments.iter();
                let mut v: Vec<Row> = mine
                    .map(|(&a, t)| Row::with(a, 0, "line's end", t.clone()))
                    .collect();
                for (kind, m) in &self.project.notes {
                    let kind = NOTE_NAMES.iter().find(|k| k.0 == kind);
                    let kind = kind.map_or("other", |k| k.1);
                    v.extend(m.iter().map(|(&a, t)| Row::with(a, 0, kind, t.clone())));
                }
                v
            }
            "equates" => {
                let all = self.project.equates.iter();
                all.map(|(n, &v)| Row::with(0, v, "equate", n.clone()))
                    .collect()
            }
            "equate-uses" => {
                let want = text(r, "tag");
                let uses = self.project.formats.iter().filter_map(|(&a, f)| {
                    let n = f.strip_prefix("equ:")?;
                    let v = self.project.equates.get(n)?;
                    (want.is_empty() || want == n).then(|| Row::with(a, *v, "equate", n))
                });
                uses.collect()
            }
            "tags" => {
                let mut all: BTreeMap<&str, u64> = BTreeMap::new();
                for t in self.project.tags.values().flatten() {
                    *all.entry(t).or_insert(0) += 1;
                }
                all.into_iter()
                    .map(|(t, n)| Row::with(0, n, "tag", t))
                    .collect()
            }
            "patches" => {
                let all = self.patches.iter().enumerate();
                all.map(|(k, x)| Row::new(x.addr, k as u64, "patch"))
                    .collect()
            }
            "ranges" => {
                let all = super::select::ranges_of(r, "ranges");
                let held = |&(a, z): &(u64, u64)| {
                    let b = im.bytes(a);
                    &b[..b.len().min((z - a) as usize)]
                };
                let mut same: HashMap<&[u8], usize> = HashMap::new();
                for x in &all {
                    *same.entry(held(x)).or_default() += 1;
                }
                all.iter()
                    .map(|x| {
                        let n = same.get(held(x)).copied().unwrap_or(1);
                        Row::with(x.0, x.1, "range", n.to_string())
                    })
                    .collect()
            }
            "problems" => {
                let limit = if on("all") { 1500 } else { 0 };
                self.found_problems(limit)
                    .0
                    .into_iter()
                    .map(|(a, kind, t)| Row::with(a, 0, kind, t))
                    .collect()
            }
            id => return Err(format!("no table {id:?}")),
        };
        if !matches!(id, "panics" | "types") && rows.iter().any(|r| r.at != 0) {
            // Rows of one address keep the order they were found in.
            rows.sort_by_key(|r| r.at);
        }
        rows.truncate(MAX_ROWS);
        // Only what lies in a selection.
        if id != "ranges" && r.get("ranges").is_some() {
            let picked = super::select::ranges_of(r, "ranges");
            rows.retain(|r| super::select::overlaps(&picked, r.at, r.at.saturating_add(1)));
        }
        Ok(rows)
    }

    /// Everywhere that refers to a place, its function's own jumps included;
    /// with `inside`, to anywhere in the function or the data there.
    fn refs_to(&self, p: &Program, of: u64, inside: bool) -> Vec<Row> {
        let mut out: Vec<Row> = Vec::new();
        let parts = if !inside {
            vec![(of, of.saturating_add(1))]
        } else if let Some(f) = self.a.functions.get(&of) {
            f.blocks.iter().map(|b| (b.start, b.end)).collect()
        } else {
            let u = self.unit(p, of);
            vec![(u.start, u.end)]
        };
        let found = self.found(p);
        for &(from, to) in &parts {
            let i = found.targets.partition_point(|t| t.0 < from);
            for t in found.targets[i..].iter().take_while(|t| t.0 < to) {
                let to = self.a.xrefs_to(t.0).iter();
                out.extend(to.map(|x| Row::new(x.from, x.to, x.kind.label())));
            }
        }
        if let Some(f) = self.owner(of) {
            for b in &f.blocks {
                let lands = b.succ.iter().filter(|(t, k)| {
                    parts.iter().any(|p| p.0 <= *t && *t < p.1)
                        && !matches!(k, EdgeKind::Fallthrough | EdgeKind::BranchNotTaken)
                });
                let lands: BTreeSet<u64> = lands.map(|(t, _)| *t).collect();
                if lands.is_empty() {
                    continue;
                }
                if let Some(i) = self.a.insns(b).last() {
                    out.extend(lands.iter().map(|t| Row::new(i.addr, *t, "jump")));
                }
            }
        }
        out.sort_by_key(|r| (r.at, r.to));
        out.dedup_by_key(|r| (r.at, r.to, r.kind));
        out
    }

    /// Constants in instructions that are not addresses of the program.
    fn scalars(&self, min: Option<u64>, max: Option<u64>) -> Vec<Row> {
        let (lo, hi) = (min.unwrap_or(0), max.unwrap_or(u64::MAX));
        let im = &self.a.image;
        let mut out = Vec::new();
        for f in self.a.functions.values() {
            for b in &f.blocks {
                for i in self.a.insns(b) {
                    for o in &i.ops {
                        let (v, kind) = match o {
                            Operand::Imm(v) | Operand::Dec(v) => (*v as u64, "immediate"),
                            Operand::Bits(v) => (*v, "immediate"),
                            Operand::Mem(m) if m.disp != 0 && m.addr.is_none() => {
                                (m.disp as u64, "offset")
                            }
                            _ => continue,
                        };
                        if v < lo || v > hi || (v > 0xffff && im.region(v).is_some()) {
                            continue;
                        }
                        out.push(Row::new(i.addr, v, kind));
                        if out.len() >= MAX_ROWS {
                            return out;
                        }
                    }
                }
            }
        }
        out
    }

    /// Source files of the debug information, with how much comes from each.
    fn source_files(&self) -> Vec<Row> {
        let Some(d) = &self.a.debug else {
            return Vec::new();
        };
        let mut lines = vec![0u64; d.files.len()];
        for l in &d.lines {
            if let Some(n) = lines.get_mut(l.file as usize) {
                *n += 1;
            }
        }
        let mut functions: HashMap<&str, usize> = HashMap::new();
        for f in &d.functions {
            *functions.entry(&f.file).or_default() += 1;
        }
        let used = |(k, f): (usize, &String)| {
            let n = functions.get(f.as_str()).copied().unwrap_or(0);
            (lines[k] > 0 || n > 0).then(|| Row::with(0, lines[k], "file", format!("{f}{PART}{n}")))
        };
        d.files.iter().enumerate().filter_map(used).collect()
    }

    /// The line of source an address comes from.
    fn source_at(&self, at: u64) -> Option<(&str, u32)> {
        let d = self.a.debug.as_ref()?;
        // Only code of a function the debug information knows: past its end
        // the last line says nothing.
        self.a.function_at(at)?;
        let i = d.lines.partition_point(|l| l.addr <= at);
        let l = d.lines.get(i.checked_sub(1)?)?;
        let file = d.files.get(l.file as usize)?;
        (l.line > 0).then_some((file.as_str(), l.line))
    }

    /// One cell of a row.
    pub(super) fn cell(&self, p: &Program, s: &Sheet, r: &Row, id: &str) -> Cell {
        match self.own_cell(p, s.id, r, id) {
            Some(c) => c,
            None if s.placed => self.place_cell(p, r.at, id),
            None => Cell::None,
        }
    }

    /// Cells that mean something else, or only something, in one table.
    fn own_cell(&self, p: &Program, sheet: &str, r: &Row, id: &str) -> Option<Cell> {
        let im = &self.a.image;
        let f = || self.a.functions.get(&r.at);
        let size = || Cell::Count(r.to.saturating_sub(r.at).min(i64::MAX as u64) as i64);
        let mangled = || {
            let all = [&im.mangled, &im.mangled_imports];
            Cell::some(all.iter().find_map(|m| m.get(&r.at)).cloned())
        };
        Some(match (sheet, id) {
            ("functions", "name") => Cell::some(f().map(|f| f.name.clone())),
            ("functions", "size") => Cell::Count(f()?.size() as i64),
            ("functions", "blocks") => Cell::count(f()?.blocks.len()),
            ("functions", "insns") => Cell::count(f()?.insn_count()),
            ("functions", "complexity") => Cell::Count(f()?.complexity()),
            ("functions", "callers") => {
                let to = self.a.xrefs_to(r.at).iter().filter(|x| calls(x.kind));
                Cell::count(to.map(|x| x.func).collect::<BTreeSet<_>>().len())
            }
            ("functions", "callees") => {
                let from = f()?.refs.iter().filter(|x| calls(x.kind));
                Cell::count(from.map(|x| x.to).collect::<BTreeSet<_>>().len())
            }
            ("functions", "indirect") => Cell::Count(i64::from(f()?.indirect_calls)),
            ("functions", "frame") => {
                let deepest = self.sp_map(f()?).values().copied().min().unwrap_or(0);
                Cell::Count(-deepest.min(0))
            }
            ("functions", "library") => Cell::some(
                self.sigs_applied
                    .iter()
                    .find(|l| l.1.iter().any(|x| x.0 == r.at))
                    .map(|l| l.0.clone()),
            ),
            ("functions" | "symbols" | "imports" | "exports", "mangled") => mangled(),
            ("symbols" | "exports" | "entries", "name") => Cell::text(self.label(r.at)),
            ("symbols" | "exports", "type") => Cell::text(match r.kind {
                "function" => "Function",
                "thunk" => "Thunk",
                "import" => "Import",
                "label" => "Code label",
                "string" => "String",
                "pointer" => "Pointer",
                _ => "Data",
            }),
            ("symbols", "datatype") => self.type_at(p, r.at),
            ("entries", "why") => Cell::text(r.text()),
            ("strings", "text") => Cell::text(r.text()),
            ("strings", "chars") => Cell::count(r.text().chars().count()),
            ("strings", "encoding") => Cell::text(match r.kind {
                "wide" => "UTF-16",
                _ if r.text().is_ascii() => "ASCII",
                _ => "UTF-8",
            }),
            ("strings", "words") => Cell::Flag(wordy(r.text())),
            ("strings" | "data" | "undefined" | "ranges", "length" | "size") => size(),
            ("undefined" | "ranges", "end") => Cell::Address(r.to),
            ("ranges", "same") => Cell::Count(r.text().parse().unwrap_or(0)),
            ("undefined", "entropy") => {
                let b = im.bytes(r.at);
                Cell::Real(entropy(&b[..b.len().min((r.to - r.at) as usize)]))
            }
            ("data", "type") => self.type_at(p, r.at),
            ("data", "value") => Cell::text(self.value_text(&self.unit(p, r.at))),
            ("refs" | "refs-from" | "calls" | "string-refs", "to") => Cell::Address(r.to),
            ("refs" | "refs-from", "toname") => Cell::text(self.pointed(r.to)),
            ("refs" | "refs-from" | "calls", "access") => Cell::text(r.kind),
            ("calls", "toname") => Cell::text(self.label(r.to)),
            ("calls", "library") => Cell::some(self.library_at(p, r.to)),
            ("string-refs", "text") => Cell::some(im.string(r.to)),
            ("string-refs", "access") => {
                let from = self.a.xrefs_to(r.to).iter().find(|x| x.from == r.at);
                Cell::some(from.map(|x| x.kind.label()))
            }
            ("imports", "name") => Cell::text(r.text()),
            ("imports", "library") => Cell::some(self.library_at(p, r.at)),
            ("imports", "refs") => Cell::Count(r.to as i64),
            ("imports", "signature") => {
                let lib = &self.a.types.lib;
                let n = r.text();
                let proto = lib.function(n).map(|p| Type::Func(Box::new(p.clone())));
                Cell::some(proto.map(|t| lib.declarator(&t, n)))
            }
            ("libraries" | "equates" | "tags" | "types" | "classes", "name") => {
                Cell::text(r.text())
            }
            ("libraries" | "tags", "count") => Cell::Count(r.to as i64),
            ("libraries", "refs" | "most") => {
                let from = im.imports.iter().filter(|(a, _)| {
                    self.library_at(p, **a)
                        .is_some_and(|l| l.as_str() == r.text())
                });
                let mut uses: BTreeMap<&str, usize> = BTreeMap::new();
                for (a, n) in from {
                    *uses.entry(n).or_default() += self.a.xrefs_to(*a).len();
                }
                if id == "refs" {
                    Cell::count(uses.values().sum())
                } else {
                    let mut most: Vec<_> = uses.into_iter().filter(|u| u.1 > 0).collect();
                    most.sort_by_key(|u| std::cmp::Reverse(u.1));
                    let names: Vec<&str> = most.iter().take(4).map(|u| u.0).collect();
                    Cell::some((!names.is_empty()).then(|| names.join(", ")))
                }
            }
            ("memory", _) => return self.region_cell(im.regions.get(r.to as usize)?, id),
            ("sections", _) => {
                let s = im.program.sections.get(r.to as usize)?;
                match id {
                    "at" if r.at == 0 => Cell::None,
                    "name" => Cell::text(s.name.clone()),
                    "size" => Cell::Count(s.size as i64),
                    "type" => Cell::text(s.kind.clone()),
                    "perms" => Cell::text(s.perms.to_string()),
                    "offset" => Cell::Address(s.offset),
                    _ => return None,
                }
            }
            ("segments", _) => {
                let s = im.program.segments.get(r.to as usize)?;
                match id {
                    "name" => Cell::text(s.name.clone()),
                    "end" => Cell::Address(s.vaddr.saturating_add(s.vsize)),
                    "size" => Cell::Count(s.vsize as i64),
                    "perms" => Cell::text(s.perms.to_string()),
                    "offset" => Cell::Address(s.file_off),
                    "stored" => Cell::Count(s.file_size as i64),
                    _ => return None,
                }
            }
            ("relocations", "what") => Cell::text(r.part(0)),
            ("relocations", "table") => Cell::text(r.part(1)),
            ("relocations", "stored") => {
                let n = im.ptr_size();
                let b = im.file_offset(r.at).and_then(|o| self.file.get(o..o + n));
                Cell::some(b.map(bytes_hex))
            }
            ("scalars" | "constants" | "equates" | "equate-uses", "hex") => {
                let table = r.kind == "table";
                Cell::some((!table).then(|| format!("0x{:x}", r.to)))
            }
            ("scalars" | "equates", "value") => Cell::Count(r.to as i64),
            ("scalars", "chars") => Cell::some(characters(r.to)),
            ("scalars", "kind") => Cell::text(r.kind),
            ("constants", "what") => Cell::text(r.text()),
            ("switches", "cases") => Cell::Count(r.to as i64),
            ("switches", "targets") => {
                let f = self.owner(r.at)?;
                let s = f.switches.iter().find(|s| s.0 == r.at)?;
                Cell::count(s.1.iter().collect::<BTreeSet<_>>().len())
            }
            ("types", _) => return Some(self.type_cell(r, id)),
            ("classes", _) => {
                let c = self.a.classes.get(r.to as usize)?;
                let main = c.vtables.iter().find(|v| v.offset == 0);
                match id {
                    "kind" => Cell::text(c.kind),
                    "bases" => {
                        let names: Vec<&str> = c.bases.iter().map(|b| b.name.as_str()).collect();
                        Cell::some((!names.is_empty()).then(|| names.join(", ")))
                    }
                    "methods" => Cell::count(main.map_or(0, |v| v.functions.len())),
                    "vtables" => Cell::count(c.vtables.len()),
                    "vtable" => main.map_or(Cell::None, |v| Cell::Address(v.addr)),
                    _ => return None,
                }
            }
            ("exceptions", _) => return self.try_cell(r, id),
            ("panics", _) => {
                let l = self.a.panics.get(r.to as usize)?;
                match id {
                    "file" => Cell::text(l.file.clone()),
                    "line" => Cell::Count(i64::from(l.line)),
                    "column" => Cell::Count(i64::from(l.col)),
                    _ => return None,
                }
            }
            ("files", "path") => Cell::text(r.part(0)),
            ("files", "name") => {
                let path = r.part(0);
                Cell::text(path.rsplit(['/', '\\']).next().unwrap_or(path))
            }
            ("files", "lines") => Cell::Count(r.to as i64),
            ("files", "functions") => Cell::Count(r.part(1).parse().unwrap_or(0)),
            ("lines", _) => {
                let d = self.a.debug.as_ref()?;
                let l = d.lines.get(r.to as usize)?;
                match id {
                    "file" => Cell::some(d.files.get(l.file as usize).cloned()),
                    "line" => Cell::Count(i64::from(l.line)),
                    "column" => Cell::Count(i64::from(l.column)),
                    "size" => {
                        let next = d.lines[r.to as usize..].iter().find(|n| n.addr > l.addr);
                        next.map_or(Cell::None, |n| Cell::Count((n.addr - l.addr) as i64))
                    }
                    _ => return None,
                }
            }
            ("bookmarks" | "comments" | "problems", "text") => Cell::text(r.text()),
            ("comments" | "problems", "kind") => Cell::text(r.kind),
            ("equates", "refs") => {
                let tag = format!("equ:{}", r.text());
                Cell::count(self.project.formats.values().filter(|f| **f == tag).count())
            }
            ("equate-uses", "name") => Cell::text(r.text()),
            ("tags", "size") => {
                let tagged = self.project.tags.iter().filter(|t| t.1.contains(r.text()));
                let of = tagged.filter_map(|(a, _)| self.a.functions.get(a));
                Cell::Count(of.map(|f| f.size() as i64).sum())
            }
            ("patches", _) => {
                let x = self.patches.get(r.to as usize)?;
                match id {
                    "old" => Cell::text(bytes_hex(&x.old)),
                    "new" => Cell::text(bytes_hex(&x.new)),
                    "size" => Cell::count(x.new.len()),
                    _ => return None,
                }
            }
            _ => return None,
        })
    }

    /// Type and value of what starts at an address.
    fn type_at(&self, p: &Program, at: u64) -> Cell {
        let u = self.unit(p, at);
        Cell::some(match u.kind {
            Some(Kind::Data) => {
                let ty = self.a.types.data.get(&at);
                ty.map(|t| self.a.types.lib.name(t))
            }
            Some(Kind::Text(false)) => Some(format!("char [{}]", u.end - u.start)),
            Some(Kind::Text(true)) => Some(format!("char16_t [{}]", (u.end - u.start) / 2)),
            Some(Kind::Pointer) => Some("pointer".into()),
            _ => None,
        })
    }

    fn region_cell(&self, g: &Region, id: &str) -> Option<Cell> {
        let end = g.va.saturating_add(g.size);
        Some(match id {
            "name" => Cell::text(g.name.clone()),
            "end" => Cell::Address(end),
            "size" | "length" => Cell::Count(g.size as i64),
            "perms" => Cell::text(g.perms.to_string()),
            "holds" => Cell::text(if g.code {
                "code"
            } else if g.len == 0 {
                "zeros"
            } else {
                "data"
            }),
            "read" => Cell::Flag(g.perms.r),
            "write" => Cell::Flag(g.perms.w),
            "run" => Cell::Flag(g.perms.x),
            "stored" => Cell::count(g.len),
            "entropy" if g.len == 0 => Cell::None,
            "entropy" => {
                let b = self.a.image.data.get(g.off..g.off + g.len);
                Cell::Real(entropy(b.unwrap_or(&[])))
            }
            "functions" => Cell::count(self.a.functions.range(g.va..end).count()),
            _ => return None,
        })
    }

    fn type_cell(&self, r: &Row, id: &str) -> Cell {
        let lib = &self.a.types.lib;
        let n = r.text();
        let ty = || match r.kind {
            "struct" | "union" | "enum" => lib.tag(n),
            "typedef" => Some(Type::Typedef(n.to_string())),
            "variable" => lib.variable(n).cloned(),
            _ => None,
        };
        match id {
            "kind" => Cell::text(r.kind),
            "size" => ty()
                .and_then(|t| lib.size_of(&t))
                .map_or(Cell::None, |s| Cell::Count(s as i64)),
            "align" => ty().map_or(Cell::None, |t| Cell::Count(lib.align_of(&t) as i64)),
            "members" => match ty().as_ref().map(|t| lib.resolve(t)) {
                Some(Type::Record(i)) => {
                    Cell::count(lib.records.get(*i).map_or(0, |r| r.fields.len()))
                }
                Some(Type::Enum(i)) => Cell::count(lib.enums.get(*i).map_or(0, |e| e.values.len())),
                _ => Cell::None,
            },
            "from" => Cell::text(if self.a.types.library.names.contains(n) {
                "a type library"
            } else {
                "declared here"
            }),
            "text" => Cell::some(lib.describe(n).map(|t| flat(&t))),
            _ => Cell::None,
        }
    }

    fn try_cell(&self, r: &Row, id: &str) -> Option<Cell> {
        use repx_core::eh::Seh;
        let t = self.a.tries.get(r.to as usize)?;
        Some(match id {
            "end" => Cell::Address(u64::from_str_radix(r.text(), 16).ok()?),
            "function" => Cell::text(self.name(t.function)),
            "kind" => Cell::text(match &t.seh {
                Some(Seh::Except { .. }) => "__except",
                Some(Seh::Finally { .. }) => "__finally",
                None if t.cleanup => "cleans up",
                None => "catches",
            }),
            "catches" => {
                let all = t.catches.iter();
                let names: Vec<&str> = all.map(|c| c.ty.as_deref().unwrap_or("...")).collect();
                Cell::some((!names.is_empty()).then(|| names.join(", ")))
            }
            "handler" => {
                let funclet = t.catches.iter().map(|c| c.handler).find(|h| *h != 0);
                let at = match &t.seh {
                    Some(Seh::Except { block, .. }) => *block,
                    Some(Seh::Finally { handler }) => *handler,
                    None if t.landing != 0 => t.landing,
                    None => funclet.unwrap_or(0),
                };
                if at == 0 {
                    Cell::None
                } else {
                    Cell::Address(at)
                }
            }
            _ => return None,
        })
    }

    /// What is known about an address, whatever table asks.
    fn place_cell(&self, p: &Program, at: u64, id: &str) -> Cell {
        let im = &self.a.image;
        let f = || self.owner(at);
        let flag = |yes: &dyn Fn(&Function) -> bool| f().map_or(Cell::None, |f| Cell::Flag(yes(f)));
        let name = || self.a.name_of(at);
        match id {
            "at" => Cell::Address(at),
            "label" => Cell::some(name()),
            "where" => Cell::text(self.place(at)),
            "unit" => Cell::text(self.unit_text(p, at)),
            "bytes" => {
                let u = self.unit(p, at);
                let b = im.bytes(at);
                let n = (u.end - u.start).min(b.len() as u64) as usize;
                let shown = bytes_hex(&b[..n.min(16)]);
                Cell::text(if n > 16 { shown + "…" } else { shown })
            }
            "length" => {
                let u = self.unit(p, at);
                Cell::Count((u.end - u.start) as i64)
            }
            "comment" => {
                let mine = self.project.comments.get(&at);
                let more = self.project.notes.values().filter_map(|m| m.get(&at));
                let all: Vec<String> = mine.into_iter().chain(more).map(|t| flat(t)).collect();
                Cell::some((!all.is_empty()).then(|| all.join(" · ")))
            }
            "function" => Cell::some(f().map(|f| f.name.clone())),
            "signature" => Cell::some(f().and_then(|f| p.known_proto(f.addr))),
            "convention" => Cell::some(f().filter(|f| f.thunk.is_none()).and_then(|f| {
                let own = repx_core::conv::detect(&self.a, f).map(|c| c.name.to_string());
                let usual = || {
                    let abi = repx_core::spec::abi::of(im.arch(), im.program.format);
                    abi.map(|a| a.model.clone())
                };
                own.or_else(usual)
            })),
            "params" | "varargs" => {
                let of = f().and_then(|f| parameters(&p.known_proto(f.addr)?, &f.name));
                match (of, id) {
                    (Some((n, _)), "params") => Cell::count(n),
                    (Some((_, more)), _) => Cell::Flag(more),
                    _ => Cell::None,
                }
            }
            "fsize" => f().map_or(Cell::None, |f| Cell::Count(f.size() as i64)),
            "block" => Cell::some(im.region(at).map(|g| g.name.clone())),
            "perms" => Cell::some(im.region(at).map(|g| g.perms.to_string())),
            "offset" => im
                .file_offset(at)
                .map_or(Cell::None, |o| Cell::Address(o as u64)),
            "namespace" => Cell::some(name().and_then(namespace)),
            "refs" => Cell::count(self.a.xrefs_to(at).len()),
            "inside" => {
                let u = self.unit(p, at);
                Cell::count(self.found(p).within(at.saturating_add(1), u.end))
            }
            "users" => {
                // Functions first, then pointers in data by where they are.
                let from = self.a.xrefs_to(at).iter();
                let all: BTreeSet<(bool, u64)> =
                    from.map(|x| (x.kind == RefKind::Pointer, x.func)).collect();
                let name =
                    |&(data, a): &(bool, u64)| if data { self.place(a) } else { self.name(a) };
                let names: Vec<String> = all.iter().take(3).map(name).collect();
                let more = all.len() - names.len();
                Cell::some((!names.is_empty()).then(|| {
                    let more = if more > 0 {
                        format!(" and {more} more")
                    } else {
                        String::new()
                    };
                    names.join(", ") + &more
                }))
            }
            "src" => Cell::some(self.source_at(at).map(|(file, line)| {
                let short = file.rsplit(['/', '\\']).next().unwrap_or(file);
                format!("{short}:{line}")
            })),
            "source" => Cell::some(self.named_by(at)),
            "tags" => Cell::some(f().and_then(|f| self.project.tags.get(&f.addr)).map(|t| {
                let all: Vec<&str> = t.iter().map(String::as_str).collect();
                all.join(", ")
            })),
            "noreturn" => flag(&|f| f.noreturn),
            "thunk" => flag(&|f| f.thunk.is_some()),
            "bookmark" => Cell::some(self.project.bookmarks.get(&at).cloned()),
            "colour" => {
                let own = self.project.colors.get(&at);
                Cell::some(own.or_else(|| self.project.fcolors.get(&at)).cloned())
            }
            _ => Cell::None,
        }
    }

    /// Who gave the name at an address.
    fn named_by(&self, at: u64) -> Option<&'static str> {
        if self.project.names.contains_key(&at) {
            return Some("you");
        }
        if self
            .sigs_applied
            .iter()
            .any(|l| l.1.iter().any(|x| x.0 == at))
        {
            return Some("a signature");
        }
        let im = &self.a.image;
        if im.imports.contains_key(&at) || im.names.contains_key(&at) {
            return Some("the file");
        }
        match self.a.functions.get(&at) {
            Some(f) if f.thunk.is_some() => Some("the file"),
            Some(f) if f.named => Some("the analysis"),
            Some(_) => Some("made up"),
            None => None,
        }
    }

    /// The memory a row is about, to select it: a whole function, the whole of
    /// a string or a block, or the instruction or data at its address.
    pub(super) fn row_ranges(&self, p: &Program, s: &Sheet, r: &Row) -> Vec<(u64, u64)> {
        let to = |end: u64| vec![(r.at, end)];
        match s.id {
            _ if !s.placed => Vec::new(),
            "functions" | "symbols" | "exports" | "entries" => match self.a.functions.get(&r.at) {
                Some(f) => f.blocks.iter().map(|b| (b.start, b.end)).collect(),
                None => {
                    let u = self.unit(p, r.at);
                    to(u.end)
                }
            },
            "strings" | "data" | "undefined" | "ranges" => to(r.to),
            "memory" | "segments" | "sections" | "exceptions" => {
                let end = match self.cell(p, s, r, "end") {
                    Cell::Address(e) => e,
                    _ => match self.cell(p, s, r, "size") {
                        Cell::Count(n) if r.at != 0 => r.at.saturating_add(n as u64),
                        _ => r.at,
                    },
                };
                to(end)
            }
            "patches" => {
                let x = self.patches.get(r.to as usize);
                to(r.at + x.map_or(0, |x| x.new.len() as u64))
            }
            "lines" => match self.cell(p, s, r, "size") {
                Cell::Count(n) => to(r.at.saturating_add(n as u64)),
                _ => to(self.unit(p, r.at).end),
            },
            _ => to(self.unit(p, r.at).end),
        }
    }
}

impl Workbench {
    /// Take away what rows are, where the analyst made it.
    pub(super) fn remove_rows(&mut self, s: &Sheet, rows: &[Row]) -> Result<(), String> {
        let p = &mut self.project;
        match s.id {
            "bookmarks" => rows.iter().for_each(|r| p.bookmark(r.at, "")),
            "comments" => {
                for r in rows {
                    let Some(k) = NOTE_NAMES.iter().find(|k| k.1 == r.kind) else {
                        p.comment(r.at, "");
                        continue;
                    };
                    if let Some(m) = p.notes.get_mut(k.0) {
                        m.remove(&r.at);
                        if m.is_empty() {
                            p.notes.remove(k.0);
                        }
                    }
                }
            }
            "equates" => {
                for r in rows {
                    let tag = format!("equ:{}", r.text());
                    p.equates.remove(r.text());
                    p.formats.retain(|_, f| *f != tag);
                }
            }
            "equate-uses" => rows.iter().for_each(|r| {
                p.formats.remove(&r.at);
            }),
            "tags" => {
                p.tags.values_mut().for_each(|t| {
                    t.retain(|t| !rows.iter().any(|r| r.text() == t));
                });
                p.tags.retain(|_, t| !t.is_empty());
            }
            "functions" | "symbols" | "exports" | "entries" => {
                for r in rows {
                    if self.project.names.contains_key(&r.at) {
                        self.project.rename(&mut self.a, r.at, "")?;
                    }
                }
            }
            "data" => {
                let own = rows.iter().map(|r| r.at);
                let own: Vec<u64> = own.filter(|a| p.data.contains_key(a)).collect();
                p.data_at(&mut self.a, &own, "")?;
            }
            _ => return Err(format!("{} can't be taken away", s.name)),
        }
        Ok(())
    }
}

/// The comments a project keeps apart from those at a line's end, as the
/// table calls them.
const NOTE_NAMES: [(&str, &str); 6] = [
    ("repeatable", "repeated where it is used"),
    ("pre", "above the line"),
    ("post", "below the line"),
    ("plate", "in a box above"),
    ("function", "on the function"),
    ("pseudo", "in the pseudo-C"),
];

/// A number's bytes as text, where every one of them is a character: the
/// order they lie in memory on most machines.
fn characters(v: u64) -> Option<String> {
    let b = v.to_le_bytes();
    let n = 8 - b.iter().rev().take_while(|c| **c == 0).count();
    let fine = n > 0 && b[..n].iter().all(|c| (0x20..0x7f).contains(c));
    // One or two such bytes are more often a number.
    (fine && n > 2).then(|| b[..n].iter().map(|c| *c as char).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_knows_its_namespace() {
        assert_eq!(namespace("std::string::append"), Some("std::string"));
        assert_eq!(namespace("a::f<b::c>"), Some("a"));
        assert_eq!(namespace("f<b::c>"), None);
        assert_eq!(namespace("a::operator()(b::c)"), Some("a"));
        assert_eq!(namespace("main"), None);
        assert_eq!(namespace("::f"), None);
    }

    #[test]
    fn a_prototype_counts_its_parameters() {
        let n = |p: &str| parameters(p, "f");
        assert_eq!(n("int f(void)"), Some((0, false)));
        assert_eq!(n("int f()"), Some((0, false)));
        assert_eq!(n("int f(int a, char *b)"), Some((2, false)));
        assert_eq!(n("int f(char *fmt, ...)"), Some((1, true)));
        assert_eq!(n("void f(void (*done)(int, int), int n)"), Some((2, false)));
        assert_eq!(n("int f"), None);
        assert_eq!(n("int f(int a"), None);
    }

    #[test]
    fn words_are_told_from_noise() {
        for yes in ["usage: file name", "Connection refused", "hello"] {
            assert!(wordy(yes), "{yes}");
        }
        for no in ["%s:%d", "xqzkw", "AWAVAUATUSH", "a1b2c3d4", "", "ok"] {
            assert!(!wordy(no), "{no}");
        }
    }

    #[test]
    fn entropy_tells_packed_bytes_from_plain_ones() {
        assert_eq!(entropy(&[]), 0.0);
        assert_eq!(entropy(&[7; 100]), 0.0);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn numbers_that_spell_something_show_it() {
        assert_eq!(characters(0x6c6c_6568).as_deref(), Some("hell"));
        assert_eq!(characters(0x41), None);
        assert_eq!(characters(0), None);
        assert_eq!(characters(0x1234_5678), None);
    }

    // ---- what the tables say ----

    use super::super::table::tests::{ask, cells, total};

    const HELLO: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/hello_x64.o");
    const ZOO: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/libzoo_x86_64.so");
    const DEBUG: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/libdebug_x64.so");
    const PE: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/formats/pe_full_x64.dll");
    const OBJC: &[u8] =
        include_bytes!("../../../repx-core/tests/fixtures/formats/macho_objc_arm64");
    const OBJC_FIXUPS: &str =
        include_str!("../../../repx-core/tests/fixtures/formats/macho_objc_arm64.fixups.txt");

    fn open(name: &str, b: &[u8]) -> Workbench {
        Workbench::open(name, b, None).unwrap()
    }

    /// A table with the columns asked for, one string a row.
    fn say(w: &mut Workbench, what: &str, more: &str, columns: &str) -> Vec<String> {
        let ids: Vec<&str> = columns.split(' ').collect();
        let r = format!(
            r#"{{"do":"table","what":"{what}"{more},"count":1000,"columns":["{}"]}}"#,
            ids.join("\",\"")
        );
        let t = ask(w, &r);
        let all: Vec<Vec<String>> = ids.iter().map(|c| cells(&t, c)).collect();
        (0..all[0].len())
            .map(|k| {
                let row: Vec<&str> = all.iter().map(|c| c[k].as_str()).collect();
                row.join(" | ")
            })
            .collect()
    }

    #[test]
    fn functions_and_their_callers() {
        let mut w = open("hello_x64.o", HELLO);
        // Sizes as the symbol table has them: 0x32 and 0xd.
        assert_eq!(
            say(&mut w, "functions", "", "name size callers callees refs"),
            ["main | 50 | 0 | 2 | 0", "helper | 13 | 1 | 0 | 1"]
        );
        assert_eq!(
            say(
                &mut w,
                "refs",
                r#","of":"0x400040""#,
                "function access unit toname"
            ),
            ["main | call | call helper | helper"]
        );
        let calls = say(&mut w, "calls", "", "function toname");
        assert_eq!(calls, ["main | helper", "main | printf"]);
    }

    #[test]
    fn strings_and_the_code_that_uses_them() {
        let mut w = open("hello_x64.o", HELLO);
        assert_eq!(
            say(&mut w, "string-refs", "", "function text unit"),
            ["main | repX elf probe %d\n | lea rdi, [.L.str]"]
        );
        assert_eq!(
            say(&mut w, "strings", "", "text chars encoding refs users"),
            ["repX elf probe %d\n | 18 | ASCII | 1 | main"]
        );
    }

    #[test]
    fn exports_count_by_the_name_in_the_file() {
        // Shown demangled, or by a name of one's own, it is still exported.
        let mut w = open("libzoo_x86_64.so", ZOO);
        let names = ["zoo::safe_find", "entry", "lichen", "leaves"];
        assert_eq!(say(&mut w, "exports", "", "name"), names);
        ask(&mut w, r#"{"do":"rename","addr":"0x25b0","name":"moss"}"#);
        assert_eq!(
            say(&mut w, "exports", "", "name source"),
            [
                "zoo::safe_find | the file",
                "entry | the file",
                "moss | you",
                "leaves | the file"
            ]
        );
        // The list the older panel asks for agrees.
        let l = ask(&mut w, r#"{"do":"list","what":"exports"}"#).to_string();
        assert!(l.contains("moss") && l.contains("zoo::safe_find"), "{l}");
    }

    #[test]
    fn entry_points_say_what_starts_them() {
        let mut w = open("pe_full_x64.dll", PE);
        let all = say(&mut w, "entries", "", "at why");
        assert!(all[0].starts_with("0x180001020 | TLS callback"), "{all:?}");
        assert_eq!(
            all[1..],
            ["0x180001030 | exported", "0x180001040 | exported"]
        );
        let mut w = open("macho_objc_arm64", OBJC);
        let all = say(&mut w, "entries", "", "name why");
        assert!(all.contains(&"main | the program starts here".to_string()));
    }

    #[test]
    fn the_loader_s_pointers_are_listed_and_read() {
        let mut w = open("macho_objc_arm64", OBJC);
        // As many as dyld_info lists, each at its address.
        let said: Vec<&str> = OBJC_FIXUPS.lines().filter(|l| l.contains(" 0x")).collect();
        let r = say(&mut w, "relocations", "", "at what");
        assert_eq!((r.len(), said.len()), (147, 147));
        for l in &r {
            let at = l
                .split(" | ")
                .next()
                .unwrap()
                .to_uppercase()
                .replace("0X", "0x");
            assert!(said.iter().any(|s| s.contains(&at)), "{at}");
        }
        // So data that points somewhere says where.
        let d = say(
            &mut w,
            "data",
            r#","filter":"at=0x100004010""#,
            "type value",
        );
        assert_eq!(d, [r#"pointer | "%@ greets %@""#]);
    }

    #[test]
    fn debug_information_fills_the_source_tables() {
        let mut w = open("libdebug_x64.so", DEBUG);
        assert_eq!(
            say(&mut w, "files", "", "name functions"),
            ["debug.c | 4", "debug_util.h | 0"]
        );
        let f = say(&mut w, "functions", "", "name src params signature");
        assert_eq!(
            f[0],
            "packet_ok | debug.c:39 | 2 | int packet_ok(struct packet *p, int limit)"
        );
        let l = say(
            &mut w,
            "lines",
            r#","filter":"file:util line=9""#,
            "at function",
        );
        assert_eq!(l[0], "0x1390 | packet_ok");
    }

    #[test]
    fn memory_tells_code_from_data() {
        let mut w = open("pe_full_x64.dll", PE);
        let m = say(&mut w, "memory", "", "name size perms holds functions");
        assert_eq!(m[0], ".text | 1024 | r-x | code | 9");
        assert_eq!(m[2], ".data | 512 | rw- | data | 0");
        let r = ask(
            &mut w,
            r#"{"do":"table-ranges","what":"memory","rows":[0]}"#,
        );
        assert!(r.to_string().contains("0x180001400"), "{r}");
    }

    #[test]
    fn what_a_person_writes_fills_the_rest() {
        let mut w = open("hello_x64.o", HELLO);
        for r in [
            r#"{"do":"bookmark","addr":"0x400015","text":"the call"}"#,
            r#"{"do":"comment","addr":"0x400015","text":"twice"}"#,
            r#"{"do":"tag","addr":"0x400040","tag":"math"}"#,
            r#"{"do":"tag","addr":"0x400040","tag":"tiny"}"#,
            r#"{"do":"patch","addr":"0x400049","bytes":"90"}"#,
        ] {
            ask(&mut w, r);
        }
        assert_eq!(
            say(&mut w, "bookmarks", "", "at text unit comment"),
            ["0x400015 | the call | call helper | twice"]
        );
        assert_eq!(
            say(&mut w, "comments", "", "at kind text"),
            ["0x400015 | line's end | twice"]
        );
        assert_eq!(
            say(&mut w, "tags", "", "name count size"),
            ["math | 1 | 13", "tiny | 1 | 13"]
        );
        let tagged = say(&mut w, "functions", r#","tag":"tiny""#, "name tags");
        assert_eq!(tagged, ["helper | math, tiny"]);
        assert_eq!(
            say(&mut w, "patches", "", "at new size"),
            ["0x400049 | 90 | 1"]
        );
        // The same two ranges hold different bytes; one listed twice, the same.
        let r = r#","ranges":[["0x400000","0x400004"],["0x400040","0x400044"]]"#;
        assert_eq!(
            say(&mut w, "ranges", r, "at size where"),
            ["0x400000 | 4 | main", "0x400040 | 4 | helper"]
        );
        assert_eq!(total(&ask(&mut w, r#"{"do":"table","what":"equates"}"#)), 0);
    }
}
