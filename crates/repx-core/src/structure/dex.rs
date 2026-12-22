//! Android DEX: the header with its checksum and signature checked, the
//! string, type, prototype, field and method tables, the classes with their
//! members, and every method's Dalvik bytecode disassembled.

use super::{bytes, hexdump, le16, le32, printable, uleb, Node, MAX_ITEMS};

struct Dex<'a> {
    b: &'a [u8],
    strings: Vec<u32>,
    types: Vec<u32>,
    protos: Vec<(u32, u32, u32)>,
    fields: Vec<(u16, u16, u32)>,
    methods: Vec<(u16, u16, u32)>,
}

/// DEX's string encoding: modified UTF-8, after a ULEB128 length.
fn mutf8_at(b: &[u8], at: usize) -> Option<String> {
    let mut p = at;
    let _units = uleb(b, &mut p)?;
    let rest = b.get(p..)?;
    let end = rest
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(rest.len())
        .min(4096);
    let s = &rest[..end];
    // Close enough for display: decode as UTF-8, replacing what isn't.
    Some(printable(&String::from_utf8_lossy(s)))
}

impl Dex<'_> {
    fn string(&self, i: u32) -> String {
        self.strings
            .get(i as usize)
            .and_then(|&o| mutf8_at(self.b, o as usize))
            .unwrap_or_else(|| format!("string@{i}"))
    }

    fn ty(&self, i: u32) -> String {
        self.types
            .get(i as usize)
            .map(|&s| self.string(s))
            .unwrap_or_else(|| format!("type@{i}"))
    }

    fn type_list(&self, off: u32) -> Vec<String> {
        if off == 0 {
            return Vec::new();
        }
        let n = le32(self.b, off as usize).unwrap_or(0).min(256) as usize;
        (0..n)
            .map(|k| self.ty(le16(self.b, off as usize + 4 + 2 * k).unwrap_or(0) as u32))
            .collect()
    }

    fn proto(&self, i: u32) -> String {
        match self.protos.get(i as usize) {
            Some(&(_, ret, params)) => {
                format!("({}){}", self.type_list(params).join(""), self.ty(ret))
            }
            None => format!("proto@{i}"),
        }
    }

    fn field(&self, i: u32) -> String {
        match self.fields.get(i as usize) {
            Some(&(c, t, n)) => format!(
                "{}->{}:{}",
                self.ty(c as u32),
                self.string(n),
                self.ty(t as u32)
            ),
            None => format!("field@{i}"),
        }
    }

    fn method(&self, i: u32) -> String {
        match self.methods.get(i as usize) {
            Some(&(c, p, n)) => format!(
                "{}->{}{}",
                self.ty(c as u32),
                self.string(n),
                self.proto(p as u32)
            ),
            None => format!("method@{i}"),
        }
    }
}

const ACCESS: &[(u64, &str)] = &[
    (0x1, "public"),
    (0x2, "private"),
    (0x4, "protected"),
    (0x8, "static"),
    (0x10, "final"),
    (0x20, "synchronized"),
    (0x40, "volatile/bridge"),
    (0x80, "transient/varargs"),
    (0x100, "native"),
    (0x200, "interface"),
    (0x400, "abstract"),
    (0x800, "strict"),
    (0x1000, "synthetic"),
    (0x2000, "annotation"),
    (0x4000, "enum"),
    (0x10000, "constructor"),
    (0x20000, "declared-synchronized"),
];

/// The structure of a DEX file.
pub fn structure(b: &[u8]) -> Node {
    let mut root = Node::field("Android DEX", "").at(0, b.len());
    let version = bytes(b, 4, 3)
        .map(|v| String::from_utf8_lossy(v).into_owned())
        .unwrap_or_default();
    root.value = format!("version {version}");
    let g = |o: usize| le32(b, o).unwrap_or(0);
    let mut h = Node::field("Header", "").at(0, 0x70);
    h.add_at("Magic", format!("dex {version}"), 0, 8);
    // The checksum covers everything after itself; the signature everything
    // after it.
    let sum = g(8);
    let mine = b.get(12..).map(super::png::adler32).unwrap_or(0);
    if sum == mine {
        h.add_at("Checksum", format!("0x{sum:08x} (matches the file)"), 8, 4);
    } else {
        h.push(
            Node::problem(
                "Checksum",
                format!("0x{sum:08x}, but the file's is 0x{mine:08x}"),
            )
            .at(8, 4),
        );
    }
    let sig: String = bytes(b, 12, 20)
        .map(|s| s.iter().map(|x| format!("{x:02x}")).collect())
        .unwrap_or_default();
    let my_sig = b.get(32..).map(crate::hash::sha1).unwrap_or_default();
    if sig == my_sig {
        h.add_at("Signature", format!("{sig} (matches the file)"), 12, 20);
    } else {
        h.push(
            Node::problem(
                "Signature",
                format!("{sig}, but the file's SHA-1 is {my_sig}"),
            )
            .at(12, 20),
        );
    }
    h.add_at("File size", g(32).to_string(), 32, 4);
    h.add_at("Header size", format!("0x{:x}", g(36)), 36, 4);
    h.add_at(
        "Endian tag",
        match g(40) {
            0x1234_5678 => "0x12345678 (little-endian)".into(),
            0x7856_3412 => "0x78563412 (byte-swapped)".into(),
            v => format!("0x{v:08x}"),
        },
        40,
        4,
    );
    let names = [
        "strings",
        "types",
        "prototypes",
        "fields",
        "methods",
        "classes",
    ];
    for (k, name) in names.iter().enumerate() {
        h.add_at(
            name,
            format!("{} at 0x{:x}", g(56 + 8 * k), g(60 + 8 * k)),
            56 + 8 * k,
            8,
        );
    }
    h.add_at(
        "Data",
        format!("{} bytes at 0x{:x}", g(104), g(108)),
        104,
        8,
    );
    root.push(h);
    let table = |k: usize, each: usize| -> (usize, usize) {
        let n = (g(56 + 8 * k) as usize).min(1_000_000);
        let at = g(60 + 8 * k) as usize;
        let fit = b.len().saturating_sub(at) / each;
        (n.min(fit), at)
    };
    let (ns, sa) = table(0, 4);
    let (nt, ta) = table(1, 4);
    let (np, pa) = table(2, 12);
    let (nf, fa) = table(3, 8);
    let (nm, ma) = table(4, 8);
    let d = Dex {
        b,
        strings: (0..ns).map(|i| g(sa + 4 * i)).collect(),
        types: (0..nt).map(|i| g(ta + 4 * i)).collect(),
        protos: (0..np)
            .map(|i| (g(pa + 12 * i), g(pa + 12 * i + 4), g(pa + 12 * i + 8)))
            .collect(),
        fields: (0..nf)
            .map(|i| {
                (
                    le16(b, fa + 8 * i).unwrap_or(0),
                    le16(b, fa + 8 * i + 2).unwrap_or(0),
                    g(fa + 8 * i + 4),
                )
            })
            .collect(),
        methods: (0..nm)
            .map(|i| {
                (
                    le16(b, ma + 8 * i).unwrap_or(0),
                    le16(b, ma + 8 * i + 2).unwrap_or(0),
                    g(ma + 8 * i + 4),
                )
            })
            .collect(),
    };
    let mut s = Node::field("Strings", ns.to_string()).at(sa, 4 * ns);
    for i in 0..ns.min(MAX_ITEMS) {
        s.add(format!("[{i}]"), d.string(i as u32));
    }
    s.capped(ns);
    root.push(s);
    let mut t = Node::field("Types", nt.to_string()).at(ta, 4 * nt);
    for i in 0..nt.min(MAX_ITEMS) {
        t.add(format!("[{i}]"), d.ty(i as u32));
    }
    root.push(t);
    let mut p = Node::field("Prototypes", np.to_string()).at(pa, 12 * np);
    for i in 0..np.min(MAX_ITEMS) {
        p.add(
            format!("[{i}]"),
            format!("{} (shorty {})", d.proto(i as u32), d.string(d.protos[i].0)),
        );
    }
    root.push(p);
    let mut f = Node::field("Fields", nf.to_string()).at(fa, 8 * nf);
    for i in 0..nf.min(MAX_ITEMS) {
        f.add(format!("[{i}]"), d.field(i as u32));
    }
    root.push(f);
    let mut m = Node::field("Methods", nm.to_string()).at(ma, 8 * nm);
    for i in 0..nm.min(MAX_ITEMS) {
        m.add(format!("[{i}]"), d.method(i as u32));
    }
    root.push(m);
    let (nc, ca) = table(5, 32);
    let mut classes = Node::field("Classes", nc.to_string()).at(ca, 32 * nc);
    for i in 0..nc.min(MAX_ITEMS) {
        classes.push(class(&d, ca + 32 * i));
    }
    root.push(classes);
    root.push(map(b, g(52) as usize));
    root
}

fn class(d: &Dex, at: usize) -> Node {
    let g = |o: usize| le32(d.b, at + o).unwrap_or(0);
    let name = d.ty(g(0));
    let sup = if g(8) == u32::MAX {
        "none".into()
    } else {
        d.ty(g(8))
    };
    let mut n = Node::field(name, format!("extends {sup}")).at(at, 32);
    n.add("Access", super::flags(g(4) as u64, ACCESS));
    let ifs = d.type_list(g(12));
    if !ifs.is_empty() {
        n.add("Interfaces", ifs.join(", "));
    }
    if g(16) != u32::MAX {
        n.add("Source file", d.string(g(16)));
    }
    let cd = g(24) as usize;
    if cd == 0 {
        return n;
    }
    let mut p = cd;
    let mut u = || uleb(d.b, &mut p).unwrap_or(0) as usize;
    let counts = [u(), u(), u(), u()];
    let mut p2 = p;
    for (k, title) in [
        "Static fields",
        "Instance fields",
        "Direct methods",
        "Virtual methods",
    ]
    .iter()
    .enumerate()
    {
        let mut list = Node::field(*title, counts[k].to_string());
        let mut idx = 0u64;
        for _ in 0..counts[k].min(MAX_ITEMS) {
            let (Some(diff), Some(acc)) = (uleb(d.b, &mut p2), uleb(d.b, &mut p2)) else {
                list.warn("Entry", "cut short");
                break;
            };
            idx = idx.wrapping_add(diff);
            if k < 2 {
                list.add(d.field(idx as u32), super::flags(acc, ACCESS));
            } else {
                let code = uleb(d.b, &mut p2).unwrap_or(0) as usize;
                let mut mnode = Node::field(d.method(idx as u32), super::flags(acc, ACCESS));
                if code != 0 {
                    mnode.push(code_item(d, code));
                }
                list.push(mnode);
            }
        }
        n.push(list);
    }
    n
}

fn code_item(d: &Dex, at: usize) -> Node {
    let b = d.b;
    let (Some(regs), Some(ins), Some(outs), Some(tries), Some(len)) = (
        le16(b, at),
        le16(b, at + 2),
        le16(b, at + 4),
        le16(b, at + 6),
        le32(b, at + 12),
    ) else {
        return Node::problem("Code", "cut short");
    };
    let units = (len as usize).min(1 << 20);
    let mut n = Node::field(
        "Code",
        format!("{regs} registers ({ins} in, {outs} out), {units} code units"),
    )
    .at(at, 16 + 2 * units);
    if tries > 0 {
        n.add("Try blocks", tries.to_string());
    }
    match bytes(b, at + 16, 2 * units) {
        Some(code) => {
            let lines = disassemble(d, code);
            n.push(
                Node::field("Bytecode", format!("{} instructions", lines.len()))
                    .text(lines.join("\n")),
            );
        }
        None => n.warn("Bytecode", "runs past the end of the file"),
    }
    n
}

fn map(b: &[u8], at: usize) -> Node {
    let n = le32(b, at).unwrap_or(0) as usize;
    let mut m = Node::field("Map", format!("{n} items")).at(at, 4 + 12 * n);
    for k in 0..n.min(64) {
        let o = at + 4 + 12 * k;
        let (Some(ty), Some(size), Some(off)) = (le16(b, o), le32(b, o + 4), le32(b, o + 8)) else {
            m.warn("Item", "cut short");
            break;
        };
        let name = match ty {
            0x0000 => "header",
            0x0001 => "string ids",
            0x0002 => "type ids",
            0x0003 => "proto ids",
            0x0004 => "field ids",
            0x0005 => "method ids",
            0x0006 => "class defs",
            0x0007 => "call site ids",
            0x0008 => "method handles",
            0x1000 => "map list",
            0x1001 => "type lists",
            0x1002 => "annotation set refs",
            0x1003 => "annotation sets",
            0x2000 => "class data",
            0x2001 => "code",
            0x2002 => "string data",
            0x2003 => "debug info",
            0x2004 => "annotations",
            0x2005 => "encoded arrays",
            0x2006 => "annotations directories",
            0xf000 => "hiddenapi class data",
            _ => "unknown",
        };
        m.add(name, format!("{size} at 0x{off:x}"));
    }
    m
}

/// An instruction format: (size in code units, how its operands read).
fn format(op: u8) -> (&'static str, u8) {
    match op {
        0x00 | 0x0e | 0x73 | 0x79 | 0x7a | 0x3e..=0x43 | 0xe3..=0xf9 => ("10x", 1),
        0x01 | 0x04 | 0x07 | 0x21 | 0x7b..=0x8f | 0xb0..=0xcf => ("12x", 1),
        0x02 | 0x05 | 0x08 => ("22x", 2),
        0x03 | 0x06 | 0x09 => ("32x", 3),
        0x0a..=0x0d | 0x0f..=0x11 | 0x1d | 0x1e | 0x27 => ("11x", 1),
        0x12 => ("11n", 1),
        0x13 | 0x16 => ("21s", 2),
        0x14 | 0x17 => ("31i", 3),
        0x15 | 0x19 => ("21h", 2),
        0x18 => ("51l", 5),
        0x1a | 0x1c | 0x1f | 0x22 | 0x60..=0x6d | 0xfe | 0xff => ("21c", 2),
        0x1b => ("31c", 3),
        0x20 | 0x23 | 0x52..=0x5f => ("22c", 2),
        0x24 | 0x6e..=0x72 | 0xfc => ("35c", 3),
        0x25 | 0x74..=0x78 | 0xfd => ("3rc", 3),
        0x26 | 0x2b | 0x2c => ("31t", 3),
        0x28 => ("10t", 1),
        0x29 => ("20t", 2),
        0x2a => ("30t", 3),
        0x2d..=0x31 | 0x44..=0x51 | 0x90..=0xaf => ("23x", 2),
        0x32..=0x37 => ("22t", 2),
        0x38..=0x3d => ("21t", 2),
        0xd0..=0xd7 => ("22s", 2),
        0xd8..=0xe2 => ("22b", 2),
        0xfa => ("45cc", 4),
        0xfb => ("4rcc", 4),
    }
}

fn mnemonic(op: u8) -> &'static str {
    const N: [&str; 256] = [
        "nop",
        "move",
        "move/from16",
        "move/16",
        "move-wide",
        "move-wide/from16",
        "move-wide/16",
        "move-object",
        "move-object/from16",
        "move-object/16",
        "move-result",
        "move-result-wide",
        "move-result-object",
        "move-exception",
        "return-void",
        "return",
        "return-wide",
        "return-object",
        "const/4",
        "const/16",
        "const",
        "const/high16",
        "const-wide/16",
        "const-wide/32",
        "const-wide",
        "const-wide/high16",
        "const-string",
        "const-string/jumbo",
        "const-class",
        "monitor-enter",
        "monitor-exit",
        "check-cast",
        "instance-of",
        "array-length",
        "new-instance",
        "new-array",
        "filled-new-array",
        "filled-new-array/range",
        "fill-array-data",
        "throw",
        "goto",
        "goto/16",
        "goto/32",
        "packed-switch",
        "sparse-switch",
        "cmpl-float",
        "cmpg-float",
        "cmpl-double",
        "cmpg-double",
        "cmp-long",
        "if-eq",
        "if-ne",
        "if-lt",
        "if-ge",
        "if-gt",
        "if-le",
        "if-eqz",
        "if-nez",
        "if-ltz",
        "if-gez",
        "if-gtz",
        "if-lez",
        "unused-3e",
        "unused-3f",
        "unused-40",
        "unused-41",
        "unused-42",
        "unused-43",
        "aget",
        "aget-wide",
        "aget-object",
        "aget-boolean",
        "aget-byte",
        "aget-char",
        "aget-short",
        "aput",
        "aput-wide",
        "aput-object",
        "aput-boolean",
        "aput-byte",
        "aput-char",
        "aput-short",
        "iget",
        "iget-wide",
        "iget-object",
        "iget-boolean",
        "iget-byte",
        "iget-char",
        "iget-short",
        "iput",
        "iput-wide",
        "iput-object",
        "iput-boolean",
        "iput-byte",
        "iput-char",
        "iput-short",
        "sget",
        "sget-wide",
        "sget-object",
        "sget-boolean",
        "sget-byte",
        "sget-char",
        "sget-short",
        "sput",
        "sput-wide",
        "sput-object",
        "sput-boolean",
        "sput-byte",
        "sput-char",
        "sput-short",
        "invoke-virtual",
        "invoke-super",
        "invoke-direct",
        "invoke-static",
        "invoke-interface",
        "unused-73",
        "invoke-virtual/range",
        "invoke-super/range",
        "invoke-direct/range",
        "invoke-static/range",
        "invoke-interface/range",
        "unused-79",
        "unused-7a",
        "neg-int",
        "not-int",
        "neg-long",
        "not-long",
        "neg-float",
        "neg-double",
        "int-to-long",
        "int-to-float",
        "int-to-double",
        "long-to-int",
        "long-to-float",
        "long-to-double",
        "float-to-int",
        "float-to-long",
        "float-to-double",
        "double-to-int",
        "double-to-long",
        "double-to-float",
        "int-to-byte",
        "int-to-char",
        "int-to-short",
        "add-int",
        "sub-int",
        "mul-int",
        "div-int",
        "rem-int",
        "and-int",
        "or-int",
        "xor-int",
        "shl-int",
        "shr-int",
        "ushr-int",
        "add-long",
        "sub-long",
        "mul-long",
        "div-long",
        "rem-long",
        "and-long",
        "or-long",
        "xor-long",
        "shl-long",
        "shr-long",
        "ushr-long",
        "add-float",
        "sub-float",
        "mul-float",
        "div-float",
        "rem-float",
        "add-double",
        "sub-double",
        "mul-double",
        "div-double",
        "rem-double",
        "add-int/2addr",
        "sub-int/2addr",
        "mul-int/2addr",
        "div-int/2addr",
        "rem-int/2addr",
        "and-int/2addr",
        "or-int/2addr",
        "xor-int/2addr",
        "shl-int/2addr",
        "shr-int/2addr",
        "ushr-int/2addr",
        "add-long/2addr",
        "sub-long/2addr",
        "mul-long/2addr",
        "div-long/2addr",
        "rem-long/2addr",
        "and-long/2addr",
        "or-long/2addr",
        "xor-long/2addr",
        "shl-long/2addr",
        "shr-long/2addr",
        "ushr-long/2addr",
        "add-float/2addr",
        "sub-float/2addr",
        "mul-float/2addr",
        "div-float/2addr",
        "rem-float/2addr",
        "add-double/2addr",
        "sub-double/2addr",
        "mul-double/2addr",
        "div-double/2addr",
        "rem-double/2addr",
        "add-int/lit16",
        "rsub-int",
        "mul-int/lit16",
        "div-int/lit16",
        "rem-int/lit16",
        "and-int/lit16",
        "or-int/lit16",
        "xor-int/lit16",
        "add-int/lit8",
        "rsub-int/lit8",
        "mul-int/lit8",
        "div-int/lit8",
        "rem-int/lit8",
        "and-int/lit8",
        "or-int/lit8",
        "xor-int/lit8",
        "shl-int/lit8",
        "shr-int/lit8",
        "ushr-int/lit8",
        "unused-e3",
        "unused-e4",
        "unused-e5",
        "unused-e6",
        "unused-e7",
        "unused-e8",
        "unused-e9",
        "unused-ea",
        "unused-eb",
        "unused-ec",
        "unused-ed",
        "unused-ee",
        "unused-ef",
        "unused-f0",
        "unused-f1",
        "unused-f2",
        "unused-f3",
        "unused-f4",
        "unused-f5",
        "unused-f6",
        "unused-f7",
        "unused-f8",
        "unused-f9",
        "invoke-polymorphic",
        "invoke-polymorphic/range",
        "invoke-custom",
        "invoke-custom/range",
        "const-method-handle",
        "const-method-type",
    ];
    N[op as usize]
}

/// What a reference operand names, by the instruction.
fn reference(d: &Dex, op: u8, idx: u32) -> String {
    match op {
        0x1a | 0x1b => format!("\"{}\"", d.string(idx).replace('"', "\\\"")),
        0x1c | 0x1f | 0x20 | 0x22..=0x25 => d.ty(idx),
        0x52..=0x6d => d.field(idx),
        0x6e..=0x72 | 0x74..=0x78 | 0xfa | 0xfb => d.method(idx),
        0xfe => format!("method_handle@{idx}"),
        0xff => d.proto(idx),
        0xfc | 0xfd => format!("call_site@{idx}"),
        _ => format!("@{idx}"),
    }
}

/// Dalvik bytecode, one instruction a line, payloads included.
fn disassemble(d: &Dex, code: &[u8]) -> Vec<String> {
    let u = |i: usize| le16(code, 2 * i).unwrap_or(0);
    let n = code.len() / 2;
    let mut out = Vec::new();
    let mut pc = 0usize;
    while pc < n && out.len() < 100_000 {
        let w = u(pc);
        let op = (w & 0xff) as u8;
        // Payloads: packed-switch, sparse-switch and array data.
        if op == 0 && w != 0 {
            let size = u(pc + 1) as usize;
            let (text, len) = match w {
                0x0100 => {
                    let first = le32(code, 2 * (pc + 2)).unwrap_or(0) as i32;
                    let t: Vec<String> = (0..size.min(4096))
                        .map(|k| {
                            format!(
                                "{}: {:+}",
                                first.wrapping_add(k as i32),
                                le32(code, 2 * (pc + 4 + 2 * k)).unwrap_or(0) as i32
                            )
                        })
                        .collect();
                    (
                        format!(".packed-switch {{ {} }}", t.join(", ")),
                        4 + 2 * size,
                    )
                }
                0x0200 => {
                    let t: Vec<String> = (0..size.min(4096))
                        .map(|k| {
                            format!(
                                "{}: {:+}",
                                le32(code, 2 * (pc + 2 + 2 * k)).unwrap_or(0) as i32,
                                le32(code, 2 * (pc + 2 + 2 * size + 2 * k)).unwrap_or(0) as i32
                            )
                        })
                        .collect();
                    (
                        format!(".sparse-switch {{ {} }}", t.join(", ")),
                        2 + 4 * size,
                    )
                }
                0x0300 => {
                    let width = size;
                    let count = le32(code, 2 * (pc + 2)).unwrap_or(0) as usize;
                    let bytes_n = width.saturating_mul(count);
                    (
                        format!(".array-data {count} × {width} bytes"),
                        4 + bytes_n.div_ceil(2),
                    )
                }
                _ => (format!("nop 0x{w:04x}"), 1),
            };
            out.push(format!("{pc:04x}: {text}"));
            pc += len.max(1);
            continue;
        }
        let (fmt, len) = format(op);
        let len = len as usize;
        if pc + len > n {
            out.push(format!("{pc:04x}: {} (cut short)", mnemonic(op)));
            break;
        }
        let a = (w >> 8) as u8;
        let (lo, hi) = (a & 15, a >> 4);
        let target = |off: i64| format!("{:04x}", (pc as i64 + off) as u64 & 0xffff_ffff);
        let ops = match fmt {
            "10x" => String::new(),
            "12x" => format!("v{lo}, v{hi}"),
            "11n" => format!("v{lo}, #{}", ((hi as i8) << 4) >> 4),
            "11x" => format!("v{a}"),
            "10t" => target(a as i8 as i64),
            "20t" => target(u(pc + 1) as i16 as i64),
            "22x" => format!("v{a}, v{}", u(pc + 1)),
            "21t" => format!("v{a}, {}", target(u(pc + 1) as i16 as i64)),
            "21s" => format!("v{a}, #{}", u(pc + 1) as i16),
            "21h" => {
                if op == 0x15 {
                    format!("v{a}, #0x{:x}0000", u(pc + 1))
                } else {
                    format!("v{a}, #0x{:x}000000000000", u(pc + 1))
                }
            }
            "21c" => format!("v{a}, {}", reference(d, op, u(pc + 1) as u32)),
            "23x" => format!("v{a}, v{}, v{}", u(pc + 1) & 0xff, u(pc + 1) >> 8),
            "22b" => format!("v{a}, v{}, #{}", u(pc + 1) & 0xff, (u(pc + 1) >> 8) as i8),
            "22t" => format!("v{lo}, v{hi}, {}", target(u(pc + 1) as i16 as i64)),
            "22s" => format!("v{lo}, v{hi}, #{}", u(pc + 1) as i16),
            "22c" => format!("v{lo}, v{hi}, {}", reference(d, op, u(pc + 1) as u32)),
            "30t" => target((u(pc + 1) as u32 | (u(pc + 2) as u32) << 16) as i32 as i64),
            "32x" => format!("v{}, v{}", u(pc + 1), u(pc + 2)),
            "31i" => format!(
                "v{a}, #{}",
                (u(pc + 1) as u32 | (u(pc + 2) as u32) << 16) as i32
            ),
            "31t" => format!(
                "v{a}, {}",
                target((u(pc + 1) as u32 | (u(pc + 2) as u32) << 16) as i32 as i64)
            ),
            "31c" => format!(
                "v{a}, {}",
                reference(d, op, u(pc + 1) as u32 | (u(pc + 2) as u32) << 16)
            ),
            "35c" | "45cc" => {
                let count = hi as usize;
                let regs = u(pc + 2);
                let mut r: Vec<String> = (0..count.min(4))
                    .map(|k| format!("v{}", regs >> (4 * k) & 15))
                    .collect();
                if count == 5 {
                    r.push(format!("v{lo}"));
                }
                let mut s = format!(
                    "{{{}}}, {}",
                    r.join(", "),
                    reference(d, op, u(pc + 1) as u32)
                );
                if fmt == "45cc" {
                    s.push_str(&format!(", {}", d.proto(u(pc + 3) as u32)));
                }
                s
            }
            "3rc" | "4rcc" => {
                let first = u(pc + 2) as u32;
                let mut s = format!(
                    "{{v{first} .. v{}}}, {}",
                    first + a as u32 - (a > 0) as u32,
                    reference(d, op, u(pc + 1) as u32)
                );
                if fmt == "4rcc" {
                    s.push_str(&format!(", {}", d.proto(u(pc + 3) as u32)));
                }
                s
            }
            "51l" => {
                let v = (0..4).fold(0u64, |acc, k| acc | (u(pc + 1 + k) as u64) << (16 * k));
                format!("v{a}, #{}", v as i64)
            }
            _ => hexdump(&code[2 * pc..2 * (pc + len)], 8),
        };
        out.push(if ops.is_empty() {
            format!("{pc:04x}: {}", mnemonic(op))
        } else {
            format!("{pc:04x}: {} {ops}", mnemonic(op))
        });
        pc += len;
    }
    out
}
