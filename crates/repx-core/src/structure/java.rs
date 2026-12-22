//! Java class files: the constant pool, fields, methods and attributes, and
//! each method's bytecode disassembled with names resolved.

use super::{be16, be32, be64, bytes, printable, Node, MAX_ITEMS};

/// One constant-pool entry.
#[derive(Clone, Debug)]
enum Cp {
    None,
    Utf8(String),
    Int(i32),
    Float(f32),
    Long(i64),
    Double(f64),
    Class(u16),
    Str(u16),
    Ref(u8, u16, u16),
    NameType(u16, u16),
    Handle(u8, u16),
    MethodType(u16),
    Dynamic(u8, u16, u16),
    Module(u16),
    Package(u16),
}

struct Class<'a> {
    b: &'a [u8],
    pool: Vec<Cp>,
}

/// Java's modified UTF-8: NUL as C0 80, and surrogates as pairs.
fn mutf8(b: &[u8]) -> String {
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c & 0x80 == 0 {
            out.push(c as u16);
            i += 1;
        } else if c & 0xe0 == 0xc0 && i + 1 < b.len() {
            out.push(((c as u16 & 0x1f) << 6) | (b[i + 1] as u16 & 0x3f));
            i += 2;
        } else if c & 0xf0 == 0xe0 && i + 2 < b.len() {
            out.push(
                ((c as u16 & 0x0f) << 12)
                    | ((b[i + 1] as u16 & 0x3f) << 6)
                    | (b[i + 2] as u16 & 0x3f),
            );
            i += 3;
        } else {
            out.push(0xfffd);
            i += 1;
        }
    }
    String::from_utf16_lossy(&out)
}

impl Class<'_> {
    fn utf8(&self, i: u16) -> String {
        match self.pool.get(i as usize) {
            Some(Cp::Utf8(s)) => printable(s),
            _ => format!("#{i}"),
        }
    }

    fn class(&self, i: u16) -> String {
        match self.pool.get(i as usize) {
            Some(Cp::Class(n)) => self.utf8(*n).replace('/', "."),
            _ => format!("#{i}"),
        }
    }

    /// A constant as Java source might write it.
    fn constant(&self, i: u16) -> String {
        match self.pool.get(i as usize) {
            Some(Cp::Utf8(s)) => format!("\"{}\"", printable(s)),
            Some(Cp::Int(v)) => v.to_string(),
            Some(Cp::Float(v)) => format!("{v}f"),
            Some(Cp::Long(v)) => format!("{v}L"),
            Some(Cp::Double(v)) => format!("{v}d"),
            Some(Cp::Class(_)) => format!("{}.class", self.class(i)),
            Some(Cp::Str(s)) => format!("\"{}\"", self.utf8(*s).replace('"', "\\\"")),
            Some(Cp::Ref(_, c, nt)) => {
                let (n, t) = self.name_type(*nt);
                format!("{}.{n}:{t}", self.class(*c))
            }
            Some(Cp::NameType(n, t)) => format!("{}:{}", self.utf8(*n), self.utf8(*t)),
            Some(Cp::Handle(k, r)) => format!("{} {}", handle_kind(*k), self.constant(*r)),
            Some(Cp::MethodType(t)) => self.utf8(*t),
            Some(Cp::Dynamic(_, bsm, nt)) => {
                let (n, t) = self.name_type(*nt);
                format!("bootstrap {bsm}: {n}:{t}")
            }
            Some(Cp::Module(n)) | Some(Cp::Package(n)) => self.utf8(*n),
            _ => format!("#{i}"),
        }
    }

    fn name_type(&self, i: u16) -> (String, String) {
        match self.pool.get(i as usize) {
            Some(Cp::NameType(n, t)) => (self.utf8(*n), self.utf8(*t)),
            _ => (format!("#{i}"), String::new()),
        }
    }
}

fn handle_kind(k: u8) -> &'static str {
    match k {
        1 => "getField",
        2 => "getStatic",
        3 => "putField",
        4 => "putStatic",
        5 => "invokeVirtual",
        6 => "invokeStatic",
        7 => "invokeSpecial",
        8 => "newInvokeSpecial",
        9 => "invokeInterface",
        _ => "handle",
    }
}

fn java_version(major: u16) -> String {
    match major {
        45 => "Java 1.1".into(),
        46 => "Java 1.2".into(),
        47 => "Java 1.3".into(),
        48 => "Java 1.4".into(),
        49..=52 => format!("Java {}", major - 44),
        53.. => format!("Java {}", major - 44),
        _ => "unknown".into(),
    }
}

const CLASS_FLAGS: &[(u64, &str)] = &[
    (0x0001, "public"),
    (0x0010, "final"),
    (0x0020, "super"),
    (0x0200, "interface"),
    (0x0400, "abstract"),
    (0x1000, "synthetic"),
    (0x2000, "annotation"),
    (0x4000, "enum"),
    (0x8000, "module"),
];

const MEMBER_FLAGS: &[(u64, &str)] = &[
    (0x0001, "public"),
    (0x0002, "private"),
    (0x0004, "protected"),
    (0x0008, "static"),
    (0x0010, "final"),
    (0x0020, "synchronized"),
    (0x0040, "volatile/bridge"),
    (0x0080, "transient/varargs"),
    (0x0100, "native"),
    (0x0200, "interface"),
    (0x0400, "abstract"),
    (0x0800, "strict"),
    (0x1000, "synthetic"),
    (0x2000, "annotation"),
    (0x4000, "enum"),
];

/// The structure of a class file.
pub fn structure(b: &[u8]) -> Node {
    let mut root = Node::field("Java class", "").at(0, b.len());
    let (Some(minor), Some(major), Some(count)) = (be16(b, 4), be16(b, 6), be16(b, 8)) else {
        root.warn("Header", "cut short");
        return root;
    };
    root.add_at(
        "Version",
        format!("{major}.{minor} ({})", java_version(major)),
        4,
        4,
    );
    let mut pool = vec![Cp::None; count as usize];
    let mut at = 10usize;
    let mut cp = Node::field(
        "Constant pool",
        format!("{} entries", count.saturating_sub(1)),
    )
    .at(10, 0);
    let mut i = 1usize;
    while i < count as usize {
        let start = at;
        let Some(&tag) = b.get(at) else {
            cp.warn("Entry", "cut short");
            break;
        };
        let u = |o: usize| be16(b, at + o);
        let (entry, len) = match tag {
            1 => {
                let Some(n) = u(1) else { break };
                match bytes(b, at + 3, n as usize) {
                    Some(s) => (Cp::Utf8(mutf8(s)), 3 + n as usize),
                    None => break,
                }
            }
            3 => (Cp::Int(be32(b, at + 1).map_or(0, |v| v as i32)), 5),
            4 => (Cp::Float(f32::from_bits(be32(b, at + 1).unwrap_or(0))), 5),
            5 => (Cp::Long(be64(b, at + 1).map_or(0, |v| v as i64)), 9),
            6 => (Cp::Double(f64::from_bits(be64(b, at + 1).unwrap_or(0))), 9),
            7 => (Cp::Class(u(1).unwrap_or(0)), 3),
            8 => (Cp::Str(u(1).unwrap_or(0)), 3),
            9..=11 => (Cp::Ref(tag, u(1).unwrap_or(0), u(3).unwrap_or(0)), 5),
            12 => (Cp::NameType(u(1).unwrap_or(0), u(3).unwrap_or(0)), 5),
            15 => (
                Cp::Handle(b.get(at + 1).copied().unwrap_or(0), u(2).unwrap_or(0)),
                4,
            ),
            16 => (Cp::MethodType(u(1).unwrap_or(0)), 3),
            17 | 18 => (Cp::Dynamic(tag, u(1).unwrap_or(0), u(3).unwrap_or(0)), 5),
            19 => (Cp::Module(u(1).unwrap_or(0)), 3),
            20 => (Cp::Package(u(1).unwrap_or(0)), 3),
            _ => {
                cp.warn(
                    format!("#{i}"),
                    format!("unknown tag {tag}: the rest can't be read"),
                );
                break;
            }
        };
        if at + len > b.len() {
            cp.warn("Entry", "cut short");
            break;
        }
        pool[i] = entry;
        let _ = start;
        at += len;
        i += if matches!(tag, 5 | 6) { 2 } else { 1 };
    }
    cp.size = Some((at - 10) as u64);
    let c = Class { b, pool };
    for (k, e) in c.pool.iter().enumerate().take(MAX_ITEMS) {
        let kind = match e {
            Cp::None => continue,
            Cp::Utf8(_) => "Utf8",
            Cp::Int(_) => "Integer",
            Cp::Float(_) => "Float",
            Cp::Long(_) => "Long",
            Cp::Double(_) => "Double",
            Cp::Class(_) => "Class",
            Cp::Str(_) => "String",
            Cp::Ref(9, ..) => "Fieldref",
            Cp::Ref(10, ..) => "Methodref",
            Cp::Ref(..) => "InterfaceMethodref",
            Cp::NameType(..) => "NameAndType",
            Cp::Handle(..) => "MethodHandle",
            Cp::MethodType(_) => "MethodType",
            Cp::Dynamic(17, ..) => "Dynamic",
            Cp::Dynamic(..) => "InvokeDynamic",
            Cp::Module(_) => "Module",
            Cp::Package(_) => "Package",
        };
        let shown = match e {
            Cp::Class(_) => c.class(k as u16),
            _ => c.constant(k as u16),
        };
        cp.add(format!("#{k}"), format!("{kind} {shown}"));
    }
    root.push(cp);
    let g = |o: usize| be16(b, at + o).unwrap_or(0);
    let (flags, this, sup) = (g(0), g(2), g(4));
    root.value = format!("{} ({})", c.class(this), java_version(major));
    root.add_at("Access", super::flags(flags as u64, CLASS_FLAGS), at, 2);
    root.add_at("This class", c.class(this), at + 2, 2);
    root.add_at(
        "Superclass",
        if sup == 0 {
            "none".into()
        } else {
            c.class(sup)
        },
        at + 4,
        2,
    );
    let ni = g(6) as usize;
    let mut ifs = Vec::new();
    for k in 0..ni.min(1024) {
        ifs.push(c.class(be16(b, at + 8 + 2 * k).unwrap_or(0)));
    }
    root.add(
        "Interfaces",
        if ifs.is_empty() {
            "none".into()
        } else {
            ifs.join(", ")
        },
    );
    at += 8 + 2 * ni;
    for title in ["Fields", "Methods"] {
        let n = be16(b, at).unwrap_or(0) as usize;
        let mut list = Node::field(title, n.to_string()).at(at, 0);
        let start = at;
        at += 2;
        for _ in 0..n.min(MAX_ITEMS) {
            let (Some(fl), Some(name), Some(desc)) =
                (be16(b, at), be16(b, at + 2), be16(b, at + 4))
            else {
                list.warn("Entry", "cut short");
                break;
            };
            let m_start = at;
            let mut m = Node::field(
                c.utf8(name),
                format!(
                    "{}, {}",
                    c.utf8(desc),
                    super::flags(fl as u64, MEMBER_FLAGS)
                ),
            );
            at += 6;
            at = attributes(&c, at, &mut m, 0);
            m = m.at(m_start, at.saturating_sub(m_start));
            list.push(m);
        }
        list.size = Some(at.saturating_sub(start) as u64);
        root.push(list);
    }
    let mut attrs = Node::new("Attributes");
    attributes(&c, at, &mut attrs, 0);
    root.push(attrs);
    root
}

/// A list of attributes at `at`, into `out`; the offset after them.
fn attributes(c: &Class, mut at: usize, out: &mut Node, depth: usize) -> usize {
    let b = c.b;
    let n = be16(b, at).unwrap_or(0) as usize;
    at += 2;
    for _ in 0..n.min(256) {
        let (Some(name), Some(len)) = (be16(b, at), be32(b, at + 2)) else {
            out.warn("Attribute", "cut short");
            return b.len();
        };
        let name = c.utf8(name);
        let body_at = at + 6;
        let len = len as usize;
        let Some(body) = bytes(b, body_at, len) else {
            out.warn(name, "runs past the end of the file");
            return b.len();
        };
        let mut a = Node::field(name.clone(), format!("{len} bytes")).at(at, 6 + len);
        let u = |o: usize| be16(body, o).unwrap_or(0);
        match name.as_str() {
            "Code" if depth < 2 => code(c, body, body_at, &mut a, depth),
            "SourceFile" | "Signature" | "NestHost" => a.value = c.utf8(u(0)).replace('/', "."),
            "ConstantValue" => a.value = c.constant(u(0)),
            "Exceptions" => {
                a.value = (0..u(0) as usize)
                    .map(|k| c.class(u(2 + 2 * k)))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
            "InnerClasses" => {
                for k in 0..(u(0) as usize).min(256) {
                    let o = 2 + 8 * k;
                    let inner = c.class(u(o));
                    let outer = if u(o + 2) == 0 {
                        "none".into()
                    } else {
                        c.class(u(o + 2))
                    };
                    a.add(
                        inner,
                        format!(
                            "in {outer}, {}",
                            super::flags(u(o + 6) as u64, MEMBER_FLAGS)
                        ),
                    );
                }
            }
            "BootstrapMethods" => {
                let mut o = 2;
                for k in 0..(u(0) as usize).min(256) {
                    let (m, na) = (u(o), u(o + 2) as usize);
                    let args: Vec<String> = (0..na.min(64))
                        .map(|j| c.constant(u(o + 4 + 2 * j)))
                        .collect();
                    a.add(
                        format!("[{k}]"),
                        format!("{} ({})", c.constant(m), args.join(", ")),
                    );
                    o += 4 + 2 * na;
                }
            }
            "LineNumberTable" => {
                let lines: Vec<String> = (0..(u(0) as usize).min(4096))
                    .map(|k| format!("{}→{}", u(2 + 4 * k), u(4 + 4 * k)))
                    .collect();
                a.value = format!("{} lines: {}", lines.len(), lines.join(" "));
            }
            "LocalVariableTable" => {
                for k in 0..(u(0) as usize).min(1024) {
                    let o = 2 + 10 * k;
                    a.add(
                        c.utf8(u(o + 4)),
                        format!(
                            "{}, slot {}, pc {}..{}",
                            c.utf8(u(o + 6)),
                            u(o + 8),
                            u(o),
                            u(o) + u(o + 2)
                        ),
                    );
                }
            }
            "NestMembers" | "PermittedSubclasses" => {
                a.value = (0..u(0) as usize)
                    .map(|k| c.class(u(2 + 2 * k)))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
            "EnclosingMethod" => {
                let (n, t) = if u(2) == 0 {
                    ("none".into(), String::new())
                } else {
                    c.name_type(u(2))
                };
                a.value = format!("{}.{n}{t}", c.class(u(0)));
            }
            "MethodParameters" => {
                let n = body.first().copied().unwrap_or(0) as usize;
                a.value = (0..n)
                    .map(|k| c.utf8(be16(body, 1 + 4 * k).unwrap_or(0)))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
            _ => {}
        }
        out.push(a);
        at = body_at + len;
    }
    at
}

fn code(c: &Class, body: &[u8], base: usize, a: &mut Node, depth: usize) {
    let (Some(stack), Some(locals), Some(len)) = (be16(body, 0), be16(body, 2), be32(body, 4))
    else {
        a.warn("Code", "cut short");
        return;
    };
    let len = len as usize;
    a.value = format!("{len} bytes of bytecode, stack {stack}, locals {locals}");
    let Some(code) = bytes(body, 8, len) else {
        a.warn("Bytecode", "runs past the attribute");
        return;
    };
    let lines = disassemble(c, code);
    a.push(
        Node::field("Bytecode", format!("{} instructions", lines.len()))
            .at(base + 8, len)
            .text(lines.join("\n")),
    );
    let et = 8 + len;
    let n = be16(body, et).unwrap_or(0) as usize;
    if n > 0 {
        let mut t = Node::field("Exception table", n.to_string());
        for k in 0..n.min(1024) {
            let o = et + 2 + 8 * k;
            let g = |x: usize| be16(body, o + x).unwrap_or(0);
            let kind = if g(6) == 0 {
                "any".into()
            } else {
                c.class(g(6))
            };
            t.add(kind, format!("pc {}..{} handled at {}", g(0), g(2), g(4)));
        }
        a.push(t);
    }
    // The attributes of the code: line numbers and local variables.
    let at = et + 2 + 8 * n;
    let mut sub = Node::new("x");
    let pos = base + at;
    // Attribute offsets are file offsets: read them from the class bytes.
    attributes(c, pos, &mut sub, depth + 1);
    a.children.extend(sub.children);
}

/// One opcode: its mnemonic and how many operand bytes follow (255: variable).
fn opcode(op: u8) -> Option<(&'static str, u8)> {
    const NAMES: [&str; 202] = [
        "nop",
        "aconst_null",
        "iconst_m1",
        "iconst_0",
        "iconst_1",
        "iconst_2",
        "iconst_3",
        "iconst_4",
        "iconst_5",
        "lconst_0",
        "lconst_1",
        "fconst_0",
        "fconst_1",
        "fconst_2",
        "dconst_0",
        "dconst_1",
        "bipush",
        "sipush",
        "ldc",
        "ldc_w",
        "ldc2_w",
        "iload",
        "lload",
        "fload",
        "dload",
        "aload",
        "iload_0",
        "iload_1",
        "iload_2",
        "iload_3",
        "lload_0",
        "lload_1",
        "lload_2",
        "lload_3",
        "fload_0",
        "fload_1",
        "fload_2",
        "fload_3",
        "dload_0",
        "dload_1",
        "dload_2",
        "dload_3",
        "aload_0",
        "aload_1",
        "aload_2",
        "aload_3",
        "iaload",
        "laload",
        "faload",
        "daload",
        "aaload",
        "baload",
        "caload",
        "saload",
        "istore",
        "lstore",
        "fstore",
        "dstore",
        "astore",
        "istore_0",
        "istore_1",
        "istore_2",
        "istore_3",
        "lstore_0",
        "lstore_1",
        "lstore_2",
        "lstore_3",
        "fstore_0",
        "fstore_1",
        "fstore_2",
        "fstore_3",
        "dstore_0",
        "dstore_1",
        "dstore_2",
        "dstore_3",
        "astore_0",
        "astore_1",
        "astore_2",
        "astore_3",
        "iastore",
        "lastore",
        "fastore",
        "dastore",
        "aastore",
        "bastore",
        "castore",
        "sastore",
        "pop",
        "pop2",
        "dup",
        "dup_x1",
        "dup_x2",
        "dup2",
        "dup2_x1",
        "dup2_x2",
        "swap",
        "iadd",
        "ladd",
        "fadd",
        "dadd",
        "isub",
        "lsub",
        "fsub",
        "dsub",
        "imul",
        "lmul",
        "fmul",
        "dmul",
        "idiv",
        "ldiv",
        "fdiv",
        "ddiv",
        "irem",
        "lrem",
        "frem",
        "drem",
        "ineg",
        "lneg",
        "fneg",
        "dneg",
        "ishl",
        "lshl",
        "ishr",
        "lshr",
        "iushr",
        "lushr",
        "iand",
        "land",
        "ior",
        "lor",
        "ixor",
        "lxor",
        "iinc",
        "i2l",
        "i2f",
        "i2d",
        "l2i",
        "l2f",
        "l2d",
        "f2i",
        "f2l",
        "f2d",
        "d2i",
        "d2l",
        "d2f",
        "i2b",
        "i2c",
        "i2s",
        "lcmp",
        "fcmpl",
        "fcmpg",
        "dcmpl",
        "dcmpg",
        "ifeq",
        "ifne",
        "iflt",
        "ifge",
        "ifgt",
        "ifle",
        "if_icmpeq",
        "if_icmpne",
        "if_icmplt",
        "if_icmpge",
        "if_icmpgt",
        "if_icmple",
        "if_acmpeq",
        "if_acmpne",
        "goto",
        "jsr",
        "ret",
        "tableswitch",
        "lookupswitch",
        "ireturn",
        "lreturn",
        "freturn",
        "dreturn",
        "areturn",
        "return",
        "getstatic",
        "putstatic",
        "getfield",
        "putfield",
        "invokevirtual",
        "invokespecial",
        "invokestatic",
        "invokeinterface",
        "invokedynamic",
        "new",
        "newarray",
        "anewarray",
        "arraylength",
        "athrow",
        "checkcast",
        "instanceof",
        "monitorenter",
        "monitorexit",
        "wide",
        "multianewarray",
        "ifnull",
        "ifnonnull",
        "goto_w",
        "jsr_w",
    ];
    let name = *NAMES.get(op as usize)?;
    let n = match op {
        0x10 | 0x12 | 0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => 1,
        0x11
        | 0x13
        | 0x14
        | 0x84
        | 0x99..=0xa8
        | 0xb2..=0xb8
        | 0xbb
        | 0xbd
        | 0xc0
        | 0xc1
        | 0xc6
        | 0xc7 => 2,
        0xc5 => 3,
        0xb9 | 0xba | 0xc8 | 0xc9 => 4,
        0xaa | 0xab | 0xc4 => 255,
        _ => 0,
    };
    Some((name, n))
}

fn disassemble(c: &Class, code: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut pc = 0usize;
    let s16 = |o: usize| be16(code, o).map(|v| v as i16 as i64);
    let s32 = |o: usize| be32(code, o).map(|v| v as i32 as i64);
    while pc < code.len() && out.len() < 100_000 {
        let op = code[pc];
        let Some((name, n)) = opcode(op) else {
            out.push(format!("{pc:5}: .byte 0x{op:02x}"));
            pc += 1;
            continue;
        };
        let target = |d: i64| (pc as i64 + d).to_string();
        let (text, len) = match op {
            0xaa => {
                let p = (pc + 4) & !3;
                let (Some(def), Some(lo), Some(hi)) = (s32(p), s32(p + 4), s32(p + 8)) else {
                    out.push(format!("{pc:5}: tableswitch (cut short)"));
                    break;
                };
                let n = (hi - lo + 1).clamp(0, 65_536) as usize;
                let cases: Vec<String> = (0..n)
                    .map(|k| {
                        format!(
                            "{}: {}",
                            lo + k as i64,
                            target(s32(p + 12 + 4 * k).unwrap_or(0))
                        )
                    })
                    .collect();
                (
                    format!(
                        "tableswitch {{ {}; default: {} }}",
                        cases.join("; "),
                        target(def)
                    ),
                    p + 12 + 4 * n - pc,
                )
            }
            0xab => {
                let p = (pc + 4) & !3;
                let (Some(def), Some(n)) = (s32(p), s32(p + 4)) else {
                    out.push(format!("{pc:5}: lookupswitch (cut short)"));
                    break;
                };
                let n = n.clamp(0, 65_536) as usize;
                let cases: Vec<String> = (0..n)
                    .map(|k| {
                        format!(
                            "{}: {}",
                            s32(p + 8 + 8 * k).unwrap_or(0),
                            target(s32(p + 12 + 8 * k).unwrap_or(0))
                        )
                    })
                    .collect();
                (
                    format!(
                        "lookupswitch {{ {}; default: {} }}",
                        cases.join("; "),
                        target(def)
                    ),
                    p + 8 + 8 * n - pc,
                )
            }
            0xc4 => {
                let inner = code.get(pc + 1).copied().unwrap_or(0);
                let idx = be16(code, pc + 2).unwrap_or(0);
                if inner == 0x84 {
                    (format!("wide iinc {idx}, {}", s16(pc + 4).unwrap_or(0)), 6)
                } else {
                    let iname = opcode(inner).map_or("?", |o| o.0);
                    (format!("wide {iname} {idx}"), 4)
                }
            }
            _ => {
                let arg = match (op, n) {
                    (_, 0) => String::new(),
                    (0x10, _) => (code.get(pc + 1).copied().unwrap_or(0) as i8).to_string(),
                    (0x11, _) => s16(pc + 1).unwrap_or(0).to_string(),
                    (0x12, _) => c.constant(code.get(pc + 1).copied().unwrap_or(0) as u16),
                    (0x84, _) => format!(
                        "{}, {}",
                        code.get(pc + 1).copied().unwrap_or(0),
                        code.get(pc + 2).copied().unwrap_or(0) as i8
                    ),
                    (0x99..=0xa8 | 0xc6 | 0xc7, _) => target(s16(pc + 1).unwrap_or(0)),
                    (0xc8 | 0xc9, _) => target(s32(pc + 1).unwrap_or(0)),
                    (0xbc, _) => match code.get(pc + 1).copied().unwrap_or(0) {
                        4 => "boolean".into(),
                        5 => "char".into(),
                        6 => "float".into(),
                        7 => "double".into(),
                        8 => "byte".into(),
                        9 => "short".into(),
                        10 => "int".into(),
                        11 => "long".into(),
                        t => t.to_string(),
                    },
                    (0xba, _) => c.constant(be16(code, pc + 1).unwrap_or(0)),
                    (0xbb | 0xbd | 0xc0 | 0xc1, _) => c.class(be16(code, pc + 1).unwrap_or(0)),
                    (0xc5, _) => format!(
                        "{}, {} dimensions",
                        c.constant(be16(code, pc + 1).unwrap_or(0)),
                        code.get(pc + 3).copied().unwrap_or(0)
                    ),
                    (_, 1) => code.get(pc + 1).copied().unwrap_or(0).to_string(),
                    (_, 2 | 4) => c.constant(be16(code, pc + 1).unwrap_or(0)),
                    _ => String::new(),
                };
                (
                    if arg.is_empty() {
                        name.to_string()
                    } else {
                        format!("{name} {arg}")
                    },
                    1 + n as usize,
                )
            }
        };
        if pc + len > code.len() {
            out.push(format!("{pc:5}: {name} (cut short)"));
            break;
        }
        out.push(format!("{pc:5}: {text}"));
        pc += len;
    }
    out
}
