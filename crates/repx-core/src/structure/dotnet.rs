//! .NET (ECMA-335): the CLR header, the metadata root and its streams, the
//! metadata tables, and IL method bodies with a disassembler.
//!
//! Every table's row size is computed from the schema, so tables repX does
//! not show still place the ones after them right. Names, signatures and
//! tokens are resolved where the tables allow.

use super::pe::Pe;
use super::{bytes, cstr, flags, guid, hex, le16, le32, le64, printable, Node, MAX_ITEMS};

#[derive(Clone, Copy, Debug)]
enum Col {
    U16,
    U32,
    Str,
    Guid,
    Blob,
    /// An index into a table.
    T(usize),
    /// A coded index of the given kind.
    C(Coded),
}

#[derive(Clone, Copy, Debug)]
enum Coded {
    TypeDefOrRef,
    HasConstant,
    HasCustomAttribute,
    HasFieldMarshal,
    HasDeclSecurity,
    MemberRefParent,
    HasSemantics,
    MethodDefOrRef,
    MemberForwarded,
    Implementation,
    CustomAttributeType,
    ResolutionScope,
    TypeOrMethodDef,
}

const NONE: usize = usize::MAX;

impl Coded {
    /// The tables it can name, in tag order, and its tag width.
    fn tables(self) -> (&'static [usize], u32) {
        use Coded::*;
        match self {
            TypeDefOrRef => (&[0x02, 0x01, 0x1b], 2),
            HasConstant => (&[0x04, 0x08, 0x17], 2),
            HasCustomAttribute => (
                &[
                    0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0a, 0x00, 0x0e, 0x17, 0x14, 0x11, 0x1a,
                    0x1b, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2a, 0x2c, 0x2b,
                ],
                5,
            ),
            HasFieldMarshal => (&[0x04, 0x08], 1),
            HasDeclSecurity => (&[0x02, 0x06, 0x20], 2),
            MemberRefParent => (&[0x02, 0x01, 0x1a, 0x06, 0x1b], 3),
            HasSemantics => (&[0x14, 0x17], 1),
            MethodDefOrRef => (&[0x06, 0x0a], 1),
            MemberForwarded => (&[0x04, 0x06], 1),
            Implementation => (&[0x26, 0x23, 0x27], 2),
            CustomAttributeType => (&[NONE, NONE, 0x06, 0x0a, NONE], 3),
            ResolutionScope => (&[0x00, 0x1a, 0x23, 0x01], 2),
            TypeOrMethodDef => (&[0x02, 0x06], 1),
        }
    }
}

fn schema(t: usize) -> Option<(&'static str, &'static [Col])> {
    use Coded::*;
    use Col::*;
    Some(match t {
        0x00 => ("Module", &[U16, Str, Guid, Guid, Guid]),
        0x01 => ("TypeRef", &[C(ResolutionScope), Str, Str]),
        0x02 => (
            "TypeDef",
            &[U32, Str, Str, C(TypeDefOrRef), T(0x04), T(0x06)],
        ),
        0x03 => ("FieldPtr", &[T(0x04)]),
        0x04 => ("Field", &[U16, Str, Blob]),
        0x05 => ("MethodPtr", &[T(0x06)]),
        0x06 => ("MethodDef", &[U32, U16, U16, Str, Blob, T(0x08)]),
        0x07 => ("ParamPtr", &[T(0x08)]),
        0x08 => ("Param", &[U16, U16, Str]),
        0x09 => ("InterfaceImpl", &[T(0x02), C(TypeDefOrRef)]),
        0x0a => ("MemberRef", &[C(MemberRefParent), Str, Blob]),
        0x0b => ("Constant", &[U16, C(HasConstant), Blob]),
        0x0c => (
            "CustomAttribute",
            &[C(HasCustomAttribute), C(CustomAttributeType), Blob],
        ),
        0x0d => ("FieldMarshal", &[C(HasFieldMarshal), Blob]),
        0x0e => ("DeclSecurity", &[U16, C(HasDeclSecurity), Blob]),
        0x0f => ("ClassLayout", &[U16, U32, T(0x02)]),
        0x10 => ("FieldLayout", &[U32, T(0x04)]),
        0x11 => ("StandAloneSig", &[Blob]),
        0x12 => ("EventMap", &[T(0x02), T(0x14)]),
        0x13 => ("EventPtr", &[T(0x14)]),
        0x14 => ("Event", &[U16, Str, C(TypeDefOrRef)]),
        0x15 => ("PropertyMap", &[T(0x02), T(0x17)]),
        0x16 => ("PropertyPtr", &[T(0x17)]),
        0x17 => ("Property", &[U16, Str, Blob]),
        0x18 => ("MethodSemantics", &[U16, T(0x06), C(HasSemantics)]),
        0x19 => (
            "MethodImpl",
            &[T(0x02), C(MethodDefOrRef), C(MethodDefOrRef)],
        ),
        0x1a => ("ModuleRef", &[Str]),
        0x1b => ("TypeSpec", &[Blob]),
        0x1c => ("ImplMap", &[U16, C(MemberForwarded), Str, T(0x1a)]),
        0x1d => ("FieldRVA", &[U32, T(0x04)]),
        0x1e => ("EncLog", &[U32, U32]),
        0x1f => ("EncMap", &[U32]),
        0x20 => ("Assembly", &[U32, U16, U16, U16, U16, U32, Blob, Str, Str]),
        0x21 => ("AssemblyProcessor", &[U32]),
        0x22 => ("AssemblyOS", &[U32, U32, U32]),
        0x23 => (
            "AssemblyRef",
            &[U16, U16, U16, U16, U32, Blob, Str, Str, Blob],
        ),
        0x24 => ("AssemblyRefProcessor", &[U32, T(0x23)]),
        0x25 => ("AssemblyRefOS", &[U32, U32, U32, T(0x23)]),
        0x26 => ("File", &[U32, Str, Blob]),
        0x27 => ("ExportedType", &[U32, U32, Str, Str, C(Implementation)]),
        0x28 => ("ManifestResource", &[U32, U32, Str, C(Implementation)]),
        0x29 => ("NestedClass", &[T(0x02), T(0x02)]),
        0x2a => ("GenericParam", &[U16, U16, C(TypeOrMethodDef), Str]),
        0x2b => ("MethodSpec", &[C(MethodDefOrRef), Blob]),
        0x2c => ("GenericParamConstraint", &[T(0x2a), C(TypeDefOrRef)]),
        _ => return None,
    })
}

/// The metadata, located and sized.
struct Meta<'a> {
    b: &'a [u8],
    strings: Option<&'a [u8]>,
    blob: Option<&'a [u8]>,
    us: Option<&'a [u8]>,
    guids: Option<&'a [u8]>,
    rows: [u32; 64],
    /// Where each table starts in the file, and its row size.
    at: [(usize, usize); 64],
    wide_str: bool,
    wide_guid: bool,
    wide_blob: bool,
    /// Where each TypeDef's fields and methods start, for finding owners.
    field_starts: Vec<u32>,
    method_starts: Vec<u32>,
}

impl<'a> Meta<'a> {
    fn col_size(&self, c: Col) -> usize {
        match c {
            Col::U16 => 2,
            Col::U32 => 4,
            Col::Str => 2 + 2 * self.wide_str as usize,
            Col::Guid => 2 + 2 * self.wide_guid as usize,
            Col::Blob => 2 + 2 * self.wide_blob as usize,
            Col::T(t) => {
                if self.rows[t] > 0xffff {
                    4
                } else {
                    2
                }
            }
            Col::C(k) => {
                let (ts, bits) = k.tables();
                let max = ts
                    .iter()
                    .filter(|&&t| t != NONE)
                    .map(|&t| self.rows[t])
                    .max()
                    .unwrap_or(0);
                if max < 1 << (16 - bits) {
                    2
                } else {
                    4
                }
            }
        }
    }

    /// Column `c` of row `r` (from 1) of table `t`.
    fn get(&self, t: usize, r: u32, c: usize) -> Option<u32> {
        let (_, cols) = schema(t)?;
        if r == 0 || r > self.rows[t] {
            return None;
        }
        let (start, size) = self.at[t];
        let mut o = start.checked_add((r as usize - 1).checked_mul(size)?)?;
        for col in &cols[..c] {
            o += self.col_size(*col);
        }
        match self.col_size(*cols.get(c)?) {
            2 => le16(self.b, o).map(u32::from),
            _ => le32(self.b, o),
        }
    }

    fn string(&self, i: u32) -> String {
        self.strings
            .and_then(|s| cstr(s, i as usize, 1024))
            .map(|s| printable(&s))
            .unwrap_or_default()
    }

    fn blob(&self, i: u32) -> Option<&'a [u8]> {
        let h = self.blob?;
        let mut at = i as usize;
        let n = compressed(h, &mut at)? as usize;
        h.get(at..at.checked_add(n)?)
    }

    fn user_string(&self, i: u32) -> Option<String> {
        let h = self.us?;
        let mut at = i as usize;
        let n = compressed(h, &mut at)? as usize;
        let s = h.get(at..at.checked_add(n.saturating_sub(1))?)?;
        let u: Vec<u16> = s
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        Some(String::from_utf16_lossy(&u))
    }

    fn guid(&self, i: u32) -> String {
        if i == 0 {
            return "none".into();
        }
        self.guids
            .and_then(|g| guid(g, (i as usize - 1) * 16))
            .unwrap_or_else(|| "?".into())
    }

    /// "Namespace.Name" of a TypeDef or TypeRef.
    fn type_name(&self, t: usize, r: u32) -> String {
        let (n, ns) = match t {
            0x02 => (self.get(2, r, 1), self.get(2, r, 2)),
            0x01 => (self.get(1, r, 1), self.get(1, r, 2)),
            0x1b => return format!("TypeSpec {r}"),
            _ => (None, None),
        };
        let name = self.string(n.unwrap_or(0));
        let ns = self.string(ns.unwrap_or(0));
        if ns.is_empty() {
            name
        } else {
            format!("{ns}.{name}")
        }
    }

    /// Decode a coded index: (table, row).
    fn coded(&self, k: Coded, v: u32) -> Option<(usize, u32)> {
        let (ts, bits) = k.tables();
        let t = *ts.get((v & ((1 << bits) - 1)) as usize)?;
        (t != NONE).then_some((t, v >> bits))
    }

    /// The TypeDef that owns row `r` of a member list (FieldList col 4 or
    /// MethodList col 5): the last whose list starts at or before it.
    fn owner(&self, col: usize, r: u32) -> Option<u32> {
        let starts = if col == 4 {
            &self.field_starts
        } else {
            &self.method_starts
        };
        let n = starts.partition_point(|&s| s <= r);
        (n > 0).then_some(n as u32)
    }

    /// A metadata token, as a name.
    fn token(&self, tok: u32) -> String {
        let (t, r) = ((tok >> 24) as usize, tok & 0xff_ffff);
        match t {
            0x70 => self
                .user_string(r)
                .map(|s| format!("\"{}\"", printable(&s).replace('"', "\\\"")))
                .unwrap_or_else(|| format!("string 0x{r:x}")),
            0x01 | 0x02 | 0x1b => self.type_name(t, r),
            0x04 => {
                let n = self.string(self.get(4, r, 1).unwrap_or(0));
                match self.owner(4, r) {
                    Some(o) => format!("{}::{n}", self.type_name(2, o)),
                    None => n,
                }
            }
            0x06 => {
                let n = self.string(self.get(6, r, 3).unwrap_or(0));
                match self.owner(5, r) {
                    Some(o) => format!("{}::{n}", self.type_name(2, o)),
                    None => n,
                }
            }
            0x0a => {
                let n = self.string(self.get(0x0a, r, 1).unwrap_or(0));
                let parent = self
                    .get(0x0a, r, 0)
                    .and_then(|v| self.coded(Coded::MemberRefParent, v))
                    .map(|(t, r)| match t {
                        0x01 | 0x02 | 0x1b => self.type_name(t, r),
                        0x1a => self.string(self.get(0x1a, r, 0).unwrap_or(0)),
                        _ => format!("table 0x{t:x} row {r}"),
                    })
                    .unwrap_or_default();
                format!("{parent}::{n}")
            }
            0x2b => format!("MethodSpec {r}"),
            0x11 => format!("StandAloneSig {r}"),
            _ => format!("token 0x{tok:08x}"),
        }
    }

    /// A type in a signature, from `at`.
    fn sig_type(&self, s: &[u8], at: &mut usize, depth: usize) -> String {
        if depth > 16 {
            return "…".into();
        }
        let Some(&e) = s.get(*at) else {
            return "?".into();
        };
        *at += 1;
        let simple = match e {
            0x01 => "void",
            0x02 => "bool",
            0x03 => "char",
            0x04 => "int8",
            0x05 => "uint8",
            0x06 => "int16",
            0x07 => "uint16",
            0x08 => "int32",
            0x09 => "uint32",
            0x0a => "int64",
            0x0b => "uint64",
            0x0c => "float32",
            0x0d => "float64",
            0x0e => "string",
            0x16 => "typedref",
            0x18 => "native int",
            0x19 => "native uint",
            0x1c => "object",
            _ => "",
        };
        if !simple.is_empty() {
            return simple.into();
        }
        match e {
            0x0f => format!("{}*", self.sig_type(s, at, depth + 1)),
            0x10 => format!("{}&", self.sig_type(s, at, depth + 1)),
            0x45 => format!("{} pinned", self.sig_type(s, at, depth + 1)),
            0x1d => format!("{}[]", self.sig_type(s, at, depth + 1)),
            0x11 | 0x12 => {
                let v = compressed(s, at).unwrap_or(0);
                let name = self
                    .coded(Coded::TypeDefOrRef, v)
                    .map(|(t, r)| self.type_name(t, r))
                    .unwrap_or_else(|| "?".into());
                format!("{}{name}", if e == 0x11 { "valuetype " } else { "class " })
            }
            0x13 => format!("!{}", compressed(s, at).unwrap_or(0)),
            0x1e => format!("!!{}", compressed(s, at).unwrap_or(0)),
            0x14 => {
                let t = self.sig_type(s, at, depth + 1);
                let rank = compressed(s, at).unwrap_or(0).min(32);
                let nsizes = compressed(s, at).unwrap_or(0).min(32);
                for _ in 0..nsizes {
                    compressed(s, at);
                }
                let nlo = compressed(s, at).unwrap_or(0).min(32);
                for _ in 0..nlo {
                    compressed(s, at);
                }
                format!("{t}[{}]", ",".repeat(rank.saturating_sub(1) as usize))
            }
            0x15 => {
                let t = self.sig_type(s, at, depth + 1);
                let n = compressed(s, at).unwrap_or(0).min(32);
                let args: Vec<String> = (0..n).map(|_| self.sig_type(s, at, depth + 1)).collect();
                format!("{t}<{}>", args.join(", "))
            }
            0x1f | 0x20 => {
                let v = compressed(s, at).unwrap_or(0);
                let m = self
                    .coded(Coded::TypeDefOrRef, v)
                    .map(|(t, r)| self.type_name(t, r))
                    .unwrap_or_default();
                format!("{} modopt({m})", self.sig_type(s, at, depth + 1))
            }
            0x1b => "method pointer".into(),
            other => format!("type 0x{other:02x}"),
        }
    }

    /// A method signature as "ret (args)".
    fn method_sig(&self, s: &[u8]) -> String {
        let mut at = 0;
        let Some(&cc) = s.first() else {
            return "?".into();
        };
        at += 1;
        if cc & 0x10 != 0 {
            compressed(s, &mut at); // generic parameter count
        }
        let n = compressed(s, &mut at).unwrap_or(0).min(256);
        let ret = self.sig_type(s, &mut at, 0);
        let args: Vec<String> = (0..n).map(|_| self.sig_type(s, &mut at, 0)).collect();
        format!(
            "{}{ret} ({})",
            if cc & 0x20 != 0 { "instance " } else { "" },
            args.join(", ")
        )
    }
}

/// ECMA-335 compressed unsigned integer.
fn compressed(b: &[u8], at: &mut usize) -> Option<u32> {
    let c = *b.get(*at)?;
    if c & 0x80 == 0 {
        *at += 1;
        Some(c as u32)
    } else if c & 0xc0 == 0x80 {
        let v = (c as u32 & 0x3f) << 8 | *b.get(*at + 1)? as u32;
        *at += 2;
        Some(v)
    } else if c & 0xe0 == 0xc0 {
        let s = b.get(*at..*at + 4)?;
        *at += 4;
        Some(u32::from_be_bytes([s[0] & 0x1f, s[1], s[2], s[3]]))
    } else {
        None
    }
}

const CLR_FLAGS: &[(u64, &str)] = &[
    (0x1, "ILONLY"),
    (0x2, "32BITREQUIRED"),
    (0x4, "IL_LIBRARY"),
    (0x8, "STRONGNAMESIGNED"),
    (0x10, "NATIVE_ENTRYPOINT"),
    (0x10000, "TRACKDEBUGDATA"),
    (0x20000, "32BITPREFERRED"),
];

/// The CLR runtime header and everything it leads to.
pub(crate) fn clr(pe: &Pe, rva: u32, size: u32) -> Node {
    let Some(h) = pe.off(rva) else {
        return Node::problem("CLR runtime header", "outside the file");
    };
    let b = pe.b;
    let f = |k: usize| le32(b, h + k).unwrap_or(0);
    let mut n = Node::field("CLR runtime header", ".NET assembly").at(h, size);
    n.add_at("cb", f(0).to_string(), h, 4);
    n.add_at(
        "RuntimeVersion",
        format!(
            "{}.{}",
            le16(b, h + 4).unwrap_or(0),
            le16(b, h + 6).unwrap_or(0)
        ),
        h + 4,
        4,
    );
    n.add_at(
        "MetaData",
        format!("{}, {} bytes", pe.rva(f(8)), f(12)),
        h + 8,
        8,
    );
    n.add_at("Flags", flags(f(16) as u64, CLR_FLAGS), h + 16, 4);
    let entry = f(20);
    for (name, k) in [
        ("Resources", 24),
        ("StrongNameSignature", 32),
        ("CodeManagerTable", 40),
        ("VTableFixups", 48),
        ("ExportAddressTableJumps", 56),
        ("ManagedNativeHeader", 64),
    ] {
        n.add_at(name, format!("{}, {} bytes", hex(f(k)), f(k + 4)), h + k, 8);
    }
    let Some(moff) = pe.off(f(8)) else {
        n.warn("Metadata", "outside the file");
        return n;
    };
    let msize = f(12) as usize;
    let (meta_node, meta) = metadata(pe, moff, msize);
    let entry_name = if f(16) & 0x10 != 0 {
        format!("native code at {}", pe.rva(entry))
    } else {
        match &meta {
            Some(m) if entry != 0 => format!("0x{entry:08x} ({})", m.token(entry)),
            _ => hex(entry),
        }
    };
    n.add_at("EntryPointToken", entry_name, h + 20, 4);
    n.push(meta_node);
    if let Some(m) = &meta {
        n.value = format!(
            ".NET assembly{}",
            if m.rows[0x20] > 0 {
                format!(" {}", m.string(m.get(0x20, 1, 7).unwrap_or(0)))
            } else {
                String::new()
            }
        );
        n.push(methods(pe, m));
    }
    n
}

fn metadata<'a>(pe: &Pe<'a>, at: usize, size: usize) -> (Node, Option<Meta<'a>>) {
    let b = pe.b;
    let mut n = Node::field("Metadata", "").at(at, size);
    // The metadata signature, which `repx id` looks for; never spelled out.
    const BSJB: u64 = super::masked(&[0x42, 0x53, 0x4a, 0x42]);
    if !super::has_magic(b, at, BSJB, 4) {
        n.warn("Signature", "not the metadata signature");
        return (n, None);
    }
    let vlen = le32(b, at + 12).unwrap_or(0) as usize;
    let version = cstr(b, at + 16, vlen.min(256)).unwrap_or_default();
    n.value = version.clone();
    n.add_at(
        "Signature",
        format!("0x{:08x}", le32(b, at).unwrap_or(0)),
        at,
        4,
    );
    n.add(
        "Version",
        format!(
            "{}.{}",
            le16(b, at + 4).unwrap_or(0),
            le16(b, at + 6).unwrap_or(0)
        ),
    );
    n.add_at("Runtime", version, at + 16, vlen);
    let sh = at + 16 + vlen;
    let count = le16(b, sh + 2).unwrap_or(0) as usize;
    let mut streams = Node::field("Streams", count.to_string());
    let mut o = sh + 4;
    let mut found: Vec<(String, usize, usize)> = Vec::new();
    for _ in 0..count.min(16) {
        let (Some(off), Some(len)) = (le32(b, o), le32(b, o + 4)) else {
            streams.warn("Stream header", "cut short");
            break;
        };
        let name = cstr(b, o + 8, 32).unwrap_or_default();
        let hdr = (8 + name.len() + 1 + 3) & !3;
        let start = at.saturating_add(off as usize);
        streams.push(Node::field(name.clone(), format!("{len} bytes")).at(start, len));
        found.push((name, start, len as usize));
        o += hdr;
    }
    n.push(streams);
    let heap = |name: &str| {
        found
            .iter()
            .find(|s| s.0 == name)
            .and_then(|&(_, s, l)| bytes(b, s, l))
    };
    let Some(tables) = heap("#~").or_else(|| heap("#-")) else {
        n.warn("Tables", "no #~ stream");
        return (n, None);
    };
    let tstart = found
        .iter()
        .find(|s| s.0 == "#~" || s.0 == "#-")
        .map_or(0, |s| s.1);
    let hs = tables.get(6).copied().unwrap_or(0);
    let valid = le64(tables, 8).unwrap_or(0);
    let mut m = Meta {
        b,
        strings: heap("#Strings"),
        blob: heap("#Blob"),
        us: heap("#US"),
        guids: heap("#GUID"),
        rows: [0; 64],
        at: [(0, 0); 64],
        wide_str: hs & 1 != 0,
        wide_guid: hs & 2 != 0,
        wide_blob: hs & 4 != 0,
        field_starts: Vec::new(),
        method_starts: Vec::new(),
    };
    let mut p = 24;
    for (t, rows) in m.rows.iter_mut().enumerate() {
        if valid >> t & 1 == 1 {
            *rows = le32(tables, p).unwrap_or(0);
            p += 4;
        }
    }
    if hs & 0x40 != 0 {
        p += 4;
    }
    let mut tn = Node::field(
        "Tables",
        format!(
            "{} present, heaps {}",
            valid.count_ones(),
            if hs & 7 == 0 { "small" } else { "large" }
        ),
    )
    .at(tstart, tables.len());
    tn.add(
        "Schema",
        format!(
            "{}.{}",
            tables.get(4).copied().unwrap_or(0),
            tables.get(5).copied().unwrap_or(0)
        ),
    );
    let mut cursor = tstart + p;
    for t in 0..64 {
        if m.rows[t] == 0 {
            continue;
        }
        let Some((name, cols)) = schema(t) else {
            tn.warn(
                format!("Table 0x{t:02x}"),
                "unknown to ECMA-335; the tables after it can't be placed",
            );
            break;
        };
        let size: usize = cols.iter().map(|&c| m.col_size(c)).sum();
        m.at[t] = (cursor, size);
        let total = size.saturating_mul(m.rows[t] as usize);
        cursor = cursor.saturating_add(total);
        let _ = name;
    }
    if cursor > b.len() {
        tn.warn("Rows", "the tables run past the end of the file");
    }
    // Only rows that are in the file are read. Counts placed the tables
    // above; from here on they are what can be read.
    let placed = m.rows;
    for (rows, &(start, size)) in m.rows.iter_mut().zip(&m.at) {
        if let Some(fit) = b.len().saturating_sub(start).checked_div(size) {
            *rows = (*rows).min(fit.min(u32::MAX as usize) as u32);
        }
    }
    // Member lists are sorted by owner; keep them monotonic so a binary
    // search stays meaningful on damaged files.
    let mut last = (0, 0);
    for r in 1..=m.rows[2].min(1_000_000) {
        last.0 = m.get(2, r, 4).unwrap_or(0).max(last.0);
        last.1 = m.get(2, r, 5).unwrap_or(0).max(last.1);
        m.field_starts.push(last.0);
        m.method_starts.push(last.1);
    }
    for t in 0..64 {
        if placed[t] == 0 {
            continue;
        }
        let Some((name, _)) = schema(t) else { break };
        let (start, size) = m.at[t];
        let mut node = Node::field(name, format!("{} rows", placed[t]))
            .at(start, size.saturating_mul(placed[t] as usize));
        if placed[t] != m.rows[t] {
            node.warn("Rows", format!("only {} are in the file", m.rows[t]));
        }
        rows(&m, t, &mut node);
        tn.push(node);
    }
    n.push(tn);
    if let Some(us) = m.us {
        let mut u = Node::field("#US", "");
        let mut at = 1;
        let mut k = 0;
        while at < us.len() && k < MAX_ITEMS {
            let start = at;
            let Some(len) = compressed(us, &mut at) else {
                break;
            };
            if len == 0 {
                continue;
            }
            if let Some(s) = m.user_string(start as u32) {
                u.add(format!("0x{:x}", 0x7000_0000 | start), printable(&s));
            }
            at += len as usize;
            k += 1;
        }
        u.value = format!("{k} strings");
        n.push(u);
    }
    if let Some(g) = m.guids {
        let mut gn = Node::field("#GUID", format!("{} GUIDs", g.len() / 16));
        for i in 0..(g.len() / 16).min(64) {
            gn.add((i + 1).to_string(), guid(g, i * 16).unwrap_or_default());
        }
        n.push(gn);
    }
    (n, Some(m))
}

fn version4(m: &Meta, t: usize, r: u32, first: usize) -> String {
    (0..4)
        .map(|k| m.get(t, r, first + k).unwrap_or(0).to_string())
        .collect::<Vec<_>>()
        .join(".")
}

/// The rows of the tables an analyst reads; others are counted.
fn rows(m: &Meta, t: usize, out: &mut Node) {
    let n = m.rows[t].min(MAX_ITEMS as u32);
    for r in 1..=n {
        let g = |c| m.get(t, r, c).unwrap_or(0);
        let row = match t {
            0x00 => Node::field(m.string(g(1)), format!("MVID {}", m.guid(g(2)))),
            0x01 => {
                let scope = m
                    .coded(Coded::ResolutionScope, g(0))
                    .map(|(t, r)| match t {
                        0x23 => format!("in {}", m.string(m.get(0x23, r, 6).unwrap_or(0))),
                        0x01 => format!("nested in {}", m.type_name(1, r)),
                        0x1a => format!("in module {}", m.string(m.get(0x1a, r, 0).unwrap_or(0))),
                        _ => "in this module".into(),
                    })
                    .unwrap_or_default();
                Node::field(m.type_name(1, r), scope)
            }
            0x02 => {
                let ext = m
                    .coded(Coded::TypeDefOrRef, g(3))
                    .filter(|&(_, r)| r != 0)
                    .map(|(t, r)| format!(", extends {}", m.type_name(t, r)))
                    .unwrap_or_default();
                let mut node = Node::field(m.type_name(2, r), format!("flags 0x{:x}{ext}", g(0)));
                let end = |col: usize, table: usize| {
                    m.get(2, r + 1, col)
                        .unwrap_or(m.rows[table] + 1)
                        .min(m.rows[table] + 1)
                };
                let (f0, m0) = (g(4).max(1), g(5).max(1));
                for f in f0..end(4, 4) {
                    node.add("field", m.string(m.get(4, f, 1).unwrap_or(0)));
                }
                for k in m0..end(5, 6) {
                    node.add("method", m.string(m.get(6, k, 3).unwrap_or(0)));
                }
                node
            }
            0x04 => {
                let sig = m
                    .blob(g(2))
                    .map(|s| {
                        let mut at = 1;
                        m.sig_type(s, &mut at, 0)
                    })
                    .unwrap_or_default();
                Node::field(
                    m.token(0x0400_0000 | r),
                    format!("{sig}, flags 0x{:x}", g(0)),
                )
            }
            0x06 => {
                let sig = m.blob(g(4)).map(|s| m.method_sig(s)).unwrap_or_default();
                Node::field(
                    m.token(0x0600_0000 | r),
                    format!("{sig}, RVA 0x{:x}, flags 0x{:x}", g(0), g(2)),
                )
            }
            0x08 => Node::field(
                m.string(g(2)),
                format!("parameter {}, flags 0x{:x}", g(1), g(0)),
            ),
            0x0a => {
                let sig = m
                    .blob(g(2))
                    .map(|s| {
                        if s.first() == Some(&6) {
                            let mut at = 1;
                            m.sig_type(s, &mut at, 0)
                        } else {
                            m.method_sig(s)
                        }
                    })
                    .unwrap_or_default();
                Node::field(m.token(0x0a00_0000 | r), sig)
            }
            0x11 => Node::field(
                format!("0x{:08x}", 0x1100_0000 | r),
                m.blob(g(0))
                    .map(|s| super::hexdump(s, 16))
                    .unwrap_or_default(),
            ),
            0x1a => Node::field(m.string(g(0)), ""),
            0x1c => {
                let target = m
                    .coded(Coded::MemberForwarded, g(1))
                    .map(|(t, r)| m.token((t as u32) << 24 | r))
                    .unwrap_or_default();
                Node::field(
                    target,
                    format!(
                        "P/Invoke {}!{}",
                        m.string(m.get(0x1a, g(3), 0).unwrap_or(0)),
                        m.string(g(2))
                    ),
                )
            }
            0x20 => Node::field(
                m.string(g(7)),
                format!(
                    "version {}, hash algorithm 0x{:x}",
                    version4(m, t, r, 1),
                    g(0)
                ),
            ),
            0x23 => {
                let token = m
                    .blob(g(5))
                    .map(|b| b.iter().map(|x| format!("{x:02x}")).collect::<String>())
                    .unwrap_or_default();
                Node::field(
                    m.string(g(6)),
                    format!(
                        "version {}{}",
                        version4(m, t, r, 0),
                        if token.is_empty() {
                            String::new()
                        } else {
                            format!(", public key token {token}")
                        }
                    ),
                )
            }
            0x28 => Node::field(m.string(g(2)), format!("offset 0x{:x}", g(0))),
            0x26 => Node::field(m.string(g(1)), format!("flags 0x{:x}", g(0))),
            0x27 => Node::field(
                {
                    let ns = m.string(g(3));
                    let name = m.string(g(2));
                    if ns.is_empty() {
                        name
                    } else {
                        format!("{ns}.{name}")
                    }
                },
                "exported type",
            ),
            0x2a => Node::field(m.string(g(3)), format!("generic parameter {}", g(0))),
            _ => continue,
        };
        out.push(row);
    }
    out.capped(m.rows[t] as usize);
}

/// Every method's body: header, locals, exception clauses and IL.
fn methods(pe: &Pe, m: &Meta) -> Node {
    let mut n = Node::field("Method bodies", "");
    let mut count = 0;
    for r in 1..=m.rows[6].min(MAX_ITEMS as u32) {
        let rva = m.get(6, r, 0).unwrap_or(0);
        let impl_flags = m.get(6, r, 1).unwrap_or(0);
        if rva == 0 || impl_flags & 3 != 0 {
            continue; // abstract, extern or native
        }
        let name = m.token(0x0600_0000 | r);
        match pe.off(rva) {
            Some(o) => {
                let mut x = body(pe.b, o, m);
                x.name = name;
                n.push(x);
            }
            None => n.warn(name, format!("body at RVA 0x{rva:x} is outside the file")),
        }
        count += 1;
    }
    n.value = format!("{count} methods");
    n
}

fn body(b: &[u8], o: usize, m: &Meta) -> Node {
    let Some(&first) = b.get(o) else {
        return Node::problem("Body", "outside the file");
    };
    let mut n = Node::new("Body");
    let (code_at, code_size);
    if first & 3 == 2 {
        code_at = o + 1;
        code_size = (first >> 2) as usize;
        n.add("Header", "tiny");
        n.add("Max stack", "8");
        n = n.at(o, 1 + code_size);
    } else if first & 3 == 3 {
        let fl = le16(b, o).unwrap_or(0);
        let hsize = (fl >> 12) as usize * 4;
        code_size = le32(b, o + 4).unwrap_or(0) as usize;
        code_at = o + hsize.max(12);
        n.add(
            "Header",
            format!("fat, {hsize} bytes, flags 0x{:x}", fl & 0xfff),
        );
        n.add("Max stack", le16(b, o + 2).unwrap_or(0).to_string());
        let locals = le32(b, o + 8).unwrap_or(0);
        if locals != 0 {
            let sig = m
                .get(0x11, locals & 0xff_ffff, 0)
                .and_then(|i| m.blob(i))
                .map(|s| {
                    let mut at = 1;
                    let k = compressed(s, &mut at).unwrap_or(0).min(256);
                    (0..k)
                        .map(|_| m.sig_type(s, &mut at, 0))
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            n.add(
                "Locals",
                format!(
                    "0x{locals:08x}{}{}",
                    if fl & 0x10 != 0 { ", zeroed" } else { "" },
                    if sig.is_empty() {
                        String::new()
                    } else {
                        format!(": {sig}")
                    }
                ),
            );
        }
        n = n.at(o, code_at - o + code_size);
        if fl & 8 != 0 {
            sections(b, (code_at + code_size + 3) & !3, &mut n);
        }
    } else {
        return Node::problem("Body", format!("unknown header byte 0x{first:02x}"));
    }
    n.value = format!(
        "{} header, {code_size} bytes of IL",
        if first & 3 == 2 { "tiny" } else { "fat" }
    );
    n.add("Code size", format!("{code_size} bytes"));
    match bytes(b, code_at, code_size) {
        Some(code) => {
            let lines = disassemble(code, m);
            n.push(
                Node::field("IL", format!("{} instructions", lines.len())).text(lines.join("\n")),
            );
        }
        None => n.warn("IL", "runs past the end of the file"),
    }
    n
}

/// The extra sections after a fat body: exception clauses.
fn sections(b: &[u8], mut at: usize, n: &mut Node) {
    for _ in 0..16 {
        let Some(&kind) = b.get(at) else {
            n.warn("Exception clauses", "cut short");
            return;
        };
        let fat = kind & 0x40 != 0;
        let size = if fat {
            (le32(b, at).unwrap_or(0) >> 8) as usize
        } else {
            b.get(at + 1).copied().unwrap_or(0) as usize
        };
        if kind & 1 != 0 {
            let each = if fat { 24 } else { 12 };
            let count = size.saturating_sub(4) / each;
            let mut c = Node::field("Exception clauses", count.to_string()).at(at, size);
            for i in 0..count.min(256) {
                let e = at + 4 + i * each;
                let (fl, toff, tlen, hoff, hlen, extra) = if fat {
                    let g = |k: usize| le32(b, e + 4 * k).unwrap_or(0);
                    (g(0), g(1), g(2), g(3), g(4), g(5))
                } else {
                    (
                        le16(b, e).unwrap_or(0) as u32,
                        le16(b, e + 2).unwrap_or(0) as u32,
                        b.get(e + 4).copied().unwrap_or(0) as u32,
                        le16(b, e + 5).unwrap_or(0) as u32,
                        b.get(e + 7).copied().unwrap_or(0) as u32,
                        le32(b, e + 8).unwrap_or(0),
                    )
                };
                let kind = match fl {
                    0 => format!("catch 0x{extra:08x}"),
                    1 => format!("filter at IL_{extra:04x}"),
                    2 => "finally".into(),
                    4 => "fault".into(),
                    x => format!("kind {x}"),
                };
                c.push(Node::field(
                    kind,
                    format!(
                        "try IL_{toff:04x}..IL_{:04x}, handler IL_{hoff:04x}..IL_{:04x}",
                        toff.wrapping_add(tlen),
                        hoff.wrapping_add(hlen)
                    ),
                ));
            }
            n.push(c);
        }
        if kind & 0x80 == 0 || size == 0 {
            return;
        }
        at = (at + size + 3) & !3;
    }
}

#[derive(Clone, Copy)]
enum Op {
    None,
    I8,
    U8,
    U16,
    I32,
    I64,
    R4,
    R8,
    Tok,
    Br8,
    Br32,
    Switch,
}

fn opcode(two: bool, c: u8) -> Option<(&'static str, Op)> {
    use Op::*;
    if two {
        return Some(match c {
            0x00 => ("arglist", None),
            0x01 => ("ceq", None),
            0x02 => ("cgt", None),
            0x03 => ("cgt.un", None),
            0x04 => ("clt", None),
            0x05 => ("clt.un", None),
            0x06 => ("ldftn", Tok),
            0x07 => ("ldvirtftn", Tok),
            0x09 => ("ldarg", U16),
            0x0a => ("ldarga", U16),
            0x0b => ("starg", U16),
            0x0c => ("ldloc", U16),
            0x0d => ("ldloca", U16),
            0x0e => ("stloc", U16),
            0x0f => ("localloc", None),
            0x11 => ("endfilter", None),
            0x12 => ("unaligned.", U8),
            0x13 => ("volatile.", None),
            0x14 => ("tail.", None),
            0x15 => ("initobj", Tok),
            0x16 => ("constrained.", Tok),
            0x17 => ("cpblk", None),
            0x18 => ("initblk", None),
            0x19 => ("no.", U8),
            0x1a => ("rethrow", None),
            0x1c => ("sizeof", Tok),
            0x1d => ("refanytype", None),
            0x1e => ("readonly.", None),
            _ => return Option::None,
        });
    }
    const SIMPLE: [&str; 0x2b] = [
        "nop",
        "break",
        "ldarg.0",
        "ldarg.1",
        "ldarg.2",
        "ldarg.3",
        "ldloc.0",
        "ldloc.1",
        "ldloc.2",
        "ldloc.3",
        "stloc.0",
        "stloc.1",
        "stloc.2",
        "stloc.3",
        "ldarg.s",
        "ldarga.s",
        "starg.s",
        "ldloc.s",
        "ldloca.s",
        "stloc.s",
        "ldnull",
        "ldc.i4.m1",
        "ldc.i4.0",
        "ldc.i4.1",
        "ldc.i4.2",
        "ldc.i4.3",
        "ldc.i4.4",
        "ldc.i4.5",
        "ldc.i4.6",
        "ldc.i4.7",
        "ldc.i4.8",
        "ldc.i4.s",
        "ldc.i4",
        "ldc.i8",
        "ldc.r4",
        "ldc.r8",
        "",
        "dup",
        "pop",
        "jmp",
        "call",
        "calli",
        "ret",
    ];
    const BR: [&str; 13] = [
        "br", "brfalse", "brtrue", "beq", "bge", "bgt", "ble", "blt", "bne.un", "bge.un", "bgt.un",
        "ble.un", "blt.un",
    ];
    const SHORT_BR: [&str; 13] = [
        "br.s",
        "brfalse.s",
        "brtrue.s",
        "beq.s",
        "bge.s",
        "bgt.s",
        "ble.s",
        "blt.s",
        "bne.un.s",
        "bge.un.s",
        "bgt.un.s",
        "ble.un.s",
        "blt.un.s",
    ];
    const MID: [&str; 0x2a] = [
        "ldind.i1",
        "ldind.u1",
        "ldind.i2",
        "ldind.u2",
        "ldind.i4",
        "ldind.u4",
        "ldind.i8",
        "ldind.i",
        "ldind.r4",
        "ldind.r8",
        "ldind.ref",
        "stind.ref",
        "stind.i1",
        "stind.i2",
        "stind.i4",
        "stind.i8",
        "stind.r4",
        "stind.r8",
        "add",
        "sub",
        "mul",
        "div",
        "div.un",
        "rem",
        "rem.un",
        "and",
        "or",
        "xor",
        "shl",
        "shr",
        "shr.un",
        "neg",
        "not",
        "conv.i1",
        "conv.i2",
        "conv.i4",
        "conv.i8",
        "conv.r4",
        "conv.r8",
        "conv.u4",
        "conv.u8",
        "callvirt",
    ];
    Some(match c {
        0x24 => return Option::None,
        0x0e..=0x13 => (SIMPLE[c as usize], U8),
        0x1f => ("ldc.i4.s", I8),
        0x20 => ("ldc.i4", I32),
        0x21 => ("ldc.i8", I64),
        0x22 => ("ldc.r4", R4),
        0x23 => ("ldc.r8", R8),
        0x27..=0x29 => (SIMPLE[c as usize], Tok),
        0x00..=0x2a => (SIMPLE[c as usize], None),
        0x2b..=0x37 => (SHORT_BR[(c - 0x2b) as usize], Br8),
        0x38..=0x44 => (BR[(c - 0x38) as usize], Br32),
        0x45 => ("switch", Switch),
        0x46..=0x6e => (MID[(c - 0x46) as usize], None),
        0x6f => ("callvirt", Tok),
        0x70 => ("cpobj", Tok),
        0x71 => ("ldobj", Tok),
        0x72 => ("ldstr", Tok),
        0x73 => ("newobj", Tok),
        0x74 => ("castclass", Tok),
        0x75 => ("isinst", Tok),
        0x76 => ("conv.r.un", None),
        0x79 => ("unbox", Tok),
        0x7a => ("throw", None),
        0x7b => ("ldfld", Tok),
        0x7c => ("ldflda", Tok),
        0x7d => ("stfld", Tok),
        0x7e => ("ldsfld", Tok),
        0x7f => ("ldsflda", Tok),
        0x80 => ("stsfld", Tok),
        0x81 => ("stobj", Tok),
        0x82 => ("conv.ovf.i1.un", None),
        0x83 => ("conv.ovf.i2.un", None),
        0x84 => ("conv.ovf.i4.un", None),
        0x85 => ("conv.ovf.i8.un", None),
        0x86 => ("conv.ovf.u1.un", None),
        0x87 => ("conv.ovf.u2.un", None),
        0x88 => ("conv.ovf.u4.un", None),
        0x89 => ("conv.ovf.u8.un", None),
        0x8a => ("conv.ovf.i.un", None),
        0x8b => ("conv.ovf.u.un", None),
        0x8c => ("box", Tok),
        0x8d => ("newarr", Tok),
        0x8e => ("ldlen", None),
        0x8f => ("ldelema", Tok),
        0x90 => ("ldelem.i1", None),
        0x91 => ("ldelem.u1", None),
        0x92 => ("ldelem.i2", None),
        0x93 => ("ldelem.u2", None),
        0x94 => ("ldelem.i4", None),
        0x95 => ("ldelem.u4", None),
        0x96 => ("ldelem.i8", None),
        0x97 => ("ldelem.i", None),
        0x98 => ("ldelem.r4", None),
        0x99 => ("ldelem.r8", None),
        0x9a => ("ldelem.ref", None),
        0x9b => ("stelem.i", None),
        0x9c => ("stelem.i1", None),
        0x9d => ("stelem.i2", None),
        0x9e => ("stelem.i4", None),
        0x9f => ("stelem.i8", None),
        0xa0 => ("stelem.r4", None),
        0xa1 => ("stelem.r8", None),
        0xa2 => ("stelem.ref", None),
        0xa3 => ("ldelem", Tok),
        0xa4 => ("stelem", Tok),
        0xa5 => ("unbox.any", Tok),
        0xb3 => ("conv.ovf.i1", None),
        0xb4 => ("conv.ovf.u1", None),
        0xb5 => ("conv.ovf.i2", None),
        0xb6 => ("conv.ovf.u2", None),
        0xb7 => ("conv.ovf.i4", None),
        0xb8 => ("conv.ovf.u4", None),
        0xb9 => ("conv.ovf.i8", None),
        0xba => ("conv.ovf.u8", None),
        0xc2 => ("refanyval", Tok),
        0xc3 => ("ckfinite", None),
        0xc6 => ("mkrefany", Tok),
        0xd0 => ("ldtoken", Tok),
        0xd1 => ("conv.u2", None),
        0xd2 => ("conv.u1", None),
        0xd3 => ("conv.i", None),
        0xd4 => ("conv.ovf.i", None),
        0xd5 => ("conv.ovf.u", None),
        0xd6 => ("add.ovf", None),
        0xd7 => ("add.ovf.un", None),
        0xd8 => ("mul.ovf", None),
        0xd9 => ("mul.ovf.un", None),
        0xda => ("sub.ovf", None),
        0xdb => ("sub.ovf.un", None),
        0xdc => ("endfinally", None),
        0xdd => ("leave", Br32),
        0xde => ("leave.s", Br8),
        0xdf => ("stind.i", None),
        0xe0 => ("conv.u", None),
        _ => return Option::None,
    })
}

/// CIL, one instruction a line: "IL_0000: ldstr \"Hello\"".
fn disassemble(code: &[u8], m: &Meta) -> Vec<String> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < code.len() && out.len() < 100_000 {
        let start = at;
        let two = code[at] == 0xfe;
        if two {
            at += 1;
        }
        let Some(&c) = code.get(at) else {
            out.push(format!("IL_{start:04x}: (cut short)"));
            break;
        };
        at += 1;
        let Some((name, op)) = opcode(two, c) else {
            out.push(format!("IL_{start:04x}: .byte 0x{c:02x}"));
            continue;
        };
        let need = match op {
            Op::None => 0,
            Op::I8 | Op::U8 | Op::Br8 => 1,
            Op::U16 => 2,
            Op::I32 | Op::R4 | Op::Tok | Op::Br32 | Op::Switch => 4,
            Op::I64 | Op::R8 => 8,
        };
        let Some(arg) = code.get(at..at + need) else {
            out.push(format!("IL_{start:04x}: {name} (cut short)"));
            break;
        };
        at += need;
        let operand = match op {
            Op::None => String::new(),
            Op::I8 => (arg[0] as i8).to_string(),
            Op::U8 => arg[0].to_string(),
            Op::U16 => u16::from_le_bytes([arg[0], arg[1]]).to_string(),
            Op::I32 => i32::from_le_bytes([arg[0], arg[1], arg[2], arg[3]]).to_string(),
            Op::I64 => i64::from_le_bytes(arg.try_into().unwrap_or([0; 8])).to_string(),
            Op::R4 => f32::from_le_bytes([arg[0], arg[1], arg[2], arg[3]]).to_string(),
            Op::R8 => f64::from_le_bytes(arg.try_into().unwrap_or([0; 8])).to_string(),
            Op::Tok => {
                let tok = u32::from_le_bytes([arg[0], arg[1], arg[2], arg[3]]);
                m.token(tok)
            }
            Op::Br8 => format!(
                "IL_{:04x}",
                (at as i64 + arg[0] as i8 as i64) as u64 & 0xffff_ffff
            ),
            Op::Br32 => format!(
                "IL_{:04x}",
                (at as i64 + i32::from_le_bytes([arg[0], arg[1], arg[2], arg[3]]) as i64) as u64
                    & 0xffff_ffff
            ),
            Op::Switch => {
                let n = u32::from_le_bytes([arg[0], arg[1], arg[2], arg[3]]) as usize;
                let Some(targets) = n
                    .checked_mul(4)
                    .and_then(|len| code.get(at..at.checked_add(len)?))
                else {
                    out.push(format!("IL_{start:04x}: switch (cut short)"));
                    break;
                };
                at += 4 * n;
                let list: Vec<String> = targets
                    .chunks_exact(4)
                    .map(|t| {
                        let d = i32::from_le_bytes([t[0], t[1], t[2], t[3]]) as i64;
                        format!("IL_{:04x}", (at as i64 + d) as u64 & 0xffff_ffff)
                    })
                    .collect();
                format!("({})", list.join(", "))
            }
        };
        out.push(if operand.is_empty() {
            format!("IL_{start:04x}: {name}")
        } else {
            format!("IL_{start:04x}: {name} {operand}")
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_integers_and_every_opcode_has_a_name() {
        for (bytes, v) in [
            (&[0x03][..], 3),
            (&[0x7f], 0x7f),
            (&[0x80, 0x80], 0x80),
            (&[0xbf, 0xff], 0x3fff),
            (&[0xc0, 0x00, 0x40, 0x00], 0x4000),
        ] {
            assert_eq!(compressed(bytes, &mut 0), Some(v));
        }
        assert_eq!(compressed(&[0xff], &mut 0), None);
        // 0x00..=0xe0 minus the gaps ECMA-335 leaves.
        let gaps = [
            0x24, 0x77, 0x78, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf, 0xb0,
            0xb1, 0xb2, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf, 0xc0, 0xc1, 0xc4, 0xc5, 0xc7, 0xc8, 0xc9,
            0xca, 0xcb, 0xcc, 0xcd, 0xce, 0xcf,
        ];
        for c in 0..=0xe0u8 {
            assert_eq!(opcode(false, c).is_some(), !gaps.contains(&c), "0x{c:02x}");
        }
        assert_eq!(opcode(false, 0x46).unwrap().0, "ldind.i1");
        assert_eq!(opcode(false, 0x6e).unwrap().0, "conv.u8");
        assert_eq!(opcode(true, 0x1e).unwrap().0, "readonly.");
    }
}
