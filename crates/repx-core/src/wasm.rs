//! WebAssembly: module parsing, disassembly, and call graphs.
//!
//! WebAssembly is fully specified and self-describing, so repX can do here
//! what it doesn't yet do for native code: decode every instruction. This
//! module provides
//!
//! - [`parse_module`]: sections, types, imports, functions (imported +
//!   defined, one index space), exports, start, the `name` section, and the
//!   `producers` section (which toolchain built it);
//! - [`disassemble`]: a per-function listing with file offsets, block depth,
//!   and resolved call targets;
//! - [`call_info`] / [`call_graph`]: real call edges from decoded `call`
//!   instructions (indirect calls are counted, not guessed).
//!
//! Decoding covers the MVP plus sign-extension, non-trapping float-to-int,
//! bulk memory, reference types, multi-value, tail calls, exception handling
//! (legacy `try`/`catch` and `try_table`), threads/atomics, and SIMD (every
//! immediate decoded; most SIMD ops print as `simd.0x…` rather than by name).
//! GC-proposal instructions (`0xfb` prefix) are reported and decoding of that
//! function stops — the listing says so instead of guessing.
//!
//! Every read is bounds-checked; malformed input yields notes or a partial
//! listing, never a panic.

use crate::graph::{Edge, EdgeKind, Graph, Node, NodeKind};
use crate::parse::{Perms, Program, Section, SymKind, Symbol};
use crate::{Arch, Endianness, Format, WordSize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

// ---------------------------------------------------------------------------
// LEB128 and primitive readers
// ---------------------------------------------------------------------------

/// A cursor over the module bytes; every read checks bounds.
#[derive(Clone)]
struct Rd<'a> {
    b: &'a [u8],
    p: usize,
    end: usize,
}

impl<'a> Rd<'a> {
    fn new(b: &'a [u8], p: usize, end: usize) -> Self {
        Rd {
            b,
            p,
            end: end.min(b.len()),
        }
    }

    fn eof(&self) -> bool {
        self.p >= self.end
    }

    fn u8(&mut self) -> Option<u8> {
        if self.p >= self.end {
            return None;
        }
        let v = self.b[self.p];
        self.p += 1;
        Some(v)
    }

    fn bytes(&mut self, n: usize) -> Option<&'a [u8]> {
        let e = self.p.checked_add(n)?;
        if e > self.end {
            return None;
        }
        let s = &self.b[self.p..e];
        self.p = e;
        Some(s)
    }

    fn uleb(&mut self, max_bits: u32) -> Option<u64> {
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = self.u8()?;
            if shift >= 64 {
                return None;
            }
            result |= u64::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
            if shift >= max_bits + 7 {
                return None; // overlong encoding
            }
        }
        Some(result)
    }

    fn u32(&mut self) -> Option<u32> {
        self.uleb(32).and_then(|v| u32::try_from(v).ok())
    }

    fn sleb(&mut self, bits: u32) -> Option<i64> {
        let mut result = 0i64;
        let mut shift = 0u32;
        let mut byte;
        loop {
            byte = self.u8()?;
            if shift < 64 {
                result |= i64::from(byte & 0x7f) << shift;
            }
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
            if shift >= bits + 7 {
                return None;
            }
        }
        if shift < 64 && byte & 0x40 != 0 {
            result |= -1i64 << shift;
        }
        Some(result)
    }

    fn name(&mut self) -> Option<String> {
        let n = self.u32()? as usize;
        Some(String::from_utf8_lossy(self.bytes(n)?).into_owned())
    }
}

// ---------------------------------------------------------------------------
// Module model
// ---------------------------------------------------------------------------

/// A value type, printed in WAT spelling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValType {
    I32,
    I64,
    F32,
    F64,
    V128,
    FuncRef,
    ExternRef,
    /// `(ref null? ht)` or another reference type.
    Ref(String),
}

impl std::fmt::Display for ValType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ValType::I32 => f.write_str("i32"),
            ValType::I64 => f.write_str("i64"),
            ValType::F32 => f.write_str("f32"),
            ValType::F64 => f.write_str("f64"),
            ValType::V128 => f.write_str("v128"),
            ValType::FuncRef => f.write_str("funcref"),
            ValType::ExternRef => f.write_str("externref"),
            ValType::Ref(s) => f.write_str(s),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FuncType {
    pub params: Vec<ValType>,
    pub results: Vec<ValType>,
}

impl FuncType {
    /// `(param i32 i32) (result i32)`, omitting empty parts.
    pub fn signature(&self) -> String {
        let mut s = String::new();
        if !self.params.is_empty() {
            let _ = write!(s, "(param {})", join(&self.params));
        }
        if !self.results.is_empty() {
            if !s.is_empty() {
                s.push(' ');
            }
            let _ = write!(s, "(result {})", join(&self.results));
        }
        s
    }
}

fn join(v: &[ValType]) -> String {
    v.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ")
}

/// One function in the module's index space (imports first).
#[derive(Clone, Debug)]
pub struct Func {
    pub index: u32,
    pub type_index: Option<u32>,
    /// From the `name` section, if present.
    pub name: Option<String>,
    /// `(module, field)` for imported functions.
    pub import: Option<(String, String)>,
    /// Export names that refer to this function.
    pub exports: Vec<String>,
    /// For defined functions: (body start offset, body length) in the file,
    /// where the body starts with its locals vector.
    pub body: Option<(usize, usize)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExternKind {
    Func,
    Table,
    Memory,
    Global,
    Tag,
    Other(u8),
}

impl ExternKind {
    fn from(b: u8) -> Self {
        match b {
            0 => ExternKind::Func,
            1 => ExternKind::Table,
            2 => ExternKind::Memory,
            3 => ExternKind::Global,
            4 => ExternKind::Tag,
            o => ExternKind::Other(o),
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            ExternKind::Func => "func",
            ExternKind::Table => "table",
            ExternKind::Memory => "memory",
            ExternKind::Global => "global",
            ExternKind::Tag => "tag",
            ExternKind::Other(_) => "other",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Import {
    pub module: String,
    pub field: String,
    pub kind: ExternKind,
}

#[derive(Clone, Debug)]
pub struct Export {
    pub name: String,
    pub kind: ExternKind,
    pub index: u32,
}

/// A section: id, display name, payload offset and size in the file.
#[derive(Clone, Debug)]
pub struct SectionInfo {
    pub id: u8,
    pub name: String,
    pub offset: usize,
    pub size: usize,
}

#[derive(Clone, Debug, Default)]
pub struct Module {
    pub version: u32,
    pub sections: Vec<SectionInfo>,
    pub types: Vec<FuncType>,
    pub imports: Vec<Import>,
    pub funcs: Vec<Func>,
    pub exports: Vec<Export>,
    pub start: Option<u32>,
    pub tables: u32,
    pub memories: u32,
    pub memory64: bool,
    pub shared_memory: bool,
    pub globals: u32,
    pub data_segments: u32,
    pub elements: u32,
    pub tags: u32,
    pub module_name: Option<String>,
    /// `producers` section: (field, [(name, version)]) — e.g. language Rust,
    /// processed-by rustc / wasm-bindgen / clang.
    pub producers: Vec<(String, Vec<(String, String)>)>,
    pub notes: Vec<String>,
}

impl Module {
    pub fn imported_funcs(&self) -> usize {
        self.funcs.iter().filter(|f| f.import.is_some()).count()
    }

    /// Best display name: name section, then import, then export, then index.
    pub fn func_name(&self, index: u32) -> String {
        match self.funcs.get(index as usize) {
            Some(f) => {
                if let Some(n) = &f.name {
                    n.clone()
                } else if let Some((m, n)) = &f.import {
                    format!("{m}.{n}")
                } else if let Some(e) = f.exports.first() {
                    e.clone()
                } else {
                    format!("func{index}")
                }
            }
            None => format!("func{index}"),
        }
    }

    /// Resolve a function by index (`"12"`), name, or export name.
    pub fn find_func(&self, q: &str) -> Option<u32> {
        if let Ok(i) = q.parse::<u32>() {
            return ((i as usize) < self.funcs.len()).then_some(i);
        }
        self.funcs
            .iter()
            .find(|f| self.func_name(f.index) == q || f.exports.iter().any(|e| e == q))
            .map(|f| f.index)
    }

    pub fn func_type(&self, index: u32) -> Option<&FuncType> {
        let f = self.funcs.get(index as usize)?;
        self.types.get(f.type_index? as usize)
    }
}

const SECTION_NAMES: [&str; 14] = [
    "custom",
    "type",
    "import",
    "function",
    "table",
    "memory",
    "global",
    "export",
    "start",
    "element",
    "code",
    "data",
    "datacount",
    "tag",
];

/// Parse a WebAssembly binary module. Errors only if it isn't one; damage
/// further in yields notes and whatever was readable.
pub fn parse_module(b: &[u8]) -> Result<Module, String> {
    if b.len() < 8 || &b[..4] != b"\0asm" {
        return Err("not a WebAssembly module (missing \\0asm magic)".into());
    }
    let version = u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
    if version != 1 {
        return Err(format!(
            "WebAssembly binary version {version} (component model or unknown) is not supported"
        ));
    }
    let mut m = Module {
        version,
        ..Default::default()
    };
    let mut func_types: Vec<u32> = Vec::new();
    let mut bodies: Vec<(usize, usize)> = Vec::new();
    let mut names: BTreeMap<u32, String> = BTreeMap::new();

    let mut r = Rd::new(b, 8, b.len());
    while !r.eof() {
        let Some(id) = r.u8() else { break };
        let Some(size) = r.u32() else {
            m.notes.push("truncated section header".into());
            break;
        };
        let start = r.p;
        let end = match start.checked_add(size as usize) {
            Some(e) if e <= b.len() => e,
            _ => {
                m.notes
                    .push(format!("section {id} at 0x{start:x} runs past end of file"));
                break;
            }
        };
        let mut s = Rd::new(b, start, end);
        let mut name = SECTION_NAMES
            .get(id as usize)
            .map(|n| n.to_string())
            .unwrap_or_else(|| format!("section{id}"));
        let ok = match id {
            0 => {
                let custom = s.name().unwrap_or_default();
                name = format!("custom:{custom}");
                match custom.as_str() {
                    "name" => parse_names(&mut s, &mut names, &mut m),
                    "producers" => parse_producers(&mut s, &mut m),
                    _ => Some(()),
                }
            }
            1 => parse_types(&mut s, &mut m),
            2 => parse_imports(&mut s, &mut m, &mut func_types),
            // Defined functions' type indices, appended after the imported
            // functions' (the import section precedes this one).
            3 => (|| {
                for _ in 0..s.u32()? {
                    func_types.push(s.u32()?);
                }
                Some(())
            })(),
            4 => s.u32().map(|n| m.tables += n),
            5 => parse_memories(&mut s, &mut m),
            6 => s.u32().map(|n| m.globals += n),
            7 => parse_exports(&mut s, &mut m),
            8 => s.u32().map(|f| m.start = Some(f)),
            9 => s.u32().map(|n| m.elements = n),
            10 => (|| {
                for _ in 0..s.u32()? {
                    let len = s.u32()? as usize;
                    let at = s.p;
                    s.bytes(len)?;
                    bodies.push((at, len));
                }
                Some(())
            })(),
            11 => s.u32().map(|n| m.data_segments = n),
            12 => s.u32().map(|_| ()),
            13 => s.u32().map(|n| m.tags = n),
            _ => Some(()),
        };
        if ok.is_none() {
            m.notes.push(format!(
                "{name} section at 0x{start:x} is malformed; partially decoded"
            ));
        }
        m.sections.push(SectionInfo {
            id,
            name,
            offset: start,
            size: size as usize,
        });
        r.p = end;
    }

    // One function index space: imports first, then defined functions.
    let imported = m
        .imports
        .iter()
        .filter(|i| i.kind == ExternKind::Func)
        .count();
    let defined_types = &func_types[imported.min(func_types.len())..];
    if bodies.len() != defined_types.len() {
        m.notes.push(format!(
            "function section declares {} bodies, code section has {}",
            defined_types.len(),
            bodies.len()
        ));
    }
    let mut idx = 0u32;
    for i in m.imports.iter().filter(|i| i.kind == ExternKind::Func) {
        m.funcs.push(Func {
            index: idx,
            type_index: func_types.get(idx as usize).copied(),
            name: None,
            import: Some((i.module.clone(), i.field.clone())),
            exports: Vec::new(),
            body: None,
        });
        idx += 1;
    }
    for (k, t) in defined_types.iter().enumerate() {
        m.funcs.push(Func {
            index: idx,
            type_index: Some(*t),
            name: None,
            import: None,
            exports: Vec::new(),
            body: bodies.get(k).copied(),
        });
        idx += 1;
    }
    for (i, n) in names {
        if let Some(f) = m.funcs.get_mut(i as usize) {
            f.name = Some(n);
        }
    }
    for e in &m.exports {
        if e.kind == ExternKind::Func {
            if let Some(f) = m.funcs.get_mut(e.index as usize) {
                f.exports.push(e.name.clone());
            }
        }
    }
    Ok(m)
}

fn valtype(s: &mut Rd) -> Option<ValType> {
    Some(match s.u8()? {
        0x7f => ValType::I32,
        0x7e => ValType::I64,
        0x7d => ValType::F32,
        0x7c => ValType::F64,
        0x7b => ValType::V128,
        0x70 => ValType::FuncRef,
        0x6f => ValType::ExternRef,
        b @ (0x64 | 0x63) => {
            let ht = s.sleb(33)?;
            ValType::Ref(format!(
                "(ref{} {})",
                if b == 0x63 { " null" } else { "" },
                heap_type(ht)
            ))
        }
        b @ 0x69..=0x74 => ValType::Ref(heap_type(i64::from(b) - 0x80).to_string() + "ref"),
        _ => return None,
    })
}

/// Abstract heap types are negative single-byte s33 values (byte − 0x80):
/// func 0x70, extern 0x6f, any 0x6e, eq 0x6d, i31 0x6c, struct 0x6b,
/// array 0x6a, exn 0x69, none 0x71, noextern 0x72, nofunc 0x73, noexn 0x74.
fn heap_type(v: i64) -> String {
    match v {
        -0x10 => "func".into(),
        -0x11 => "extern".into(),
        -0x12 => "any".into(),
        -0x13 => "eq".into(),
        -0x14 => "i31".into(),
        -0x15 => "struct".into(),
        -0x16 => "array".into(),
        -0x17 => "exn".into(),
        -0x0f => "none".into(),
        -0x0e => "noextern".into(),
        -0x0d => "nofunc".into(),
        -0x0c => "noexn".into(),
        n if n >= 0 => format!("{n}"),
        n => format!("ht{n}"),
    }
}

fn parse_types(s: &mut Rd, m: &mut Module) -> Option<()> {
    for _ in 0..s.u32()? {
        if s.u8()? != 0x60 {
            m.notes.push(
                "type section uses GC-proposal types; later function types not decoded".into(),
            );
            return Some(());
        }
        let mut t = FuncType::default();
        for _ in 0..s.u32()? {
            t.params.push(valtype(s)?);
        }
        for _ in 0..s.u32()? {
            t.results.push(valtype(s)?);
        }
        m.types.push(t);
    }
    Some(())
}

fn limits(s: &mut Rd) -> Option<(bool, bool)> {
    let flags = s.u8()?;
    let is64 = flags & 0x04 != 0;
    let bits = if is64 { 64 } else { 32 };
    s.uleb(bits)?;
    if flags & 0x01 != 0 {
        s.uleb(bits)?;
    }
    Some((is64, flags & 0x02 != 0))
}

fn parse_imports(s: &mut Rd, m: &mut Module, func_types: &mut Vec<u32>) -> Option<()> {
    for _ in 0..s.u32()? {
        let module = s.name()?;
        let field = s.name()?;
        let kind = ExternKind::from(s.u8()?);
        match kind {
            ExternKind::Func => func_types.push(s.u32()?),
            ExternKind::Table => {
                valtype(s)?;
                limits(s)?;
                m.tables += 1;
            }
            ExternKind::Memory => {
                let (is64, shared) = limits(s)?;
                m.memory64 |= is64;
                m.shared_memory |= shared;
                m.memories += 1;
            }
            ExternKind::Global => {
                valtype(s)?;
                s.u8()?;
                m.globals += 1;
            }
            ExternKind::Tag => {
                s.u8()?;
                s.u32()?;
                m.tags += 1;
            }
            ExternKind::Other(_) => return None,
        }
        m.imports.push(Import {
            module,
            field,
            kind,
        });
    }
    Some(())
}

fn parse_memories(s: &mut Rd, m: &mut Module) -> Option<()> {
    for _ in 0..s.u32()? {
        let (is64, shared) = limits(s)?;
        m.memory64 |= is64;
        m.shared_memory |= shared;
        m.memories += 1;
    }
    Some(())
}

fn parse_exports(s: &mut Rd, m: &mut Module) -> Option<()> {
    for _ in 0..s.u32()? {
        let name = s.name()?;
        let kind = ExternKind::from(s.u8()?);
        let index = s.u32()?;
        m.exports.push(Export { name, kind, index });
    }
    Some(())
}

fn parse_names(s: &mut Rd, names: &mut BTreeMap<u32, String>, m: &mut Module) -> Option<()> {
    while !s.eof() {
        let id = s.u8()?;
        let len = s.u32()? as usize;
        let start = s.p;
        let mut sub = Rd::new(s.b, start, start.checked_add(len)?);
        match id {
            0 => m.module_name = sub.name(),
            1 => {
                for _ in 0..sub.u32()? {
                    let i = sub.u32()?;
                    let n = sub.name()?;
                    names.insert(i, n);
                }
            }
            _ => {}
        }
        s.bytes(len)?;
    }
    Some(())
}

fn parse_producers(s: &mut Rd, m: &mut Module) -> Option<()> {
    for _ in 0..s.u32()? {
        let field = s.name()?;
        let mut vals = Vec::new();
        for _ in 0..s.u32()? {
            let n = s.name()?;
            let v = s.name()?;
            vals.push((n, v));
        }
        m.producers.push((field, vals));
    }
    Some(())
}

// ---------------------------------------------------------------------------
// Instruction decoding
// ---------------------------------------------------------------------------

#[rustfmt::skip]
const NUMERIC: [&str; 128] = [
    "i32.eqz", "i32.eq", "i32.ne", "i32.lt_s", "i32.lt_u", "i32.gt_s", "i32.gt_u", "i32.le_s", "i32.le_u", "i32.ge_s", "i32.ge_u",
    "i64.eqz", "i64.eq", "i64.ne", "i64.lt_s", "i64.lt_u", "i64.gt_s", "i64.gt_u", "i64.le_s", "i64.le_u", "i64.ge_s", "i64.ge_u",
    "f32.eq", "f32.ne", "f32.lt", "f32.gt", "f32.le", "f32.ge",
    "f64.eq", "f64.ne", "f64.lt", "f64.gt", "f64.le", "f64.ge",
    "i32.clz", "i32.ctz", "i32.popcnt", "i32.add", "i32.sub", "i32.mul", "i32.div_s", "i32.div_u", "i32.rem_s", "i32.rem_u",
    "i32.and", "i32.or", "i32.xor", "i32.shl", "i32.shr_s", "i32.shr_u", "i32.rotl", "i32.rotr",
    "i64.clz", "i64.ctz", "i64.popcnt", "i64.add", "i64.sub", "i64.mul", "i64.div_s", "i64.div_u", "i64.rem_s", "i64.rem_u",
    "i64.and", "i64.or", "i64.xor", "i64.shl", "i64.shr_s", "i64.shr_u", "i64.rotl", "i64.rotr",
    "f32.abs", "f32.neg", "f32.ceil", "f32.floor", "f32.trunc", "f32.nearest", "f32.sqrt", "f32.add", "f32.sub", "f32.mul",
    "f32.div", "f32.min", "f32.max", "f32.copysign",
    "f64.abs", "f64.neg", "f64.ceil", "f64.floor", "f64.trunc", "f64.nearest", "f64.sqrt", "f64.add", "f64.sub", "f64.mul",
    "f64.div", "f64.min", "f64.max", "f64.copysign",
    "i32.wrap_i64", "i32.trunc_f32_s", "i32.trunc_f32_u", "i32.trunc_f64_s", "i32.trunc_f64_u", "i64.extend_i32_s",
    "i64.extend_i32_u", "i64.trunc_f32_s", "i64.trunc_f32_u", "i64.trunc_f64_s", "i64.trunc_f64_u", "f32.convert_i32_s",
    "f32.convert_i32_u", "f32.convert_i64_s", "f32.convert_i64_u", "f32.demote_f64", "f64.convert_i32_s", "f64.convert_i32_u",
    "f64.convert_i64_s", "f64.convert_i64_u", "f64.promote_f32", "i32.reinterpret_f32", "i64.reinterpret_f64",
    "f32.reinterpret_i32", "f64.reinterpret_i64",
    "i32.extend8_s", "i32.extend16_s", "i64.extend8_s", "i64.extend16_s", "i64.extend32_s",
];

#[rustfmt::skip]
const MEMORY: [&str; 23] = [
    "i32.load", "i64.load", "f32.load", "f64.load", "i32.load8_s", "i32.load8_u", "i32.load16_s", "i32.load16_u",
    "i64.load8_s", "i64.load8_u", "i64.load16_s", "i64.load16_u", "i64.load32_s", "i64.load32_u",
    "i32.store", "i64.store", "f32.store", "f64.store", "i32.store8", "i32.store16", "i64.store8", "i64.store16", "i64.store32",
];

#[rustfmt::skip]
const FC: [&str; 18] = [
    "i32.trunc_sat_f32_s", "i32.trunc_sat_f32_u", "i32.trunc_sat_f64_s", "i32.trunc_sat_f64_u",
    "i64.trunc_sat_f32_s", "i64.trunc_sat_f32_u", "i64.trunc_sat_f64_s", "i64.trunc_sat_f64_u",
    "memory.init", "data.drop", "memory.copy", "memory.fill", "table.init", "elem.drop", "table.copy", "table.grow",
    "table.size", "table.fill",
];

/// What a decoded instruction does to block nesting.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Nest {
    None,
    Open,   // block, loop, if, try, try_table
    Middle, // else, catch, catch_all: printed one level out, no depth change
    Close,  // end, delegate
}

struct Decoded {
    text: String,
    nest: Nest,
    call: Option<u32>,
    indirect: bool,
}

fn memarg(s: &mut Rd) -> Option<String> {
    let align = s.u32()?;
    let mem = if align & 0x40 != 0 { s.u32()? } else { 0 };
    let offset = s.uleb(64)?;
    let mut out = String::new();
    if mem != 0 {
        let _ = write!(out, " mem={mem}");
    }
    if offset != 0 {
        let _ = write!(out, " offset=0x{offset:x}");
    }
    let _ = write!(out, " align={}", 1u64 << (align & 0x3f).min(63));
    Some(out)
}

fn blocktype(s: &mut Rd, m: &Module) -> Option<String> {
    let b = *s.b.get(s.p)?;
    if b == 0x40 {
        s.p += 1;
        return Some(String::new());
    }
    if matches!(
        b,
        0x7f | 0x7e | 0x7d | 0x7c | 0x7b | 0x70 | 0x6f | 0x64 | 0x63
    ) {
        return Some(format!(" (result {})", valtype(s)?));
    }
    let t = s.sleb(33)?;
    let sig = u32::try_from(t)
        .ok()
        .and_then(|t| m.types.get(t as usize))
        .map(|ft| ft.signature())
        .unwrap_or_default();
    Some(if sig.is_empty() {
        format!(" (type {t})")
    } else {
        format!(" (type {t}) {sig}")
    })
}

fn decode(s: &mut Rd, m: &Module) -> Result<Decoded, String> {
    let at = s.p;
    let trunc = || format!("truncated instruction at 0x{at:x}");
    let op = s.u8().ok_or_else(trunc)?;
    let mut d = Decoded {
        text: String::new(),
        nest: Nest::None,
        call: None,
        indirect: false,
    };
    let fname = |i: u32| m.func_name(i);
    let r = (|| -> Option<()> {
        d.text = match op {
            0x00 => "unreachable".into(),
            0x01 => "nop".into(),
            0x02 | 0x03 | 0x04 | 0x06 => {
                d.nest = Nest::Open;
                // 0x02 block, 0x03 loop, 0x04 if, 0x06 try (0x05 is `else`).
                let n = ["block", "loop", "if", "", "try"][(op - 2) as usize];
                format!("{n}{}", blocktype(s, m)?)
            }
            0x05 => {
                d.nest = Nest::Middle;
                "else".into()
            }
            0x07 => {
                d.nest = Nest::Middle;
                format!("catch {}", s.u32()?)
            }
            0x08 => format!("throw {}", s.u32()?),
            0x09 => format!("rethrow {}", s.u32()?),
            0x0a => "throw_ref".into(),
            0x0b => {
                d.nest = Nest::Close;
                "end".into()
            }
            0x0c => format!("br {}", s.u32()?),
            0x0d => format!("br_if {}", s.u32()?),
            0x0e => {
                let n = s.u32()?;
                let mut t = String::from("br_table");
                for i in 0..=n {
                    let l = s.u32()?;
                    if i < 24 {
                        let _ = write!(t, " {l}");
                    } else if i == 24 {
                        t.push_str(" …");
                    }
                }
                t
            }
            0x0f => "return".into(),
            0x10 | 0x12 => {
                let f = s.u32()?;
                d.call = Some(f);
                format!(
                    "{} {f} <{}>",
                    if op == 0x10 { "call" } else { "return_call" },
                    fname(f)
                )
            }
            0x11 | 0x13 => {
                let ty = s.u32()?;
                let table = s.u32()?;
                d.indirect = true;
                let sig = m
                    .types
                    .get(ty as usize)
                    .map(|t| t.signature())
                    .unwrap_or_default();
                format!(
                    "{} (type {ty}){}{}",
                    if op == 0x11 {
                        "call_indirect"
                    } else {
                        "return_call_indirect"
                    },
                    if table != 0 {
                        format!(" table={table}")
                    } else {
                        String::new()
                    },
                    if sig.is_empty() {
                        String::new()
                    } else {
                        format!(" {sig}")
                    }
                )
            }
            0x14 | 0x15 => {
                d.indirect = true;
                format!(
                    "{} (type {})",
                    if op == 0x14 {
                        "call_ref"
                    } else {
                        "return_call_ref"
                    },
                    s.u32()?
                )
            }
            0x18 => {
                d.nest = Nest::Close;
                format!("delegate {}", s.u32()?)
            }
            0x19 => {
                d.nest = Nest::Middle;
                "catch_all".into()
            }
            0x1a => "drop".into(),
            0x1b => "select".into(),
            0x1c => {
                let n = s.u32()?;
                let mut t = String::from("select (result");
                for _ in 0..n {
                    let _ = write!(t, " {}", valtype(s)?);
                }
                t.push(')');
                t
            }
            0x1f => {
                d.nest = Nest::Open;
                let bt = blocktype(s, m)?;
                let mut t = format!("try_table{bt}");
                for _ in 0..s.u32()? {
                    match s.u8()? {
                        0 => {
                            let _ = write!(t, " (catch {} {})", s.u32()?, s.u32()?);
                        }
                        1 => {
                            let _ = write!(t, " (catch_ref {} {})", s.u32()?, s.u32()?);
                        }
                        2 => {
                            let _ = write!(t, " (catch_all {})", s.u32()?);
                        }
                        3 => {
                            let _ = write!(t, " (catch_all_ref {})", s.u32()?);
                        }
                        _ => return None,
                    }
                }
                t
            }
            0x20 => format!("local.get {}", s.u32()?),
            0x21 => format!("local.set {}", s.u32()?),
            0x22 => format!("local.tee {}", s.u32()?),
            0x23 => format!("global.get {}", s.u32()?),
            0x24 => format!("global.set {}", s.u32()?),
            0x25 => format!("table.get {}", s.u32()?),
            0x26 => format!("table.set {}", s.u32()?),
            0x28..=0x3e => format!("{}{}", MEMORY[(op - 0x28) as usize], memarg(s)?),
            0x3f | 0x40 => {
                let mem = s.u32()?;
                format!(
                    "{}{}",
                    if op == 0x3f {
                        "memory.size"
                    } else {
                        "memory.grow"
                    },
                    if mem != 0 {
                        format!(" {mem}")
                    } else {
                        String::new()
                    }
                )
            }
            0x41 => format!("i32.const {}", s.sleb(32)? as i32),
            0x42 => format!("i64.const {}", s.sleb(64)?),
            0x43 => {
                let v = s.bytes(4)?;
                format!("f32.const {}", f32::from_le_bytes([v[0], v[1], v[2], v[3]]))
            }
            0x44 => {
                let v = s.bytes(8)?;
                format!(
                    "f64.const {}",
                    f64::from_le_bytes([v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]])
                )
            }
            0x45..=0xc4 => NUMERIC[(op - 0x45) as usize].into(),
            0xd0 => format!("ref.null {}", heap_type(s.sleb(33)?)),
            0xd1 => "ref.is_null".into(),
            0xd2 => {
                let f = s.u32()?;
                format!("ref.func {f} <{}>", fname(f))
            }
            0xd3 => "ref.eq".into(),
            0xd4 => "ref.as_non_null".into(),
            0xd5 => format!("br_on_null {}", s.u32()?),
            0xd6 => format!("br_on_non_null {}", s.u32()?),
            0xfc => {
                let sub = s.u32()?;
                let name = FC.get(sub as usize).copied().unwrap_or("");
                match sub {
                    0..=7 => name.into(),
                    8 => format!("{name} {}{}", s.u32()?, mem_suffix(s.u32()?)),
                    9 | 13 => format!("{name} {}", s.u32()?),
                    10 => {
                        let (a, b) = (s.u32()?, s.u32()?);
                        format!(
                            "{name}{}",
                            if a != 0 || b != 0 {
                                format!(" {a} {b}")
                            } else {
                                String::new()
                            }
                        )
                    }
                    11 => format!("{name}{}", mem_suffix(s.u32()?)),
                    12 | 14 => format!("{name} {} {}", s.u32()?, s.u32()?),
                    15..=17 => format!("{name} {}", s.u32()?),
                    _ => return None,
                }
            }
            0xfd => simd(s)?,
            0xfe => {
                let sub = s.u32()?;
                atomic(s, sub)?
            }
            _ => return None,
        };
        Some(())
    })();
    match r {
        Some(()) => Ok(d),
        None if op == 0xfb => Err(format!(
            "GC-proposal instruction (0xfb prefix) at 0x{at:x}; decoding stops here"
        )),
        None if s.p >= s.end => Err(trunc()),
        None => Err(format!(
            "unknown or malformed opcode 0x{op:02x} at 0x{at:x}; decoding stops here"
        )),
    }
}

fn mem_suffix(mem: u32) -> String {
    if mem == 0 {
        String::new()
    } else {
        format!(" mem={mem}")
    }
}

/// SIMD (0xfd): decode every immediate correctly; name the ones with immediates.
fn simd(s: &mut Rd) -> Option<String> {
    let sub = s.u32()?;
    Some(match sub {
        0..=11 => {
            #[rustfmt::skip]
            const N: [&str; 12] = ["v128.load", "v128.load8x8_s", "v128.load8x8_u", "v128.load16x4_s", "v128.load16x4_u",
                "v128.load32x2_s", "v128.load32x2_u", "v128.load8_splat", "v128.load16_splat", "v128.load32_splat",
                "v128.load64_splat", "v128.store"];
            format!("{}{}", N[sub as usize], memarg(s)?)
        }
        12 => {
            let v = s.bytes(16)?;
            format!(
                "v128.const i8x16 {}",
                v.iter()
                    .map(|b| format!("0x{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        }
        13 => {
            let v = s.bytes(16)?;
            format!(
                "i8x16.shuffle {}",
                v.iter().map(u8::to_string).collect::<Vec<_>>().join(" ")
            )
        }
        21..=34 => {
            #[rustfmt::skip]
            const N: [&str; 14] = ["i8x16.extract_lane_s", "i8x16.extract_lane_u", "i8x16.replace_lane",
                "i16x8.extract_lane_s", "i16x8.extract_lane_u", "i16x8.replace_lane", "i32x4.extract_lane",
                "i32x4.replace_lane", "i64x2.extract_lane", "i64x2.replace_lane", "f32x4.extract_lane",
                "f32x4.replace_lane", "f64x2.extract_lane", "f64x2.replace_lane"];
            format!("{} {}", N[(sub - 21) as usize], s.u8()?)
        }
        84..=91 => {
            #[rustfmt::skip]
            const N: [&str; 8] = ["v128.load8_lane", "v128.load16_lane", "v128.load32_lane", "v128.load64_lane",
                "v128.store8_lane", "v128.store16_lane", "v128.store32_lane", "v128.store64_lane"];
            let ma = memarg(s)?;
            format!("{}{ma} {}", N[(sub - 84) as usize], s.u8()?)
        }
        92 => format!("v128.load32_zero{}", memarg(s)?),
        93 => format!("v128.load64_zero{}", memarg(s)?),
        0x0e => "i8x16.swizzle".into(),
        0x0f => "i8x16.splat".into(),
        0x10 => "i16x8.splat".into(),
        0x11 => "i32x4.splat".into(),
        0x12 => "i64x2.splat".into(),
        0x13 => "f32x4.splat".into(),
        0x14 => "f64x2.splat".into(),
        0x4d => "v128.not".into(),
        0x4e => "v128.and".into(),
        0x4f => "v128.andnot".into(),
        0x50 => "v128.or".into(),
        0x51 => "v128.xor".into(),
        0x52 => "v128.bitselect".into(),
        0x53 => "v128.any_true".into(),
        // Every remaining SIMD op (through relaxed SIMD) has no immediate.
        n if n <= 0x1ff => format!("simd.0x{n:x}"),
        _ => return None,
    })
}

/// Threads (0xfe): every op takes a memarg except atomic.fence.
fn atomic(s: &mut Rd, sub: u32) -> Option<String> {
    const RMW: [&str; 7] = ["add", "sub", "and", "or", "xor", "xchg", "cmpxchg"];
    #[rustfmt::skip]
    const LS: [&str; 14] = ["i32.atomic.load", "i64.atomic.load", "i32.atomic.load8_u", "i32.atomic.load16_u",
        "i64.atomic.load8_u", "i64.atomic.load16_u", "i64.atomic.load32_u", "i32.atomic.store", "i64.atomic.store",
        "i32.atomic.store8", "i32.atomic.store16", "i64.atomic.store8", "i64.atomic.store16", "i64.atomic.store32"];
    let name = match sub {
        0x00 => "memory.atomic.notify".to_string(),
        0x01 => "memory.atomic.wait32".to_string(),
        0x02 => "memory.atomic.wait64".to_string(),
        0x03 => {
            s.u8()?;
            return Some("atomic.fence".into());
        }
        0x10..=0x1d => LS[(sub - 0x10) as usize].to_string(),
        0x1e..=0x4e => {
            let k = (sub - 0x1e) / 7;
            let v = (sub - 0x1e) % 7;
            let op = RMW[k as usize];
            match v {
                0 => format!("i32.atomic.rmw.{op}"),
                1 => format!("i64.atomic.rmw.{op}"),
                2 => format!("i32.atomic.rmw8.{op}_u"),
                3 => format!("i32.atomic.rmw16.{op}_u"),
                4 => format!("i64.atomic.rmw8.{op}_u"),
                5 => format!("i64.atomic.rmw16.{op}_u"),
                _ => format!("i64.atomic.rmw32.{op}_u"),
            }
        }
        _ => return None,
    };
    Some(format!("{name}{}", memarg(s)?))
}

// ---------------------------------------------------------------------------
// Listings and call graphs
// ---------------------------------------------------------------------------

/// One line of a listing.
#[derive(Clone, Debug)]
pub struct Line {
    /// File offset of the instruction.
    pub offset: usize,
    /// Block nesting depth (0 = function body).
    pub depth: u32,
    pub text: String,
    /// Direct call / ref.func target.
    pub call: Option<u32>,
}

/// A function's disassembly.
#[derive(Clone, Debug, Default)]
pub struct Listing {
    pub header: String,
    pub locals: String,
    pub lines: Vec<Line>,
    /// True when the body decoded exactly to its end at depth 0.
    pub complete: bool,
    pub error: Option<String>,
    /// Lines were cut at the caller's limit.
    pub truncated: bool,
}

/// Disassemble function `index`; at most `max_lines` lines are kept, but the
/// whole body is always decoded so `complete` reflects the full function.
pub fn disassemble(m: &Module, b: &[u8], index: u32, max_lines: usize) -> Listing {
    let mut out = Listing::default();
    let Some(f) = m.funcs.get(index as usize) else {
        out.error = Some(format!(
            "no function {index} (module has {})",
            m.funcs.len()
        ));
        return out;
    };
    let sig = m
        .func_type(index)
        .map(FuncType::signature)
        .unwrap_or_default();
    let tyref = f
        .type_index
        .map(|t| format!(" (type {t})"))
        .unwrap_or_default();
    out.header = format!(
        "(func ${} (;{index};){tyref}{}{sig}",
        m.func_name(index),
        if sig.is_empty() { "" } else { " " }
    );
    let Some((start, len)) = f.body else {
        out.error = Some(match &f.import {
            Some((mo, fi)) => format!("imported from {mo}.{fi} — no body in this module"),
            None => "no body recorded (code section missing or malformed)".into(),
        });
        return out;
    };
    let mut s = Rd::new(b, start, start + len);
    // Locals: vec of (count, valtype); summarize without allocating per local.
    let locals = (|| {
        let mut parts: Vec<String> = Vec::new();
        let mut total = 0u64;
        for _ in 0..s.u32()? {
            let n = s.u32()?;
            let t = valtype(&mut s)?;
            total += u64::from(n);
            parts.push(format!("{n}×{t}"));
        }
        Some(if total == 0 {
            "no locals".to_string()
        } else {
            format!("locals: {}", parts.join(" "))
        })
    })();
    let Some(locals) = locals else {
        out.error = Some(format!("malformed locals at 0x{start:x}"));
        return out;
    };
    out.locals = locals;
    let mut depth: u32 = 0;
    while !s.eof() {
        let at = s.p;
        match decode(&mut s, m) {
            Ok(d) => {
                let shown = match d.nest {
                    Nest::Middle | Nest::Close => depth.saturating_sub(1),
                    _ => depth,
                };
                let last = d.nest == Nest::Close && depth == 0;
                if out.lines.len() < max_lines {
                    out.lines.push(Line {
                        offset: at,
                        depth: if last { 0 } else { shown },
                        text: d.text,
                        call: d.call,
                    });
                } else {
                    out.truncated = true;
                }
                match d.nest {
                    Nest::Open => depth += 1,
                    Nest::Close if depth == 0 => {
                        out.complete = s.eof();
                        if !s.eof() {
                            out.error = Some(format!(
                                "function ended at 0x{:x} but its body runs to 0x{:x}",
                                s.p, s.end
                            ));
                        }
                        return out;
                    }
                    Nest::Close => depth -= 1,
                    _ => {}
                }
            }
            Err(e) => {
                out.error = Some(e);
                return out;
            }
        }
    }
    out.error = Some("body ended without a final `end`".into());
    out
}

/// Direct callees (deduplicated, sorted), indirect-call count, and whether
/// the body decoded completely.
pub fn call_info(m: &Module, b: &[u8], index: u32) -> (Vec<u32>, u32, bool) {
    let l = disassemble(m, b, index, usize::MAX);
    let mut direct: BTreeSet<u32> = BTreeSet::new();
    let indirect = l
        .lines
        .iter()
        .filter(|x| {
            x.text.starts_with("call_indirect")
                || x.text.starts_with("return_call_indirect")
                || x.text.starts_with("call_ref")
                || x.text.starts_with("return_call_ref")
        })
        .count() as u32;
    for x in &l.lines {
        if let Some(c) = x.call {
            if x.text.starts_with("call ") || x.text.starts_with("return_call ") {
                direct.insert(c);
            }
        }
    }
    (direct.into_iter().collect(), indirect, l.complete)
}

/// Module-wide decode health: (defined functions, decoded completely).
pub fn decode_health(m: &Module, b: &[u8]) -> (usize, usize) {
    CallMap::build(m, b).health()
}

/// Every defined function decoded once: direct callees, callers, indirect
/// call counts, and decode completeness. Build it once per module and reuse
/// it for the summary and for any number of call-graph views.
#[derive(Clone, Debug, Default)]
pub struct CallMap {
    pub callees: BTreeMap<u32, Vec<u32>>,
    pub callers: BTreeMap<u32, Vec<u32>>,
    pub indirect: BTreeMap<u32, u32>,
    /// Defined functions whose body decoded exactly to its end.
    pub complete: BTreeSet<u32>,
    /// Number of defined functions.
    pub defined: usize,
}

impl CallMap {
    pub fn build(m: &Module, b: &[u8]) -> CallMap {
        let mut cm = CallMap::default();
        for f in m.funcs.iter().filter(|f| f.body.is_some()) {
            let (direct, ind, ok) = call_info(m, b, f.index);
            cm.defined += 1;
            if ok {
                cm.complete.insert(f.index);
            }
            if ind > 0 {
                cm.indirect.insert(f.index, ind);
            }
            for &c in &direct {
                cm.callers.entry(c).or_default().push(f.index);
            }
            cm.callees.insert(f.index, direct);
        }
        cm
    }

    /// (defined functions, decoded completely).
    pub fn health(&self) -> (usize, usize) {
        (self.defined, self.complete.len())
    }

    pub fn callees_of(&self, f: u32) -> &[u32] {
        self.callees.get(&f).map_or(&[], Vec::as_slice)
    }

    pub fn callers_of(&self, f: u32) -> &[u32] {
        self.callers.get(&f).map_or(&[], Vec::as_slice)
    }
}

/// The call graph in repX's graph schema: `function` nodes (defined) and
/// `import` nodes (imported), `calls` edges from decoded direct calls.
///
/// With `root`, only functions within `depth` call steps of it (either
/// direction) are kept. At most `max_nodes` nodes are kept, preferring the
/// most-connected; a note node records what was cut.
pub fn call_graph(m: &Module, b: &[u8], root: Option<u32>, depth: u32, max_nodes: usize) -> Graph {
    call_graph_with(m, &CallMap::build(m, b), root, depth, max_nodes)
}

/// [`call_graph`] over a prebuilt [`CallMap`] (no re-decoding).
pub fn call_graph_with(
    m: &Module,
    cm: &CallMap,
    root: Option<u32>,
    depth: u32,
    max_nodes: usize,
) -> Graph {
    let (callees, callers, indirect) = (&cm.callees, &cm.callers, &cm.indirect);

    // Choose nodes.
    let mut keep: BTreeSet<u32> = BTreeSet::new();
    if let Some(r) = root {
        let mut frontier = vec![r];
        keep.insert(r);
        for _ in 0..depth {
            let mut next = Vec::new();
            for f in frontier {
                for n in callees
                    .get(&f)
                    .into_iter()
                    .flatten()
                    .chain(callers.get(&f).into_iter().flatten())
                {
                    if keep.insert(*n) {
                        next.push(*n);
                    }
                }
            }
            frontier = next;
        }
    } else {
        keep = m.funcs.iter().map(|f| f.index).collect();
    }
    let degree = |f: u32| callees.get(&f).map_or(0, Vec::len) + callers.get(&f).map_or(0, Vec::len);
    if keep.len() > max_nodes {
        let mut ranked: Vec<u32> = keep.iter().copied().collect();
        ranked.sort_by(|a, b| degree(*b).cmp(&degree(*a)).then(a.cmp(b)));
        let mut kept: BTreeSet<u32> = ranked.into_iter().take(max_nodes).collect();
        if let Some(r) = root {
            kept.insert(r);
        }
        keep = kept;
    }

    let id = |f: u32| format!("fn:{f}");
    let mut g = Graph::default();
    for &f in &keep {
        let Some(func) = m.funcs.get(f as usize) else {
            continue;
        };
        let mut attrs = vec![("index".to_string(), f.to_string())];
        if let Some(t) = m.func_type(f) {
            attrs.push(("type".into(), t.signature()));
        }
        if let Some((s, l)) = func.body {
            attrs.push(("offset".into(), format!("0x{s:x}")));
            attrs.push(("size".into(), l.to_string()));
        }
        if let Some(n) = indirect.get(&f) {
            attrs.push(("indirect_calls".into(), n.to_string()));
        }
        if !func.exports.is_empty() {
            attrs.push(("exports".into(), func.exports.join(", ")));
        }
        g.nodes.push(Node {
            id: id(f),
            kind: if func.import.is_some() {
                NodeKind::Import
            } else {
                NodeKind::Function
            },
            label: m.func_name(f),
            attrs,
        });
    }
    for (&f, cs) in callees {
        if !keep.contains(&f) {
            continue;
        }
        for &c in cs {
            if keep.contains(&c) {
                g.edges.push(Edge {
                    source: id(f),
                    target: id(c),
                    kind: EdgeKind::Calls,
                    weight: 1,
                    label: String::new(),
                });
            }
        }
    }
    g
}

/// The module as JSON: sections, imports, exports, start, producers, decode
/// health, and the function table (shared by `repx disasm --json` and the
/// browser bridge).
pub fn module_json(m: &Module, b: &[u8]) -> crate::Json {
    module_json_with(m, &CallMap::build(m, b))
}

/// [`module_json`] over a prebuilt [`CallMap`].
pub fn module_json_with(m: &Module, cm: &CallMap) -> crate::Json {
    use crate::Json;
    let (defined, ok) = cm.health();
    let hex = |v: usize| Json::str(format!("0x{v:x}"));
    Json::Object(vec![
        ("version".into(), Json::U64(m.version as u64)),
        (
            "module_name".into(),
            m.module_name.clone().map_or(Json::Null, Json::Str),
        ),
        (
            "sections".into(),
            Json::Array(
                m.sections
                    .iter()
                    .map(|x| {
                        Json::Object(vec![
                            ("name".into(), Json::str(x.name.clone())),
                            ("offset".into(), hex(x.offset)),
                            ("size".into(), Json::U64(x.size as u64)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "imports".into(),
            Json::Array(
                m.imports
                    .iter()
                    .map(|i| {
                        Json::Object(vec![
                            ("module".into(), Json::str(i.module.clone())),
                            ("name".into(), Json::str(i.field.clone())),
                            ("kind".into(), Json::str(i.kind.label())),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "exports".into(),
            Json::Array(
                m.exports
                    .iter()
                    .map(|e| {
                        Json::Object(vec![
                            ("name".into(), Json::str(e.name.clone())),
                            ("kind".into(), Json::str(e.kind.label())),
                            ("index".into(), Json::U64(e.index as u64)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "start".into(),
            m.start.map_or(Json::Null, |s| Json::U64(s as u64)),
        ),
        (
            "memory".into(),
            Json::Object(vec![
                ("count".into(), Json::U64(m.memories as u64)),
                ("memory64".into(), Json::Bool(m.memory64)),
                ("shared".into(), Json::Bool(m.shared_memory)),
            ]),
        ),
        (
            "producers".into(),
            Json::Array(
                m.producers
                    .iter()
                    .map(|(k, v)| {
                        Json::Object(vec![
                            ("field".into(), Json::str(k.clone())),
                            (
                                "values".into(),
                                Json::Array(
                                    v.iter()
                                        .map(|(n, ver)| {
                                            Json::str(if ver.is_empty() {
                                                n.clone()
                                            } else {
                                                format!("{n} {ver}")
                                            })
                                        })
                                        .collect(),
                                ),
                            ),
                        ])
                    })
                    .collect(),
            ),
        ),
        ("defined".into(), Json::U64(defined as u64)),
        ("decoded_completely".into(), Json::U64(ok as u64)),
        (
            "functions".into(),
            Json::Array(
                m.funcs
                    .iter()
                    .map(|f| {
                        let callees = cm.callees_of(f.index).len();
                        let callers = cm.callers_of(f.index).len();
                        let indirect = cm.indirect.get(&f.index).copied().unwrap_or(0);
                        Json::Object(vec![
                            ("index".into(), Json::U64(f.index as u64)),
                            ("name".into(), Json::str(m.func_name(f.index))),
                            ("imported".into(), Json::Bool(f.import.is_some())),
                            ("exported".into(), Json::Bool(!f.exports.is_empty())),
                            (
                                "type".into(),
                                Json::str(
                                    m.func_type(f.index)
                                        .map(FuncType::signature)
                                        .unwrap_or_default(),
                                ),
                            ),
                            ("offset".into(), f.body.map_or(Json::Null, |(o, _)| hex(o))),
                            (
                                "size".into(),
                                Json::U64(f.body.map_or(0, |(_, l)| l as u64)),
                            ),
                            ("callees".into(), Json::U64(callees as u64)),
                            ("callers".into(), Json::U64(callers as u64)),
                            ("indirect_calls".into(), Json::U64(indirect as u64)),
                        ])
                    })
                    .collect(),
            ),
        ),
        (
            "notes".into(),
            Json::Array(m.notes.iter().map(|n| Json::str(n.clone())).collect()),
        ),
    ])
}

/// A listing as JSON: header, locals, completeness, and lines
/// `{o: offset, d: depth, t: text, c: call target?}`.
pub fn listing_json(l: &Listing) -> crate::Json {
    use crate::Json;
    Json::Object(vec![
        ("header".into(), Json::str(l.header.clone())),
        ("locals".into(), Json::str(l.locals.clone())),
        ("complete".into(), Json::Bool(l.complete)),
        ("truncated".into(), Json::Bool(l.truncated)),
        (
            "error".into(),
            l.error.clone().map_or(Json::Null, Json::Str),
        ),
        (
            "lines".into(),
            Json::Array(
                l.lines
                    .iter()
                    .map(|x| {
                        let mut f = vec![
                            ("o".into(), Json::U64(x.offset as u64)),
                            ("d".into(), Json::U64(x.depth as u64)),
                            ("t".into(), Json::str(x.text.clone())),
                        ];
                        if let Some(c) = x.call {
                            f.push(("c".into(), Json::U64(c as u64)));
                        }
                        Json::Object(f)
                    })
                    .collect(),
            ),
        ),
    ])
}

// ---------------------------------------------------------------------------
// Program view (for info / sections / symbols / graphs)
// ---------------------------------------------------------------------------

/// Map a module into the normalized [`Program`]: sections, imports as
/// undefined symbols (`module.field`), exports and named functions as
/// definitions (value = function index), import modules as libraries.
pub fn to_program(b: &[u8]) -> Option<Program> {
    let m = parse_module(b).ok()?;
    let mut p = Program {
        format: Format::Wasm,
        arch: Arch::Wasm,
        endianness: Endianness::Little,
        word_size: if m.memory64 {
            WordSize::Bits64
        } else {
            WordSize::Bits32
        },
        // A start function is an index, not an address; it goes in the notes.
        entry: None,
        image_base: None,
        code_signature: None,
        segments: Vec::new(),
        sections: Vec::new(),
        symbols: Vec::new(),
        libraries: Vec::new(),
        file_base: 0,
        starts: Vec::new(),
        slots: Vec::new(),
        pointers: Vec::new(),
        slot_library: Vec::new(),
        callbacks: Vec::new(),
        notes: m.notes.clone(),
    };
    match m.start {
        Some(s) => p.notes.push(format!(
            "start function: {s} <{}> runs at instantiation",
            m.func_name(s)
        )),
        None => p
            .notes
            .push("no start function: the host calls the exports".into()),
    }
    let (defined, ok) = decode_health(&m, b);
    p.notes.push(format!(
        "{} functions: {} imported, {defined} defined ({ok} decoded completely)",
        m.funcs.len(),
        m.imported_funcs()
    ));
    for s in &m.sections {
        p.sections.push(Section {
            name: s.name.clone(),
            addr: 0,
            offset: s.offset as u64,
            size: s.size as u64,
            kind: format!("wasm:{}", s.id),
            perms: Perms::rwx(true, false, s.id == 10),
        });
    }
    let mut libs: BTreeSet<String> = BTreeSet::new();
    for i in &m.imports {
        libs.insert(i.module.clone());
    }
    for f in &m.funcs {
        if let Some((mo, fi)) = &f.import {
            p.symbols.push(Symbol {
                name: format!("{mo}.{fi}"),
                value: f.index as u64,
                size: 0,
                kind: SymKind::Function,
                global: true,
                defined: false,
                lib_ordinal: None,
            });
        }
    }
    for e in &m.exports {
        p.symbols.push(Symbol {
            name: e.name.clone(),
            value: e.index as u64,
            size: 0,
            kind: if e.kind == ExternKind::Func {
                SymKind::Function
            } else {
                SymKind::Object
            },
            global: true,
            defined: true,
            lib_ordinal: None,
        });
    }
    for f in m
        .funcs
        .iter()
        .filter(|f| f.import.is_none() && f.name.is_some() && f.exports.is_empty())
    {
        p.symbols.push(Symbol {
            name: f.name.clone().unwrap_or_default(),
            value: f.index as u64,
            size: f.body.map_or(0, |(_, l)| l as u64),
            kind: SymKind::Function,
            global: false,
            defined: true,
            lib_ordinal: None,
        });
    }
    p.libraries = libs.into_iter().collect();
    Some(p)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn leb(mut v: u32) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                return out;
            }
        }
    }

    fn section(id: u8, payload: &[u8]) -> Vec<u8> {
        let mut s = vec![id];
        s.extend(leb(payload.len() as u32));
        s.extend_from_slice(payload);
        s
    }

    fn name(n: &str) -> Vec<u8> {
        let mut v = leb(n.len() as u32);
        v.extend_from_slice(n.as_bytes());
        v
    }

    /// Hand-assembled, spec-valid module (V8 compiles it):
    ///   (import "env" "log" (func (param i32)))            ;; func 0
    ///   (func $add (param i32 i32) (result i32)             ;; func 1, exported "add"
    ///     local.get 0 local.get 1 i32.add)
    ///   (func $main (result i32)                            ;; func 2
    ///     (local i32)
    ///     block (result i32)
    ///       i32.const 2 i32.const 40 call $add local.tee 0
    ///     end
    ///     drop
    ///     local.get 0 call $log
    ///     i32.load offset=8 align=4 … (see bytes)
    pub(crate) fn sample_module() -> Vec<u8> {
        let mut m = b"\0asm\x01\0\0\0".to_vec();
        // types: 0 = (i32)->(), 1 = (i32 i32)->i32, 2 = ()->i32
        m.extend(section(
            1,
            &[
                3, 0x60, 1, 0x7f, 0, 0x60, 2, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 1, 0x7f,
            ],
        ));
        let mut imp = vec![1];
        imp.extend(name("env"));
        imp.extend(name("log"));
        imp.extend([0x00, 0x00]);
        m.extend(section(2, &imp));
        m.extend(section(3, &[2, 1, 2])); // add: type 1, main: type 2
        m.extend(section(5, &[1, 0x00, 1])); // one memory, min 1 page
        let mut exp = vec![2];
        exp.extend(name("add"));
        exp.extend([0x00, 1]);
        exp.extend(name("memory"));
        exp.extend([0x02, 0]);
        m.extend(section(7, &exp));
        let add_body: Vec<u8> = vec![0, 0x20, 0, 0x20, 1, 0x6a, 0x0b];
        let main_body: Vec<u8> = vec![
            1, 1, 0x7f, // locals: 1 × i32
            0x02, 0x7f, // block (result i32)
            0x41, 2, 0x41, 40, 0x10, 1, 0x22,
            0,    // i32.const 2, i32.const 40, call 1, local.tee 0
            0x0b, // end
            0x1a, // drop
            0x20, 0, 0x10, 0, // local.get 0, call 0
            0x41, 0, 0x28, 2, 8,    // i32.const 0, i32.load align=4 offset=8
            0x0b, // end
        ];
        let mut code = vec![2];
        code.extend(leb(add_body.len() as u32));
        code.extend(&add_body);
        code.extend(leb(main_body.len() as u32));
        code.extend(&main_body);
        m.extend(section(10, &code));
        // name section: function names 1 → "add", 2 → "main"
        let mut fnames = vec![2];
        fnames.extend(leb(1));
        fnames.extend(name("add"));
        fnames.extend(leb(2));
        fnames.extend(name("main"));
        let mut names = name("name");
        names.push(1);
        names.extend(leb(fnames.len() as u32));
        names.extend(fnames);
        m.extend(section(0, &names));
        // producers: language Rust 1.0, processed-by rustc 1.91.1
        let mut prod = name("producers");
        prod.push(2);
        prod.extend(name("language"));
        prod.push(1);
        prod.extend(name("Rust"));
        prod.extend(name(""));
        prod.extend(name("processed-by"));
        prod.push(1);
        prod.extend(name("rustc"));
        prod.extend(name("1.91.1 (ed61e7d7e 2025-11-07)"));
        m.extend(section(0, &prod));
        m
    }

    #[test]
    fn parses_module_structure() {
        let b = sample_module();
        let m = parse_module(&b).unwrap();
        assert_eq!(m.types.len(), 3);
        assert_eq!(m.funcs.len(), 3);
        assert_eq!(m.imported_funcs(), 1);
        assert_eq!(m.func_name(0), "env.log");
        assert_eq!(m.func_name(1), "add");
        assert_eq!(m.func_name(2), "main");
        assert_eq!(m.start, None);
        assert_eq!(m.memories, 1);
        // The start section is read on its own (repX parses; it doesn't validate).
        let mut st = b"\0asm\x01\0\0\0".to_vec();
        st.extend(section(8, &[2]));
        assert_eq!(parse_module(&st).unwrap().start, Some(2));
        assert_eq!(m.funcs[1].exports, vec!["add".to_string()]);
        assert_eq!(
            m.func_type(1).unwrap().signature(),
            "(param i32 i32) (result i32)"
        );
        assert_eq!(m.producers[1].1[0].0, "rustc");
        assert!(m.notes.is_empty(), "{:?}", m.notes);
    }

    #[test]
    fn disassembles_with_depth_names_and_offsets() {
        let b = sample_module();
        let m = parse_module(&b).unwrap();
        let l = disassemble(&m, &b, 2, 100);
        assert!(l.complete, "{:?}", l.error);
        assert_eq!(l.header, "(func $main (;2;) (type 2) (result i32)");
        assert_eq!(l.locals, "locals: 1×i32");
        let text: Vec<(u32, &str)> = l.lines.iter().map(|x| (x.depth, x.text.as_str())).collect();
        assert_eq!(
            text,
            vec![
                (0, "block (result i32)"),
                (1, "i32.const 2"),
                (1, "i32.const 40"),
                (1, "call 1 <add>"),
                (1, "local.tee 0"),
                (0, "end"),
                (0, "drop"),
                (0, "local.get 0"),
                (0, "call 0 <env.log>"),
                (0, "i32.const 0"),
                (0, "i32.load offset=0x8 align=4"),
                (0, "end"),
            ]
        );
        // Offsets are real file offsets of each instruction.
        let first = l.lines[0].offset;
        assert_eq!(&b[first..first + 2], &[0x02, 0x7f]);
        assert_eq!(l.lines[3].call, Some(1));
    }

    /// tests/fixtures/sample.wasm is this module, for CLI and bridge tests.
    /// `REPX_BLESS=1 cargo test` rewrites it after a change here.
    #[test]
    fn fixture_matches_sample_module() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/sample.wasm");
        if std::env::var_os("REPX_BLESS").is_some() {
            std::fs::write(path, sample_module()).unwrap();
        }
        assert_eq!(
            std::fs::read(path).unwrap(),
            sample_module(),
            "REPX_BLESS=1 to update"
        );
    }

    #[test]
    fn find_func_by_index_name_or_export() {
        let b = sample_module();
        let m = parse_module(&b).unwrap();
        assert_eq!(m.find_func("0"), Some(0));
        assert_eq!(m.find_func("main"), Some(2));
        assert_eq!(m.find_func("add"), Some(1));
        assert_eq!(m.find_func("3"), None);
        assert_eq!(m.find_func("nope"), None);
    }

    #[test]
    fn call_map_matches_call_info() {
        let b = sample_module();
        let m = parse_module(&b).unwrap();
        let cm = CallMap::build(&m, &b);
        assert_eq!(cm.health(), (2, 2));
        assert_eq!(cm.callees_of(2), &[0, 1]);
        assert_eq!(cm.callers_of(1), &[2]);
        assert_eq!(cm.callers_of(0), &[2]);
        assert!(cm.callees_of(0).is_empty());
        let s = module_json_with(&m, &cm).to_string();
        assert!(s.contains("\"callers\":1"), "{s}");
    }

    #[test]
    fn calls_and_call_graph() {
        let b = sample_module();
        let m = parse_module(&b).unwrap();
        let (direct, indirect, ok) = call_info(&m, &b, 2);
        assert_eq!((direct, indirect, ok), (vec![0, 1], 0, true));
        let g = call_graph(&m, &b, None, 0, 100);
        assert_eq!(g.count(NodeKind::Function), 2);
        assert_eq!(g.count(NodeKind::Import), 1);
        let edges: Vec<(&str, &str)> = g
            .edges
            .iter()
            .map(|e| (e.source.as_str(), e.target.as_str()))
            .collect();
        assert_eq!(edges, vec![("fn:2", "fn:0"), ("fn:2", "fn:1")]);
        // Neighborhood of `add`: itself and its caller.
        let n = call_graph(&m, &b, Some(1), 1, 100);
        assert_eq!(n.nodes.len(), 2);
    }

    #[test]
    fn program_view() {
        let b = sample_module();
        let p = to_program(&b).unwrap();
        assert_eq!(p.libraries, vec!["env".to_string()]);
        assert!(p.symbols.iter().any(|s| s.name == "env.log" && !s.defined));
        assert!(p
            .symbols
            .iter()
            .any(|s| s.name == "add" && s.defined && s.global));
        assert!(p
            .symbols
            .iter()
            .any(|s| s.name == "main" && s.defined && !s.global));
        assert!(p.sections.iter().any(|s| s.name == "code" && s.perms.x));
        assert!(
            p.notes
                .iter()
                .any(|n| n.contains("2 defined (2 decoded completely)")),
            "{:?}",
            p.notes
        );
    }

    #[test]
    fn leb_and_sleb_edge_cases() {
        let mut r = Rd::new(&[0xe5, 0x8e, 0x26], 0, 3);
        assert_eq!(r.u32(), Some(624_485));
        let mut r = Rd::new(&[0x7f], 0, 1);
        assert_eq!(r.sleb(32), Some(-1));
        let mut r = Rd::new(&[0x80, 0x7f], 0, 2);
        assert_eq!(r.sleb(32), Some(-128));
        // Overlong u32 is rejected, not wrapped.
        let mut r = Rd::new(&[0xff, 0xff, 0xff, 0xff, 0xff, 0x7f], 0, 6);
        assert_eq!(r.u32(), None);
    }

    #[test]
    fn hostile_input_never_panics() {
        let b = sample_module();
        for len in 0..b.len() {
            if let Ok(m) = parse_module(&b[..len]) {
                for f in 0..m.funcs.len() as u32 {
                    let _ = disassemble(&m, &b[..len], f, 50);
                }
            }
        }
        for i in 8..b.len() {
            let mut x = b.clone();
            x[i] ^= 0xa5;
            if let Ok(m) = parse_module(&x) {
                for f in 0..m.funcs.len() as u32 {
                    let _ = disassemble(&m, &x, f, 50);
                }
                let _ = call_graph(&m, &x, None, 0, 50);
            }
        }
    }
}
