//! Disassembly for many CPUs from Ghidra's SLEIGH processor specifications.
//!
//! `build.rs` compiles the vendored specs (`third_party/ghidra/`) with
//! [`compile`](../../build.rs) into compact tables ([`model::Sla`]) embedded in
//! the binary. A language's tables are decoded on first use; decoding then
//! matches constructors and prints instructions exactly as Ghidra does, and
//! reads branches, calls and returns from each constructor's p-code.
//!
//! Like the hand-written decoders, this takes untrusted bytes: anything that
//! doesn't match, or runs past the end, is `None`, never a panic.

pub mod codec;
mod context;
mod decode;
mod lz;
pub mod model;
mod pcode;

pub use context::ContextDb;
pub use decode::{Commit, Ctx};
pub use pcode::Failure;

use crate::disasm::Insn;
use std::sync::OnceLock;

/// A SLEIGH language variant (a Ghidra language id, such as
/// `MIPS:BE:32:default`): compiled tables plus the processor's default
/// context.
#[derive(Debug)]
pub struct LangDef {
    pub id: &'static str,
    pub desc: &'static str,
    /// Index into the embedded tables.
    pub sla: usize,
    /// Address size in bits.
    pub bits: u32,
    pub big: bool,
    /// Initial context, from the `.pspec`.
    pub context: [u8; 32],
    /// The `.pspec`'s context settings as ranges of byte addresses:
    /// (first, last, bit start, bit end, value).
    pub context_sets: &'static [(u64, u64, u16, u16, u64)],
    /// Spaces this variant narrows (Ghidra's `<truncate_space>`): name and
    /// address size in bytes.
    pub truncate: &'static [(&'static str, u8)],
}

mod generated {
    use super::LangDef;
    include!(concat!(env!("OUT_DIR"), "/sleigh_langs.rs"));
}

/// Every embedded language.
pub fn languages() -> &'static [LangDef] {
    &generated::LANGS
}

struct Loaded {
    sla: model::Sla,
    trees: Vec<decode::Tree>,
}

/// A processor's tables, decompressed once.
fn group(g: usize) -> Option<&'static [u8]> {
    static CACHE: OnceLock<Vec<OnceLock<Option<Vec<u8>>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| generated::GROUPS.iter().map(|_| OnceLock::new()).collect());
    cache
        .get(g)?
        .get_or_init(|| lz::decompress(generated::GROUPS.get(g)?))
        .as_deref()
}

fn loaded(i: usize) -> Option<&'static Loaded> {
    static CACHE: OnceLock<Vec<OnceLock<Option<Loaded>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| generated::SLAS.iter().map(|_| OnceLock::new()).collect());
    cache
        .get(i)?
        .get_or_init(|| {
            let &(_, g, start, end) = generated::SLAS.get(i)?;
            let sla = codec::decode(group(g)?.get(start..end)?)?;
            let trees = sla
                .tables
                .iter()
                .map(|t| decode::build_tree(t, (0..t.patterns.len() as u32).collect(), 0))
                .collect();
            Some(Loaded { sla, trees })
        })
        .as_ref()
}

/// A variant whose spaces are narrower than its specification's (Ghidra's
/// `<truncate_space>`): its own copy of the tables, the spaces narrowed.
fn truncated(i: usize) -> Option<&'static Loaded> {
    static CACHE: OnceLock<Vec<OnceLock<Option<Loaded>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| languages().iter().map(|_| OnceLock::new()).collect());
    cache
        .get(i)?
        .get_or_init(|| {
            let def = languages().get(i)?;
            let base = loaded(def.sla)?;
            let mut sla = base.sla.clone();
            for (name, size) in def.truncate {
                if let Some(s) = sla.spaces.iter_mut().find(|s| s.name == *name) {
                    s.size = *size;
                }
            }
            let trees = sla
                .tables
                .iter()
                .map(|t| decode::build_tree(t, (0..t.patterns.len() as u32).collect(), 0))
                .collect();
            Some(Loaded { sla, trees })
        })
        .as_ref()
}

/// A ready-to-use language.
#[derive(Clone, Copy)]
pub struct Language {
    pub def: &'static LangDef,
    l: &'static Loaded,
}

impl std::fmt::Debug for Language {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.def.id)
    }
}

impl Language {
    /// The language with this Ghidra id.
    pub fn get(id: &str) -> Option<Language> {
        static INDEX: OnceLock<std::collections::HashMap<&'static str, usize>> = OnceLock::new();
        let index = INDEX.get_or_init(|| {
            languages()
                .iter()
                .enumerate()
                .map(|(i, l)| (l.id, i))
                .collect()
        });
        Language::by_index(*index.get(id)?)
    }

    /// The language at this index of [`languages`].
    pub fn by_index(i: usize) -> Option<Language> {
        let def = languages().get(i)?;
        let l = if def.truncate.is_empty() {
            loaded(def.sla)?
        } else {
            truncated(i)?
        };
        Some(Language { def, l })
    }

    /// The language that decodes `arch`, if one is embedded.
    pub fn of(arch: crate::Arch) -> Option<Language> {
        if let crate::Arch::Sleigh(i) = arch {
            return Language::by_index(i as usize);
        }
        Language::get(arch.sleigh_id()?)
    }

    /// The language whose p-code describes `arch`: the one that decodes
    /// it, or Ghidra's for the CPUs repX decodes by hand (x86, AArch64).
    pub fn for_pcode(arch: crate::Arch) -> Option<Language> {
        if let crate::Arch::Sleigh(i) = arch {
            return Language::by_index(i as usize);
        }
        Language::get(arch.pcode_id()?)
    }

    /// The compiled tables.
    pub fn sla(&self) -> &'static model::Sla {
        &self.l.sla
    }

    pub fn default_context(&self) -> Ctx {
        Ctx(self.def.context)
    }

    /// The bit range of a context variable (`TMode`, `ISA_MODE`, ...).
    pub fn context_var(&self, name: &str) -> Option<(u16, u16)> {
        self.l
            .sla
            .context
            .iter()
            .find(|c| c.name == name)
            .map(|c| (c.start, c.end))
    }

    /// Context with one variable changed.
    pub fn with(&self, mut ctx: Ctx, name: &str, value: u64) -> Ctx {
        if let Some((s, e)) = self.context_var(name) {
            ctx.set(s, e, value);
        }
        ctx
    }

    /// Decode one instruction at byte address `addr` in the default context.
    pub fn decode(&self, bytes: &[u8], addr: u64) -> Option<Insn> {
        self.decode_in(bytes, addr, self.default_context())
            .map(|r| r.0)
    }

    /// Decode in a given context; also returns the context the instruction
    /// sets for other addresses (`globalset`, such as an ARM `blx` target or
    /// a Thumb IT block).
    pub fn decode_in(&self, bytes: &[u8], addr: u64, ctx: Ctx) -> Option<(Insn, Vec<Commit>)> {
        let word = self.l.sla.space_wordsize(self.l.sla.default_space);
        if addr % word != 0 {
            return None;
        }
        let mut p = decode::Parse::new(&self.l.sla, &self.l.trees, bytes, addr, ctx);
        p.run()?;
        Some((p.insn(), p.commits()))
    }

    /// The constructors (indices into the tables' `ctors`) an instruction
    /// decodes through, root first; for measuring what a corpus covers.
    #[doc(hidden)]
    pub fn constructors(&self, bytes: &[u8], addr: u64, ctx: Ctx) -> Vec<u32> {
        let mut p = decode::Parse::new(&self.l.sla, &self.l.trees, bytes, addr, ctx);
        if p.run().is_none() {
            return Vec::new();
        }
        p.nodes.iter().map(|n| n.ctor).collect()
    }

    /// Bytes per address unit of the code space (2 for AVR and PIC).
    pub fn word(&self) -> u64 {
        self.l.sla.space_wordsize(self.l.sla.default_space)
    }

    /// Instruction alignment, in bytes.
    pub fn alignment(&self) -> u64 {
        (self.l.sla.alignment as u64).max(1)
    }

    /// The address spaces, numbered as Ghidra numbers them: `const`,
    /// `OTHER`, `unique`, then the specification's own in order.
    pub fn spaces(&self) -> crate::pcode::Spaces {
        let sla = &self.l.sla;
        crate::pcode::Spaces(
            sla.spaces
                .iter()
                .map(|s| crate::pcode::Space {
                    name: s.name.clone(),
                    kind: match s.kind {
                        model::SpaceKind::Const => crate::pcode::SpaceKind::Constant,
                        model::SpaceKind::Ram | model::SpaceKind::Register => {
                            crate::pcode::SpaceKind::Processor
                        }
                        model::SpaceKind::Unique => crate::pcode::SpaceKind::Unique,
                        model::SpaceKind::Other => crate::pcode::SpaceKind::Internal,
                    },
                    addr_size: s.size,
                    word_size: s.wordsize.max(1),
                    big_endian: sla.big_endian,
                })
                .collect(),
        )
    }

    /// The name of the register at exactly this place, or failing that
    /// the smallest one holding it.
    pub fn register_name(&self, space: u16, offset: u64, size: u32) -> Option<&'static str> {
        let vars = &self.l.sla.vars;
        if let Some(v) = vars
            .iter()
            .find(|v| v.space == space && v.offset == offset && v.size == size)
        {
            return Some(&v.name);
        }
        vars.iter()
            .filter(|v| {
                v.space == space
                    && v.offset <= offset
                    && offset.saturating_add(size as u64) <= v.offset + v.size as u64
            })
            .min_by_key(|v| (v.size, v.offset))
            .map(|v| v.name.as_str())
    }

    /// A context database holding the language's defaults.
    pub fn context_db(&self) -> ContextDb {
        ContextDb::new(self.def.context_sets)
    }

    /// One instruction's p-code, decoded in `ctx`; a delay slot is read
    /// from the following bytes in the same context.
    pub fn pcode(&self, bytes: &[u8], addr: u64, ctx: Ctx) -> Result<crate::pcode::Insn, Failure> {
        pcode::translate(
            &self.l.sla,
            &self.l.trees,
            bytes,
            addr,
            &mut |_| ctx,
            &mut |_| {},
            None,
        )
    }
}

/// Translates a run of instructions as Ghidra does, context flowing from
/// one to the next through a [`ContextDb`]: each instruction is decoded in
/// the context in force at its address, and its `globalset`s (an ARM `blx`
/// switching to Thumb) take effect for the code they name.
pub struct Translator {
    pub lang: Language,
    pub db: ContextDb,
    cache: pcode::Cache,
}

impl Translator {
    pub fn new(lang: Language) -> Translator {
        Translator {
            db: lang.context_db(),
            cache: pcode::Cache::new(&lang.l.sla),
            lang,
        }
    }

    /// The instruction at byte address `addr`; `bytes` start there and
    /// should hold any delay slot too.
    pub fn translate(&mut self, bytes: &[u8], addr: u64) -> Result<crate::pcode::Insn, Failure> {
        let word = self.lang.word();
        let db = std::cell::RefCell::new(&mut self.db);
        pcode::translate(
            &self.lang.l.sla,
            &self.lang.l.trees,
            bytes,
            addr,
            &mut |a| db.borrow().get(a),
            &mut |c| db.borrow_mut().commit(c, word),
            Some(&mut self.cache),
        )
    }
}

/// Every instruction of `bytes`, loaded at address `base` (in the code
/// space's units), with its p-code, in the format of Ghidra's
/// `pcode_dump`: a header line per instruction (`0x1000 4 add r0,r1,r2`;
/// `bad`, `unimpl` or `error` when Ghidra can't translate it) and each op
/// indented below. Bytes past the end read as zeros, as Ghidra's loader
/// pads them; at most `limit` instructions.
pub fn pcode_listing(lang: Language, bytes: &[u8], base: u64, limit: usize) -> String {
    let spaces = lang.spaces();
    let align = lang.alignment();
    let word = lang.word();
    let mut t = Translator::new(lang);
    let n = bytes.len();
    let mut padded = Vec::with_capacity(n + 64);
    padded.extend_from_slice(bytes);
    padded.resize(n + 64, 0);
    let mut out = String::new();
    let mut at = 0u64;
    let mut count = 0;
    while (at as usize) < n && count < limit {
        count += 1;
        let addr = base.wrapping_mul(word).wrapping_add(at);
        let unit = addr / word;
        match t.translate(&padded[at as usize..], addr) {
            Ok(i) => {
                out.push_str(&crate::pcode::show(
                    &crate::pcode::Insn { addr: unit, ..i },
                    &spaces,
                ));
                at += i.len.max(1) as u64;
            }
            Err(Failure::Unimpl { len, text }) => {
                let len = if len > 0 { len as u64 } else { align };
                out.push_str(&format!("0x{unit:x} {len} unimpl {text}\n"));
                at += len;
            }
            Err(Failure::Bad) => {
                out.push_str(&format!("0x{unit:x} {align} bad\n"));
                at += align;
            }
            Err(Failure::Error(_)) => {
                out.push_str(&format!("0x{unit:x} {align} error\n"));
                at += align;
            }
        }
    }
    out
}

/// One instruction of a p-code listing over a loaded image.
#[derive(Clone, Debug)]
pub struct PcodeRow {
    /// Byte address.
    pub addr: u64,
    /// Bytes, delay slot included.
    pub len: u32,
    /// Ghidra's disassembly (empty when there is none).
    pub text: String,
    pub ops: Vec<crate::pcode::Op>,
    /// Why there is no p-code: `bad`, `unimpl` or `error`.
    pub fail: Option<&'static str>,
}

/// The p-code of up to `count` instructions from `start` on, in order, as
/// Ghidra translates them, with the language used. `None` when no embedded
/// language describes the image's CPU.
pub fn pcode_rows(
    image: &crate::image::Image,
    start: u64,
    count: usize,
) -> Option<(Language, Vec<PcodeRow>)> {
    let lang = Language::for_pcode(image.arch())?;
    let align = lang.alignment();
    let mut t = Translator::new(lang);
    let mut rows = Vec::new();
    let mut at = start;
    while rows.len() < count {
        let b = image.bytes(at);
        if b.is_empty() {
            break;
        }
        // Zeros past the end of the region, as Ghidra's loader pads.
        let mut buf = b[..b.len().min(64)].to_vec();
        buf.resize(64, 0);
        let (row, step) = match t.translate(&buf, at) {
            Ok(i) => {
                let n = i.len.max(1) as u64;
                (
                    PcodeRow {
                        addr: at,
                        len: i.len,
                        text: i.text,
                        ops: i.ops,
                        fail: None,
                    },
                    n,
                )
            }
            Err(f) => {
                let (why, len, text) = match f {
                    Failure::Bad => ("bad", align, String::new()),
                    Failure::Unimpl { len, text } => {
                        ("unimpl", if len > 0 { len as u64 } else { align }, text)
                    }
                    Failure::Error(_) => ("error", align, String::new()),
                };
                (
                    PcodeRow {
                        addr: at,
                        len: len as u32,
                        text,
                        ops: Vec::new(),
                        fail: Some(why),
                    },
                    len,
                )
            }
        };
        rows.push(row);
        at = match at.checked_add(step) {
            Some(a) => a,
            None => break,
        };
    }
    Some((lang, rows))
}

/// An op with registers named, as a listing shows p-code under an
/// instruction: `RSP = INT_SUB RSP, 0x8:8`; constants as `value:size`,
/// temporaries as `$U` and their offset, anything else as Ghidra's
/// `(space,offset,size)`.
pub fn show_named(lang: &Language, spaces: &crate::pcode::Spaces, op: &crate::pcode::Op) -> String {
    let vn = |v: &crate::pcode::Varnode| -> String {
        let space = spaces.get(v.space);
        match space.map(|s| s.kind) {
            Some(crate::pcode::SpaceKind::Constant) => format!("0x{:x}:{}", v.offset, v.size),
            Some(crate::pcode::SpaceKind::Unique) => format!("$U{:x}:{}", v.offset, v.size),
            _ => {
                let exact = lang
                    .sla()
                    .vars
                    .iter()
                    .find(|r| r.space == v.space && r.offset == v.offset && r.size == v.size);
                match exact {
                    Some(r) => r.name.clone(),
                    None => format!(
                        "({},0x{:x},{})",
                        space.map_or("?", |s| s.name.as_str()),
                        v.offset,
                        v.size
                    ),
                }
            }
        }
    };
    let mut s = String::new();
    if let Some(o) = &op.out {
        s.push_str(&vn(o));
        s.push_str(" = ");
    }
    s.push_str(op.code.name());
    for (k, i) in op.ins.iter().enumerate() {
        s.push_str(if k == 0 { " " } else { ", " });
        if k == 0
            && matches!(
                op.code,
                crate::pcode::Opcode::Load | crate::pcode::Opcode::Store
            )
        {
            s.push_str(&format!(
                "[{}]",
                spaces.get(i.offset as u16).map_or("?", |s| s.name.as_str())
            ));
        } else {
            s.push_str(&vn(i));
        }
    }
    s
}
