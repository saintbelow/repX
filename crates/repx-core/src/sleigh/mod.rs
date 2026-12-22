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
mod decode;
mod lz;
pub mod model;

pub use decode::{Commit, Ctx};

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
        Some(Language {
            def,
            l: loaded(def.sla)?,
        })
    }

    /// The language that decodes `arch`, if one is embedded.
    pub fn of(arch: crate::Arch) -> Option<Language> {
        if let crate::Arch::Sleigh(i) = arch {
            return Language::by_index(i as usize);
        }
        Language::get(arch.sleigh_id()?)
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

    /// Bytes per address unit of the code space (2 for AVR and PIC).
    pub fn word(&self) -> u64 {
        self.l.sla.space_wordsize(self.l.sla.default_space)
    }

    /// Instruction alignment, in bytes.
    pub fn alignment(&self) -> u64 {
        (self.l.sla.alignment as u64).max(1)
    }
}
