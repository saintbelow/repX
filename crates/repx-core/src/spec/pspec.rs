//! `.pspec`: a processor's defaults: its program counter, how its registers
//! are grouped and shown, initial context, memory that is volatile, symbols
//! and memory blocks every program for it has, and segmented addressing.
//!
//! Ported from Ghidra 12.0.3's architecture.cc
//! (`Architecture::parseProcessorConfig`), globalcontext.cc
//! (`ContextInternal::decodeFromSpec`) and SleighLanguage.java
//! (Apache-2.0); see third_party/ghidra/NOTICE.

use super::ldefs::{boolean, int, need};
use crate::xml::{self, Element};

/// Everything a `.pspec` says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pspec {
    pub properties: Vec<(String, String)>,
    pub program_counter: Option<String>,
    /// The space data lives in, where it isn't the default.
    pub data_space: Option<String>,
    /// `(space, type)`: segmented addressing, such as x86 real mode.
    pub segmented_address: Option<(String, String)>,
    pub segment_ops: Vec<SegmentOp>,
    pub context: Vec<ContextSet>,
    pub tracked: Vec<ContextSet>,
    pub registers: Vec<RegisterData>,
    pub volatile: Vec<Range>,
    pub incidental_copy: Vec<String>,
    pub default_symbols: Vec<Symbol>,
    pub memory_blocks: Vec<MemoryBlock>,
    pub infer_ptr_bounds: Vec<Range>,
    /// Names of jump-table helpers (`<jumpassist>`).
    pub jump_assist: Vec<String>,
}

/// An address range in a space; `first`/`last` absent means all of it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Range {
    pub space: String,
    pub first: Option<u64>,
    pub last: Option<u64>,
}

impl Range {
    fn read(e: &Element) -> Result<Range, String> {
        let num = |k: &str| -> Result<Option<u64>, String> {
            e.attr(k)
                .map(|v| int(v).map(|n| n as u64).ok_or_else(|| format!("{k} {v:?}")))
                .transpose()
        };
        Ok(Range {
            space: need(e, "space")?.to_string(),
            first: num("first")?,
            last: num("last")?,
        })
    }

    /// Whether the range holds `offset` of `space`.
    pub fn contains(&self, space: &str, offset: u64) -> bool {
        self.space == space
            && self.first.map_or(true, |f| f <= offset)
            && self.last.map_or(true, |l| offset <= l)
    }
}

/// A `<context_set>` or `<tracked_set>`: values over a range.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ContextSet {
    pub range: Range,
    /// `(name, value, description)`.
    pub values: Vec<(String, u64, Option<String>)>,
}

/// How a register is shown: `<register_data>`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegisterData {
    pub name: String,
    pub group: Option<String>,
    pub hidden: bool,
    pub rename: Option<String>,
    pub alias: Option<String>,
    pub vector_lane_sizes: Option<String>,
    pub volatile: bool,
}

/// A label every program for the processor has (`<default_symbols>`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Symbol {
    pub name: String,
    /// As written: `space:offset` or an offset in the default space.
    pub address: String,
    pub kind: Option<String>,
    pub entry: bool,
    pub volatile: bool,
    pub size: Option<u32>,
    pub description: Option<String>,
}

/// A memory block every program for the processor has.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MemoryBlock {
    pub name: String,
    pub start: String,
    pub length: u64,
    pub initialized: bool,
    pub mode: Option<String>,
    pub mapped: Option<String>,
}

/// A segment operation (`<segmentop>`): how a far pointer is formed.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SegmentOp {
    pub space: Option<String>,
    pub userop: Option<String>,
    pub far_pointer: bool,
}

pub(crate) fn sets(e: &Element) -> Result<ContextSet, String> {
    let mut s = ContextSet {
        range: Range::read(e)?,
        values: Vec::new(),
    };
    for v in e.all("set") {
        let val = need(v, "val")?;
        s.values.push((
            need(v, "name")?.to_string(),
            int(val).ok_or_else(|| format!("val {val:?}"))? as u64,
            v.attr("description").map(str::to_string),
        ));
    }
    Ok(s)
}

/// Read `<context_data>`: its context and tracked sets.
pub(crate) fn context_data(
    e: &Element,
    context: &mut Vec<ContextSet>,
    tracked: &mut Vec<ContextSet>,
) -> Result<(), String> {
    for c in e.elements() {
        match c.name.as_str() {
            "context_set" => context.push(sets(c)?),
            "tracked_set" => tracked.push(sets(c)?),
            other => return Err(format!("<{other}> in <context_data>")),
        }
    }
    Ok(())
}

/// Read a `.pspec`.
pub fn parse(text: &str) -> Result<Pspec, String> {
    let root = xml::parse(text)?;
    if root.name != "processor_spec" {
        return Err(format!("<{}> isn't <processor_spec>", root.name));
    }
    let mut p = Pspec::default();
    for e in root.elements() {
        match e.name.as_str() {
            "properties" => {
                for x in e.all("property") {
                    p.properties
                        .push((need(x, "key")?.to_string(), need(x, "value")?.to_string()));
                }
            }
            "programcounter" => p.program_counter = Some(need(e, "register")?.to_string()),
            "data_space" => p.data_space = Some(need(e, "space")?.to_string()),
            "segmented_address" => {
                p.segmented_address = Some((
                    need(e, "space")?.to_string(),
                    e.attr("type").unwrap_or("").to_string(),
                ))
            }
            "segmentop" => p.segment_ops.push(SegmentOp {
                space: e.attr("space").map(str::to_string),
                userop: e.attr("userop").map(str::to_string),
                far_pointer: e.attr("farpointer").is_some_and(boolean),
            }),
            "context_data" => context_data(e, &mut p.context, &mut p.tracked)?,
            "register_data" => {
                for r in e.all("register") {
                    p.registers.push(RegisterData {
                        name: need(r, "name")?.to_string(),
                        group: r.attr("group").map(str::to_string),
                        hidden: r.attr("hidden").is_some_and(boolean),
                        rename: r.attr("rename").map(str::to_string),
                        alias: r.attr("alias").map(str::to_string),
                        vector_lane_sizes: r.attr("vector_lane_sizes").map(str::to_string),
                        volatile: r.attr("volatile").is_some_and(boolean),
                    });
                }
            }
            "volatile" => {
                for r in e.all("range") {
                    p.volatile.push(Range::read(r)?);
                }
            }
            "incidentalcopy" => {
                for r in e.all("register") {
                    p.incidental_copy.push(need(r, "name")?.to_string());
                }
            }
            "default_symbols" => {
                for s in e.all("symbol") {
                    p.default_symbols.push(Symbol {
                        name: need(s, "name")?.to_string(),
                        address: need(s, "address")?.to_string(),
                        kind: s.attr("type").map(str::to_string),
                        entry: s.attr("entry").is_some_and(boolean),
                        volatile: s.attr("volatile").is_some_and(boolean),
                        size: s
                            .attr("size")
                            .and_then(int)
                            .and_then(|v| u32::try_from(v).ok()),
                        description: s.attr("description").map(str::to_string),
                    });
                }
            }
            "default_memory_blocks" => {
                for b in e.all("memory_block") {
                    p.memory_blocks.push(MemoryBlock {
                        name: need(b, "name")?.to_string(),
                        start: need(b, "start_address")?.to_string(),
                        length: int(need(b, "length")?).ok_or("memory_block length")? as u64,
                        initialized: b.attr("initialized").is_some_and(boolean),
                        mode: b.attr("mode").map(str::to_string),
                        mapped: b
                            .attr("bit_mapped_address")
                            .or_else(|| b.attr("byte_mapped_address"))
                            .map(str::to_string),
                    });
                }
            }
            "inferptrbounds" => {
                for r in e.all("range") {
                    p.infer_ptr_bounds.push(Range::read(r)?);
                }
            }
            "jumpassist" => p.jump_assist.push(need(e, "name")?.to_string()),
            "address_shift_amount" => {}
            other => return Err(format!("<{other}> in <processor_spec>")),
        }
    }
    Ok(p)
}

/// `(name, value)` pairs.
pub type Values = Vec<(String, u64)>;

/// The value of each context variable and tracked register at `offset` of
/// `space`, as Ghidra's context database holds them after reading the
/// sets in order: later sets override earlier ones. Tracked sets replace
/// each other whole.
pub fn context_at(
    context: &[ContextSet],
    tracked: &[ContextSet],
    space: &str,
    offset: u64,
) -> (Values, Values) {
    let mut ctx: Vec<(String, u64)> = Vec::new();
    for s in context.iter().filter(|s| s.range.contains(space, offset)) {
        for (n, v, _) in &s.values {
            match ctx.iter_mut().find(|c| &c.0 == n) {
                Some(c) => c.1 = *v,
                None => ctx.push((n.clone(), *v)),
            }
        }
    }
    let tr = tracked
        .iter()
        .rev()
        .find(|s| s.range.contains(space, offset))
        .map(|s| s.values.iter().map(|(n, v, _)| (n.clone(), *v)).collect())
        .unwrap_or_default();
    (ctx, tr)
}

/// Where SLEIGH keeps a context variable: the word of the context blob, and
/// the shift and mask of its bits there (Ghidra's `ContextBitRange`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContextField {
    pub name: String,
    pub word: usize,
    pub shift: u32,
    pub mask: u32,
}

/// Context values as Ghidra's context database holds them when the sets
/// are applied in order to a blob of 32-bit words laid out as `fields`
/// says: variables over the same bits change together. Every field's value.
pub fn context_values(sets: &[(String, u64)], fields: &[ContextField]) -> Vec<(String, u64)> {
    let words = fields.iter().map(|f| f.word + 1).max().unwrap_or(0).min(64);
    let mut blob = vec![0u32; words];
    for (name, v) in sets {
        if let Some(f) = fields.iter().find(|f| &f.name == name) {
            if let Some(w) = blob.get_mut(f.word) {
                let m = f.mask.checked_shl(f.shift).unwrap_or(0);
                *w = (*w & !m) | (((*v as u32) & f.mask).checked_shl(f.shift).unwrap_or(0));
            }
        }
    }
    fields
        .iter()
        .map(|f| {
            let w = blob.get(f.word).copied().unwrap_or(0);
            (
                f.name.clone(),
                u64::from(w.checked_shr(f.shift).unwrap_or(0) & f.mask),
            )
        })
        .collect()
}
