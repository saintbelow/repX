//! `.cspec`: a compiler's conventions: how big its types are and how they
//! align, the stack pointer and where calls keep their return address, the
//! prototype models (where each parameter and return value goes, which
//! registers a call preserves or destroys), and code a call or a user-defined
//! operation stands for (call fixups and callother fixups, as p-code text).
//!
//! Ported from Ghidra 12.0.3's architecture.cc
//! (`Architecture::parseCompilerConfig`), fspec.cc (`ProtoModel::decode`,
//! `ParamListStandard::decode`, `ParamEntry::decode`, `EffectRecord`) and
//! type.cc (`TypeFactory::decodeDataOrganization`) (Apache-2.0); see
//! third_party/ghidra/NOTICE.

use super::ldefs::{boolean, int, need};
use super::pspec::{self, ContextSet, Range};
use crate::xml::{self, Element};

/// Where a value lives.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Loc {
    Register(String),
    /// A `<varnode>`: space, offset and size.
    Varnode(String, u64, u32),
    /// A `<pentry>`'s `<addr>`: space and offset; the entry gives the size.
    Addr(String, u64),
    /// Pieces joined into one value, most significant first.
    Join(Vec<String>),
}

impl Loc {
    fn read(e: &Element) -> Result<Loc, String> {
        match e.name.as_str() {
            "register" => Ok(Loc::Register(need(e, "name")?.to_string())),
            "varnode" => Ok(Loc::Varnode(
                need(e, "space")?.to_string(),
                int(need(e, "offset")?).ok_or("varnode offset")? as u64,
                int(need(e, "size")?)
                    .and_then(|s| u32::try_from(s).ok())
                    .ok_or("varnode size")?,
            )),
            "addr" => {
                let space = need(e, "space")?;
                if space == "join" {
                    let mut pieces = Vec::new();
                    for k in 1.. {
                        match e.attr(&format!("piece{k}")) {
                            Some(p) => pieces.push(p.to_string()),
                            None => break,
                        }
                    }
                    Ok(Loc::Join(pieces))
                } else {
                    let off = e.attr("offset").map_or(Some(0), int).ok_or("addr offset")?;
                    Ok(Loc::Addr(space.to_string(), off as u64))
                }
            }
            other => Err(format!("<{other}> isn't a location")),
        }
    }

    /// The register's name, if this is one.
    pub fn register(&self) -> Option<&str> {
        match self {
            Loc::Register(r) => Some(r),
            _ => None,
        }
    }

    /// Printed as the reference dump prints it.
    pub fn show(&self, size: Option<i64>) -> String {
        match self {
            Loc::Register(r) => r.clone(),
            Loc::Varnode(s, o, n) => format!("{s}:{o:#x}:{n}"),
            Loc::Addr(s, o) if s == "stack" => format!("{s}:{o:#x}"),
            Loc::Addr(s, o) => format!("{s}:{o:#x}:{}", size.unwrap_or(0)),
            Loc::Join(p) => format!("join:{}", p.join("+")),
        }
    }
}

/// One `<pentry>`: a place a parameter or return value can go.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Storage class: `general`, `float`, `ptr`, `hiddenret`, `vector`, or
    /// `class1`..`class4`.
    pub storage: String,
    pub loc: Loc,
    pub minsize: i64,
    pub maxsize: i64,
    /// Alignment of stack slots; 0 for an entry that holds one value.
    pub align: i64,
    /// How a smaller value is extended: `none`, `zero`, `sign`, `inttype`,
    /// `float`.
    pub extension: String,
    /// The `<group>` it belongs to, for entries allocated together.
    pub group: Option<usize>,
}

/// An `<input>` or `<output>` list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParamList {
    pub entries: Vec<Entry>,
    /// Every register entry is also killed by a call.
    pub killed_by_call: bool,
    /// Bigger values are passed by pointer.
    pub pointer_max: i64,
    pub this_before_ret_pointer: bool,
    /// The `<rule>` elements (the newer way of assigning storage), by the
    /// name of each one's first child, such as `datatype`.
    pub rules: Vec<Element>,
}

/// A prototype model: a calling convention.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Model {
    pub name: String,
    /// Bytes the callee pops besides the return address; `None` is Ghidra's
    /// `unknown`.
    pub extrapop: Option<i64>,
    pub stackshift: Option<i64>,
    /// `register` for models whose parameters go in registers by name.
    pub strategy: Option<String>,
    pub has_this: bool,
    pub constructor: bool,
    pub input: ParamList,
    pub output: ParamList,
    pub unaffected: Vec<Loc>,
    pub killed_by_call: Vec<Loc>,
    pub return_address: Vec<Loc>,
    pub likely_trash: Vec<Loc>,
    pub internal_storage: Vec<Loc>,
    pub local_range: Vec<Range>,
    pub param_range: Vec<Range>,
    /// `(inject, body)`: p-code run on entry to or return from the function.
    pub pcode: Vec<(String, String)>,
}

/// A call fixup: p-code that stands for calls to the named functions.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallFixup {
    pub name: String,
    pub targets: Vec<String>,
    pub body: String,
}

/// A callother fixup: p-code for a user-defined operation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CallOtherFixup {
    pub target_op: String,
    pub inputs: Vec<String>,
    pub body: String,
}

/// `<data_organization>`: sizes in bytes; `None` where the file is silent.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DataOrg {
    pub absolute_max_alignment: Option<u32>,
    pub machine_alignment: Option<u32>,
    pub default_alignment: Option<u32>,
    pub default_pointer_alignment: Option<u32>,
    pub pointer_size: Option<u32>,
    pub pointer_shift: Option<u32>,
    pub char_size: Option<u32>,
    pub char_signed: Option<bool>,
    pub wchar_size: Option<u32>,
    pub short_size: Option<u32>,
    pub integer_size: Option<u32>,
    pub long_size: Option<u32>,
    pub long_long_size: Option<u32>,
    pub float_size: Option<u32>,
    pub double_size: Option<u32>,
    pub long_double_size: Option<u32>,
    /// Microsoft's bit-field packing.
    pub ms_bitfields: Option<bool>,
    /// `(size, alignment)` pairs.
    pub size_alignment: Vec<(u32, u32)>,
}

impl DataOrg {
    /// Alignment by size, 1 up to the largest size given, as Ghidra fills
    /// the gaps (each size takes the alignment of the size below it);
    /// Ghidra's default map when the file gives none.
    pub fn alignment_map(&self) -> Vec<u32> {
        if self.size_alignment.is_empty() {
            return vec![1, 2, 2, 4, 4, 4, 4, 8];
        }
        let max = self.size_alignment.iter().map(|p| p.0).max().unwrap_or(0) as usize;
        let mut map: Vec<Option<u32>> = vec![None; max.min(4096) + 1];
        for &(s, a) in &self.size_alignment {
            if let Some(m) = map.get_mut(s as usize) {
                *m = Some(a);
            }
        }
        let mut cur = 1;
        map.iter()
            .skip(1)
            .map(|m| {
                if let Some(a) = m {
                    cur = *a;
                }
                cur
            })
            .collect()
    }
}

/// The stack pointer and which way the stack grows.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StackPointer {
    pub register: String,
    pub space: String,
    pub grows_negative: bool,
}

/// Everything a `.cspec` says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Cspec {
    pub data_org: DataOrg,
    pub stack_pointer: Option<StackPointer>,
    pub return_address: Option<Loc>,
    /// The model functions use unless told otherwise.
    pub default_model: Option<String>,
    pub models: Vec<Model>,
    /// `(name, parent)`: another name for a model.
    pub aliases: Vec<(String, String)>,
    /// `<resolveprototype>`: a name for choosing among models, and those
    /// models.
    pub resolve: Vec<(String, Vec<String>)>,
    pub call_fixups: Vec<CallFixup>,
    pub callother_fixups: Vec<CallOtherFixup>,
    /// Registers better split into their halves.
    pub prefer_split: Vec<String>,
    pub global: Vec<Range>,
    pub context: Vec<ContextSet>,
    pub tracked: Vec<ContextSet>,
    /// Alignment of function pointers, whose low bits may hold a mode.
    pub funcptr_align: Option<u32>,
}

impl Cspec {
    /// A model by name, aliases followed.
    pub fn model(&self, name: &str) -> Option<&Model> {
        let real = self
            .aliases
            .iter()
            .find(|a| a.0 == name)
            .map_or(name, |a| a.1.as_str());
        self.models.iter().find(|m| m.name == real)
    }

    /// The default model.
    pub fn default_proto(&self) -> Option<&Model> {
        self.model(self.default_model.as_deref()?)
    }
}

fn size_attr(e: &Element, k: &str) -> Result<Option<i64>, String> {
    e.attr(k)
        .map(|v| int(v).ok_or_else(|| format!("{k} {v:?} in <{}>", e.name)))
        .transpose()
}

fn locs(e: &Element) -> Result<Vec<Loc>, String> {
    e.elements().map(Loc::read).collect()
}

fn entry(e: &Element, group: Option<usize>) -> Result<Entry, String> {
    let minsize = size_attr(e, "minsize")?.ok_or("<pentry> has no minsize")?;
    let maxsize = size_attr(e, "maxsize")?.ok_or("<pentry> has no maxsize")?;
    // `size` is the old spelling of `align`.
    let mut align = size_attr(e, "align")?
        .or(size_attr(e, "size")?)
        .unwrap_or(0);
    if align == maxsize {
        align = 0;
    }
    let storage = e
        .attr("storage")
        .or_else(|| e.attr("metatype"))
        .unwrap_or("general");
    let storage = match storage {
        "pointer" => "ptr",
        s => s,
    };
    if !matches!(
        storage,
        "general"
            | "float"
            | "ptr"
            | "hiddenret"
            | "vector"
            | "class1"
            | "class2"
            | "class3"
            | "class4"
    ) {
        return Err(format!("storage class {storage:?}"));
    }
    let extension = e.attr("extension").unwrap_or("none");
    if !matches!(extension, "none" | "zero" | "sign" | "inttype" | "float") {
        return Err(format!("extension {extension:?}"));
    }
    let loc = e
        .elements()
        .next()
        .ok_or("<pentry> has no location")
        .and_then(|l| Loc::read(l).map_err(|_| "<pentry> location"))?;
    Ok(Entry {
        storage: storage.to_string(),
        loc,
        minsize,
        maxsize,
        align,
        extension: extension.to_string(),
        group,
    })
}

fn param_list(e: &Element) -> Result<ParamList, String> {
    let mut p = ParamList {
        killed_by_call: e.attr("killedbycall").is_some_and(boolean),
        pointer_max: size_attr(e, "pointermax")?.unwrap_or(0),
        this_before_ret_pointer: e.attr("thisbeforeretpointer").is_some_and(boolean),
        ..ParamList::default()
    };
    let mut groups = 0;
    for c in e.elements() {
        match c.name.as_str() {
            "pentry" => p.entries.push(entry(c, None)?),
            "group" => {
                for x in c.all("pentry") {
                    p.entries.push(entry(x, Some(groups))?);
                }
                groups += 1;
            }
            "rule" => p.rules.push(c.clone()),
            other => return Err(format!("<{other}> in a parameter list")),
        }
    }
    Ok(p)
}

fn ranges(e: &Element) -> Result<Vec<Range>, String> {
    e.all("range").map(range).collect()
}

fn range(e: &Element) -> Result<Range, String> {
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

fn model(e: &Element) -> Result<Model, String> {
    let extrapop = need(e, "extrapop")?;
    let mut m = Model {
        name: need(e, "name")?.to_string(),
        extrapop: if extrapop == "unknown" {
            None
        } else {
            Some(int(extrapop).ok_or_else(|| format!("extrapop {extrapop:?}"))?)
        },
        stackshift: size_attr(e, "stackshift")?,
        strategy: e.attr("strategy").map(str::to_string),
        has_this: e.attr("hasthis").is_some_and(boolean),
        constructor: e.attr("constructor").is_some_and(boolean),
        ..Model::default()
    };
    if m.name == "__thiscall" {
        m.has_this = true;
    }
    for c in e.elements() {
        match c.name.as_str() {
            "input" => m.input = param_list(c)?,
            "output" => m.output = param_list(c)?,
            "unaffected" => m.unaffected = locs(c)?,
            "killedbycall" => m.killed_by_call = locs(c)?,
            "returnaddress" => m.return_address = locs(c)?,
            "likelytrash" => m.likely_trash = locs(c)?,
            "internal_storage" => m.internal_storage = locs(c)?,
            "localrange" => m.local_range = ranges(c)?,
            "paramrange" => m.param_range = ranges(c)?,
            "pcode" => m.pcode.push((
                c.attr("inject").unwrap_or("").to_string(),
                c.child("body").map(|b| b.text()).unwrap_or_default(),
            )),
            other => return Err(format!("<{other}> in <prototype>")),
        }
    }
    Ok(m)
}

fn data_org(e: &Element) -> Result<DataOrg, String> {
    let mut d = DataOrg::default();
    for c in e.elements() {
        let value = || -> Result<Option<u32>, String> {
            Ok(Some(
                size_attr(c, "value")?
                    .and_then(|v| u32::try_from(v).ok())
                    .ok_or_else(|| format!("<{}> value", c.name))?,
            ))
        };
        match c.name.as_str() {
            "absolute_max_alignment" => d.absolute_max_alignment = value()?,
            "machine_alignment" => d.machine_alignment = value()?,
            "default_alignment" => d.default_alignment = value()?,
            "default_pointer_alignment" => d.default_pointer_alignment = value()?,
            "pointer_size" => d.pointer_size = value()?,
            "pointer_shift" => d.pointer_shift = value()?,
            "char_size" => d.char_size = value()?,
            "char_type" => d.char_signed = Some(c.attr("signed").is_some_and(boolean)),
            "wchar_size" => d.wchar_size = value()?,
            "short_size" => d.short_size = value()?,
            "integer_size" => d.integer_size = value()?,
            "long_size" => d.long_size = value()?,
            "long_long_size" => d.long_long_size = value()?,
            "float_size" => d.float_size = value()?,
            "double_size" => d.double_size = value()?,
            "long_double_size" => d.long_double_size = value()?,
            "bitfield_packing" => {
                d.ms_bitfields = c
                    .child("use_MS_convention")
                    .map(|u| u.attr("value").is_some_and(boolean))
            }
            "size_alignment_map" => {
                for x in c.all("entry") {
                    let s = size_attr(x, "size")?.ok_or("entry size")?;
                    let a = size_attr(x, "alignment")?.ok_or("entry alignment")?;
                    d.size_alignment.push((
                        u32::try_from(s).map_err(|_| "entry size")?,
                        u32::try_from(a).map_err(|_| "entry alignment")?,
                    ));
                }
            }
            _ => {}
        }
    }
    Ok(d)
}

fn pcode_body(e: &Element) -> String {
    e.child("pcode")
        .and_then(|p| p.child("body"))
        .map(|b| b.text())
        .unwrap_or_default()
}

/// Read a `.cspec`.
pub fn parse(text: &str) -> Result<Cspec, String> {
    let root = xml::parse(text)?;
    if root.name != "compiler_spec" {
        return Err(format!("<{}> isn't <compiler_spec>", root.name));
    }
    let mut c = Cspec::default();
    for e in root.elements() {
        match e.name.as_str() {
            "data_organization" => c.data_org = data_org(e)?,
            "stackpointer" => {
                c.stack_pointer = Some(StackPointer {
                    register: need(e, "register")?.to_string(),
                    space: need(e, "space")?.to_string(),
                    grows_negative: e.attr("growth").map_or(true, |g| g == "negative"),
                })
            }
            "returnaddress" => c.return_address = e.elements().next().map(Loc::read).transpose()?,
            "default_proto" => {
                for p in e.all("prototype") {
                    let m = model(p)?;
                    c.default_model = Some(m.name.clone());
                    c.models.push(m);
                }
            }
            "prototype" => c.models.push(model(e)?),
            "modelalias" => c
                .aliases
                .push((need(e, "name")?.to_string(), need(e, "parent")?.to_string())),
            "callfixup" => c.call_fixups.push(CallFixup {
                name: need(e, "name")?.to_string(),
                targets: e
                    .all("target")
                    .map(|t| need(t, "name").map(str::to_string))
                    .collect::<Result<_, _>>()?,
                body: pcode_body(e),
            }),
            "callotherfixup" => c.callother_fixups.push(CallOtherFixup {
                target_op: need(e, "targetop")?.to_string(),
                inputs: e
                    .child("pcode")
                    .map(|p| {
                        p.all("input")
                            .filter_map(|i| i.attr("name").map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
                body: pcode_body(e),
            }),
            "prefersplit" => {
                for r in e.all("register") {
                    c.prefer_split.push(need(r, "name")?.to_string());
                }
            }
            "global" => {
                for r in e.all("range") {
                    c.global.push(range(r)?);
                }
            }
            "context_data" => pspec::context_data(e, &mut c.context, &mut c.tracked)?,
            "funcptr" => {
                c.funcptr_align = size_attr(e, "align")?.and_then(|v| u32::try_from(v).ok())
            }
            "resolveprototype" => c.resolve.push((
                need(e, "name")?.to_string(),
                e.all("model")
                    .map(|m| need(m, "name").map(str::to_string))
                    .collect::<Result<_, _>>()?,
            )),
            // Read by Ghidra, not yet used by repX.
            "spacebase"
            | "nohighptr"
            | "aggressivetrim"
            | "enum"
            | "segmentop"
            | "readonly"
            | "eval_called_prototype"
            | "eval_current_prototype"
            | "deadcodedelay"
            | "inferptrbounds" => {}
            other => return Err(format!("<{other}> in <compiler_spec>")),
        }
    }
    // Ghidra always has a __thiscall: the default model, if nothing else.
    if !c.models.iter().any(|m| m.name == "__thiscall")
        && !c.aliases.iter().any(|a| a.0 == "__thiscall")
    {
        if let Some(d) = &c.default_model {
            c.aliases.push(("__thiscall".to_string(), d.clone()));
        }
    }
    Ok(c)
}
