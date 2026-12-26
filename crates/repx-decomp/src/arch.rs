// Ported from Ghidra 12.0.3's architecture.cc, sleigh_arch.cc, translate.cc
// (AddrSpaceManager), loadimage_xml.cc and globalcontext.cc (Apache-2.0);
// see third_party/ghidra/NOTICE.
//! A program as the decompiler sees it: its language (spaces, registers,
//! calling conventions, tracked context), its bytes, and its symbols.
//!
//! Language details come from Ghidra's `.ldefs`, `.pspec` and `.cspec`
//! files as `repx_core::spec` bundles and reads them; a folder of
//! replacement files can stand in for bundled ones (the datatests use
//! Ghidra 12.0.3's own copies where repX's bundle differs).

use crate::address::*;
use crate::fspec::ProtoModel;
use crate::translate::{RegisterMap, Translate};
use repx_core::pcode;
use repx_core::xml::Element;
use std::cell::RefCell;
use std::collections::BTreeMap;

/// Language files that replace bundled ones: a folder per processor
/// family, holding `.pspec` and `.cspec` files by name.
pub struct SpecDir(pub std::path::PathBuf);

impl SpecDir {
    fn read(&self, family: &str, name: &str) -> Option<String> {
        std::fs::read_to_string(self.0.join(family).join(name)).ok()
    }
}

/// The parts of a language definition the decompiler reads.
#[derive(Clone, Debug)]
pub struct LanguageSpec {
    pub id: String,
    pub pspec: Element,
    pub cspec: Element,
}

/// Find `arch` ("x86:LE:64:default:gcc") among the languages
/// `repx_core::spec` reads from the `.ldefs`, and read its processor and
/// compiler specifications, as `SleighArchitecture` does (an unknown
/// compiler falls back to "default", then the first). Files in
/// `overrides` replace the bundled ones of the same name.
pub fn load_language(arch: &str, overrides: Option<&SpecDir>) -> Result<LanguageSpec, String> {
    let parts: Vec<&str> = arch.split(':').collect();
    if parts.len() < 4 {
        return Err(format!("bad language id {arch}"));
    }
    let lang = parts[..4].join(":");
    let compiler = parts.get(4).copied().unwrap_or("default");
    let l = repx_core::spec::language(&lang)
        .ok_or_else(|| format!("No sleigh specification for {lang}"))?;
    let comps = &l.compilers;
    if comps.is_empty() {
        return Err(format!("{lang} has no compiler"));
    }
    let pick = comps
        .iter()
        .find(|c| c.id == compiler)
        .or_else(|| comps.iter().find(|c| c.id == "default"))
        .unwrap_or(&comps[0]);
    let read = |name: &str| -> Result<String, String> {
        if let Some(t) = overrides.and_then(|o| o.read(&l.family, name)) {
            return Ok(t);
        }
        repx_core::spec::language_file(&l.family, name)
            .map(str::to_string)
            .ok_or_else(|| format!("missing {name}"))
    };
    let ptext = read(&l.processorspec)?;
    let ctext = read(&pick.spec)?;
    Ok(LanguageSpec {
        id: lang,
        pspec: repx_core::xml::parse(&ptext)?,
        cspec: repx_core::xml::parse(&ctext)?,
    })
}

/// One chunk of a program's bytes (`LoadImageXml`).
#[derive(Clone, Debug)]
pub struct Chunk {
    pub addr: Address,
    pub bytes: Vec<u8>,
    pub readonly: bool,
}

/// A register tracked to a known value at function starts
/// (`TrackedContext`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tracked {
    pub loc: VarnodeData,
    pub val: u64,
    /// The addresses it applies to; empty for everywhere.
    pub range: Option<(Address, Address)>,
}

/// What console commands record for analyses not ported yet: declared
/// prototypes, non-returning functions, forced display formats and
/// instruction comments. Names and storage live in the symbol database
/// (`symboltab`).
#[derive(Clone, Debug, Default)]
pub struct Symbols {
    /// The prototype of each function whose `Funcdata` exists, by entry
    /// (`FunctionSymbol::getFunction()->getFuncProto()`), as callers see
    /// it.
    pub funcprotos: BTreeMap<Address, crate::fspec::FuncProto>,
    /// Display formats forced on data types (`force datatype`).
    pub type_formats: BTreeMap<crate::types::TypeId, String>,
    /// Instruction comments (`comment instruction`): function, address, text.
    pub comments: Vec<(Address, Address, String)>,
}

/// Global options (`Architecture`'s settings and `options.cc`).
#[derive(Clone, Debug)]
pub struct Options {
    pub readonlypropagate: bool,
    pub max_instructions: u32,
    pub infer_pointers: bool,
    pub analyze_for_loops: bool,
    pub nan_ignore_all: bool,
    pub nan_ignore_compare: bool,
    pub max_implied_ref: i32,
    pub max_term_duplication: i32,
    pub trim_recurse_max: i32,
    pub alias_block_level: i32,
}

impl Default for Options {
    fn default() -> Options {
        Options {
            readonlypropagate: false,
            max_instructions: 100000,
            infer_pointers: true,
            analyze_for_loops: true,
            nan_ignore_all: false,
            nan_ignore_compare: true,
            max_implied_ref: 2,
            max_term_duplication: 2,
            trim_recurse_max: 5,
            alias_block_level: 2,
        }
    }
}

/// Everything the decompiler knows about a program and its language.
pub struct Architecture {
    pub spaces: SpaceManager,
    pub translate: Box<dyn Translate>,
    /// The translator's space index for each of ours, and back.
    pub to_ours: Vec<SpaceId>,
    pub regs: RegisterMap,
    pub default_size: i32,
    pub chunks: Vec<Chunk>,
    pub tracked: RefCell<Vec<Tracked>>,
    pub models: Vec<ProtoModel>,
    pub default_model: usize,
    /// Models for evaluating the current function and called ones.
    pub evalfp_current: Option<usize>,
    pub evalfp_called: Option<usize>,
    /// Low bits of function pointers that carry no address
    /// (`funcptr_align`, from a `<funcptr>` element).
    pub funcptr_align: i32,
    pub default_return_addr: Option<VarnodeData>,
    pub symbols: RefCell<Symbols>,
    /// Every scope and symbol (`symboltab`).
    pub symboltab: RefCell<crate::database::Database>,
    /// Functions the loader names (`LoadImageXml`'s symbols), read into
    /// the database after the specs (`readLoaderSymbols`).
    loader_symbols: Vec<(Address, String)>,
    pub options: RefCell<Options>,
    pub userops: Vec<String>,
    pub big_endian: bool,
    pub types: RefCell<crate::types::TypeFactory>,
    pub pointer_size: i32,
    pub alignment: u32,
    /// Joins made while decompiling.
    pub joins: RefCell<Vec<JoinRecord>>,
    /// Lane splits allowed for registers of each size (`lanerecords`).
    pub lanerecords: Vec<crate::transform::LanedRegister>,
}

fn attr_u64(s: &str) -> Option<u64> {
    let s = s.trim();
    if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else if let Some(n) = s.strip_prefix('-') {
        n.parse::<u64>().ok().map(|v| v.wrapping_neg())
    } else {
        s.parse().ok()
    }
}

/// Read an integer attribute as Ghidra does (decimal or 0x hex).
/// A boolean as Ghidra's decoder reads one.
pub fn read_bool(s: &str) -> bool {
    repx_core::spec::ldefs::boolean(s)
}

pub fn read_int(s: &str) -> Option<u64> {
    attr_u64(s)
}

impl Architecture {
    /// Build from a translator, a language's specifications and a datatest
    /// `<binaryimage>`.
    pub fn new(
        translate: Box<dyn Translate>,
        spec: &LanguageSpec,
        image: Option<&Element>,
    ) -> Result<Architecture, String> {
        let big_endian = translate.big_endian();
        let tspaces = translate.spaces().clone();
        // Ghidra's order: const, OTHER, unique, then the language's.
        let mut order: Vec<pcode::SpaceId> = vec![pcode::CONST];
        let other = tspaces.by_name("OTHER");
        if let Some(o) = other {
            order.push(o);
        }
        order.push(pcode::UNIQUE);
        for (k, _) in tspaces.0.iter().enumerate() {
            let k = k as pcode::SpaceId;
            if !order.contains(&k) {
                order.push(k);
            }
        }
        let mut spaces = SpaceManager {
            big_endian,
            ..SpaceManager::default()
        };
        let mut to_ours = vec![0 as SpaceId; tspaces.0.len()];
        for (idx, &k) in order.iter().enumerate() {
            let ts = &tspaces.0[k as usize];
            let info = translate.space_info(k);
            let kind = match ts.kind {
                pcode::SpaceKind::Constant => SpaceType::Constant,
                pcode::SpaceKind::Unique => SpaceType::Internal,
                _ => SpaceType::Processor,
            };
            let mut s = AddrSpace::new(
                &ts.name,
                kind,
                idx as SpaceId,
                ts.big_endian,
                ts.addr_size as u32,
                ts.word_size.max(1) as u32,
                0,
                info.delay,
                info.deadcode_delay,
            );
            match kind {
                SpaceType::Constant => {
                    s.flags &= !(HERITAGED | DOES_DEADCODE | BIG_ENDIAN);
                    s.flags |= if big_endian { BIG_ENDIAN } else { 0 };
                    s.addr_size = 8;
                    s.calc_scale_mask();
                }
                SpaceType::Internal => {
                    s.flags |= HASPHYSICAL;
                }
                _ => {
                    if ts.name == "OTHER" {
                        s.flags &= !(HERITAGED | DOES_DEADCODE);
                        s.flags |= IS_OTHERSPACE;
                        s.addr_size = 8;
                        s.calc_scale_mask();
                    } else {
                        s.flags |= HASPHYSICAL;
                    }
                }
            }
            to_ours[k as usize] = idx as SpaceId;
            spaces.spaces.push(s);
        }
        spaces.constant = 0;
        spaces.unique = to_ours[pcode::UNIQUE as usize];
        let code = tspaces
            .by_name(translate.default_code_space())
            .ok_or("no default code space")?;
        let data = tspaces
            .by_name(translate.default_data_space())
            .ok_or("no default data space")?;
        spaces.default_code = to_ours[code as usize];
        spaces.default_data = to_ours[data as usize];
        // The decompiler's own spaces.
        let n = spaces.spaces.len() as SpaceId;
        let mut fspec = AddrSpace::new("fspec", SpaceType::Fspec, n, big_endian, 8, 1, 0, 1, 1);
        fspec.flags &= !(HERITAGED | DOES_DEADCODE);
        let mut iop = AddrSpace::new("iop", SpaceType::Iop, n + 1, big_endian, 8, 1, 0, 1, 1);
        iop.flags &= !(HERITAGED | DOES_DEADCODE);
        let mut join = AddrSpace::new("join", SpaceType::Join, n + 2, big_endian, 4, 1, 0, 0, 0);
        join.flags &= !HERITAGED;
        spaces.fspec = n;
        spaces.iop = n + 1;
        spaces.join = n + 2;
        spaces.join_alloc = 0x10;
        spaces.spaces.push(fspec);
        spaces.spaces.push(iop);
        spaces.spaces.push(join);
        // Registers.
        let mut rl = Vec::new();
        for (name, v) in translate.registers() {
            rl.push((to_ours[v.space as usize], v.offset, v.size, name.clone()));
        }
        let regs = RegisterMap::new(rl);
        let default_size = spaces.get(spaces.default_code).addr_size as i32;
        let userops = translate.userop_names().to_vec();
        let alignment = translate.alignment();
        let mut arch = Architecture {
            spaces,
            translate,
            to_ours,
            regs,
            default_size,
            chunks: Vec::new(),
            tracked: RefCell::new(Vec::new()),
            models: Vec::new(),
            default_model: 0,
            evalfp_current: None,
            evalfp_called: None,
            funcptr_align: 0,
            default_return_addr: None,
            symbols: RefCell::new(Symbols::default()),
            symboltab: RefCell::new(crate::database::Database::new(true)),
            loader_symbols: Vec::new(),
            options: RefCell::new(Options::default()),
            userops,
            big_endian,
            types: RefCell::new(crate::types::TypeFactory::empty(Default::default())),
            pointer_size: default_size,
            alignment,
            joins: RefCell::new(Vec::new()),
            lanerecords: Vec::new(),
        };
        arch.assign_shortcuts();
        // Architecture::buildDatabase: the global scope.
        {
            let db = arch.symboltab.get_mut();
            let g = db.new_scope(0, "", None);
            db.attach_scope(g, None)?;
        }
        if let Some(img) = image {
            arch.load_image(img)?;
        }
        arch.parse_processor_config(&spec.pspec)?;
        arch.parse_compiler_config(&spec.cspec)?;
        arch.build_types();
        arch.fill_in_readonly_from_loader();
        arch.read_loader_symbols()?;
        Ok(arch)
    }

    /// `TypeFactory::setupSizes` and `buildCoreTypes`, once the compiler
    /// spec has given the data organization.
    fn build_types(&mut self) {
        let sp = self
            .spaces
            .stack
            .and_then(|s| self.spaces.get(s).spacebase.first().map(|p| p.size as i32));
        let dd = self.spaces.get(self.spaces.default_data);
        let model = self
            .models
            .get(self.default_model)
            .map(|m| (self.default_model, m.name.clone()));
        let cfg = crate::types::TypeConfig {
            stack_pointer_size: sp,
            data_addr_size: dd.addr_size as i32,
            data_wordsize: dd.word_size,
            data_big_endian: dd.is_big_endian(),
            default_model: model,
            default_size: self.default_size,
            max_basetype_size: 10,
        };
        let t = self.types.get_mut();
        t.config = cfg;
        t.setup_sizes();
        t.build_core_types();
    }

    /// As `AddrSpaceManager::assignShortcut`, in space order.
    fn assign_shortcuts(&mut self) {
        let mut used: Vec<char> = Vec::new();
        for s in self.spaces.spaces.iter_mut() {
            let mut c = match s.kind {
                SpaceType::Constant => '#',
                SpaceType::Processor => {
                    if s.name == "register" {
                        '%'
                    } else {
                        s.name.chars().next().unwrap_or('x')
                    }
                }
                SpaceType::Spacebase => 's',
                SpaceType::Internal => 'u',
                SpaceType::Fspec => 'f',
                SpaceType::Join => 'j',
                SpaceType::Iop => 'i',
            };
            if c.is_ascii_uppercase() {
                c = c.to_ascii_lowercase();
            }
            let mut collisions = 0;
            while used.contains(&c) {
                collisions += 1;
                if collisions > 26 {
                    c = 'z';
                    break;
                }
                c = if c.is_ascii_lowercase() {
                    (((c as u8 - b'a' + 1) % 26) + b'a') as char
                } else {
                    'a'
                };
            }
            used.push(c);
            s.shortcut = c;
        }
    }

    /// Our space for a translator varnode's space.
    pub fn our_space(&self, t: pcode::SpaceId) -> SpaceId {
        self.to_ours.get(t as usize).copied().unwrap_or(0)
    }

    pub fn stack_space(&self) -> Option<SpaceId> {
        self.spaces.stack
    }

    /// The register called `name`, as `Translate::getRegister`.
    pub fn register(&self, name: &str) -> Option<VarnodeData> {
        self.regs
            .by_name(name)
            .map(|(space, offset, size)| VarnodeData {
                space,
                offset,
                size,
            })
    }

    /// As `Sleigh::getRegisterName`.
    pub fn register_name(&self, space: SpaceId, off: u64, size: i32) -> Option<&str> {
        self.regs.name(space, off, size as u32)
    }

    pub fn space_by_name(&self, name: &str) -> Option<SpaceId> {
        self.spaces.by_name(name)
    }

    /// Decode a storage location from an element: `<register name>`,
    /// `<varnode space offset size>` or `<addr space offset>`.
    pub fn decode_varnode(&self, el: &Element) -> Result<VarnodeData, String> {
        if let Some(name) = el.attr("name").filter(|_| el.name == "register") {
            return self
                .register(name)
                .ok_or_else(|| format!("unknown register {name}"));
        }
        if let Some(name) = el.attr("name") {
            if el.attr("space").is_none() {
                return self
                    .register(name)
                    .ok_or_else(|| format!("unknown register {name}"));
            }
        }
        let sname = el.attr("space").ok_or("storage without a space")?;
        let space = self
            .space_by_name(sname)
            .ok_or_else(|| format!("unknown space {sname}"))?;
        if space == self.spaces.join {
            return self.decode_join(el);
        }
        let offset = el.attr("offset").and_then(attr_u64).unwrap_or(0);
        let size = el.attr("size").and_then(attr_u64).unwrap_or(0) as u32;
        Ok(VarnodeData {
            space,
            offset,
            size,
        })
    }

    /// As `JoinSpace::decodeAttributes`: `piece1`, `piece2`, ... (most
    /// significant first, a register name or `space:offset:size`) and an
    /// optional `logicalsize`.
    fn decode_join(&self, el: &Element) -> Result<VarnodeData, String> {
        let mut pieces: Vec<Option<VarnodeData>> = Vec::new();
        let mut logical = 0u32;
        for (k, v) in &el.attrs {
            if k == "logicalsize" {
                logical = attr_u64(v).unwrap_or(0) as u32;
                continue;
            }
            let Some(n) = k.strip_prefix("piece") else {
                continue;
            };
            let Ok(pos) = n.parse::<usize>() else {
                continue;
            };
            if pos == 0 || pos > 64 {
                continue;
            }
            let vd = match v.split_once(':') {
                None => self
                    .register(v)
                    .ok_or_else(|| format!("unknown register {v}"))?,
                Some((sp, rest)) => {
                    let (off, sz) = rest
                        .split_once(':')
                        .ok_or("join address piece attribute is malformed")?;
                    VarnodeData {
                        space: self
                            .space_by_name(sp)
                            .ok_or_else(|| format!("unknown space {sp}"))?,
                        offset: attr_u64(off).unwrap_or(0),
                        size: attr_u64(sz).unwrap_or(0) as u32,
                    }
                }
            };
            while pieces.len() < pos {
                pieces.push(None);
            }
            pieces[pos - 1] = Some(vd);
        }
        let pieces: Vec<VarnodeData> = pieces.into_iter().flatten().collect();
        if pieces.is_empty() {
            return Err("join address without pieces".into());
        }
        let a = self.find_add_join(&pieces, logical);
        let size = self.find_join(a.offset).map_or(0, |r| r.unified.size);
        Ok(VarnodeData {
            space: a.space,
            offset: a.offset,
            size,
        })
    }

    /// As `Range::decode`: `<range space first last>` or `<register name>`.
    pub fn decode_range(&self, el: &Element) -> Result<Range, String> {
        if el.name == "register" {
            let v = self.decode_varnode(el)?;
            return Ok(Range {
                space: v.space,
                first: v.offset,
                last: v.offset + v.size as u64 - 1,
            });
        }
        let sname = el.attr("space").ok_or("range without a space")?;
        let space = self
            .space_by_name(sname)
            .ok_or_else(|| format!("unknown space {sname}"))?;
        let first = el.attr("first").and_then(attr_u64).unwrap_or(0);
        let last = el
            .attr("last")
            .and_then(attr_u64)
            .unwrap_or(self.spaces.get(space).highest);
        Ok(Range { space, first, last })
    }

    fn load_image(&mut self, img: &Element) -> Result<(), String> {
        let mut chunks: BTreeMap<Address, (Vec<u8>, bool)> = BTreeMap::new();
        for el in img.elements() {
            let space_name = el.attr("space").unwrap_or("ram");
            let space = self
                .space_by_name(space_name)
                .ok_or_else(|| format!("unknown space {space_name}"))?;
            let off = el.attr("offset").and_then(attr_u64).unwrap_or(0);
            let addr = Address::new(space, off);
            match el.name.as_str() {
                "symbol" => {
                    let name = el.attr("name").unwrap_or("").to_string();
                    self.loader_symbols.push((addr, name));
                }
                "bytechunk" => {
                    let hex: String = el.text().chars().filter(|c| !c.is_whitespace()).collect();
                    if hex.len() % 2 != 0 {
                        return Err("odd number of hex digits in bytechunk".into());
                    }
                    let mut bytes = Vec::with_capacity(hex.len() / 2);
                    for k in (0..hex.len()).step_by(2) {
                        let b = hex
                            .get(k..k + 2)
                            .and_then(|h| u8::from_str_radix(h, 16).ok())
                            .ok_or("bad hex in bytechunk")?;
                        bytes.push(b);
                    }
                    let ro = el.attr("readonly") == Some("true");
                    chunks.insert(addr, (bytes, ro));
                }
                _ => {}
            }
        }
        self.chunks = chunks
            .into_iter()
            .map(|(addr, (bytes, readonly))| Chunk {
                addr,
                bytes,
                readonly,
            })
            .collect();
        Ok(())
    }

    /// Read `size` bytes at `addr` from the image (`LoadImageXml::loadFill`).
    pub fn load_fill(&self, addr: Address, size: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(size);
        let mut cur = addr;
        while out.len() < size {
            let c = self.chunks.iter().rev().find(|c| {
                c.addr.space == cur.space
                    && c.addr.offset <= cur.offset
                    && cur.offset - c.addr.offset < c.bytes.len() as u64
            })?;
            let k = (cur.offset - c.addr.offset) as usize;
            let take = (c.bytes.len() - k).min(size - out.len());
            out.extend_from_slice(&c.bytes[k..k + take]);
            cur.offset += take as u64;
        }
        Some(out)
    }

    fn fill_in_readonly_from_loader(&mut self) {
        let ro: Vec<Range> = self
            .chunks
            .iter()
            .filter(|c| c.readonly && !c.bytes.is_empty())
            .map(|c| Range {
                space: c.addr.space,
                first: c.addr.offset,
                last: c.addr.offset + c.bytes.len() as u64 - 1,
            })
            .collect();
        for r in ro {
            self.set_property(&r, crate::ir::vf::READONLY);
        }
    }

    /// As `Database::setPropertyRange`.
    pub fn set_property(&mut self, r: &Range, flags: u32) {
        self.symboltab
            .get_mut()
            .set_property_range(&self.spaces, flags, r, true);
    }

    /// As `Architecture::readLoaderSymbols("::")`.
    fn read_loader_symbols(&mut self) -> Result<(), String> {
        let syms = std::mem::take(&mut self.loader_symbols);
        for (addr, name) in syms {
            let db = &mut *self.symboltab.borrow_mut();
            let (scope, base) = db.find_create_scope_from_symbol_name(&name, "::", None)?;
            db.add_function(self, scope, addr, &base)?;
        }
        Ok(())
    }

    /// `Architecture::min_funcsymbol_size` (the instruction alignment).
    pub fn min_funcsymbol_size(&self) -> i32 {
        self.alignment as i32
    }

    /// The global scope.
    pub fn global_scope(&self) -> crate::database::ScopeId {
        self.symboltab.borrow().global_scope()
    }

    fn parse_context(&mut self, el: &Element) -> Result<(), String> {
        for ts in el.all("tracked_set") {
            let space = ts
                .attr("space")
                .and_then(|s| self.space_by_name(s))
                .ok_or("tracked_set without a known space")?;
            let range = match (ts.attr("first"), ts.attr("last")) {
                (Some(f), Some(l)) => Some((
                    Address::new(space, attr_u64(f).unwrap_or(0)),
                    Address::new(space, attr_u64(l).unwrap_or(u64::MAX)),
                )),
                _ => None,
            };
            for s in ts.all("set") {
                let name = s.attr("name").ok_or("set without a name")?;
                let val = s.attr("val").and_then(attr_u64).unwrap_or(0);
                let loc = self
                    .register(name)
                    .ok_or_else(|| format!("unknown tracked register {name}"))?;
                self.tracked.get_mut().push(Tracked { loc, val, range });
            }
        }
        Ok(())
    }

    fn parse_processor_config(&mut self, pspec: &Element) -> Result<(), String> {
        for el in pspec.elements() {
            match el.name.as_str() {
                "context_data" => self.parse_context(el)?,
                "funcptr" => {
                    // Architecture::decodeFuncPtrAlign
                    let mut align = el.attr("align").and_then(attr_u64).unwrap_or(0) as i32;
                    let mut bits = 0;
                    if align != 0 {
                        while align & 1 == 0 {
                            bits += 1;
                            align >>= 1;
                        }
                    }
                    self.funcptr_align = bits;
                }
                "volatile" => {
                    for r in el.elements() {
                        let range = self.decode_range(r)?;
                        self.set_property(&range, crate::ir::vf::VOLATIL);
                    }
                }
                "register_data" => {
                    // As decodeRegisterData: lane sizes by register size,
                    // and volatile registers.
                    let mut masks: Vec<u32> = Vec::new();
                    for r in el.all("register") {
                        let lanes = r.attr("vector_lane_sizes");
                        let vol = r.attr("volatile") == Some("true");
                        if lanes.is_none() && !vol {
                            continue;
                        }
                        let v = self.decode_varnode(r)?;
                        if let Some(l) = lanes {
                            let lr =
                                crate::transform::LanedRegister::parse_sizes(v.size as i32, l)?;
                            let k = lr.whole_size as usize;
                            if k < 4096 {
                                while masks.len() <= k {
                                    masks.push(0);
                                }
                                masks[k] |= lr.size_bit_mask;
                            }
                        }
                        if vol {
                            let range = Range {
                                space: v.space,
                                first: v.offset,
                                last: v.offset + v.size as u64 - 1,
                            };
                            self.set_property(&range, crate::ir::vf::VOLATIL);
                        }
                    }
                    self.lanerecords.clear();
                    for (i, m) in masks.iter().enumerate() {
                        if *m != 0 {
                            self.lanerecords.push(crate::transform::LanedRegister {
                                whole_size: i as i32,
                                size_bit_mask: *m,
                            });
                        }
                    }
                }
                "incidentalcopy" => {
                    for r in el.elements() {
                        let v = self.decode_varnode(r)?;
                        let range = Range {
                            space: v.space,
                            first: v.offset,
                            last: v.offset + v.size as u64 - 1,
                        };
                        self.set_property(&range, crate::ir::vf::INCIDENTAL_COPY);
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn parse_compiler_config(&mut self, cspec: &Element) -> Result<(), String> {
        // The stack pointer and return address come first: models need them.
        for el in cspec.elements() {
            match el.name.as_str() {
                "stackpointer" => self.decode_stack_pointer(el)?,
                "data_organization" => {
                    if let Some(p) = el.child("pointer_size") {
                        if let Some(v) = p.attr("value").and_then(attr_u64) {
                            self.pointer_size = v as i32;
                        }
                    }
                    self.types.get_mut().decode_data_organization(el);
                }
                _ => {}
            }
        }
        for el in cspec.elements() {
            if el.name == "returnaddress" {
                if let Some(v) = el.elements().next() {
                    self.default_return_addr = Some(self.decode_varnode(v)?);
                }
            }
        }
        let mut default_name = None;
        for el in cspec.elements() {
            match el.name.as_str() {
                "default_proto" => {
                    for p in el.all("prototype") {
                        let m = ProtoModel::decode(self, p)?;
                        default_name = Some(m.name.clone());
                        self.models.push(m);
                    }
                }
                "prototype" => {
                    let m = ProtoModel::decode(self, el)?;
                    self.models.push(m);
                }
                "resolveprototype" => {
                    let m = ProtoModel::merged(self, el)?;
                    self.models.push(m);
                }
                "eval_current_prototype" | "eval_called_prototype" => {
                    let n = el.attr("name").unwrap_or("");
                    let k = self
                        .model_by_name(n)
                        .ok_or_else(|| format!("Unknown prototype model name: {n}"))?;
                    if el.name == "eval_current_prototype" {
                        self.evalfp_current = Some(k);
                    } else {
                        self.evalfp_called = Some(k);
                    }
                }
                "global" => {
                    for r in el.elements() {
                        let range = self.decode_range(r)?;
                        let g = self.symboltab.get_mut().global_scope();
                        self.symboltab
                            .get_mut()
                            .add_range(g, range.space, range.first, range.last);
                    }
                }
                "readonly" => {
                    for r in el.elements() {
                        let range = self.decode_range(r)?;
                        self.set_property(&range, crate::ir::vf::READONLY);
                    }
                }
                "context_data" => self.parse_context(el)?,
                "deadcodedelay" => {
                    let sp = el.attr("space").and_then(|s| self.space_by_name(s));
                    let d = el.attr("delay").and_then(attr_u64);
                    if let (Some(sp), Some(d)) = (sp, d) {
                        self.spaces.get_mut(sp).deadcode_delay = d as i32;
                    }
                }
                _ => {}
            }
        }
        // The OTHER space belongs to the global scope too.
        if let Some(o) = self.space_by_name("OTHER") {
            let hi = self.spaces.get(o).highest;
            let g = self.symboltab.get_mut().global_scope();
            self.symboltab.get_mut().add_range(g, o, 0, hi);
        }
        if let Some(n) = default_name {
            self.default_model = self.models.iter().position(|m| m.name == n).unwrap_or(0);
        }
        if self.models.is_empty() {
            return Err("compiler spec has no prototype".into());
        }
        Ok(())
    }

    fn decode_stack_pointer(&mut self, el: &Element) -> Result<(), String> {
        let reg = el
            .attr("register")
            .ok_or("stackpointer without a register")?;
        let base = el
            .attr("space")
            .and_then(|s| self.space_by_name(s))
            .ok_or("stackpointer without a space")?;
        let growth_neg = el.attr("growth").map_or(true, |g| g == "negative");
        let reverse = el.attr("reversejustify") == Some("true");
        let point = self
            .register(reg)
            .ok_or_else(|| format!("unknown stack pointer {reg}"))?;
        let n = self.spaces.spaces.len() as SpaceId;
        let b = self.spaces.get(base).clone();
        let mut s = AddrSpace::new(
            "stack",
            SpaceType::Spacebase,
            n,
            b.is_big_endian(),
            b.addr_size,
            b.word_size,
            0,
            b.delay,
            b.deadcode_delay,
        );
        s.flags |= FORMAL_STACKSPACE;
        if reverse {
            s.flags |= REVERSE_JUSTIFICATION;
        }
        s.contain = Some(base);
        s.spacebase.push(point);
        s.stack_grows_negative = growth_neg;
        s.shortcut = ' ';
        self.spaces.spaces.push(s);
        self.spaces.stack = Some(n);
        // Re-run shortcut assignment for the new space only.
        let used: Vec<char> = self.spaces.spaces[..n as usize]
            .iter()
            .map(|s| s.shortcut)
            .collect();
        let mut c = 's';
        while used.contains(&c) {
            c = (((c as u8 - b'a' + 1) % 26) + b'a') as char;
        }
        self.spaces.get_mut(n).shortcut = c;
        Ok(())
    }

    /// Tracked registers at `addr` (`ContextDatabase::getTrackedSet`).
    pub fn tracked_set(&self, addr: &Address) -> Vec<Tracked> {
        // A set made for a range (`set track`, `createSet`) holds the
        // defaults as they were then, plus its own; the latest made wins.
        let all = self.tracked.borrow();
        let ranged = all
            .iter()
            .rev()
            .find(|t| matches!(t.range, Some((a, b)) if a.space == addr.space && a <= *addr && *addr < b))
            .and_then(|t| t.range);
        match ranged {
            Some(r) => all.iter().filter(|t| t.range == Some(r)).cloned().collect(),
            None => all.iter().filter(|t| t.range.is_none()).cloned().collect(),
        }
    }

    /// As `Architecture::getLanedRegister`: by size alone.
    pub fn laned_register(&self, size: i32) -> Option<crate::transform::LanedRegister> {
        self.lanerecords
            .iter()
            .find(|r| r.whole_size == size)
            .copied()
    }

    /// As `Architecture::getMinimumLanedRegisterSize`.
    pub fn min_laned_size(&self) -> i32 {
        self.lanerecords.first().map_or(-1, |r| r.whole_size)
    }

    pub fn default_model(&self) -> &ProtoModel {
        &self.models[self.default_model]
    }

    pub fn model_by_name(&self, name: &str) -> Option<usize> {
        self.models.iter().position(|m| m.name == name)
    }

    /// As `Architecture::highPtrPossible`.
    pub fn high_ptr_possible(&self, addr: &Address, _size: i32) -> bool {
        let sp = self.spaces.get(addr.space);
        if sp.kind == SpaceType::Internal {
            return false;
        }
        // No <nohighptr> ranges are read yet.
        true
    }

    /// Find or make a join record, as `AddrSpaceManager::findAddJoin`.
    pub fn find_add_join(&self, pieces: &[VarnodeData], logical: u32) -> Address {
        let mut joins = self.joins.borrow_mut();
        let total: u32 = if pieces.len() == 1 {
            logical
        } else {
            pieces.iter().map(|p| p.size).sum()
        };
        for r in joins.iter() {
            if r.pieces == pieces && r.unified.size == total {
                return Address::new(self.spaces.join, r.unified.offset);
            }
        }
        let off = 0x10
            + joins
                .iter()
                .map(|r| round_up(r.unified.size as u64, 16))
                .sum::<u64>();
        joins.push(JoinRecord {
            pieces: pieces.to_vec(),
            unified: VarnodeData {
                space: self.spaces.join,
                offset: off,
                size: total,
            },
        });
        Address::new(self.spaces.join, off)
    }

    /// As `AddrSpaceManager::getSpaceBySpacebase`: the space whose base
    /// register is `(loc, size)`.
    pub fn space_by_spacebase(&self, loc: &Address, size: i32) -> Option<SpaceId> {
        for id in 0..self.spaces.num_spaces() as SpaceId {
            let sp = self.spaces.get(id);
            for point in &sp.spacebase {
                if point.size as i32 == size
                    && point.space == loc.space
                    && point.offset == loc.offset
                {
                    return Some(id);
                }
            }
        }
        None
    }

    /// As `AddrSpaceManager::constructFloatExtensionAddress`.
    pub fn construct_float_extension_address(
        &self,
        realaddr: &Address,
        realsize: i32,
        logicalsize: i32,
    ) -> Address {
        if logicalsize == realsize {
            return *realaddr;
        }
        let piece = VarnodeData {
            space: realaddr.space,
            offset: realaddr.offset,
            size: realsize as u32,
        };
        self.find_add_join(&[piece], logicalsize as u32)
    }

    pub fn find_join(&self, offset: u64) -> Option<JoinRecord> {
        self.joins
            .borrow()
            .iter()
            .find(|r| r.unified.offset == offset)
            .cloned()
    }

    /// As `AddrSpaceManager::constructJoinAddress`: storage for two pieces
    /// together, most significant first.
    pub fn construct_join_address(&self, hi: VarnodeData, lo: VarnodeData) -> Address {
        let (hiaddr, loaddr) = (hi.addr(), lo.addr());
        let (ht, lt) = (
            self.spaces.get(hi.space).kind,
            self.spaces.get(lo.space).kind,
        );
        let mut usejoin = true;
        if ht == SpaceType::Spacebase
            || lt == SpaceType::Spacebase
            || hi.space == self.spaces.default_code
            || lo.space == self.spaces.default_code
        {
            usejoin = false;
        }
        if self
            .spaces
            .is_contiguous(&hiaddr, hi.size as i32, &loaddr, lo.size as i32)
        {
            let be = self.spaces.get(hi.space).is_big_endian();
            let total = (hi.size + lo.size) as i32;
            if !usejoin {
                return if be { hiaddr } else { loaddr };
            }
            if be {
                if self.register_name(hi.space, hi.offset, total).is_some() {
                    return hiaddr;
                }
            } else if self.register_name(lo.space, lo.offset, total).is_some() {
                return loaddr;
            }
        }
        self.find_add_join(&[hi, lo], 0)
    }

    /// The join record covering `offset` (`findJoinInternal`).
    pub fn find_join_internal(&self, offset: u64) -> Option<JoinRecord> {
        self.joins
            .borrow()
            .iter()
            .find(|r| {
                r.unified.offset <= offset && offset < r.unified.offset + r.unified.size as u64
            })
            .cloned()
    }

    /// As `Address::renormalize`: a join address for `size` bytes, made
    /// from the pieces of the record it falls in
    /// (`AddrSpaceManager::renormalizeJoinAddress`). Others are unchanged.
    pub fn renormalize(&self, addr: Address, size: i32) -> Address {
        if addr.space != self.spaces.join {
            return addr;
        }
        let Some(rec) = self.find_join_internal(addr.offset) else {
            return addr;
        };
        if addr.offset == rec.unified.offset && size == rec.unified.size as i32 {
            return addr;
        }
        let equiv = |offset: u64| -> Option<(Address, usize)> {
            if offset < rec.unified.offset {
                return None;
            }
            let mut small = (offset - rec.unified.offset) as i64;
            let be = self.spaces.get(rec.pieces[0].space).is_big_endian();
            if be {
                for (pos, p) in rec.pieces.iter().enumerate() {
                    if small < p.size as i64 {
                        return Some((Address::new(p.space, p.offset + small as u64), pos));
                    }
                    small -= p.size as i64;
                }
                None
            } else {
                for pos in (0..rec.pieces.len()).rev() {
                    let p = &rec.pieces[pos];
                    if small < p.size as i64 {
                        return Some((Address::new(p.space, p.offset + small as u64), pos));
                    }
                    small -= p.size as i64;
                }
                None
            }
        };
        let Some((addr1, pos1)) = equiv(addr.offset) else {
            return addr;
        };
        let Some((addr2, pos2)) = equiv(addr.offset + (size as u64).wrapping_sub(1)) else {
            return addr;
        };
        if pos1 == pos2 {
            return addr1;
        }
        let trunc1 = (addr1.offset - rec.pieces[pos1].offset) as u32;
        let trunc2 = rec.pieces[pos2].size - (addr2.offset - rec.pieces[pos2].offset) as u32 - 1;
        let mut np: Vec<VarnodeData>;
        if pos2 < pos1 {
            np = rec.pieces[pos2..=pos1].to_vec();
            let l = np.len() - 1;
            np[l].offset = addr1.offset;
            np[l].size -= trunc1;
            np[0].size -= trunc2;
        } else {
            np = rec.pieces[pos1..=pos2].to_vec();
            let l = np.len() - 1;
            np[0].offset = addr1.offset;
            np[0].size -= trunc1;
            np[l].size -= trunc2;
        }
        self.find_add_join(&np, 0)
    }

    /// As `Address::printRaw` (join addresses through the records).
    pub fn print_raw_addr(&self, s: &mut String, a: &Address) {
        if a.space == self.spaces.join {
            if let Some(rec) = self.find_join(a.offset) {
                s.push('{');
                for (i, p) in rec.pieces.iter().enumerate() {
                    if i != 0 {
                        s.push(',');
                    }
                    self.spaces.get(p.space).print_raw(s, p.offset);
                }
                if rec.pieces.len() == 1 {
                    s.push_str(&format!(":{}", rec.unified.size));
                }
                s.push('}');
                return;
            }
        }
        self.spaces.print_raw_addr(s, a)
    }
}
