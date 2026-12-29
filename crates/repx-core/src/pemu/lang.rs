//! A language as the emulator needs it: address spaces, registers by name,
//! user-defined operations by number, and the program counter.
//!
//! This follows what Ghidra's `Translate` (translate.hh: `getAllRegisters`,
//! `getUserOpNames`) and the processor specification's `<programcounter>`
//! give its emulators (Apache-2.0; see third_party/ghidra/NOTICE). It comes
//! from one of two places:
//!
//! - repX's own SLEIGH tables, for the languages repX embeds
//!   ([`Lang::from_sleigh`]); `tests/pemu.rs` checks them against Ghidra.
//! - a description Ghidra printed (`tools/ghidra_oracle/lang_dump.cc`), for
//!   languages repX has no SLEIGH tables for yet (x86 and AArch64), kept in
//!   `third_party/ghidra/pemu/`. This is a stand-in: when repX's SLEIGH
//!   covers them, the language comes from there instead.

use crate::pcode::{Space, SpaceId, SpaceKind, Spaces, Varnode};
use std::collections::HashMap;

/// A language's model for emulation.
#[derive(Clone, Debug, Default)]
pub struct Lang {
    /// Ghidra's language id: `x86:LE:64:default`.
    pub id: String,
    pub big_endian: bool,
    pub spaces: Spaces,
    /// The default code space.
    pub code: SpaceId,
    /// Every register, in Ghidra's order (by space, offset, then size).
    pub registers: Vec<(String, Varnode)>,
    by_name: HashMap<String, usize>,
    /// User-defined operations, by number.
    pub userops: Vec<String>,
    pub pc: Option<Varnode>,
}

fn kind_of(name: &str) -> SpaceKind {
    match name {
        "const" => SpaceKind::Constant,
        "unique" => SpaceKind::Unique,
        "join" => SpaceKind::Join,
        "fspec" | "iop" | "stack" => SpaceKind::Internal,
        _ => SpaceKind::Processor,
    }
}

/// Descriptions of languages repX has no SLEIGH tables for, from Ghidra
/// 12.0.3 (`tools/make_pemu_programs.sh`), compressed.
const BUILTIN: &[(&str, &[u8])] = &[
    (
        "x86:LE:64:default",
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../third_party/ghidra/pemu/x86_LE_64_default.lang.xz"
        )),
    ),
    (
        "x86:LE:32:default",
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../third_party/ghidra/pemu/x86_LE_32_default.lang.xz"
        )),
    ),
    (
        "AARCH64:LE:64:v8A",
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../third_party/ghidra/pemu/AARCH64_LE_64_v8A.lang.xz"
        )),
    ),
];

impl Lang {
    fn finish(mut self) -> Lang {
        self.by_name = self
            .registers
            .iter()
            .enumerate()
            .map(|(k, (n, _))| (n.clone(), k))
            .collect();
        self
    }

    /// Read `lang_dump`'s description.
    pub fn parse(text: &str) -> Result<Lang, String> {
        let mut l = Lang::default();
        let mut pc = None;
        let mut code = None;
        let mut extra: Vec<Space> = Vec::new();
        let mut unique_size = 4;
        let mut regs: Vec<(String, String, u64, u32)> = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let w: Vec<&str> = line.split(' ').collect();
            let bad = || format!("line {}: {line}", n + 1);
            match w.as_slice() {
                ["lang", id] => l.id = id.to_string(),
                ["endian", e] => l.big_endian = *e == "big",
                ["space", name, size, word] => {
                    let size: u8 = size.parse().map_err(|_| bad())?;
                    let word: u8 = word.parse().map_err(|_| bad())?;
                    match *name {
                        "const" => {}
                        "unique" => unique_size = size,
                        _ => extra.push(Space {
                            name: name.to_string(),
                            kind: kind_of(name),
                            addr_size: size,
                            word_size: word,
                            big_endian: false,
                        }),
                    }
                }
                ["code", name] => code = Some(name.to_string()),
                ["pc", name] => pc = Some(name.to_string()),
                ["reg", name, space, off, size] => {
                    let off = off
                        .strip_prefix("0x")
                        .and_then(|h| u64::from_str_radix(h, 16).ok())
                        .ok_or_else(bad)?;
                    let size = size.parse().map_err(|_| bad())?;
                    // Spaces are resolved once they are all known.
                    regs.push((name.to_string(), space.to_string(), off, size));
                }
                ["userop", k, name] => {
                    let k: usize = k.parse().map_err(|_| bad())?;
                    if k > 4096 {
                        return Err(bad());
                    }
                    if l.userops.len() <= k {
                        l.userops.resize(k + 1, String::new());
                    }
                    l.userops[k] = name.to_string();
                }
                [""] => {}
                _ => return Err(bad()),
            }
        }
        let mut spaces = Spaces::new(l.big_endian);
        spaces.0[1].addr_size = unique_size;
        for mut s in extra {
            s.big_endian = l.big_endian;
            spaces.add(s);
        }
        for (name, space, offset, size) in regs {
            let space = spaces
                .by_name(&space)
                .ok_or_else(|| format!("register {name} in unknown space {space}"))?;
            l.registers.push((
                name,
                Varnode {
                    space,
                    offset,
                    size,
                },
            ));
        }
        l.code = spaces
            .by_name(code.as_deref().unwrap_or("ram"))
            .ok_or("no code space")?;
        l.spaces = spaces;
        let mut l = l.finish();
        l.pc = pc.and_then(|p| l.register(&p));
        Ok(l)
    }

    /// A language whose description is built into repX.
    pub fn builtin(id: &str) -> Option<Lang> {
        let (_, xz) = BUILTIN.iter().find(|(i, _)| *i == id)?;
        let text = crate::compress::xz::decompress(xz, 1 << 22).ok()?;
        Lang::parse(std::str::from_utf8(&text).ok()?).ok()
    }

    /// Ids of the built-in descriptions.
    pub fn builtin_ids() -> Vec<&'static str> {
        BUILTIN.iter().map(|b| b.0).collect()
    }

    /// The language with this Ghidra id: built in, or from repX's SLEIGH.
    pub fn get(id: &str) -> Option<Lang> {
        if let Some(l) = Lang::builtin(id) {
            return Some(l);
        }
        #[cfg(feature = "sleigh")]
        if let Some(s) = crate::sleigh::Language::get(id) {
            return Some(Lang::from_sleigh(&s));
        }
        None
    }

    /// The language from repX's own SLEIGH tables.
    #[cfg(feature = "sleigh")]
    pub fn from_sleigh(lang: &crate::sleigh::Language) -> Lang {
        Lang::from_sleigh_mapped(lang).0
    }

    /// As [`from_sleigh`](Lang::from_sleigh), with where each of SLEIGH's
    /// space numbers went: SLEIGH numbers spaces as Ghidra does (`const`,
    /// `OTHER`, `unique`, then the specification's), and p-code it
    /// translates has to be renumbered to run here.
    #[cfg(feature = "sleigh")]
    pub fn from_sleigh_mapped(lang: &crate::sleigh::Language) -> (Lang, Vec<SpaceId>) {
        use crate::sleigh::model::SpaceKind as K;
        let sla = lang.sla();
        let mut spaces = Spaces::new(sla.big_endian);
        // SLEIGH's own space numbers, mapped to ours.
        let mut map = vec![0 as SpaceId; sla.spaces.len()];
        for (k, s) in sla.spaces.iter().enumerate() {
            map[k] = match s.kind {
                K::Const => crate::pcode::CONST,
                K::Unique => {
                    spaces.0[1].addr_size = s.size;
                    crate::pcode::UNIQUE
                }
                K::Ram | K::Register => spaces.add(Space {
                    name: s.name.clone(),
                    kind: SpaceKind::Processor,
                    addr_size: s.size,
                    word_size: s.wordsize.max(1),
                    big_endian: sla.big_endian,
                }),
                // Ghidra's OTHER space: data outside the program's memory.
                K::Other => spaces.add(Space {
                    name: s.name.clone(),
                    kind: SpaceKind::Internal,
                    addr_size: s.size,
                    word_size: s.wordsize.max(1),
                    big_endian: sla.big_endian,
                }),
            };
        }
        let mut registers: Vec<(String, Varnode)> = sla
            .vars
            .iter()
            .filter_map(|v| {
                let space = *map.get(v.space as usize)?;
                Some((
                    v.name.clone(),
                    Varnode {
                        space,
                        offset: v.offset,
                        size: v.size,
                    },
                ))
            })
            .collect();
        registers.sort_by_key(|r| (r.1.space, r.1.offset, r.1.size));
        let code = map
            .get(sla.default_space as usize)
            .copied()
            .unwrap_or(crate::pcode::CONST);
        let l = Lang {
            id: lang.def.id.to_string(),
            big_endian: sla.big_endian,
            spaces,
            code,
            registers,
            by_name: HashMap::new(),
            userops: sla.userops.clone(),
            pc: None,
        };
        let mut l = l.finish();
        // The processor specification names the program counter; these are
        // the names Ghidra's specifications use.
        l.pc = ["pc", "PC", "RIP", "EIP", "IP", "rPC"]
            .iter()
            .find_map(|n| l.register(n));
        (l, map)
    }

    pub fn register(&self, name: &str) -> Option<Varnode> {
        self.by_name.get(name).map(|&k| self.registers[k].1)
    }

    /// The register exactly at `v`, if any.
    pub fn register_name(&self, v: &Varnode) -> Option<&str> {
        self.registers
            .iter()
            .find(|r| r.1 == *v)
            .map(|r| r.0.as_str())
    }

    /// The name of user-defined operation `n`.
    pub fn userop(&self, n: u64) -> Option<&str> {
        let s = self.userops.get(usize::try_from(n).ok()?)?;
        (!s.is_empty()).then_some(s.as_str())
    }

    /// Bytes in a pointer of the code space.
    pub fn pointer_size(&self) -> usize {
        self.spaces
            .get(self.code)
            .map_or(8, |s| s.addr_size as usize)
    }
}
