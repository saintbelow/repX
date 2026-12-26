//! Compile Ghidra's SLEIGH processor specifications (vendored under
//! `third_party/ghidra/`) into the compact tables `repx-core` embeds, so the
//! binary carries no spec text and nothing is parsed at startup.
//!
//! Standard library only, like the rest of repX's native crates.

#[path = "build_spec.rs"]
mod build_spec;
#[path = "src/sleigh/codec.rs"]
mod codec;
#[path = "src/sleigh/compile/mod.rs"]
mod compile;
#[path = "src/sleigh/lz.rs"]
mod lz;
#[path = "src/sleigh/model.rs"]
mod model;

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

/// The SLEIGH languages repX embedded first, by Ghidra language id; every
/// other variant the vendored `.ldefs` list follows them, so these keep
/// their places.
const LANGUAGES: &[&str] = &[
    "ARM:LE:32:v8",
    "ARM:LE:32:v8T",
    "ARM:BE:32:v8",
    "ARM:BE:32:v8T",
    "MIPS:BE:32:default",
    "MIPS:LE:32:default",
    "MIPS:BE:64:default",
    "MIPS:LE:64:default",
    "RISCV:LE:32:default",
    "RISCV:LE:64:default",
    "PowerPC:BE:32:default",
    "PowerPC:LE:32:default",
    "PowerPC:BE:64:default",
    "PowerPC:LE:64:default",
    "PowerPC:BE:64:A2ALT",
    "PowerPC:LE:64:A2ALT",
    "sparc:BE:32:default",
    "sparc:BE:64:default",
    "avr8:LE:16:default",
    "avr8:LE:16:extended",
    "avr8:LE:24:xmega",
    "TI_MSP430:LE:16:default",
    "TI_MSP430X:LE:32:default",
    "Hexagon:LE:32:default",
    "Xtensa:LE:32:default",
    "Xtensa:BE:32:default",
    "SuperH:BE:32:SH-1",
    "SuperH:BE:32:SH-2",
    "SuperH:BE:32:SH-2A",
    "SuperH4:BE:32:default",
    "SuperH4:LE:32:default",
    "68000:BE:32:default",
    "68000:BE:32:MC68030",
    "68000:BE:32:MC68020",
    "68000:BE:32:Coldfire",
    "68000:BE:32:CPU32",
    "z80:LE:16:default",
    "z180:LE:16:default",
    "6502:LE:16:default",
    "65C02:LE:16:default",
    "8051:BE:16:default",
    "80251:BE:24:default",
    "80390:BE:24:default",
    "eBPF:LE:64:default",
    "eBPF:BE:64:default",
    "BPF:LE:32:default",
    "Loongarch:LE:32:ilp32d",
    "Loongarch:LE:64:lp64d",
];

struct LangSpec {
    id: String,
    processor: String,
    sla: String,
    /// Where the `.slaspec` and `.pspec` are.
    sla_path: PathBuf,
    pspec_path: PathBuf,
    desc: String,
    size: u32,
    big: bool,
    /// `<truncate_space>`: spaces the variant narrows (64-bit specs run
    /// with 32-bit addresses).
    truncate: Vec<(String, u8)>,
}

fn attr(tag: &str, name: &str) -> Option<String> {
    let key = format!("{name}=\"");
    let mut at = 0;
    while let Some(p) = tag[at..].find(&key) {
        let start = at + p;
        // Whole attribute names only.
        if start == 0 || tag.as_bytes()[start - 1].is_ascii_whitespace() {
            let v = &tag[start + key.len()..];
            return v.find('"').map(|e| v[..e].to_string());
        }
        at = start + key.len();
    }
    None
}

/// Files under `dir`, recursively, in name order.
fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut v: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    v.sort();
    for p in v {
        if p.is_dir() {
            walk(&p, out);
        } else {
            out.push(p);
        }
    }
}

fn read_ldefs(root: &Path) -> Vec<LangSpec> {
    let mut out = Vec::new();
    let mut dirs: Vec<_> = std::fs::read_dir(root)
        .expect("third_party/ghidra/Processors")
        .flatten()
        .map(|e| e.path())
        .collect();
    dirs.sort();
    for d in dirs {
        let mut files = Vec::new();
        walk(&d.join("data/languages"), &mut files);
        // Ghidra finds a language's files by name anywhere in the folder.
        let find = |name: &str| {
            files
                .iter()
                .find(|f| f.file_name().is_some_and(|n| n == name))
                .cloned()
        };
        for f in files
            .iter()
            .filter(|f| f.extension().is_some_and(|e| e == "ldefs"))
        {
            let raw = std::fs::read_to_string(f).unwrap();
            // Languages commented out (CR16A/B) aren't languages.
            let mut text = String::new();
            let mut r = raw.as_str();
            while let Some(c) = r.find("<!--") {
                text.push_str(&r[..c]);
                r = r[c..].find("-->").map_or("", |e| &r[c + e + 3..]);
            }
            text.push_str(r);
            let mut rest = text.as_str();
            while let Some(p) = rest.find("<language ") {
                let tag_end = rest[p..].find('>').unwrap() + p;
                let tag = &rest[p..tag_end];
                let body_end = rest[tag_end..]
                    .find("</language>")
                    .map_or(rest.len(), |e| e + tag_end);
                let body = &rest[tag_end..body_end];
                let desc = body
                    .find("<description>")
                    .and_then(|s| {
                        let s = s + "<description>".len();
                        body[s..]
                            .find("</description>")
                            .map(|e| body[s..s + e].trim().to_string())
                    })
                    .unwrap_or_default();
                if let (Some(id), Some(sla), Some(pspec)) = (
                    attr(tag, "id"),
                    attr(tag, "slafile"),
                    attr(tag, "processorspec"),
                ) {
                    let sla = sla.trim_end_matches(".sla").to_string();
                    let sla_path = find(&format!("{sla}.slaspec"))
                        .unwrap_or_else(|| panic!("{id}: no {sla}.slaspec"));
                    let pspec_path = find(&pspec).unwrap_or_else(|| panic!("{id}: no {pspec}"));
                    let mut truncate = Vec::new();
                    let mut b = body;
                    while let Some(t) = b.find("<truncate_space") {
                        let e = b[t..].find('>').map_or(b.len(), |e| e + t);
                        let tag = &b[t..e];
                        if let (Some(sp), Some(sz)) = (attr(tag, "space"), attr(tag, "size")) {
                            if let Ok(sz) = sz.parse() {
                                truncate.push((sp, sz));
                            }
                        }
                        b = &b[e..];
                    }
                    out.push(LangSpec {
                        id,
                        processor: d.file_name().unwrap().to_string_lossy().into_owned(),
                        sla,
                        sla_path,
                        pspec_path,
                        desc,
                        size: attr(tag, "size").and_then(|s| s.parse().ok()).unwrap_or(32),
                        big: attr(tag, "endian").as_deref() == Some("big"),
                        truncate,
                    });
                }
                rest = &rest[body_end..];
            }
        }
    }
    out
}

/// A `.pspec` context setting: variable, value, and address range.
type CtxSet = (String, u64, Option<(u64, u64)>);

fn pspec_context(path: &Path) -> Vec<CtxSet> {
    let text = std::fs::read_to_string(path).unwrap_or_default();
    let mut out = Vec::new();
    let mut rest = text.as_str();
    let num = |v: &str| match v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None => v.parse().ok(),
    };
    while let Some(p) = rest.find("<context_set") {
        let end = rest[p..]
            .find("</context_set>")
            .map_or(rest.len(), |e| e + p);
        let block = &rest[p..end];
        let head = &block[..block.find('>').unwrap_or(block.len())];
        let range = match (attr(head, "first"), attr(head, "last")) {
            (Some(f), Some(l)) => num(&f).zip(num(&l)),
            _ => None,
        };
        let mut b = block;
        while let Some(s) = b.find("<set ") {
            let e = b[s..].find('>').map_or(b.len(), |e| e + s);
            let tag = &b[s..e];
            if let (Some(n), Some(v)) = (attr(tag, "name"), attr(tag, "val")) {
                if let Some(v) = num(&v) {
                    out.push((n, v, range));
                }
            }
            b = &b[e..];
        }
        rest = &rest[end..];
    }
    out
}

fn context_bytes(sla: &model::Sla, sets: &[CtxSet]) -> [u8; 32] {
    let mut ctx = [0u8; 32];
    for (name, v, _) in sets {
        if let Some(c) = sla.context.iter().find(|c| &c.name == name) {
            for k in c.start..=c.end {
                let m = 0x80u8 >> (k % 8);
                if (v >> (c.end - k)) & 1 != 0 {
                    ctx[(k / 8) as usize] |= m;
                }
            }
        }
    }
    ctx
}

/// The `.pspec` defaults as Ghidra's context database paints them:
/// (first byte, last byte, bit start, bit end, value), in file order.
fn context_sets(sla: &model::Sla, sets: &[CtxSet]) -> Vec<(u64, u64, u16, u16, u64)> {
    let ws = sla
        .spaces
        .get(sla.default_space as usize)
        .map_or(1, |s| s.wordsize.max(1) as u64);
    sets.iter()
        .filter_map(|(name, v, range)| {
            let c = sla.context.iter().find(|c| &c.name == name)?;
            let (first, last) = match range {
                Some((f, l)) => (f * ws, l * ws + ws - 1),
                None => (0, u64::MAX),
            };
            Some((first, last, c.start, c.end, *v))
        })
        .collect()
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let root = manifest.join("../../third_party/ghidra/Processors");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/sleigh/model.rs");
    println!("cargo:rerun-if-changed=src/sleigh/codec.rs");
    println!("cargo:rerun-if-changed=src/sleigh/lz.rs");
    println!("cargo:rerun-if-changed=src/sleigh/compile");
    println!("cargo:rerun-if-changed={}", root.display());
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let all = read_ldefs(&root);
    let by_id: HashMap<&str, &LangSpec> = all.iter().map(|l| (l.id.as_str(), l)).collect();
    let mut wanted: Vec<&LangSpec> = Vec::new();
    // Without the `sleigh` feature nothing is embedded.
    let enabled = std::env::var_os("CARGO_FEATURE_SLEIGH").is_some();
    for id in LANGUAGES.iter().filter(|_| enabled) {
        let l = by_id
            .get(id)
            .unwrap_or_else(|| panic!("language {id} not in the vendored .ldefs"));
        wanted.push(l);
    }
    // Then every other variant, as the `.ldefs` list them.
    for l in all.iter().filter(|_| enabled) {
        if !LANGUAGES.contains(&l.id.as_str()) && !wanted.iter().any(|w| w.id == l.id) {
            wanted.push(l);
        }
    }
    // Compile each distinct .slaspec once, in parallel.
    let mut slas: BTreeMap<(String, String), usize> = BTreeMap::new();
    for l in &wanted {
        let n = slas.len();
        slas.entry((l.processor.clone(), l.sla.clone()))
            .or_insert(n);
    }
    let jobs: Vec<((String, String), usize)> = slas.iter().map(|(k, v)| (k.clone(), *v)).collect();
    let paths: HashMap<(String, String), PathBuf> = wanted
        .iter()
        .map(|l| ((l.processor.clone(), l.sla.clone()), l.sla_path.clone()))
        .collect();
    let mut compiled: Vec<Option<model::Sla>> = vec![None; jobs.len()];
    std::thread::scope(|s| {
        let handles: Vec<_> = jobs
            .iter()
            .map(|(key, i)| {
                let path = paths[key].clone();
                s.spawn(move || (*i, path.clone(), compile::compile(&path)))
            })
            .collect();
        let mut errors = Vec::new();
        for h in handles {
            let (i, path, r) = h.join().expect("compiler thread");
            match r {
                Ok(s) => compiled[i] = Some(s),
                Err(e) => errors.push(format!("{}: {e}", path.display())),
            }
        }
        if !errors.is_empty() {
            panic!("SLEIGH compile failed:\n{}", errors.join("\n"));
        }
    });
    let sla_dir = out_dir.join("sleigh");
    std::fs::create_dir_all(&sla_dir).unwrap();
    let mut gen = String::new();
    gen.push_str("// Generated by build.rs from third_party/ghidra; do not edit.\n");
    // One compressed stream per processor: its byte-order and size variants
    // share most of their tables, so together they compress far better.
    let mut order: Vec<_> = jobs.iter().collect();
    order.sort_by_key(|j| j.1);
    let mut groups: Vec<(String, Vec<u8>)> = Vec::new();
    let mut place: Vec<(String, usize, usize, usize)> = Vec::new();
    for ((proc_, name), i) in &order {
        let enc = codec::encode(compiled[*i].as_ref().unwrap());
        let g = match groups.iter().position(|g| &g.0 == proc_) {
            Some(g) => g,
            None => {
                groups.push((proc_.clone(), Vec::new()));
                groups.len() - 1
            }
        };
        let at = groups[g].1.len();
        groups[g].1.extend_from_slice(&enc);
        place.push((name.clone(), g, at, at + enc.len()));
    }
    let _ = writeln!(gen, "pub static GROUPS: [&[u8]; {}] = [", groups.len());
    for (proc_, raw) in &groups {
        let file = sla_dir.join(format!("{proc_}.bin"));
        std::fs::write(&file, lz::compress(raw)).unwrap();
        let _ = writeln!(
            gen,
            "    include_bytes!(concat!(env!(\"OUT_DIR\"), \"/sleigh/{proc_}.bin\")),"
        );
    }
    gen.push_str("];\n");
    // Each table: name, group, and its byte range in the group.
    let _ = writeln!(
        gen,
        "pub static SLAS: [(&str, usize, usize, usize); {}] = [",
        place.len()
    );
    for (name, g, at, end) in &place {
        let _ = writeln!(gen, "    ({name:?}, {g}, {at}, {end}),");
    }
    gen.push_str("];\n");
    let _ = writeln!(gen, "pub static LANGS: [LangDef; {}] = [", wanted.len());
    for l in &wanted {
        let si = slas[&(l.processor.clone(), l.sla.clone())];
        let sla = compiled[si].as_ref().unwrap();
        let sets = pspec_context(&l.pspec_path);
        let ctx = context_bytes(sla, &sets);
        let ranges = context_sets(sla, &sets);
        let _ = writeln!(
            gen,
            "    LangDef {{ id: {:?}, desc: {:?}, sla: {si}, bits: {}, big: {}, context: {:?}, context_sets: &{:?}, truncate: &{:?} }},",
            l.id, l.desc, l.size, l.big, ctx, ranges, l.truncate
        );
    }
    gen.push_str("];\n");
    std::fs::write(out_dir.join("sleigh_langs.rs"), gen).unwrap();
    // Ghidra's language description files, for repx_core::spec (in every
    // build: the decompiler's conventions come from them).
    build_spec::bundle(&root.join(".."), &out_dir);
}
