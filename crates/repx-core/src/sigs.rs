//! Library signatures, as IDA's FLIRT and Ghidra's Function ID make and use
//! them: what a library's functions look like with the bytes a linker fills
//! in left open, so they can be named in a program that was statically
//! linked with the library and stripped.
//!
//! A signature is a function's first bytes as a pattern, its length, and a
//! CRC-32 of the rest; relocated bytes are holes in both. A function matches
//! when all three agree, and is named only when one name matches.

use crate::analysis::{Analysis, Function};
use crate::image::Image;
use std::collections::{BTreeMap, BTreeSet};

/// The pattern covers this many first bytes; a CRC covers the rest.
const HEAD: usize = 32;
/// Functions with fewer fixed bytes than this could be anything: left out.
const LEAST: usize = 12;

#[derive(Debug, Clone, PartialEq)]
pub struct Sig {
    pub name: String,
    pub size: u32,
    /// The first bytes; `None` where a relocation writes.
    pub head: Vec<Option<u8>>,
    /// Offsets past the head that a relocation writes.
    pub holes: Vec<u32>,
    /// CRC-32 of the bytes past the head, holes left out.
    pub crc: u32,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Library {
    pub name: String,
    pub arch: String,
    pub sigs: Vec<Sig>,
}

fn crc32_update(mut c: u32, b: u8) -> u32 {
    c ^= b as u32;
    for _ in 0..8 {
        c = if c & 1 != 0 {
            0xedb8_8320 ^ (c >> 1)
        } else {
            c >> 1
        };
    }
    c
}

fn extent(f: &Function) -> u64 {
    f.blocks
        .iter()
        .map(|b| b.end)
        .max()
        .unwrap_or(f.addr)
        .saturating_sub(f.addr)
}

/// Signatures for every named function of some object files (an archive's
/// members): `(file name, bytes)` each.
pub fn make(name: &str, objects: &[(String, Vec<u8>)]) -> Library {
    let mut lib = Library {
        name: name.into(),
        ..Library::default()
    };
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for (_, bytes) in objects {
        let Some(im) = Image::load(bytes) else {
            continue;
        };
        if lib.arch.is_empty() {
            lib.arch = im.arch().to_string();
        }
        let holes: BTreeSet<u64> = im
            .relocated
            .iter()
            .flat_map(|&(a, w)| (a..a + w as u64).collect::<Vec<_>>())
            .collect();
        let a = Analysis::run(im);
        for f in a
            .functions
            .values()
            .filter(|f| f.named && f.thunk.is_none())
        {
            let size = extent(f) as usize;
            let Some(code) = a.image.bytes(f.addr).get(..size) else {
                continue;
            };
            let open = |k: usize| holes.contains(&(f.addr + k as u64));
            let fixed = (0..size).filter(|&k| !open(k)).count();
            if fixed < LEAST {
                continue;
            }
            let head: Vec<Option<u8>> = (0..size.min(HEAD))
                .map(|k| (!open(k)).then_some(code[k]))
                .collect();
            let mut crc = !0u32;
            let mut tail_holes = Vec::new();
            for (k, &byte) in code.iter().enumerate().skip(HEAD) {
                if open(k) {
                    tail_holes.push(k as u32);
                } else {
                    crc = crc32_update(crc, byte);
                }
            }
            let sig = Sig {
                name: a
                    .image
                    .mangled
                    .get(&f.addr)
                    .cloned()
                    .unwrap_or_else(|| f.name.clone()),
                size: size as u32,
                head,
                holes: tail_holes,
                crc: !crc,
            };
            // The same function in two members is one signature.
            match seen.get(&sig.name) {
                Some(&k) if lib.sigs[k] == sig => {}
                _ => {
                    seen.insert(sig.name.clone(), lib.sigs.len());
                    lib.sigs.push(sig);
                }
            }
        }
    }
    lib
}

/// Whether `sig` is the function whose code is `code`.
pub fn matches(sig: &Sig, code: &[u8]) -> bool {
    if code.len() < sig.size as usize {
        return false;
    }
    if sig
        .head
        .iter()
        .zip(code)
        .any(|(h, &c)| h.is_some_and(|h| h != c))
    {
        return false;
    }
    let mut crc = !0u32;
    let mut holes = sig.holes.iter().peekable();
    for (k, &byte) in code.iter().enumerate().take(sig.size as usize).skip(HEAD) {
        if holes.peek() == Some(&&(k as u32)) {
            holes.next();
            continue;
        }
        crc = crc32_update(crc, byte);
    }
    !crc == sig.crc
}

/// For each function the analysis hasn't named, the library function it
/// is, where exactly one name matches.
pub fn apply(a: &Analysis, libs: &[Library]) -> Vec<(u64, String)> {
    let mut by_head: BTreeMap<[u8; 2], Vec<&Sig>> = BTreeMap::new();
    let mut wild: Vec<&Sig> = Vec::new();
    for s in libs.iter().flat_map(|l| &l.sigs) {
        match (
            s.head.first().copied().flatten(),
            s.head.get(1).copied().flatten(),
        ) {
            (Some(x), Some(y)) => by_head.entry([x, y]).or_default().push(s),
            _ => wild.push(s),
        }
    }
    let mut out = Vec::new();
    for f in a
        .functions
        .values()
        .filter(|f| !f.named && f.thunk.is_none())
    {
        let code = a.image.bytes(f.addr);
        let key = [
            code.first().copied().unwrap_or(0),
            code.get(1).copied().unwrap_or(0),
        ];
        let names: BTreeSet<&str> = by_head
            .get(&key)
            .into_iter()
            .flatten()
            .chain(&wild)
            .filter(|s| matches(s, code))
            .map(|s| s.name.as_str())
            .collect();
        if names.len() == 1 {
            out.push((
                f.addr,
                names.into_iter().next().unwrap_or_default().to_string(),
            ));
        }
    }
    out
}

// ---- the file ----

/// As text: a header, then one line per function:
/// `name size head-hex(.. for holes) crc holes,…`.
pub fn to_text(l: &Library) -> String {
    let mut s = format!("repX signatures 1\nlibrary {}\narch {}\n", l.name, l.arch);
    for g in &l.sigs {
        let head: String = g
            .head
            .iter()
            .map(|b| b.map_or("..".to_string(), |b| format!("{b:02x}")))
            .collect();
        let holes: Vec<String> = g.holes.iter().map(u32::to_string).collect();
        s.push_str(&format!(
            "{} {} {} {:08x} {}\n",
            g.name,
            g.size,
            head,
            g.crc,
            if holes.is_empty() {
                "-".into()
            } else {
                holes.join(",")
            }
        ));
    }
    s
}

pub fn from_text(t: &str) -> Result<Library, String> {
    let mut lines = t.lines();
    if lines.next().map(str::trim) != Some("repX signatures 1") {
        return Err("not a repX signature file".into());
    }
    let mut l = Library::default();
    for line in lines {
        let line = line.trim();
        if let Some(n) = line.strip_prefix("library ") {
            l.name = n.into();
            continue;
        }
        if let Some(n) = line.strip_prefix("arch ") {
            l.arch = n.into();
            continue;
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let w: Vec<&str> = line.split(' ').collect();
        let [name, size, head, crc, holes] = w[..] else {
            return Err(format!("can't read {line:?}"));
        };
        let size: u32 = size.parse().map_err(|_| format!("bad size in {line:?}"))?;
        if head.len() % 2 != 0 || head.len() / 2 > HEAD || size > 1 << 24 {
            return Err(format!("bad pattern in {line:?}"));
        }
        let head = (0..head.len() / 2)
            .map(|k| {
                let h = &head[2 * k..2 * k + 2];
                if h == ".." {
                    Ok(None)
                } else {
                    u8::from_str_radix(h, 16)
                        .map(Some)
                        .map_err(|_| format!("bad byte {h}"))
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        let crc = u32::from_str_radix(crc, 16).map_err(|_| format!("bad crc in {line:?}"))?;
        let holes = if holes == "-" {
            Vec::new()
        } else {
            holes
                .split(',')
                .map(|h| h.parse().map_err(|_| format!("bad hole {h}")))
                .collect::<Result<Vec<u32>, _>>()?
        };
        l.sigs.push(Sig {
            name: name.into(),
            size,
            head,
            holes,
            crc,
        });
        if l.sigs.len() > 1 << 20 {
            return Err("too many signatures".into());
        }
    }
    Ok(l)
}
