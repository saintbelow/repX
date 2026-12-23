//! Rust panic locations: every place Rust code can panic keeps a
//! `core::panic::Location` (the source file, line and column) in data,
//! and the code passes its address to the panic. So even a stripped Rust
//! program says which file and line each function comes from.

use crate::analysis::Analysis;
use crate::arch::Endianness;
use crate::image::Image;
use crate::read::{u32_at, u64_at};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Location {
    /// Where the record is.
    pub addr: u64,
    pub file: String,
    pub line: u32,
    pub col: u32,
}

/// Every `Location` record in the file's data: a pointer to a string
/// naming a `.rs` file, its length, a line and a column.
pub fn locations(im: &Image) -> Vec<Location> {
    let e = match im.program.endianness {
        Endianness::Big => Endianness::Big,
        _ => Endianness::Little,
    };
    let w = im.ptr_size();
    if w != 8 && w != 4 {
        return Vec::new();
    }
    let word = |d: &[u8], at: usize| {
        if w == 8 {
            u64_at(d, at, e)
        } else {
            u32_at(d, at, e).map(u64::from)
        }
    };
    let mut out = Vec::new();
    for r in im.regions.iter().filter(|r| !r.code) {
        let d = im.bytes(r.va);
        let d = &d[..d.len().min(r.len)];
        let mut k = 0;
        while k + 2 * w + 8 <= d.len() {
            let found = (|| {
                let (p, n) = (word(d, k)?, word(d, k + w)?);
                let (line, col) = (u32_at(d, k + 2 * w, e)?, u32_at(d, k + 2 * w + 4, e)?);
                if !(4..=1024).contains(&n)
                    || line == 0
                    || line > 10_000_000
                    || col == 0
                    || col > 100_000
                {
                    return None;
                }
                let s = im.bytes(p).get(..n as usize)?;
                let file = std::str::from_utf8(s).ok()?;
                (file.ends_with(".rs") && !file.chars().any(char::is_control)).then(|| Location {
                    addr: r.va + k as u64,
                    file: file.to_string(),
                    line,
                    col,
                })
            })();
            match found {
                Some(l) => {
                    out.push(l);
                    k += 2 * w + 8;
                }
                None => k += w,
            }
        }
    }
    out
}

/// Where code uses each location: (instruction, function, location).
pub fn uses<'a>(a: &Analysis, locs: &'a [Location]) -> Vec<(u64, u64, &'a Location)> {
    let mut out = Vec::new();
    for l in locs {
        for x in a.xrefs_to(l.addr) {
            if let Some(f) = a.function_at(x.from) {
                out.push((x.from, f.addr, l));
            }
        }
    }
    out.sort_by_key(|u| (u.1, u.0));
    out.dedup_by_key(|u| (u.0, u.2.addr));
    out
}
