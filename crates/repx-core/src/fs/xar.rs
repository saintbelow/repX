//! xar archives, as macOS installer packages (`.pkg`), Safari extensions and
//! `.xip` files are made: a binary header, a zlib-packed XML table of
//! contents, and a heap of each file's data, packed by itself.
//!
//! Ghidra 12.0.3 recognises xar (ghidra.file.formats.xar: XARConstants,
//! XARUtil; Apache-2.0, see third_party/ghidra/NOTICE) and opens it through
//! 7-Zip. This reader is written from xar's file layout instead: the TOC
//! is read with repX's XML reader, its checksum and each file's extracted
//! checksum are checked, and files packed with gzip (zlib), bzip2, LZMA or
//! xz are unpacked.

use super::{join, MAX_DEPTH, MAX_FILES};
use crate::compress::{bzip2, lzma, xz};
use crate::container::{Member, MAX_OUTPUT};
use crate::structure::{be16, be32, be64, Node};
use crate::xml::Element;

pub fn is_xar(b: &[u8]) -> bool {
    b.starts_with(b"xar!") && be16(b, 4).is_some_and(|h| h >= 28)
}

struct Header {
    size: usize,
    version: u16,
    toc_packed: usize,
    toc_size: u64,
    checksum: u32,
}

fn header(b: &[u8]) -> Result<Header, String> {
    if !is_xar(b) {
        return Err("not a xar archive".into());
    }
    let size = usize::from(be16(b, 4).ok_or("xar header cut short")?);
    Ok(Header {
        size,
        version: be16(b, 6).ok_or("xar header cut short")?,
        toc_packed: usize::try_from(be64(b, 8).ok_or("xar header cut short")?)
            .map_err(|_| "TOC too big")?,
        toc_size: be64(b, 16).ok_or("xar header cut short")?,
        checksum: be32(b, 24).ok_or("xar header cut short")?,
    })
}

struct Xar {
    toc: Element,
    heap: usize,
}

fn open(b: &[u8]) -> Result<Xar, String> {
    let h = header(b)?;
    if h.toc_size > 64 << 20 {
        return Err("the table of contents is too big".into());
    }
    let packed = b
        .get(h.size..h.size.checked_add(h.toc_packed).ok_or("bad TOC size")?)
        .ok_or("the table of contents runs past the end of the file")?;
    let text = super::zlib(packed, h.toc_size as usize)?;
    let text = String::from_utf8(text).map_err(|_| "the table of contents isn't UTF-8")?;
    let root = crate::xml::parse(&text)?;
    let toc = root
        .child("toc")
        .cloned()
        .ok_or("the table of contents has no <toc>")?;
    Ok(Xar {
        heap: h.size + h.toc_packed,
        toc,
    })
}

fn num(e: &Element, name: &str) -> Option<u64> {
    e.child(name)?.text().trim().parse().ok()
}

/// One regular file of the table: its path, id and `<data>`.
struct File<'t> {
    path: String,
    id: u64,
    data: Option<&'t Element>,
    link: Option<u64>,
}

fn files<'t>(dir: &'t Element, path: &str, depth: usize, out: &mut Vec<File<'t>>) {
    if depth > MAX_DEPTH {
        return;
    }
    for f in dir.all("file") {
        if out.len() >= MAX_FILES {
            return;
        }
        let Some(name) = f
            .child("name")
            .and_then(|n| super::safe_name(n.text().as_bytes()))
        else {
            continue;
        };
        let full = join(path, &name);
        let id = f.attr("id").and_then(|i| i.parse().ok()).unwrap_or(0);
        let kind = f.child("type");
        match kind.map(|t| t.text()).as_deref() {
            Some("directory") => files(f, &full, depth + 1, out),
            Some("file") | None => out.push(File {
                path: full,
                id,
                data: f.child("data"),
                link: None,
            }),
            // Hard links: the "original" has the data; the others name it.
            Some("hardlink") => out.push(File {
                path: full,
                id,
                data: f.child("data"),
                link: kind
                    .and_then(|t| t.attr("link"))
                    .and_then(|l| l.parse().ok()),
            }),
            _ => {}
        }
    }
}

/// Every file of the table, each link given its original's data.
fn all_files(toc: &Element) -> Vec<File<'_>> {
    let mut list = Vec::new();
    files(toc, "", 0, &mut list);
    let data: Vec<(u64, Option<&Element>)> = list.iter().map(|f| (f.id, f.data)).collect();
    for f in list.iter_mut().filter(|f| f.data.is_none()) {
        if let Some(l) = f.link {
            f.data = data.iter().find(|d| d.0 == l).and_then(|d| d.1);
        }
    }
    list
}

pub fn members(b: &[u8]) -> Result<Vec<Member>, String> {
    let x = open(b)?;
    let list = all_files(&x.toc);
    Ok(list
        .iter()
        .map(|f| {
            let size = f.data.and_then(|d| num(d, "size")).unwrap_or(0);
            super::handled(f.path.clone(), size, f.id)
        })
        .collect())
}

fn check(style: &str, d: &[u8]) -> Option<String> {
    match style {
        "sha1" => Some(crate::hash::sha1(d)),
        "md5" => Some(crate::hash::md5(d)),
        "sha256" => Some(crate::hash::sha256(d)),
        _ => None,
    }
}

pub fn extract(b: &[u8], id: u64) -> Result<Vec<u8>, String> {
    let x = open(b)?;
    let list = all_files(&x.toc);
    let f = list
        .iter()
        .find(|f| f.id == id)
        .ok_or("no such file in the table")?;
    let Some(d) = f.data else {
        return Ok(Vec::new());
    };
    let off = usize::try_from(num(d, "offset").ok_or("a file without an offset")?)
        .map_err(|_| "bad offset")?;
    let len = usize::try_from(num(d, "length").ok_or("a file without a length")?)
        .map_err(|_| "bad length")?;
    let size = num(d, "size").unwrap_or(0);
    if size > MAX_OUTPUT as u64 {
        return Err(format!("unpacks to more than {MAX_OUTPUT} bytes"));
    }
    let start = x.heap.checked_add(off).ok_or("bad offset")?;
    let raw = b
        .get(start..start.checked_add(len).ok_or("bad length")?)
        .ok_or_else(|| format!("{} runs past the end of the heap", f.path))?;
    let style = d
        .child("encoding")
        .and_then(|e| e.attr("style"))
        .unwrap_or("application/octet-stream");
    let max = size as usize;
    let out = match style {
        "application/octet-stream" => raw.to_vec(),
        "application/x-gzip" => super::zlib(raw, max)?,
        "application/x-bzip2" => bzip2::decompress(raw, max)?,
        "application/x-xz" => xz::decompress(raw, max)?,
        "application/x-lzma" => {
            if xz::is_xz(raw) {
                xz::decompress(raw, max)?
            } else {
                lzma::decompress_alone(raw, max)?
            }
        }
        s => {
            return Err(format!(
                "{} is packed with {s}, which repX can't undo",
                f.path
            ))
        }
    };
    if out.len() as u64 != size {
        return Err(format!(
            "{} unpacks to {} bytes, not {size}",
            f.path,
            out.len()
        ));
    }
    if let Some(c) = d.child("extracted-checksum") {
        let style = c.attr("style").unwrap_or("");
        if let Some(have) = check(style, &out) {
            if !have.eq_ignore_ascii_case(c.text().trim()) {
                return Err(format!("{} is damaged: its {style} doesn't match", f.path));
            }
        }
    }
    Ok(out)
}

pub fn structure(b: &[u8]) -> Node {
    let h = match header(b) {
        Ok(h) => h,
        Err(e) => return Node::problem("xar", e),
    };
    let alg = match h.checksum {
        0 => "none".to_string(),
        1 => "sha1".to_string(),
        2 => "md5".to_string(),
        3 => crate::structure::cstr(b, 28, 36).unwrap_or_default(),
        n => format!("unknown ({n})"),
    };
    let mut root = Node::field("xar", format!("version {}", h.version));
    let mut head = Node::new("Header").at(0, h.size);
    head.add_at("Header size", h.size.to_string(), 4, 2);
    head.add_at("TOC packed", h.toc_packed.to_string(), 8, 8);
    head.add_at("TOC size", h.toc_size.to_string(), 16, 8);
    head.add_at("TOC checksum", alg.clone(), 24, 4);
    root.push(head);
    let x = match open(b) {
        Ok(x) => x,
        Err(e) => {
            root.warn("Table of contents", e);
            return root;
        }
    };
    root.push(
        Node::field("Table of contents", format!("{} bytes of XML", h.toc_size))
            .at(h.size, h.toc_packed),
    );
    // The TOC's checksum is in the heap, where <checksum> says.
    if let Some(c) = x.toc.child("checksum") {
        let off = num(c, "offset").unwrap_or(0) as usize;
        let n = num(c, "size").unwrap_or(0) as usize;
        let packed = &b[h.size..h.size + h.toc_packed];
        let stored = x
            .heap
            .checked_add(off)
            .and_then(|s| b.get(s..s.checked_add(n)?));
        let have = check(c.attr("style").unwrap_or(&alg), packed);
        match (stored, have) {
            (Some(s), Some(hv)) => {
                let s: String = s.iter().map(|x| format!("{x:02x}")).collect();
                if s == hv {
                    root.add("TOC checksum", format!("{hv} (matches)"));
                } else {
                    root.warn("TOC checksum", format!("{s}, but the TOC hashes to {hv}"));
                }
            }
            (None, _) => root.warn("TOC checksum", "runs past the end of the file"),
            _ => {}
        }
    }
    let list = all_files(&x.toc);
    let mut all = Node::field("Files", list.len().to_string());
    for f in list.iter().take(crate::structure::MAX_ITEMS) {
        let mut n = Node::field(f.path.clone(), "");
        if let Some(d) = f.data {
            n.value = format!(
                "{} bytes, {} packed",
                num(d, "size").unwrap_or(0),
                num(d, "length").unwrap_or(0)
            );
            if let Some(e) = d.child("encoding").and_then(|e| e.attr("style")) {
                n.add("Encoding", e.trim_start_matches("application/"));
            }
        } else {
            n.value = "0 bytes".into();
        }
        all.push(n);
    }
    all.capped(list.len());
    root.push(all);
    root
}
