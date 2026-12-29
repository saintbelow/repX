//! Device trees: flattened device tree blobs (`.dtb`), shown as the device
//! tree source `dtc` would write back, and Android's DT and DTBO table
//! images (`dtb.img`, `dtbo.img`), whose blobs are members.
//!
//! Ported from Ghidra 12.0.3's ghidra.file.formats.dtb (FdtHeader,
//! FdtNodeHeader, FdtProperty, FdtReserveEntry, FdtConstants, DtTableHeader,
//! DtTableEntry, DtConstants; Apache-2.0, see third_party/ghidra/NOTICE).
//! Ghidra lays these out as data in a program; here they are a tree and
//! text, and the table's blobs open as members.

use crate::container::Member;
use crate::structure::{be32, be64, Node};
use core::fmt::Write as _;

const FDT_MAGIC: u32 = 0xd00d_feed;
const TABLE_MAGIC: u32 = 0xd7b7_ab1e;

pub fn is_fdt(b: &[u8]) -> bool {
    be32(b, 0) == Some(FDT_MAGIC) && be32(b, 4).is_some_and(|n| n >= 40)
}

pub fn is_table(b: &[u8]) -> bool {
    be32(b, 0) == Some(TABLE_MAGIC)
}

/// A device tree's source, as `dtc -I dtb -O dts` writes it.
pub fn source(b: &[u8]) -> Result<String, String> {
    let g = |o: usize| {
        be32(b, o)
            .map(|v| v as usize)
            .ok_or("device tree header cut short")
    };
    let total = g(4)?.min(b.len());
    let b = &b[..total];
    let (st, strings, rsv, version) = (g(8)?, g(12)?, g(16)?, g(20)?);
    let strings_end = if version >= 3 {
        strings.saturating_add(g(32)?)
    } else {
        total
    };
    let mut out = String::from("/dts-v1/;\n\n");
    // The memory reservation block: address and size pairs, ending in 0, 0.
    let mut at = rsv;
    for _ in 0..4096 {
        let (a, s) = (
            be64(b, at).ok_or("reservation block cut short")?,
            be64(b, at + 8).unwrap_or(0),
        );
        if a == 0 && s == 0 {
            break;
        }
        let _ = writeln!(out, "/memreserve/\t0x{a:016x} 0x{s:016x};");
        at += 16;
    }
    let mut at = st;
    let mut depth = 0usize;
    let mut first = true;
    let mut steps = 0usize;
    loop {
        steps += 1;
        if steps > 1 << 20 {
            return Err("device tree too big".into());
        }
        let token = be32(b, at).ok_or("structure block cut short")?;
        at += 4;
        let tabs = |d: usize| "\t".repeat(d);
        match token {
            1 => {
                let rest = b.get(at..).ok_or("node name cut short")?;
                let n = rest
                    .iter()
                    .position(|&c| c == 0)
                    .ok_or("node name cut short")?;
                let name = String::from_utf8_lossy(&rest[..n]);
                if !first || depth > 0 {
                    out.push('\n');
                }
                first = false;
                let name = if depth == 0 && name.is_empty() {
                    "/".into()
                } else {
                    name
                };
                let _ = writeln!(out, "{}{name} {{", tabs(depth));
                at = (at + n + 1 + 3) & !3;
                depth += 1;
                if depth > 64 {
                    return Err("device tree nested too deeply".into());
                }
            }
            2 => {
                if depth == 0 {
                    return Err("a node ends that never began".into());
                }
                depth -= 1;
                let _ = writeln!(out, "{}}};", tabs(depth));
            }
            3 => {
                let len = g(at).map_err(|_| "property cut short")?;
                let name_at = g(at + 4).map_err(|_| "property cut short")?;
                let v = b
                    .get(at + 8..at + 8 + len)
                    .ok_or("property value cut short")?;
                at = (at + 8 + len + 3) & !3;
                let name = b
                    .get(strings.saturating_add(name_at)..strings_end.min(b.len()))
                    .and_then(|s| s.split(|&c| c == 0).next())
                    .map(|s| String::from_utf8_lossy(s).into_owned())
                    .ok_or("property name out of the strings block")?;
                let _ = writeln!(out, "{}{}", tabs(depth), property(&name, v));
            }
            4 => {}
            9 => break,
            t => return Err(format!("unknown token 0x{t:x} at 0x{:x}", at - 4)),
        }
    }
    if depth != 0 {
        return Err("the device tree ends inside a node".into());
    }
    Ok(out)
}

fn is_text(c: u8) -> bool {
    (0x20..0x7f).contains(&c) || c == 0 || b"\x07\x08\t\n\x0b\x0c\r".contains(&c)
}

/// A property as dtc writes it: strings when it reads as NUL-ended text,
/// cells when it is whole 32-bit words, else bytes.
fn property(name: &str, v: &[u8]) -> String {
    if v.is_empty() {
        return format!("{name};");
    }
    let nul = v.iter().filter(|&&c| c == 0).count();
    let value = if v[v.len() - 1] == 0 && v.iter().all(|&c| is_text(c)) && nul <= v.len() - nul {
        v[..v.len() - 1]
            .split(|&c| c == 0)
            .map(|s| {
                let mut t = String::from("\"");
                for &c in s {
                    match c {
                        b'"' => t.push_str("\\\""),
                        b'\\' => t.push_str("\\\\"),
                        b'\n' => t.push_str("\\n"),
                        b'\t' => t.push_str("\\t"),
                        b'\r' => t.push_str("\\r"),
                        0x07 => t.push_str("\\a"),
                        0x08 => t.push_str("\\b"),
                        0x0b => t.push_str("\\v"),
                        0x0c => t.push_str("\\f"),
                        c => t.push(c as char),
                    }
                }
                t.push('"');
                t
            })
            .collect::<Vec<_>>()
            .join(", ")
    } else if v.len() % 4 == 0 {
        let cells: Vec<String> = v
            .chunks_exact(4)
            .map(|c| format!("0x{:02x}", u32::from_be_bytes([c[0], c[1], c[2], c[3]])))
            .collect();
        format!("<{}>", cells.join(" "))
    } else {
        let bytes: Vec<String> = v.iter().map(|c| format!("{c:02x}")).collect();
        format!("[{}]", bytes.join(" "))
    };
    format!("{name} = {value};")
}

pub fn structure(b: &[u8]) -> Node {
    let g = |o: usize| be32(b, o).unwrap_or(0);
    let mut root = Node::field("Device tree", format!("version {}", g(20))).at(0, g(4));
    let mut h = Node::new("Header").at(0, if g(20) >= 17 { 40 } else { 36 });
    for (name, o) in [
        ("Total size", 4),
        ("Structure block at", 8),
        ("Strings block at", 12),
        ("Reservations at", 16),
        ("Version", 20),
        ("Compatible with", 24),
        ("Boot CPU", 28),
        ("Strings size", 32),
        ("Structure size", 36),
    ] {
        let v = g(o);
        h.add_at(
            name,
            if name.ends_with(" at") {
                format!("0x{v:x}")
            } else {
                v.to_string()
            },
            o,
            4,
        );
    }
    root.push(h);
    match source(b) {
        Ok(text) => {
            let nodes = text.lines().filter(|l| l.ends_with(" {")).count();
            root.push(Node::field("Source", format!("{nodes} nodes")).text(text));
        }
        Err(e) => root.warn("Source", e),
    }
    root
}

/// An Android DT table's entries: offset, size, id and revision.
fn table(b: &[u8]) -> Vec<(usize, usize, u32, u32)> {
    let g = |o: usize| be32(b, o).unwrap_or(0) as usize;
    let (each, count, first) = (g(12), g(16), g(20));
    let mut out = Vec::new();
    if each < 32 {
        return out;
    }
    for i in 0..count.min(4096) {
        let e = first.saturating_add(i.saturating_mul(each));
        let Some(size) = be32(b, e) else { break };
        out.push((g(e + 4), size as usize, g(e + 8) as u32, g(e + 12) as u32));
    }
    out
}

pub fn table_members(b: &[u8]) -> Vec<Member> {
    table(b)
        .into_iter()
        .enumerate()
        .map(|(i, (off, size, _, _))| Member::plain(format!("dt{i}.dtb"), off, size))
        .collect()
}

pub fn table_structure(b: &[u8]) -> Node {
    let g = |o: usize| be32(b, o).unwrap_or(0);
    let mut root = Node::field("Android DT table", format!("{} entries", g(16))).at(0, g(8));
    for (name, o) in [
        ("Total size", 4),
        ("Header size", 8),
        ("Entry size", 12),
        ("Entries", 16),
        ("Entries at", 20),
        ("Page size", 24),
        ("Version", 28),
    ] {
        root.add_at(name, g(o).to_string(), o, 4);
    }
    for (i, (off, size, id, rev)) in table(b).into_iter().enumerate() {
        let mut n = Node::field(
            format!("dt{i}.dtb"),
            format!("{size} bytes, id 0x{id:x}, revision 0x{rev:x}"),
        )
        .at(off, size);
        match b.get(off..off.saturating_add(size)) {
            Some(d) if is_fdt(d) => n.push(structure(d)),
            Some(_) => n.warn("Blob", "not a device tree"),
            None => n.warn("Blob", "runs past the end of the file"),
        }
        root.push(n);
    }
    root
}
