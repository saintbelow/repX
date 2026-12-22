//! PE resources: the type / name / language tree, and what is in it.
//!
//! Version information, manifests, icons and bitmaps (as PNG), string tables,
//! dialogs, menus, accelerators and message tables are decoded; anything else
//! is shown as text when it reads as text, or as bytes.

use super::pe::Pe;
use super::{bytes, hex, hexdump, le16, le32, png, printable, utf16n, utf16z, Node, MAX_ITEMS};

/// A resource name or type: a number, or a string.
#[derive(Clone, Debug, PartialEq)]
pub enum Id {
    Num(u32),
    Name(String),
}

impl Id {
    fn label(&self, level: usize) -> String {
        match (self, level) {
            (Id::Num(n), 0) => type_name(*n).map_or_else(|| n.to_string(), str::to_string),
            (Id::Num(n), 2) => lang_name(*n),
            (Id::Num(n), _) => n.to_string(),
            (Id::Name(s), _) => format!("\"{s}\""),
        }
    }
}

/// One resource's data.
#[derive(Clone, Debug)]
pub struct Leaf {
    pub ty: Id,
    pub name: Id,
    pub lang: u32,
    pub off: usize,
    pub size: usize,
    pub codepage: u32,
}

pub fn type_name(t: u32) -> Option<&'static str> {
    Some(match t {
        1 => "CURSOR",
        2 => "BITMAP",
        3 => "ICON",
        4 => "MENU",
        5 => "DIALOG",
        6 => "STRING",
        7 => "FONTDIR",
        8 => "FONT",
        9 => "ACCELERATOR",
        10 => "RCDATA",
        11 => "MESSAGETABLE",
        12 => "GROUP_CURSOR",
        14 => "GROUP_ICON",
        16 => "VERSION",
        17 => "DLGINCLUDE",
        19 => "PLUGPLAY",
        20 => "VXD",
        21 => "ANICURSOR",
        22 => "ANIICON",
        23 => "HTML",
        24 => "MANIFEST",
        _ => return None,
    })
}

pub fn lang_name(l: u32) -> String {
    let n = match l {
        0 => "neutral",
        0x400 => "user default",
        0x800 => "system default",
        0x404 => "Chinese (Taiwan)",
        0x405 => "Czech",
        0x406 => "Danish",
        0x407 => "German",
        0x408 => "Greek",
        0x409 => "English (US)",
        0x40a | 0xc0a => "Spanish",
        0x40b => "Finnish",
        0x40c => "French",
        0x40d => "Hebrew",
        0x40e => "Hungarian",
        0x410 => "Italian",
        0x411 => "Japanese",
        0x412 => "Korean",
        0x413 => "Dutch",
        0x414 => "Norwegian",
        0x415 => "Polish",
        0x416 => "Portuguese (Brazil)",
        0x419 => "Russian",
        0x41d => "Swedish",
        0x41f => "Turkish",
        0x422 => "Ukrainian",
        0x804 => "Chinese (PRC)",
        0x809 => "English (UK)",
        0x816 => "Portuguese (Portugal)",
        _ => return format!("0x{l:04x}"),
    };
    format!("{n} (0x{l:04x})")
}

/// Walk the tree from its root.
pub(crate) fn tree(pe: &Pe, rva: u32, size: u32) -> Node {
    let Some(root_off) = pe.off(rva) else {
        return Node::problem("Resources", "outside the file");
    };
    let mut leaves = Vec::new();
    let mut seen = Vec::new();
    let mut root = Node::field("Resources", "").at(root_off, size);
    dir(
        pe,
        root_off,
        root_off,
        0,
        &mut Vec::new(),
        &mut leaves,
        &mut seen,
        &mut root,
    );
    root.value = format!("{} resources", leaves.len());
    // Decode each leaf into its place in the tree.
    let mut decoded: Vec<(Vec<String>, Node)> = Vec::new();
    for leaf in leaves.iter().take(MAX_ITEMS) {
        let path = vec![leaf.ty.label(0), leaf.name.label(1), leaf.lang.to_string()];
        decoded.push((path, decode(pe.b, leaf)));
    }
    for (path, node) in decoded {
        if let Some(t) = root.children.iter_mut().find(|c| c.name == path[0]) {
            if let Some(n) = t.children.iter_mut().find(|c| c.name == path[1]) {
                if let Some(l) = n.children.iter_mut().find(|c| c.name == path[2]) {
                    if !node.value.is_empty() {
                        l.value = node.value.clone();
                    }
                    l.push(node);
                }
            }
        }
    }
    // Icon groups say which icons they hold.
    root
}

#[allow(clippy::too_many_arguments)]
fn dir(
    pe: &Pe,
    base: usize,
    at: usize,
    level: usize,
    path: &mut Vec<Id>,
    leaves: &mut Vec<Leaf>,
    seen: &mut Vec<usize>,
    out: &mut Node,
) {
    if level > 4 || seen.contains(&at) || seen.len() > 20_000 {
        out.warn("Directory", "loops or nests too deep");
        return;
    }
    seen.push(at);
    let b = pe.b;
    let (Some(named), Some(ids)) = (le16(b, at + 12), le16(b, at + 14)) else {
        out.warn("Directory", "cut short");
        return;
    };
    let n = named as usize + ids as usize;
    for i in 0..n.min(MAX_ITEMS) {
        let e = at + 16 + 8 * i;
        let (Some(name), Some(target)) = (le32(b, e), le32(b, e + 4)) else {
            out.warn("Entry", "cut short");
            break;
        };
        let id = if name & 0x8000_0000 != 0 {
            let so = base + (name & 0x7fff_ffff) as usize;
            let len = le16(b, so).unwrap_or(0) as usize;
            Id::Name(utf16n(b, so + 2, len.min(256)).unwrap_or_default())
        } else {
            Id::Num(name)
        };
        let label = match (&id, level) {
            (Id::Num(l), 2) => l.to_string(),
            _ => id.label(level),
        };
        let mut node = Node::new(label).at(e, 8);
        if level == 2 {
            if let Id::Num(l) = id {
                node.value = lang_name(l);
            }
        }
        path.push(id);
        if target & 0x8000_0000 != 0 {
            let sub = base + (target & 0x7fff_ffff) as usize;
            dir(pe, base, sub, level + 1, path, leaves, seen, &mut node);
            if level < 2 {
                node.value = format!("{} entries", node.children.len());
            }
        } else {
            let d = base + target as usize;
            match (le32(b, d), le32(b, d + 4), le32(b, d + 8)) {
                (Some(rva), Some(size), Some(cp)) => match pe.off(rva) {
                    Some(off) if path.len() == 3 => {
                        node.push(
                            Node::field("Data", format!("{size} bytes at RVA 0x{rva:x}"))
                                .at(off, size),
                        );
                        if cp != 0 {
                            node.add("Code page", cp.to_string());
                        }
                        let lang = match path[2] {
                            Id::Num(l) => l,
                            Id::Name(_) => 0,
                        };
                        leaves.push(Leaf {
                            ty: path[0].clone(),
                            name: path[1].clone(),
                            lang,
                            off,
                            size: size as usize,
                            codepage: cp,
                        });
                    }
                    Some(off) => node.push(
                        Node::problem("Data", "at an unusual depth in the tree").at(off, size),
                    ),
                    None => node.warn("Data", format!("RVA 0x{rva:x} is outside the file")),
                },
                _ => node.warn("Data entry", "cut short"),
            }
        }
        path.pop();
        out.push(node);
    }
    out.capped(n);
}

/// What one resource holds, decoded by its type.
pub fn decode(b: &[u8], leaf: &Leaf) -> Node {
    let Some(data) = bytes(b, leaf.off, leaf.size) else {
        return Node::problem("Contents", "run past the end of the file");
    };
    let base = leaf.off;
    match &leaf.ty {
        Id::Num(16) => version(data, base),
        Id::Num(24) => manifest(data),
        Id::Num(3) => picture(data, true, "Icon"),
        Id::Num(1) => {
            let mut n = picture(data.get(4..).unwrap_or(&[]), true, "Cursor");
            n.add(
                "Hot spot",
                format!(
                    "{}, {}",
                    le16(data, 0).unwrap_or(0),
                    le16(data, 2).unwrap_or(0)
                ),
            );
            n
        }
        Id::Num(2) => picture(data, false, "Bitmap"),
        Id::Num(14) | Id::Num(12) => group_icon(data, base, leaf.ty == Id::Num(12)),
        Id::Num(6) => match leaf.name {
            Id::Num(block) => strings(data, block),
            _ => Node::problem("Strings", "a string table needs a numbered block"),
        },
        Id::Num(5) => dialog(data),
        Id::Num(4) => menu(data),
        Id::Num(9) => accelerators(data),
        Id::Num(11) => messages(data),
        _ => blob(data),
    }
}

fn blob(data: &[u8]) -> Node {
    let printable_share = data
        .iter()
        .filter(|&&c| (0x20..0x7f).contains(&c) || c == b'\n' || c == b'\r' || c == b'\t')
        .count();
    if !data.is_empty() && printable_share * 10 >= data.len() * 9 {
        let t = String::from_utf8_lossy(data);
        Node::field("Contents", "text").text(printable(t.trim_end_matches('\0')))
    } else {
        Node::field("Contents", hexdump(data, 32))
    }
}

fn manifest(data: &[u8]) -> Node {
    let t = String::from_utf8_lossy(data.strip_prefix(b"\xef\xbb\xbf").unwrap_or(data));
    let level = t
        .split("level=\"")
        .nth(1)
        .and_then(|r| r.split('"').next())
        .unwrap_or("");
    let mut n = Node::field("Manifest", format!("{} bytes of XML", data.len()));
    if !level.is_empty() {
        n.add("Requested execution level", level.to_string());
    }
    n.text(printable(t.trim_end_matches('\0')))
}

fn picture(data: &[u8], icon: bool, what: &str) -> Node {
    match png::picture(data, icon) {
        Some((w, h, p)) => {
            let source = if png::png_size(data).is_some() {
                "PNG".to_string()
            } else {
                format!("{} bits a pixel", le16(data, 14).unwrap_or(0))
            };
            let mut n = Node::field(what, format!("{w}×{h}, {source}"));
            n.png = Some(p);
            n
        }
        None => Node::problem(
            what,
            format!("not a picture repX decodes ({})", hexdump(data, 8)),
        ),
    }
}

fn group_icon(data: &[u8], base: usize, cursor: bool) -> Node {
    let count = le16(data, 4).unwrap_or(0) as usize;
    let mut n = Node::field(
        if cursor { "Cursor group" } else { "Icon group" },
        format!("{count} images"),
    );
    for i in 0..count.min(256) {
        let e = 6 + 14 * i;
        let Some(ent) = bytes(data, e, 14) else {
            n.warn("Entry", "cut short");
            break;
        };
        let id = le16(ent, 12).unwrap_or(0);
        let (w, h) = if cursor {
            (
                le16(ent, 0).unwrap_or(0) as u32,
                le16(ent, 2).unwrap_or(0) as u32 / 2,
            )
        } else {
            (
                if ent[0] == 0 { 256 } else { ent[0] as u32 },
                if ent[1] == 0 { 256 } else { ent[1] as u32 },
            )
        };
        let bits = le16(ent, 6).unwrap_or(0);
        n.push(
            Node::field(
                format!("{} {id}", if cursor { "CURSOR" } else { "ICON" }),
                format!("{w}×{h}, {bits} bits, {} bytes", le32(ent, 8).unwrap_or(0)),
            )
            .at(base + e, 14),
        );
    }
    n
}

fn strings(data: &[u8], block: u32) -> Node {
    let first = block.saturating_sub(1).wrapping_mul(16);
    let mut n = Node::field(
        "String table",
        format!("IDs {first} to {}", first.wrapping_add(15)),
    );
    let mut at = 0;
    let mut text = String::new();
    for i in 0..16 {
        let Some(len) = le16(data, at) else {
            break;
        };
        at += 2;
        if len == 0 {
            continue;
        }
        let s = utf16n(data, at, len as usize).unwrap_or_default();
        at += 2 * len as usize;
        let id = first.wrapping_add(i);
        text.push_str(&format!("{id}\t{}\n", printable(&s)));
        n.push(Node::field(id.to_string(), printable(&s)));
    }
    n.text(text)
}

/// One `sz_Or_Ord`: nothing, an ordinal, or a string.
fn sz_or_ord(b: &[u8], at: &mut usize) -> String {
    match le16(b, *at) {
        Some(0) => {
            *at += 2;
            String::new()
        }
        Some(0xffff) => {
            let v = le16(b, *at + 2).unwrap_or(0);
            *at += 4;
            format!("#{v}")
        }
        Some(_) => {
            let (s, used) = utf16z(b, *at, 512);
            *at += used;
            s
        }
        None => String::new(),
    }
}

fn class_name(c: &str) -> String {
    match c {
        "#128" => "Button".into(),
        "#129" => "Edit".into(),
        "#130" => "Static".into(),
        "#131" => "ListBox".into(),
        "#132" => "ScrollBar".into(),
        "#133" => "ComboBox".into(),
        other => other.to_string(),
    }
}

fn dialog(d: &[u8]) -> Node {
    let ex = le16(d, 0) == Some(1) && le16(d, 2) == Some(0xffff);
    let mut at;
    let (style, count, x, y, cx, cy);
    if ex {
        style = le32(d, 12).unwrap_or(0);
        count = le16(d, 16).unwrap_or(0);
        x = le16(d, 18).unwrap_or(0) as i16;
        y = le16(d, 20).unwrap_or(0) as i16;
        cx = le16(d, 22).unwrap_or(0) as i16;
        cy = le16(d, 24).unwrap_or(0) as i16;
        at = 26;
    } else {
        style = le32(d, 0).unwrap_or(0);
        count = le16(d, 8).unwrap_or(0);
        x = le16(d, 10).unwrap_or(0) as i16;
        y = le16(d, 12).unwrap_or(0) as i16;
        cx = le16(d, 14).unwrap_or(0) as i16;
        cy = le16(d, 16).unwrap_or(0) as i16;
        at = 18;
    }
    let menu = sz_or_ord(d, &mut at);
    let class = sz_or_ord(d, &mut at);
    let title = sz_or_ord(d, &mut at);
    let mut n = Node::field(
        if ex { "Dialog (extended)" } else { "Dialog" },
        format!("\"{}\", {count} controls", printable(&title)),
    );
    n.add("Style", hex(style));
    n.add("Position", format!("{x}, {y}, {cx}×{cy} dialog units"));
    if !menu.is_empty() {
        n.add("Menu", menu);
    }
    if !class.is_empty() {
        n.add("Class", class);
    }
    n.add("Caption", printable(&title));
    let mut text = format!("\"{}\"  {cx}×{cy}\n", printable(&title));
    if style & 0x40 != 0 || style & 0x48 == 0x48 {
        let size = le16(d, at).unwrap_or(0);
        at += 2;
        if ex {
            at += 4; // weight, italic, charset
        }
        let (face, used) = utf16z(d, at, 128);
        at += used;
        n.add("Font", format!("{size} pt {}", printable(&face)));
    }
    for _ in 0..count.min(1024) {
        at = (at + 3) & !3;
        let (id, cstyle, rect);
        if ex {
            cstyle = le32(d, at + 8).unwrap_or(0);
            rect = (
                le16(d, at + 12).unwrap_or(0) as i16,
                le16(d, at + 14).unwrap_or(0) as i16,
                le16(d, at + 16).unwrap_or(0) as i16,
                le16(d, at + 18).unwrap_or(0) as i16,
            );
            id = le32(d, at + 20).unwrap_or(0) as i32;
            at += 24;
        } else {
            cstyle = le32(d, at).unwrap_or(0);
            rect = (
                le16(d, at + 8).unwrap_or(0) as i16,
                le16(d, at + 10).unwrap_or(0) as i16,
                le16(d, at + 12).unwrap_or(0) as i16,
                le16(d, at + 14).unwrap_or(0) as i16,
            );
            id = le16(d, at + 16).unwrap_or(0) as i16 as i32;
            at += 18;
        }
        if at > d.len() {
            n.warn("Control", "cut short");
            break;
        }
        let class = class_name(&sz_or_ord(d, &mut at));
        let label = sz_or_ord(d, &mut at);
        let extra = le16(d, at).unwrap_or(0) as usize;
        at += 2 + extra;
        let line = format!(
            "{class} \"{}\" id {id} at {}, {} {}×{}",
            printable(&label),
            rect.0,
            rect.1,
            rect.2,
            rect.3
        );
        text.push_str(&format!("  {line}\n"));
        n.push(
            Node::field(class, format!("\"{}\", id {id}", printable(&label)))
                .with(Node::field("Style", hex(cstyle)))
                .with(Node::field(
                    "Position",
                    format!("{}, {}, {}×{}", rect.0, rect.1, rect.2, rect.3),
                )),
        );
    }
    n.text(text)
}

fn menu(d: &[u8]) -> Node {
    let ver = le16(d, 0).unwrap_or(0);
    let mut n = Node::field(if ver == 1 { "Menu (extended)" } else { "Menu" }, "");
    let mut text = String::new();
    let mut count = 0;
    if ver == 1 {
        let start = 4 + le16(d, 2).unwrap_or(0) as usize;
        let mut at = start;
        menuex_items(d, &mut at, 0, &mut n, &mut text, &mut count);
    } else {
        let mut at = 4 + le16(d, 2).unwrap_or(0) as usize;
        menu_items(d, &mut at, 0, &mut n, &mut text, &mut count);
    }
    n.value = format!("{count} items");
    n.text(text)
}

fn menu_items(
    d: &[u8],
    at: &mut usize,
    depth: usize,
    out: &mut Node,
    text: &mut String,
    count: &mut usize,
) {
    while *count < 4096 && depth < 8 {
        let Some(opt) = le16(d, *at) else {
            break;
        };
        *at += 2;
        let popup = opt & 0x10 != 0;
        let id = if popup {
            None
        } else {
            let v = le16(d, *at);
            *at += 2;
            v
        };
        let (s, used) = utf16z(d, *at, 256);
        *at += used;
        *count += 1;
        let label = if s.is_empty() && !popup {
            "----".to_string()
        } else {
            printable(&s)
        };
        let pad = "  ".repeat(depth);
        match id {
            Some(i) if !s.is_empty() => text.push_str(&format!("{pad}{label}\t({i})\n")),
            _ => text.push_str(&format!("{pad}{label}\n")),
        }
        let mut node = Node::field(
            label,
            id.filter(|_| !s.is_empty())
                .map(|i| format!("id {i}"))
                .unwrap_or_default(),
        );
        if popup {
            menu_items(d, at, depth + 1, &mut node, text, count);
        }
        out.push(node);
        if opt & 0x80 != 0 {
            break;
        }
    }
}

fn menuex_items(
    d: &[u8],
    at: &mut usize,
    depth: usize,
    out: &mut Node,
    text: &mut String,
    count: &mut usize,
) {
    while *count < 4096 && depth < 8 {
        let (Some(ty), Some(_state), Some(id), Some(fl)) = (
            le32(d, *at),
            le32(d, *at + 4),
            le32(d, *at + 8),
            le16(d, *at + 12),
        ) else {
            break;
        };
        *at += 14;
        let (s, used) = utf16z(d, *at, 256);
        *at += used;
        *at = (*at + 3) & !3;
        *count += 1;
        let label = if ty & 0x800 != 0 {
            "----".to_string()
        } else {
            printable(&s)
        };
        text.push_str(&format!("{}{label}\t({id})\n", "  ".repeat(depth)));
        let mut node = Node::field(label, format!("id {id}"));
        if fl & 1 != 0 {
            *at += 4; // help id
            menuex_items(d, at, depth + 1, &mut node, text, count);
        }
        out.push(node);
        if fl & 0x80 != 0 {
            break;
        }
    }
}

fn accelerators(d: &[u8]) -> Node {
    let mut n = Node::field("Accelerators", format!("{} keys", d.len() / 8));
    for e in d.chunks_exact(8).take(1024) {
        let (f, key, cmd) = (
            le16(e, 0).unwrap_or(0),
            le16(e, 2).unwrap_or(0),
            le16(e, 4).unwrap_or(0),
        );
        let mut k = String::new();
        for (bit, m) in [(8, "Ctrl+"), (0x10, "Alt+"), (4, "Shift+")] {
            if f & bit != 0 {
                k.push_str(m);
            }
        }
        if f & 1 != 0 {
            k.push_str(&format!("VK_{key:02X}"));
        } else {
            k.push(char::from_u32(key as u32).unwrap_or('?'));
        }
        n.add(k, format!("command {cmd}"));
        if f & 0x80 != 0 {
            break;
        }
    }
    n
}

fn messages(d: &[u8]) -> Node {
    let blocks = le32(d, 0).unwrap_or(0) as usize;
    let mut n = Node::field("Message table", format!("{blocks} blocks"));
    let mut text = String::new();
    let mut shown = 0;
    for i in 0..blocks.min(1024) {
        let (Some(lo), Some(hi), Some(off)) = (
            le32(d, 4 + 12 * i),
            le32(d, 8 + 12 * i),
            le32(d, 12 + 12 * i),
        ) else {
            n.warn("Block", "cut short");
            break;
        };
        let mut at = off as usize;
        for id in lo..=hi.min(lo.saturating_add(4096)) {
            let (Some(len), Some(fl)) = (le16(d, at), le16(d, at + 2)) else {
                break;
            };
            if len < 4 {
                break;
            }
            let body = d.get(at + 4..at + len as usize).unwrap_or(&[]);
            let s = if fl & 1 != 0 {
                let u: Vec<u16> = body
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                String::from_utf16_lossy(&u)
            } else {
                String::from_utf8_lossy(body).into_owned()
            };
            let s = printable(s.trim_end_matches(['\0', '\r', '\n']));
            text.push_str(&format!("0x{id:x}\t{s}\n"));
            if shown < MAX_ITEMS {
                n.add(format!("0x{id:x}"), s);
                shown += 1;
            }
            at += len as usize;
        }
    }
    n.text(text)
}

const FILE_OS: &[(u64, &str)] = &[
    (0x10000, "MS-DOS"),
    (0x40000, "Windows NT"),
    (0x4, "32-bit Windows"),
    (0x1, "16-bit Windows"),
];

fn file_type(t: u32) -> &'static str {
    match t {
        1 => "application",
        2 => "DLL",
        3 => "driver",
        4 => "font",
        5 => "virtual device",
        7 => "static library",
        _ => "unknown",
    }
}

/// One VS_VERSIONINFO-style block: (key, value bytes, value is text,
/// children start, end).
fn block(d: &[u8], at: usize) -> Option<(String, &[u8], bool, usize, usize)> {
    let len = le16(d, at)? as usize;
    let vlen = le16(d, at + 2)? as usize;
    let text = le16(d, at + 4)? == 1;
    if len < 6 || at + len > d.len() {
        return None;
    }
    let (key, used) = utf16z(d, at + 6, 128);
    let vstart = (at + 6 + used + 3) & !3;
    let vbytes = if text { vlen * 2 } else { vlen };
    let value = d
        .get(vstart..(vstart + vbytes).min(at + len))
        .unwrap_or(&[]);
    let kids = (vstart + vbytes + 3) & !3;
    Some((key, value, text, kids, at + len))
}

/// VS_VERSIONINFO: the fixed file information and the string tables.
pub fn version(d: &[u8], base: usize) -> Node {
    let Some((key, value, _, kids, end)) = block(d, 0) else {
        return Node::problem("Version information", "not a VS_VERSIONINFO");
    };
    let mut n = Node::field("Version information", "");
    if key != "VS_VERSION_INFO" {
        n.warn("Key", key);
    }
    let mut text = String::new();
    if value.len() >= 52 && le32(value, 0) == Some(0xfeef_04bd) {
        let v = |i: usize| le32(value, 4 * i).unwrap_or(0);
        let four =
            |ms: u32, ls: u32| format!("{}.{}.{}.{}", ms >> 16, ms & 0xffff, ls >> 16, ls & 0xffff);
        let file = four(v(2), v(3));
        let prod = four(v(4), v(5));
        n.value = file.clone();
        let mut f = Node::field("Fixed file information", "").at(base + 40, 52);
        f.add("FileVersion", file.clone());
        f.add("ProductVersion", prod.clone());
        f.add("FileFlagsMask", hex(v(6)));
        f.add(
            "FileFlags",
            super::flags(
                v(7) as u64,
                &[
                    (1, "DEBUG"),
                    (2, "PRERELEASE"),
                    (4, "PATCHED"),
                    (8, "PRIVATEBUILD"),
                    (0x10, "INFOINFERRED"),
                    (0x20, "SPECIALBUILD"),
                ],
            ),
        );
        f.add("FileOS", super::flags(v(8) as u64, FILE_OS));
        f.add("FileType", format!("{} ({})", v(9), file_type(v(9))));
        f.add("FileSubtype", hex(v(10)));
        text.push_str(&format!(
            "FileVersion (fixed)\t{file}\nProductVersion (fixed)\t{prod}\n"
        ));
        n.push(f);
    }
    let mut at = kids;
    let mut guard = 0;
    while at + 6 <= end && guard < 64 {
        guard += 1;
        let Some((k, _, _, kk, kend)) = block(d, at) else {
            n.warn("Block", "cut short");
            break;
        };
        if k == "StringFileInfo" {
            let mut t_at = kk;
            while t_at + 6 <= kend && guard < 256 {
                guard += 1;
                let Some((table, _, _, s_at0, tend)) = block(d, t_at) else {
                    break;
                };
                let lang = u32::from_str_radix(table.get(..4).unwrap_or("0"), 16).unwrap_or(0);
                let mut tn = Node::field(
                    format!("Strings {table}"),
                    format!(
                        "{}, code page {}",
                        lang_name(lang),
                        u32::from_str_radix(table.get(4..).unwrap_or("0"), 16).unwrap_or(0)
                    ),
                )
                .at(base + t_at, tend - t_at);
                let mut s_at = s_at0;
                let mut count = 0;
                while s_at + 6 <= tend && count < 256 {
                    let Some((name, val, _, _, send)) = block(d, s_at) else {
                        break;
                    };
                    let units: Vec<u16> = val
                        .chunks_exact(2)
                        .map(|c| u16::from_le_bytes([c[0], c[1]]))
                        .take_while(|&u| u != 0)
                        .collect();
                    let s = printable(&String::from_utf16_lossy(&units));
                    text.push_str(&format!("{name}\t{s}\n"));
                    tn.push(Node::field(name, s).at(base + s_at, send - s_at));
                    s_at = (send + 3) & !3;
                    count += 1;
                }
                n.push(tn);
                t_at = (tend + 3) & !3;
            }
        } else if k == "VarFileInfo" {
            if let Some((_, val, _, _, _)) = block(d, kk) {
                let t: Vec<String> = val
                    .chunks_exact(4)
                    .map(|c| {
                        let lang = u16::from_le_bytes([c[0], c[1]]);
                        let cp = u16::from_le_bytes([c[2], c[3]]);
                        format!("{}, code page {cp}", lang_name(lang as u32))
                    })
                    .collect();
                n.add("Translation", t.join("; "));
            }
        }
        at = (kend + 3) & !3;
    }
    n.text(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn menu_template_with_a_popup_and_a_separator() {
        let mut d = vec![0u8, 0, 0, 0];
        let item = |d: &mut Vec<u8>, opt: u16, id: Option<u16>, s: &str| {
            d.extend(opt.to_le_bytes());
            if let Some(i) = id {
                d.extend(i.to_le_bytes());
            }
            for u in s.encode_utf16().chain([0]) {
                d.extend(u.to_le_bytes());
            }
        };
        item(&mut d, 0x10 | 0x80, None, "&File");
        item(&mut d, 0, Some(1), "&Open");
        item(&mut d, 0, Some(0), "");
        item(&mut d, 0x80, Some(2), "E&xit");
        let m = menu(&d);
        assert_eq!(m.value, "4 items");
        assert_eq!(m.value_of("&File/&Open"), "id 1");
        assert!(m.get("&File/----").is_some());
        assert!(m.text.unwrap().contains("  E&xit\t(2)"));
    }
}
