//! Android binary XML (AndroidManifest.xml in an APK): the string pool,
//! the resource map, and the element tree turned back into XML text.

use super::{le16, le32, printable, Node, MAX_ITEMS};

pub fn is_axml(b: &[u8]) -> bool {
    le16(b, 0) == Some(0x0003)
        && le16(b, 2) == Some(8)
        && le32(b, 4).is_some_and(|n| n as usize <= b.len() && n >= 8)
}

/// Framework attribute names by resource id, for files whose string pool
/// leaves them out.
fn android_attr(id: u32) -> Option<&'static str> {
    Some(match id {
        0x0101_0000 => "theme",
        0x0101_0001 => "label",
        0x0101_0002 => "icon",
        0x0101_0003 => "name",
        0x0101_0006 => "permission",
        0x0101_000c => "process",
        0x0101_000f => "debuggable",
        0x0101_0010 => "exported",
        0x0101_0011 => "host",
        0x0101_0020 => "allowBackup",
        0x0101_020c => "minSdkVersion",
        0x0101_021b => "versionCode",
        0x0101_021c => "versionName",
        0x0101_0270 => "targetSdkVersion",
        0x0101_0271 => "maxSdkVersion",
        0x0101_0280 => "installLocation",
        0x0101_028e => "scheme",
        0x0101_03af => "hardwareAccelerated",
        0x0101_04ec => "usesCleartextTraffic",
        _ => return None,
    })
}

struct Pool {
    strings: Vec<String>,
}

impl Pool {
    fn get(&self, i: u32) -> Option<&str> {
        self.strings.get(i as usize).map(String::as_str)
    }
}

fn string_pool(b: &[u8], at: usize, size: usize) -> Pool {
    let count = le32(b, at + 8).unwrap_or(0) as usize;
    let flags = le32(b, at + 16).unwrap_or(0);
    let start = at + le32(b, at + 20).unwrap_or(0) as usize;
    let utf8 = flags & 0x100 != 0;
    let end = at.saturating_add(size).min(b.len());
    let mut strings = Vec::new();
    for i in 0..count.min(100_000) {
        let Some(o) = le32(b, at + 28 + 4 * i) else {
            break;
        };
        let p = start.saturating_add(o as usize);
        if p >= end {
            strings.push(String::new());
            continue;
        }
        let s = if utf8 {
            // Two lengths, UTF-16 then bytes, each one or two bytes long.
            let mut q = p;
            let skip = |q: &mut usize| {
                let c = b.get(*q).copied().unwrap_or(0);
                *q += if c & 0x80 != 0 { 2 } else { 1 };
            };
            skip(&mut q);
            let c = b.get(q).copied().unwrap_or(0) as usize;
            let n = if c & 0x80 != 0 {
                ((c & 0x7f) << 8) | b.get(q + 1).copied().unwrap_or(0) as usize
            } else {
                c
            };
            q += if c & 0x80 != 0 { 2 } else { 1 };
            String::from_utf8_lossy(b.get(q..(q + n).min(end)).unwrap_or(&[])).into_owned()
        } else {
            let mut n = le16(b, p).unwrap_or(0) as usize;
            let mut q = p + 2;
            if n & 0x8000 != 0 {
                n = ((n & 0x7fff) << 16) | le16(b, p + 2).unwrap_or(0) as usize;
                q += 2;
            }
            super::utf16n(b, q, n.min((end.saturating_sub(q)) / 2)).unwrap_or_default()
        };
        strings.push(s);
    }
    Pool { strings }
}

fn escape(s: &str) -> String {
    printable(s)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('"', "&quot;")
}

/// A typed attribute value as text.
fn value(pool: &Pool, raw: u32, kind: u8, data: u32) -> String {
    match kind {
        0x03 => pool
            .get(data)
            .or_else(|| pool.get(raw))
            .unwrap_or("")
            .to_string(),
        0x01 => format!("@0x{data:08x}"),
        0x02 => format!("?0x{data:08x}"),
        0x04 => f32::from_bits(data).to_string(),
        0x05 => {
            let units = ["px", "dp", "sp", "pt", "in", "mm"];
            format!(
                "{}{}",
                (data >> 8) as f32
                    * [1.0, 1.0 / 128.0, 1.0 / 32768.0, 1.0 / 8_388_608.0]
                        [(data >> 4 & 3) as usize],
                units.get((data & 15) as usize).unwrap_or(&"")
            )
        }
        0x10 => (data as i32).to_string(),
        0x11 => format!("0x{data:x}"),
        0x12 => (data != 0).to_string(),
        0x1c..=0x1f => format!("#{data:08x}"),
        0x00 => String::new(),
        _ => format!("(type 0x{kind:02x}) 0x{data:x}"),
    }
}

/// The structure of a binary XML file, with the XML it encodes as text.
pub fn structure(b: &[u8]) -> Node {
    let total = le32(b, 4).unwrap_or(0) as usize;
    let mut root = Node::field("Android binary XML", "").at(0, total.min(b.len()));
    let mut pool = Pool {
        strings: Vec::new(),
    };
    let mut resmap: Vec<u32> = Vec::new();
    let mut xml = String::new();
    let mut depth = 0usize;
    let mut prefixes: Vec<(u32, u32)> = Vec::new();
    let mut elements = 0;
    let mut at = 8usize;
    let mut chunks = 0;
    let mut tree: Vec<Node> = vec![Node::new("Elements")];
    while at + 8 <= total.min(b.len()) && chunks < 100_000 {
        chunks += 1;
        let (Some(ty), Some(hs), Some(size)) = (le16(b, at), le16(b, at + 2), le32(b, at + 4))
        else {
            break;
        };
        let size = size as usize;
        if size < 8 || at + size > b.len() {
            root.warn("Chunk", format!("at 0x{at:x} has a bad size"));
            break;
        }
        let hs = hs as usize;
        match ty {
            0x0001 => {
                pool = string_pool(b, at, size);
                root.push(
                    Node::field("String pool", format!("{} strings", pool.strings.len()))
                        .at(at, size),
                );
            }
            0x0180 => {
                resmap = (0..((size - 8) / 4).min(100_000))
                    .map(|k| le32(b, at + 8 + 4 * k).unwrap_or(0))
                    .collect();
                root.push(
                    Node::field("Resource map", format!("{} ids", resmap.len())).at(at, size),
                );
            }
            0x0100 => {
                let (pre, uri) = (
                    le32(b, at + hs).unwrap_or(0),
                    le32(b, at + hs + 4).unwrap_or(0),
                );
                prefixes.push((pre, uri));
            }
            0x0101 => {
                prefixes.pop();
            }
            0x0102 => {
                let e = at + hs;
                let name = pool
                    .get(le32(b, e + 4).unwrap_or(0))
                    .unwrap_or("?")
                    .to_string();
                let astart = le16(b, e + 8).unwrap_or(20) as usize;
                let asize = le16(b, e + 10).unwrap_or(20).max(20) as usize;
                let count = le16(b, e + 12).unwrap_or(0) as usize;
                let mut line = format!("{}<{}", "  ".repeat(depth), escape(&name));
                if depth == 0 {
                    for (p, u) in &prefixes {
                        line.push_str(&format!(
                            " xmlns:{}=\"{}\"",
                            escape(pool.get(*p).unwrap_or("")),
                            escape(pool.get(*u).unwrap_or(""))
                        ));
                    }
                }
                let mut node = Node::new(name.clone()).at(at, size);
                for k in 0..count.min(256) {
                    let a = e + astart + k * asize;
                    let (Some(ns), Some(an), Some(raw), Some(&kind), Some(data)) = (
                        le32(b, a),
                        le32(b, a + 4),
                        le32(b, a + 8),
                        b.get(a + 15),
                        le32(b, a + 16),
                    ) else {
                        break;
                    };
                    let mut aname = pool.get(an).unwrap_or("").to_string();
                    if aname.is_empty() {
                        aname = resmap
                            .get(an as usize)
                            .and_then(|&id| android_attr(id))
                            .map_or_else(|| format!("attr{an}"), str::to_string);
                    }
                    let prefix = prefixes
                        .iter()
                        .find(|p| p.1 == ns)
                        .and_then(|p| pool.get(p.0))
                        .map(|p| format!("{p}:"))
                        .unwrap_or_default();
                    let v = value(&pool, raw, kind, data);
                    line.push_str(&format!(" {prefix}{}=\"{}\"", escape(&aname), escape(&v)));
                    node.add(format!("{prefix}{aname}"), printable(&v));
                }
                line.push('>');
                xml.push_str(&line);
                xml.push('\n');
                depth += 1;
                elements += 1;
                if tree.len() < 64 {
                    tree.push(node);
                }
            }
            0x0103 => {
                depth = depth.saturating_sub(1);
                let name = pool.get(le32(b, at + hs + 4).unwrap_or(0)).unwrap_or("?");
                xml.push_str(&format!("{}</{}>\n", "  ".repeat(depth), escape(name)));
                if tree.len() > 1 {
                    let done = tree.pop().unwrap_or_default();
                    if let Some(parent) = tree.last_mut() {
                        if parent.children.len() < MAX_ITEMS {
                            parent.push(done);
                        }
                    }
                }
            }
            0x0104 => {
                let t = pool.get(le32(b, at + hs).unwrap_or(0)).unwrap_or("");
                xml.push_str(&format!("{}{}\n", "  ".repeat(depth), escape(t)));
            }
            _ => {}
        }
        at += size;
    }
    while tree.len() > 1 {
        let done = tree.pop().unwrap_or_default();
        if let Some(parent) = tree.last_mut() {
            parent.push(done);
        }
    }
    let mut els = tree.pop().unwrap_or_default();
    els.value = format!("{elements}");
    // The package and version, the facts an analyst wants first.
    if let Some(m) = els.children.first() {
        let pkg = m.value_of("package").to_string();
        let ver = m.value_of("android:versionName").to_string();
        root.value = if ver.is_empty() {
            pkg
        } else {
            format!("{pkg} {ver}")
        };
    }
    root.push(els);
    root.push(Node::field("XML", format!("{} lines", xml.lines().count())).text(xml));
    root
}
