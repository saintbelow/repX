//! Binary property lists (`bplist00`), as macOS and iOS keep preferences,
//! Info.plist files in apps, and much of what malware persists with: every
//! object decoded, shown as a tree and as text.
//!
//! Ported from Ghidra 12.0.3's ghidra.file.formats.bplist
//! (BinaryPropertyListHeader, BinaryPropertyListTrailer, NSObjectParser and
//! the NS* object classes; Apache-2.0, see third_party/ghidra/NOTICE).
//! Ghidra lays the objects out as data in a program; here they become a
//! tree. References are followed with a depth limit and a set of the
//! objects on the way down, so a list that contains itself ends.

use crate::structure::{be64, Node};

pub fn is_bplist(b: &[u8]) -> bool {
    b.starts_with(b"bplist00") && b.len() >= 40
}

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    Int(i128),
    Real(f64),
    /// Seconds since 2001-01-01 00:00:00 UTC.
    Date(f64),
    Data(Vec<u8>),
    Text(String),
    Uid(u64),
    Array(Vec<Value>),
    Set(Vec<Value>),
    Dict(Vec<(Value, Value)>),
    /// A reference that loops back, or goes nowhere.
    Bad(String),
}

struct Plist<'a> {
    b: &'a [u8],
    offsets: Vec<usize>,
    refsize: usize,
}

fn uint(b: &[u8]) -> u64 {
    b.iter().fold(0u64, |a, &c| a << 8 | u64::from(c))
}

impl Plist<'_> {
    fn object(&self, i: usize, path: &mut Vec<usize>, budget: &mut usize) -> Value {
        if *budget == 0 {
            return Value::Bad("too many objects".into());
        }
        *budget -= 1;
        if path.contains(&i) || path.len() > 64 {
            return Value::Bad(format!("object {i} contains itself"));
        }
        let Some(&at) = self.offsets.get(i) else {
            return Value::Bad(format!("no object {i}"));
        };
        let Some(&m) = self.b.get(at) else {
            return Value::Bad(format!("object {i} is past the end"));
        };
        let (kind, info) = (m >> 4, usize::from(m & 15));
        // A count of 15 means the count follows, as an integer object.
        let count = |at: &mut usize| -> Option<usize> {
            if info != 15 {
                return Some(info);
            }
            let m = *self.b.get(*at)?;
            if m >> 4 != 1 {
                return None;
            }
            let n = 1usize << (m & 15).min(3);
            let v = uint(self.b.get(*at + 1..*at + 1 + n)?);
            *at += 1 + n;
            usize::try_from(v).ok()
        };
        let mut p = at + 1;
        let bytes = |p: usize, n: usize| self.b.get(p..p.checked_add(n)?);
        let bad = || Value::Bad(format!("object {i} is cut short"));
        match kind {
            0 => match info {
                0 => Value::Null,
                8 => Value::Bool(false),
                9 => Value::Bool(true),
                _ => Value::Bad(format!("object {i} has marker 0x{m:02x}")),
            },
            1 => {
                let n = 1usize << info.min(4);
                match bytes(p, n) {
                    // Eight-byte integers are signed; 16-byte ones are too.
                    Some(d) if n == 8 => Value::Int(i128::from(uint(d) as i64)),
                    Some(d) if n == 16 => {
                        Value::Int(d.iter().fold(0i128, |a, &c| a << 8 | i128::from(c)))
                    }
                    Some(d) => Value::Int(i128::from(uint(d))),
                    None => bad(),
                }
            }
            2 | 3 => {
                let v = match (info, bytes(p, 1 << info.min(3))) {
                    (2, Some(d)) => f64::from(f32::from_bits(uint(d) as u32)),
                    (3, Some(d)) => f64::from_bits(uint(d)),
                    _ => return bad(),
                };
                if kind == 2 {
                    Value::Real(v)
                } else {
                    Value::Date(v)
                }
            }
            4..=6 => {
                let Some(n) = count(&mut p) else { return bad() };
                let n = if kind == 6 { n.saturating_mul(2) } else { n };
                let Some(d) = bytes(p, n) else { return bad() };
                match kind {
                    4 => Value::Data(d.to_vec()),
                    5 => Value::Text(String::from_utf8_lossy(d).into_owned()),
                    _ => {
                        let u: Vec<u16> = d
                            .chunks_exact(2)
                            .map(|c| u16::from_be_bytes([c[0], c[1]]))
                            .collect();
                        Value::Text(String::from_utf16_lossy(&u))
                    }
                }
            }
            8 => bytes(p, info + 1).map_or_else(bad, |d| Value::Uid(uint(d))),
            0xa..=0xd => {
                let Some(n) = count(&mut p) else { return bad() };
                let refs = if kind == 0xd { n.saturating_mul(2) } else { n };
                let Some(d) = bytes(p, refs.saturating_mul(self.refsize)) else {
                    return bad();
                };
                let r: Vec<usize> = d
                    .chunks_exact(self.refsize)
                    .map(|c| uint(c) as usize)
                    .collect();
                path.push(i);
                let mut get = |k: usize| self.object(k, path, budget);
                let v = if kind == 0xd {
                    let (keys, vals) = r.split_at(n);
                    Value::Dict(
                        keys.iter()
                            .zip(vals)
                            .map(|(&k, &v)| (get(k), get(v)))
                            .collect(),
                    )
                } else {
                    let items = r.into_iter().map(get).collect();
                    if kind == 0xa {
                        Value::Array(items)
                    } else {
                        Value::Set(items)
                    }
                };
                path.pop();
                v
            }
            _ => Value::Bad(format!("object {i} has marker 0x{m:02x}")),
        }
    }
}

/// The top object.
pub fn parse(b: &[u8]) -> Result<Value, String> {
    if !is_bplist(b) {
        return Err("not a binary property list".into());
    }
    let t = b.len() - 32;
    let (osize, refsize) = (usize::from(b[t + 6]), usize::from(b[t + 7]));
    let n = be64(b, t + 8).unwrap_or(0);
    let top = be64(b, t + 16).unwrap_or(0);
    let table = be64(b, t + 24).unwrap_or(0);
    if !(1..=8).contains(&osize) || !(1..=8).contains(&refsize) {
        return Err("the trailer's integer sizes are invalid".into());
    }
    let n = usize::try_from(n)
        .ok()
        .filter(|&n| n <= b.len())
        .ok_or("too many objects")?;
    let table = usize::try_from(table).map_err(|_| "bad offset table")?;
    let offs = b
        .get(
            table
                ..table
                    .checked_add(n.checked_mul(osize).ok_or("bad table")?)
                    .ok_or("bad table")?,
        )
        .ok_or("the offset table runs past the end")?;
    let p = Plist {
        b,
        offsets: offs.chunks_exact(osize).map(|c| uint(c) as usize).collect(),
        refsize,
    };
    let mut budget = 1 << 20;
    Ok(p.object(top as usize, &mut Vec::new(), &mut budget))
}

/// A date as ISO 8601, from seconds since 2001.
fn date(s: f64) -> String {
    let unix = s + 978_307_200.0;
    if !unix.is_finite() || unix < 0.0 || unix > 1e13 {
        return format!("{s} seconds from 2001");
    }
    let d = crate::structure::date(unix as u64);
    // "YYYY-MM-DD HH:MM:SS UTC (0x…)" becomes "YYYY-MM-DDTHH:MM:SSZ".
    let mut parts = d.split(' ');
    match (parts.next(), parts.next()) {
        (Some(day), Some(time)) => format!("{day}T{time}Z"),
        _ => "1970-01-01T00:00:00Z".into(),
    }
}

fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// One line of text per value, nested by indentation.
pub fn text(v: &Value, depth: usize, out: &mut String) {
    let pad = "  ".repeat(depth);
    match v {
        Value::Array(a) | Value::Set(a) => {
            out.push_str(if matches!(v, Value::Set(_)) {
                "set [\n"
            } else {
                "[\n"
            });
            for x in a {
                out.push_str(&pad);
                out.push_str("  ");
                text(x, depth + 1, out);
            }
            out.push_str(&pad);
            out.push_str("]\n");
        }
        Value::Dict(d) => {
            out.push_str("{\n");
            for (k, x) in d {
                out.push_str(&pad);
                out.push_str("  ");
                out.push_str(&scalar(k));
                out.push_str(" = ");
                text(x, depth + 1, out);
            }
            out.push_str(&pad);
            out.push_str("}\n");
        }
        x => {
            out.push_str(&scalar(x));
            out.push('\n');
        }
    }
}

fn scalar(v: &Value) -> String {
    match v {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Int(i) => i.to_string(),
        Value::Real(r) => format!("{r:?}"),
        Value::Date(d) => date(*d),
        Value::Data(d) => format!(
            "<{}>",
            d.iter().map(|c| format!("{c:02x}")).collect::<String>()
        ),
        Value::Text(s) => quote(s),
        Value::Uid(u) => format!("UID({u})"),
        Value::Bad(e) => format!("(!) {e}"),
        _ => "…".into(),
    }
}

fn node(name: String, v: &Value) -> Node {
    match v {
        Value::Array(a) | Value::Set(a) => {
            let mut n = Node::field(name, format!("{} items", a.len()));
            for (i, x) in a.iter().enumerate().take(crate::structure::MAX_ITEMS) {
                n.push(node(i.to_string(), x));
            }
            n
        }
        Value::Dict(d) => {
            let mut n = Node::field(name, format!("{} keys", d.len()));
            for (k, x) in d.iter().take(crate::structure::MAX_ITEMS) {
                let key = match k {
                    Value::Text(s) => s.clone(),
                    k => scalar(k),
                };
                n.push(node(key, x));
            }
            n
        }
        Value::Bad(e) => Node::problem(name, e.clone()),
        x => Node::field(name, scalar(x)),
    }
}

pub fn structure(b: &[u8]) -> Node {
    match parse(b) {
        Ok(v) => {
            let mut t = String::new();
            text(&v, 0, &mut t);
            node("Property list".into(), &v).text(t)
        }
        Err(e) => Node::problem("Property list", e),
    }
}
