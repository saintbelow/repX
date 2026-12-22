//! An instruction's constant shown another way, as IDA's operand types and
//! Ghidra's Convert do: hexadecimal, decimal, signed, octal, binary,
//! characters, a member of an enum, or a field of a structure.
//!
//! The constant is the first number outside brackets (`mov eax, 0x41`), or
//! else the last inside them, the displacement (`[rdi + 0x8]`). A sign written
//! before it stays where it is, so `[rbp - 0x10]` becomes `[rbp - 16]`.

use repx_core::types::{Step, Type, Types};

/// What a project keeps for each format, besides `enum:T` and `offset:T`.
pub const PLAIN: [&str; 6] = ["hex", "dec", "signed", "oct", "bin", "char"];

/// Where the constant is in `ops`: its bytes, and its value.
pub fn constant(ops: &str) -> Option<(std::ops::Range<usize>, u64)> {
    let b = ops.as_bytes();
    let (mut outside, mut inside) = (None, None);
    let (mut depth, mut i) = (0i32, 0);
    while i < b.len() {
        let c = b[i];
        match c {
            b'[' | b'(' => depth += 1,
            b']' | b')' => depth -= 1,
            _ => {}
        }
        let starts = c.is_ascii_digit()
            && (i == 0
                || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_' || b[i - 1] == b'.'));
        if !starts {
            i += 1;
            continue;
        }
        let hex = b.get(i + 1).is_some_and(|x| *x == b'x' || *x == b'X') && c == b'0';
        let digits = if hex { i + 2 } else { i };
        let mut end = digits;
        while end < b.len()
            && (if hex {
                b[end].is_ascii_hexdigit()
            } else {
                b[end].is_ascii_digit()
            })
        {
            end += 1;
        }
        // Part of a name or a decimal fraction: not a constant.
        let whole = end > digits
            && !(end < b.len()
                && (b[end].is_ascii_alphanumeric() || b[end] == b'_' || b[end] == b'.'));
        if whole {
            let text = &ops[digits..end];
            let v = if hex {
                u64::from_str_radix(text, 16).ok()
            } else {
                text.parse().ok()
            };
            if let Some(v) = v {
                if depth > 0 {
                    inside = Some((i..end, v));
                } else if outside.is_none() {
                    outside = Some((i..end, v));
                }
            }
        }
        i = end.max(i + 1);
    }
    outside.or(inside)
}

/// `ops` with its constant shown as `how`.
pub fn show(ops: &str, how: &str, lib: &Types) -> Result<String, String> {
    let (at, v) = constant(ops).ok_or("this instruction has no constant to show another way")?;
    let text = number(v, how, lib)?;
    Ok(format!("{}{text}{}", &ops[..at.start], &ops[at.end..]))
}

/// Whether `how` names a format, without a type to check it against.
pub fn known(how: &str) -> bool {
    PLAIN.contains(&how) || how.starts_with("enum:") || how.starts_with("offset:")
}

fn number(v: u64, how: &str, lib: &Types) -> Result<String, String> {
    Ok(match how {
        "hex" => format!("0x{v:x}"),
        "dec" => v.to_string(),
        "signed" => {
            // At the narrowest width that holds it, as written.
            let bits = [8u32, 16, 32, 64]
                .into_iter()
                .find(|b| *b == 64 || v >> b == 0)
                .unwrap_or(64);
            if bits < 64 && v >> (bits - 1) & 1 == 1 {
                format!("-{}", (1u128 << bits) - u128::from(v))
            } else if bits == 64 && (v as i64) < 0 {
                (v as i64).to_string()
            } else {
                v.to_string()
            }
        }
        "oct" if v == 0 => "0".into(),
        "oct" => format!("0{v:o}"),
        "bin" => format!("0b{v:b}"),
        "char" => chars(v),
        _ => {
            if let Some(t) = how.strip_prefix("enum:") {
                member(v, t, lib)?
            } else if let Some(t) = how.strip_prefix("offset:") {
                field(v, t, lib)?
            } else {
                return Err(format!("{how:?} isn't a way to show a number"));
            }
        }
    })
}

/// `'A'`, or `'GIF8'` for several bytes, the most significant first.
fn chars(v: u64) -> String {
    let bytes = v.to_be_bytes();
    let first = bytes.iter().position(|b| *b != 0).unwrap_or(7);
    let mut out = String::from("'");
    for &b in &bytes[first..] {
        match b {
            b'\'' => out.push_str("\\'"),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\t' => out.push_str("\\t"),
            b'\r' => out.push_str("\\r"),
            0 => out.push_str("\\0"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\x{b:02x}")),
        }
    }
    out.push('\'');
    out
}

/// The enum's member with this value; for flags, the members that make it
/// up, as `READ|WRITE`.
fn member(v: u64, ty: &str, lib: &Types) -> Result<String, String> {
    let t = lib.parse_type(ty)?;
    let Type::Enum(i) = lib.resolve(&t) else {
        return Err(format!("{ty} isn't an enum"));
    };
    let values = &lib.enums[*i].values;
    let signed = v as i64;
    let narrow = v as u32 as i32 as i64;
    if let Some((n, _)) = values.iter().find(|(_, x)| *x == signed || *x == narrow) {
        return Ok(n.clone());
    }
    // Flags: members that are single bits or masks, covering it exactly.
    let mut left = v;
    let mut parts = Vec::new();
    let mut flags: Vec<&(String, i64)> = values.iter().filter(|(_, x)| *x > 0).collect();
    flags.sort_by_key(|(_, x)| std::cmp::Reverse(x.count_ones()));
    for (n, x) in flags {
        let x = *x as u64;
        if x & left == x && x != 0 {
            parts.push(n.clone());
            left &= !x;
        }
    }
    if left == 0 && !parts.is_empty() {
        return Ok(parts.join("|"));
    }
    Err(format!("{ty} has no member for {v} (0x{v:x})"))
}

/// The field of the structure at this offset: `conn.port`, or `conn.name+2`
/// inside one.
fn field(v: u64, ty: &str, lib: &Types) -> Result<String, String> {
    let t = lib.parse_type(ty)?;
    let size = lib.size_of(&t).unwrap_or(0);
    if !matches!(lib.resolve(&t), Type::Record(_)) {
        return Err(format!("{ty} isn't a structure or union"));
    }
    if v >= size {
        return Err(format!("{ty} is {size} bytes, so has nothing at {v}"));
    }
    let base = ty
        .trim()
        .trim_start_matches("struct ")
        .trim_start_matches("union ")
        .trim();
    let ms = lib.members_at(&t, v, 1);
    // The innermost member that starts here, or else the one it falls in.
    let exact = ms.iter().rev().find(|m| m.offset == v);
    let m = exact.or_else(|| ms.last());
    let Some(m) = m else {
        return Ok(format!("{base}+{v}"));
    };
    let mut path = String::from(base);
    for s in &m.path {
        match s {
            Step::Field(n) => {
                path.push('.');
                path.push_str(n);
            }
            Step::Index(k) => path.push_str(&format!("[{k}]")),
        }
    }
    if m.offset < v {
        path.push_str(&format!("+{}", v - m.offset));
    }
    Ok(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use repx_core::types::Target;

    fn lib() -> Types {
        let mut l = Types::new(Target::named("x86_64-linux").unwrap());
        let d = l.declare(
            "enum color { RED = 1, GREEN = 2, BLUE = 3 };\n\
             enum perm { READ = 4, WRITE = 2, EXEC = 1 };\n\
             struct point { int x; int y; };\n\
             struct conn { int fd; char name[8]; struct point at; };",
        );
        assert!(d.problems.is_empty(), "{:?}", d.problems);
        l
    }

    #[test]
    fn a_constant_is_shown_each_way() {
        let l = lib();
        let s = |ops: &str, how: &str| show(ops, how, &l).unwrap();
        assert_eq!(s("eax, 0x41", "dec"), "eax, 65");
        assert_eq!(s("eax, 0x41", "char"), "eax, 'A'");
        assert_eq!(s("eax, 0x47494638", "char"), "eax, 'GIF8'");
        assert_eq!(s("eax, 0x10", "oct"), "eax, 020");
        assert_eq!(s("eax, 0x5", "bin"), "eax, 0b101");
        assert_eq!(s("eax, 0xffffffff", "signed"), "eax, -1");
        assert_eq!(s("rax, 0xfffffffffffffff0", "signed"), "rax, -16");
        assert_eq!(s("eax, 0x7f", "signed"), "eax, 127");
        assert_eq!(s("eax, 65", "hex"), "eax, 0x41");
        // The number outside brackets, not the displacement.
        assert_eq!(
            s("dword ptr [rbp - 0x4], 0x2", "enum:enum color"),
            "dword ptr [rbp - 0x4], GREEN"
        );
        // Only a displacement: it's the one, and its sign stays.
        assert_eq!(
            s("eax, dword ptr [rbp - 0x10]", "dec"),
            "eax, dword ptr [rbp - 16]"
        );
        assert_eq!(
            s("eax, dword ptr [rdi + 0x4]", "offset:struct point"),
            "eax, dword ptr [rdi + point.y]"
        );
        // fd at 0, name at 4, at at 12: 0xc is at.x, 0x10 at.y.
        assert_eq!(
            s("w0, [x1, #0xc]", "offset:struct conn"),
            "w0, [x1, #conn.at.x]"
        );
        assert_eq!(
            s("w0, [x1, #0x10]", "offset:struct conn"),
            "w0, [x1, #conn.at.y]"
        );
        assert_eq!(
            s("eax, byte ptr [rdi + 0x6]", "offset:struct conn"),
            "eax, byte ptr [rdi + conn.name[2]]"
        );
        assert_eq!(s("edi, 0x6", "enum:enum perm"), "edi, READ|WRITE");
        // Registers and names are never constants.
        assert_eq!(constant("x10, x11"), None);
        assert_eq!(
            constant("xmm0, qword ptr [rip + 0x2f]").map(|c| c.1),
            Some(0x2f)
        );
        assert!(show("rax, rbx", "dec", &l).is_err());
        assert!(show("eax, 0x9", "enum:enum color", &l).is_err());
        assert!(show("eax, dword ptr [rdi + 0x40]", "offset:struct point", &l).is_err());
        assert!(show("eax, 0x1", "enum:struct point", &l).is_err());
        assert!(known("enum:enum color") && known("bin") && !known("roman"));
    }
}
