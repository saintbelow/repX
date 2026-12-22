//! The SLEIGH tokenizer. Like Ghidra's flex scanner it changes state on its
//! own (`:` starts a display section, `is` a pattern, `{` semantics, `define`
//! and `attach` a definition), so the whole file can be tokenized up front.

#[derive(Clone, Debug, PartialEq)]
pub enum T {
    /// An identifier or keyword.
    Id(String),
    /// A double-quoted string, quotes removed.
    Str(String),
    Int(u64),
    /// A single punctuation character.
    Ch(char),
    /// A multi-character operator (`<<`, `s>=`, `$and`, `...`, ...). Inside
    /// disassembly actions `&` and `|` come out as `$and` and `$or`.
    Op(&'static str),
    /// Whitespace in a display section.
    Sp,
    /// `^` in a display section.
    Caret,
}

#[derive(Clone, Debug)]
pub struct Tk {
    pub t: T,
    /// Line index into the preprocessed source.
    pub line: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum St {
    Initial,
    Def,
    Macro,
    Print,
    Pattern,
    Sem,
}

const SEM_OPS: &[&str] = &[
    "s>>", "s<=", "s>=", "f==", "f!=", "f<=", "f>=", "||", "&&", "^^", ">>", "<<", "==", "!=",
    "<=", ">=", "s/", "s%", "s<", "s>", "f+", "f-", "f*", "f/", "f<", "f>",
];
const PATTERN_OPS: &[&str] = &[">>", "<<", "!=", "<=", ">=", "$and", "$or", "$xor", "..."];

fn ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c == b'.'
}
fn ident_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'.'
}

pub fn lex(text: &str) -> Result<Vec<Tk>, String> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut line = 0u32;
    let mut st = St::Initial;
    let mut action = false;
    let mut with = false;
    while i < b.len() {
        let c = b[i];
        let push = |out: &mut Vec<Tk>, t: T| out.push(Tk { t, line });
        if c == b'\n' {
            if st == St::Print {
                push(&mut out, T::Sp);
            }
            line += 1;
            i += 1;
            continue;
        }
        if c == 1 {
            // A macro expansion's edge (see `pre::SEP`).
            i += 1;
            continue;
        }
        if c == b' ' || c == b'\t' || c == b'\r' || c == 0x0b {
            let start = i;
            while i < b.len() && matches!(b[i], b' ' | b'\t' | b'\r' | 0x0b) {
                i += 1;
            }
            if st == St::Print && start != i {
                push(&mut out, T::Sp);
            }
            continue;
        }
        if c == b'#' && st != St::Print && st != St::Macro {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'"' && matches!(st, St::Def | St::Print) {
            let mut j = i + 1;
            let mut s = String::new();
            loop {
                match b.get(j) {
                    None | Some(b'\n') => return Err(format!("line {line}: unterminated string")),
                    Some(b'"') if b.get(j + 1) == Some(&b'"') => {
                        s.push_str("\"\"");
                        j += 2;
                    }
                    Some(b'"') => break,
                    Some(_) => {
                        let ch = text[j..].chars().next().unwrap();
                        s.push(ch);
                        j += ch.len_utf8();
                    }
                }
            }
            push(&mut out, T::Str(s));
            i = j + 1;
            continue;
        }
        // Identifiers, unless an operator starting here is longer.
        if ident_start(c) {
            let mut j = i;
            while j < b.len() && ident_char(b[j]) {
                j += 1;
            }
            let id = &text[i..j];
            if st == St::Pattern && id == "..." {
                push(&mut out, T::Op("..."));
                i = j;
                continue;
            }
            if st == St::Sem && (c == b's' || c == b'f') {
                if let Some(op) = SEM_OPS
                    .iter()
                    .find(|op| text[i..].starts_with(**op) && op.len() > id.len())
                {
                    push(&mut out, T::Op(op));
                    i += op.len();
                    continue;
                }
            }
            i = j;
            if st == St::Print && id == "is" {
                st = St::Pattern;
                action = false;
            } else if st == St::Initial {
                match id {
                    "macro" => st = St::Macro,
                    "define" | "attach" => st = St::Def,
                    "with" => {
                        st = St::Pattern;
                        with = true;
                    }
                    _ => {}
                }
            } else if st == St::Pattern && id == "unimpl" {
                st = St::Initial;
            }
            push(&mut out, T::Id(id.to_string()));
            continue;
        }
        if c.is_ascii_digit() && matches!(st, St::Def | St::Pattern | St::Sem) {
            let (v, n) = number(&text[i..]).ok_or_else(|| format!("line {line}: bad number"))?;
            push(&mut out, T::Int(v));
            i += n;
            continue;
        }
        match st {
            St::Print => {
                i += 1;
                if c == b'^' {
                    push(&mut out, T::Caret);
                } else {
                    let ch = text[i - 1..].chars().next().unwrap();
                    i += ch.len_utf8() - 1;
                    push(&mut out, T::Ch(ch));
                }
                continue;
            }
            St::Pattern => {
                if let Some(op) = PATTERN_OPS.iter().find(|op| text[i..].starts_with(**op)) {
                    push(&mut out, T::Op(op));
                    i += op.len();
                    continue;
                }
                i += 1;
                match c {
                    b'{' => {
                        st = if with { St::Initial } else { St::Sem };
                        with = false;
                        push(&mut out, T::Ch('{'));
                    }
                    b'[' => {
                        action = true;
                        push(&mut out, T::Ch('['));
                    }
                    b']' => {
                        action = false;
                        push(&mut out, T::Ch(']'));
                    }
                    b'&' if action => push(&mut out, T::Op("$and")),
                    b'|' if action => push(&mut out, T::Op("$or")),
                    b'^' => push(&mut out, T::Op("$xor")),
                    _ => push(&mut out, T::Ch(c as char)),
                }
                continue;
            }
            St::Sem => {
                if let Some(op) = SEM_OPS.iter().find(|op| text[i..].starts_with(**op)) {
                    push(&mut out, T::Op(op));
                    i += op.len();
                    continue;
                }
                i += 1;
                if c == b'}' {
                    st = St::Initial;
                }
                push(&mut out, T::Ch(c as char));
                continue;
            }
            St::Initial => {
                i += 1;
                match c {
                    b':' => st = St::Print,
                    b'{' => st = St::Sem,
                    _ => {}
                }
                push(&mut out, T::Ch(c as char));
                continue;
            }
            St::Def => {
                i += 1;
                if c == b';' {
                    st = St::Initial;
                }
                push(&mut out, T::Ch(c as char));
                continue;
            }
            St::Macro => {
                i += 1;
                if c == b'{' {
                    st = St::Sem;
                }
                push(&mut out, T::Ch(c as char));
                continue;
            }
        }
    }
    Ok(out)
}

/// `[0-9]+`, `0x[0-9a-f]+` or `0b[01]+`; the value and the bytes used.
fn number(s: &str) -> Option<(u64, usize)> {
    let b = s.as_bytes();
    let (radix, start) = match (b.first(), b.get(1), b.get(2)) {
        (Some(b'0'), Some(b'x' | b'X'), Some(c)) if c.is_ascii_hexdigit() => (16, 2),
        (Some(b'0'), Some(b'b'), Some(b'0' | b'1')) => (2, 2),
        _ => (10, 0),
    };
    let mut j = start;
    while j < b.len() && (b[j] as char).is_digit(radix) {
        j += 1;
    }
    let v = u64::from_str_radix(&s[start..j], radix).ok()?;
    Some((v, j))
}
