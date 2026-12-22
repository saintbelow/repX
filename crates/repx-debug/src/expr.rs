//! Debugger expressions, as in x64dbg's conditions and log text.
//!
//! `rax == 5 && byte [rsp+8] != 0`, `[rbp-0x14] + 1`, `main + 0x10`,
//! `$hits > 3`. Numbers are decimal unless written `0x…` or `0b…`.
//! Comparisons are unsigned and give 1 or 0; arithmetic wraps at 64 bits.
//! `[…]` reads a pointer-sized value, and `byte`, `word`, `dword` or `qword`
//! before it (optionally with `ptr`, or as `byte:[…]`) choose the size.
//!
//! Names are looked up as registers, then `$` variables, then symbols:
//! whatever the [`Env`] knows. Text comes from the analyst, so every error is
//! a message, never a panic, and nesting is limited.

/// What an expression can see.
pub trait Env {
    /// A register's value, by any of its names.
    fn register(&mut self, name: &str) -> Option<u64>;
    /// `size` bytes at a runtime address, little-endian.
    fn read(&mut self, at: u64, size: u8) -> Option<u64>;
    /// A symbol's runtime address, or a `$` variable's value.
    fn symbol(&mut self, name: &str) -> Option<u64>;
    /// A value described for people: a name and offset, or text.
    fn describe(&mut self, _v: u64) -> String {
        String::new()
    }
    /// Bytes in a pointer.
    fn word(&self) -> u8 {
        8
    }
}

/// Evaluate `text`.
pub fn eval(text: &str, env: &mut dyn Env) -> Result<u64, String> {
    let tokens = lex(text)?;
    if tokens.is_empty() {
        return Err("the expression is empty".into());
    }
    let mut p = Parser {
        t: &tokens,
        at: 0,
        env,
        depth: 0,
    };
    let v = p.or()?;
    match p.t.get(p.at) {
        None => Ok(v),
        Some(t) => Err(format!("unexpected {} in {text:?}", t.show())),
    }
}

/// Whether a condition holds: empty is always true.
pub fn holds(text: &str, env: &mut dyn Env) -> Result<bool, String> {
    if text.trim().is_empty() {
        return Ok(true);
    }
    eval(text, env).map(|v| v != 0)
}

/// Log text with `{expr}` replaced by its value: `{rax}` in hex, `{d:rax}`
/// in decimal, `{x:rax}` in hex, `{s:rsi}` the text there, `{a:rip}` the
/// value and what it is. `{{` and `}}` are braces. An expression that fails
/// shows its error in place, so a log line is never lost.
pub fn interpolate(text: &str, env: &mut dyn Env) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(i) = rest.find(['{', '}']) {
        out.push_str(&rest[..i]);
        let tail = &rest[i..];
        if tail.starts_with("{{") || tail.starts_with("}}") {
            out.push(tail.as_bytes()[0] as char);
            rest = &tail[2..];
            continue;
        }
        if let Some(t) = tail.strip_prefix('}') {
            out.push('}');
            rest = t;
            continue;
        }
        let Some(end) = tail.find('}') else {
            out.push_str(tail);
            return out;
        };
        let inner = &tail[1..end];
        let (how, e) = match inner.split_once(':') {
            Some((h, e)) if matches!(h, "d" | "x" | "s" | "a" | "u") => (h, e),
            _ => ("x", inner),
        };
        out.push_str(&match eval(e, env) {
            Err(e) => format!("<{e}>"),
            Ok(v) => match how {
                "d" => (v as i64).to_string(),
                "u" => v.to_string(),
                "s" => format!("{:?}", text_at(env, v, 256)),
                "a" => {
                    let what = env.describe(v);
                    if what.is_empty() {
                        format!("0x{v:x}")
                    } else {
                        format!("0x{v:x} {what}")
                    }
                }
                _ => format!("0x{v:x}"),
            },
        });
        rest = &tail[end + 1..];
    }
    out.push_str(rest);
    out
}

/// Text at an address, up to a NUL or `max` bytes.
pub fn text_at(env: &mut dyn Env, at: u64, max: usize) -> String {
    let mut b = Vec::new();
    while b.len() < max {
        match env.read(at.wrapping_add(b.len() as u64), 1) {
            Some(0) | None => break,
            Some(c) => b.push(c as u8),
        }
    }
    String::from_utf8_lossy(&b).into_owned()
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Num(u64),
    Name(String),
    Op(&'static str),
}

impl Tok {
    fn show(&self) -> String {
        match self {
            Tok::Num(n) => n.to_string(),
            Tok::Name(n) => format!("{n:?}"),
            Tok::Op(o) => format!("{o:?}"),
        }
    }
}

const OPS: [&str; 24] = [
    "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "+", "-", "*", "/", "%", "&", "|", "^", "~",
    "!", "<", ">", "(", ")", "[", "]",
];

fn lex(s: &str) -> Result<Vec<Tok>, String> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let name_start = |c: u8| c.is_ascii_alphabetic() || matches!(c, b'_' | b'$' | b'@' | b'?');
    let name_char =
        |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'$' | b'@' | b'?' | b'.');
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c.is_ascii_digit() {
            let start = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let w = s[start..i].replace('_', "");
            let n = if let Some(h) = w.strip_prefix("0x").or(w.strip_prefix("0X")) {
                u64::from_str_radix(h, 16)
            } else if let Some(h) = w.strip_prefix("0b").or(w.strip_prefix("0B")) {
                u64::from_str_radix(h, 2)
            } else {
                w.parse()
            };
            out.push(Tok::Num(n.map_err(|_| format!("{w:?} is not a number"))?));
        } else if name_start(c) {
            let start = i;
            while i < b.len() {
                if name_char(b[i]) || b[i] == b':' && b.get(i + 1).is_some_and(|&n| name_start(n)) {
                    i += 1;
                } else if b[i] == b'!' && b.get(i + 1).is_some_and(|&n| name_start(n)) {
                    // A module and a name in it: libc!malloc.
                    i += 1;
                } else {
                    break;
                }
            }
            let mut w = &s[start..i];
            // `byte:[…]`
            if let Some(x) = w.strip_suffix(':') {
                w = x;
            }
            out.push(Tok::Name(w.to_string()));
            if b.get(i) == Some(&b':') && b.get(i + 1) == Some(&b'[') {
                i += 1;
            }
        } else if let Some(op) = OPS.iter().find(|o| s[i..].starts_with(**o)) {
            out.push(Tok::Op(op));
            i += op.len();
        } else {
            return Err(format!(
                "{:?} can't be in an expression",
                s[i..].chars().next().unwrap_or(' ')
            ));
        }
        if out.len() > 4096 {
            return Err("the expression is too long".into());
        }
    }
    Ok(out)
}

struct Parser<'a, 'e> {
    t: &'a [Tok],
    at: usize,
    env: &'e mut dyn Env,
    depth: u32,
}

/// Each level, loosest first, with its operators.
const LEVELS: [&[&str]; 9] = [
    &["||"],
    &["&&"],
    &["|"],
    &["^"],
    &["&"],
    &["==", "!="],
    &["<", "<=", ">", ">="],
    &["<<", ">>"],
    &["+", "-"],
];

impl Parser<'_, '_> {
    fn peek_op(&self) -> Option<&'static str> {
        match self.t.get(self.at) {
            Some(Tok::Op(o)) => Some(o),
            _ => None,
        }
    }

    fn or(&mut self) -> Result<u64, String> {
        self.level(0)
    }

    fn level(&mut self, n: usize) -> Result<u64, String> {
        if n == LEVELS.len() {
            return self.product();
        }
        let mut v = self.level(n + 1)?;
        while let Some(op) = self.peek_op().filter(|o| LEVELS[n].contains(o)) {
            self.at += 1;
            let w = self.level(n + 1)?;
            v = match op {
                "||" => (v != 0 || w != 0) as u64,
                "&&" => (v != 0 && w != 0) as u64,
                "|" => v | w,
                "^" => v ^ w,
                "&" => v & w,
                "==" => (v == w) as u64,
                "!=" => (v != w) as u64,
                "<" => (v < w) as u64,
                "<=" => (v <= w) as u64,
                ">" => (v > w) as u64,
                ">=" => (v >= w) as u64,
                "<<" => v.checked_shl(w as u32).filter(|_| w < 64).unwrap_or(0),
                ">>" => v.checked_shr(w as u32).filter(|_| w < 64).unwrap_or(0),
                "+" => v.wrapping_add(w),
                _ => v.wrapping_sub(w),
            };
        }
        Ok(v)
    }

    fn product(&mut self) -> Result<u64, String> {
        let mut v = self.unary()?;
        while let Some(op) = self.peek_op().filter(|o| matches!(*o, "*" | "/" | "%")) {
            self.at += 1;
            let w = self.unary()?;
            v = match op {
                "*" => v.wrapping_mul(w),
                _ if w == 0 => return Err("division by zero".into()),
                "/" => v / w,
                _ => v % w,
            };
        }
        Ok(v)
    }

    fn unary(&mut self) -> Result<u64, String> {
        self.depth += 1;
        if self.depth > 200 {
            return Err("the expression is nested too deeply".into());
        }
        let v = match self.peek_op() {
            Some("-") => {
                self.at += 1;
                self.unary()?.wrapping_neg()
            }
            Some("~") => {
                self.at += 1;
                !self.unary()?
            }
            Some("!") => {
                self.at += 1;
                (self.unary()? == 0) as u64
            }
            Some("+") => {
                self.at += 1;
                self.unary()?
            }
            _ => self.primary()?,
        };
        self.depth -= 1;
        Ok(v)
    }

    fn expect(&mut self, op: &str) -> Result<(), String> {
        if self.peek_op() == Some(op) {
            self.at += 1;
            Ok(())
        } else {
            Err(format!("expected {op:?}"))
        }
    }

    fn memory(&mut self, size: u8) -> Result<u64, String> {
        self.expect("[")?;
        let at = self.or()?;
        self.expect("]")?;
        self.env
            .read(at, size)
            .ok_or_else(|| format!("nothing can be read at 0x{at:x}"))
    }

    fn primary(&mut self) -> Result<u64, String> {
        let Some(t) = self.t.get(self.at).cloned() else {
            return Err("the expression ends too soon".into());
        };
        self.at += 1;
        match t {
            Tok::Num(n) => Ok(n),
            Tok::Op("(") => {
                let v = self.or()?;
                self.expect(")")?;
                Ok(v)
            }
            Tok::Op("[") => {
                self.at -= 1;
                let w = self.env.word();
                self.memory(w)
            }
            Tok::Op(o) => Err(format!("unexpected {o:?}")),
            Tok::Name(n) => {
                let size = match n.to_ascii_lowercase().as_str() {
                    "byte" => Some(1),
                    "word" => Some(2),
                    "dword" => Some(4),
                    "qword" => Some(8),
                    "ptr" => Some(self.env.word()),
                    _ => None,
                };
                if let Some(size) = size {
                    if matches!(self.t.get(self.at), Some(Tok::Name(p)) if p.eq_ignore_ascii_case("ptr"))
                    {
                        self.at += 1;
                    }
                    if self.peek_op() == Some("[") {
                        return self.memory(size);
                    }
                }
                if let Some(v) = self.env.register(&n.to_ascii_lowercase()) {
                    return Ok(v);
                }
                self.env
                    .symbol(&n)
                    .ok_or_else(|| format!("nothing is called {n:?}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    struct Fake {
        regs: HashMap<&'static str, u64>,
        mem: HashMap<u64, u8>,
        syms: HashMap<&'static str, u64>,
    }

    impl Env for Fake {
        fn register(&mut self, n: &str) -> Option<u64> {
            self.regs.get(n).copied()
        }
        fn read(&mut self, at: u64, size: u8) -> Option<u64> {
            (0..size as u64).rev().try_fold(0u64, |v, k| {
                Some(v << 8 | *self.mem.get(&at.wrapping_add(k))? as u64)
            })
        }
        fn symbol(&mut self, n: &str) -> Option<u64> {
            self.syms.get(n).copied()
        }
        fn describe(&mut self, v: u64) -> String {
            if v == 0x1000 {
                "main".into()
            } else {
                String::new()
            }
        }
    }

    fn fake() -> Fake {
        let mut mem = HashMap::new();
        for (k, b) in 0x1122_3344_5566_7788u64.to_le_bytes().iter().enumerate() {
            mem.insert(0x2000 + k as u64, *b);
        }
        for (k, b) in b"hi there\0".iter().enumerate() {
            mem.insert(0x3000 + k as u64, *b);
        }
        Fake {
            regs: [("rax", 5), ("rsp", 0x2000), ("rip", 0x1000)].into(),
            mem,
            syms: [("main", 0x1000), ("libc!malloc", 0x9000), ("$hits", 3)].into(),
        }
    }

    #[test]
    fn expressions_read_registers_memory_and_symbols() {
        let mut f = fake();
        let mut e = |s: &str| eval(s, &mut f);
        assert_eq!(e("rax"), Ok(5));
        assert_eq!(e("RAX * 2 + 1"), Ok(11));
        assert_eq!(e("1 + 2 * 3"), Ok(7));
        assert_eq!(e("(1 + 2) * 3"), Ok(9));
        assert_eq!(e("0x10 | 0b11"), Ok(0x13));
        assert_eq!(e("0xff & ~0xf ^ 1"), Ok(0xf1));
        assert_eq!(e("1 << 4 >> 2"), Ok(4));
        assert_eq!(e("1 << 64"), Ok(0), "shifts out, not a panic");
        assert_eq!(e("-1"), Ok(u64::MAX));
        assert_eq!(e("17 % 5 + 17 / 5"), Ok(5));
        assert_eq!(e("[rsp]"), Ok(0x1122_3344_5566_7788));
        assert_eq!(e("byte [rsp]"), Ok(0x88));
        assert_eq!(e("word ptr [rsp]"), Ok(0x7788));
        assert_eq!(e("dword:[rsp+4]"), Ok(0x1122_3344));
        assert_eq!(e("qword [0x2000]"), Ok(0x1122_3344_5566_7788));
        assert_eq!(e("main + 0x10"), Ok(0x1010));
        assert_eq!(e("libc!malloc"), Ok(0x9000));
        assert_eq!(e("$hits > 2"), Ok(1));
    }

    #[test]
    fn conditions_compare_and_combine() {
        let mut f = fake();
        let mut e = |s: &str| eval(s, &mut f);
        assert_eq!(e("rax == 5 && byte [rsp] != 0"), Ok(1));
        assert_eq!(e("rax == 4 || rax >= 6"), Ok(0));
        assert_eq!(e("!rax"), Ok(0));
        assert_eq!(e("!0"), Ok(1));
        assert_eq!(e("rax!=5"), Ok(0), "!= after a name is an operator");
        assert_eq!(e("rax<=5 && rax<6 && rax>4"), Ok(1));
        assert_eq!(holds("", &mut f), Ok(true));
        assert_eq!(holds("rax == 5", &mut f), Ok(true));
        assert_eq!(holds("0", &mut f), Ok(false));
    }

    #[test]
    fn bad_expressions_are_errors() {
        let mut f = fake();
        for bad in [
            "", "1 +", "(1", "[rsp", "nobody", "1 / 0", "5 % 0", "0xzz", "rax #", "[0x99]", ")",
            "1 2",
        ] {
            assert!(eval(bad, &mut f).is_err(), "{bad:?}");
        }
        let deep = "(".repeat(5000) + "1" + &")".repeat(5000);
        assert!(eval(&deep, &mut f).is_err(), "too deep");
        let long = "1+".repeat(3000) + "1";
        assert!(eval(&long, &mut f).is_err(), "too long");
    }

    #[test]
    fn log_text_shows_values() {
        let mut f = fake();
        assert_eq!(
            interpolate("rax={rax} dec={d:rax-6} s={s:0x3000} at {a:rip}", &mut f),
            "rax=0x5 dec=-1 s=\"hi there\" at 0x1000 main"
        );
        assert_eq!(interpolate("{{literal}} {u:rax}", &mut f), "{literal} 5");
        assert_eq!(
            interpolate("bad {nobody} open {rax", &mut f),
            "bad <nothing is called \"nobody\"> open {rax"
        );
    }
}
