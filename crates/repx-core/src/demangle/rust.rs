//! Rust's names: the v0 scheme (`_R…`, RFC 2603) as LLVM's Rust demangler
//! prints it, and the legacy scheme (`_ZN…17h<hash>E`), which is Itanium with
//! `$` escapes and a hash at the end.

/// Read a v0 name. `None` when it isn't one, or uses what isn't read here
/// (Punycode identifiers).
pub fn demangle_v0(name: &str) -> Option<String> {
    let s = name.strip_prefix("_R")?.as_bytes();
    let mut d = V0 {
        s,
        i: 0,
        out: String::new(),
        depth: 0,
        binders: 0,
    };
    // An optional encoding version: a decimal number.
    if d.look().is_ascii_digit() {
        return None;
    }
    d.path(false)?;
    // The instantiating crate, which isn't printed.
    if d.i < d.s.len() && d.look() != b'.' {
        let mut quiet = V0 {
            s: d.s,
            i: d.i,
            out: String::new(),
            depth: 0,
            binders: 0,
        };
        quiet.path(false)?;
        d.i = quiet.i;
    }
    // A vendor suffix, like .llvm.1234 or .0, in parentheses as LLVM does.
    if d.i < d.s.len() {
        if d.look() != b'.' {
            return None;
        }
        let rest = std::str::from_utf8(&d.s[d.i..]).ok()?;
        d.out.push_str(&format!(" ({rest})"));
        d.i = d.s.len();
    }
    Some(d.out)
}

struct V0<'a> {
    s: &'a [u8],
    i: usize,
    out: String,
    depth: u32,
    /// Lifetimes bound so far, for naming them 'a, 'b, …
    binders: u64,
}

impl<'a> V0<'a> {
    fn look(&self) -> u8 {
        self.s.get(self.i).copied().unwrap_or(0)
    }
    fn eat(&mut self, c: u8) -> bool {
        if self.look() == c {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn deeper(&mut self) -> Option<()> {
        self.depth += 1;
        // Back-references can make a short name print very long: stop.
        (self.depth < 300 && self.out.len() < 1 << 16).then_some(())
    }

    /// `<base-62-number>`: "_" is 0, else digits then "_" give the number + 1.
    fn base62(&mut self) -> Option<u64> {
        if self.eat(b'_') {
            return Some(0);
        }
        let mut n: u64 = 0;
        loop {
            let c = self.look();
            self.i += 1;
            let v = match c {
                b'0'..=b'9' => c - b'0',
                b'a'..=b'z' => c - b'a' + 10,
                b'A'..=b'Z' => c - b'A' + 36,
                b'_' => return n.checked_add(1),
                _ => return None,
            };
            n = n.checked_mul(62)?.checked_add(v as u64)?;
        }
    }
    fn opt_base62(&mut self, tag: u8) -> Option<u64> {
        if !self.eat(tag) {
            return Some(0);
        }
        self.base62()?.checked_add(1)
    }
    fn decimal(&mut self) -> Option<usize> {
        let start = self.i;
        if self.look() == b'0' {
            self.i += 1;
            return Some(0);
        }
        while self.look().is_ascii_digit() {
            self.i += 1;
        }
        if self.i == start {
            return None;
        }
        std::str::from_utf8(&self.s[start..self.i])
            .ok()?
            .parse()
            .ok()
    }

    /// `<identifier>`: a disambiguator, then the name; (disambiguator, name).
    fn ident(&mut self) -> Option<(u64, String)> {
        let dis = self.opt_base62(b's')?;
        let name = self.undisambiguated()?;
        Some((dis, name))
    }
    fn undisambiguated(&mut self) -> Option<String> {
        if self.eat(b'u') {
            // Punycode: not read here.
            return None;
        }
        let n = self.decimal()?;
        self.eat(b'_');
        let end = self.i.checked_add(n)?;
        if end > self.s.len() {
            return None;
        }
        let t = std::str::from_utf8(&self.s[self.i..end]).ok()?.to_string();
        self.i = end;
        Some(t)
    }

    /// Follow a back-reference, print what it points at, and come back.
    fn backref(&mut self, f: fn(&mut Self) -> Option<()>) -> Option<()> {
        let at = self.base62()? as usize;
        if at >= self.i.saturating_sub(1) {
            return None;
        }
        let back = self.i;
        self.i = at;
        self.deeper()?;
        let r = f(self);
        self.depth -= 1;
        self.i = back;
        r
    }

    fn path(&mut self, in_type: bool) -> Option<()> {
        self.path_open(in_type, false).map(|_| ())
    }

    /// Print a path; with `open`, a path ending in generic arguments leaves
    /// its `<` unclosed (for a dyn trait's associated types) and says so.
    fn path_open(&mut self, in_type: bool, open: bool) -> Option<bool> {
        self.deeper()?;
        let c = self.look();
        self.i += 1;
        let r = match c {
            b'C' => {
                let (_, name) = self.ident()?;
                self.out.push_str(&name);
                false
            }
            b'M' => {
                self.impl_path()?;
                self.out.push('<');
                self.ty()?;
                self.out.push('>');
                false
            }
            b'X' => {
                self.impl_path()?;
                self.out.push('<');
                self.ty()?;
                self.out.push_str(" as ");
                self.path(true)?;
                self.out.push('>');
                false
            }
            b'Y' => {
                self.out.push('<');
                self.ty()?;
                self.out.push_str(" as ");
                self.path(true)?;
                self.out.push('>');
                false
            }
            b'N' => {
                let ns = self.look();
                self.i += 1;
                if !ns.is_ascii_alphabetic() {
                    return None;
                }
                self.path(in_type)?;
                let (dis, name) = self.ident()?;
                if ns.is_ascii_uppercase() {
                    self.out.push_str("::{");
                    match ns {
                        b'C' => self.out.push_str("closure"),
                        b'S' => self.out.push_str("shim"),
                        _ => self.out.push(ns as char),
                    }
                    if !name.is_empty() {
                        self.out.push(':');
                        self.out.push_str(&name);
                    }
                    self.out.push_str(&format!("#{dis}}}"));
                } else if !name.is_empty() {
                    self.out.push_str("::");
                    self.out.push_str(&name);
                }
                false
            }
            b'I' => {
                self.path(in_type)?;
                if !in_type {
                    self.out.push_str("::");
                }
                self.out.push('<');
                let mut first = true;
                while !self.eat(b'E') {
                    if self.look() == 0 {
                        return None;
                    }
                    if !first {
                        self.out.push_str(", ");
                    }
                    first = false;
                    self.generic_arg()?;
                }
                if !open {
                    self.out.push('>');
                }
                open
            }
            b'B' => {
                let saved = self.out.len();
                let _ = saved;
                let in_t = in_type;
                let at = self.base62()? as usize;
                if at >= self.i.saturating_sub(1) {
                    return None;
                }
                let back = self.i;
                self.i = at;
                let r = self.path_open(in_t, open);
                self.i = back;
                r?
            }
            _ => return None,
        };
        self.depth -= 1;
        Some(r)
    }

    fn impl_path(&mut self) -> Option<()> {
        // A disambiguator and the impl's own path, which aren't printed.
        self.opt_base62(b's')?;
        let mut quiet = V0 {
            s: self.s,
            i: self.i,
            out: String::new(),
            depth: self.depth,
            binders: self.binders,
        };
        quiet.path(false)?;
        self.i = quiet.i;
        Some(())
    }

    fn generic_arg(&mut self) -> Option<()> {
        if self.eat(b'L') {
            let n = self.base62()?;
            return self.lifetime(n);
        }
        if self.eat(b'K') {
            return self.konst();
        }
        self.ty()
    }

    fn lifetime(&mut self, n: u64) -> Option<()> {
        if n == 0 {
            self.out.push_str("'_");
            return Some(());
        }
        let depth = self.binders.checked_sub(n)?;
        if depth < 26 {
            self.out.push('\'');
            self.out.push((b'a' + depth as u8) as char);
        } else {
            self.out.push_str(&format!("'_{depth}"));
        }
        Some(())
    }

    fn binder(&mut self) -> Option<u64> {
        let n = self.opt_base62(b'G')?;
        if n == 0 {
            return Some(0);
        }
        self.out.push_str("for<");
        for k in 0..n {
            if k > 0 {
                self.out.push_str(", ");
            }
            self.binders += 1;
            let b = self.binders;
            self.lifetime(1 + self.binders - b)?;
        }
        self.out.push_str("> ");
        Some(n)
    }

    fn ty(&mut self) -> Option<()> {
        self.deeper()?;
        let c = self.look();
        let basic = match c {
            b'a' => Some("i8"),
            b'b' => Some("bool"),
            b'c' => Some("char"),
            b'd' => Some("f64"),
            b'e' => Some("str"),
            b'f' => Some("f32"),
            b'h' => Some("u8"),
            b'i' => Some("isize"),
            b'j' => Some("usize"),
            b'l' => Some("i32"),
            b'm' => Some("u32"),
            b'n' => Some("i128"),
            b'o' => Some("u128"),
            b's' => Some("i16"),
            b't' => Some("u16"),
            b'u' => Some("()"),
            b'v' => Some("..."),
            b'x' => Some("i64"),
            b'y' => Some("u64"),
            b'z' => Some("!"),
            b'p' => Some("_"),
            _ => None,
        };
        if let Some(b) = basic {
            self.i += 1;
            self.out.push_str(b);
            self.depth -= 1;
            return Some(());
        }
        self.i += 1;
        match c {
            b'R' | b'Q' => {
                self.out.push('&');
                if self.eat(b'L') {
                    let n = self.base62()?;
                    if n != 0 {
                        self.lifetime(n)?;
                        self.out.push(' ');
                    }
                }
                if c == b'Q' {
                    self.out.push_str("mut ");
                }
                self.ty()?;
            }
            b'P' => {
                self.out.push_str("*const ");
                self.ty()?;
            }
            b'O' => {
                self.out.push_str("*mut ");
                self.ty()?;
            }
            b'A' => {
                self.out.push('[');
                self.ty()?;
                self.out.push_str("; ");
                self.konst()?;
                self.out.push(']');
            }
            b'S' => {
                self.out.push('[');
                self.ty()?;
                self.out.push(']');
            }
            b'T' => {
                self.out.push('(');
                let mut n = 0;
                while !self.eat(b'E') {
                    if self.look() == 0 {
                        return None;
                    }
                    if n > 0 {
                        self.out.push_str(", ");
                    }
                    self.ty()?;
                    n += 1;
                }
                if n == 1 {
                    self.out.push(',');
                }
                self.out.push(')');
            }
            b'F' => {
                let saved = self.binders;
                self.binder()?;
                if self.eat(b'U') {
                    self.out.push_str("unsafe ");
                }
                if self.eat(b'K') {
                    self.out.push_str("extern \"");
                    if self.eat(b'C') {
                        self.out.push('C');
                    } else {
                        let abi = self.undisambiguated()?;
                        self.out.push_str(&abi.replace('_', "-"));
                    }
                    self.out.push_str("\" ");
                }
                self.out.push_str("fn(");
                let mut n = 0;
                while !self.eat(b'E') {
                    if self.look() == 0 {
                        return None;
                    }
                    if n > 0 {
                        self.out.push_str(", ");
                    }
                    self.ty()?;
                    n += 1;
                }
                self.out.push(')');
                if self.eat(b'u') {
                    // returns ()
                } else {
                    self.out.push_str(" -> ");
                    self.ty()?;
                }
                self.binders = saved;
            }
            b'D' => {
                self.out.push_str("dyn ");
                let saved = self.binders;
                self.binder()?;
                let mut n = 0;
                while !self.eat(b'E') {
                    if self.look() == 0 {
                        return None;
                    }
                    if n > 0 {
                        self.out.push_str(" + ");
                    }
                    let open = self.path_open(true, true)?;
                    let mut open = open;
                    while self.eat(b'p') {
                        if open {
                            self.out.push_str(", ");
                        } else {
                            self.out.push('<');
                            open = true;
                        }
                        let name = self.undisambiguated()?;
                        self.out.push_str(&name);
                        self.out.push_str(" = ");
                        self.ty()?;
                    }
                    if open {
                        self.out.push('>');
                    }
                    n += 1;
                }
                self.binders = saved;
                if !self.eat(b'L') {
                    return None;
                }
                let l = self.base62()?;
                if l != 0 {
                    self.out.push_str(" + ");
                    self.lifetime(l)?;
                }
            }
            b'B' => {
                self.backref(Self::ty)?;
            }
            _ => {
                self.i -= 1;
                self.path(true)?;
            }
        }
        self.depth -= 1;
        Some(())
    }

    fn konst(&mut self) -> Option<()> {
        self.deeper()?;
        let c = self.look();
        self.i += 1;
        match c {
            b'p' => self.out.push('_'),
            b'B' => {
                self.backref(Self::konst)?;
            }
            b'h' | b't' | b'm' | b'y' | b'o' | b'j' => {
                let v = self.hex()?;
                self.out.push_str(&v.to_string());
            }
            b'a' | b's' | b'l' | b'x' | b'n' | b'i' => {
                let neg = self.eat(b'n');
                let v = self.hex()?;
                if neg {
                    self.out.push('-');
                }
                self.out.push_str(&v.to_string());
            }
            b'b' => {
                let v = self.hex()?;
                self.out.push_str(match v {
                    0 => "false",
                    1 => "true",
                    _ => return None,
                });
            }
            b'c' => {
                let v = self.hex()?;
                let ch = char::from_u32(u32::try_from(v).ok()?)?;
                self.out.push_str(&format!("{ch:?}"));
            }
            _ => return None,
        }
        self.depth -= 1;
        Some(())
    }

    fn hex(&mut self) -> Option<u128> {
        let mut v: u128 = 0;
        let mut any = false;
        while !self.eat(b'_') {
            let c = self.look();
            let d = (c as char).to_digit(16)?;
            if c.is_ascii_uppercase() {
                return None;
            }
            v = v.checked_mul(16)?.checked_add(d as u128)?;
            self.i += 1;
            any = true;
        }
        let _ = any;
        Some(v)
    }
}

/// A legacy Rust name's Itanium reading, made readable as Rust prints it:
/// `$LT$` is `<`, `..` is `::`, and the trailing `::h<16 hex digits>` hash
/// is dropped when `hash` is false.
pub fn legacy(itanium: &str, hash: bool) -> Option<String> {
    let mut s = itanium.to_string();
    // Only names whose last part is a hash are Rust's.
    let (body, last) = s.rsplit_once("::")?;
    if !(last.len() == 17
        && last.starts_with('h')
        && last[1..].bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return None;
    }
    if !hash {
        s = body.to_string();
    }
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        // An identifier that begins with an escape has an underscore first.
        if b[i] == b'_' && b.get(i + 1) == Some(&b'$') && (i == 0 || s[..i].ends_with("::")) {
            i += 1;
            continue;
        }
        if b[i] == b'$' {
            let end = s[i + 1..].find('$')? + i + 1;
            let code = &s[i + 1..end];
            let ch = match code {
                "SP" => "@".to_string(),
                "BP" => "*".to_string(),
                "RF" => "&".to_string(),
                "LT" => "<".to_string(),
                "GT" => ">".to_string(),
                "LP" => "(".to_string(),
                "RP" => ")".to_string(),
                "C" => ",".to_string(),
                _ if code.starts_with('u') => {
                    let v = u32::from_str_radix(&code[1..], 16).ok()?;
                    char::from_u32(v)?.to_string()
                }
                _ => return None,
            };
            out.push_str(&ch);
            i = end + 1;
        } else if b[i] == b'.' && b.get(i + 1) == Some(&b'.') {
            out.push_str("::");
            i += 2;
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    Some(out)
}
