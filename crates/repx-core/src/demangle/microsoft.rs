//! Microsoft C++ names (`?…`), as MSVC and clang-cl mangle them, read back
//! the way LLVM's `llvm-undname` prints them: `public: virtual int __cdecl
//! A::f(char const *) const`.
//!
//! Names and parameter types are remembered as they're read, so the digits
//! that refer back to them resolve; template arguments have their own memory.

#[derive(Clone, Copy, PartialEq)]
enum Aff {
    Ptr,
    Ref,
    RRef,
}

const CONST: u8 = 1;
const VOLATILE: u8 = 2;
const RESTRICT: u8 = 4;
const UNALIGNED: u8 = 8;

#[derive(Clone)]
enum Ty {
    Prim(&'static str, u8),
    /// "class", "struct", "union" or "enum", then the name.
    Tag(&'static str, String, u8),
    Ptr {
        aff: Aff,
        quals: u8,
        pointee: Box<Ty>,
        class: Option<String>,
    },
    Func(Box<Sig>),
    Array {
        elem: Box<Ty>,
        dims: Vec<u64>,
        quals: u8,
    },
    /// A name as it is, like `std::nullptr_t`.
    Named(String, u8),
}

#[derive(Clone)]
struct Sig {
    access: &'static str,
    is_static: bool,
    is_virtual: bool,
    ret: Option<Ty>,
    conv: &'static str,
    params: Option<Vec<Ty>>,
    variadic: bool,
    quals: u8,
    refq: u8,
    /// Only a signature with a parameter list prints one.
    has_params: bool,
    noexcept: bool,
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
    names: Vec<String>,
    types: Vec<Ty>,
    depth: u32,
}

/// Read a Microsoft-mangled name. `None` when it isn't one, or uses what
/// this reader doesn't know.
pub fn demangle(name: &str) -> Option<String> {
    let mut p = P {
        s: name.as_bytes(),
        i: 0,
        names: Vec::new(),
        types: Vec::new(),
        depth: 0,
    };
    let out = p.symbol()?;
    if p.i != p.s.len() {
        return None;
    }
    Some(out)
}

fn space_if_needed(o: &mut String) {
    if o.ends_with(|c: char| c.is_ascii_alphanumeric() || c == '>') {
        o.push(' ');
    }
}

fn quals(o: &mut String, q: u8, before: bool, after: bool) {
    let mut words = Vec::new();
    if q & CONST != 0 {
        words.push("const");
    }
    if q & VOLATILE != 0 {
        words.push("volatile");
    }
    if q & RESTRICT != 0 {
        words.push("__restrict");
    }
    if q & UNALIGNED != 0 {
        words.push("__unaligned");
    }
    if words.is_empty() {
        return;
    }
    if before {
        o.push(' ');
    }
    o.push_str(&words.join(" "));
    if after {
        o.push(' ');
    }
}

fn pre(o: &mut String, t: &Ty, no_conv: bool) {
    match t {
        Ty::Prim(n, q) => {
            o.push_str(n);
            quals(o, *q, true, false);
        }
        Ty::Named(n, q) => {
            o.push_str(n);
            quals(o, *q, true, false);
        }
        Ty::Tag(kind, n, q) => {
            o.push_str(kind);
            o.push(' ');
            o.push_str(n);
            quals(o, *q, true, false);
        }
        Ty::Ptr {
            aff,
            quals: q,
            pointee,
            class,
        } => {
            match pointee.as_ref() {
                Ty::Func(sig) => sig_pre(o, sig, true),
                other => pre(o, other, no_conv),
            }
            space_if_needed(o);
            if q & UNALIGNED != 0 {
                o.push_str("__unaligned ");
            }
            match pointee.as_ref() {
                Ty::Array { .. } => o.push('('),
                Ty::Func(sig) => {
                    o.push('(');
                    o.push_str(sig.conv);
                    o.push(' ');
                }
                _ => {}
            }
            if let Some(c) = class {
                o.push_str(c);
                o.push_str("::");
            }
            o.push_str(match aff {
                Aff::Ptr => "*",
                Aff::Ref => "&",
                Aff::RRef => "&&",
            });
            quals(o, *q & !UNALIGNED, false, false);
        }
        Ty::Func(sig) => sig_pre(o, sig, no_conv),
        Ty::Array { elem, .. } => pre(o, elem, no_conv),
    }
}

fn post(o: &mut String, t: &Ty) {
    match t {
        Ty::Ptr { pointee, .. } => {
            if matches!(pointee.as_ref(), Ty::Array { .. } | Ty::Func(_)) {
                o.push(')');
            }
            post(o, pointee);
        }
        Ty::Func(sig) => sig_post(o, sig),
        Ty::Array {
            elem,
            dims,
            quals: q,
        } => {
            for d in dims {
                o.push_str(&format!("[{d}]"));
            }
            let _ = q;
            post(o, elem);
        }
        _ => {}
    }
}

fn ty_string(t: &Ty) -> String {
    let mut o = String::new();
    pre(&mut o, t, false);
    post(&mut o, t);
    o
}

fn sig_pre(o: &mut String, s: &Sig, no_conv: bool) {
    if !s.access.is_empty() {
        o.push_str(s.access);
        o.push_str(": ");
    }
    if s.is_static {
        o.push_str("static ");
    }
    if s.is_virtual {
        o.push_str("virtual ");
    }
    if let Some(r) = &s.ret {
        pre(o, r, false);
        o.push(' ');
    }
    if !no_conv {
        o.push_str(s.conv);
    }
}

fn sig_post(o: &mut String, s: &Sig) {
    if s.has_params {
        o.push('(');
        match &s.params {
            Some(ps) => {
                let parts: Vec<String> = ps.iter().map(ty_string).collect();
                o.push_str(&parts.join(", "));
            }
            None => o.push_str("void"),
        }
        if s.variadic {
            if !o.ends_with('(') {
                o.push_str(", ");
            }
            o.push_str("...");
        }
        o.push(')');
    }
    if s.quals & CONST != 0 {
        o.push_str(" const");
    }
    if s.quals & VOLATILE != 0 {
        o.push_str(" volatile");
    }
    if s.quals & RESTRICT != 0 {
        o.push_str(" __restrict");
    }
    if s.quals & UNALIGNED != 0 {
        o.push_str(" __unaligned");
    }
    if s.noexcept {
        o.push_str(" noexcept");
    }
    match s.refq {
        1 => o.push_str(" &"),
        2 => o.push_str(" &&"),
        _ => {}
    }
    if let Some(r) = &s.ret {
        post(o, r);
    }
}

/// What a `?_` or `?` special name is.
enum Special {
    Name(String),
    Ctor,
    Dtor,
    Conversion,
    Table(&'static str),
    Rtti,
    Local(&'static str),
}

impl<'a> P<'a> {
    fn look(&self, k: usize) -> u8 {
        self.s.get(self.i + k).copied().unwrap_or(0)
    }
    fn eat(&mut self, c: u8) -> bool {
        if self.look(0) == c {
            self.i += 1;
            true
        } else {
            false
        }
    }
    fn eat_str(&mut self, t: &str) -> bool {
        if self.s[self.i..].starts_with(t.as_bytes()) {
            self.i += t.len();
            true
        } else {
            false
        }
    }

    /// `<number>`: 0-9 mean 1-10; otherwise hex digits A-P ending in `@`.
    fn number(&mut self) -> Option<(u64, bool)> {
        let neg = self.eat(b'?');
        let c = self.look(0);
        if c.is_ascii_digit() {
            self.i += 1;
            return Some(((c - b'0') as u64 + 1, neg));
        }
        let mut n: u64 = 0;
        loop {
            let c = self.look(0);
            if c == b'@' {
                self.i += 1;
                return Some((n, neg));
            }
            if !(b'A'..=b'P').contains(&c) {
                return None;
            }
            n = n.checked_mul(16)?.checked_add((c - b'A') as u64)?;
            self.i += 1;
        }
    }
    fn signed(&mut self) -> Option<i64> {
        let (n, neg) = self.number()?;
        let n = n as i64;
        Some(if neg { -n } else { n })
    }

    fn remember(&mut self, n: &str) {
        if self.names.len() < 10 && !self.names.iter().any(|x| x == n) {
            self.names.push(n.to_string());
        }
    }

    fn simple(&mut self, keep: bool) -> Option<String> {
        let start = self.i;
        while self.look(0) != b'@' {
            if self.look(0) == 0 {
                return None;
            }
            self.i += 1;
        }
        let n = std::str::from_utf8(&self.s[start..self.i])
            .ok()?
            .to_string();
        self.i += 1;
        if n.is_empty() {
            return None;
        }
        if keep {
            self.remember(&n);
        }
        Some(n)
    }

    /// A template's name and arguments: `?$name@args@`.
    fn template(&mut self, keep: bool) -> Option<String> {
        self.i += 2; // ?$
        let outer = (
            std::mem::take(&mut self.names),
            std::mem::take(&mut self.types),
        );
        let r = (|| {
            let (base, sp) = if self.look(0) == b'?' {
                self.i += 1;
                let sp = self.operator()?;
                let n = match &sp {
                    Special::Name(n) => n.clone(),
                    _ => return None,
                };
                (n, sp)
            } else {
                let n = self.simple(true)?;
                (n.clone(), Special::Name(n))
            };
            let args = self.template_args()?;
            Some((format!("{base}<{}>", args.join(", ")), sp))
        })();
        (self.names, self.types) = outer;
        let (full, _) = r?;
        // Back-references can make a short name print very long: stop.
        if full.len() > 1 << 16 {
            return None;
        }
        if keep {
            self.remember(&full);
        }
        Some(full)
    }

    fn template_args(&mut self) -> Option<Vec<String>> {
        let mut args = Vec::new();
        while !self.eat(b'@') {
            if self.look(0) == 0 {
                return None;
            }
            if self.eat_str("$$V") || self.eat_str("$$Z") {
                continue;
            }
            if self.eat_str("$0") {
                args.push(self.signed()?.to_string());
            } else if self.eat_str("$$$V") {
                continue;
            } else if self.look(0) == b'$' && matches!(self.look(1), b'1' | b'E') {
                // An address or reference to an entity.
                let amp = self.look(1) == b'1';
                self.i += 2;
                let sym = self.symbol()?;
                args.push(if amp { format!("&{sym}") } else { sym });
            } else {
                let t = self.ty(true)?;
                let t = ty_string(&t);
                if t.len() > 1 << 16 {
                    return None;
                }
                args.push(t);
            }
        }
        Some(args)
    }

    fn operator(&mut self) -> Option<Special> {
        let c = self.look(0);
        self.i += 1;
        let simple = |s: &str| Some(Special::Name(format!("operator{s}")));
        match c {
            b'0' => Some(Special::Ctor),
            b'1' => Some(Special::Dtor),
            b'2' => simple(" new"),
            b'3' => simple(" delete"),
            b'4' => simple("="),
            b'5' => simple(">>"),
            b'6' => simple("<<"),
            b'7' => simple("!"),
            b'8' => simple("=="),
            b'9' => simple("!="),
            b'A' => simple("[]"),
            b'B' => Some(Special::Conversion),
            b'C' => simple("->"),
            b'D' => simple("*"),
            b'E' => simple("++"),
            b'F' => simple("--"),
            b'G' => simple("-"),
            b'H' => simple("+"),
            b'I' => simple("&"),
            b'J' => simple("->*"),
            b'K' => simple("/"),
            b'L' => simple("%"),
            b'M' => simple("<"),
            b'N' => simple("<="),
            b'O' => simple(">"),
            b'P' => simple(">="),
            b'Q' => simple(","),
            b'R' => simple("()"),
            b'S' => simple("~"),
            b'T' => simple("^"),
            b'U' => simple("|"),
            b'V' => simple("&&"),
            b'W' => simple("||"),
            b'X' => simple("*="),
            b'Y' => simple("+="),
            b'Z' => simple("-="),
            b'_' => {
                let d = self.look(0);
                self.i += 1;
                match d {
                    b'0' => simple("/="),
                    b'1' => simple("%="),
                    b'2' => simple(">>="),
                    b'3' => simple("<<="),
                    b'4' => simple("&="),
                    b'5' => simple("|="),
                    b'6' => simple("^="),
                    b'7' => Some(Special::Table("`vftable'")),
                    b'8' => Some(Special::Table("`vbtable'")),
                    b'9' => Some(Special::Local("`vcall'")),
                    b'B' => Some(Special::Local("`local static guard'")),
                    b'D' => Some(Special::Local("`vbase dtor'")),
                    b'E' => Some(Special::Local("`vector deleting dtor'")),
                    b'F' => Some(Special::Local("`default ctor closure'")),
                    b'G' => Some(Special::Local("`scalar deleting dtor'")),
                    b'H' => Some(Special::Local("`vector ctor iterator'")),
                    b'I' => Some(Special::Local("`vector dtor iterator'")),
                    b'J' => Some(Special::Local("`vector vbase ctor iterator'")),
                    b'K' => Some(Special::Local("`virtual displacement map'")),
                    b'L' => Some(Special::Local("`eh vector ctor iterator'")),
                    b'M' => Some(Special::Local("`eh vector dtor iterator'")),
                    b'N' => Some(Special::Local("`eh vector vbase ctor iterator'")),
                    b'O' => Some(Special::Local("`copy ctor closure'")),
                    b'R' => {
                        let k = self.look(0);
                        self.i += 1;
                        {
                            let _ = k;
                            Some(Special::Rtti)
                        }
                    }
                    b'S' => Some(Special::Table("`local vftable'")),
                    b'T' => Some(Special::Local("`local vftable ctor closure'")),
                    b'U' => simple(" new[]"),
                    b'V' => simple(" delete[]"),
                    b'_' => {
                        let e = self.look(0);
                        self.i += 1;
                        match e {
                            b'L' => simple(" co_await"),
                            b'M' => simple("<=>"),
                            _ => None,
                        }
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    /// The first part of a qualified name: the thing itself.
    fn first_name(&mut self) -> Option<(String, Special)> {
        if self.look(0).is_ascii_digit() {
            let k = (self.look(0) - b'0') as usize;
            self.i += 1;
            let n = self.names.get(k)?.clone();
            return Some((n.clone(), Special::Name(n)));
        }
        if self.look(0) == b'?' && self.look(1) == b'$' {
            let full = self.template(true)?;
            return Some((full.clone(), Special::Name(full)));
        }
        if self.eat(b'?') {
            let sp = self.operator()?;
            if let Special::Name(n) = &sp {
                return Some((n.clone(), Special::Name(n.clone())));
            }
            return Some((String::new(), sp));
        }
        let n = self.simple(true)?;
        Some((n.clone(), Special::Name(n)))
    }

    /// Scopes after the first name, innermost first, up to the `@`.
    fn scopes(&mut self) -> Option<Vec<String>> {
        let mut v = Vec::new();
        while !self.eat(b'@') {
            if self.look(0) == 0 {
                return None;
            }
            if self.look(0).is_ascii_digit() {
                let k = (self.look(0) - b'0') as usize;
                self.i += 1;
                v.push(self.names.get(k)?.clone());
            } else if self.look(0) == b'?' && self.look(1) == b'$' {
                let full = self.template(true)?;
                v.push(full);
            } else if self.look(0) == b'?' && self.look(1) == b'?' {
                // A function the name is local to: `?? <symbol>`.
                self.i += 1;
                let saved = (
                    std::mem::take(&mut self.names),
                    std::mem::take(&mut self.types),
                );
                let f = self.symbol();
                (self.names, self.types) = saved;
                v.push(format!("`{}'", f?));
            } else if self.look(0) == b'?' && self.look(1) == b'A' {
                // An anonymous namespace: ?A0x<hex>@
                self.i += 2;
                self.simple(false)?;
                v.push("`anonymous namespace'".into());
                self.remember("`anonymous namespace'");
            } else if self.eat(b'?') {
                // A numbered local scope: `2'.
                let (n, _) = self.number()?;
                v.push(format!("`{n}'"));
            } else {
                v.push(self.simple(true)?);
            }
        }
        v.reverse();
        Some(v)
    }

    fn qualified(&mut self) -> Option<(String, Special, Vec<String>)> {
        let (first, sp) = self.first_name()?;
        let scopes = self.scopes()?;
        Some((first, sp, scopes))
    }

    fn symbol(&mut self) -> Option<String> {
        self.depth += 1;
        if self.depth > 64 {
            return None;
        }
        let r = self.symbol_inner();
        self.depth -= 1;
        r
    }

    fn symbol_inner(&mut self) -> Option<String> {
        if !self.eat(b'?') {
            return None;
        }
        if self.eat_str("?_C@_") {
            return self.string_literal();
        }
        // RTTI and tables have their own shapes.
        if self.look(0) == b'?' && self.look(1) == b'_' && self.look(2) == b'R' {
            return self.rtti();
        }
        let (first, sp, scopes) = self.qualified()?;
        let class = scopes.last().cloned();
        let mut name = scopes.join("::");
        let push = |name: &mut String, part: &str| {
            if !name.is_empty() {
                name.push_str("::");
            }
            name.push_str(part);
        };
        let base_of = |c: &Option<String>| {
            c.as_deref()
                .map(|c| c.split('<').next().unwrap_or(c).to_string())
        };
        match &sp {
            Special::Name(_) => push(&mut name, &first),
            Special::Ctor => push(&mut name, &base_of(&class)?),
            Special::Dtor => push(&mut name, &format!("~{}", base_of(&class)?)),
            Special::Local(t) => push(&mut name, t),
            Special::Table(t) => push(&mut name, t),
            Special::Conversion => push(&mut name, "operator"),
            Special::Rtti => return None,
        }
        if let Special::Table(_) = sp {
            // ??_7A@@6B@: const A::`vftable'
            let k = self.look(0);
            if !matches!(k, b'6' | b'7') {
                return None;
            }
            self.i += 1;
            let q = self.storage_quals()?;
            let mut o = String::new();
            quals(&mut o, q, false, true);
            o.push_str(&name);
            if !self.eat(b'@') {
                let target = self.qualified()?;
                let mut t = target.2.join("::");
                if !t.is_empty() {
                    t.push_str("::");
                }
                t.push_str(&target.0);
                o.push_str(&format!("{{for `{t}'}}"));
                self.eat(b'@');
            }
            return Some(o);
        }
        let c = self.look(0);
        match c {
            b'0'..=b'4' => self.variable(c, &name),
            b'A'..=b'Z' | b'$' => {
                let conv = matches!(sp, Special::Conversion);
                self.function(&name, conv)
            }
            _ => None,
        }
    }

    fn storage_quals(&mut self) -> Option<u8> {
        // E (__ptr64), F (__unaligned), I (__restrict) prefixes, then A-D.
        let mut q = 0;
        loop {
            match self.look(0) {
                b'E' => self.i += 1,
                b'F' => {
                    q |= UNALIGNED;
                    self.i += 1
                }
                b'I' => {
                    q |= RESTRICT;
                    self.i += 1
                }
                _ => break,
            }
        }
        let c = self.look(0);
        self.i += 1;
        Some(
            q | match c {
                b'A' | b'Q' => 0,
                b'B' | b'R' => CONST,
                b'C' | b'S' => VOLATILE,
                b'D' | b'T' => CONST | VOLATILE,
                _ => return None,
            },
        )
    }

    fn variable(&mut self, c: u8, name: &str) -> Option<String> {
        self.i += 1;
        let (access, is_static) = match c {
            b'0' => ("private", true),
            b'1' => ("protected", true),
            b'2' => ("public", true),
            _ => ("", false),
        };
        let t = self.ty(false)?;
        let sq = self.storage_quals()?;
        // The storage's own qualifiers go on the type, not a pointer's target.
        let t = match t {
            Ty::Ptr {
                aff,
                quals: q,
                pointee,
                class,
            } => Ty::Ptr {
                aff,
                quals: q | sq,
                pointee,
                class,
            },
            Ty::Prim(n, q) => Ty::Prim(n, q | sq),
            Ty::Tag(k, n, q) => Ty::Tag(k, n, q | sq),
            Ty::Named(n, q) => Ty::Named(n, q | sq),
            other => other,
        };
        let mut o = String::new();
        if !access.is_empty() {
            o.push_str(access);
            o.push_str(": ");
        }
        if is_static {
            o.push_str("static ");
        }
        pre(&mut o, &t, false);
        space_if_needed(&mut o);
        o.push_str(name);
        post(&mut o, &t);
        Some(o)
    }

    fn function(&mut self, name: &str, conversion: bool) -> Option<String> {
        let c = self.look(0);
        self.i += 1;
        let (access, is_static, is_virtual, member) = match c {
            b'A' | b'B' => ("private", false, false, true),
            b'C' | b'D' => ("private", true, false, false),
            b'E' | b'F' => ("private", false, true, true),
            b'I' | b'J' => ("protected", false, false, true),
            b'K' | b'L' => ("protected", true, false, false),
            b'M' | b'N' => ("protected", false, true, true),
            b'Q' | b'R' => ("public", false, false, true),
            b'S' | b'T' => ("public", true, false, false),
            b'U' | b'V' => ("public", false, true, true),
            b'Y' | b'Z' => ("", false, false, false),
            _ => return None,
        };
        let mut sig = self.signature(member)?;
        sig.access = access;
        sig.is_static = is_static;
        sig.is_virtual = is_virtual;
        let mut name = name.to_string();
        if conversion {
            // operator <return type>
            let r = sig.ret.as_ref()?;
            name.push(' ');
            name.push_str(&ty_string(r));
        }
        let mut o = String::new();
        sig_pre(&mut o, &sig, false);
        space_if_needed(&mut o);
        o.push_str(&name);
        sig_post(&mut o, &sig);
        Some(o)
    }

    fn conv(&mut self) -> Option<&'static str> {
        let c = self.look(0);
        self.i += 1;
        Some(match c {
            b'A' | b'B' => "__cdecl",
            b'C' | b'D' => "__pascal",
            b'E' | b'F' => "__thiscall",
            b'G' | b'H' => "__stdcall",
            b'I' | b'J' => "__fastcall",
            b'M' | b'N' => "__clrcall",
            b'O' | b'P' => "__eabi",
            b'Q' => "__vectorcall",
            b'S' => "__swift_1",
            b'W' => "__swift_2",
            _ => return None,
        })
    }

    /// A function's type after its kind: this-qualifiers for members, the
    /// calling convention, the return type, the parameters, the throw spec.
    fn signature(&mut self, member: bool) -> Option<Sig> {
        let mut quals_ = 0;
        let mut refq = 0;
        if member {
            loop {
                match self.look(0) {
                    b'E' => self.i += 1,
                    b'F' => {
                        quals_ |= UNALIGNED;
                        self.i += 1
                    }
                    b'I' => {
                        quals_ |= RESTRICT;
                        self.i += 1
                    }
                    b'G' => {
                        refq = 1;
                        self.i += 1
                    }
                    b'H' => {
                        refq = 2;
                        self.i += 1
                    }
                    _ => break,
                }
            }
            let c = self.look(0);
            self.i += 1;
            quals_ |= match c {
                b'A' => 0,
                b'B' => CONST,
                b'C' => VOLATILE,
                b'D' => CONST | VOLATILE,
                _ => return None,
            };
        }
        let conv = self.conv()?;
        let ret = if self.eat(b'@') {
            None
        } else {
            // A return type's storage: ?A const and the like.
            let q = if self.eat(b'?') {
                self.storage_quals()?
            } else {
                0
            };
            let t = self.ty(false)?;
            Some(with_quals(t, q))
        };
        let (params, variadic) = self.params()?;
        // The throw specification: Z (none), or _E noexcept.
        let noexcept = self.eat_str("_E");
        if !self.eat(b'Z') {
            return None;
        }
        Some(Sig {
            access: "",
            is_static: false,
            is_virtual: false,
            ret,
            conv,
            params,
            variadic,
            quals: quals_,
            refq,
            has_params: true,
            noexcept,
        })
    }

    fn params(&mut self) -> Option<(Option<Vec<Ty>>, bool)> {
        if self.eat(b'X') {
            return Some((None, false));
        }
        let mut v = Vec::new();
        loop {
            if self.eat(b'@') {
                return Some((Some(v), false));
            }
            if self.eat(b'Z') {
                return Some((Some(v), true));
            }
            if self.look(0) == 0 {
                return None;
            }
            if self.look(0).is_ascii_digit() {
                let k = (self.look(0) - b'0') as usize;
                self.i += 1;
                v.push(self.types.get(k)?.clone());
                continue;
            }
            let start = self.i;
            let t = self.ty(false)?;
            if self.i - start > 1 && self.types.len() < 10 {
                self.types.push(t.clone());
            }
            v.push(t);
        }
    }

    fn ty(&mut self, in_template: bool) -> Option<Ty> {
        self.depth += 1;
        if self.depth > 128 {
            return None;
        }
        let r = self.ty_inner(in_template);
        self.depth -= 1;
        r
    }

    fn ty_inner(&mut self, _in_template: bool) -> Option<Ty> {
        let c = self.look(0);
        let prim = |n| Some(Ty::Prim(n, 0));
        self.i += 1;
        match c {
            b'C' => prim("signed char"),
            b'D' => prim("char"),
            b'E' => prim("unsigned char"),
            b'F' => prim("short"),
            b'G' => prim("unsigned short"),
            b'H' => prim("int"),
            b'I' => prim("unsigned int"),
            b'J' => prim("long"),
            b'K' => prim("unsigned long"),
            b'M' => prim("float"),
            b'N' => prim("double"),
            b'O' => prim("long double"),
            b'X' => prim("void"),
            b'_' => {
                let d = self.look(0);
                self.i += 1;
                match d {
                    b'J' => prim("__int64"),
                    b'K' => prim("unsigned __int64"),
                    b'N' => prim("bool"),
                    b'W' => prim("wchar_t"),
                    b'S' => prim("char16_t"),
                    b'U' => prim("char32_t"),
                    b'Q' => prim("char8_t"),
                    b'L' => prim("__int128"),
                    b'M' => prim("unsigned __int128"),
                    _ => None,
                }
            }
            b'T' | b'U' | b'V' => {
                let kind = match c {
                    b'T' => "union",
                    b'U' => "struct",
                    _ => "class",
                };
                let n = self.type_name()?;
                Some(Ty::Tag(kind, n, 0))
            }
            b'W' => {
                if !self.eat(b'4') {
                    return None;
                }
                let n = self.type_name()?;
                Some(Ty::Tag("enum", n, 0))
            }
            b'P' | b'Q' | b'R' | b'S' | b'A' => {
                let own = match c {
                    b'Q' => CONST,
                    b'R' => VOLATILE,
                    b'S' => CONST | VOLATILE,
                    _ => 0,
                };
                let aff = if c == b'A' { Aff::Ref } else { Aff::Ptr };
                self.pointer(aff, own)
            }
            b'$' => {
                if self.eat_str("$Q") {
                    return self.pointer(Aff::RRef, 0);
                }
                if self.eat_str("$R") {
                    return self.pointer(Aff::RRef, VOLATILE);
                }
                if self.eat_str("$T") {
                    return Some(Ty::Named("std::nullptr_t".into(), 0));
                }
                if self.eat_str("$A6") {
                    let sig = self.signature(false)?;
                    return Some(Ty::Func(Box::new(Sig {
                        has_params: true,
                        ..sig
                    })));
                }
                if self.eat_str("$B") {
                    return self.ty(false);
                }
                if self.eat_str("$C") {
                    let q = self.storage_quals()?;
                    let t = self.ty(false)?;
                    return Some(with_quals(t, q));
                }
                None
            }
            b'Y' => {
                let (n, _) = self.number()?;
                let mut dims = Vec::new();
                for _ in 0..n {
                    dims.push(self.number()?.0);
                }
                let elem = self.ty(false)?;
                Some(Ty::Array {
                    elem: Box::new(elem),
                    dims,
                    quals: 0,
                })
            }
            b'?' => {
                // A type given its own qualifiers in a template argument.
                let q = self.storage_quals()?;
                let t = self.ty(false)?;
                Some(with_quals(t, q))
            }
            _ => None,
        }
    }

    fn pointer(&mut self, aff: Aff, own: u8) -> Option<Ty> {
        // Pointers to functions and members, then __ptr64 and the target's
        // own qualifiers.
        if self.eat(b'6') {
            let sig = self.signature(false)?;
            return Some(Ty::Ptr {
                aff,
                quals: own,
                pointee: Box::new(Ty::Func(Box::new(sig))),
                class: None,
            });
        }
        if self.eat(b'8') {
            let (first, _, scopes) = self.qualified()?;
            let mut class = scopes.join("::");
            if !class.is_empty() {
                class.push_str("::");
            }
            class.push_str(&first);
            let sig = self.signature(true)?;
            return Some(Ty::Ptr {
                aff,
                quals: own,
                pointee: Box::new(Ty::Func(Box::new(sig))),
                class: Some(class),
            });
        }
        let mut target = 0;
        let mut member_of = None;
        loop {
            match self.look(0) {
                b'E' => self.i += 1,
                b'F' => {
                    target |= UNALIGNED;
                    self.i += 1
                }
                b'I' => {
                    target |= RESTRICT;
                    self.i += 1
                }
                _ => break,
            }
        }
        let c = self.look(0);
        self.i += 1;
        target |= match c {
            b'A' => 0,
            b'B' => CONST,
            b'C' => VOLATILE,
            b'D' => CONST | VOLATILE,
            b'Q' | b'R' | b'S' | b'T' => {
                // A pointer to a data member: the class follows.
                let (first, _, scopes) = self.qualified()?;
                let mut class = scopes.join("::");
                if !class.is_empty() {
                    class.push_str("::");
                }
                class.push_str(&first);
                member_of = Some(class);
                match c {
                    b'R' => CONST,
                    b'S' => VOLATILE,
                    b'T' => CONST | VOLATILE,
                    _ => 0,
                }
            }
            _ => return None,
        };
        let t = self.ty(false)?;
        Some(Ty::Ptr {
            aff,
            quals: own,
            pointee: Box::new(with_quals(t, target)),
            class: member_of,
        })
    }

    /// A class or enum's qualified name, as types name it.
    fn type_name(&mut self) -> Option<String> {
        let (first, sp, scopes) = self.qualified()?;
        if !matches!(sp, Special::Name(_)) {
            return None;
        }
        let mut n = scopes.join("::");
        if !n.is_empty() {
            n.push_str("::");
        }
        n.push_str(&first);
        Some(n)
    }

    /// `??_C@_0<length><hash>@<chars>@`: a narrow string literal, printed
    /// as its text in quotes.
    fn string_literal(&mut self) -> Option<String> {
        if !self.eat(b'0') {
            return None;
        }
        let (len, _) = self.number()?;
        while self.look(0) != b'@' {
            if !(b'A'..=b'P').contains(&self.look(0)) {
                return None;
            }
            self.i += 1;
        }
        self.i += 1;
        let mut bytes = Vec::new();
        while !self.eat(b'@') {
            let c = self.look(0);
            if c == 0 {
                return None;
            }
            self.i += 1;
            if c != b'?' {
                bytes.push(c);
                continue;
            }
            let d = self.look(0);
            self.i += 1;
            match d {
                b'$' => {
                    let (h, l) = (self.look(0), self.look(1));
                    if !(b'A'..=b'P').contains(&h) || !(b'A'..=b'P').contains(&l) {
                        return None;
                    }
                    self.i += 2;
                    bytes.push((h - b'A') * 16 + (l - b'A'));
                }
                b'0'..=b'9' => bytes.push(b",/\\:. \n\t'-"[(d - b'0') as usize]),
                b'a'..=b'z' => bytes.push(0xE1 + (d - b'a')),
                b'A'..=b'Z' => bytes.push(0xC1 + (d - b'A')),
                _ => return None,
            }
        }
        let truncated = (len as usize) > bytes.len();
        if bytes.last() == Some(&0) {
            bytes.pop();
        }
        if bytes.iter().any(|&b| b >= 0x80) {
            return None;
        }
        let mut o = String::from("\"");
        for &b in &bytes {
            match b {
                b'"' => o.push_str("\\\""),
                b'\\' => o.push_str("\\\\"),
                b'\n' => o.push_str("\\n"),
                b'\t' => o.push_str("\\t"),
                0 => o.push_str("\\0"),
                0x20..=0x7e => o.push(b as char),
                _ => return None,
            }
        }
        o.push('"');
        if truncated {
            o.push_str("...");
        }
        Some(o)
    }

    fn rtti(&mut self) -> Option<String> {
        self.i += 3; // ?_R
        let k = self.look(0);
        self.i += 1;
        match k {
            b'0' => {
                // ??_R0?AVA@@@8: class A `RTTI Type Descriptor'
                let q = if self.eat(b'?') {
                    self.storage_quals()?
                } else {
                    0
                };
                let t = with_quals(self.ty(false)?, q);
                if !self.eat_str("@8") {
                    return None;
                }
                let mut o = String::new();
                pre(&mut o, &t, false);
                post(&mut o, &t);
                o.push_str(" `RTTI Type Descriptor'");
                Some(o)
            }
            b'1' => {
                let a = self.signed()?;
                let b = self.signed()?;
                let c = self.signed()?;
                let d = self.signed()?;
                let n = self.type_name_scoped()?;
                if !self.eat(b'8') {
                    return None;
                }
                Some(format!(
                    "{n}::`RTTI Base Class Descriptor at ({a}, {b}, {c}, {d})'"
                ))
            }
            b'2' | b'3' => {
                let n = self.type_name_scoped()?;
                if !self.eat(b'8') {
                    return None;
                }
                let what = if k == b'2' {
                    "`RTTI Base Class Array'"
                } else {
                    "`RTTI Class Hierarchy Descriptor'"
                };
                Some(format!("{n}::{what}"))
            }
            b'4' => {
                let n = self.type_name_scoped()?;
                if !self.eat(b'6') {
                    return None;
                }
                let q = self.storage_quals()?;
                let mut o = String::new();
                quals(&mut o, q, false, true);
                o.push_str(&n);
                o.push_str("::`RTTI Complete Object Locator'");
                if !self.eat(b'@') {
                    return None;
                }
                Some(o)
            }
            _ => None,
        }
    }

    /// For RTTI: a name whose scopes end with `@@`.
    fn type_name_scoped(&mut self) -> Option<String> {
        let mut parts = Vec::new();
        while !self.eat(b'@') {
            if self.look(0) == 0 {
                return None;
            }
            if self.look(0).is_ascii_digit() {
                let k = (self.look(0) - b'0') as usize;
                self.i += 1;
                parts.push(self.names.get(k)?.clone());
            } else if self.look(0) == b'?' && self.look(1) == b'$' {
                parts.push(self.template(true)?);
            } else {
                parts.push(self.simple(true)?);
            }
        }
        parts.reverse();
        Some(parts.join("::"))
    }
}

fn with_quals(t: Ty, q: u8) -> Ty {
    if q == 0 {
        return t;
    }
    match t {
        Ty::Prim(n, x) => Ty::Prim(n, x | q),
        Ty::Tag(k, n, x) => Ty::Tag(k, n, x | q),
        Ty::Named(n, x) => Ty::Named(n, x | q),
        Ty::Array {
            elem,
            dims,
            quals: x,
        } => Ty::Array {
            elem: Box::new(with_quals(*elem, q)),
            dims,
            quals: x | q,
        },
        Ty::Func(mut s) => {
            s.quals |= q;
            Ty::Func(s)
        }
        other => other,
    }
}
