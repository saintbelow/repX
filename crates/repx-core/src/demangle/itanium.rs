//! Itanium C++ names (`_Z…`), as GCC and Clang mangle them everywhere but on
//! Windows, read back into C++ the way LLVM's demangler prints them.
//!
//! The name is parsed into a tree first, then printed: a type prints in two
//! halves around whatever it declares (`void (*)(int)`, `int (&) [10]`), as
//! the ABI's grammar needs. Substitutions (`S_`, `S0_`) and template
//! parameters (`T_`) point back into the tree. Anything this reader doesn't
//! know gives no answer, never a wrong one.

use std::cell::Cell;
use std::fmt::Write;

type Id = usize;

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Ref {
    #[default]
    None,
    L,
    R,
}

#[derive(Clone)]
enum Node {
    /// A name or a builtin type, printed as it is.
    Name(String),
    /// `std::` before a name.
    Std(Id),
    Nested(Id, Id),
    Local(Id, Id),
    Template(Id, Vec<Id>),
    Abi(Id, String),
    /// A constructor or destructor of the class named by the node.
    Ctor(Id, bool),
    /// "vtable for X", "guard variable for X" and the like.
    Special(&'static str, Id),
    CtorVtable(Id, Id),
    Encoding {
        ret: Option<Id>,
        name: Id,
        params: Vec<Id>,
        cv: u8,
        refq: Ref,
    },
    Clone(Id, String),
    FnType {
        ret: Id,
        params: Vec<Id>,
        cv: u8,
        refq: Ref,
        except: String,
    },
    Ptr(Id),
    Ref(Id, bool),
    Qual(Id, u8),
    VendorQual(Id, String),
    Array(Id, String),
    PtrMem(Id, Id),
    Vector(Id, String),
    Pack(Vec<Id>),
    Expansion(Id),
    Closure(Vec<Id>, String),
    Unnamed(String),
    Conversion(Id),
    /// A template parameter not yet known where it was used.
    Forward(usize),
    /// An expression, already in text.
    Expr(String, u8),
    /// An expression made of text and other nodes, with its precedence.
    Seq(Vec<Piece>, u8),
    /// A template argument pack as a template parameter names it: inside an
    /// expansion, one element at a time.
    ParamPack(Vec<Id>),
    /// Read but not known how to print: printing it gives no answer.
    Unknown,
}

const CONST: u8 = 1;
const VOLATILE: u8 = 2;
const RESTRICT: u8 = 4;

/// Precedence of expressions, as LLVM's demangler ranks them for parentheses.
mod prec {
    pub const PRIMARY: u8 = 0;
    pub const POSTFIX: u8 = 1;
    pub const UNARY: u8 = 2;
    pub const CAST: u8 = 3;
    pub const PTRMEM: u8 = 4;
    pub const MUL: u8 = 5;
    pub const ADD: u8 = 6;
    pub const SHIFT: u8 = 7;
    pub const SPACESHIP: u8 = 8;
    pub const REL: u8 = 9;
    pub const EQ: u8 = 10;
    pub const AND: u8 = 11;
    pub const XOR: u8 = 12;
    pub const IOR: u8 = 13;
    pub const ANDIF: u8 = 14;
    pub const ORIF: u8 = 15;
    pub const COND: u8 = 16;
    pub const ASSIGN: u8 = 17;
    pub const COMMA: u8 = 18;
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Binary,
    Prefix,
    Postfix,
    Array,
    Member,
    New,
    Del,
    Call,
    CCast,
    Cond,
    NamedCast,
    OfIdOp,
    NameOnly,
}

/// Operators: code, how they're used, the C++ spelling, precedence.
const OPS: &[(&str, Kind, &str, u8)] = &[
    ("aN", Kind::Binary, "&=", prec::ASSIGN),
    ("aS", Kind::Binary, "=", prec::ASSIGN),
    ("aa", Kind::Binary, "&&", prec::ANDIF),
    ("ad", Kind::Prefix, "&", prec::UNARY),
    ("an", Kind::Binary, "&", prec::AND),
    ("at", Kind::OfIdOp, "alignof ", prec::UNARY),
    ("aw", Kind::NameOnly, "operator co_await", prec::PRIMARY),
    ("az", Kind::OfIdOp, "alignof ", prec::UNARY),
    ("cc", Kind::NamedCast, "const_cast", prec::POSTFIX),
    ("cl", Kind::Call, "operator()", prec::POSTFIX),
    ("cm", Kind::Binary, ",", prec::COMMA),
    ("co", Kind::Prefix, "~", prec::UNARY),
    ("cv", Kind::CCast, "operator", prec::CAST),
    ("dV", Kind::Binary, "/=", prec::ASSIGN),
    ("da", Kind::Del, "delete[]", prec::UNARY),
    ("dc", Kind::NamedCast, "dynamic_cast", prec::POSTFIX),
    ("de", Kind::Prefix, "*", prec::UNARY),
    ("dl", Kind::Del, "delete", prec::UNARY),
    ("ds", Kind::Member, ".*", prec::PTRMEM),
    ("dt", Kind::Member, ".", prec::POSTFIX),
    ("dv", Kind::Binary, "/", prec::MUL),
    ("eO", Kind::Binary, "^=", prec::ASSIGN),
    ("eo", Kind::Binary, "^", prec::XOR),
    ("eq", Kind::Binary, "==", prec::EQ),
    ("ge", Kind::Binary, ">=", prec::REL),
    ("gt", Kind::Binary, ">", prec::REL),
    ("ix", Kind::Array, "[]", prec::POSTFIX),
    ("lS", Kind::Binary, "<<=", prec::ASSIGN),
    ("le", Kind::Binary, "<=", prec::REL),
    ("ls", Kind::Binary, "<<", prec::SHIFT),
    ("lt", Kind::Binary, "<", prec::REL),
    ("mI", Kind::Binary, "-=", prec::ASSIGN),
    ("mL", Kind::Binary, "*=", prec::ASSIGN),
    ("mi", Kind::Binary, "-", prec::ADD),
    ("ml", Kind::Binary, "*", prec::MUL),
    ("mm", Kind::Postfix, "--", prec::POSTFIX),
    ("na", Kind::New, "new[]", prec::UNARY),
    ("ne", Kind::Binary, "!=", prec::EQ),
    ("ng", Kind::Prefix, "-", prec::UNARY),
    ("nt", Kind::Prefix, "!", prec::UNARY),
    ("nw", Kind::New, "new", prec::UNARY),
    ("oR", Kind::Binary, "|=", prec::ASSIGN),
    ("oo", Kind::Binary, "||", prec::ORIF),
    ("or", Kind::Binary, "|", prec::IOR),
    ("pL", Kind::Binary, "+=", prec::ASSIGN),
    ("pl", Kind::Binary, "+", prec::ADD),
    ("pm", Kind::Member, "->*", prec::PTRMEM),
    ("pp", Kind::Postfix, "++", prec::POSTFIX),
    ("ps", Kind::Prefix, "+", prec::UNARY),
    ("pt", Kind::Member, "->", prec::POSTFIX),
    ("qu", Kind::Cond, "?", prec::COND),
    ("rM", Kind::Binary, "%=", prec::ASSIGN),
    ("rS", Kind::Binary, ">>=", prec::ASSIGN),
    ("rc", Kind::NamedCast, "reinterpret_cast", prec::POSTFIX),
    ("rm", Kind::Binary, "%", prec::MUL),
    ("rs", Kind::Binary, ">>", prec::SHIFT),
    ("sc", Kind::NamedCast, "static_cast", prec::POSTFIX),
    ("ss", Kind::Binary, "<=>", prec::SPACESHIP),
    ("st", Kind::OfIdOp, "sizeof ", prec::UNARY),
    ("sz", Kind::OfIdOp, "sizeof ", prec::UNARY),
    ("te", Kind::OfIdOp, "typeid ", prec::POSTFIX),
    ("ti", Kind::OfIdOp, "typeid ", prec::POSTFIX),
];

fn op(code: &[u8]) -> Option<&'static (&'static str, Kind, &'static str, u8)> {
    OPS.iter().find(|o| o.0.as_bytes() == code)
}

/// The name an operator has where it's declared: `operator+`, `operator new`.
fn op_name(o: &(&str, Kind, &str, u8)) -> String {
    match o.1 {
        Kind::NameOnly | Kind::Call => o.2.to_string(),
        Kind::New | Kind::Del => format!("operator {}", o.2),
        Kind::OfIdOp => format!("operator {}", o.2.trim_end()),
        Kind::Array => "operator[]".into(),
        Kind::Cond => "operator?".into(),
        Kind::NamedCast | Kind::CCast => "operator".into(),
        _ => format!("operator{}", o.2),
    }
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
    nodes: Vec<Node>,
    subs: Vec<Id>,
    /// The innermost template arguments, which `T_` and `T0_` name.
    params: Vec<Id>,
    /// Set while reading a lambda's parameters: `T_` there is `auto`.
    lambda: bool,
    depth: u32,
    /// Conversion operators may name a template parameter before its
    /// arguments are read; such names are resolved at the end.
    forwards: bool,
    uses_forward: bool,
    /// Inside a template parameter's declaration, which isn't printed.
    in_decl: u32,
    /// Constructors of std::string and the like take this base name.
    base_of: Vec<(Id, Id)>,
}

/// Read an Itanium name. `None` when it isn't one, or uses what this reader
/// doesn't know.
pub fn demangle(name: &str) -> Option<String> {
    let mut p = P {
        s: name.as_bytes(),
        i: 0,
        nodes: Vec::new(),
        subs: Vec::new(),
        params: Vec::new(),
        lambda: false,
        depth: 0,
        forwards: false,
        uses_forward: false,
        in_decl: 0,
        base_of: Vec::new(),
    };
    let top = p.top()?;
    if p.i != p.s.len() {
        return None;
    }
    let mut out = Out::new(&p);
    out.print(top);
    if out.bad {
        return None;
    }
    Some(out.s)
}

impl<'a> P<'a> {
    fn add(&mut self, n: Node) -> Id {
        self.nodes.push(n);
        self.nodes.len() - 1
    }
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
    fn name(&mut self, s: &str) -> Id {
        self.add(Node::Name(s.to_string()))
    }

    fn top(&mut self) -> Option<Id> {
        if !self.eat_str("_Z") {
            return None;
        }
        let e = self.encoding(true)?;
        // Clones: foo.cold, foo.isra.0, foo.part.1
        if self.look(0) == b'.' {
            let rest = std::str::from_utf8(&self.s[self.i..]).ok()?.to_string();
            if !rest
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'.' || c == b'_' || c == b'$')
            {
                return None;
            }
            self.i = self.s.len();
            return Some(self.add(Node::Clone(e, rest)));
        }
        Some(e)
    }

    fn number(&mut self) -> Option<String> {
        let start = self.i;
        self.eat(b'n');
        let d = self.i;
        while self.look(0).is_ascii_digit() {
            self.i += 1;
        }
        if self.i == d {
            return None;
        }
        let t = std::str::from_utf8(&self.s[start..self.i]).ok()?;
        Some(t.replacen('n', "-", 1))
    }
    fn count(&mut self) -> Option<usize> {
        let d = self.i;
        while self.look(0).is_ascii_digit() {
            self.i += 1;
        }
        if self.i == d {
            return None;
        }
        std::str::from_utf8(&self.s[d..self.i]).ok()?.parse().ok()
    }

    /// `<seq-id>` in base 36, then `_`: S_ is 0, S0_ is 1.
    fn seq_id(&mut self) -> Option<usize> {
        if self.eat(b'_') {
            return Some(0);
        }
        let mut n = 0usize;
        loop {
            let c = self.look(0);
            let v = match c {
                b'0'..=b'9' => (c - b'0') as usize,
                b'A'..=b'Z' => (c - b'A') as usize + 10,
                b'_' => {
                    self.i += 1;
                    return n.checked_add(1);
                }
                _ => return None,
            };
            n = n.checked_mul(36)?.checked_add(v)?;
            self.i += 1;
        }
    }

    fn encoding(&mut self, top: bool) -> Option<Id> {
        self.depth += 1;
        if self.depth > 256 {
            return None;
        }
        // An encoding's template parameters are its own, unrelated to those
        // around it.
        let (params, lambda) = (std::mem::take(&mut self.params), self.lambda);
        self.lambda = false;
        let r = self.encoding_inner(top);
        if !top {
            self.params = params;
        }
        self.lambda = lambda;
        self.depth -= 1;
        r
    }

    /// Template parameters named before their arguments were read (in a
    /// conversion operator's type) take what those arguments turned out to be.
    fn resolve_forwards(&mut self, from: usize) {
        for i in from..self.nodes.len() {
            if let Node::Forward(k) = self.nodes[i] {
                if let Some(&t) = self.params.get(k) {
                    if t != i {
                        self.nodes[i] = self.nodes[t].clone();
                    }
                }
            }
        }
    }

    fn encoding_inner(&mut self, _top: bool) -> Option<Id> {
        if matches!(self.look(0), b'T' | b'G') {
            return self.special();
        }
        let saved_fwd = self.forwards;
        self.forwards = false;
        let mut state = Names {
            tag: true,
            ..Names::default()
        };
        let first = self.nodes.len();
        let name = self.full_name(&mut state)?;
        if self.uses_forward {
            self.resolve_forwards(first);
        }
        let ends = |p: &P| matches!(p.look(0), 0 | b'E' | b'.');
        if ends(self) {
            self.forwards = saved_fwd;
            return Some(name);
        }
        let ret = if state.templated && !state.ctor_dtor_conversion {
            Some(self.ty()?)
        } else {
            None
        };
        let mut params = Vec::new();
        if self.eat(b'v') {
            // no parameters
        } else {
            while !ends(self) && self.look(0) != b'Q' {
                params.push(self.ty()?);
            }
        }
        self.forwards = saved_fwd;
        Some(self.add(Node::Encoding {
            ret,
            name,
            params,
            cv: state.cv,
            refq: state.refq,
        }))
    }

    fn special(&mut self) -> Option<Id> {
        let c = (self.look(0), self.look(1));
        self.i += 2;
        let what: &'static str = match c {
            (b'T', b'V') => "vtable for ",
            (b'T', b'T') => "VTT for ",
            (b'T', b'I') => "typeinfo for ",
            (b'T', b'S') => "typeinfo name for ",
            (b'T', b'c') => {
                self.call_offset()?;
                self.call_offset()?;
                let e = self.encoding(false)?;
                return Some(self.add(Node::Special("covariant return thunk to ", e)));
            }
            (b'T', b'C') => {
                let first = self.ty()?;
                self.number()?;
                if !self.eat(b'_') {
                    return None;
                }
                let second = self.ty()?;
                return Some(self.add(Node::CtorVtable(second, first)));
            }
            (b'T', b'W') => {
                let n = self.full_name(&mut Names::default())?;
                return Some(self.add(Node::Special("thread-local wrapper routine for ", n)));
            }
            (b'T', b'H') => {
                let n = self.full_name(&mut Names::default())?;
                return Some(
                    self.add(Node::Special("thread-local initialization routine for ", n)),
                );
            }
            (b'T', b'A') => {
                let a = self.template_arg()?;
                return Some(self.add(Node::Special("template parameter object for ", a)));
            }
            (b'T', b'h') | (b'T', b'v') => {
                self.i -= 1;
                let virt = self.look(0) == b'v';
                self.call_offset()?;
                let e = self.encoding(false)?;
                return Some(self.add(Node::Special(
                    if virt {
                        "virtual thunk to "
                    } else {
                        "non-virtual thunk to "
                    },
                    e,
                )));
            }
            (b'G', b'V') => {
                let n = self.full_name(&mut Names::default())?;
                return Some(self.add(Node::Special("guard variable for ", n)));
            }
            (b'G', b'R') => {
                let n = self.full_name(&mut Names::default())?;
                // [<seq-id>] _
                if !self.eat(b'_') {
                    self.seq_id()?;
                }
                return Some(self.add(Node::Special("reference temporary for ", n)));
            }
            (b'G', b'T') => {
                if !(self.eat(b't') || self.eat(b'n')) {
                    return None;
                }
                let e = self.encoding(false)?;
                return Some(self.add(Node::Special("transaction clone for ", e)));
            }
            _ => return None,
        };
        let t = self.ty()?;
        Some(self.add(Node::Special(what, t)))
    }

    fn call_offset(&mut self) -> Option<()> {
        if self.eat(b'h') {
            self.number()?;
            return self.eat(b'_').then_some(());
        }
        if self.eat(b'v') {
            self.number()?;
            if !self.eat(b'_') {
                return None;
            }
            self.number()?;
            return self.eat(b'_').then_some(());
        }
        None
    }

    /// `<name>`: nested, local, unscoped, or a substitution with arguments.
    fn full_name(&mut self, st: &mut Names) -> Option<Id> {
        match self.look(0) {
            b'N' => self.nested(st),
            b'Z' => self.local(st),
            b'S' if self.look(1) != b't' => {
                let s = self.substitution()?;
                if self.look(0) != b'I' {
                    return None;
                }
                let args = self.template_args(st.tag)?;
                st.templated = true;
                Some(self.add(Node::Template(s, args)))
            }
            _ => {
                let n = self.unscoped(st)?;
                if self.look(0) == b'I' {
                    self.subs.push(n);
                    let args = self.template_args(st.tag)?;
                    st.templated = true;
                    return Some(self.add(Node::Template(n, args)));
                }
                Some(n)
            }
        }
    }

    fn unscoped(&mut self, st: &mut Names) -> Option<Id> {
        let std = self.eat_str("St");
        // Clang's "L" on names with internal linkage.
        self.eat(b'L');
        let n = self.unqualified(st, None)?;
        Some(if std { self.add(Node::Std(n)) } else { n })
    }

    fn local(&mut self, st: &mut Names) -> Option<Id> {
        self.i += 1; // Z
        let e = self.encoding(false)?;
        if !self.eat(b'E') {
            return None;
        }
        if self.eat(b's') {
            self.discriminator();
            let s = self.name("string literal");
            return Some(self.add(Node::Local(e, s)));
        }
        if self.eat(b'd') {
            self.number();
            if !self.eat(b'_') {
                return None;
            }
            let n = self.full_name(st)?;
            return Some(self.add(Node::Local(e, n)));
        }
        let n = self.full_name(st)?;
        self.discriminator();
        Some(self.add(Node::Local(e, n)))
    }

    fn discriminator(&mut self) {
        if self.look(0) != b'_' {
            return;
        }
        let save = self.i;
        self.i += 1;
        if self.look(0).is_ascii_digit() {
            self.i += 1;
            return;
        }
        if self.eat(b'_') {
            let d = self.i;
            while self.look(0).is_ascii_digit() {
                self.i += 1;
            }
            if self.i > d && self.eat(b'_') {
                return;
            }
        }
        self.i = save;
    }

    fn nested(&mut self, st: &mut Names) -> Option<Id> {
        self.i += 1; // N
        st.cv = self.cv();
        st.refq = if self.eat(b'O') {
            Ref::R
        } else if self.eat(b'R') {
            Ref::L
        } else {
            Ref::None
        };
        let mut so_far: Option<Id> = None;
        let push = |p: &mut P, so_far: Option<Id>, n: Id| -> Id {
            match so_far {
                Some(q) => p.add(Node::Nested(q, n)),
                None => n,
            }
        };
        while !self.eat(b'E') {
            // Clang's "L" on internal names, inside nested names too.
            self.eat(b'L');
            if self.look(0) != b'I' {
                st.ctor_dtor_conversion = false;
                st.templated = false;
            }
            match self.look(0) {
                b'S' if self.look(1) == b't' => {
                    self.i += 2;
                    let n = self.unqualified(st, so_far)?;
                    let n = self.add(Node::Std(n));
                    so_far = Some(push(self, so_far, n));
                }
                b'S' => {
                    if so_far.is_some() {
                        return None;
                    }
                    let s = self.substitution_in_prefix()?;
                    so_far = Some(s);
                    continue;
                }
                b'I' => {
                    let q = so_far?;
                    let args = self.template_args(st.tag)?;
                    so_far = Some(self.add(Node::Template(q, args)));
                    st.templated = true;
                }
                b'T' => {
                    if so_far.is_some() {
                        return None;
                    }
                    so_far = Some(self.template_param()?);
                }
                b'D' if matches!(self.look(1), b't' | b'T') => {
                    if so_far.is_some() {
                        return None;
                    }
                    so_far = Some(self.decltype()?);
                }
                b'M' => {
                    // A closure's data member prefix.
                    self.i += 1;
                    continue;
                }
                _ => {
                    let n = self.unqualified(st, so_far)?;
                    so_far = Some(push(self, so_far, n));
                }
            }
            if self.look(0) != b'E' {
                self.subs.push(so_far?);
            }
        }
        so_far
    }

    fn substitution_in_prefix(&mut self) -> Option<Id> {
        // Sa, Sb, Ss, Si, So, Sd as the start of a longer name print in full.
        let c = self.look(1);
        let expanded = match c {
            b'a' => Some(("std::allocator", "allocator")),
            b'b' => Some(("std::basic_string", "basic_string")),
            b's' => Some((
                "std::basic_string<char, std::char_traits<char>, std::allocator<char>>",
                "basic_string",
            )),
            b'i' => Some((
                "std::basic_istream<char, std::char_traits<char>>",
                "basic_istream",
            )),
            b'o' => Some((
                "std::basic_ostream<char, std::char_traits<char>>",
                "basic_ostream",
            )),
            b'd' => Some((
                "std::basic_iostream<char, std::char_traits<char>>",
                "basic_iostream",
            )),
            _ => None,
        };
        if let Some((full, base)) = expanded {
            self.i += 2;
            let n = self.add(Node::Name(full.to_string()));
            let b = self.name(base);
            self.base_of.push((n, b));
            return Some(n);
        }
        self.substitution()
    }

    fn substitution(&mut self) -> Option<Id> {
        if !self.eat(b'S') {
            return None;
        }
        let special = match self.look(0) {
            b'a' => Some("std::allocator"),
            b'b' => Some("std::basic_string"),
            b's' => Some("std::string"),
            b'i' => Some("std::istream"),
            b'o' => Some("std::ostream"),
            b'd' => Some("std::iostream"),
            _ => None,
        };
        if let Some(s) = special {
            let base = match self.look(0) {
                b'a' => "allocator",
                b'b' => "basic_string",
                b's' => "basic_string",
                b'i' => "basic_istream",
                b'o' => "basic_ostream",
                _ => "basic_iostream",
            };
            self.i += 1;
            let n = self.name(s);
            let b = self.name(base);
            self.base_of.push((n, b));
            return Some(n);
        }
        let k = self.seq_id()?;
        self.subs.get(k).copied()
    }

    fn cv(&mut self) -> u8 {
        let mut q = 0;
        if self.eat(b'r') {
            q |= RESTRICT;
        }
        if self.eat(b'V') {
            q |= VOLATILE;
        }
        if self.eat(b'K') {
            q |= CONST;
        }
        q
    }

    fn source_name(&mut self) -> Option<Id> {
        let n = self.count()?;
        let end = self.i.checked_add(n)?;
        if end > self.s.len() || n == 0 {
            return None;
        }
        let t = std::str::from_utf8(&self.s[self.i..end]).ok()?;
        self.i = end;
        let t = if t.starts_with("_GLOBAL__N") {
            "(anonymous namespace)"
        } else {
            t
        };
        Some(self.name(t))
    }

    fn unqualified(&mut self, st: &mut Names, scope: Option<Id>) -> Option<Id> {
        let c = self.look(0);
        let n = if c.is_ascii_digit() {
            self.source_name()?
        } else if c == b'U' {
            match self.look(1) {
                b't' => {
                    self.i += 2;
                    let d = self.i;
                    while self.look(0).is_ascii_digit() {
                        self.i += 1;
                    }
                    let count = std::str::from_utf8(&self.s[d..self.i]).ok()?.to_string();
                    if !self.eat(b'_') {
                        return None;
                    }
                    self.add(Node::Unnamed(count))
                }
                b'l' => self.closure()?,
                _ => return None,
            }
        } else if c == b'C' || (c == b'D' && matches!(self.look(1), b'0'..=b'5')) {
            let dtor = c == b'D';
            self.i += 1;
            if !dtor && self.eat(b'I') {
                // An inheriting constructor names its base: CI1 <type>.
                if !matches!(self.look(0), b'1'..=b'5') {
                    return None;
                }
                self.i += 1;
                self.ty()?;
            } else {
                if !matches!(self.look(0), b'0'..=b'5') {
                    return None;
                }
                self.i += 1;
            }
            st.ctor_dtor_conversion = true;
            let of = scope?;
            self.add(Node::Ctor(of, dtor))
        } else if c == b'D' && c != 0 && self.look(1) == b'C' {
            // Structured bindings: DC <source-name>+ E
            self.i += 2;
            let mut names = Vec::new();
            while !self.eat(b'E') {
                let n = self.source_name()?;
                names.push(n);
            }
            let mut o = Out::new(self);
            o.s.push('[');
            for (k, n) in names.iter().enumerate() {
                if k > 0 {
                    o.s.push_str(", ");
                }
                o.print(*n);
            }
            o.s.push(']');
            let t = o.s;
            self.name(&t)
        } else if c.is_ascii_lowercase() {
            self.operator_name(st)?
        } else {
            return None;
        };
        // [abi:tag] after any name.
        let mut n = n;
        while self.look(0) == b'B' {
            self.i += 1;
            let t = self.count()?;
            let end = self.i.checked_add(t)?;
            if end > self.s.len() {
                return None;
            }
            let tag = std::str::from_utf8(&self.s[self.i..end]).ok()?.to_string();
            self.i = end;
            n = self.add(Node::Abi(n, tag));
        }
        Some(n)
    }

    fn operator_name(&mut self, st: &mut Names) -> Option<Id> {
        let code = [self.look(0), self.look(1)];
        if &code == b"cv" {
            self.i += 2;
            let saved = self.forwards;
            self.forwards = true;
            let t = self.ty()?;
            self.forwards = saved;
            st.ctor_dtor_conversion = true;
            return Some(self.add(Node::Conversion(t)));
        }
        if &code == b"li" {
            self.i += 2;
            let n = self.source_name()?;
            let mut o = Out::new(self);
            o.print(n);
            let t = format!("operator\"\" {}", o.s);
            return Some(self.name(&t));
        }
        if code[0] == b'v' && code[1].is_ascii_digit() {
            self.i += 2;
            let n = self.source_name()?;
            let mut o = Out::new(self);
            o.print(n);
            let t = format!("operator {}", o.s);
            return Some(self.name(&t));
        }
        let o = op(&code)?;
        self.i += 2;
        let t = op_name(o);
        Some(self.name(&t))
    }

    fn closure(&mut self) -> Option<Id> {
        self.i += 2; // Ul
                     // Explicit template parameters of a lambda are not read here.
        if self.look(0) == b'T' && matches!(self.look(1), b'y' | b'n' | b't' | b'p' | b'k') {
            return None;
        }
        let saved = self.lambda;
        self.lambda = true;
        let mut params = Vec::new();
        if self.eat(b'v') {
        } else {
            while self.look(0) != b'E' {
                if self.look(0) == 0 {
                    return None;
                }
                params.push(self.ty()?);
            }
        }
        self.lambda = saved;
        if !self.eat(b'E') {
            return None;
        }
        let d = self.i;
        while self.look(0).is_ascii_digit() {
            self.i += 1;
        }
        let count = std::str::from_utf8(&self.s[d..self.i]).ok()?.to_string();
        if !self.eat(b'_') {
            return None;
        }
        Some(self.add(Node::Closure(params, count)))
    }

    fn template_param(&mut self) -> Option<Id> {
        if !self.eat(b'T') {
            return None;
        }
        // TL<level>__ or TL<level>_<index>_ name an outer level's parameter;
        // read, but printing one gives no answer.
        if self.eat(b'L') {
            self.count()?;
            if !self.eat(b'_') {
                return None;
            }
            self.seq_id()?;
            return Some(self.add(Node::Unknown));
        }
        let k = self.seq_id()?;
        if self.lambda {
            return Some(self.name("auto"));
        }
        if let Some(&p) = self.params.get(k) {
            return Some(p);
        }
        if self.forwards || self.in_decl > 0 {
            self.uses_forward = true;
            return Some(self.add(Node::Forward(k)));
        }
        None
    }

    fn template_args(&mut self, tag: bool) -> Option<Vec<Id>> {
        if !self.eat(b'I') {
            return None;
        }
        if tag {
            self.params.clear();
        }
        let mut args = Vec::new();
        while !self.eat(b'E') {
            if self.look(0) == 0 {
                return None;
            }
            // A requires-clause: LLVM numbers substitutions after one in ways
            // not matched here, so such names are left unread.
            if self.look(0) == b'Q' {
                return None;
            }
            // A pack given with its parameter's declaration stays a plain
            // pack in the table, as in LLVM's demangler.
            let declared =
                self.look(0) == b'T' && matches!(self.look(1), b'y' | b'n' | b't' | b'p' | b'k');
            let a = self.template_arg()?;
            args.push(a);
            if tag {
                let entry = match &self.nodes[a] {
                    Node::Pack(items) if !declared => {
                        let items = items.clone();
                        self.add(Node::ParamPack(items))
                    }
                    _ => a,
                };
                self.params.push(entry);
            }
        }
        Some(args)
    }

    fn template_arg(&mut self) -> Option<Id> {
        match self.look(0) {
            b'X' => {
                self.i += 1;
                let e = self.expr()?;
                if !self.eat(b'E') {
                    return None;
                }
                Some(e)
            }
            b'J' => {
                self.i += 1;
                let mut a = Vec::new();
                while !self.eat(b'E') {
                    if self.look(0) == 0 {
                        return None;
                    }
                    a.push(self.template_arg()?);
                }
                Some(self.add(Node::Pack(a)))
            }
            b'L' => {
                if self.look(1) == b'Z' {
                    self.i += 2;
                    let e = self.encoding(false)?;
                    if !self.eat(b'E') {
                        return None;
                    }
                    return Some(e);
                }
                self.literal()
            }
            b'T' if matches!(self.look(1), b'y' | b'n' | b't' | b'p' | b'k') => {
                self.param_decl()?;
                self.template_arg()
            }
            _ => self.ty(),
        }
    }

    /// A template parameter's declaration, which LLVM doesn't print.
    fn param_decl(&mut self) -> Option<()> {
        self.in_decl += 1;
        let r = (|| {
            self.i += 1;
            match self.s.get(self.i).copied()? {
                b'y' => {
                    self.i += 1;
                }
                b'n' => {
                    self.i += 1;
                    self.ty()?;
                }
                b'k' => {
                    self.i += 1;
                    self.full_name(&mut Names::default())?;
                }
                b't' => {
                    self.i += 1;
                    while !self.eat(b'E') {
                        if self.look(0) != b'T' {
                            return None;
                        }
                        self.param_decl()?;
                    }
                }
                b'p' => {
                    self.i += 1;
                    if self.look(0) != b'T' {
                        return None;
                    }
                    self.param_decl()?;
                }
                _ => return None,
            }
            Some(())
        })();
        self.in_decl -= 1;
        r
    }

    fn decltype(&mut self) -> Option<Id> {
        self.i += 2; // Dt or DT
        let e = self.expr()?;
        if !self.eat(b'E') {
            return None;
        }
        Some(self.seq(
            vec![
                Piece::T("decltype(".into()),
                Piece::N(e),
                Piece::T(")".into()),
            ],
            prec::PRIMARY,
        ))
    }

    fn ty(&mut self) -> Option<Id> {
        self.depth += 1;
        if self.depth > 256 {
            return None;
        }
        let r = self.ty_inner();
        self.depth -= 1;
        r
    }

    fn ty_inner(&mut self) -> Option<Id> {
        let c = self.look(0);
        if let Some(b) = builtin(c) {
            self.i += 1;
            return Some(self.name(b));
        }
        let t = match c {
            b'D' => {
                let d = self.look(1);
                let named = match d {
                    b'd' => Some("decimal64"),
                    b'e' => Some("decimal128"),
                    b'f' => Some("decimal32"),
                    b'h' => Some("half"),
                    b'i' => Some("char32_t"),
                    b's' => Some("char16_t"),
                    b'u' => Some("char8_t"),
                    b'a' => Some("auto"),
                    b'c' => Some("decltype(auto)"),
                    b'n' => Some("std::nullptr_t"),
                    _ => None,
                };
                if let Some(n) = named {
                    self.i += 2;
                    return Some(self.name(n));
                }
                match d {
                    b'F' => {
                        self.i += 2;
                        let n = self.count()?;
                        let x = if self.eat(b'x') { "x" } else { "" };
                        if !self.eat(b'_') {
                            return None;
                        }
                        return Some(self.name(&format!("_Float{n}{x}")));
                    }
                    b'B' | b'U' => {
                        self.i += 2;
                        let n = self.count()?;
                        if !self.eat(b'_') {
                            return None;
                        }
                        let u = if d == b'U' { "unsigned " } else { "" };
                        return Some(self.name(&format!("{u}_BitInt({n})")));
                    }
                    b't' | b'T' => self.decltype()?,
                    b'p' => {
                        self.i += 2;
                        let t = self.ty()?;
                        self.add(Node::Expansion(t))
                    }
                    b'v' => {
                        self.i += 2;
                        let dim = if self.look(0).is_ascii_digit() {
                            let n = self.count()?;
                            n.to_string()
                        } else {
                            return None;
                        };
                        if !self.eat(b'_') {
                            return None;
                        }
                        let t = self.ty()?;
                        self.add(Node::Vector(t, dim))
                    }
                    b'o' | b'O' | b'w' | b'x' => self.function_type()?,
                    _ => return None,
                }
            }
            b'F' => self.function_type()?,
            b'A' => {
                self.i += 1;
                let dim = if self.look(0).is_ascii_digit() {
                    let n = self.count()?;
                    n.to_string()
                } else if self.look(0) == b'_' {
                    String::new()
                } else {
                    let e = self.expr()?;
                    let mut o = Out::new(self);
                    o.print(e);
                    if o.bad {
                        return None;
                    }
                    o.s
                };
                if !self.eat(b'_') {
                    return None;
                }
                let t = self.ty()?;
                self.add(Node::Array(t, dim))
            }
            b'M' => {
                self.i += 1;
                let class = self.ty()?;
                let member = self.ty()?;
                self.add(Node::PtrMem(class, member))
            }
            b'T' => {
                let p = self.template_param()?;
                if self.look(0) == b'I' {
                    self.subs.push(p);
                    let args = self.template_args(false)?;
                    let t = self.add(Node::Template(p, args));
                    self.subs.push(t);
                    return Some(t);
                }
                // A template parameter is a substitution candidate.
                self.subs.push(p);
                return Some(p);
            }
            b'P' => {
                self.i += 1;
                let t = self.ty()?;
                self.add(Node::Ptr(t))
            }
            b'R' | b'O' => {
                self.i += 1;
                let t = self.ty()?;
                self.add(Node::Ref(t, c == b'O'))
            }
            b'r' | b'V' | b'K' => {
                let q = self.cv();
                // A qualified function type is one type, one substitution.
                let after = (self.look(0), self.look(1));
                if after.0 == b'F'
                    || (after.0 == b'D' && matches!(after.1, b'o' | b'O' | b'w' | b'x'))
                {
                    let t = self.function_type()?;
                    if let Node::FnType { cv, .. } = &mut self.nodes[t] {
                        *cv |= q;
                    }
                    t
                } else {
                    let t = self.ty()?;
                    self.add(Node::Qual(t, q))
                }
            }
            b'U' => {
                if self.look(1) == b'l' || self.look(1) == b't' {
                    return self.class_type();
                }
                self.i += 1;
                let n = self.count()?;
                let end = self.i.checked_add(n)?;
                if end > self.s.len() {
                    return None;
                }
                let ext = std::str::from_utf8(&self.s[self.i..end]).ok()?.to_string();
                self.i = end;
                if self.look(0) == b'I' {
                    return None;
                }
                let t = self.ty()?;
                self.add(Node::VendorQual(t, ext))
            }
            b'u' => {
                self.i += 1;
                let n = self.source_name()?;
                if self.look(0) == b'I' {
                    // A vendor's type with arguments prints them in parentheses.
                    let args = self.template_args(false)?;
                    let mut v = vec![Piece::N(n), Piece::T("(".into())];
                    v.extend(Self::comma(&args));
                    v.push(Piece::T(")".into()));
                    self.seq(v, prec::PRIMARY)
                } else {
                    n
                }
            }
            b'S' => {
                if self.look(1) == b't' {
                    return self.class_type();
                }
                let s = self.substitution()?;
                if self.look(0) == b'I' {
                    let args = self.template_args(false)?;
                    let t = self.add(Node::Template(s, args));
                    self.subs.push(t);
                    return Some(t);
                }
                return Some(s);
            }
            b'N' | b'Z' | b'0'..=b'9' => return self.class_type(),
            _ => return None,
        };
        self.subs.push(t);
        Some(t)
    }

    fn class_type(&mut self) -> Option<Id> {
        let n = self.full_name(&mut Names::default())?;
        self.subs.push(n);
        Some(n)
    }

    fn function_type(&mut self) -> Option<Id> {
        let mut except = String::new();
        if self.eat_str("Do") {
            except = " noexcept".into();
        } else if self.eat_str("DO") {
            let e = self.expr()?;
            if !self.eat(b'E') {
                return None;
            }
            let mut o = Out::new(self);
            o.s.push_str(" noexcept(");
            o.print(e);
            o.s.push(')');
            except = o.s;
        } else if self.eat_str("Dw") {
            let mut ts = Vec::new();
            while !self.eat(b'E') {
                ts.push(self.ty()?);
            }
            let mut o = Out::new(self);
            o.s.push_str(" throw(");
            o.list(&ts);
            o.s.push(')');
            except = o.s;
        }
        self.eat_str("Dx");
        if !self.eat(b'F') {
            return None;
        }
        self.eat(b'Y');
        let ret = self.ty()?;
        let mut params = Vec::new();
        let mut refq = Ref::None;
        loop {
            if self.eat(b'E') {
                break;
            }
            if self.eat(b'v') {
                continue;
            }
            if self.look(0) == b'R' && self.look(1) == b'E' {
                self.i += 2;
                refq = Ref::L;
                break;
            }
            if self.look(0) == b'O' && self.look(1) == b'E' {
                self.i += 2;
                refq = Ref::R;
                break;
            }
            if self.look(0) == 0 {
                return None;
            }
            params.push(self.ty()?);
        }
        Some(self.add(Node::FnType {
            ret,
            params,
            cv: 0,
            refq,
            except,
        }))
    }

    fn literal(&mut self) -> Option<Id> {
        self.i += 1; // L
                     // An entity: L_Z <encoding> E, or LZ <encoding> E.
        if self.eat_str("_Z") || self.eat(b'Z') {
            let e = self.encoding(false)?;
            if !self.eat(b'E') {
                return None;
            }
            return Some(e);
        }
        let c = self.look(0);
        if c == b'b' && matches!(self.look(1), b'0' | b'1') && self.look(2) == b'E' {
            let v = if self.look(1) == b'1' {
                "true"
            } else {
                "false"
            };
            self.i += 3;
            return Some(self.add(Node::Expr(v.into(), prec::PRIMARY)));
        }
        if c == b'D' && self.look(1) == b'n' {
            self.i += 2;
            self.eat(b'0');
            if !self.eat(b'E') {
                return None;
            }
            return Some(self.add(Node::Expr("nullptr".into(), prec::PRIMARY)));
        }
        let suffix = match c {
            b'w' => Some("wchar_t"),
            b'c' => Some("char"),
            b'a' => Some("signed char"),
            b'h' => Some("unsigned char"),
            b's' => Some("short"),
            b't' => Some("unsigned short"),
            b'i' => Some(""),
            b'j' => Some("u"),
            b'l' => Some("l"),
            b'm' => Some("ul"),
            b'x' => Some("ll"),
            b'y' => Some("ull"),
            b'n' => Some("__int128"),
            b'o' => Some("unsigned __int128"),
            _ => None,
        };
        if let Some(t) = suffix {
            self.i += 1;
            let v = self.number()?;
            if !self.eat(b'E') {
                return None;
            }
            let s = if t.len() > 3 {
                format!("({t}){v}")
            } else {
                format!("{v}{t}")
            };
            let p = if v.starts_with('-') {
                prec::UNARY
            } else {
                prec::PRIMARY
            };
            return Some(self.add(Node::Expr(s, if t.len() > 3 { prec::CAST } else { p })));
        }
        if matches!(c, b'f' | b'd' | b'e' | b'A') {
            return None;
        }
        // An enum's value: (E)3
        let t = self.ty()?;
        let v = self.number()?;
        if !self.eat(b'E') {
            return None;
        }
        Some(self.seq(
            vec![Piece::T("(".into()), Piece::N(t), Piece::T(format!("){v}"))],
            prec::CAST,
        ))
    }

    fn expr(&mut self) -> Option<Id> {
        self.depth += 1;
        if self.depth > 256 {
            return None;
        }
        let r = self.expr_inner();
        self.depth -= 1;
        r
    }

    fn prec_of(&self, id: Id) -> u8 {
        match &self.nodes[id] {
            Node::Expr(_, p) | Node::Seq(_, p) => *p,
            _ => prec::PRIMARY,
        }
    }

    /// `id` as an operand where `p` is the operator's precedence: in
    /// parentheses when it binds less tightly (or as tightly, unless `strict`).
    fn operand(&self, id: Id, p: u8, strict: bool) -> Vec<Piece> {
        if self.prec_of(id) >= p + strict as u8 {
            vec![Piece::T("(".into()), Piece::N(id), Piece::T(")".into())]
        } else {
            vec![Piece::N(id)]
        }
    }

    fn seq(&mut self, pieces: Vec<Piece>, p: u8) -> Id {
        self.add(Node::Seq(pieces, p))
    }

    /// Expressions joined by ", ".
    fn comma(items: &[Id]) -> Vec<Piece> {
        let mut v = Vec::new();
        for (k, &x) in items.iter().enumerate() {
            if k > 0 {
                v.push(Piece::T(", ".into()));
            }
            v.push(Piece::N(x));
        }
        v
    }

    fn exprs_until_e(&mut self) -> Option<Vec<Id>> {
        let mut items = Vec::new();
        while !self.eat(b'E') {
            if self.look(0) == 0 {
                return None;
            }
            items.push(self.expr()?);
        }
        Some(items)
    }

    fn fp(&mut self) -> Option<Id> {
        self.cv();
        let n = if self.eat(b'_') {
            String::new()
        } else {
            let n = self.count()?;
            if !self.eat(b'_') {
                return None;
            }
            (n + 1).to_string()
        };
        Some(self.add(Node::Expr(format!("fp{n}"), prec::PRIMARY)))
    }

    fn expr_inner(&mut self) -> Option<Id> {
        use Piece::{N, T};
        let c = self.look(0);
        match c {
            b'L' => return self.literal(),
            b'T' => return self.template_param(),
            b'f' if self.look(1) == b'p' => {
                self.i += 2;
                if self.eat(b'T') {
                    return Some(self.add(Node::Expr("this".into(), prec::PRIMARY)));
                }
                return self.fp();
            }
            b'f' if self.look(1) == b'L' => {
                self.i += 2;
                self.count()?;
                if !self.eat(b'p') {
                    return None;
                }
                return self.fp();
            }
            b's' if self.look(1) == b'Z' => {
                self.i += 2;
                let t = if self.look(0) == b'T' {
                    self.template_param()?
                } else {
                    self.expr()?
                };
                // sizeof...(T) prints the whole pack.
                let e = self.add(Node::Expansion(t));
                return Some(self.seq(
                    vec![T("sizeof...(".into()), N(e), T(")".into())],
                    prec::PRIMARY,
                ));
            }
            b's' if self.look(1) == b'P' => {
                self.i += 2;
                let mut items = Vec::new();
                while !self.eat(b'E') {
                    if self.look(0) == 0 {
                        return None;
                    }
                    items.push(self.template_arg()?);
                }
                let mut v = vec![T("sizeof...(".into())];
                v.extend(Self::comma(&items));
                v.push(T(")".into()));
                return Some(self.seq(v, prec::PRIMARY));
            }
            b's' if self.look(1) == b'p' => {
                self.i += 2;
                let e = self.expr()?;
                return Some(self.add(Node::Expansion(e)));
            }
            b's' if self.look(1) == b'r' => return self.unresolved(),
            b's' if self.look(1) == b'o' => return None,
            b'd' if self.look(1) == b'n' => return self.unresolved_tail(None),
            b'o' if self.look(1) == b'n' => return self.unresolved_tail(None),
            b't' if self.look(1) == b'r' => {
                self.i += 2;
                return Some(self.add(Node::Expr("throw".into(), prec::PRIMARY)));
            }
            b't' if self.look(1) == b'w' => {
                self.i += 2;
                let e = self.expr()?;
                return Some(self.seq(vec![T("throw ".into()), N(e)], prec::UNARY));
            }
            b'n' if self.look(1) == b'x' => {
                self.i += 2;
                let e = self.expr()?;
                return Some(self.seq(
                    vec![T("noexcept (".into()), N(e), T(")".into())],
                    prec::UNARY,
                ));
            }
            b'i' if self.look(1) == b'l' => {
                self.i += 2;
                let items = self.exprs_until_e()?;
                let mut v = vec![T("{".into())];
                v.extend(Self::comma(&items));
                v.push(T("}".into()));
                return Some(self.seq(v, prec::PRIMARY));
            }
            b't' if self.look(1) == b'l' => {
                self.i += 2;
                let t = self.ty()?;
                let items = self.exprs_until_e()?;
                let mut v = vec![N(t), T("{".into())];
                v.extend(Self::comma(&items));
                v.push(T("}".into()));
                return Some(self.seq(v, prec::POSTFIX));
            }
            b'g' if self.look(1) == b's' => {
                self.i += 2;
                let e = self.expr()?;
                let p = self.prec_of(e);
                return Some(self.seq(vec![T("::".into()), N(e)], p));
            }
            _ => {}
        }
        if c.is_ascii_digit() {
            return self.unresolved_tail(None);
        }
        let code = [self.look(0), self.look(1)];
        let o = *op(&code)?;
        self.i += 2;
        let (_, kind, sym, p) = o;
        let v: Vec<Piece> = match kind {
            Kind::Binary => {
                let l = self.expr()?;
                let r = self.expr()?;
                let assign = p == prec::ASSIGN;
                let mut v = self.operand(l, if assign { prec::ORIF } else { p }, !assign);
                v.push(T(if sym == "," {
                    ", ".into()
                } else {
                    format!(" {sym} ")
                }));
                v.extend(self.operand(r, p, assign));
                if sym == ">" || sym == ">>" {
                    v.insert(0, T("(".into()));
                    v.push(T(")".into()));
                }
                v
            }
            Kind::Prefix => {
                let e = self.expr()?;
                let mut v = vec![T(sym.into())];
                v.extend(self.operand(e, p, false));
                v
            }
            Kind::Postfix => {
                if self.eat(b'_') {
                    let e = self.expr()?;
                    let mut v = vec![T(sym.into())];
                    v.extend(self.operand(e, prec::UNARY, false));
                    return Some(self.seq(v, prec::UNARY));
                }
                let e = self.expr()?;
                let mut v = self.operand(e, p, true);
                v.push(T(sym.into()));
                v
            }
            Kind::Array => {
                let l = self.expr()?;
                let r = self.expr()?;
                let mut v = self.operand(l, p, true);
                v.extend([T("[".into()), N(r), T("]".into())]);
                v
            }
            Kind::Member => {
                let l = self.expr()?;
                let r = self.expr()?;
                let mut v = self.operand(l, p, true);
                v.push(T(sym.into()));
                v.extend(self.operand(r, p, false));
                v
            }
            Kind::Call => {
                let f = self.expr()?;
                let args = self.exprs_until_e()?;
                let mut v = vec![N(f), T("(".into())];
                v.extend(Self::comma(&args));
                v.push(T(")".into()));
                v
            }
            Kind::CCast => {
                let t = self.ty()?;
                let args = if self.eat(b'_') {
                    self.exprs_until_e()?
                } else {
                    vec![self.expr()?]
                };
                let mut v = vec![T("(".into()), N(t), T(")(".into())];
                v.extend(Self::comma(&args));
                v.push(T(")".into()));
                v
            }
            Kind::NamedCast => {
                let t = self.ty()?;
                let e = self.expr()?;
                vec![
                    T(format!("{sym}<")),
                    N(t),
                    T(">(".into()),
                    N(e),
                    T(")".into()),
                ]
            }
            Kind::Cond => {
                let a = self.expr()?;
                let b = self.expr()?;
                let c2 = self.expr()?;
                let mut v = self.operand(a, p, false);
                v.push(T(" ? ".into()));
                v.extend(self.operand(b, prec::COMMA, false));
                v.push(T(" : ".into()));
                v.extend(self.operand(c2, prec::ASSIGN, false));
                v
            }
            Kind::OfIdOp => {
                let is_type = matches!(&code, b"st" | b"at" | b"ti");
                let e = if is_type { self.ty()? } else { self.expr()? };
                vec![T(format!("{}(", sym.trim_end())), N(e), T(")".into())]
            }
            Kind::Del => {
                let e = self.expr()?;
                let mut v = vec![T(format!("{sym} "))];
                v.extend(self.operand(e, p, false));
                v
            }
            Kind::New | Kind::NameOnly => return None,
        };
        Some(self.seq(v, p))
    }

    /// `sr` names: a scope, then names in it.
    fn unresolved(&mut self) -> Option<Id> {
        self.i += 2; // sr
        let mut scope: Vec<Piece>;
        if self.eat(b'N') {
            let first = self.unresolved_type()?;
            let mut head = first;
            if self.look(0) == b'I' {
                let args = self.template_args(false)?;
                head = self.add(Node::Template(first, args));
            }
            scope = vec![Piece::N(head)];
            while !self.eat(b'E') {
                let n = self.simple_id()?;
                scope.extend([Piece::T("::".into()), Piece::N(n)]);
            }
        } else if self.look(0).is_ascii_digit() {
            scope = Vec::new();
            loop {
                let n = self.simple_id()?;
                if !scope.is_empty() {
                    scope.push(Piece::T("::".into()));
                }
                scope.push(Piece::N(n));
                if self.eat(b'E') {
                    break;
                }
            }
        } else {
            let t = self.unresolved_type()?;
            let mut head = t;
            if self.look(0) == b'I' {
                let args = self.template_args(false)?;
                head = self.add(Node::Template(t, args));
            }
            scope = vec![Piece::N(head)];
        }
        self.unresolved_tail(Some(scope))
    }

    /// `<unresolved-type>`: a template parameter, a decltype or a
    /// substitution; the first two become substitutions themselves.
    fn unresolved_type(&mut self) -> Option<Id> {
        match self.look(0) {
            b'T' => {
                let t = self.template_param()?;
                self.subs.push(t);
                Some(t)
            }
            b'D' => {
                let t = self.decltype()?;
                self.subs.push(t);
                Some(t)
            }
            _ => self.substitution(),
        }
    }

    fn simple_id(&mut self) -> Option<Id> {
        let n = self.source_name()?;
        if self.look(0) == b'I' {
            let args = self.template_args(false)?;
            return Some(self.add(Node::Template(n, args)));
        }
        Some(n)
    }

    fn unresolved_tail(&mut self, scope: Option<Vec<Piece>>) -> Option<Id> {
        let name = if self.look(0) == b'o' && self.look(1) == b'n' {
            self.i += 2;
            let n = self.operator_name(&mut Names::default())?;
            if self.look(0) == b'I' {
                let args = self.template_args(false)?;
                self.add(Node::Template(n, args))
            } else {
                n
            }
        } else if self.look(0) == b'd' && self.look(1) == b'n' {
            self.i += 2;
            let t = if self.look(0).is_ascii_digit() {
                self.simple_id()?
            } else {
                self.unresolved_type()?
            };
            self.seq(vec![Piece::T("~".into()), Piece::N(t)], prec::PRIMARY)
        } else {
            self.simple_id()?
        };
        let mut v = scope.map(|mut sc| {
            sc.push(Piece::T("::".into()));
            sc
        });
        Some(match v.take() {
            Some(mut sc) => {
                sc.push(Piece::N(name));
                self.seq(sc, prec::PRIMARY)
            }
            None => name,
        })
    }
}

#[derive(Clone)]
enum Piece {
    T(String),
    N(Id),
}

#[derive(Default)]
struct Names {
    /// Reading the name of the thing mangled, whose template arguments
    /// `T_` names; not a class named inside a type.
    tag: bool,
    cv: u8,
    refq: Ref,
    templated: bool,
    ctor_dtor_conversion: bool,
}

fn builtin(c: u8) -> Option<&'static str> {
    Some(match c {
        b'v' => "void",
        b'w' => "wchar_t",
        b'b' => "bool",
        b'c' => "char",
        b'a' => "signed char",
        b'h' => "unsigned char",
        b's' => "short",
        b't' => "unsigned short",
        b'i' => "int",
        b'j' => "unsigned int",
        b'l' => "long",
        b'm' => "unsigned long",
        b'x' => "long long",
        b'y' => "unsigned long long",
        b'n' => "__int128",
        b'o' => "unsigned __int128",
        b'f' => "float",
        b'd' => "double",
        b'e' => "long double",
        b'g' => "__float128",
        b'z' => "...",
        _ => return None,
    })
}

// ---- printing ----

struct Out<'p, 'a> {
    p: &'p P<'a>,
    s: String,
    /// Which element of a parameter pack is printed, and how many it has:
    /// set by the first pack met, as LLVM's demangler does.
    pack_idx: Cell<Option<usize>>,
    pack_max: Cell<Option<usize>>,
    depth: u32,
    bad: bool,
}

impl<'p, 'a> Out<'p, 'a> {
    fn new(p: &'p P<'a>) -> Self {
        Out {
            p,
            s: String::new(),
            pack_idx: Cell::new(None),
            pack_max: Cell::new(None),
            depth: 0,
            bad: false,
        }
    }

    /// A parameter pack met outside an expansion starts one at its first
    /// element, as LLVM's demangler does; the element now printed.
    fn pack_element(&self, items: &[Id]) -> Option<Id> {
        if self.pack_max.get().is_none() {
            self.pack_max.set(Some(items.len()));
            self.pack_idx.set(Some(0));
        }
        items.get(self.pack_idx.get().unwrap_or(0)).copied()
    }

    /// Follow forward references to what they name.
    fn resolve(&self, mut id: Id) -> Id {
        for _ in 0..64 {
            match &self.p.nodes[id] {
                Node::Forward(k) => match self.p.params.get(*k) {
                    Some(&t) if t != id => id = t,
                    _ => return id,
                },
                Node::ParamPack(items) => match self.pack_element(items) {
                    Some(t) => id = t,
                    None => return id,
                },
                _ => return id,
            }
        }
        id
    }

    fn rhs(&self, id: Id) -> bool {
        let id = self.resolve(id);
        match &self.p.nodes[id] {
            Node::Array(..) | Node::FnType { .. } | Node::Encoding { .. } => true,
            Node::Ptr(t) | Node::Ref(t, _) | Node::Qual(t, _) => self.rhs(*t),
            Node::PtrMem(_, m) => self.rhs(*m),
            Node::Pack(items) if items.len() == 1 => self.rhs(items[0]),
            Node::ParamPack(items) => self.pack_element(items).is_some_and(|x| self.rhs(x)),
            Node::Expansion(t) => self.rhs(*t),
            _ => false,
        }
    }
    fn array(&self, id: Id) -> bool {
        let id = self.resolve(id);
        match &self.p.nodes[id] {
            Node::Array(..) => true,
            Node::Qual(t, _) => self.array(*t),
            Node::Pack(items) if items.len() == 1 => self.array(items[0]),
            Node::ParamPack(items) => self.pack_element(items).is_some_and(|x| self.array(x)),
            _ => false,
        }
    }
    fn function(&self, id: Id) -> bool {
        let id = self.resolve(id);
        match &self.p.nodes[id] {
            Node::FnType { .. } => true,
            Node::Qual(t, _) => self.function(*t),
            Node::Pack(items) if items.len() == 1 => self.function(items[0]),
            Node::ParamPack(items) => self.pack_element(items).is_some_and(|x| self.function(x)),
            _ => false,
        }
    }

    fn print(&mut self, id: Id) {
        self.left(id);
        self.right(id);
    }

    fn list(&mut self, ids: &[Id]) {
        let mut first = true;
        for &x in ids {
            let mark = self.s.len();
            if !first {
                self.s.push_str(", ");
            }
            let after = self.s.len();
            self.print(x);
            if self.s.len() == after {
                // An empty pack: no comma for it either.
                self.s.truncate(mark);
            } else {
                first = false;
            }
        }
    }

    fn quals(&mut self, q: u8) {
        if q & CONST != 0 {
            self.s.push_str(" const");
        }
        if q & VOLATILE != 0 {
            self.s.push_str(" volatile");
        }
        if q & RESTRICT != 0 {
            self.s.push_str(" restrict");
        }
    }

    fn left(&mut self, id: Id) {
        self.depth += 1;
        if self.depth > 512 || self.s.len() > 1 << 16 {
            self.bad = true;
            self.depth -= 1;
            return;
        }
        let nodes = &self.p.nodes;
        match &nodes[id] {
            Node::Name(s) => self.s.push_str(s),
            Node::Expr(s, _) => self.s.push_str(s),
            Node::Std(n) => {
                self.s.push_str("std::");
                self.print(*n);
            }
            Node::Nested(q, n) => {
                self.print(*q);
                self.s.push_str("::");
                self.print(*n);
            }
            Node::Local(e, n) => {
                self.print(*e);
                self.s.push_str("::");
                self.print(*n);
            }
            Node::Template(n, args) => {
                let args = args.clone();
                self.print(*n);
                self.s.push('<');
                self.list(&args);
                self.s.push('>');
            }
            Node::Abi(n, tag) => {
                let tag = tag.clone();
                self.print(*n);
                let _ = write!(self.s, "[abi:{tag}]");
            }
            Node::Ctor(of, dtor) => {
                if *dtor {
                    self.s.push('~');
                }
                let b = self.base_name(*of);
                self.s.push_str(&b);
            }
            Node::Special(what, n) => {
                self.s.push_str(what);
                self.print(*n);
            }
            Node::CtorVtable(a, b) => {
                self.s.push_str("construction vtable for ");
                self.print(*a);
                self.s.push_str("-in-");
                self.print(*b);
            }
            Node::Encoding { ret, name, .. } => {
                if let Some(r) = ret {
                    self.left(*r);
                    if !self.rhs(*r) {
                        self.s.push(' ');
                    }
                }
                self.print(*name);
            }
            Node::Clone(e, suffix) => {
                let suffix = suffix.clone();
                self.print(*e);
                let _ = write!(self.s, " ({suffix})");
            }
            Node::FnType { ret, .. } => {
                self.left(*ret);
                self.s.push(' ');
            }
            Node::Ptr(t) => {
                let t = *t;
                let r = self.resolve(t);
                self.left(r);
                if self.array(r) {
                    self.s.push(' ');
                }
                if self.array(r) || self.function(r) {
                    self.s.push('(');
                }
                self.s.push('*');
            }
            Node::Ref(..) => {
                let (t, rv) = self.collapse(id);
                self.left(t);
                if self.array(t) {
                    self.s.push(' ');
                }
                if self.array(t) || self.function(t) {
                    self.s.push('(');
                }
                self.s.push_str(if rv { "&&" } else { "&" });
            }
            Node::Qual(t, q) => {
                let q = *q;
                self.left(*t);
                self.quals(q);
            }
            Node::VendorQual(t, ext) => {
                let ext = ext.clone();
                self.print(*t);
                self.s.push(' ');
                self.s.push_str(&ext);
            }
            Node::Array(t, _) => self.left(*t),
            Node::PtrMem(class, member) => {
                let (class, member) = (*class, *member);
                self.left(member);
                if self.array(member) || self.function(member) {
                    self.s.push('(');
                } else {
                    self.s.push(' ');
                }
                self.print(class);
                self.s.push_str("::*");
            }
            Node::Vector(t, dim) => {
                let dim = dim.clone();
                self.print(*t);
                let _ = write!(self.s, " vector[{dim}]");
            }
            Node::Pack(items) => {
                let items = items.clone();
                self.list(&items);
            }
            Node::ParamPack(items) => {
                if let Some(x) = self.pack_element(&items.clone()) {
                    self.left(x);
                }
            }
            Node::Seq(pieces, _) => {
                for piece in pieces.clone() {
                    match piece {
                        Piece::T(t) => self.s.push_str(&t),
                        Piece::N(n) => self.print(n),
                    }
                }
            }
            Node::Expansion(t) => {
                // Print the child once: a parameter pack inside it says how
                // many elements there are; then print it for each of the rest.
                let t = *t;
                let saved = (self.pack_idx.take(), self.pack_max.take());
                let mark = self.s.len();
                self.print(t);
                match self.pack_max.get() {
                    None => self.s.push_str("..."),
                    Some(0) => self.s.truncate(mark),
                    Some(n) => {
                        for k in 1..n {
                            self.s.push_str(", ");
                            self.pack_idx.set(Some(k));
                            self.print(t);
                        }
                    }
                }
                self.pack_idx.set(saved.0);
                self.pack_max.set(saved.1);
            }
            Node::Closure(params, count) => {
                let (params, count) = (params.clone(), count.clone());
                let _ = write!(self.s, "'lambda{count}'(");
                self.list(&params);
                self.s.push(')');
            }
            Node::Unnamed(count) => {
                let _ = write!(self.s, "'unnamed{count}'");
            }
            Node::Conversion(t) => {
                self.s.push_str("operator ");
                self.print(*t);
            }
            Node::Forward(k) => match self.p.params.get(*k) {
                Some(&t) if t != id => self.left(t),
                _ => self.bad = true,
            },
            Node::Unknown => self.bad = true,
        }
        self.depth -= 1;
    }

    fn right(&mut self, id: Id) {
        self.depth += 1;
        if self.depth > 512 {
            self.bad = true;
            self.depth -= 1;
            return;
        }
        let nodes = &self.p.nodes;
        match &nodes[id] {
            Node::Encoding {
                ret,
                params,
                cv,
                refq,
                ..
            } => {
                let (ret, params, cv, refq) = (*ret, params.clone(), *cv, *refq);
                self.s.push('(');
                self.list(&params);
                self.s.push(')');
                if let Some(r) = ret {
                    self.right(r);
                }
                self.quals(cv);
                match refq {
                    Ref::L => self.s.push_str(" &"),
                    Ref::R => self.s.push_str(" &&"),
                    Ref::None => {}
                }
            }
            Node::FnType {
                ret,
                params,
                cv,
                refq,
                except,
            } => {
                let (ret, params, cv, refq, except) =
                    (*ret, params.clone(), *cv, *refq, except.clone());
                self.s.push('(');
                self.list(&params);
                self.s.push(')');
                self.right(ret);
                self.quals(cv);
                match refq {
                    Ref::L => self.s.push_str(" &"),
                    Ref::R => self.s.push_str(" &&"),
                    Ref::None => {}
                }
                self.s.push_str(&except);
            }
            Node::Ptr(t) => {
                let r = self.resolve(*t);
                if self.array(r) || self.function(r) {
                    self.s.push(')');
                }
                self.right(r);
            }
            Node::Ref(..) => {
                let (t, _) = self.collapse(id);
                if self.array(t) || self.function(t) {
                    self.s.push(')');
                }
                self.right(t);
            }
            Node::Qual(t, _) => self.right(*t),
            Node::Array(t, dim) => {
                let (t, dim) = (*t, dim.clone());
                if !self.s.ends_with(']') {
                    self.s.push(' ');
                }
                let _ = write!(self.s, "[{dim}]");
                self.right(t);
            }
            Node::PtrMem(_, member) => {
                let member = *member;
                if self.array(member) || self.function(member) {
                    self.s.push(')');
                }
                self.right(member);
            }
            Node::ParamPack(items) => {
                if let Some(x) = self.pack_element(&items.clone()) {
                    self.right(x);
                }
            }
            Node::Forward(k) => {
                if let Some(&t) = self.p.params.get(*k) {
                    if t != id {
                        self.right(t);
                    }
                }
            }
            _ => {}
        }
        self.depth -= 1;
    }

    /// References to references collapse: & wins over &&.
    fn collapse(&self, id: Id) -> (Id, bool) {
        let mut rv = true;
        let mut cur = id;
        for _ in 0..64 {
            let r = self.resolve(cur);
            match &self.p.nodes[r] {
                Node::Ref(t, r2) => {
                    rv &= *r2;
                    cur = *t;
                }
                _ => return (r, rv),
            }
        }
        (cur, rv)
    }

    /// The name constructors and destructors take from their class.
    fn base_name(&self, id: Id) -> String {
        let id = self.resolve(id);
        if let Some(&(_, b)) = self.p.base_of.iter().find(|(n, _)| *n == id) {
            if let Node::Name(s) = &self.p.nodes[b] {
                return s.clone();
            }
        }
        match &self.p.nodes[id] {
            Node::Name(s) => s.clone(),
            Node::Nested(_, n) | Node::Std(n) | Node::Template(n, _) | Node::Abi(n, _) => {
                self.base_name(*n)
            }
            _ => {
                let mut o = Out::new(self.p);
                o.print(id);
                o.s
            }
        }
    }
}
