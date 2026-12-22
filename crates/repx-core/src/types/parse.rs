//! Reading C declarations: a lexer, a small preprocessor and a declaration
//! parser. A declaration that can't be read is skipped and reported; nothing
//! here panics on bad input.

use super::{Decl, Field, Measuring, Param, Prim, Problem, Proto, Record, Type, Types, MAX_DEPTH};
use std::collections::{BTreeSet, HashMap};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Pack {
    Push(Option<u32>),
    Pop,
    Set(Option<u32>),
}

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Id(String),
    /// Value, and whether C gives it an unsigned or 64-bit type.
    Num(i128, bool, bool),
    Float,
    Str,
    Chr(i128),
    P(&'static str),
    Pack(Pack),
}

#[derive(Clone, Debug)]
struct Token {
    tok: Tok,
    line: u32,
    /// First on its line: a `#` here starts a directive.
    first: bool,
    /// Whitespace comes before it.
    gap: bool,
}

const PUNCT: [&str; 48] = [
    "...", "<<=", ">>=", "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "+=",
    "-=", "*=", "/=", "%=", "&=", "|=", "^=", "##", "{", "}", "[", "]", "(", ")", ";", ":", ",",
    ".", "*", "&", "+", "-", "~", "!", "/", "%", "^", "|", "?", "=", "<", ">", "#",
];

/// More tokens than this from macro expansion stops expanding.
const MAX_EXPANDED: usize = 4_000_000;
const MAX_PROBLEMS: usize = 500;

fn lex(src: &str) -> Vec<Token> {
    let b = src.as_bytes();
    let mut out = Vec::new();
    let (mut i, mut line, mut first, mut gap) = (0usize, 1u32, true, true);
    let at = |k: usize| b.get(k).copied().unwrap_or(0);
    while i < b.len() {
        let c = b[i];
        if c == b'\n' {
            (line, first, gap) = (line + 1, true, true);
            i += 1;
            continue;
        }
        if c == b'\\' && (at(i + 1) == b'\n' || (at(i + 1) == b'\r' && at(i + 2) == b'\n')) {
            line += 1;
            i += if at(i + 1) == b'\n' { 2 } else { 3 };
            gap = true;
            continue;
        }
        if c.is_ascii_whitespace() {
            (i, gap) = (i + 1, true);
            continue;
        }
        if c == b'/' && at(i + 1) == b'/' {
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && at(i + 1) == b'*' {
            i += 2;
            while i < b.len() && !(b[i] == b'*' && at(i + 1) == b'/') {
                line += (b[i] == b'\n') as u32;
                i += 1;
            }
            (i, gap) = (i + 2, true);
            continue;
        }
        let start = i;
        let tok = if c.is_ascii_alphabetic() || c == b'_' || c == b'$' || c >= 0x80 {
            while i < b.len()
                && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$' || b[i] >= 0x80)
            {
                i += 1;
            }
            let word = String::from_utf8_lossy(&b[start..i]).into_owned();
            let prefix = matches!(word.as_str(), "L" | "u" | "U" | "u8");
            if prefix && matches!(at(i), b'"' | b'\'') {
                quoted(b, &mut i, &mut line)
            } else {
                Tok::Id(word)
            }
        } else if c.is_ascii_digit() || (c == b'.' && at(i + 1).is_ascii_digit()) {
            while i < b.len()
                && (b[i].is_ascii_alphanumeric()
                    || b[i] == b'.'
                    || b[i] == b'_'
                    || (matches!(b[i], b'+' | b'-')
                        && matches!(b[i - 1], b'e' | b'E' | b'p' | b'P')))
            {
                i += 1;
            }
            number(&String::from_utf8_lossy(&b[start..i]))
        } else if c == b'"' || c == b'\'' {
            quoted(b, &mut i, &mut line)
        } else if let Some(p) = PUNCT.iter().find(|p| b[i..].starts_with(p.as_bytes())) {
            i += p.len();
            Tok::P(p)
        } else {
            i += 1;
            gap = true;
            continue;
        };
        out.push(Token {
            tok,
            line,
            first,
            gap,
        });
        (first, gap) = (false, false);
    }
    out
}

/// A string or character literal starting at the quote at `b[*i]`.
fn quoted(b: &[u8], i: &mut usize, line: &mut u32) -> Tok {
    let q = b[*i];
    *i += 1;
    let mut value: i128 = 0;
    while *i < b.len() && b[*i] != q && b[*i] != b'\n' {
        let mut c = b[*i] as i128;
        *i += 1;
        if c == b'\\' as i128 && *i < b.len() {
            let e = b[*i];
            *i += 1;
            c = match e {
                b'n' => 10,
                b't' => 9,
                b'r' => 13,
                b'a' => 7,
                b'b' => 8,
                b'f' => 12,
                b'v' => 11,
                b'x' => {
                    let mut v = 0i128;
                    while *i < b.len() && b[*i].is_ascii_hexdigit() {
                        v = (v << 4 | (b[*i] as char).to_digit(16).unwrap_or(0) as i128)
                            & 0xffff_ffff;
                        *i += 1;
                    }
                    v
                }
                b'0'..=b'7' => {
                    let mut v = (e - b'0') as i128;
                    for _ in 0..2 {
                        match b.get(*i) {
                            Some(d @ b'0'..=b'7') => {
                                v = v * 8 + (d - b'0') as i128;
                                *i += 1;
                            }
                            _ => break,
                        }
                    }
                    v
                }
                b'\n' => {
                    *line += 1;
                    continue;
                }
                e => e as i128,
            };
        }
        value = (value << 8 | (c & 0xff)) & 0xffff_ffff;
    }
    *i += 1;
    if q == b'"' {
        Tok::Str
    } else {
        // A one-character constant has type int: 'ÿ' is negative where char
        // is signed, which this doesn't try to know.
        Tok::Chr(value)
    }
}

fn number(s: &str) -> Tok {
    let low = s.to_ascii_lowercase();
    let hex = low.starts_with("0x");
    let bin = low.starts_with("0b");
    if (!hex && (low.contains('.') || low.contains('e'))) || (hex && low.contains('p')) {
        return Tok::Float;
    }
    let digits = low.trim_end_matches(['u', 'l']);
    let suffix = &low[digits.len()..];
    let (radix, body) = if hex {
        (16, &digits[2..])
    } else if bin {
        (2, &digits[2..])
    } else if digits.len() > 1 && digits.starts_with('0') {
        (8, &digits[1..])
    } else {
        (10, digits)
    };
    let body = body.replace('\'', "");
    let Ok(v) = u128::from_str_radix(&body, radix) else {
        return Tok::Float;
    };
    let unsigned = suffix.contains('u');
    let long = suffix.contains('l');
    // An unsuffixed constant that doesn't fit int has a wider type: unsigned
    // first for hex and octal.
    let (unsigned, long) = match (unsigned, long) {
        (u, false) if v <= i32::MAX as u128 => (u, false),
        (false, false) if radix != 10 && v <= u32::MAX as u128 => (true, false),
        (true, false) if v <= u32::MAX as u128 => (true, false),
        (u, _) if v <= i64::MAX as u128 => (u, true),
        _ => (true, true),
    };
    Tok::Num(v as i128, unsigned, long)
}

// ---- the preprocessor ----

enum Macro {
    Object(Vec<Tok>),
    Function,
}

struct Cond {
    active: bool,
    taken: bool,
    outer: bool,
}

struct Pre<'t> {
    lib: &'t Types,
    macros: HashMap<String, Macro>,
    conds: Vec<Cond>,
    out: Vec<Token>,
    includes: usize,
    problems: Vec<Problem>,
    expanded: usize,
}

impl Pre<'_> {
    fn active(&self) -> bool {
        self.conds.last().map_or(true, |c| c.active)
    }

    fn run(&mut self, toks: Vec<Token>) {
        let mut i = 0;
        while i < toks.len() {
            if toks[i].first && toks[i].tok == Tok::P("#") {
                let end = (i + 1..toks.len())
                    .find(|&k| toks[k].first)
                    .unwrap_or(toks.len());
                self.directive(&toks[i + 1..end], toks[i].line);
                i = end;
                continue;
            }
            if self.active() {
                let mut hide = Vec::new();
                let t = toks[i].clone();
                let mut out = std::mem::take(&mut self.out);
                self.expand(t, &mut hide, &mut out, 0);
                self.out = out;
            }
            i += 1;
        }
        if !self.conds.is_empty() {
            self.problem(0, "an #if has no #endif".into());
        }
    }

    fn problem(&mut self, line: u32, text: String) {
        if self.problems.len() < MAX_PROBLEMS {
            self.problems.push(Problem { line, text });
        }
    }

    fn expand(&mut self, t: Token, hide: &mut Vec<String>, out: &mut Vec<Token>, depth: u32) {
        if let Tok::Id(n) = &t.tok {
            if let Some(Macro::Object(body)) = self.macros.get(n) {
                if !hide.contains(n) && depth < MAX_DEPTH && self.expanded < MAX_EXPANDED {
                    let body = body.clone();
                    self.expanded += body.len();
                    if self.expanded >= MAX_EXPANDED {
                        self.problem(t.line, "macros expand too far; stopped expanding".into());
                    }
                    hide.push(n.clone());
                    for (k, b) in body.into_iter().enumerate() {
                        let tok = Token {
                            tok: b,
                            line: t.line,
                            first: false,
                            gap: if k == 0 { t.gap } else { true },
                        };
                        self.expand(tok, hide, out, depth + 1);
                    }
                    hide.pop();
                    return;
                }
            }
        }
        out.push(t);
    }

    fn directive(&mut self, line: &[Token], at: u32) {
        let Some(first) = line.first() else { return };
        let name = match &first.tok {
            Tok::Id(n) => n.as_str(),
            _ => return,
        };
        let active = self.active();
        let word = |k: usize| match line.get(k).map(|t| &t.tok) {
            Some(Tok::Id(n)) => Some(n.clone()),
            _ => None,
        };
        match name {
            "if" => {
                let v = active && self.truth(&line[1..], at);
                self.conds.push(Cond {
                    active: v,
                    taken: v,
                    outer: active,
                });
            }
            "ifdef" | "ifndef" => {
                let defined = word(1).is_some_and(|n| self.macros.contains_key(&n));
                let v = active && defined == (name == "ifdef");
                self.conds.push(Cond {
                    active: v,
                    taken: v,
                    outer: active,
                });
            }
            "elif" | "elifdef" | "elifndef" => {
                let Some(c) = self.conds.last() else {
                    return self.problem(at, format!("#{name} without #if"));
                };
                let (outer, taken) = (c.outer, c.taken);
                let v = outer
                    && !taken
                    && match name {
                        "elif" => self.truth(&line[1..], at),
                        n => {
                            word(1).is_some_and(|m| self.macros.contains_key(&m))
                                == (n == "elifdef")
                        }
                    };
                if let Some(c) = self.conds.last_mut() {
                    c.active = v;
                    c.taken |= v;
                }
            }
            "else" => match self.conds.last_mut() {
                Some(c) => {
                    c.active = c.outer && !c.taken;
                    c.taken = true;
                }
                None => self.problem(at, "#else without #if".into()),
            },
            "endif" => {
                if self.conds.pop().is_none() {
                    self.problem(at, "#endif without #if".into());
                }
            }
            _ if !active => {}
            "define" => {
                let Some(n) = word(1) else { return };
                let m = match line.get(2) {
                    Some(t) if t.tok == Tok::P("(") && !t.gap => Macro::Function,
                    _ => Macro::Object(line.iter().skip(2).map(|t| t.tok.clone()).collect()),
                };
                self.macros.insert(n, m);
            }
            "undef" => {
                if let Some(n) = word(1) {
                    self.macros.remove(&n);
                }
            }
            "include" | "include_next" | "import" => self.includes += 1,
            "pragma" if word(1).as_deref() == Some("pack") => {
                let args: Vec<&Tok> = line
                    .iter()
                    .skip(3)
                    .map(|t| &t.tok)
                    .take_while(|t| **t != Tok::P(")"))
                    .filter(|t| **t != Tok::P(","))
                    .collect();
                let n = args.iter().rev().find_map(|t| match t {
                    Tok::Num(v, ..) if (1..=65536).contains(v) => Some(*v as u32),
                    _ => None,
                });
                let op = match args.first() {
                    None => Pack::Set(None),
                    Some(Tok::Id(w)) if w == "push" => Pack::Push(n),
                    Some(Tok::Id(w)) if w == "pop" => Pack::Pop,
                    Some(Tok::Num(..)) => Pack::Set(n),
                    _ => return,
                };
                self.out.push(Token {
                    tok: Tok::Pack(op),
                    line: at,
                    first: false,
                    gap: true,
                });
            }
            _ => {}
        }
    }

    /// An `#if` condition.
    fn truth(&mut self, toks: &[Token], at: u32) -> bool {
        let mut line = Vec::new();
        let mut i = 0;
        while i < toks.len() {
            if toks[i].tok == Tok::Id("defined".into()) {
                let (name, skip) = match toks.get(i + 1).map(|t| &t.tok) {
                    Some(Tok::P("(")) => (toks.get(i + 2), 4),
                    _ => (toks.get(i + 1), 2),
                };
                let yes =
                    matches!(name.map(|t| &t.tok), Some(Tok::Id(n)) if self.macros.contains_key(n));
                line.push(Token {
                    tok: Tok::Num(yes as i128, false, false),
                    ..toks[i].clone()
                });
                i += skip;
                continue;
            }
            let mut hide = Vec::new();
            self.expand(toks[i].clone(), &mut hide, &mut line, 0);
            i += 1;
        }
        let mut p = Parser::new(line, Lib::Shared(self.lib));
        p.pp = true;
        match p.const_expr() {
            Ok(v) if p.pos == p.toks.len() => v.v != 0,
            Ok(_) => {
                self.problem(
                    at,
                    "this #if has more than one expression; taken as false".into(),
                );
                false
            }
            Err(e) => {
                self.problem(at, format!("#if: {e}; taken as false"));
                false
            }
        }
    }
}

/// What a compiler for the target defines before reading a header, so its
/// `#if`s choose the same way.
fn predefined(t: &super::Target) -> HashMap<String, Macro> {
    let num = |v: u64| Macro::Object(vec![Tok::Num(v as i128, false, false)]);
    let mut m: HashMap<String, Macro> = HashMap::new();
    for (k, v) in [
        ("__STDC__", 1),
        ("__STDC_VERSION__", 201710),
        ("__CHAR_BIT__", 8),
        ("__SIZEOF_INT__", 4),
        ("__SIZEOF_SHORT__", 2),
        ("__SIZEOF_LONG_LONG__", 8),
        ("__SIZEOF_POINTER__", t.ptr as u64),
        ("__SIZEOF_LONG__", t.long as u64),
        ("__SIZEOF_WCHAR_T__", t.wchar as u64),
        ("__ORDER_LITTLE_ENDIAN__", 1234),
        ("__ORDER_BIG_ENDIAN__", 4321),
        ("__BYTE_ORDER__", 1234),
        ("__LITTLE_ENDIAN__", 1),
    ] {
        m.insert(k.into(), num(v));
    }
    let mut on = |names: &[&str]| {
        for n in names {
            m.insert((*n).into(), num(1));
        }
    };
    let (cpu, os) = t.name.split_once('-').unwrap_or((t.name, ""));
    match cpu {
        "x86_64" => on(&["__x86_64__", "__x86_64", "__amd64__", "__amd64"]),
        "aarch64" => on(&["__aarch64__"]),
        _ => on(&["__i386__", "__i386", "i386"]),
    }
    match os {
        "windows" => {
            on(&["_WIN32"]);
            match cpu {
                "x86_64" => on(&["_WIN64", "_M_X64", "_M_AMD64"]),
                "aarch64" => on(&["_WIN64", "_M_ARM64"]),
                _ => on(&["_M_IX86"]),
            }
        }
        "macos" => {
            on(&["__APPLE__", "__MACH__"]);
            if cpu == "aarch64" {
                on(&["__arm64__"]);
            }
        }
        _ => on(&[
            "__linux__",
            "__linux",
            "__unix__",
            "__unix",
            "__ELF__",
            "__gnu_linux__",
        ]),
    }
    if t.ptr == 8 && t.long == 8 {
        on(&["__LP64__", "_LP64"]);
    }
    if !t.char_signed {
        on(&["__CHAR_UNSIGNED__"]);
    }
    m
}

fn preprocess(lib: &Types, src: &str) -> (Vec<Token>, usize, Vec<Problem>, BTreeSet<String>) {
    let mut pre = Pre {
        lib,
        macros: predefined(&lib.target),
        conds: Vec::new(),
        out: Vec::new(),
        includes: 0,
        problems: Vec::new(),
        expanded: 0,
    };
    pre.run(lex(src));
    let functions = pre
        .macros
        .iter()
        .filter(|(_, m)| matches!(m, Macro::Function))
        .map(|(n, _)| n.clone())
        .collect();
    (pre.out, pre.includes, pre.problems, functions)
}

/// Add declarations to `lib`. Returns what was wrong, and how many
/// `#include`s were not followed.
pub(super) fn declare(lib: &mut Types, src: &str) -> (Vec<Problem>, usize) {
    let (toks, includes, mut problems, functions) = preprocess(lib, src);
    let mut p = Parser::new(toks, Lib::Mut(lib));
    p.function_macros = functions;
    p.unit();
    problems.extend(p.problems);
    problems.sort_by_key(|p| p.line);
    problems.truncate(MAX_PROBLEMS);
    (problems, includes)
}

pub(super) fn type_name(lib: &Types, text: &str) -> Result<Type, String> {
    let (toks, ..) = preprocess(lib, text);
    let mut p = Parser::new(toks, Lib::Shared(lib));
    let t = p.type_name()?;
    p.end()?;
    Ok(t)
}

pub(super) fn declaration(lib: &Types, text: &str) -> Result<(String, Type), String> {
    let (toks, ..) = preprocess(lib, text);
    let mut p = Parser::new(toks, Lib::Shared(lib));
    let spec = p.specifiers()?;
    let (name, ops, _) = p.declarator()?;
    let name = name.ok_or("there is no name")?;
    p.eat(";");
    p.end()?;
    Ok((name, apply(spec.ty, ops)))
}

// ---- the parser ----

enum Lib<'t> {
    Mut(&'t mut Types),
    /// Reading a type for something else: it may only use what is declared.
    Shared(&'t Types),
}

#[derive(Clone, Copy, Debug, Default)]
struct Attrs {
    packed: bool,
    aligned: u32,
    /// Clang's `flag_enum`: the members are bits, combined with `|`.
    flags: bool,
}

impl Attrs {
    fn merge(&mut self, o: Attrs) {
        self.packed |= o.packed;
        self.flags |= o.flags;
        self.aligned = self.aligned.max(o.aligned);
    }
}

struct Spec {
    ty: Type,
    typedef: bool,
    attrs: Attrs,
    /// It defined an unnamed structure or union.
    anonymous: bool,
}

#[derive(Clone, Debug)]
enum Op {
    Ptr,
    Array(Option<u64>),
    Func(Vec<Param>, bool),
}

fn apply(base: Type, ops: Vec<Op>) -> Type {
    ops.into_iter().fold(base, |t, op| match op {
        Op::Ptr => Type::ptr(t),
        Op::Array(n) => Type::Array(Box::new(t), n),
        Op::Func(params, variadic) => Type::Func(Box::new(Proto {
            ret: t,
            params,
            variadic,
        })),
    })
}

/// A value in a constant expression, with enough of its C type to wrap and
/// compare the way C does.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Val {
    pub v: i128,
    bits: u8,
    unsigned: bool,
}

impl Val {
    fn new(v: i128, bits: u8, unsigned: bool) -> Val {
        let mask = if bits >= 128 {
            -1i128
        } else {
            (1i128 << bits) - 1
        };
        let mut v = v & mask;
        if !unsigned && bits < 128 && v >> (bits - 1) & 1 == 1 {
            v -= 1i128 << bits;
        }
        Val { v, bits, unsigned }
    }

    fn int(v: i128) -> Val {
        Val::new(v, 32, false)
    }

    /// The type both operands of a binary operator convert to.
    fn common(a: Val, b: Val) -> (u8, bool) {
        let (a, b) = if a.bits >= b.bits { (a, b) } else { (b, a) };
        if a.bits == b.bits {
            (a.bits, a.unsigned || b.unsigned)
        } else {
            (a.bits, a.unsigned)
        }
    }
}

const QUALIFIERS: [&str; 35] = [
    "const",
    "volatile",
    "restrict",
    "__restrict",
    "__restrict__",
    "__const",
    "__const__",
    "__volatile",
    "__volatile__",
    "_Atomic",
    "__unaligned",
    "__ptr32",
    "__ptr64",
    "__sptr",
    "__uptr",
    "_Nonnull",
    "_Nullable",
    "_Null_unspecified",
    "_Nullable_result",
    "__nonnull",
    "__nullable",
    "__null_unspecified",
    "__w64",
    "__cdecl",
    "_cdecl",
    "__stdcall",
    "_stdcall",
    "__fastcall",
    "_fastcall",
    "__thiscall",
    "__vectorcall",
    "__clrcall",
    "__pascal",
    "__kindof",
    "__capability",
];

const STORAGE: [&str; 15] = [
    "extern",
    "static",
    "inline",
    "__inline",
    "__inline__",
    "register",
    "auto",
    "_Noreturn",
    "__forceinline",
    "_Thread_local",
    "__thread",
    "thread_local",
    "constexpr",
    "__extension__",
    "__private_extern__",
];

const BASES: [&str; 15] = [
    "void",
    "char",
    "short",
    "int",
    "long",
    "float",
    "double",
    "signed",
    "__signed",
    "__signed__",
    "unsigned",
    "_Bool",
    "__int128",
    "__int128_t",
    "__uint128_t",
];

fn is_keyword(n: &str) -> bool {
    QUALIFIERS.contains(&n)
        || STORAGE.contains(&n)
        || BASES.contains(&n)
        || matches!(
            n,
            "struct"
                | "union"
                | "enum"
                | "typedef"
                | "sizeof"
                | "__attribute__"
                | "__attribute"
                | "__declspec"
                | "_Alignas"
                | "alignas"
                | "__asm__"
                | "__asm"
                | "asm"
                | "_Static_assert"
                | "static_assert"
                | "typeof"
                | "__typeof__"
                | "__typeof"
                | "_Complex"
                | "__complex__"
        )
}

struct Parser<'t> {
    toks: Vec<Token>,
    pos: usize,
    lib: Lib<'t>,
    pack: u32,
    packs: Vec<u32>,
    /// Evaluating `#if`: unknown names are 0.
    pp: bool,
    depth: u32,
    function_macros: BTreeSet<String>,
    problems: Vec<Problem>,
    /// Enumerators of the enum being read.
    scope: HashMap<String, i64>,
}

type R<T> = Result<T, String>;

impl<'t> Parser<'t> {
    fn new(toks: Vec<Token>, lib: Lib<'t>) -> Self {
        Parser {
            toks,
            pos: 0,
            lib,
            pack: 0,
            packs: Vec::new(),
            pp: false,
            depth: 0,
            function_macros: BTreeSet::new(),
            problems: Vec::new(),
            scope: HashMap::new(),
        }
    }

    fn lib(&self) -> &Types {
        match &self.lib {
            Lib::Mut(l) => l,
            Lib::Shared(l) => l,
        }
    }

    fn lib_mut(&mut self, what: &str) -> R<&mut Types> {
        match &mut self.lib {
            Lib::Mut(l) => Ok(l),
            Lib::Shared(_) => Err(format!(
                "{what} isn't declared: declare it in the types first"
            )),
        }
    }

    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos).map(|t| &t.tok)
    }

    fn peek_at(&self, k: usize) -> Option<&Tok> {
        self.toks.get(self.pos + k).map(|t| &t.tok)
    }

    fn peek_id(&self) -> Option<&str> {
        match self.peek() {
            Some(Tok::Id(n)) => Some(n),
            _ => None,
        }
    }

    fn is(&self, p: &str) -> bool {
        matches!(self.peek(), Some(Tok::P(q)) if *q == p)
    }

    fn eat(&mut self, p: &str) -> bool {
        let yes = self.is(p);
        self.pos += yes as usize;
        yes
    }

    fn expect(&mut self, p: &str) -> R<()> {
        if self.eat(p) {
            Ok(())
        } else {
            Err(format!("expected `{p}` {}", self.here()))
        }
    }

    fn end(&self) -> R<()> {
        if self.pos < self.toks.len() {
            return Err(format!("unexpected {}", self.here()));
        }
        Ok(())
    }

    /// The current token, for messages.
    fn here(&self) -> String {
        match self.peek() {
            None => "at the end".into(),
            Some(Tok::Id(n)) => format!("before `{n}`"),
            Some(Tok::P(p)) => format!("before `{p}`"),
            Some(Tok::Num(v, ..)) => format!("before {v}"),
            Some(_) => "here".into(),
        }
    }

    fn deeper(&mut self) -> R<()> {
        self.depth += 1;
        if self.depth > MAX_DEPTH * 4 {
            return Err("nested too deeply".into());
        }
        Ok(())
    }

    fn apply_pack(&mut self, op: Pack) {
        match op {
            Pack::Push(n) => {
                self.packs.push(self.pack);
                if let Some(n) = n {
                    self.pack = n;
                }
            }
            Pack::Pop => self.pack = self.packs.pop().unwrap_or(0),
            Pack::Set(n) => self.pack = n.unwrap_or(0),
        }
    }

    /// Skip to the end of a statement, past balanced brackets.
    fn skip_statement(&mut self) {
        let mut depth = 0i32;
        while let Some(t) = self.peek().cloned() {
            self.pos += 1;
            match t {
                Tok::P("(" | "[" | "{") => depth += 1,
                Tok::P(")" | "]" | "}") => depth -= 1,
                Tok::P(";") if depth <= 0 => return,
                _ => {}
            }
        }
    }

    /// Skip a bracketed group starting at the current `(`, `[` or `{`.
    fn skip_group(&mut self) -> R<()> {
        let mut depth = 0i32;
        while let Some(t) = self.peek().cloned() {
            self.pos += 1;
            match t {
                Tok::P("(" | "[" | "{") => depth += 1,
                Tok::P(")" | "]" | "}") => {
                    depth -= 1;
                    if depth <= 0 {
                        return Ok(());
                    }
                }
                _ => {}
            }
        }
        Err("a bracket is never closed".into())
    }

    /// After a declaration fails at `start`: skip to its end.
    fn recover(&mut self, start: usize) {
        self.pos = start;
        let mut depth = 0i32;
        let mut body = false;
        while let Some(t) = self.peek().cloned() {
            self.pos += 1;
            match t {
                Tok::P("(" | "[") => depth += 1,
                Tok::P(")" | "]") => depth -= 1,
                Tok::P("{") => {
                    let after_paren = self.pos >= 2 && self.toks[self.pos - 2].tok == Tok::P(")");
                    body |= depth == 0 && after_paren;
                    depth += 1;
                }
                Tok::P("}") => {
                    depth -= 1;
                    if depth <= 0 && body || depth < 0 {
                        return;
                    }
                }
                Tok::P(";") if depth <= 0 => return,
                _ => {}
            }
        }
    }

    fn unit(&mut self) {
        while self.pos < self.toks.len() {
            self.depth = 0;
            match self.peek().cloned() {
                Some(Tok::Pack(op)) => {
                    self.apply_pack(op);
                    self.pos += 1;
                    continue;
                }
                Some(Tok::P(";")) => {
                    self.pos += 1;
                    continue;
                }
                Some(Tok::Id(n))
                    if matches!(
                        n.as_str(),
                        "_Static_assert" | "static_assert" | "__asm__" | "__asm" | "asm"
                    ) =>
                {
                    self.skip_statement();
                    continue;
                }
                _ => {}
            }
            let start = self.pos;
            if let Err(e) = self.declaration() {
                let line = self.toks.get(start).map_or(0, |t| t.line);
                if self.problems.len() < MAX_PROBLEMS {
                    self.problems.push(Problem { line, text: e });
                }
                self.recover(start);
            }
        }
    }

    fn declaration(&mut self) -> R<()> {
        let spec = self.specifiers()?;
        if self.eat(";") {
            return Ok(());
        }
        loop {
            let (name, ops, _) = self.declarator()?;
            let ty = apply(spec.ty.clone(), ops);
            let name = name.ok_or_else(|| format!("expected a name {}", self.here()))?;
            let is_func = matches!(ty, Type::Func(_));
            if spec.typedef {
                self.lib_mut("a typedef")?.define_typedef(&name, ty);
            } else if let Type::Func(p) = ty {
                self.lib_mut("a function")?.define_function(&name, *p);
            } else {
                self.lib_mut("a variable")?.define_variable(&name, ty);
            }
            if self.is("{") {
                if !is_func {
                    return Err(format!("{name} isn't a function, but has a body"));
                }
                return self.skip_group();
            }
            if self.eat("=") {
                let mut depth = 0i32;
                while let Some(t) = self.peek() {
                    match t {
                        Tok::P("(" | "[" | "{") => depth += 1,
                        Tok::P(")" | "]" | "}") => depth -= 1,
                        Tok::P("," | ";") if depth <= 0 => break,
                        _ => {}
                    }
                    self.pos += 1;
                }
            }
            if self.eat(",") {
                continue;
            }
            return self.expect(";");
        }
    }

    /// Whether `n` can start a type.
    fn starts_type(&self, n: &str) -> bool {
        BASES.contains(&n)
            || QUALIFIERS.contains(&n)
            || matches!(n, "struct" | "union" | "enum")
            || self.lib().is_typedef(n)
    }

    /// `__attribute__((...))`, `__declspec(...)`, `_Alignas(...)` and `[[...]]`,
    /// as many as follow.
    fn attributes(&mut self) -> R<Attrs> {
        let mut a = Attrs::default();
        loop {
            match self.peek_id() {
                Some("__attribute__" | "__attribute") => {
                    self.pos += 1;
                    self.expect("(")?;
                    self.expect("(")?;
                    while !self.eat(")") {
                        if self.eat(",") {
                            continue;
                        }
                        let Some(name) = self.peek_id().map(str::to_string) else {
                            return Err(format!("unreadable attribute {}", self.here()));
                        };
                        self.pos += 1;
                        let bare = name.trim_matches('_');
                        match bare {
                            "packed" => a.packed = true,
                            "flag_enum" => a.flags = true,
                            "aligned" => {
                                if self.eat("(") {
                                    a.aligned = a.aligned.max(self.alignment()?);
                                    self.expect(")")?;
                                } else {
                                    a.aligned = a.aligned.max(16);
                                }
                                continue;
                            }
                            "vector_size" | "ext_vector_type" | "mode" => {
                                return Err(format!("the {bare} attribute isn't supported"));
                            }
                            _ => {}
                        }
                        if self.is("(") {
                            self.skip_group()?;
                        }
                    }
                    self.expect(")")?;
                }
                Some("__declspec") => {
                    self.pos += 1;
                    self.expect("(")?;
                    while !self.eat(")") {
                        match self.peek_id() {
                            Some("align") => {
                                self.pos += 1;
                                self.expect("(")?;
                                a.aligned = a.aligned.max(self.alignment()?);
                                self.expect(")")?;
                            }
                            Some(_) => {
                                self.pos += 1;
                                if self.is("(") {
                                    self.skip_group()?;
                                }
                            }
                            None if self.peek().is_some() => self.pos += 1,
                            None => return Err("unclosed __declspec".into()),
                        }
                    }
                }
                Some("_Alignas" | "alignas") => {
                    self.pos += 1;
                    self.expect("(")?;
                    let n = match self.peek_id() {
                        Some(n) if self.starts_type(n) => {
                            let t = self.type_name()?;
                            self.align_now(&t)
                        }
                        _ => self.alignment()? as u64,
                    };
                    self.expect(")")?;
                    a.aligned = a.aligned.max(n as u32);
                }
                _ if self.is("[") && self.peek_at(1) == Some(&Tok::P("[")) => {
                    self.pos += 1;
                    self.skip_group()?;
                    self.eat("]");
                }
                _ => return Ok(a),
            }
        }
    }

    fn alignment(&mut self) -> R<u32> {
        let v = self.const_expr()?.v;
        if !(1..=1 << 16).contains(&v) || v & (v - 1) != 0 {
            return Err(format!("alignment {v} isn't a power of two"));
        }
        Ok(v as u32)
    }

    fn specifiers(&mut self) -> R<Spec> {
        self.deeper()?;
        let mut typedef = false;
        let mut attrs = Attrs::default();
        let (mut sign, mut short, mut long, mut base) = (None, 0, 0, None::<&'static str>);
        let mut named: Option<Type> = None;
        let mut anonymous = false;
        loop {
            attrs.merge(self.attributes()?);
            let Some(n) = self.peek_id().map(str::to_string) else {
                break;
            };
            let none =
                base.is_none() && named.is_none() && sign.is_none() && short == 0 && long == 0;
            match n.as_str() {
                "typedef" => typedef = true,
                _ if STORAGE.contains(&n.as_str()) || QUALIFIERS.contains(&n.as_str()) => {}
                "signed" | "__signed" | "__signed__" => sign = Some(true),
                "unsigned" => sign = Some(false),
                "short" => short += 1,
                "long" => long += 1,
                "int" if base.is_none() => base = Some("int"),
                "char" | "void" | "float" | "double" | "_Bool" | "__int128"
                    if base.is_none() || base == Some("int") =>
                {
                    base = Some(match n.as_str() {
                        "char" => "char",
                        "void" => "void",
                        "float" => "float",
                        "double" => "double",
                        "_Bool" => "_Bool",
                        _ => "__int128",
                    })
                }
                "__int128_t" if none => base = Some("__int128"),
                "__uint128_t" if none => {
                    (base, sign) = (Some("__int128"), Some(false));
                }
                "struct" | "union" if none => {
                    self.pos += 1;
                    let (t, anon) = self.record(n == "union")?;
                    (named, anonymous) = (Some(t), anon);
                    continue;
                }
                "enum" if none => {
                    self.pos += 1;
                    named = Some(self.enumeration()?);
                    continue;
                }
                "_Complex" | "__complex__" => return Err("complex numbers aren't supported".into()),
                "typeof" | "__typeof__" | "__typeof" => return Err("typeof isn't supported".into()),
                _ if none && self.lib().is_typedef(&n) => named = Some(Type::Typedef(n.clone())),
                _ => break,
            }
            self.pos += 1;
        }
        let p = |p: Prim| Ok(Type::Prim(p));
        let unsigned = sign == Some(false);
        let ty: R<Type> = match (named, base) {
            (Some(t), None) if sign.is_none() && short == 0 && long == 0 => Ok(t),
            (Some(_), _) => Err("two types in one declaration".into()),
            (None, Some("void")) => p(Prim::Void),
            (None, Some("_Bool")) => p(Prim::Bool),
            (None, Some("float")) => p(Prim::Float),
            (None, Some("double")) if long > 0 => p(Prim::LongDouble),
            (None, Some("double")) => p(Prim::Double),
            (None, Some("char")) => p(match sign {
                None => Prim::Char,
                Some(true) => Prim::SChar,
                Some(false) => Prim::UChar,
            }),
            (None, Some("__int128")) => p(if unsigned { Prim::UInt128 } else { Prim::Int128 }),
            (None, b) if b.is_some() || sign.is_some() || short > 0 || long > 0 => p(match (short, long, unsigned) {
                (s, _, u) if s > 0 => [Prim::Short, Prim::UShort][u as usize],
                (_, 1, u) => [Prim::Long, Prim::ULong][u as usize],
                (_, l, u) if l > 1 => [Prim::LongLong, Prim::ULongLong][u as usize],
                (_, _, u) => [Prim::Int, Prim::UInt][u as usize],
            }),
            (None, _) => Err(match self.peek() {
                Some(Tok::Id(n)) if self.function_macros.contains(n) => format!(
                    "{n} is a macro with arguments, which repX doesn't expand: import the output of `cc -E` instead"
                ),
                Some(Tok::Id(n)) => format!("unknown type {n}"),
                _ => format!("expected a type {}", self.here()),
            }),
        };
        self.depth -= 1;
        Ok(Spec {
            ty: ty?,
            typedef,
            attrs,
            anonymous,
        })
    }

    /// After `struct` or `union`.
    fn record(&mut self, union: bool) -> R<(Type, bool)> {
        let mut attrs = self.attributes()?;
        let name = match self.peek_id() {
            Some(n) if !is_keyword(n) => {
                let n = n.to_string();
                self.pos += 1;
                Some(n)
            }
            _ => None,
        };
        attrs.merge(self.attributes()?);
        let kind = if union { "union" } else { "struct" };
        if !self.eat("{") {
            let n = name.ok_or_else(|| format!("expected a name or `{{` after {kind}"))?;
            if let Some(Type::Record(i)) = self.lib().tag(&n) {
                if self.lib().records[i].union == union {
                    return Ok((Type::Record(i), false));
                }
            }
            let i = self
                .lib_mut(&format!("{kind} {n}"))?
                .record_tag(&n, union)?;
            return Ok((Type::Record(i), false));
        }
        let fields = self.fields()?;
        attrs.merge(self.attributes()?);
        let pack = self.pack;
        let what = format!("{kind} {}", name.as_deref().unwrap_or("{…}"));
        let lib = self.lib_mut(&what)?;
        let i = match &name {
            Some(n) => lib.record_tag(n, union)?,
            None => {
                lib.records.push(Record::default());
                lib.records.len() - 1
            }
        };
        let r = &mut lib.records[i];
        (r.union, r.fields, r.complete) = (union, fields, true);
        (r.packed, r.aligned, r.pack) = (attrs.packed, attrs.aligned, pack);
        if name.is_some() {
            lib.note(Decl::Record(i));
        }
        Ok((Type::Record(i), name.is_none()))
    }

    /// The members of a structure, through its `}`.
    fn fields(&mut self) -> R<Vec<Field>> {
        let mut out = Vec::new();
        loop {
            match self.peek().cloned() {
                None => return Err("a `{` is never closed".into()),
                Some(Tok::P("}")) => {
                    self.pos += 1;
                    return Ok(out);
                }
                Some(Tok::P(";")) => {
                    self.pos += 1;
                    continue;
                }
                Some(Tok::Pack(op)) => {
                    self.apply_pack(op);
                    self.pos += 1;
                    continue;
                }
                Some(Tok::Id(n)) if n == "_Static_assert" || n == "static_assert" => {
                    self.skip_statement();
                    continue;
                }
                _ => {}
            }
            let spec = self.specifiers()?;
            if self.eat(";") {
                if spec.anonymous {
                    out.push(Field {
                        name: None,
                        ty: spec.ty,
                        bits: None,
                        aligned: spec.attrs.aligned,
                        packed: spec.attrs.packed,
                    });
                } else if !matches!(spec.ty, Type::Record(_) | Type::Enum(_)) {
                    // Only a tag may be declared without a member.
                    return Err(format!(
                        "a {} member has no name",
                        self.lib().name(&spec.ty)
                    ));
                }
                continue;
            }
            loop {
                let (name, ty, mut attrs) = if self.is(":") {
                    (None, spec.ty.clone(), Attrs::default())
                } else {
                    let (n, ops, a) = self.declarator()?;
                    (n, apply(spec.ty.clone(), ops), a)
                };
                attrs.merge(spec.attrs);
                let bits = if self.eat(":") {
                    let w = self.const_expr()?.v;
                    let size = self.size_now(&ty).unwrap_or(0) as i128;
                    if !self.integral(&ty) {
                        return Err(format!(
                            "bit-field {} must have an integer type",
                            name.as_deref().unwrap_or("")
                        ));
                    }
                    if w < 0 || w > size * 8 || (w == 0 && name.is_some()) {
                        return Err(format!("bit-field width {w} doesn't fit its type"));
                    }
                    Some(w as u32)
                } else {
                    None
                };
                attrs.merge(self.attributes()?);
                if name.is_none() && bits.is_none() {
                    return Err(format!("a member needs a name {}", self.here()));
                }
                if bits.is_none() && matches!(ty, Type::Func(_)) {
                    return Err("a member can't be a function".into());
                }
                out.push(Field {
                    name,
                    ty,
                    bits,
                    aligned: attrs.aligned,
                    packed: attrs.packed,
                });
                if self.eat(",") {
                    continue;
                }
                self.expect(";")?;
                break;
            }
        }
    }

    fn integral(&self, ty: &Type) -> bool {
        match self.lib().resolve(ty) {
            Type::Prim(p) => !p.is_float() && *p != Prim::Void,
            Type::Enum(_) => true,
            _ => false,
        }
    }

    /// After `enum`.
    fn enumeration(&mut self) -> R<Type> {
        let mut attrs = self.attributes()?;
        let name = match self.peek_id() {
            Some(n) if !is_keyword(n) => {
                let n = n.to_string();
                self.pos += 1;
                Some(n)
            }
            _ => None,
        };
        attrs.merge(self.attributes()?);
        let base = if self.eat(":") {
            let t = self.specifiers()?.ty;
            match self.lib().resolve(&t) {
                Type::Prim(p) if !p.is_float() && *p != Prim::Void => Some(*p),
                _ => return Err("an enum's type must be an integer".into()),
            }
        } else {
            None
        };
        if !self.eat("{") {
            let n = name.ok_or("expected a name or `{` after enum")?;
            if let Some(t @ Type::Enum(_)) = self.lib().tag(&n) {
                return Ok(t);
            }
            let i = self.lib_mut(&format!("enum {n}"))?.enum_tag(&n)?;
            return Ok(Type::Enum(i));
        }
        let mut values = Vec::new();
        let mut next = Val::int(0);
        let mut known: HashMap<String, i64> = HashMap::new();
        loop {
            if self.eat("}") {
                break;
            }
            let Some(n) = self.peek_id().map(str::to_string) else {
                return Err(format!("expected a name in the enum {}", self.here()));
            };
            self.pos += 1;
            self.attributes()?;
            let v = if self.eat("=") {
                // Earlier values of this enum can be used.
                self.with_constants(&known, |p| p.const_expr())?
            } else {
                next
            };
            if v.v < i64::MIN as i128 || v.v > u64::MAX as i128 {
                return Err(format!("{n} doesn't fit 64 bits"));
            }
            let value = v.v as i64;
            values.push((n.clone(), value));
            known.insert(n, value);
            next = Val::new(v.v + 1, v.bits.max(32), v.unsigned);
            if !self.eat(",") {
                self.expect("}")?;
                break;
            }
        }
        attrs.merge(self.attributes()?);
        let lib = self.lib_mut(&format!("enum {}", name.as_deref().unwrap_or("{…}")))?;
        let i = match &name {
            Some(n) => lib.enum_tag(n)?,
            None => {
                lib.enums.push(Default::default());
                lib.enums.len() - 1
            }
        };
        for (n, v) in &values {
            lib.constants.insert(n.clone(), *v);
        }
        let e = &mut lib.enums[i];
        (e.values, e.packed, e.base) = (values, attrs.packed, base);
        e.flags = attrs.flags;
        lib.note(Decl::Enum(i));
        Ok(Type::Enum(i))
    }

    /// Run `f` seeing `extra` as constants too.
    fn with_constants<T>(
        &mut self,
        extra: &HashMap<String, i64>,
        f: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let old = std::mem::take(&mut self.scope);
        self.scope = extra.clone();
        let r = f(self);
        self.scope = old;
        r
    }

    /// A declarator: pointers, a name (or none), arrays and parameters.
    fn declarator(&mut self) -> R<(Option<String>, Vec<Op>, Attrs)> {
        self.deeper()?;
        let mut attrs = Attrs::default();
        let mut ptrs = 0;
        loop {
            if self.eat("*") || self.eat("^") {
                ptrs += 1;
            } else if self.peek_id().is_some_and(|n| QUALIFIERS.contains(&n)) {
                self.pos += 1;
            } else if matches!(
                self.peek_id(),
                Some("__attribute__" | "__attribute" | "__declspec" | "_Alignas" | "alignas")
            ) {
                attrs.merge(self.attributes()?);
            } else {
                break;
            }
        }
        let mut name = None;
        let mut inner = Vec::new();
        if self.is("(") && self.nested() {
            self.pos += 1;
            let (n, ops, a) = self.declarator()?;
            self.expect(")")?;
            (name, inner) = (n, ops);
            attrs.merge(a);
        } else if let Some(n) = self.peek_id() {
            if !is_keyword(n) {
                name = Some(n.to_string());
                self.pos += 1;
            }
        }
        let mut suffix = Vec::new();
        loop {
            if self.eat("[") {
                while self
                    .peek_id()
                    .is_some_and(|n| n == "static" || QUALIFIERS.contains(&n))
                {
                    self.pos += 1;
                }
                if self.eat("]") {
                    suffix.push(Op::Array(None));
                } else {
                    let n = self.const_expr()?.v;
                    if !(0..=1 << 48).contains(&n) {
                        return Err(format!("array size {n} is out of range"));
                    }
                    self.expect("]")?;
                    suffix.push(Op::Array(Some(n as u64)));
                }
            } else if self.eat("(") {
                let (params, variadic) = self.params()?;
                suffix.push(Op::Func(params, variadic));
            } else {
                break;
            }
        }
        loop {
            match self.peek_id() {
                Some("__attribute__" | "__attribute" | "__declspec") => {
                    attrs.merge(self.attributes()?)
                }
                Some("__asm__" | "__asm" | "asm") => {
                    self.pos += 1;
                    if self.is("(") {
                        self.skip_group()?;
                    }
                }
                Some(n) if QUALIFIERS.contains(&n) => self.pos += 1,
                _ => break,
            }
        }
        self.depth -= 1;
        let mut ops = vec![Op::Ptr; ptrs];
        ops.extend(suffix.into_iter().rev());
        ops.extend(inner);
        Ok((name, ops, attrs))
    }

    /// At `(` in a declarator: whether a nested declarator follows, rather
    /// than parameters.
    fn nested(&self) -> bool {
        match self.peek_at(1) {
            Some(Tok::P("*" | "^" | "(" | "[")) => true,
            Some(Tok::Id(n)) => {
                QUALIFIERS.contains(&n.as_str())
                    || matches!(n.as_str(), "__attribute__" | "__attribute" | "__declspec")
                    || !(self.starts_type(n) || STORAGE.contains(&n.as_str()))
            }
            _ => false,
        }
    }

    /// After a declarator's `(`, through `)`.
    fn params(&mut self) -> R<(Vec<Param>, bool)> {
        if self.eat(")") {
            return Ok((vec![], false));
        }
        if self.peek_id() == Some("void") && self.peek_at(1) == Some(&Tok::P(")")) {
            self.pos += 2;
            return Ok((vec![], false));
        }
        let mut out = Vec::new();
        loop {
            if self.eat("...") {
                self.expect(")")?;
                return Ok((out, true));
            }
            let spec = self.specifiers()?;
            let (name, ops, _) = self.declarator()?;
            let ty = match apply(spec.ty, ops) {
                Type::Array(t, _) => Type::Ptr(t),
                t @ Type::Func(_) => Type::ptr(t),
                t => t,
            };
            out.push(Param { name, ty });
            if self.eat(",") {
                continue;
            }
            self.expect(")")?;
            return Ok((out, false));
        }
    }

    /// A type with no name: `struct conn *`.
    fn type_name(&mut self) -> R<Type> {
        let spec = self.specifiers()?;
        let (name, ops, _) = self.declarator()?;
        if let Some(n) = name {
            return Err(format!("expected a type, not a declaration of {n}"));
        }
        Ok(apply(spec.ty, ops))
    }

    fn size_now(&self, ty: &Type) -> Option<u64> {
        self.lib().measure_now(ty).map(|m| m.0)
    }

    fn align_now(&self, ty: &Type) -> u64 {
        self.lib().measure_now(ty).map_or(1, |m| m.1)
    }

    // ---- constant expressions ----

    pub(super) fn const_expr(&mut self) -> R<Val> {
        self.deeper()?;
        let c = self.binary(1)?;
        let v = if self.eat("?") {
            let a = self.const_expr()?;
            self.expect(":")?;
            let b = self.const_expr()?;
            let (bits, unsigned) = Val::common(a, b);
            let pick = if c.v != 0 { a } else { b };
            Val::new(pick.v, bits, unsigned)
        } else {
            c
        };
        self.depth -= 1;
        Ok(v)
    }

    fn binary(&mut self, min: u8) -> R<Val> {
        let mut lhs = self.unary()?;
        while let Some(Tok::P(op)) = self.peek() {
            let (op, prec) = match *op {
                "||" => ("||", 1),
                "&&" => ("&&", 2),
                "|" => ("|", 3),
                "^" => ("^", 4),
                "&" => ("&", 5),
                "==" | "!=" => (*op, 6),
                "<" | ">" | "<=" | ">=" => (*op, 7),
                "<<" | ">>" => (*op, 8),
                "+" | "-" => (*op, 9),
                "*" | "/" | "%" => (*op, 10),
                _ => break,
            };
            if prec < min {
                break;
            }
            self.pos += 1;
            let rhs = self.binary(prec + 1)?;
            lhs = self.operate(op, lhs, rhs)?;
        }
        Ok(lhs)
    }

    fn operate(&self, op: &str, a: Val, b: Val) -> R<Val> {
        let (bits, unsigned) = Val::common(a, b);
        let (bits, unsigned) = if bits < 32 {
            (32, false)
        } else {
            (bits, unsigned)
        };
        let (x, y) = (
            Val::new(a.v, bits, unsigned).v,
            Val::new(b.v, bits, unsigned).v,
        );
        let truth = |t: bool| Ok(Val::int(t as i128));
        let v = match op {
            "||" => return truth(a.v != 0 || b.v != 0),
            "&&" => return truth(a.v != 0 && b.v != 0),
            "==" => return truth(x == y),
            "!=" => return truth(x != y),
            "<" => return truth(x < y),
            ">" => return truth(x > y),
            "<=" => return truth(x <= y),
            ">=" => return truth(x >= y),
            "|" => x | y,
            "^" => x ^ y,
            "&" => x & y,
            "+" => x.wrapping_add(y),
            "-" => x.wrapping_sub(y),
            "*" => x.wrapping_mul(y),
            "/" | "%" if y == 0 => return Err("division by zero".into()),
            "/" => x.wrapping_div(y),
            "%" => x.wrapping_rem(y),
            "<<" | ">>" => {
                let (bits, unsigned) = (a.bits.max(32), a.unsigned && a.bits >= 32);
                let x = Val::new(a.v, bits, unsigned).v;
                let n = b.v.clamp(0, 127) as u32;
                let v = if op == "<<" {
                    x.wrapping_shl(n)
                } else {
                    x >> n
                };
                return Ok(Val::new(v, bits, unsigned));
            }
            _ => return Err(format!("`{op}` isn't allowed here")),
        };
        Ok(Val::new(v, bits, unsigned))
    }

    fn unary(&mut self) -> R<Val> {
        self.deeper()?;
        let v = self.unary_inner();
        self.depth -= 1;
        v
    }

    fn unary_inner(&mut self) -> R<Val> {
        let promote = |v: Val| {
            if v.bits < 32 {
                Val::new(v.v, 32, false)
            } else {
                v
            }
        };
        if self.eat("-") {
            let v = promote(self.unary()?);
            return Ok(Val::new(v.v.wrapping_neg(), v.bits, v.unsigned));
        }
        if self.eat("+") {
            return Ok(promote(self.unary()?));
        }
        if self.eat("~") {
            let v = promote(self.unary()?);
            return Ok(Val::new(!v.v, v.bits, v.unsigned));
        }
        if self.eat("!") {
            return Ok(Val::int((self.unary()?.v == 0) as i128));
        }
        let word = Val::new(0, 64, true);
        match self.peek_id() {
            Some("sizeof") => {
                self.pos += 1;
                let t = self.parenthesized_type("sizeof")?;
                let s = self
                    .size_now(&t)
                    .ok_or_else(|| format!("the size of {} isn't known", self.lib().name(&t)))?;
                return Ok(Val {
                    v: s as i128,
                    ..word
                });
            }
            Some("_Alignof" | "__alignof__" | "__alignof" | "alignof") => {
                self.pos += 1;
                let t = self.parenthesized_type("alignof")?;
                return Ok(Val {
                    v: self.align_now(&t) as i128,
                    ..word
                });
            }
            Some("__builtin_offsetof" | "offsetof") => {
                self.pos += 1;
                self.expect("(")?;
                let t = self.type_name()?;
                self.expect(",")?;
                let at = self.designator(&t)?;
                self.expect(")")?;
                return Ok(Val {
                    v: at as i128,
                    ..word
                });
            }
            _ => {}
        }
        let t = self.peek().cloned();
        match t {
            Some(Tok::Num(v, unsigned, long)) => {
                self.pos += 1;
                let bits = if long || self.pp { 64 } else { 32 };
                Ok(Val::new(
                    v,
                    bits,
                    unsigned || (self.pp && v > i64::MAX as i128),
                ))
            }
            Some(Tok::Chr(v)) => {
                self.pos += 1;
                Ok(Val::int(v))
            }
            Some(Tok::Id(n)) => {
                self.pos += 1;
                if let Some(v) = self
                    .scope
                    .get(&n)
                    .copied()
                    .or_else(|| self.lib().constant(&n))
                {
                    return Ok(Val::new(v as i128, 64, false).narrow());
                }
                if self.pp {
                    return Ok(Val::new((n == "true") as i128, 64, false));
                }
                if self.is("(") && self.function_macros.contains(&n) {
                    return Err(format!(
                        "{n} is a macro with arguments, which repX doesn't expand: import the output of `cc -E` instead"
                    ));
                }
                Err(format!("unknown constant {n}"))
            }
            Some(Tok::P("(")) => {
                self.pos += 1;
                if self.peek_id().is_some_and(|n| self.starts_type(n)) {
                    let t = self.type_name()?;
                    self.expect(")")?;
                    let v = self.unary()?;
                    let size = self.size_now(&t).unwrap_or(8).clamp(1, 16) as u8;
                    return Ok(Val::new(v.v, size * 8, !self.lib().is_signed(&t)));
                }
                let v = self.const_expr()?;
                self.expect(")")?;
                Ok(v)
            }
            Some(Tok::Float) => Err("floating-point numbers aren't allowed here".into()),
            _ => Err(format!("expected a number {}", self.here())),
        }
    }

    fn parenthesized_type(&mut self, what: &str) -> R<Type> {
        if !(self.is("(") && matches!(self.peek_at(1), Some(Tok::Id(n)) if self.starts_type(n))) {
            return Err(format!("{what} works only on a type here"));
        }
        self.pos += 1;
        let t = self.type_name()?;
        self.expect(")")?;
        Ok(t)
    }

    /// `a.b[2].c` inside `ty`: its offset.
    fn designator(&mut self, ty: &Type) -> R<u64> {
        let mut ty = ty.clone();
        let mut at = 0u64;
        let mut first = true;
        loop {
            if first || self.eat(".") {
                first = false;
                let Some(n) = self.peek_id().map(str::to_string) else {
                    return Err("expected a member name".into());
                };
                self.pos += 1;
                let (off, t) = self
                    .member(&ty, &n, 0)
                    .ok_or_else(|| format!("{} has no member {n}", self.lib().name(&ty)))?;
                at += off;
                ty = t;
            } else if self.eat("[") {
                let k = self.const_expr()?.v;
                self.expect("]")?;
                let Type::Array(e, _) = self.lib().resolve(&ty).clone() else {
                    return Err("[ ] on something that isn't an array".into());
                };
                let s = self.size_now(&e).unwrap_or(0) as i128;
                at = (at as i128 + k * s).max(0) as u64;
                ty = *e;
            } else {
                return Ok(at);
            }
        }
    }

    /// A member by name, looking inside anonymous members too.
    fn member(&self, ty: &Type, name: &str, depth: u32) -> Option<(u64, Type)> {
        if depth > MAX_DEPTH {
            return None;
        }
        let lib = self.lib();
        let Type::Record(i) = lib.resolve(ty) else {
            return None;
        };
        let l = lib.compute(*i, &mut Measuring::fresh())?;
        for (f, p) in lib.records[*i].fields.iter().zip(&l.fields) {
            match &f.name {
                Some(n) if n == name => return Some((p.offset(), f.ty.clone())),
                None if f.bits.is_none() => {
                    if let Some((o, t)) = self.member(&f.ty, name, depth + 1) {
                        return Some((p.offset() + o, t));
                    }
                }
                _ => {}
            }
        }
        None
    }
}

impl Val {
    /// The narrowest of int, unsigned int and 64 bits that holds it, as for
    /// an enumerator.
    fn narrow(self) -> Val {
        if self.v >= i32::MIN as i128 && self.v <= i32::MAX as i128 {
            Val::int(self.v)
        } else {
            self
        }
    }
}
