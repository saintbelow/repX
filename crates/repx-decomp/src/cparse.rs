// Ported from Ghidra 12.0.3's grammar.y and grammar.hh (CParse,
// TypeDeclarator, the type modifiers, parse_C and parse_type) (Apache-2.0);
// see third_party/ghidra/NOTICE.
//! C declarations, as Ghidra's decompiler reads them: the `parse line` and
//! `map address` console commands, structure, union and enum definitions,
//! typedefs, and function prototypes. Ghidra's grammar is a yacc parser;
//! this follows the same productions by recursive descent. Type names are
//! the program's (`int4`, `float8`, `char`, or ones declared before).
//! Untrusted input: malformed text is an error, never a panic.

use crate::types::{Field, Meta, ProtoPieces, TypeFactory, TypeId};

const F_TYPEDEF: u32 = 1;
const F_EXTERN: u32 = 2;

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Num(u64),
    Punct(char),
    DotDotDot,
    End,
}

fn lex(s: &str) -> Result<Vec<Tok>, String> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
        } else if c.is_ascii_alphabetic() || c == b'_' {
            let st = i;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b':') {
                // `a::b` namespace paths are one identifier.
                if b[i] == b':' && !(i + 1 < b.len() && b[i + 1] == b':') {
                    break;
                }
                if b[i] == b':' {
                    i += 1;
                }
                i += 1;
            }
            out.push(Tok::Ident(s[st..i].to_string()));
        } else if c.is_ascii_digit() {
            let st = i;
            while i < b.len() && b[i].is_ascii_alphanumeric() {
                i += 1;
            }
            let t = &s[st..i];
            let v = if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
                u64::from_str_radix(h, 16).map_err(|_| format!("Bad number {t}"))?
            } else {
                t.parse::<u64>().map_err(|_| format!("Bad number {t}"))?
            };
            out.push(Tok::Num(v));
        } else if c == b'.' && b.get(i + 1) == Some(&b'.') && b.get(i + 2) == Some(&b'.') {
            out.push(Tok::DotDotDot);
            i += 3;
        } else if b"{};,*[]()=".contains(&c) {
            out.push(Tok::Punct(c as char));
            i += 1;
        } else if c == b'"' {
            return Err("Illegal string constant".into());
        } else {
            return Err(format!("Unexpected character '{}'", c as char));
        }
    }
    out.push(Tok::End);
    Ok(out)
}

/// A type modifier (`TypeModifier`): applied innermost last.
#[derive(Clone, Debug)]
enum Modifier {
    Pointer,
    Array(i32),
    Function(Vec<Option<Declarator>>),
}

/// A declarator with its base type (`TypeDeclarator`).
#[derive(Clone, Debug, Default)]
pub struct Declarator {
    pub ident: String,
    base: Option<TypeId>,
    flags: u32,
    mods: Vec<Modifier>,
}

struct Specifier {
    base: Option<TypeId>,
    flags: u32,
}

struct Parser<'a> {
    toks: Vec<Tok>,
    pos: usize,
    types: &'a mut TypeFactory,
    depth: usize,
}

impl Parser<'_> {
    fn peek(&self) -> &Tok {
        &self.toks[self.pos.min(self.toks.len() - 1)]
    }
    fn next(&mut self) -> Tok {
        let t = self.peek().clone();
        if self.pos < self.toks.len() {
            self.pos += 1;
        }
        t
    }
    fn is_punct(&self, c: char) -> bool {
        *self.peek() == Tok::Punct(c)
    }
    fn expect(&mut self, c: char) -> Result<(), String> {
        if self.is_punct(c) {
            self.pos += 1;
            Ok(())
        } else {
            Err(format!("syntax error: expected '{c}'"))
        }
    }
    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > 64 {
            return Err("Declaration nests too deeply".into());
        }
        Ok(())
    }

    /// `declaration_specifiers` (or `specifier_qualifier_list`).
    fn specifiers(&mut self) -> Result<Specifier, String> {
        let mut spec = Specifier {
            base: None,
            flags: 0,
        };
        let mut any = false;
        while let Tok::Ident(n) = self.peek().clone() {
            match n.as_str() {
                "typedef" => spec.flags |= F_TYPEDEF,
                "extern" => spec.flags |= F_EXTERN,
                "static" | "auto" | "register" | "const" | "restrict" | "volatile" | "inline" => {}
                "struct" | "union" => {
                    self.pos += 1;
                    let t = self.struct_or_union(n == "struct")?;
                    if spec.base.is_some() {
                        return Err("Multiple base types specified".into());
                    }
                    spec.base = Some(t);
                    any = true;
                    continue;
                }
                "enum" => {
                    self.pos += 1;
                    let t = self.enum_spec()?;
                    if spec.base.is_some() {
                        return Err("Multiple base types specified".into());
                    }
                    spec.base = Some(t);
                    any = true;
                    continue;
                }
                _ => {
                    // A type name, only if no base type yet: after one, the
                    // identifier is the declarator's.
                    if spec.base.is_some() {
                        break;
                    }
                    match self.types.find_by_name(&n) {
                        Some(t) => spec.base = Some(t),
                        None => break,
                    }
                }
            }
            any = true;
            self.pos += 1;
        }
        if !any {
            return Err("syntax error: expected a type".into());
        }
        Ok(spec)
    }

    fn struct_or_union(&mut self, is_struct: bool) -> Result<TypeId, String> {
        let mut name = String::new();
        if let Tok::Ident(n) = self.peek().clone() {
            name = n;
            self.pos += 1;
            if !self.is_punct('{') {
                // An existing structure (`oldStruct`).
                return self
                    .types
                    .find_by_name(&name)
                    .filter(|t| {
                        let m = self.types.get(*t).meta;
                        m == if is_struct { Meta::Struct } else { Meta::Union }
                    })
                    .ok_or_else(|| format!("Undefined structure or union: {name}"));
            }
        }
        self.expect('{')?;
        let id = if is_struct {
            self.types.get_struct(&name)
        } else {
            self.types.get_union(&name)
        };
        let mut fields = Vec::new();
        let mut k = 0;
        while !self.is_punct('}') {
            if *self.peek() == Tok::End {
                return Err("syntax error: unterminated structure".into());
            }
            let spec = self.specifiers()?;
            loop {
                let d = self.declarator(true)?;
                let ty = self.build_type(spec.base, &d)?;
                fields.push(Field {
                    ident: if is_struct { 0 } else { k },
                    offset: if is_struct { -1 } else { 0 },
                    name: d.ident.clone(),
                    ty,
                });
                k += 1;
                if self.is_punct(',') {
                    self.pos += 1;
                    continue;
                }
                break;
            }
            self.expect(';')?;
        }
        self.expect('}')?;
        if is_struct {
            self.types.set_struct_fields(id, fields)?;
        } else {
            self.types.set_union_fields(id, fields)?;
        }
        Ok(id)
    }

    fn enum_spec(&mut self) -> Result<TypeId, String> {
        let mut name = String::new();
        if let Tok::Ident(n) = self.peek().clone() {
            name = n;
            self.pos += 1;
            if !self.is_punct('{') {
                return self
                    .types
                    .find_by_name(&name)
                    .filter(|t| self.types.get(*t).is_enum_type())
                    .ok_or_else(|| format!("Undefined enum: {name}"));
            }
        }
        self.expect('{')?;
        let mut members = Vec::new();
        while !self.is_punct('}') {
            let Tok::Ident(n) = self.next() else {
                return Err("syntax error: expected an enumerator".into());
            };
            let mut v = None;
            if self.is_punct('=') {
                self.pos += 1;
                match self.next() {
                    Tok::Num(x) => v = Some(x),
                    _ => return Err("syntax error: expected a number".into()),
                }
            }
            members.push((n, v));
            if self.is_punct(',') {
                self.pos += 1;
            } else {
                break;
            }
        }
        self.expect('}')?;
        self.types.new_enum(&name, &members)
    }

    /// `declarator` or, when `abstract_ok`, `abstract_declarator`.
    fn declarator(&mut self, abstract_ok: bool) -> Result<Declarator, String> {
        self.enter()?;
        let mut nptr = 0;
        while self.is_punct('*') {
            self.pos += 1;
            nptr += 1;
            while matches!(self.peek(), Tok::Ident(n) if matches!(n.as_str(), "const" | "restrict" | "volatile"))
            {
                self.pos += 1;
            }
        }
        let mut d = self.direct_declarator(abstract_ok)?;
        for _ in 0..nptr {
            d.mods.push(Modifier::Pointer);
        }
        self.depth -= 1;
        Ok(d)
    }

    fn direct_declarator(&mut self, abstract_ok: bool) -> Result<Declarator, String> {
        let mut d = match self.peek().clone() {
            Tok::Ident(n) => {
                // A name that is also a type still names the declarator.
                self.pos += 1;
                Declarator {
                    ident: n,
                    ..Declarator::default()
                }
            }
            Tok::Punct('(') => {
                // `( declarator )`, or for an abstract declarator a parameter
                // list straight away.
                self.pos += 1;
                let inner = self.declarator(abstract_ok)?;
                self.expect(')')?;
                inner
            }
            _ if abstract_ok => Declarator::default(),
            _ => return Err("syntax error: expected an identifier".into()),
        };
        loop {
            if self.is_punct('[') {
                self.pos += 1;
                while matches!(self.peek(), Tok::Ident(n) if matches!(n.as_str(), "const" | "restrict" | "volatile"))
                {
                    self.pos += 1;
                }
                let n = match self.next() {
                    Tok::Num(n) if n <= i32::MAX as u64 => n as i32,
                    _ => return Err("syntax error: expected an array size".into()),
                };
                self.expect(']')?;
                d.mods.push(Modifier::Array(n));
            } else if self.is_punct('(') {
                self.pos += 1;
                let params = self.parameter_type_list()?;
                self.expect(')')?;
                d.mods.push(Modifier::Function(params));
            } else {
                break;
            }
        }
        Ok(d)
    }

    /// `parameter_type_list`: `None` marks `...`.
    fn parameter_type_list(&mut self) -> Result<Vec<Option<Declarator>>, String> {
        let mut out = Vec::new();
        loop {
            if *self.peek() == Tok::DotDotDot {
                self.pos += 1;
                out.push(None);
                break;
            }
            out.push(Some(self.parameter_declaration()?));
            if self.is_punct(',') {
                self.pos += 1;
                continue;
            }
            break;
        }
        Ok(out)
    }

    /// `parameter_declaration`.
    fn parameter_declaration(&mut self) -> Result<Declarator, String> {
        let spec = self.specifiers()?;
        let mut d = if self.is_punct(',') || self.is_punct(')') || *self.peek() == Tok::End {
            Declarator::default()
        } else {
            self.declarator(true)?
        };
        d.base = spec.base;
        d.flags |= spec.flags;
        Ok(d)
    }

    /// As `TypeDeclarator::buildType`.
    fn build_type(&mut self, base: Option<TypeId>, d: &Declarator) -> Result<TypeId, String> {
        let mut t = base.ok_or("Declaration without a base type")?;
        for m in d.mods.iter().rev() {
            t = self.modify(t, m)?;
        }
        Ok(t)
    }

    fn modify(&mut self, base: TypeId, m: &Modifier) -> Result<TypeId, String> {
        Ok(match m {
            Modifier::Pointer => {
                // PointerModifier::modType: the default data space's sizes.
                let (sz, ws) = (
                    self.types.config.data_addr_size,
                    self.types.config.data_wordsize,
                );
                self.types.get_type_pointer(sz, base, ws)
            }
            Modifier::Array(n) => self.types.get_array(*n, base),
            Modifier::Function(params) => {
                let mut pieces = self.pieces(params)?;
                pieces.outtype = Some(base);
                // TypeDeclarator::getModel: the default model.
                let (model, name) = self
                    .types
                    .config
                    .default_model
                    .clone()
                    .map(|(k, n)| (Some(k), n))
                    .unwrap_or((None, String::new()));
                pieces.model = model;
                self.types.get_code(pieces, &name)
            }
        })
    }

    /// The input side of a function modifier (`FunctionModifier`).
    fn pieces(&mut self, params: &[Option<Declarator>]) -> Result<ProtoPieces, String> {
        let mut list: Vec<Option<Declarator>> = params.to_vec();
        if list.len() == 1 {
            if let Some(d) = &list[0] {
                if d.mods.is_empty() && d.base.is_some_and(|b| self.types.get(b).meta == Meta::Void)
                {
                    list.clear();
                }
            }
        }
        let mut p = ProtoPieces {
            first_var_arg_slot: -1,
            ..ProtoPieces::default()
        };
        for d in &list {
            match d {
                None => p.first_var_arg_slot = p.intypes.len() as i32,
                Some(d) => {
                    let t = self.build_type(d.base, d)?;
                    p.intypes.push(t);
                    p.innames.push(d.ident.clone());
                }
            }
        }
        Ok(p)
    }
}

/// What one declaration says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Declaration {
    /// `extern` function: its prototype.
    Prototype(ProtoPieces),
    /// A typedef, a structure, union or enum definition: the type.
    Type(TypeId),
    /// A declaration of a named value of a type (for `map address`).
    Value(String, TypeId),
}

/// As `parse_C`: one declaration ending in `;`.
pub fn parse_c(types: &mut TypeFactory, text: &str) -> Result<Declaration, String> {
    let toks = lex(text)?;
    let mut p = Parser {
        toks,
        pos: 0,
        types,
        depth: 0,
    };
    let spec = p.specifiers()?;
    let mut decls = Vec::new();
    if !p.is_punct(';') {
        loop {
            decls.push(p.declarator(false)?);
            if p.is_punct(',') {
                p.pos += 1;
                continue;
            }
            break;
        }
    }
    p.expect(';')?;
    if *p.peek() != Tok::End {
        return Err("syntax error: text after the declaration".into());
    }
    if decls.len() > 1 {
        return Err("Parsed multiple declarations".into());
    }
    let Some(d) = decls.pop() else {
        // A bare struct, union or enum definition.
        return match spec.base {
            Some(t)
                if matches!(p.types.get(t).meta, Meta::Struct | Meta::Union)
                    || p.types.get(t).is_enum_type() =>
            {
                Ok(Declaration::Type(t))
            }
            _ => Err("Did not parse a datatype".into()),
        };
    };
    if spec.flags & F_EXTERN != 0 {
        // As TypeDeclarator::getPrototype.
        let Some(Modifier::Function(params)) = d.mods.first().cloned() else {
            return Err("Did not parse prototype as expected".into());
        };
        let mut pieces = p.pieces(&params)?;
        pieces.name = d.ident.clone();
        let mut out = spec.base.ok_or("Declaration without a base type")?;
        for m in d.mods[1..].iter().rev() {
            out = p.modify(out, m)?;
        }
        pieces.outtype = Some(out);
        return Ok(Declaration::Prototype(pieces));
    }
    let ty = p.build_type(spec.base, &d)?;
    if spec.flags & F_TYPEDEF != 0 {
        if d.ident.is_empty() {
            return Err("Missing identifier for typedef".into());
        }
        if p.types.get(ty).meta == Meta::Struct {
            p.types.set_name(ty, &d.ident);
            return Ok(Declaration::Type(ty));
        }
        let t = p.types.get_typedef(ty, &d.ident);
        return Ok(Declaration::Type(t));
    }
    Ok(Declaration::Value(d.ident, ty))
}

/// As `parse_type`: a type and a name (`int4 (*paiGlob)[16]`), with no
/// trailing `;`.
pub fn parse_type(types: &mut TypeFactory, text: &str) -> Result<(String, TypeId), String> {
    let toks = lex(text)?;
    let mut p = Parser {
        toks,
        pos: 0,
        types,
        depth: 0,
    };
    let d = p.parameter_declaration()?;
    if *p.peek() != Tok::End {
        return Err("syntax error: text after the type".into());
    }
    let ty = p.build_type(d.base, &d)?;
    Ok((d.ident, ty))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Kind;

    #[test]
    fn declarations_build_ghidras_types() {
        let mut t = TypeFactory::new(8, 1);
        let d = parse_c(&mut t, "struct InnerStruct { int8 a; float8 b; char c; };").unwrap();
        let Declaration::Type(s) = d else { panic!() };
        assert_eq!(t.get(s).size, 24);
        let d = parse_c(&mut t, "extern int4 *obtainPtr(char *nm,...);").unwrap();
        let Declaration::Prototype(p) = d else {
            panic!()
        };
        assert_eq!(p.name, "obtainPtr");
        assert_eq!(p.innames, vec!["nm"]);
        assert_eq!(p.first_var_arg_slot, 1);
        assert!(matches!(
            t.get(p.outtype.unwrap()).kind,
            Kind::Pointer { .. }
        ));
        let (name, ty) = parse_type(&mut t, "int4 (*paiGlob)[16]").unwrap();
        assert_eq!(name, "paiGlob");
        let Kind::Pointer { ptrto: to, .. } = t.get(ty).kind else {
            panic!()
        };
        assert!(matches!(t.get(to).kind, Kind::Array { count: 16, .. }));
        let d = parse_c(&mut t, "extern void f(void);").unwrap();
        let Declaration::Prototype(p) = d else {
            panic!()
        };
        assert!(p.intypes.is_empty());
    }

    #[test]
    fn hostile_declarations_are_errors_not_panics() {
        let s = "typedef struct { int4 a[4]; union { int8 b; float8 c; } u; } foo; extern foo *f(int4 (*g)(char *),...);";
        let mut t = TypeFactory::new(8, 1);
        for cut in 0..s.len() {
            let _ = parse_c(&mut t, &s[..cut]);
            let _ = parse_type(&mut t, &s[..cut]);
        }
        let mut seed = 99u32;
        for _ in 0..3000 {
            let mut b = s.as_bytes().to_vec();
            for _ in 0..3 {
                seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
                let k = (seed >> 8) as usize % b.len();
                b[k] = b"{}();,*[]=. aZ09"[(seed >> 16) as usize % 16];
            }
            let _ = parse_c(&mut t, &String::from_utf8_lossy(&b));
        }
        let deep = "int4 ".to_string() + &"(".repeat(500) + "x" + &")".repeat(500) + ";";
        assert!(parse_c(&mut t, &deep).is_err());
    }
}
