//! A SLEIGH compiler: Ghidra `.slaspec` text in, [`Sla`] tables out.
//!
//! It follows Ghidra's own compiler (`slgh_compile.cc`, `slghparse.y`,
//! `slghpatexpress.cc`) for everything that decides how bytes decode: the
//! preprocessor, display sections, pattern equations and their token
//! alignment, operand offsets and ordering, constructor ordering by
//! specialization, and context changes. Semantic sections become p-code
//! templates exactly as Ghidra's compiler makes them (`pcodecompile.cc`,
//! the consistency checker and optimizer of `slgh_compile.cc`), down to the
//! offsets of temporaries, so the p-code built from them is Ghidra's.
//!
//! Only the build script uses this module; nothing here runs at startup.

#![allow(dead_code)]

mod check;
mod finish;
mod lex;
mod parse;
mod pattern;
pub mod pre;
mod sem;

use super::model as m;
use std::collections::HashMap;
use std::path::Path;

pub use m::Sla;

/// Compile one `.slaspec`.
pub fn compile(path: &Path) -> Result<Sla, String> {
    let src = pre::Pre::new(HashMap::new()).run(path)?;
    let toks = lex::lex(&src.text).map_err(|e| format!("{}: {e}", path.display()))?;
    let name = path
        .file_stem()
        .map_or(String::new(), |s| s.to_string_lossy().into_owned());
    let mut c = Compiler::new(name, src.files.clone());
    c.lines = src.lines;
    c.toks = toks;
    c.parse()?;
    c.check_consistency()?;
    c.finish()
}

/// A global symbol.
#[derive(Clone, Debug)]
pub(crate) enum Sym {
    Space(u16),
    Token(u16),
    /// A token field or a context variable (value symbol); `ctx` is the
    /// context variable index for context fields.
    Field {
        expr: u32,
        ctx: Option<u16>,
    },
    VarList {
        list: u16,
        expr: u32,
    },
    Names {
        list: u16,
        expr: u32,
    },
    Values {
        list: u16,
        expr: u32,
    },
    Var(u32),
    Bitrange(u32),
    UserOp(u16),
    Macro(u16),
    Table(u16),
    Epsilon,
    Start,
    End,
    Next2,
    Section(u16),
}

/// A pattern equation, with the token pattern computed for it.
#[derive(Clone, Debug)]
pub(crate) struct Eq {
    pub kind: EqKind,
    pub pat: pattern::TokPat,
}

#[derive(Clone, Debug)]
pub(crate) enum EqKind {
    Operand(usize),
    Unconstrained(u32),
    Cmp(Cmp, u32, u32),
    And(Box<Eq>, Box<Eq>),
    Or(Box<Eq>, Box<Eq>),
    Cat(Box<Eq>, Box<Eq>),
    Left(Box<Eq>),
    Right(Box<Eq>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cmp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Eq {
    pub fn new(kind: EqKind) -> Eq {
        Eq {
            kind,
            pat: pattern::TokPat::default(),
        }
    }
}

/// An operand while its constructor is being built.
#[derive(Clone, Debug)]
pub(crate) struct OpB {
    pub name: String,
    pub def: Option<m::OpDef>,
    pub irrel: bool,
    pub code: bool,
    pub base: i32,
    pub rel: i32,
    pub min_len: u32,
    pub varlen: bool,
}

#[derive(Clone, Debug)]
pub(crate) struct CtorB {
    pub table: u16,
    pub ops: Vec<OpB>,
    pub print: Vec<m::Piece>,
    pub first_ws: i16,
    pub eq: Option<Eq>,
    pub context: Vec<m::CtxChange>,
    /// The main p-code section (`None` for `unimpl`) and named sections.
    pub tpl: Option<m::Tpl>,
    pub named: Vec<(u16, m::Tpl)>,
    pub file: u16,
    pub line: u32,
    /// Pattern after building; `None` until then.
    pub pat: Option<pattern::TokPat>,
    pub min_len: u32,
}

pub(crate) struct TableB {
    pub name: String,
    pub ctors: Vec<u32>,
    pub pat: Option<pattern::TokPat>,
    pub building: bool,
}

/// An open `with` block.
pub(crate) struct With {
    pub table: Option<u16>,
    /// Token range of the pattern, re-parsed for each constructor.
    pub pattern: Option<(usize, usize)>,
    /// Token range of the context block, likewise.
    pub actions: Option<(usize, usize)>,
}

pub(crate) struct Compiler {
    pub name: String,
    pub files: Vec<String>,
    pub lines: Vec<(u16, u32)>,
    pub toks: Vec<lex::Tk>,
    pub pos: usize,
    pub syms: HashMap<String, Sym>,
    pub big_endian: bool,
    pub endian_set: bool,
    pub alignment: u8,
    pub spaces: Vec<m::Space>,
    pub default_space: Option<u16>,
    pub tokens: Vec<m::Token>,
    pub vars: Vec<m::Var>,
    pub bitranges: Vec<(u32, u16, u16)>,
    pub context: Vec<m::CtxVar>,
    pub context_reg: Option<u32>,
    pub exprs: Vec<m::Expr>,
    pub lists: Vec<m::Attach>,
    pub tables: Vec<TableB>,
    pub ctors: Vec<CtorB>,
    pub userops: Vec<String>,
    pub macros: Vec<sem::MacroDef>,
    /// Which parameters of each macro are used as branch destinations.
    pub macro_code: Vec<Vec<bool>>,
    pub sections: Vec<String>,
    pub withs: Vec<With>,
    pub root: Option<u16>,
    /// Ghidra's unique base: the next temporary's offset.
    pub unique_base: u64,
    /// Ghidra's `unique_allocatemask` (1 once crossbuild is seen).
    pub unique_mask: u32,
    /// The largest `delayslot`.
    pub max_delay: u32,
}

/// Ghidra numbers its spaces `const`, `OTHER`, `unique`, then the
/// specification's own in the order they are defined; so does repX.
pub(crate) const CONST_SPACE: u16 = 0;
pub(crate) const UNIQUE_SPACE: u16 = 2;

impl Compiler {
    fn new(name: String, files: Vec<String>) -> Compiler {
        let mut c = Compiler {
            name,
            files,
            lines: Vec::new(),
            toks: Vec::new(),
            pos: 0,
            syms: HashMap::new(),
            big_endian: false,
            endian_set: false,
            alignment: 1,
            spaces: vec![
                m::Space {
                    name: "const".into(),
                    kind: m::SpaceKind::Const,
                    size: 8,
                    wordsize: 1,
                },
                m::Space {
                    name: "OTHER".into(),
                    kind: m::SpaceKind::Other,
                    size: 8,
                    wordsize: 1,
                },
                m::Space {
                    name: "unique".into(),
                    kind: m::SpaceKind::Unique,
                    size: 4,
                    wordsize: 1,
                },
            ],
            default_space: None,
            tokens: Vec::new(),
            vars: Vec::new(),
            bitranges: Vec::new(),
            context: Vec::new(),
            context_reg: None,
            exprs: Vec::new(),
            lists: Vec::new(),
            tables: Vec::new(),
            ctors: Vec::new(),
            userops: Vec::new(),
            macros: Vec::new(),
            macro_code: Vec::new(),
            sections: Vec::new(),
            withs: Vec::new(),
            root: None,
            unique_base: 0,
            unique_mask: 0,
            max_delay: 0,
        };
        for (n, s) in [
            ("const", Sym::Space(CONST_SPACE)),
            ("OTHER", Sym::Space(1)),
            ("unique", Sym::Space(UNIQUE_SPACE)),
            ("epsilon", Sym::Epsilon),
            ("inst_start", Sym::Start),
            ("inst_next", Sym::End),
            ("inst_next2", Sym::Next2),
        ] {
            c.syms.insert(n.into(), s);
        }
        c.table("instruction");
        c.root = Some(0);
        c
    }

    pub fn expr(&mut self, e: m::Expr) -> u32 {
        self.exprs.push(e);
        (self.exprs.len() - 1) as u32
    }

    /// Find or create a subtable.
    pub fn table(&mut self, name: &str) -> u16 {
        if let Some(Sym::Table(t)) = self.syms.get(name) {
            return *t;
        }
        let t = self.tables.len() as u16;
        self.tables.push(TableB {
            name: name.into(),
            ctors: Vec::new(),
            pat: None,
            building: false,
        });
        self.syms.insert(name.into(), Sym::Table(t));
        t
    }

    /// Where the current token came from.
    pub fn at(&self) -> String {
        let i = self.pos.min(self.toks.len().saturating_sub(1));
        let line = self.toks.get(i).map_or(0, |t| t.line) as usize;
        match self.lines.get(line) {
            Some(&(f, l)) => format!(
                "{}:{}",
                self.files.get(f as usize).map_or("?", String::as_str),
                l
            ),
            None => format!("{}:?", self.name),
        }
    }

    pub fn src(&self) -> (u16, u32) {
        let i = self.pos.min(self.toks.len().saturating_sub(1));
        let line = self.toks.get(i).map_or(0, |t| t.line) as usize;
        self.lines.get(line).copied().unwrap_or((0, 0))
    }

    pub fn err<T>(&self, msg: impl std::fmt::Display) -> Result<T, String> {
        Err(format!("{}: {msg}", self.at()))
    }
}
