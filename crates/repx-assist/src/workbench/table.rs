//! Every table of the workspace. Ghidra has a window for its symbols, its
//! strings, its bookmarks and so on, each a table with a filter; here one
//! engine sorts, filters, pages and writes out them all. What the tables are
//! and what their rows hold is in `sheets`. A table whose rows have an address
//! can also show anything known about that address, whatever the table is of.
//!
//! The page asks for the rows on screen. The rows of a table, and each order
//! they were put in, are kept until something changes the program, so a table
//! of a million symbols scrolls as lightly as one of ten.

use super::program::Program;
use super::sheets::{Row, Sheet, MAX_ROWS, SHEETS};
use super::{addr, hex, num, obj, text, Reply, Workbench};
use repx_core::regex::Regex;
use repx_core::Json;
use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

/// Rows in one reply.
const MAX_PAGE: usize = 1000;
/// Characters of a cell on the page; a file gets them all.
const MAX_CELL: usize = 400;
/// Tables, and orders of tables, kept at once.
const KEPT: usize = 24;
/// How long a page may wait for the prototypes on it, which take decompiling,
/// and how long an order or a filter that needs every one of them.
const PAGE_PATIENCE: Duration = Duration::from_millis(80);
const PATIENCE: Duration = Duration::from_millis(250);
/// Wider cells are cut in a table for a terminal.
const WIDEST: usize = 60;
/// Rows one edit may change.
const MAX_EDIT: usize = 20_000;
/// Different values of a column listed at once.
const MAX_VALUES: usize = 200;

/// What a column holds: how it lines up, sorts and answers a filter.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Holds {
    Address,
    Count,
    /// A number with a fraction.
    Real,
    /// Words, for reading.
    Text,
    /// Code and names, in the code's font.
    Code,
    Flag,
}

impl Holds {
    fn id(self) -> &'static str {
        match self {
            Holds::Address => "address",
            Holds::Count => "count",
            Holds::Real => "real",
            Holds::Text => "text",
            Holds::Code => "code",
            Holds::Flag => "flag",
        }
    }

    fn number(self) -> bool {
        matches!(self, Holds::Address | Holds::Count | Holds::Real)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Column {
    pub id: &'static str,
    pub name: &'static str,
    pub holds: Holds,
    /// One line about it, for the column chooser.
    pub about: &'static str,
}

pub(super) const fn column(
    id: &'static str,
    name: &'static str,
    holds: Holds,
    about: &'static str,
) -> Column {
    Column {
        id,
        name,
        holds,
        about,
    }
}

const AT: Column = column("at", "Address", Holds::Address, "Where it is");

/// What any table can show of the address its rows are at.
#[rustfmt::skip]
const PLACE: [Column; 26] = [
    column("label", "Label", Holds::Code, "The name at the address"),
    column("where", "Where", Holds::Code, "The function and how far into it, or the section"),
    column("unit", "Code unit", Holds::Code, "The instruction or the data there"),
    column("bytes", "Bytes", Holds::Code, "Its bytes"),
    column("length", "Length", Holds::Count, "How many bytes it takes"),
    column("comment", "Comment", Holds::Text, "The comment there"),
    column("function", "Function", Holds::Code, "The function it is in"),
    column("signature", "Signature", Holds::Code, "That function's prototype"),
    column("convention", "Convention", Holds::Text, "How that function takes its arguments"),
    column("params", "Parameters", Holds::Count, "How many parameters that function has"),
    column("fsize", "Function size", Holds::Count, "That function's size in bytes"),
    column("block", "Block", Holds::Code, "The block of memory it is in"),
    column("perms", "Access", Holds::Code, "What may be done to that memory"),
    column("offset", "File offset", Holds::Address, "Where the file holds it"),
    column("namespace", "Namespace", Holds::Code, "The namespace of its name"),
    column("refs", "References", Holds::Count, "How often something refers to it"),
    column("inside", "Offcut references", Holds::Count, "How often something refers into its middle"),
    column("users", "Used by", Holds::Code, "The functions that refer to it"),
    column("src", "Source line", Holds::Code, "The line of source it comes from"),
    column("source", "Source", Holds::Text, "Who gave it its name"),
    column("tags", "Tags", Holds::Text, "The tags of that function"),
    column("noreturn", "Never returns", Holds::Flag, "Whether that function never returns"),
    column("varargs", "Varargs", Holds::Flag, "Whether that function takes more arguments than it names"),
    column("thunk", "Thunk", Holds::Flag, "Whether that function only passes the call on"),
    column("bookmark", "Bookmark", Holds::Text, "The bookmark there"),
    column("colour", "Colour", Holds::Text, "The colour given to it"),
];

/// Columns that take decompiling, so are filled in as they are worked out.
const SLOW: [&str; 3] = ["signature", "params", "varargs"];

/// A sheet's columns: the address, its own, and what any address has.
pub(super) fn columns(s: &Sheet) -> Vec<Column> {
    let mut v: Vec<Column> = Vec::new();
    if s.placed {
        v.push(AT);
    }
    v.extend(s.own);
    if s.placed {
        let more = PLACE.iter().filter(|c| !s.own.iter().any(|o| o.id == c.id));
        v.extend(more.copied());
    }
    v
}

#[derive(Clone, PartialEq, Debug)]
pub(super) enum Cell {
    None,
    Address(u64),
    Count(i64),
    Real(f64),
    Text(String),
    Flag(bool),
}

impl Cell {
    pub(super) fn text(s: impl Into<String>) -> Cell {
        Cell::Text(s.into())
    }

    /// A text cell, or nothing where there is no text.
    pub(super) fn some(s: Option<impl Into<String>>) -> Cell {
        s.map_or(Cell::None, |s| Cell::Text(s.into()))
    }

    pub(super) fn count(n: usize) -> Cell {
        Cell::Count(n.min(i64::MAX as usize) as i64)
    }

    /// As it reads in a file, and as a filter looks at it.
    pub(super) fn plain(&self) -> String {
        match self {
            Cell::None => String::new(),
            Cell::Address(a) => format!("0x{a:x}"),
            Cell::Count(n) => n.to_string(),
            Cell::Real(x) => format!("{x:.2}"),
            Cell::Text(t) => t.clone(),
            Cell::Flag(b) => if *b { "yes" } else { "no" }.into(),
        }
    }

    fn json(&self, most: usize) -> Json {
        match self {
            Cell::None => Json::Null,
            Cell::Address(a) => hex(*a),
            Cell::Count(n) => Json::I64(*n),
            Cell::Real(_) => Json::str(self.plain()),
            Cell::Flag(b) => Json::Bool(*b),
            Cell::Text(t) => match t.char_indices().nth(most) {
                Some((i, _)) => Json::str(format!("{}…", &t[..i])),
                None => Json::str(t.clone()),
            },
        }
    }

    /// In thousandths, so that every address and every fraction shown has one.
    fn number(&self) -> Option<i128> {
        match self {
            Cell::Address(a) => Some(i128::from(*a) * 1000),
            Cell::Count(n) => Some(i128::from(*n) * 1000),
            Cell::Real(x) => Some((x * 1000.0) as i128),
            _ => None,
        }
    }
}

// ---- filters ----

/// A number as people write sizes and addresses, in thousandths: `4096`,
/// `0x1000`, `4k`, `7.5`, `-1`.
fn quantity(s: &str) -> Option<i128> {
    let (neg, s) = match s.strip_prefix('-') {
        Some(s) => (true, s),
        None => (false, s),
    };
    let v = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        i128::from(u64::from_str_radix(h, 16).ok()?) * 1000
    } else {
        let (n, by) = match s.as_bytes().last()? {
            b'k' | b'K' => (&s[..s.len() - 1], 1024),
            b'm' | b'M' => (&s[..s.len() - 1], 1024 * 1024),
            _ => (s, 1),
        };
        let (whole, part) = n.split_once('.').unwrap_or((n, "0"));
        if part.is_empty() || !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let part: i128 = format!("{part:0<3}")[..3].parse().ok()?;
        (i128::from(whole.parse::<u64>().ok()?) * 1000 + part) * by
    };
    Some(if neg { -v } else { v })
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Is {
    Has,
    Equal,
    Less,
    More,
    AtMost,
    AtLeast,
}

#[derive(Debug)]
enum Test {
    /// Text it contains, or is, in lower case; with the number it reads as.
    Word(Is, String, Option<i128>),
    Like(Regex),
    /// `*`: there is something there.
    Some,
    /// `(this|that)`: any of these.
    Any(Vec<Test>),
}

#[derive(Debug)]
struct Term {
    not: bool,
    /// One column, or any that shows text.
    column: Option<usize>,
    test: Test,
}

/// Terms that must all hold, in groups any of which may.
#[derive(Debug)]
pub(super) struct Filter(Vec<Vec<Term>>);

/// Where a list of alternatives that begins at `from`, `(this|"that one")`,
/// ends. Brackets that hold no `|`, or go on after the last, are just text.
fn list_end(c: &[char], from: usize) -> Option<usize> {
    let (mut quoted, mut bars) = (false, 0);
    for k in from + 1..c.len() {
        match c[k] {
            '"' if !quoted || c[k - 1] != '\\' => quoted = !quoted,
            '|' if !quoted => bars += 1,
            ')' if !quoted => {
                let last = c.get(k + 1).map_or(true, |x| x.is_whitespace());
                return (last && bars > 0).then_some(k);
            }
            _ => {}
        }
    }
    None
}

/// The alternatives of `this|"that one"`, each as it would stand alone.
fn alternatives(s: &str) -> Vec<String> {
    let (mut out, mut now, mut quoted) = (Vec::new(), String::new(), false);
    for x in s.chars() {
        match x {
            '"' if now.ends_with('\\') => {
                now.pop();
                now.push('"');
                continue;
            }
            '"' => quoted = !quoted,
            '|' if !quoted => {
                out.push(std::mem::take(&mut now));
                continue;
            }
            _ => {}
        }
        now.push(x);
    }
    out.push(now);
    let trimmed = out.iter().map(|t| t.trim().to_string());
    trimmed.filter(|t| !t.is_empty()).collect()
}

/// Split at spaces, keeping `"quoted text"`, `/expressions/` and
/// `(lists|of|words)` whole.
fn pieces(s: &str) -> Vec<String> {
    let c: Vec<char> = s.chars().collect();
    let (mut out, mut now, mut i) = (Vec::new(), String::new(), 0);
    while i < c.len() {
        let begins = now.is_empty() || now.ends_with([':', '=', '~', '<', '>', '-', '!']);
        if c[i].is_whitespace() {
            if !now.is_empty() {
                out.push(std::mem::take(&mut now));
            }
            i += 1;
        } else if c[i] == '"' && begins {
            // `\"` stands for a quote, unless the text ends there: `"C:\"`.
            let quote = |&k: &usize| c[k] == '"';
            let ends = |k: &usize| quote(k) && c[k - 1] != '\\';
            let end = (i + 1..c.len()).find(ends);
            let end = end.or_else(|| (i + 1..c.len()).find(quote));
            let end = end.unwrap_or(c.len());
            now.push('"');
            now += &c[i + 1..end]
                .iter()
                .collect::<String>()
                .replace("\\\"", "\"");
            now.push('"');
            i = end + 1;
        } else if c[i] == '/' && begins {
            // An expression ends at a slash before a space; a path has none.
            let ends = |&k: &usize| {
                c[k] == '/' && c[k - 1] != '\\' && c.get(k + 1).map_or(true, |x| x.is_whitespace())
            };
            let end = (i + 2..c.len()).find(ends).unwrap_or(i);
            now.extend(&c[i..=end]);
            i = end + 1;
        } else if let Some(end) = list_end(&c, i).filter(|_| c[i] == '(' && begins) {
            now.extend(&c[i..=end]);
            i = end + 1;
        } else {
            now.push(c[i]);
            i += 1;
        }
    }
    if !now.is_empty() {
        out.push(now);
    }
    out
}

/// The column a filter names, by its id, its name, or enough of either.
fn named(columns: &[Column], q: &str) -> Option<usize> {
    let q: String = q.to_lowercase().split_whitespace().collect();
    let spell = |s: &str| s.to_lowercase().split_whitespace().collect::<String>();
    let is = |c: &Column| spell(c.id) == q || spell(c.name) == q;
    if let Some(i) = columns.iter().position(is) {
        return Some(i);
    }
    let begins = |c: &Column| spell(c.id).starts_with(&q) || spell(c.name).starts_with(&q);
    let mut some = columns.iter().enumerate().filter(|(_, c)| begins(c));
    let first = some.next().filter(|_| q.len() > 2)?;
    some.next().is_none().then_some(first.0)
}

impl Filter {
    /// Words that must all appear, in any column with text; `"a phrase"`;
    /// `/an expression/`; `-word` for rows without it; and by column
    /// `name:word`, `name="a phrase"`, `name~/expression/`, `refs=0`,
    /// `size>4k`, `at<=0x4000`, `kind=(read|write)` for either, `comment:*` for
    /// any at all. A `|` between terms means either side.
    pub(super) fn parse(q: &str, columns: &[Column]) -> Result<Filter, String> {
        let mut groups: Vec<Vec<Term>> = vec![Vec::new()];
        for t in pieces(q) {
            if t == "|" || t == "OR" {
                groups.push(Vec::new());
                continue;
            }
            let (not, rest) = match t.strip_prefix(['-', '!']) {
                Some(r) if !r.is_empty() => (true, r),
                _ => (false, t.as_str()),
            };
            // `name!=x` reads as `-name=x`.
            let (column, test, other) = match Self::by_column(rest, columns)? {
                Some((c, test, other)) => (Some(c), test, other),
                None => (None, Self::test(rest, Is::Has)?, false),
            };
            if let Some(g) = groups.last_mut() {
                g.push(Term {
                    not: not != other,
                    column,
                    test,
                });
            }
        }
        groups.retain(|g| !g.is_empty());
        Ok(Filter(groups))
    }

    /// The column a term names, its test, and whether it is one of `!=`.
    fn by_column(t: &str, columns: &[Column]) -> Result<Option<(usize, Test, bool)>, String> {
        let Some(at) = t.find([':', '=', '~', '<', '>', '!']) else {
            return Ok(None);
        };
        let op = &t[at..];
        let ops: [(&str, Is, bool); 9] = [
            ("!=", Is::Equal, true),
            ("<=", Is::AtMost, false),
            (">=", Is::AtLeast, false),
            ("==", Is::Equal, false),
            (":", Is::Has, false),
            ("=", Is::Equal, false),
            ("~", Is::Has, false),
            ("<", Is::Less, false),
            (">", Is::More, false),
        ];
        // `std::string` is a name, not a column.
        if op.starts_with("::") {
            return Ok(None);
        }
        let Some((o, is, not)) = ops.into_iter().find(|o| op.starts_with(o.0)) else {
            return Ok(None);
        };
        let Some(c) = named(columns, &t[..at]) else {
            return Ok(None);
        };
        let value = &op[o.len()..];
        if value.is_empty() {
            return Ok(None);
        }
        let test = if o == "~" && !(value.len() > 1 && value.starts_with('/')) {
            Test::Like(Regex::new(value.trim_matches('"'), true)?)
        } else {
            Self::test(value, is)?
        };
        let ordered = matches!(is, Is::Less | Is::More | Is::AtMost | Is::AtLeast);
        if ordered && !columns[c].holds.number() {
            return Err(format!("{} isn't a number to compare", columns[c].name));
        }
        if ordered && !matches!(&test, Test::Word(_, _, Some(_))) {
            return Err(format!("{value} isn't a number"));
        }
        Ok(Some((c, test, not)))
    }

    fn test(v: &str, is: Is) -> Result<Test, String> {
        let list = v.strip_prefix('(').and_then(|v| v.strip_suffix(')'));
        if let Some(l) = list.filter(|l| l.contains('|')) {
            let any: Result<Vec<Test>, String> =
                alternatives(l).iter().map(|v| Self::test(v, is)).collect();
            return Ok(Test::Any(any?));
        }
        if v.len() > 2 && v.starts_with('/') && v.ends_with('/') {
            return Ok(Test::Like(Regex::new(&v[1..v.len() - 1], true)?));
        }
        if v == "*" {
            return Ok(Test::Some);
        }
        let bare = v.strip_prefix('"').and_then(|v| v.strip_suffix('"'));
        let w = bare.unwrap_or(v);
        Ok(Test::Word(is, w.to_lowercase(), quantity(w)))
    }

    /// Whether a row passes; `cell` works out one of its cells.
    fn holds(&self, texts: &[usize], columns: &[Column], cell: &dyn Fn(usize) -> Cell) -> bool {
        self.0.is_empty()
            || self.0.iter().any(|g| {
                g.iter().all(|t| {
                    let yes = match t.column {
                        Some(c) => Self::answers(&t.test, &cell(c), columns[c].holds),
                        None => texts
                            .iter()
                            .any(|&c| Self::answers(&t.test, &cell(c), columns[c].holds)),
                    };
                    yes != t.not
                })
            })
    }

    fn answers(t: &Test, c: &Cell, holds: Holds) -> bool {
        match t {
            Test::Some => !matches!(key_of(c), Key::None),
            Test::Like(r) => r.is_match(&c.plain()),
            Test::Any(any) => any.iter().any(|t| Self::answers(t, c, holds)),
            Test::Word(is, w, n) => Self::word(*is, w, *n, c, holds),
        }
    }

    fn word(is: Is, w: &str, n: Option<i128>, c: &Cell, holds: Holds) -> bool {
        // Addresses are hexadecimal with or without their 0x.
        let n = match holds {
            Holds::Address if !w.starts_with("0x") => u64::from_str_radix(w, 16)
                .ok()
                .map(|a| i128::from(a) * 1000),
            _ => n,
        };
        let compare = |o: &dyn Fn(i128, i128) -> bool| match (c.number(), n) {
            (Some(a), Some(b)) => o(a, b),
            _ => false,
        };
        match (is, c) {
            (Is::Less, _) => compare(&|a, b| a < b),
            (Is::More, _) => compare(&|a, b| a > b),
            (Is::AtMost, _) => compare(&|a, b| a <= b),
            (Is::AtLeast, _) => compare(&|a, b| a >= b),
            (Is::Equal, Cell::Address(_) | Cell::Count(_)) => compare(&|a, b| a == b),
            (Is::Has, Cell::Count(_)) => compare(&|a, b| a == b),
            // A fraction equals what it is shown as.
            (Is::Equal | Is::Has, Cell::Real(_)) => c.plain() == w,
            (Is::Has, Cell::Address(a)) => {
                format!("{a:x}").contains(w.strip_prefix("0x").unwrap_or(w))
            }
            (_, Cell::Flag(b)) => match w {
                "yes" | "true" | "1" | "on" => *b,
                "no" | "false" | "0" | "off" => !*b,
                _ => false,
            },
            (Is::Equal, c) => c.plain().to_lowercase() == w,
            (Is::Has, c) => c.plain().to_lowercase().contains(w),
        }
    }
}

// ---- order ----

/// What a cell sorts by. Rows with nothing there come last either way.
#[derive(Debug, PartialEq)]
enum Key {
    Number(i128),
    Text(String),
    None,
}

fn key_of(c: &Cell) -> Key {
    match c {
        Cell::None => Key::None,
        Cell::Flag(b) => Key::Number(i128::from(!*b)),
        Cell::Text(t) if t.is_empty() => Key::None,
        Cell::Text(t) => Key::Text(t.to_lowercase()),
        c => c.number().map_or(Key::None, Key::Number),
    }
}

fn compare(a: &Key, b: &Key, down: bool) -> Ordering {
    let way = |o: Ordering| if down { o.reverse() } else { o };
    match (a, b) {
        (Key::None, Key::None) => Ordering::Equal,
        (Key::None, _) => Ordering::Greater,
        (_, Key::None) => Ordering::Less,
        (Key::Number(a), Key::Number(b)) => way(a.cmp(b)),
        (Key::Text(a), Key::Text(b)) => way(a.cmp(b)),
        (Key::Number(_), Key::Text(_)) => Ordering::Less,
        (Key::Text(_), Key::Number(_)) => Ordering::Greater,
    }
}

/// What `f` gives for each of `n` rows, in order; on every core where there
/// are many.
fn each<T: Send>(n: usize, f: impl Fn(usize) -> T + Sync) -> Vec<T> {
    let cpus = if cfg!(target_family = "wasm") {
        1
    } else {
        std::thread::available_parallelism().map_or(1, |n| n.get().min(16))
    };
    if n < 4096 || cpus < 2 {
        return (0..n).map(f).collect();
    }
    let size = n.div_ceil(cpus);
    let part = |k: usize| (k * size).min(n)..((k + 1) * size).min(n);
    std::thread::scope(|s| {
        let f = &f;
        let all: Vec<_> = (0..cpus)
            .map(|k| s.spawn(move || part(k).map(f).collect::<Vec<T>>()))
            .collect();
        let joined = all.into_iter().map(|t| match t.join() {
            Ok(v) => v,
            Err(e) => std::panic::resume_unwind(e),
        });
        joined.flatten().collect()
    })
}

// ---- requests ----

/// A table as asked for: its rows, its columns, and the order of what passes.
pub(super) struct Sorted {
    pub sheet: &'static Sheet,
    pub columns: Vec<Column>,
    /// Columns asked for, or those a table starts with.
    pub shown: Vec<usize>,
    pub rows: Arc<Vec<Row>>,
    pub order: Arc<Vec<u32>>,
    /// What is wrong with the filter, which then passes everything.
    pub problem: Option<String>,
    /// Functions whose prototypes the order or the filter still waits for, of
    /// how many: it is settled once none are left.
    pub waits: Option<(usize, usize)>,
}

/// What of a request says which rows a table has.
const ASKS: [&str; 9] = [
    "what", "of", "inside", "ranges", "min", "max", "all", "wide", "tag",
];

fn sheet_of(r: &Json) -> Result<&'static Sheet, String> {
    let id = text(r, "what");
    SHEETS
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| format!("no table {id:?}"))
}

/// Whether a column of a sheet waits for the decompiler.
fn slow(s: &Sheet, c: &Column) -> bool {
    SLOW.contains(&c.id) && !s.own.iter().any(|o| o.id == c.id)
}

/// `{"do":"tables"}`: every table there is, with its columns. Those marked
/// `place` say something of the address, whatever the table is of.
pub fn tables() -> Json {
    let sheets = SHEETS.iter().map(|s| {
        let columns = columns(s)
            .iter()
            .map(|c| {
                let own = c.id == AT.id || s.own.iter().any(|o| o.id == c.id);
                obj(vec![
                    ("id", Json::str(c.id)),
                    ("name", Json::str(c.name)),
                    ("holds", Json::str(c.holds.id())),
                    ("about", Json::str(c.about)),
                    ("place", Json::Bool(!own)),
                ])
            })
            .collect();
        let begins = s.begins.iter().map(|c| Json::str(*c)).collect();
        obj(vec![
            ("id", Json::str(s.id)),
            ("name", Json::str(s.name)),
            ("one", Json::str(s.one)),
            ("about", Json::str(s.about)),
            ("like", Json::str(s.like)),
            ("placed", Json::Bool(s.placed)),
            ("columns", Json::Array(columns)),
            ("begins", Json::Array(begins)),
        ])
    });
    obj(vec![("tables", Json::Array(sheets.collect()))])
}

impl Workbench {
    /// The rows a request is about, in the order it asks for.
    pub(super) fn sorted(&mut self, r: &Json) -> Result<(Arc<Program>, Sorted), String> {
        let sheet = sheet_of(r)?;
        let p = self.program();
        let part = |k: &&str| r.get(k).map(|v| format!("{k}={v};"));
        let ask: String = ASKS.iter().filter_map(part).collect();
        let kept = self.tables.iter().find(|t| t.0 == ask);
        let rows = match kept.map(|t| t.1.clone()) {
            Some(rows) => rows,
            None => {
                let rows = Arc::new(self.sheet_rows(&p, sheet.id, r)?);
                if self.tables.len() >= KEPT {
                    self.tables.remove(0);
                }
                self.tables.push((ask.clone(), rows.clone()));
                rows
            }
        };
        let columns = columns(sheet);
        let position = |id: &str| columns.iter().position(|c| c.id == id);
        let asked = r.get("columns").and_then(Json::as_array).unwrap_or(&[]);
        let mut shown: Vec<usize> = asked.iter().filter_map(|c| position(c.as_str()?)).collect();
        if shown.is_empty() {
            shown = sheet.begins.iter().filter_map(|id| position(id)).collect();
        }
        // `"sort":[["refs",true],["name",false]]`: by one column, then another.
        let by: Vec<(usize, bool)> = r
            .get("sort")
            .and_then(Json::as_array)
            .unwrap_or(&[])
            .iter()
            .filter_map(|s| {
                let s = s.as_array()?;
                let down = s.get(1).and_then(Json::as_bool).unwrap_or(false);
                Some((position(s.first()?.as_str()?)?, down))
            })
            .collect();
        let q = text(r, "filter").trim().to_string();
        let (filter, problem) = match Filter::parse(&q, &columns) {
            Ok(f) => (f, None),
            Err(e) => (Filter(Vec::new()), Some(e)),
        };
        // A word looks in the columns on screen, so those matter to what
        // passes as soon as there is one.
        let words = filter.0.iter().flatten().any(|t| t.column.is_none());
        let looks: Vec<usize> = if words {
            let read = |c: &usize| !matches!(columns[*c].holds, Holds::Count | Holds::Flag);
            shown.iter().copied().filter(read).collect()
        } else {
            Vec::new()
        };
        let key = format!("{ask}|{q}|{looks:?}|{by:?}");
        let mut out = Sorted {
            sheet,
            columns,
            shown,
            rows,
            order: Arc::default(),
            problem,
            waits: None,
        };
        if let Some(o) = self.orders.iter().find(|o| o.0 == key) {
            out.order = o.1.clone();
            return Ok((p, out));
        }
        let (rows, columns) = (&out.rows, &out.columns);
        let named = filter.0.iter().flatten().filter_map(|t| t.column);
        let mut needs = named
            .chain(looks.iter().copied())
            .chain(by.iter().map(|b| b.0));
        if needs.any(|c| slow(sheet, &columns[c])) {
            let of: BTreeSet<u64> = rows
                .iter()
                .filter_map(|r| self.owner(r.at))
                .map(|f| f.addr)
                .collect();
            let left = self.protos(&p, &of, PATIENCE);
            out.waits = (left > 0).then_some((left, of.len()));
        }
        let cell = |i: u32, c: usize| self.cell(&p, sheet, &rows[i as usize], columns[c].id);
        let mut order: Vec<u32> = (0..rows.len() as u32).collect();
        if !filter.0.is_empty() {
            let passes = |i: usize| filter.holds(&looks, columns, &|c| cell(i as u32, c));
            let passed = each(rows.len(), passes);
            order.retain(|&i| passed[i as usize]);
        }
        if !by.is_empty() {
            let keys: Vec<(Vec<Key>, bool)> = by
                .iter()
                .map(|&(c, down)| (each(order.len(), |k| key_of(&cell(order[k], c))), down))
                .collect();
            let mut places: Vec<u32> = (0..order.len() as u32).collect();
            places.sort_unstable_by(|&a, &b| {
                keys.iter()
                    .map(|(k, down)| compare(&k[a as usize], &k[b as usize], *down))
                    .find(|o| o.is_ne())
                    .unwrap_or_else(|| a.cmp(&b))
            });
            order = places.into_iter().map(|k| order[k as usize]).collect();
        }
        out.order = Arc::new(order);
        if out.waits.is_none() {
            if self.orders.len() >= KEPT {
                self.orders.remove(0);
            }
            self.orders.push((key, out.order.clone()));
        }
        Ok((p, out))
    }

    /// `{"do":"table","what":"symbols","from":0,"count":200,"filter":"…",
    /// "sort":[["refs",true]],"columns":["at","name"],"find":"0x…"}`: a page of
    /// a table. `total` rows of `all` pass the filter; `at` is the row of the
    /// address looked for, or of what it is inside. With `waits`, prototypes
    /// are still being worked out: ask again for the rest. A row is its kind
    /// `k`, its address `a` (or its name `n`), where it leads `t`, what its
    /// instruction does to the flow `f`, and its cells `c`.
    pub(super) fn table(&mut self, r: &Json) -> Reply {
        let (p, t) = self.sorted(r)?;
        let from = r.get("from").and_then(Json::as_u64).unwrap_or(0) as usize;
        let count = r.get("count").and_then(Json::as_u64).unwrap_or(200) as usize;
        let from = from.min(t.order.len());
        let to = from.saturating_add(count.min(MAX_PAGE)).min(t.order.len());
        let page: Vec<&Row> = t.order[from..to]
            .iter()
            .map(|&i| &t.rows[i as usize])
            .collect();
        let mut waits = t.waits;
        if t.shown.iter().any(|&c| slow(t.sheet, &t.columns[c])) {
            let of = page.iter().filter_map(|r| self.owner(r.at));
            let of: BTreeSet<u64> = of.map(|f| f.addr).collect();
            let left = self.protos(&p, &of, PAGE_PATIENCE);
            waits = waits.or((left > 0).then_some((left, of.len())));
        }
        let units = t.shown.iter().any(|&c| t.columns[c].id == "unit");
        let rows = page
            .iter()
            .map(|row| {
                let cell = |&c: &usize| {
                    let cell = self.cell(&p, t.sheet, row, t.columns[c].id);
                    cell.json(MAX_CELL)
                };
                let mut v = vec![
                    ("k", Json::str(row.kind)),
                    ("c", Json::Array(t.shown.iter().map(cell).collect())),
                ];
                if t.sheet.placed {
                    v.push(("a", hex(row.at)));
                } else {
                    v.push(("n", Json::str(row.text())));
                }
                if t.sheet.leads {
                    v.push(("t", hex(row.to)));
                }
                // For the colour of what the instruction does.
                let flow = units.then(|| self.unit(&p, row.at).insn).flatten();
                match flow.map_or("", |i| super::shown::flow_name(&i)) {
                    "" => {}
                    f => v.push(("f", Json::str(f))),
                }
                obj(v)
            })
            .collect();
        let ids = t.shown.iter().map(|&c| Json::str(t.columns[c].id));
        let mut v = vec![
            ("what", Json::str(t.sheet.id)),
            ("all", num(t.rows.len())),
            ("total", num(t.order.len())),
            ("from", num(from)),
            ("columns", Json::Array(ids.collect())),
            ("rows", Json::Array(rows)),
        ];
        if t.rows.len() >= MAX_ROWS {
            v.push(("more", Json::Bool(true)));
        }
        // What a table of references is about.
        if r.get("of").is_some() {
            let a = addr(r, "of")?;
            let name = match t.sheet.id {
                "refs" | "string-refs" => self.pointed(a),
                _ => self
                    .owner(a)
                    .map_or_else(|| self.label(a), |f| f.name.clone()),
            };
            let of = vec![("addr", hex(a)), ("name", Json::str(name))];
            v.push(("of", obj(of)));
        }
        if let Some(e) = &t.problem {
            v.push(("problem", Json::str(e.clone())));
        }
        if let Some((left, of)) = waits {
            v.push(("waits", obj(vec![("left", num(left)), ("of", num(of))])));
        }
        if r.get("find").is_some() && t.sheet.placed {
            let a = addr(r, "find")?;
            let row = |&i: &u32| &t.rows[i as usize];
            let exact = t.order.iter().position(|i| row(i).at == a);
            let around = || {
                let near = |i: &u32| {
                    let of = self.row_ranges(&p, t.sheet, row(i));
                    of.iter().any(|x| x.0 <= a && a < x.1)
                };
                // Looking into each row is for tables small enough to do so.
                (t.order.len() <= 200_000)
                    .then(|| t.order.iter().position(near))
                    .flatten()
            };
            let found = exact.or_else(around);
            v.push(("at", found.map_or(Json::Null, num)));
        }
        Ok(obj(v))
    }

    /// `{"do":"table-values","column":"type",…}`: what a column holds in the
    /// rows that pass the filter, as `[value, rows]` with the most frequent
    /// first. Of numbers, also the least, the most and the sum, and in
    /// `powers` how many rows hold 0, 1, 2 to 3, 4 to 7 and so on.
    pub(super) fn table_values(&mut self, r: &Json) -> Reply {
        let (p, t) = self.sorted(r)?;
        let id = text(r, "column");
        let c = t.columns.iter().find(|c| c.id == id);
        let c = *c.ok_or_else(|| format!("{} have no column {id:?}", t.sheet.name))?;
        let row = |k: usize| &t.rows[t.order[k] as usize];
        let mut waits = t.waits;
        if slow(t.sheet, &c) {
            let of = (0..t.order.len()).filter_map(|k| self.owner(row(k).at));
            let of: BTreeSet<u64> = of.map(|f| f.addr).collect();
            let left = self.protos(&p, &of, PATIENCE);
            waits = waits.or((left > 0).then_some((left, of.len())));
        }
        let cells = each(t.order.len(), |k| self.cell(&p, t.sheet, row(k), c.id));
        let mut all: HashMap<String, (usize, usize)> = HashMap::new();
        let mut powers = [0usize; 65];
        let (mut least, mut most, mut sum) = (i64::MAX, i64::MIN, 0i64);
        for (k, cell) in cells.iter().enumerate() {
            all.entry(cell.plain()).or_insert((0, k)).0 += 1;
            if let Cell::Count(n) = *cell {
                (least, most) = (least.min(n), most.max(n));
                sum = sum.saturating_add(n);
                if n >= 0 {
                    powers[(64 - n.leading_zeros()) as usize] += 1;
                }
            }
        }
        let different = all.len();
        let mut all: Vec<(usize, usize)> = all.into_values().collect();
        // As many of each: in the order the table has them.
        all.sort_unstable_by_key(|&(n, first)| (std::cmp::Reverse(n), first));
        let values = all.iter().take(MAX_VALUES);
        let values = values.map(|&(n, k)| Json::Array(vec![cells[k].json(MAX_CELL), num(n)]));
        let mut v = vec![
            ("column", Json::str(c.id)),
            ("rows", num(cells.len())),
            ("different", num(different)),
            ("values", Json::Array(values.collect())),
        ];
        if least <= most {
            let used = powers.iter().rposition(|&n| n > 0).map_or(0, |k| k + 1);
            v.push(("min", Json::I64(least)));
            v.push(("max", Json::I64(most)));
            v.push(("sum", Json::I64(sum)));
            let powers = powers[..used].iter().map(|&n| num(n)).collect();
            v.push(("powers", Json::Array(powers)));
        }
        if let Some((left, of)) = waits {
            v.push(("waits", obj(vec![("left", num(left)), ("of", num(of))])));
        }
        Ok(obj(v))
    }

    /// The rows of a request that are meant: those at `"rows":[…]`, counted in
    /// its order, or all that pass. `[4,9]` among them stands for 4 to 8.
    fn meant<'t>(t: &'t Sorted, r: &Json) -> Vec<&'t Row> {
        let row = |k: usize| t.order.get(k).map(|&i| &t.rows[i as usize]);
        let Some(v) = r.get("rows").and_then(Json::as_array) else {
            return (0..t.order.len()).filter_map(row).collect();
        };
        let at = |k: &Json| Some((k.as_u64()? as usize).min(t.order.len()));
        v.iter()
            .filter_map(|k| match k.as_array() {
                Some([from, to]) => Some(at(from)?..at(to)?),
                Some(_) => None,
                None => at(k).map(|k| k..k + 1),
            })
            .flatten()
            .filter_map(row)
            .collect()
    }

    /// `{"do":"table-text","as":"csv|tsv|md|json|text",…}`: a table, or the
    /// rows chosen of it, as a file or for a terminal.
    pub(super) fn table_text(&mut self, r: &Json) -> Reply {
        let (p, t) = self.sorted(r)?;
        let how = match text(r, "as") {
            "" => "csv",
            h => h,
        };
        let rows = Self::meant(&t, r);
        // A file is complete, however long its prototypes take.
        if t.shown.iter().any(|&c| slow(t.sheet, &t.columns[c])) {
            let of = rows.iter().filter_map(|r| self.owner(r.at));
            let of: BTreeSet<u64> = of.map(|f| f.addr).collect();
            while self.protos(&p, &of, PATIENCE) > 0 {}
        }
        let names: Vec<&str> = t.shown.iter().map(|&c| t.columns[c].name).collect();
        let cells = |row: &Row| -> Vec<Cell> {
            let ids = t.shown.iter().map(|&c| t.columns[c].id);
            ids.map(|id| self.cell(&p, t.sheet, row, id)).collect()
        };
        let plain = |row: &Row, f: &dyn Fn(String) -> String| -> Vec<String> {
            cells(row).iter().map(|c| f(c.plain())).collect()
        };
        let mut out = String::new();
        match how {
            "csv" => {
                let quoted = |s: String| {
                    if s.contains([',', '"', '\n', '\r']) {
                        format!("\"{}\"", s.replace('"', "\"\""))
                    } else {
                        s
                    }
                };
                let heads: Vec<String> = names.iter().map(|n| quoted(n.to_string())).collect();
                out += &(heads.join(",") + "\n");
                for row in &rows {
                    out += &(plain(row, &quoted).join(",") + "\n");
                }
            }
            "tsv" => {
                let flat = |s: String| s.replace(['\t', '\n', '\r'], " ");
                out += &(names.join("\t") + "\n");
                for row in &rows {
                    out += &(plain(row, &flat).join("\t") + "\n");
                }
            }
            "md" => {
                let flat = |s: String| s.replace('|', "\\|").replace(['\n', '\r'], " ");
                out += &format!("| {} |\n", names.join(" | "));
                out += &format!("|{}\n", "---|".repeat(names.len()));
                for row in &rows {
                    out += &format!("| {} |\n", plain(row, &flat).join(" | "));
                }
            }
            "json" => {
                let all = rows
                    .iter()
                    .map(|row| {
                        let ids = t.shown.iter().map(|&c| t.columns[c].id);
                        let cells = cells(row);
                        obj(ids.zip(cells.iter().map(|c| c.json(usize::MAX))).collect())
                    })
                    .collect();
                out = Json::Array(all).to_string();
            }
            "text" => {
                let short = |s: String| {
                    let s = s.replace(['\t', '\n', '\r'], " ");
                    match s.char_indices().nth(WIDEST) {
                        Some((i, _)) => format!("{}…", &s[..i]),
                        None => s,
                    }
                };
                let mut lines = vec![names.iter().map(|n| n.to_string()).collect()];
                lines.extend(rows.iter().map(|row| plain(row, &short)));
                let right = |k: usize| t.columns[t.shown[k]].holds.number();
                out = lined_up(&lines, &right);
            }
            h => {
                return Err(format!(
                    "a table is written as csv, tsv, md, json or text, not {h:?}"
                ))
            }
        }
        let stem = self.title.rsplit(['/', '\\', '!']).next().unwrap_or("");
        let end = if how == "text" { "txt" } else { how };
        Ok(obj(vec![
            ("name", Json::str(format!("{stem}.{}.{end}", t.sheet.id))),
            ("text", Json::str(out)),
            ("rows", num(rows.len())),
        ]))
    }

    /// `{"do":"table-ranges","rows":[0,4],…}`: the memory that rows are about,
    /// for the listing to select.
    pub(super) fn table_ranges(&mut self, r: &Json) -> Reply {
        let (p, t) = self.sorted(r)?;
        if !t.sheet.placed {
            return Err(format!("{} have no place in memory", t.sheet.name));
        }
        let all = Self::meant(&t, r)
            .into_iter()
            .flat_map(|row| self.row_ranges(&p, t.sheet, row))
            .collect();
        Ok(super::select::reply(&super::program::joined(all)))
    }

    /// `{"do":"table-edit","edit":"bookmark","value":"look at","rows":[0,4],…}`:
    /// the same change to every row chosen, as one step to undo. `edit` is
    /// `bookmark`, `comment`, `color`, `tag`, `untag` or `type`; an empty value
    /// takes the first three and the type away. `remove` takes away what the
    /// rows themselves are: bookmarks, comments, equates, tags, patches, and
    /// names that were given here.
    pub(super) fn table_edit(&mut self, r: &Json) -> Reply {
        let (_, t) = self.sorted(r)?;
        let sheet = t.sheet;
        let edit = text(r, "edit").to_string();
        let value = super::edit::plain_text(text(r, "value"))?;
        let rows: Vec<Row> = Self::meant(&t, r).into_iter().cloned().collect();
        if rows.len() > MAX_EDIT {
            return Err(format!(
                "{} rows is more than one edit may change ({MAX_EDIT}); choose some",
                rows.len()
            ));
        }
        if !sheet.placed && edit != "remove" {
            return Err(format!("{} have no place in memory", sheet.name));
        }
        match edit.as_str() {
            "color" if !value.is_empty() && !crate::project::valid_color(&value) => {
                return Err(format!("{value:?} isn't a colour: write it as #rrggbb"));
            }
            "tag" | "untag" if !crate::project::valid_tag(&value) => {
                return Err(format!(
                    "{value:?} can't be a tag: a word or two, at most 40 characters"
                ));
            }
            _ => {}
        }
        let n = rows.len();
        // Patches change the file's bytes, and have an undo of their own.
        if sheet.id == "patches" && edit == "remove" {
            self.revert_all(&rows.iter().map(|r| r.to as usize).collect())?;
            return Ok(obj(vec![("rows", num(n))]));
        }
        self.edit(|w| {
            let places = || rows.iter().map(|r| r.at);
            match edit.as_str() {
                "bookmark" => places().for_each(|a| w.project.bookmark(a, &value)),
                "comment" => places().for_each(|a| w.project.comment(a, &value)),
                "color" => {
                    let c = value.to_lowercase();
                    for a in places() {
                        let whole = w.a.functions.contains_key(&a);
                        let m = if whole {
                            &mut w.project.fcolors
                        } else {
                            &mut w.project.colors
                        };
                        if c.is_empty() {
                            m.remove(&a);
                        } else {
                            m.insert(a, c.clone());
                        }
                    }
                }
                "tag" | "untag" => {
                    let of: BTreeSet<u64> =
                        places().filter_map(|a| Some(w.owner(a)?.addr)).collect();
                    for f in of {
                        let s = w.project.tags.entry(f).or_default();
                        if edit == "tag" {
                            s.insert(value.clone());
                        } else {
                            s.remove(&value);
                        }
                        if s.is_empty() {
                            w.project.tags.remove(&f);
                        }
                    }
                }
                "type" => {
                    let all: Vec<u64> = places().collect();
                    w.project.data_at(&mut w.a, &all, &value)?;
                }
                "remove" => w.remove_rows(sheet, &rows)?,
                e => return Err(format!("{e:?} isn't a change a table makes")),
            }
            Ok(obj(vec![("rows", num(n))]))
        })
    }
}

/// Lines of cells in columns, numbers to the right.
fn lined_up(lines: &[Vec<String>], right: &dyn Fn(usize) -> bool) -> String {
    let columns = lines.first().map_or(0, Vec::len);
    let wide = |k: usize| lines.iter().map(|l| l[k].chars().count()).max();
    let widths: Vec<usize> = (0..columns).map(|k| wide(k).unwrap_or(0)).collect();
    let mut out = String::new();
    for l in lines {
        let mut line = String::new();
        for (k, (c, &w)) in l.iter().zip(&widths).enumerate() {
            let gap = " ".repeat(w - c.chars().count());
            if right(k) {
                line += &(gap + c);
            } else {
                line += &(c.clone() + &gap);
            }
            line += "  ";
        }
        out += line.trim_end();
        out.push('\n');
    }
    out
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;

    const TYPES: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/types_x64.o");
    const MIND: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/mind_a64.o");
    const ZOO: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/libzoo_x86_64.so");
    const DEBUG: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/libdebug_x64.so");
    const SEH: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/seh_x64.dll");
    const RUST: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/libpanics_a64.dylib");
    const PE: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/formats/pe_full_x86.dll");
    const OBJC: &[u8] =
        include_bytes!("../../../repx-core/tests/fixtures/formats/macho_objc_arm64");

    const COLUMNS: [Column; 6] = [
        column("at", "Address", Holds::Address, ""),
        column("name", "Name", Holds::Code, ""),
        column("size", "Size", Holds::Count, ""),
        column("noreturn", "Never returns", Holds::Flag, ""),
        column("note", "Comment", Holds::Text, ""),
        column("entropy", "Entropy", Holds::Real, ""),
    ];

    /// Whether a filter lets a row through.
    fn passes(q: &str, row: &[Cell]) -> bool {
        let f = Filter::parse(q, &COLUMNS).unwrap_or_else(|e| panic!("{q}: {e}"));
        f.holds(&[0, 1, 4], &COLUMNS, &|c| row[c].clone())
    }

    fn row() -> Vec<Cell> {
        vec![
            Cell::Address(0x401000),
            Cell::text("std::string::Append"),
            Cell::Count(4096),
            Cell::Flag(true),
            Cell::text("copies the \"tail\" of a path"),
            Cell::Real(7.25),
        ]
    }

    #[test]
    fn a_filter_reads_words_phrases_and_expressions() {
        let r = row();
        for yes in [
            "",
            "append",
            "string path",
            "std::string",
            "\"the \"",
            "/^std::.*end$/",
            "/tail\" of/",
            "4010",
            "-nothing",
            "nothing | path",
            "nothing OR append copies",
            r#""the \"tail\" of""#,
        ] {
            assert!(passes(yes, &r), "{yes} should pass");
        }
        for no in [
            "nothing",
            "append nothing",
            "-append",
            "/^append/",
            "\"path of\"",
            "4096",
        ] {
            assert!(!passes(no, &r), "{no} should not pass");
        }
    }

    #[test]
    fn a_filter_compares_columns() {
        let r = row();
        for yes in [
            "name:append",
            "name=std::string::append",
            "nam:append",
            "size=4096",
            "size:0x1000",
            "size>=4k",
            "size<5k",
            "size>100 size<1m",
            "at=401000",
            "at>0x400fff",
            "at:4010",
            "noreturn:yes",
            "neverreturns=true",
            "comment:path",
            "comment:\"of a path\"",
            "comment:*",
            "name~^std",
            "name~/end$/",
            "name!=other",
            "-size=1",
            "entropy>7.2",
            "entropy<=7.25",
            "entropy=7.25",
        ] {
            assert!(passes(yes, &r), "{yes} should pass");
        }
        for no in [
            "name=append",
            "size=4095",
            "size>4k",
            "noreturn:no",
            "name!=std::string::append",
            "at<0x401000",
            "entropy>7.25",
            "-comment:*",
        ] {
            assert!(!passes(no, &r), "{no} should not pass");
        }
        let mut bare = row();
        bare[4] = Cell::None;
        assert!(passes("-comment:*", &bare) && !passes("comment:*", &bare));
        // Unknown names are only words, and mistakes are explained.
        assert!(!passes("colour:red", &r));
        for bad in ["size>big", "name>3", "/(/", "name~["] {
            assert!(Filter::parse(bad, &COLUMNS).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_filter_takes_a_list_of_alternatives() {
        let r = row();
        for yes in [
            "name:(insert|append)",
            "comment:(\"tail of\"|\"of a path\")",
            r#"comment:("no | bar"|"the \"tail\"")"#,
            "size=(1|4096|7) append",
            "-size=(1|2)",
            "size!=(1|2)",
            "name~/x/ | (nothing|append)",
            "name:(/^x/|/^std/)",
            // Brackets with no choice in them are text.
            "-name:(append)",
            "name!=/^x/",
        ] {
            assert!(passes(yes, &r), "{yes} should pass");
        }
        for no in [
            "name:(insert|remove)",
            "-name:(insert|append)",
            "size!=(1|4096)",
            "(nothing|else)",
            "name!=/^std/",
            "size>(1|2)",
        ] {
            let f = Filter::parse(no, &COLUMNS);
            assert!(f.is_err() || !passes(no, &r), "{no} should not pass");
        }
        assert_eq!(
            pieces("(a) b (c|d) f(x|y)"),
            ["(a)", "b", "(c|d)", "f(x|y)"]
        );
    }

    #[test]
    fn rows_with_nothing_there_sort_last_either_way() {
        let mut v = [
            key_of(&Cell::None),
            key_of(&Cell::Count(3)),
            key_of(&Cell::Count(-1)),
            key_of(&Cell::text("")),
        ];
        v.sort_by(|a, b| compare(a, b, false));
        assert_eq!(v[..2], [Key::Number(-1000), Key::Number(3000)]);
        v.sort_by(|a, b| compare(a, b, true));
        assert_eq!(v[..2], [Key::Number(3000), Key::Number(-1000)]);
        assert_eq!(v[2..], [Key::None, Key::None]);
    }

    #[test]
    fn numbers_read_as_people_write_sizes() {
        assert_eq!(quantity("0x10"), Some(16_000));
        assert_eq!(quantity("4k"), Some(4_096_000));
        assert_eq!(quantity("2M"), Some(2_097_152_000));
        assert_eq!(quantity("1.5k"), Some(1_536_000));
        assert_eq!(quantity("7.25"), Some(7_250));
        assert_eq!(quantity("-5"), Some(-5_000));
        for bad in ["k", "", "1.", ".5x", "1.2.3", "99999999999999999999999"] {
            assert_eq!(quantity(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_column_says_what_it_holds() {
        let mut w = Workbench::open("libzoo_x86_64.so", ZOO, None).unwrap();
        let what = |w: &mut Workbench, of: &str, column: &str| {
            let r = format!(r#"{{"do":"table-values","what":"{of}","column":"{column}"}}"#);
            ask(w, &r)
        };
        let n = |j: &Json, k: &str| match j.get(k) {
            Some(Json::I64(n)) => Some(*n),
            v => v.and_then(Json::as_u64).map(|n| n as i64),
        };
        // Every row is counted once, the most frequent value first.
        let kinds = what(&mut w, "symbols", "type");
        let all = kinds.get("values").and_then(Json::as_array).unwrap();
        let each: Vec<u64> = all
            .iter()
            .map(|v| v.as_array().unwrap()[1].as_u64().unwrap())
            .collect();
        assert_eq!(Some(each.len() as i64), n(&kinds, "different"));
        assert_eq!(Some(each.iter().sum::<u64>() as i64), n(&kinds, "rows"));
        assert!(each.windows(2).all(|w| w[0] >= w[1]), "{each:?}");
        // A value put into the filter finds as many rows as it says.
        for v in all {
            let (v, n) = (
                v.as_array().unwrap()[0].as_str().unwrap(),
                &v.as_array().unwrap()[1],
            );
            let t = ask(
                &mut w,
                &format!(r#"{{"do":"table","what":"symbols","filter":"type=\"{v}\""}}"#),
            );
            assert_eq!(Some(total(&t)), n.as_u64(), "{v}");
        }
        // Numbers have a least, a most and a sum, and powers of two.
        let sizes = what(&mut w, "functions", "size");
        let real: Vec<i64> = w.a.functions.values().map(|f| f.size() as i64).collect();
        assert_eq!(n(&sizes, "sum"), Some(real.iter().sum()));
        assert_eq!(n(&sizes, "max"), real.iter().max().copied());
        assert_eq!(n(&sizes, "min"), real.iter().min().copied());
        let powers = sizes.get("powers").and_then(Json::as_array).unwrap();
        let of = |lo: i64, hi: i64| real.iter().filter(|s| (lo..hi).contains(s)).count() as u64;
        for (k, n) in powers.iter().enumerate().skip(1) {
            assert_eq!(n.as_u64(), Some(of(1 << (k - 1), 1 << k)), "2^{k}");
        }
        assert!(what(&mut w, "symbols", "type").get("sum").is_none());
        let bad = w.call_text(r#"{"do":"table-values","what":"symbols","column":"taste"}"#);
        assert!(bad.contains("no column"), "{bad}");
    }

    #[test]
    fn a_change_to_many_rows_is_one_step_to_undo() {
        let mut w = Workbench::open("types_x64.o", TYPES, None).unwrap();
        let many = |w: &mut Workbench, what: &str| {
            total(&ask(w, &format!(r#"{{"do":"table","what":"{what}"}}"#)))
        };
        let edit =
            |w: &mut Workbench, more: &str| ask(w, &format!(r#"{{"do":"table-edit",{more}}}"#));
        edit(
            &mut w,
            r#""what":"functions","rows":[0,2],"edit":"bookmark","value":"look""#,
        );
        assert_eq!(many(&mut w, "bookmarks"), 2);
        edit(&mut w, r#""what":"bookmarks","edit":"tag","value":"seen""#);
        assert_eq!(many(&mut w, "tags"), 1);
        let one = ask(
            &mut w,
            r#"{"do":"table","what":"tags","columns":["name","count"]}"#,
        );
        assert_eq!(cells(&one, "count"), ["2"]);
        edit(
            &mut w,
            r##""what":"functions","edit":"color","value":"#AABBCC""##,
        );
        assert_eq!(w.project.fcolors.len(), w.a.functions.len());
        // Each of those was one step.
        for left in [2, 1, 0] {
            let r = ask(&mut w, r#"{"do":"edit-undo"}"#);
            assert_eq!(r.get("undo").and_then(Json::as_u64), Some(left));
        }
        assert!(many(&mut w, "bookmarks") == 0 && w.project.tags.is_empty());
        // Rows can be given as ranges.
        let all = many(&mut w, "functions");
        for (rows, n) in [
            ("[[0,2],3]", 3),
            ("[[1,99999]]", all - 1),
            ("[[2,1],[4]]", 0),
        ] {
            let r = format!(r#"{{"do":"table-text","what":"functions","rows":{rows}}}"#);
            let r = ask(&mut w, &r);
            assert_eq!(r.get("rows").and_then(Json::as_u64), Some(n), "{rows}");
        }
        // What the rows are goes away with `remove`.
        edit(
            &mut w,
            r#""what":"functions","rows":[1],"edit":"comment","value":"why?""#,
        );
        edit(&mut w, r#""what":"comments","edit":"remove""#);
        assert!(w.project.comments.is_empty());
        // Mistakes change nothing.
        for (bad, why) in [
            (
                r#""what":"functions","edit":"color","value":"red""#,
                "colour",
            ),
            (r#""what":"functions","edit":"tag","value":"a|b""#, "tag"),
            (
                r#""what":"types","edit":"bookmark","value":"x""#,
                "no place",
            ),
            (r#""what":"memory","edit":"remove""#, "taken away"),
            (r#""what":"functions","edit":"paint""#, "isn't a change"),
        ] {
            let said = w.call_text(&format!(r#"{{"do":"table-edit",{bad}}}"#));
            assert!(said.contains(why), "{bad}: {said}");
        }
        assert!(w.project.fcolors.is_empty() && w.project.bookmarks.is_empty());
    }

    #[test]
    fn patches_are_reverted_together_or_not_at_all() {
        let mut w = Workbench::open("types_x64.o", TYPES, None).unwrap();
        let was = w.file.clone();
        let at = w.a.find("finish").unwrap().addr;
        for (k, b) in [(0, "90 90"), (8, "cc"), (1, "91")] {
            let r = format!(r#"{{"do":"patch","addr":"0x{:x}","bytes":"{b}"}}"#, at + k);
            ask(&mut w, &r);
        }
        let t = ask(
            &mut w,
            r#"{"do":"table","what":"patches","columns":["old","new"]}"#,
        );
        assert_eq!(cells(&t, "new"), ["9090", "91", "cc"]);
        // The first was written over by the third, so it can't go alone.
        let alone = r#"{"do":"table-edit","what":"patches","edit":"remove","rows":[0]}"#;
        assert!(w.call_text(alone).contains("later patch"));
        assert_eq!(w.patches.len(), 3);
        let one = r#"{"do":"table-edit","what":"patches","edit":"remove","rows":[2]}"#;
        ask(&mut w, one);
        assert_eq!(w.patches.len(), 2);
        ask(
            &mut w,
            r#"{"do":"table-edit","what":"patches","edit":"remove"}"#,
        );
        assert!(w.patches.is_empty() && w.file == was);
    }

    // ---- whole tables ----

    pub(in crate::workbench) fn ask(w: &mut Workbench, r: &str) -> Json {
        let j = Json::parse(&w.call_text(r)).unwrap();
        assert!(j.get("error").is_none(), "{r}: {j}");
        j
    }

    pub(in crate::workbench) fn rows(j: &Json) -> &[Json] {
        j.get("rows").and_then(Json::as_array).unwrap()
    }

    /// A column of a page, as text.
    pub(in crate::workbench) fn cells(j: &Json, id: &str) -> Vec<String> {
        let ids = j.get("columns").and_then(Json::as_array).unwrap();
        let k = ids.iter().position(|c| c.as_str() == Some(id)).unwrap();
        rows(j)
            .iter()
            .map(|r| match &r.get("c").and_then(Json::as_array).unwrap()[k] {
                Json::Str(s) => s.clone(),
                Json::Null => String::new(),
                v => v.to_string(),
            })
            .collect()
    }

    pub(in crate::workbench) fn total(j: &Json) -> u64 {
        j.get("total").and_then(Json::as_u64).unwrap()
    }

    #[test]
    fn every_table_opens_sorts_and_writes_on_every_file() {
        let files: [(&str, &[u8]); 8] = [
            ("types_x64.o", TYPES),
            ("mind_a64.o", MIND),
            ("libzoo_x86_64.so", ZOO),
            ("libdebug_x64.so", DEBUG),
            ("seh_x64.dll", SEH),
            ("libpanics_a64.dylib", RUST),
            ("pe_full_x86.dll", PE),
            ("macho_objc_arm64", OBJC),
        ];
        let mut filled: BTreeSet<&str> = BTreeSet::new();
        let mut seen: BTreeSet<(&str, &str)> = BTreeSet::new();
        for (name, bytes) in files {
            let mut w = Workbench::open(name, bytes, None).unwrap();
            let f = ask(&mut w, r#"{"do":"table","what":"functions"}"#);
            let of = cells(&f, "at").first().cloned().unwrap_or("0x0".into());
            for s in SHEETS {
                let all: Vec<&str> = columns(s).iter().map(|c| c.id).collect();
                let names = format!("[\"{}\"]", all.join("\",\""));
                // References are to something, or from it.
                let of = match s.id {
                    "refs" | "refs-from" => format!(r#""of":"{of}","#),
                    _ => String::new(),
                };
                let base = format!(
                    r#""what":"{}",{of}"ranges":[["0x0","0xffffffffffffff"]],"columns":{names}"#,
                    s.id
                );
                let t = ask(&mut w, &format!(r#"{{"do":"table",{base},"count":1000}}"#));
                assert_eq!(total(&t), t.get("all").and_then(Json::as_u64).unwrap());
                for r in rows(&t) {
                    let c = r.get("c").and_then(Json::as_array).unwrap();
                    assert_eq!(c.len(), all.len(), "{name} {}: {r}", s.id);
                    let full = c.iter().zip(&all).filter(|(c, _)| !matches!(c, Json::Null));
                    seen.extend(full.map(|(_, id)| (s.id, *id)));
                }
                if total(&t) > 0 {
                    filled.insert(s.id);
                }
                // Any column sorts, both ways, and keeps every row.
                for c in &all {
                    let r = ask(
                        &mut w,
                        &format!(
                            r#"{{"do":"table",{base},"count":3,"sort":[["{c}",true],["{}",false]]}}"#,
                            all[0]
                        ),
                    );
                    assert_eq!(total(&r), total(&t), "{name} {} by {c}", s.id);
                }
                for how in ["csv", "tsv", "md", "json", "text"] {
                    let r = ask(
                        &mut w,
                        &format!(r#"{{"do":"table-text",{base},"as":"{how}"}}"#),
                    );
                    assert_eq!(r.get("rows").and_then(Json::as_u64), Some(total(&t)));
                }
            }
        }
        // Between them these files fill every table that a file alone fills:
        // the others hold what a person writes.
        let empty: Vec<&str> = SHEETS
            .iter()
            .map(|s| s.id)
            .filter(|id| !filled.contains(id))
            .collect();
        assert_eq!(
            empty,
            [
                "bookmarks",
                "comments",
                "equates",
                "equate-uses",
                "tags",
                "patches",
                "problems"
            ]
        );
        // And every column a table has of its own, but for functions named by a
        // signature and numbers that spell something.
        let bare: Vec<(&str, &str)> = SHEETS
            .iter()
            .filter(|s| filled.contains(s.id))
            .flat_map(|s| s.own.iter().map(move |c| (s.id, c.id)))
            .filter(|x| !seen.contains(x))
            .collect();
        assert_eq!(bare, [("functions", "library"), ("scalars", "chars")]);
    }
}
