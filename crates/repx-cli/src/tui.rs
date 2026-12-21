//! `repx tui <file>`: the full-screen terminal interface.
//!
//! [`App`] holds all state and knows nothing about terminals: it takes a
//! [`Key`] and draws into a [`Screen`] of styled cells, which is how the tests
//! drive it. [`term`] is the small platform layer: raw mode, size, and input.

use repx_assist::crew::{plain, Crew, Part, Phase, Reply};
use repx_assist::desk::{Desk, Facts};
use repx_assist::project::Project;
use repx_assist::{knowledge, Mind, Session};
use repx_core::analysis::{Analysis, RefKind};
use repx_core::decompile;
use repx_core::disasm::{Flow, Operand};
use repx_core::Json;
use repx_debug::session::parse_number;
use repx_debug::Status;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::{Arc, OnceLock};

use crate::palettes::Palette;
use crate::{design, settings};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Key {
    Char(char),
    Enter,
    Esc,
    Back,
    Tab,
    Up,
    Down,
    Left,
    Right,
    PageUp,
    PageDown,
    Home,
    End,
    Click(u16, u16),
    Wheel(u16, i8),
    /// A function key, and whether Shift was held.
    F(u8, bool),
    Quit,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Style {
    #[default]
    Text,
    Dim,
    Accent,
    Keyword,
    Number,
    Str,
    Call,
    Jump,
    Return,
    Title,
    Bar,
    Error,
}

impl Style {
    /// Escape parameters. With no theme chosen these are plain ANSI colors,
    /// so the terminal's own palette decides.
    fn sgr(self, selected: bool) -> String {
        if let Some(p) = theme() {
            let c = match self {
                Style::Text | Style::Title => p.text,
                Style::Dim => p.dim,
                Style::Accent => p.second,
                Style::Keyword => p.kw,
                Style::Number => p.num,
                Style::Str => p.string,
                Style::Call => p.call,
                Style::Jump => p.jump,
                Style::Return | Style::Error => p.ret,
                Style::Bar => p.ink,
            };
            let under = match self {
                Style::Bar => p.accent,
                _ if selected => p.sel,
                _ => p.bg,
            };
            let bold = matches!(self, Style::Title | Style::Bar | Style::Call | Style::Error);
            return format!(
                "0;{}{};{}",
                if bold { "1;" } else { "" },
                design::sgr(38, c),
                design::sgr(48, under)
            );
        }
        let plain = match self {
            Style::Text => "0",
            Style::Dim => "0;90",
            Style::Accent => "0;36",
            Style::Keyword => "0;35",
            Style::Number => "0;33",
            Style::Str => "0;32",
            Style::Call => "0;1;34",
            Style::Jump => "0;33",
            Style::Return => "0;31",
            Style::Title => "0;1",
            Style::Bar => "0;7",
            Style::Error => "0;1;31",
        };
        format!("{plain}{}", if selected { ";7" } else { "" })
    }
}

fn theme() -> Option<&'static Palette> {
    static THEME: OnceLock<Option<&'static Palette>> = OnceLock::new();
    *THEME.get_or_init(settings::theme)
}

type Spans = Vec<(Style, String)>;

/// A grid of styled characters.
pub struct Screen {
    pub w: usize,
    pub h: usize,
    cells: Vec<(char, Style, bool)>,
}

impl Screen {
    pub fn new(w: usize, h: usize) -> Screen {
        Screen {
            w,
            h,
            cells: vec![(' ', Style::Text, false); w * h],
        }
    }

    /// Draw one line, clipped to `width`. `selected` inverts the whole width.
    fn line(
        &mut self,
        x: usize,
        y: usize,
        width: usize,
        spans: &[(Style, String)],
        selected: bool,
    ) {
        if y >= self.h {
            return;
        }
        let end = (x + width).min(self.w);
        let mut at = x;
        for (style, text) in spans {
            for c in text.chars() {
                // Text from the binary must never reach the terminal raw.
                let c = match c {
                    '\t' => ' ',
                    c if c.is_control()
                        || ('\u{202a}'..='\u{202e}').contains(&c)
                        || ('\u{2066}'..='\u{2069}').contains(&c) =>
                    {
                        '·'
                    }
                    c => c,
                };
                if at >= end {
                    break;
                }
                self.cells[y * self.w + at] = (c, *style, selected);
                at += 1;
            }
        }
        for cell in &mut self.cells[y * self.w + at.min(end)..y * self.w + end] {
            *cell = (
                ' ',
                spans
                    .last()
                    .filter(|s| s.0 == Style::Bar)
                    .map_or(Style::Text, |s| s.0),
                selected,
            );
        }
    }

    /// Put one mark over what is there.
    fn mark(&mut self, x: usize, y: usize, c: char, style: Style) {
        if x < self.w && y < self.h {
            let cell = &mut self.cells[y * self.w + x];
            *cell = (c, style, cell.2);
        }
    }

    /// Plain text of one row, for tests.
    #[cfg(test)]
    fn row(&self, y: usize) -> String {
        self.cells[y * self.w..(y + 1) * self.w]
            .iter()
            .map(|c| c.0)
            .collect::<String>()
            .trim_end()
            .to_string()
    }

    #[cfg(test)]
    fn text(&self) -> String {
        (0..self.h).map(|y| self.row(y) + "\n").collect()
    }

    /// Escape sequences that turn `old` into this screen.
    fn update(&self, old: Option<&Screen>) -> String {
        let old = old.filter(|o| (o.w, o.h) == (self.w, self.h));
        let mut out = String::new();
        if old.is_none() {
            out.push_str("\x1b[2J");
        }
        for y in 0..self.h {
            let row = y * self.w..(y + 1) * self.w;
            if old.is_some_and(|o| o.cells[row.clone()] == self.cells[row.clone()]) {
                continue;
            }
            let _ = write!(out, "\x1b[{};1H", y + 1);
            let mut last = None;
            for &(c, s, sel) in &self.cells[row] {
                if last != Some((s, sel)) {
                    let _ = write!(out, "\x1b[{}m", s.sgr(sel));
                    last = Some((s, sel));
                }
                out.push(c);
            }
        }
        out.push_str("\x1b[0m");
        out
    }
}

/// A list the left pane can show.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum List {
    Functions,
    Strings,
    Imports,
    Sections,
}

const LISTS: [(List, &str); 4] = [
    (List::Functions, "functions"),
    (List::Strings, "strings"),
    (List::Imports, "imports"),
    (List::Sections, "sections"),
];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum View {
    Listing,
    Pseudo,
    Split,
    Hex,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Focus {
    List,
    Code,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Ask {
    Filter,
    Goto,
    Rename(u64),
    Comment(u64),
    Question,
    Debug,
    Answer,
}

#[derive(Clone, Debug, Default)]
struct Row {
    addr: Option<u64>,
    spans: Spans,
    /// Where Enter goes.
    target: Option<u64>,
}

struct Popup {
    title: String,
    rows: Vec<Row>,
    sel: usize,
    top: usize,
}

pub struct App {
    a: Analysis,
    title: String,
    pub project: Project,
    list: List,
    filter: String,
    rows: Vec<Row>,
    sel: usize,
    top: usize,
    view: View,
    focus: Focus,
    /// Function on display.
    cur: u64,
    /// Start of the hex view.
    hex: u64,
    code: Vec<Row>,
    pseudo: Vec<Row>,
    line: usize,
    scroll: usize,
    history: Vec<(u64, u64)>,
    prompt: Option<(Ask, String)>,
    popup: Option<Popup>,
    message: String,
    size: (usize, usize),
    /// Where the file is, if it can be run from there.
    pub path: Option<String>,
    debug: Option<repx_debug::Session>,
    /// The debugger's last full report.
    state: Json,
    stops: BTreeSet<u64>,
    /// The file itself, which agents search for what built it.
    pub bytes: Vec<u8>,
    crew: Crew,
    facts: Option<Arc<Facts>>,
    /// Whether an agent still has something to do.
    agents_busy: bool,
    /// The question the larger model is answering.
    talking: Option<String>,
    pub done: bool,
}

const KEYWORDS: &[&str] = &[
    "if", "else", "while", "do", "return", "switch", "case", "break", "continue", "goto", "void",
    "noreturn", "char", "i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64", "f32", "f64", "v128",
];

/// Color a line of pseudo-C.
fn paint_c(text: &str, indent: u16) -> Spans {
    let mut out: Spans = vec![(Style::Text, "  ".repeat(indent as usize))];
    let cs: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < cs.len() {
        let start = i;
        let c = cs[i];
        let style = if c == '"' || c == '\'' {
            i += 1;
            while i < cs.len() && cs[i] != c {
                i += if cs[i] == '\\' { 2 } else { 1 };
            }
            i = (i + 1).min(cs.len());
            Style::Str
        } else if c == '/' && cs.get(i + 1) == Some(&'/') {
            i = cs.len();
            Style::Dim
        } else if c.is_ascii_digit() {
            while i < cs.len() && cs[i].is_ascii_alphanumeric() {
                i += 1;
            }
            Style::Number
        } else if c.is_alphabetic() || c == '_' {
            while i < cs.len()
                && (cs[i].is_alphanumeric() || matches!(cs[i], '_' | ':' | '.' | '$'))
            {
                i += 1;
            }
            let w: String = cs[start..i].iter().collect();
            if KEYWORDS.contains(&w.as_str()) {
                Style::Keyword
            } else if cs.get(i) == Some(&'(') {
                Style::Call
            } else {
                Style::Text
            }
        } else {
            i += 1;
            Style::Text
        };
        out.push((style, cs[start..i].iter().collect()));
    }
    out
}

impl App {
    pub fn new(mut a: Analysis, title: String, project: Project, size: (usize, usize)) -> App {
        project.apply(&mut a);
        let cur = a
            .image
            .entry
            .filter(|e| a.functions.contains_key(e))
            .or_else(|| a.find("main").map(|f| f.addr))
            .or_else(|| a.functions.keys().next().copied())
            .unwrap_or(0);
        let hex = a.image.regions.first().map_or(0, |r| r.va);
        let mut app = App {
            a,
            title,
            project,
            list: List::Functions,
            filter: String::new(),
            rows: vec![],
            sel: 0,
            top: 0,
            view: View::Split,
            focus: Focus::List,
            cur,
            hex,
            code: vec![],
            pseudo: vec![],
            line: 0,
            scroll: 0,
            history: vec![],
            prompt: None,
            popup: None,
            message: "? ask · A agents · / filter · : go to · x xrefs · n rename · ; comment · d debug · v view · F1 keys".into(),
            size,
            path: None,
            debug: None,
            state: Json::Null,
            stops: BTreeSet::new(),
            bytes: vec![],
            crew: Crew::default(),
            facts: None,
            agents_busy: false,
            talking: None,
            done: false,
        };
        app.fill_list();
        app.select_current();
        app.open(cur, None);
        app
    }

    pub fn resize(&mut self, w: usize, h: usize) {
        self.size = (w, h);
    }

    fn name(&self, addr: u64) -> String {
        self.a
            .name_of(addr)
            .map_or_else(|| format!("0x{addr:x}"), str::to_string)
    }

    fn fill_list(&mut self) {
        let want = self.filter.to_lowercase();
        let keep = |s: &str| want.is_empty() || s.to_lowercase().contains(&want);
        let row = |addr: u64, label: String, extra: String| Row {
            addr: Some(addr),
            target: Some(addr),
            spans: vec![
                (Style::Dim, format!("{addr:>9x} ")),
                (Style::Text, label),
                (Style::Dim, extra),
            ],
        };
        self.rows = match self.list {
            List::Functions => self
                .a
                .functions
                .values()
                .filter(|f| keep(&f.name))
                .map(|f| {
                    row(
                        f.addr,
                        f.name.clone(),
                        if f.thunk.is_some() {
                            " →".into()
                        } else {
                            String::new()
                        },
                    )
                })
                .collect(),
            List::Strings => {
                let mut v: Vec<Row> = self
                    .a
                    .xrefs
                    .keys()
                    .filter(|x| !self.a.image.is_code(**x))
                    .filter_map(|&x| Some((x, self.a.image.string(x)?)))
                    .filter(|(_, s)| s.len() >= 3 && keep(s))
                    .map(|(x, s)| row(x, format!("{s:?}"), String::new()))
                    .collect();
                v.sort_by_key(|r| r.addr);
                v
            }
            List::Imports => {
                let mut v: BTreeMap<&String, u64> = BTreeMap::new();
                for (x, n) in self.a.image.imports.iter().filter(|(_, n)| keep(n)) {
                    // Show the address code actually refers to.
                    let uses = self.a.xrefs_to(*x).len();
                    let e = v.entry(n).or_insert(*x);
                    if uses > self.a.xrefs_to(*e).len() {
                        *e = *x;
                    }
                }
                v.into_iter()
                    .map(|(n, x)| row(x, n.clone(), format!(" ×{}", self.a.xrefs_to(x).len())))
                    .collect()
            }
            List::Sections => self
                .a
                .image
                .regions
                .iter()
                .filter(|r| keep(&r.name))
                .map(|r| row(r.va, r.name.clone(), format!(" {} {}", r.perms, r.size)))
                .collect(),
        };
        self.sel = self.sel.min(self.rows.len().saturating_sub(1));
    }

    fn select_current(&mut self) {
        if self.list == List::Functions {
            if let Some(i) = self.rows.iter().position(|r| r.addr == Some(self.cur)) {
                self.sel = i;
            }
        }
    }

    /// Show the function containing `addr`, with the cursor on it.
    fn open(&mut self, addr: u64, at: Option<u64>) {
        let Some(f) = self
            .a
            .functions
            .get(&addr)
            .or_else(|| self.a.function_at(addr))
        else {
            self.code = vec![];
            self.pseudo = vec![];
            return;
        };
        self.cur = f.addr;
        self.code = self.listing(f.addr);
        self.pseudo = self.pseudo_c(f.addr);
        let at = at.unwrap_or(addr);
        let rows = if self.view == View::Pseudo {
            &self.pseudo
        } else {
            &self.code
        };
        self.line = rows
            .iter()
            .position(|r| r.addr == Some(at) && (at == f.addr || !r.spans.is_empty()))
            .unwrap_or(0);
        self.scroll = self.line.saturating_sub(self.size.1 / 3);
    }

    /// Go somewhere and remember where we were.
    fn go(&mut self, addr: u64) {
        let here = self.here().unwrap_or(self.cur);
        if self.a.functions.contains_key(&addr) || self.a.function_at(addr).is_some() {
            self.history.push((self.cur, here));
            if self.view == View::Hex {
                self.view = View::Split;
            }
            self.open(addr, None);
            self.select_current();
            self.focus = Focus::Code;
            self.message = format!("{} · Backspace to return", self.name(self.cur));
        } else if self.a.image.region(addr).is_some_and(|r| r.len > 0) {
            self.history.push((self.cur, here));
            self.view = View::Hex;
            self.hex = addr & !0xf;
            self.line = 0;
            self.scroll = 0;
            self.focus = Focus::Code;
            self.message = format!("0x{addr:x} is data · v for code");
        } else if let Some(n) = self.a.image.imports.get(&addr) {
            let n = n.clone();
            self.xrefs(addr, &n);
        } else {
            self.message = format!("nothing is mapped at 0x{addr:x}");
        }
    }

    fn back(&mut self) {
        match self.history.pop() {
            Some((f, at)) => {
                if self.view == View::Hex {
                    self.view = View::Split;
                }
                self.open(f, Some(at));
                self.select_current();
            }
            None => self.message = "no earlier location".into(),
        }
    }

    fn listing(&self, addr: u64) -> Vec<Row> {
        let Some(f) = self.a.functions.get(&addr) else {
            return vec![];
        };
        let mut rows: Vec<Row> = Vec::new();
        let callers = self.a.xrefs_to(f.addr).len();
        rows.push(Row {
            addr: Some(addr),
            target: None,
            spans: vec![
                (Style::Title, format!("{}:", f.name)),
                (Style::Dim, format!("  {} bytes, {callers} xrefs", f.size())),
            ],
        });
        let mut branches: Vec<(usize, u64)> = Vec::new();
        let mut line_of: BTreeMap<u64, usize> = BTreeMap::new();
        let labels: std::collections::BTreeSet<u64> = f
            .blocks
            .iter()
            .flat_map(|b| &b.succ)
            .filter(|s| {
                s.1 != repx_core::ir::EdgeKind::Fallthrough
                    && s.1 != repx_core::ir::EdgeKind::BranchNotTaken
            })
            .map(|s| s.0)
            .collect();
        for b in &f.blocks {
            if labels.contains(&b.start) && b.start != f.addr {
                rows.push(Row {
                    addr: Some(b.start),
                    target: None,
                    spans: vec![(Style::Accent, format!("loc_{:x}:", b.start))],
                });
            }
            for i in self.a.insns(b) {
                line_of.insert(i.addr, rows.len());
                let style = match i.flow {
                    Flow::Call => Style::Call,
                    Flow::Jump | Flow::Branch => Style::Jump,
                    Flow::Return | Flow::Stop => Style::Return,
                    Flow::Next => Style::Keyword,
                };
                let inside = i.target.filter(|t| f.contains(*t) && i.flow != Flow::Call);
                if let Some(t) = inside {
                    branches.push((rows.len(), t));
                }
                let text = i.to_string();
                let (m, ops) = text.split_once(' ').unwrap_or((&text, ""));
                let mut spans = vec![
                    (Style::Dim, format!("{:>9x}  ", i.addr)),
                    (style, format!("{m:<8}")),
                ];
                match (inside, i.target.and_then(|t| self.a.name_of(t))) {
                    (Some(t), _) => {
                        let shown = i
                            .ops
                            .iter()
                            .map(|o| {
                                if matches!(o, Operand::Target(_)) {
                                    format!("loc_{t:x}")
                                } else {
                                    o.to_string()
                                }
                            })
                            .collect::<Vec<_>>();
                        spans.push((Style::Accent, format!(" {}", shown.join(", "))));
                    }
                    (None, Some(n)) => spans.push((Style::Accent, format!(" {n}"))),
                    _ => spans.push((Style::Text, format!(" {ops}"))),
                }
                let refs: Vec<_> = f.refs.iter().filter(|r| r.from == i.addr).collect();
                let target = inside.or_else(|| refs.iter().map(|r| r.to).next());
                if i.target.is_none() {
                    if let Some(c) = self.a.comment(f, &i) {
                        let s = if c.starts_with('"') {
                            Style::Str
                        } else {
                            Style::Accent
                        };
                        spans.push((Style::Dim, "  ; ".into()));
                        spans.push((s, c));
                    }
                }
                if let Some(c) = self.project.comments.get(&i.addr) {
                    spans.push((Style::Number, format!("  ; {c}")));
                }
                rows.push(Row {
                    addr: Some(i.addr),
                    target,
                    spans,
                });
            }
        }
        if let Some(b) = f.bad {
            rows.push(Row {
                addr: Some(b),
                target: None,
                spans: vec![(
                    Style::Error,
                    format!("{b:>9x}  bytes here are not valid instructions"),
                )],
            });
        }
        // Arrows for jumps within the function, shortest innermost.
        let mut arrows: Vec<(usize, usize, bool)> = branches
            .iter()
            .filter_map(|(from, t)| {
                line_of
                    .get(t)
                    .map(|to| ((*from).min(*to), (*from).max(*to), from < to))
            })
            .collect();
        arrows.sort_by_key(|a| a.1 - a.0);
        const LANES: usize = 6;
        let mut grid = vec![[' '; LANES + 1]; rows.len()];
        for (top, bottom, down) in arrows {
            let Some(lane) = (0..LANES)
                .rev()
                .find(|&l| (top..=bottom).all(|y| grid[y][l] == ' '))
            else {
                continue;
            };
            for (y, g) in grid.iter_mut().enumerate().take(bottom + 1).skip(top) {
                g[lane] = if y == top {
                    '┌'
                } else if y == bottom {
                    '└'
                } else {
                    '│'
                };
                if y == top || y == bottom {
                    for c in g.iter_mut().take(LANES).skip(lane + 1) {
                        *c = if *c == ' ' { '─' } else { '┼' };
                    }
                    g[LANES] = if (y == bottom) == down { '►' } else { '─' };
                }
            }
        }
        let used = (0..LANES)
            .find(|&l| grid.iter().any(|g| g[l] != ' '))
            .unwrap_or(LANES);
        if used < LANES {
            for (r, g) in rows.iter_mut().zip(grid) {
                r.spans.insert(0, (Style::Jump, g[used..].iter().collect()));
            }
        }
        rows
    }

    fn pseudo_c(&self, addr: u64) -> Vec<Row> {
        let Some(f) = self.a.functions.get(&addr) else {
            return vec![];
        };
        let d = decompile::decompile(&self.a, f);
        let note = |n: &String| Row {
            addr: None,
            target: None,
            spans: vec![(Style::Error, format!("// note: {n}"))],
        };
        let mut rows: Vec<Row> = d.notes.iter().map(note).collect();
        for l in &d.lines {
            let target = l.addr.and_then(|at| {
                f.refs
                    .iter()
                    .find(|r| r.from == at && matches!(r.kind, RefKind::Call | RefKind::TailCall))
                    .map(|r| r.to)
            });
            let mut spans = paint_c(&l.text, l.indent);
            if let Some(c) = l.addr.and_then(|a| self.project.comments.get(&a)) {
                spans.push((Style::Number, format!("  // {c}")));
            }
            rows.push(Row {
                addr: l.addr,
                target,
                spans,
            });
        }
        rows
    }

    fn hex_rows(&self) -> Vec<Row> {
        let Some(r) = self.a.image.region(self.hex) else {
            return vec![];
        };
        let bytes = self.a.image.bytes(self.hex);
        let mut rows = vec![Row {
            addr: None,
            target: None,
            spans: vec![
                (Style::Title, r.name.clone()),
                (Style::Dim, format!("  {} {} bytes", r.perms, r.size)),
            ],
        }];
        for (k, c) in bytes.chunks(16).take(4096).enumerate() {
            let at = self.hex + k as u64 * 16;
            let mut hex = String::new();
            for i in 0..16 {
                let _ = match c.get(i) {
                    Some(b) => write!(hex, "{b:02x} "),
                    None => write!(hex, "   "),
                };
                if i == 7 {
                    hex.push(' ');
                }
            }
            let text: String = c
                .iter()
                .map(|&b| {
                    if (0x20..0x7f).contains(&b) {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            rows.push(Row {
                addr: Some(at),
                target: None,
                spans: vec![
                    (Style::Dim, format!("{at:>9x}  ")),
                    (Style::Text, hex),
                    (Style::Str, format!(" {text}")),
                ],
            });
        }
        rows
    }

    /// The rows the cursor moves over.
    fn active(&self) -> std::borrow::Cow<'_, [Row]> {
        match self.view {
            View::Hex => self.hex_rows().into(),
            View::Pseudo => (&self.pseudo[..]).into(),
            _ => (&self.code[..]).into(),
        }
    }

    /// Address under the cursor.
    fn here(&self) -> Option<u64> {
        if self.focus == Focus::List {
            return self.rows.get(self.sel)?.addr;
        }
        self.active().get(self.line)?.addr
    }

    fn xrefs(&mut self, addr: u64, name: &str) {
        let rows: Vec<Row> = self
            .a
            .xrefs_to(addr)
            .iter()
            .map(|x| Row {
                addr: Some(x.from),
                target: Some(x.from),
                spans: vec![
                    (Style::Dim, format!("{:>9x}  ", x.from)),
                    (Style::Accent, format!("{:<10}", x.kind.label())),
                    (
                        Style::Text,
                        format!("{}+0x{:x}", self.name(x.func), x.from.wrapping_sub(x.func)),
                    ),
                ],
            })
            .collect();
        if rows.is_empty() {
            self.message = format!("nothing refers to {name} directly");
        } else {
            self.popup = Some(Popup {
                title: format!("{} reference(s) to {name}", rows.len()),
                rows,
                sel: 0,
                top: 0,
            });
        }
    }

    /// Do something with repX's model, what is known about the file, and the
    /// agents. `None` if this build has no model.
    fn with_model<T>(
        &mut self,
        f: impl FnOnce(&Arc<repx_slm::Slm>, &Desk, &mut Crew) -> T,
    ) -> Option<T> {
        let slm = repx_slm::shared()?;
        let mind = Mind::new(&self.a);
        let bytes = &self.bytes;
        let facts = self
            .facts
            .get_or_insert_with(|| Arc::new(Facts::learn(bytes, &mind)));
        let desk = Desk { mind: &mind, facts };
        Some(f(&slm, &desk, &mut self.crew))
    }

    /// Words as rows no wider than the screen, each leading to the first place
    /// it mentions.
    fn said(&self, parts: &[Part]) -> Vec<Row> {
        let wide = self.size.0.saturating_sub(12).clamp(20, 90);
        let (mut rows, mut row, mut used) = (Vec::new(), Row::default(), 0);
        for p in parts {
            let (style, to) = match p {
                Part::Place(a, _) => (Style::Accent, Some(*a)),
                Part::Agent(..) => (Style::Accent, None),
                Part::Text(_) => (Style::Text, None),
            };
            for word in p.text().split_inclusive(' ') {
                let n = word.chars().count();
                if used + n > wide && used > 0 {
                    rows.push(std::mem::take(&mut row));
                    used = 0;
                }
                used += n;
                row.spans.push((style, word.to_string()));
                row.target = row.target.or(to);
            }
        }
        rows.push(row);
        rows
    }

    /// A line of evidence, which leads to the address in it.
    fn evidence(&self, line: &str) -> Row {
        let place = line.split_whitespace().find_map(|w| {
            let hex = w.trim_matches(|c: char| !c.is_ascii_hexdigit() && c != 'x');
            u64::from_str_radix(hex.strip_prefix("0x")?, 16).ok()
        });
        let target = place.filter(|a| self.a.image.region(*a).is_some());
        Row {
            addr: target,
            target,
            spans: vec![(Style::Dim, format!("  {line}"))],
        }
    }

    fn note(text: String) -> Row {
        Row {
            spans: vec![(Style::Dim, text)],
            ..Row::default()
        }
    }

    fn answered(&mut self, q: &str, r: &Reply) {
        let mut rows = self.said(&r.parts);
        for k in r.topics.iter().take(2) {
            for (head, body) in knowledge::entry(*k).into_iter().flat_map(|e| &e.parts) {
                rows.extend(self.said(&[Part::Text(format!("{head}. {body}"))]));
            }
        }
        rows.extend(r.code.iter().map(|l| Row {
            spans: vec![(Style::Text, format!("  {l}"))],
            ..Row::default()
        }));
        for s in &r.steps {
            let end = if s.result.is_empty() { "" } else { ": " };
            rows.push(Self::note(format!("· {}{end}{}", s.what, s.result)));
            if r.code.is_empty() {
                rows.extend(s.lines.iter().take(40).map(|l| self.evidence(l)));
            }
        }
        self.pop(q.to_string(), rows);
    }

    fn pop(&mut self, title: String, rows: Vec<Row>) {
        let sel = rows.iter().position(|r| r.target.is_some()).unwrap_or(0);
        self.popup = Some(Popup {
            title,
            rows,
            sel,
            top: 0,
        });
    }

    /// Every agent, what it reported, and the names waiting for approval.
    fn show_agents(&mut self) {
        let mut rows = Vec::new();
        for a in &self.crew.agents {
            let left = if a.parent.is_some() { "  " } else { "" };
            rows.push(Row {
                spans: vec![
                    (Style::Accent, format!("{left}{}", a.name())),
                    (
                        Style::Dim,
                        format!("  {}, {} steps", a.phase.label(), a.steps.len()),
                    ),
                ],
                ..Row::default()
            });
            if !a.report.is_empty() {
                rows.extend(self.said(&a.report));
            }
        }
        for (addr, old, name, why) in self.crew.suggestions() {
            rows.push(Row {
                addr: Some(addr),
                target: Some(addr),
                spans: vec![
                    (Style::Text, format!("{old} → {name}")),
                    (Style::Dim, format!("  {why}; go there and press n")),
                ],
            });
        }
        self.pop("agents".into(), rows);
    }

    /// `A`: see the agents, or start one that analyses everything.
    fn agents_key(&mut self) {
        if !self.crew.agents.is_empty() {
            return self.show_agents();
        }
        let started = self.with_model(|slm, d, crew| {
            crew.begin(slm, Some(d), "lead", "analyse the whole program")
        });
        match started.flatten() {
            Some(_) => {
                self.agents_busy = true;
                self.message = "agents are working; you can carry on, and press A to look".into();
            }
            None => self.message = "this build has no model, so it has no agents".into(),
        }
    }

    /// Let one agent take one step.
    fn agents_step(&mut self) {
        let step = self.with_model(|slm, d, crew| {
            let before: usize = crew.agents.iter().map(|a| a.steps.len()).sum();
            let busy = crew.tick(slm, Some(d));
            let after: usize = crew.agents.iter().map(|a| a.steps.len()).sum();
            let last = crew.agents.iter().filter(|a| a.phase == Phase::Working);
            let last = last
                .max_by_key(|a| a.steps.len())
                .and_then(|a| Some(format!("{}: {}", a.name(), a.steps.last()?.what)));
            (busy, last.filter(|_| after > before))
        });
        let (busy, what) = step.unwrap_or((false, None));
        self.agents_busy = busy;
        if let Some(what) = what {
            self.message = what;
        }
        if !busy {
            let lead = self.crew.agents.iter().rev().find(|a| a.parent.is_none());
            let says = lead.map_or(String::new(), |a| plain(&a.report));
            self.message = format!("agents have finished; press A.  {says}");
        }
    }

    /// One slice of an answer of the larger model, shown as it grows.
    fn talk(&mut self, q: Option<&str>) {
        let field = |k: &str, v: &str| (k.to_string(), Json::str(v));
        let r = Json::Object(vec![
            field("do", "chat"),
            q.map_or(field("act", "more"), |q| field("text", q)),
            field("at", &format!("0x{:x}", self.cur)),
        ]);
        let Some(Ok(r)) = self.with_model(|_, d, crew| crew.request(&r, Some(d))) else {
            self.talking = None;
            return;
        };
        let list = |k: &str| r.get(k).and_then(Json::as_array).unwrap_or(&[]).to_vec();
        let mut rows = vec![];
        for s in list("steps") {
            rows.push(Self::note(format!("· {}", Self::field(&s, "what"))));
        }
        let parts = list("parts");
        // Each line of the answer is wrapped by itself.
        let mut line = vec![];
        for p in &parts {
            let t = Self::field(p, "t");
            let at = p.get("a").and_then(Json::as_str);
            if let Some(a) =
                at.and_then(|a| u64::from_str_radix(a.trim_start_matches("0x"), 16).ok())
            {
                line.push(Part::Place(a, t.to_string()));
                continue;
            }
            for (i, piece) in t.split('\n').enumerate() {
                if i > 0 {
                    rows.extend(self.said(&std::mem::take(&mut line)));
                }
                line.push(Part::Text(piece.replace("**", "").replace('`', "")));
            }
        }
        rows.extend(self.said(&line));
        let more = matches!(r.get("more"), Some(Json::Bool(true)));
        let by = Self::field(&r, "by").to_string();
        if let (false, Some(Json::F64(c))) = (more || by.is_empty(), r.get("cost")) {
            rows.push(Self::note(format!(
                "{by}, {}",
                crate::claude_cmd::price(*c)
            )));
        }
        let title = q
            .map(str::to_string)
            .or(self.talking.take())
            .unwrap_or_default();
        self.agents_busy |= matches!(r.get("agents"), Some(Json::Bool(true)));
        // Closing the window stops the answer.
        if q.is_none() && self.popup.is_none() {
            let stop = Json::Object(vec![field("do", "chat"), field("act", "stop")]);
            self.with_model(|_, d, crew| crew.request(&stop, Some(d)));
            return;
        }
        let sel = self.popup.as_ref().map_or(0, |p| p.sel);
        self.pop(title.clone(), rows);
        if let Some(p) = self
            .popup
            .as_mut()
            .filter(|p| q.is_none() && sel < p.rows.len())
        {
            p.sel = sel;
        }
        self.message = if more {
            "writing…  Esc stops".into()
        } else {
            String::new()
        };
        self.talking = more.then_some(title);
        if !more {
            crate::train_cmd::keep();
        }
    }

    fn question(&mut self, q: &str) {
        if repx_slm::brain::shared().is_some() || crate::claude_cmd::on() {
            self.popup = None;
            return self.talk(Some(q));
        }
        if let Some(r) = self.with_model(|slm, d, crew| crew.talk(slm, Some(d), q)) {
            self.agents_busy |= self.crew.agents.iter().any(|a| a.phase == Phase::Working);
            if let Some(at) = r.open.filter(|_| r.code.is_empty()) {
                self.go(at);
            }
            return self.answered(q, &r);
        }
        let (answer, names) = {
            let m = Mind::new(&self.a);
            let mut s = Session::new(&m);
            s.focus(self.cur);
            let a = s.ask(q);
            let names: Vec<(u64, String)> = a.places.iter().map(|p| (*p, self.name(*p))).collect();
            (a, names)
        };
        let mut rows: Vec<Row> = Vec::new();
        for l in &answer.lines {
            // Lines that mention a place lead there.
            let lead = l.split_whitespace().find_map(|w| {
                u64::from_str_radix(
                    w.trim_matches(|c: char| !c.is_ascii_hexdigit() && c != 'x')
                        .strip_prefix("0x")?,
                    16,
                )
                .ok()
            });
            let target = lead.or_else(|| {
                names
                    .iter()
                    .find(|(_, n)| l.contains(n.as_str()))
                    .map(|n| n.0)
            });
            rows.push(Row {
                addr: target,
                target,
                spans: vec![(
                    if target.is_some() {
                        Style::Text
                    } else {
                        Style::Dim
                    },
                    l.clone(),
                )],
            });
        }
        let sel = rows.iter().position(|r| r.target.is_some()).unwrap_or(0);
        self.popup = Some(Popup {
            title: if answer.understood {
                answer.read_as
            } else {
                "ask".into()
            },
            rows,
            sel,
            top: 0,
        });
    }

    fn submit(&mut self, what: Ask, text: String) {
        match what {
            Ask::Filter => {}
            Ask::Goto => {
                let t = text.trim();
                let hex = t.strip_prefix("0x").unwrap_or(t);
                let named = self
                    .a
                    .functions
                    .values()
                    .find(|f| f.name == t)
                    .map(|f| f.addr)
                    .or_else(|| {
                        self.a
                            .image
                            .names
                            .iter()
                            .find(|(_, n)| *n == t)
                            .map(|n| *n.0)
                    });
                match named.or_else(|| u64::from_str_radix(hex, 16).ok()) {
                    Some(a) => self.go(a),
                    None => self.message = format!("no function or address {t:?}"),
                }
            }
            Ask::Rename(addr) => match self
                .project
                .rename(&mut self.a, addr, &text)
                .inspect(|_| self.facts = None)
            {
                Ok(()) => {
                    self.fill_list();
                    let at = self.here();
                    self.open(self.cur, at);
                    self.message = match self.project.save() {
                        Ok(()) => format!("named 0x{addr:x} {}", self.name(addr)),
                        Err(e) => format!("renamed, but not saved: {e}"),
                    };
                }
                Err(e) => self.message = e,
            },
            Ask::Comment(addr) => {
                self.project.comment(addr, &text);
                self.open(self.cur, Some(addr));
                self.message = match self.project.save() {
                    Ok(()) => format!("comment saved at 0x{addr:x}"),
                    Err(e) => format!("comment kept, but not saved: {e}"),
                };
            }
            Ask::Question => self.question(&text),
            Ask::Debug => self.start_debugging(text.trim()),
            Ask::Answer => match parse_number(&text) {
                Some(v) => self.command("answer", vec![("value".into(), Json::U64(v))]),
                None => self.message = format!("{text:?} is not a number"),
            },
        }
    }

    /// Numbers emulate the function on display, `run` starts the program, and
    /// `host:port` connects to a debug server.
    fn start_debugging(&mut self, how: &str) {
        let words: Vec<String> = how.split_whitespace().map(str::to_string).collect();
        let s = if words.first().is_some_and(|w| w == "run") {
            match &self.path {
                Some(p) => repx_debug::Session::launch(&self.a, p, &words[1..]),
                None => Err("this file isn't a program on disk".into()),
            }
        } else if words.len() == 1 && how.contains(':') {
            repx_debug::Session::connect(&self.a, how)
        } else {
            match words
                .iter()
                .map(|w| parse_number(w))
                .collect::<Option<Vec<u64>>>()
            {
                Some(args) => Ok(repx_debug::Session::emulate(&self.a, self.cur, &args)),
                None => Err("type numbers, `run [ARGS]`, or HOST:PORT".into()),
            }
        };
        match s {
            Ok(mut s) => {
                for b in &self.stops {
                    let _ = s.toggle_breakpoint(*b);
                }
                self.debug = Some(s);
                self.command("state", vec![]);
            }
            Err(e) => self.message = e,
        }
    }

    fn command(&mut self, act: &str, mut more: Vec<(String, Json)>) {
        let Some(s) = &mut self.debug else { return };
        more.insert(0, ("act".into(), Json::str(act)));
        match s.request(&self.a, &Json::Object(more)) {
            Ok(j) => self.arrived(j),
            Err(e) => self.message = e,
        }
    }

    /// Whether the program is running and needs [`tick`](Self::tick).
    pub fn running(&self) -> bool {
        self.debug
            .as_ref()
            .is_some_and(|s| s.status == Status::Running)
    }

    /// Whether anything goes on without a key being pressed.
    pub fn busy(&self) -> bool {
        self.agents_busy || self.running() || self.talking.is_some()
    }

    /// Look at a running program again, and let the agents get on.
    pub fn tick(&mut self) {
        if self.running() {
            self.command("poll", vec![]);
        } else if self.talking.is_some() {
            self.talk(None);
        } else if self.agents_busy {
            self.agents_step();
        }
    }

    fn field<'j>(j: &'j Json, k: &str) -> &'j str {
        j.get(k).and_then(Json::as_str).unwrap_or("")
    }

    fn arrived(&mut self, j: Json) {
        let took = j.get("took_us").and_then(Json::as_u64).unwrap_or(0);
        self.message = format!("{}: {}", Self::field(&j, "mode"), Self::field(&j, "reason"));
        if took > 0 && !self.running() {
            let _ = write!(self.message, "  ({} µs)", took);
        }
        let out = Self::field(&j, "output");
        if !out.trim().is_empty() {
            let _ = write!(
                self.message,
                "  output: {}",
                out.trim().replace('\n', " ⏎ ")
            );
        }
        if j.get("import").is_some() {
            self.prompt = Some((Ask::Answer, "0".into()));
        }
        if let Some(Json::Array(b)) = j.get("breakpoints") {
            self.stops = b.iter().filter_map(|b| parse_number(b.as_str()?)).collect();
        }
        if matches!(j.get("inside"), Some(Json::Bool(true))) {
            // Setting a breakpoint must not move the cursor; moving must.
            let before = parse_number(Self::field(&self.state, "pc"));
            let now = parse_number(Self::field(&j, "pc"));
            if let Some(pc) = now.filter(|_| now != before) {
                let here = self
                    .code
                    .iter()
                    .position(|r| r.addr == Some(pc) && r.spans.len() > 1);
                self.focus = Focus::Code;
                if matches!(self.view, View::Hex | View::Pseudo) {
                    self.view = View::Split;
                }
                match here {
                    Some(i) if self.a.function_at(pc).is_some_and(|f| f.addr == self.cur) => {
                        self.line = i;
                    }
                    _ => self.open(pc, Some(pc)),
                }
            }
        }
        self.state = j;
    }

    fn pc(&self) -> Option<u64> {
        self.debug.as_ref()?;
        parse_number(Self::field(&self.state, "pc"))
    }

    /// Registers, then the stack, in place of the pseudo-C.
    fn machine(&self, width: usize) -> Vec<Row> {
        let list = |k: &str| self.state.get(k).and_then(Json::as_array).unwrap_or(&[]);
        let plain = |spans: Spans| Row {
            spans,
            ..Row::default()
        };
        let mut rows = vec![];
        let regs = list("registers");
        let columns = if width >= 74 { 2 } else { 1 };
        let high = regs.len().div_ceil(columns);
        let room = (width / columns).saturating_sub(24);
        for y in 0..high {
            let mut spans: Spans = vec![];
            for r in (0..columns).filter_map(|c| regs.get(y + c * high)) {
                let changed = matches!(r.get("changed"), Some(Json::Bool(true)));
                let value = Self::field(r, "value");
                let note: String = Self::field(r, "note").chars().take(room).collect();
                spans.push((Style::Dim, format!(" {:<4}", Self::field(r, "name"))));
                spans.push((
                    if changed { Style::Error } else { Style::Text },
                    format!("{value:<19}"),
                ));
                spans.push((Style::Accent, format!("{note:<room$}")));
            }
            rows.push(plain(spans));
        }
        if let Some(Json::Object(f)) = self.state.get("flags") {
            let spans = f.iter().map(|(n, v)| match v {
                Json::Bool(true) => (Style::Bar, format!(" {n} ")),
                _ => (Style::Dim, format!(" {n} ")),
            });
            rows.push(plain(spans.collect()));
        }
        rows.push(plain(vec![(Style::Title, " calls".into())]));
        for f in list("frames") {
            rows.push(plain(vec![
                (Style::Dim, format!("  {:<14} ", Self::field(f, "addr"))),
                (Style::Call, Self::field(f, "name").into()),
            ]));
        }
        rows.push(plain(vec![(Style::Title, " stack".into())]));
        for s in list("stack") {
            rows.push(plain(vec![
                (Style::Dim, format!("  {:<14} ", Self::field(s, "addr"))),
                (Style::Text, format!("{:<19}", Self::field(s, "value"))),
                (Style::Accent, Self::field(s, "note").into()),
            ]));
        }
        rows
    }

    fn page(&self) -> usize {
        self.size.1.saturating_sub(4).max(1)
    }

    fn step(&mut self, n: isize) {
        let clamp = |v: usize, len: usize| v.saturating_add_signed(n).min(len.saturating_sub(1));
        if let Some(p) = &mut self.popup {
            p.sel = clamp(p.sel, p.rows.len());
        } else if self.focus == Focus::List {
            self.sel = clamp(self.sel, self.rows.len());
        } else {
            self.line = clamp(self.line, self.active().len());
        }
    }

    pub fn key(&mut self, k: Key) {
        if k == Key::Quit {
            self.done = true;
            return;
        }
        if let Some((what, mut text)) = self.prompt.take() {
            match k {
                Key::Enter => return self.submit(what, text),
                Key::Esc => {
                    if what == Ask::Filter {
                        self.filter.clear();
                        self.fill_list();
                        self.select_current();
                    }
                    return;
                }
                Key::Back => {
                    text.pop();
                }
                Key::Char(c) => text.push(c),
                _ => {}
            }
            if what == Ask::Filter {
                self.filter = text.clone();
                self.sel = 0;
                self.fill_list();
            }
            self.prompt = Some((what, text));
            return;
        }
        if self.debugger_key(k) {
            return;
        }
        match k {
            Key::Up | Key::Char('k') => self.step(-1),
            Key::Down | Key::Char('j') => self.step(1),
            Key::PageUp => self.step(-(self.page() as isize)),
            Key::PageDown | Key::Char(' ') => self.step(self.page() as isize),
            Key::Home => self.step(isize::MIN / 2),
            Key::End | Key::Char('G') => self.step(isize::MAX / 2),
            Key::Wheel(_, d) => self.step(d as isize * 3),
            Key::Click(x, y) => self.click(x as usize, y as usize),
            Key::Enter => {
                if let Some(p) = self.popup.take() {
                    match p.rows.get(p.sel).and_then(|r| r.target) {
                        Some(t) => self.go(t),
                        None => self.popup = Some(p),
                    }
                } else if self.focus == Focus::List {
                    if let Some(t) = self.rows.get(self.sel).and_then(|r| r.target) {
                        self.go(t);
                    }
                } else if let Some(t) = self.active().get(self.line).and_then(|r| r.target) {
                    self.go(t);
                }
            }
            Key::Esc if self.popup.is_some() => self.popup = None,
            Key::Esc | Key::Back | Key::Left => self.back(),
            _ if self.popup.is_some() => {
                if k == Key::Char('q') {
                    self.popup = None;
                }
            }
            Key::Tab | Key::Right => {
                self.focus = if self.focus == Focus::List {
                    Focus::Code
                } else {
                    Focus::List
                }
            }
            Key::Char('q') => self.done = true,
            Key::Char('v') => {
                let at = if self.focus == Focus::Code {
                    self.here()
                } else {
                    None
                };
                self.view = match self.view {
                    View::Split => View::Listing,
                    View::Listing => View::Pseudo,
                    _ => View::Split,
                };
                self.open(self.cur, at);
            }
            Key::Char('h') => {
                if let Some(a) = self.here() {
                    self.history.push((self.cur, a));
                    (self.view, self.hex, self.line, self.scroll, self.focus) =
                        (View::Hex, a & !0xf, 0, 0, Focus::Code);
                }
            }
            Key::Char(c @ '1'..='4') => {
                self.list = LISTS[c as usize - '1' as usize].0;
                (self.sel, self.top, self.focus) = (0, 0, Focus::List);
                self.fill_list();
                self.select_current();
            }
            Key::Char('/') => self.prompt = Some((Ask::Filter, self.filter.clone())),
            Key::Char(':' | 'g') => self.prompt = Some((Ask::Goto, String::new())),
            Key::Char('?') => self.prompt = Some((Ask::Question, String::new())),
            Key::Char('A') => self.agents_key(),
            Key::Char('x') => {
                let target = if self.focus == Focus::List {
                    self.here()
                } else {
                    self.active().get(self.line).and_then(|r| r.target)
                };
                let t = target.unwrap_or(self.cur);
                let n = self.name(t);
                self.xrefs(t, &n);
            }
            Key::Char('n') => {
                let target = if self.focus == Focus::List {
                    self.here()
                } else {
                    self.active()
                        .get(self.line)
                        .and_then(|r| r.target)
                        .filter(|t| self.a.functions.contains_key(t))
                };
                let t = target.unwrap_or(self.cur);
                let now = self
                    .a
                    .functions
                    .get(&t)
                    .filter(|f| f.named)
                    .map(|f| f.name.clone());
                let guess = || Mind::new(&self.a).suggest_name(t).map(|g| g.0);
                self.prompt = Some((Ask::Rename(t), now.or_else(guess).unwrap_or_default()));
            }
            Key::Char(';') => {
                if let Some(a) = self.here() {
                    self.prompt = Some((
                        Ask::Comment(a),
                        self.project.comments.get(&a).cloned().unwrap_or_default(),
                    ));
                }
            }
            Key::Char('H') => self.help(),
            _ => {}
        }
    }

    /// Keys that drive the debugger, the same as in the GUI, with letters for
    /// terminals that keep function keys to themselves.
    fn debugger_key(&mut self, k: Key) -> bool {
        if self.popup.is_some() {
            return false;
        }
        let cursor = |s: &Self| s.active().get(s.line).and_then(|r| r.addr);
        match k {
            Key::Char('d') if self.debug.is_none() => {
                self.prompt = Some((Ask::Debug, String::new()));
                return true;
            }
            Key::Char('b') | Key::F(2, _) => {
                if let Some(at) = cursor(self).filter(|_| self.focus == Focus::Code) {
                    if self.debug.is_some() {
                        self.command("break", vec![("addr".into(), Json::U64(at))]);
                    } else if !self.stops.remove(&at) {
                        self.stops.insert(at);
                    }
                }
                return true;
            }
            _ if self.debug.is_none() => return false,
            _ => {}
        }
        if self.running() {
            if matches!(k, Key::Char('p' | ' ') | Key::Esc) {
                self.command("pause", vec![]);
            }
            return !matches!(k, Key::Char('q'));
        }
        let act = match k {
            Key::Char('s') | Key::F(7, false) => "step",
            Key::Char('o') | Key::F(8, _) => "over",
            Key::Char('u') => "out",
            Key::Char('c') | Key::F(9, false) => "go",
            Key::Char('B') | Key::F(7, true) => "back",
            Key::Char('R') | Key::F(9, true) => "rewind",
            Key::Char('f') if self.debug.as_ref().is_some_and(|s| s.mode() == "live") => "fork",
            Key::Char('f') => "rejoin",
            Key::Char('t') | Key::F(4, _) => {
                if let Some(at) = cursor(self) {
                    self.command("to", vec![("addr".into(), Json::U64(at))]);
                }
                return true;
            }
            Key::Char('D') => {
                self.debug = None;
                self.state = Json::Null;
                self.message = "debugging ended".into();
                return true;
            }
            _ => return false,
        };
        self.command(act, vec![]);
        true
    }

    fn help(&mut self) {
        let rows = [
            "↑ ↓ PgUp PgDn Home End   move          Enter   follow call, jump or data",
            "Tab                      switch pane   Backspace   go back",
            "1 functions  2 strings  3 imports  4 sections",
            "/   filter the list      :   go to a name or address",
            "x   cross-references     h   hex at the cursor",
            "v   listing + C / listing / C",
            "n   rename (suggests a name from what the function does)",
            ";   comment              ?   ask, or say what to do",
            "A   agents: analyse everything, then see what they found",
            "q   quit                 the mouse works too",
            "",
            "d   debug: numbers emulate this function, run [ARGS], or HOST:PORT",
            "b   breakpoint (F2)      c   continue (F9)     p   pause",
            "s   step into (F7)       o   step over (F8)    u   out   t   to here (F4)",
            "B   step back            R   rewind            f   fork or rejoin   D   end",
        ];
        self.popup = Some(Popup {
            title: "keys".into(),
            rows: rows
                .iter()
                .map(|r| Row {
                    spans: vec![(Style::Text, r.to_string())],
                    ..Row::default()
                })
                .collect(),
            sel: 0,
            top: 0,
        });
    }

    fn list_width(&self) -> usize {
        (self.size.0 / 4).clamp(22, 44).min(self.size.0)
    }

    fn click(&mut self, x: usize, y: usize) {
        if self.popup.is_some() {
            self.popup = None;
            return;
        }
        if y == 0 || y + 2 > self.size.1 {
            return;
        }
        if x < self.list_width() {
            let i = self.top + y - 2;
            self.focus = Focus::List;
            if y >= 2 && i < self.rows.len() {
                // A second click on the selected row opens it.
                if self.sel == i {
                    self.key(Key::Enter);
                } else {
                    self.sel = i;
                }
            }
        } else {
            self.focus = Focus::Code;
            let i = self.scroll + y - 1;
            if i < self.active().len() {
                if self.line == i {
                    self.key(Key::Enter);
                } else {
                    self.line = i;
                }
            }
        }
    }

    pub fn draw(&mut self) -> Screen {
        let (w, h) = self.size;
        let mut s = Screen::new(w, h);
        if w < 40 || h < 8 {
            s.line(0, 0, w, &[(Style::Error, "window too small".into())], false);
            return s;
        }
        let lw = self.list_width();
        let body = h - 2;
        let im = &self.a.image;
        let bar = format!(
            " repX  {}  {} {}  {}",
            self.title,
            im.program.format,
            im.arch(),
            self.name(self.cur)
        );
        s.line(0, 0, w, &[(Style::Bar, bar)], false);

        // Left: tabs, then the list.
        let mut tabs: Spans = Vec::new();
        for (i, (l, n)) in LISTS.iter().enumerate() {
            let st = if *l == self.list {
                Style::Title
            } else {
                Style::Dim
            };
            tabs.push((
                st,
                format!("{}{} ", i + 1, if *l == self.list { n } else { &n[..3] }),
            ));
        }
        s.line(0, 1, lw - 1, &tabs, false);
        let room = body - 1;
        self.top = self
            .top
            .min(self.sel)
            .max((self.sel + 1).saturating_sub(room));
        for y in 0..room {
            match self.rows.get(self.top + y) {
                Some(r) => s.line(
                    0,
                    y + 2,
                    lw - 1,
                    &r.spans,
                    self.top + y == self.sel && self.focus == Focus::List,
                ),
                None if y == 0 && self.rows.is_empty() => s.line(
                    0,
                    2,
                    lw - 1,
                    &[(Style::Dim, "(nothing matches)".into())],
                    false,
                ),
                None => {}
            }
        }
        for y in 1..h - 1 {
            s.line(lw - 1, y, 1, &[(Style::Dim, "│".into())], false);
        }

        // Right: the code.
        let (x, cw) = (lw, w - lw);
        let rows = self.active().into_owned();
        self.line = self.line.min(rows.len().saturating_sub(1));
        self.scroll = self
            .scroll
            .min(self.line)
            .max((self.line + 1).saturating_sub(body));
        let split = self.view == View::Split && cw >= 90;
        let left = if split { cw / 2 } else { cw };
        for y in 0..body {
            if let Some(r) = rows.get(self.scroll + y) {
                s.line(
                    x,
                    y + 1,
                    left,
                    &r.spans,
                    self.scroll + y == self.line && self.focus == Focus::Code,
                );
            }
        }
        if rows.is_empty() {
            s.line(x, 1, cw, &[(Style::Dim, "no code to show".into())], false);
        }
        let pc = self.pc();
        for y in 0..body {
            let Some(at) = rows
                .get(self.scroll + y)
                .filter(|r| r.spans.len() > 1 && r.target != Some(0))
            else {
                continue;
            };
            let first = self.scroll + y > 0;
            if at.addr.is_some_and(|a| self.stops.contains(&a)) && first {
                s.mark(x, y + 1, '●', Style::Error);
            }
            if at.addr.is_some() && at.addr == pc && first {
                s.mark(x + 1, y + 1, '▶', Style::Jump);
            }
        }
        if split && self.debug.is_some() {
            let shown = self.machine(cw - left - 1);
            for y in 0..body {
                s.line(x + left, y + 1, 1, &[(Style::Dim, "│".into())], false);
                let spans = shown.get(y).map_or(&[][..], |r| &r.spans);
                s.line(x + left + 1, y + 1, cw - left - 1, spans, false);
            }
        } else if split {
            // Keep the pseudo-C line for the instruction under the cursor in view.
            let at = rows.get(self.line).and_then(|r| r.addr);
            let mine = at.and_then(|at| {
                self.pseudo
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| r.addr.is_some_and(|a| a <= at))
                    .max_by_key(|(i, r)| (r.addr, std::cmp::Reverse(*i)))
                    .map(|(i, _)| i)
            });
            let top = mine.unwrap_or(0).saturating_sub(body / 3).min(
                self.pseudo
                    .len()
                    .saturating_sub(body.min(self.pseudo.len())),
            );
            for y in 0..body {
                s.line(x + left, y + 1, 1, &[(Style::Dim, "│".into())], false);
                if let Some(r) = self.pseudo.get(top + y) {
                    s.line(
                        x + left + 1,
                        y + 1,
                        cw - left - 1,
                        &r.spans,
                        Some(top + y) == mine && self.focus == Focus::Code,
                    );
                }
            }
        }

        if let Some(p) = &mut self.popup {
            let ph = (p.rows.len() + 1).min(h - 4);
            let pw = p
                .rows
                .iter()
                .map(|r| r.spans.iter().map(|s| s.1.chars().count()).sum::<usize>())
                .max()
                .unwrap_or(0)
                .max(p.title.chars().count())
                .min(w - 6)
                + 2;
            let (px, py) = ((w - pw) / 2, (h - ph) / 2);
            p.top = p.top.min(p.sel).max((p.sel + 1).saturating_sub(ph - 1));
            s.line(px, py, pw, &[(Style::Bar, format!(" {}", p.title))], false);
            for y in 0..ph - 1 {
                if let Some(r) = p.rows.get(p.top + y) {
                    let mut spans = vec![(Style::Text, " ".to_string())];
                    spans.extend(r.spans.clone());
                    s.line(
                        px,
                        py + 1 + y,
                        pw,
                        &spans,
                        p.top + y == p.sel && r.target.is_some(),
                    );
                }
            }
        }

        let foot = match &self.prompt {
            Some((what, text)) => {
                let label = match what {
                    Ask::Filter => "filter: ".to_string(),
                    Ask::Goto => "go to: ".to_string(),
                    Ask::Rename(a) => format!("name for 0x{a:x}: "),
                    Ask::Comment(a) => format!("comment at 0x{a:x}: "),
                    Ask::Question => "ask: ".to_string(),
                    Ask::Debug => {
                        "debug (numbers emulate this function; run [ARGS]; HOST:PORT): ".to_string()
                    }
                    Ask::Answer => format!("{}. Return: ", Self::field(&self.state, "reason")),
                };
                vec![
                    (Style::Accent, label),
                    (Style::Text, text.clone()),
                    (Style::Accent, "▏".into()),
                ]
            }
            None => vec![(Style::Dim, self.message.clone())],
        };
        s.line(0, h - 1, w, &foot, false);
        s
    }
}

/// Turn terminal input bytes into keys. Returns how many bytes were used; 0
/// means an escape sequence is still incomplete.
fn parse_key(b: &[u8]) -> (usize, Option<Key>) {
    let Some(&c) = b.first() else {
        return (0, None);
    };
    match c {
        3 | 4 => (1, Some(Key::Quit)),
        b'\r' | b'\n' => (1, Some(Key::Enter)),
        9 => (1, Some(Key::Tab)),
        8 | 127 => (1, Some(Key::Back)),
        0x1b if b.len() == 1 => (1, Some(Key::Esc)),
        0x1b if b[1] == b'[' || b[1] == b'O' => {
            let Some(end) = b[2..]
                .iter()
                .position(|c| (0x40..=0x7e).contains(c))
                .map(|i| i + 2)
            else {
                return if b.len() > 32 {
                    (b.len(), None)
                } else {
                    (0, None)
                };
            };
            let body = std::str::from_utf8(&b[2..end]).unwrap_or("");
            let key = match (b[end], body) {
                (b'A', _) => Some(Key::Up),
                (b'B', _) => Some(Key::Down),
                (b'C', _) => Some(Key::Right),
                (b'D', _) => Some(Key::Left),
                (b'H', _) | (b'~', "1" | "7") => Some(Key::Home),
                (b'F', _) | (b'~', "4" | "8") => Some(Key::End),
                (b'~', "5") => Some(Key::PageUp),
                (b'~', "6") => Some(Key::PageDown),
                (b'P', _) | (b'~', "11") => Some(Key::Char('H')),
                (b'Q', _) | (b'~', "12") => Some(Key::F(2, false)),
                (b'S', _) | (b'~', "14") => Some(Key::F(4, false)),
                (b'~', m) => {
                    let (n, mods) = m.split_once(';').unwrap_or((m, "1"));
                    let f = match n {
                        "18" => 7,
                        "19" => 8,
                        "20" => 9,
                        _ => 0,
                    };
                    (f > 0).then_some(Key::F(f, mods == "2"))
                }
                (b'M', m) if m.starts_with('<') => {
                    let n: Vec<u16> = m[1..].split(';').filter_map(|x| x.parse().ok()).collect();
                    match n[..] {
                        [0, x, y] => Some(Key::Click(x.saturating_sub(1), y.saturating_sub(1))),
                        [64, x, _] => Some(Key::Wheel(x, -1)),
                        [65, x, _] => Some(Key::Wheel(x, 1)),
                        _ => None,
                    }
                }
                _ => None,
            };
            (end + 1, key)
        }
        0x1b => (1, Some(Key::Esc)),
        c if c < 0x20 => (1, None),
        c => {
            let n = match c {
                0..=0x7f => 1,
                0xc0..=0xdf => 2,
                0xe0..=0xef => 3,
                _ => 4,
            };
            if b.len() < n {
                return (0, None);
            }
            (
                n,
                std::str::from_utf8(&b[..n])
                    .ok()
                    .and_then(|s| s.chars().next())
                    .map(Key::Char),
            )
        }
    }
}

/// Run until the user quits.
pub fn run(
    a: Analysis,
    title: String,
    project: Project,
    path: Option<String>,
    bytes: Vec<u8>,
) -> std::io::Result<()> {
    use std::io::{Read, Write};
    let size = term::size().ok_or_else(|| std::io::Error::other("the terminal interface needs a terminal; use `repx disasm` or `repx decompile` in scripts"))?;
    let mut app = App::new(a, title, project, size);
    app.path = path;
    app.bytes = bytes;
    crate::knowledge_cmd::remember();
    std::thread::spawn(|| {
        crate::claude_cmd::refresh();
        if !crate::claude_cmd::on() {
            crate::brain_cmd::load();
        }
        crate::train_cmd::remember();
    });
    let _raw = term::Raw::enter()?;
    let mut out = std::io::stdout();
    let mut shown: Option<Screen> = None;
    let mut pending: Vec<u8> = Vec::new();
    while !app.done {
        if let Some((w, h)) = term::size() {
            app.resize(w, h);
        }
        let next = app.draw();
        out.write_all(next.update(shown.as_ref()).as_bytes())?;
        out.flush()?;
        shown = Some(next);
        // Wake now and then to notice a resize.
        // A running program is polled, which itself waits a moment.
        if !term::wait(if app.busy() { 0 } else { 250 }) {
            app.tick();
            if pending == [0x1b] {
                pending.clear();
                app.key(Key::Esc);
            }
            continue;
        }
        let mut buf = [0u8; 256];
        let n = std::io::stdin().read(&mut buf)?;
        if n == 0 {
            break;
        }
        pending.extend(&buf[..n]);
        while !pending.is_empty() {
            let (used, key) = parse_key(&pending);
            if used == 0 {
                break;
            }
            pending.drain(..used);
            if let Some(k) = key {
                app.key(k);
            }
        }
    }
    Ok(())
}

/// Raw mode, size and readiness, straight from the C library.
#[cfg(unix)]
mod term {
    use std::sync::OnceLock;

    extern "C" {
        fn tcgetattr(fd: i32, t: *mut Termios) -> i32;
        fn tcsetattr(fd: i32, when: i32, t: *const Termios) -> i32;
        fn cfmakeraw(t: *mut Termios);
        fn ioctl(fd: i32, request: usize, ...) -> i32;
        fn poll(fds: *mut PollFd, n: usize, ms: i32) -> i32;
        fn write(fd: i32, b: *const std::ffi::c_void, n: usize) -> isize;
    }

    /// Larger than any platform's `struct termios`; only the C library looks
    /// inside it.
    #[repr(C, align(16))]
    #[derive(Clone, Copy)]
    struct Termios([u8; 256]);

    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const TIOCGWINSZ: usize = 0x5413;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const TIOCGWINSZ: usize = 0x4008_7468;

    const ENTER: &str = "\x1b[?1049h\x1b[?25l\x1b[?1000h\x1b[?1006h";
    const LEAVE: &str = "\x1b[?1006l\x1b[?1000l\x1b[?25h\x1b[0m\x1b[?1049l";

    static SAVED: OnceLock<Termios> = OnceLock::new();

    pub fn size() -> Option<(usize, usize)> {
        let mut ws = [0u16; 4];
        // SAFETY: TIOCGWINSZ writes one `struct winsize`, four u16s.
        let ok = unsafe { ioctl(1, TIOCGWINSZ, ws.as_mut_ptr()) } == 0;
        (ok && ws[0] > 0 && ws[1] > 0).then_some((ws[1] as usize, ws[0] as usize))
    }

    /// Whether input arrives within `ms`.
    pub fn wait(ms: i32) -> bool {
        let mut p = PollFd {
            fd: 0,
            events: 1,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        unsafe { poll(&mut p, 1, ms) > 0 }
    }

    fn restore() {
        if let Some(t) = SAVED.get() {
            // SAFETY: `t` was filled in by tcgetattr; the string is valid for
            // its length.
            unsafe {
                tcsetattr(0, 0, t);
                write(1, LEAVE.as_ptr().cast(), LEAVE.len());
            }
        }
    }

    pub struct Raw;

    impl Raw {
        pub fn enter() -> std::io::Result<Raw> {
            let mut t = Termios([0; 256]);
            // SAFETY: `t` is larger than the platform's struct and aligned.
            if unsafe { tcgetattr(0, &mut t) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
            SAVED.get_or_init(|| t);
            // Release builds abort on panic, which skips destructors, so the
            // hook has to give the terminal back.
            let hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                restore();
                hook(info);
            }));
            let mut raw = t;
            // SAFETY: as above; the string is valid for its length.
            unsafe {
                cfmakeraw(&mut raw);
                if tcsetattr(0, 0, &raw) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                write(1, ENTER.as_ptr().cast(), ENTER.len());
            }
            Ok(Raw)
        }
    }

    impl Drop for Raw {
        fn drop(&mut self) {
            restore();
        }
    }
}

#[cfg(windows)]
mod term {
    use std::io::Write;
    use std::sync::OnceLock;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetStdHandle(which: u32) -> isize;
        fn GetConsoleMode(h: isize, mode: *mut u32) -> i32;
        fn SetConsoleMode(h: isize, mode: u32) -> i32;
        fn GetConsoleScreenBufferInfo(h: isize, info: *mut [i16; 11]) -> i32;
        fn WaitForSingleObject(h: isize, ms: u32) -> u32;
    }

    const STDIN: u32 = -10i32 as u32;
    const STDOUT: u32 = -11i32 as u32;
    static SAVED: OnceLock<(u32, u32)> = OnceLock::new();

    pub fn size() -> Option<(usize, usize)> {
        let mut i = [0i16; 11];
        // SAFETY: CONSOLE_SCREEN_BUFFER_INFO is 22 bytes of i16 fields; the
        // visible window is fields 5..=8 (left, top, right, bottom).
        let ok = unsafe { GetConsoleScreenBufferInfo(GetStdHandle(STDOUT), &mut i) } != 0;
        ok.then(|| ((i[7] - i[5] + 1) as usize, (i[8] - i[6] + 1) as usize))
    }

    pub fn wait(ms: i32) -> bool {
        // SAFETY: waits on the process's own input handle.
        unsafe { WaitForSingleObject(GetStdHandle(STDIN), ms as u32) == 0 }
    }

    fn restore() {
        if let Some(&(i, o)) = SAVED.get() {
            print!("\x1b[?1006l\x1b[?1000l\x1b[?25h\x1b[0m\x1b[?1049l");
            let _ = std::io::stdout().flush();
            // SAFETY: restores modes read earlier from the same handles.
            unsafe {
                SetConsoleMode(GetStdHandle(STDIN), i);
                SetConsoleMode(GetStdHandle(STDOUT), o);
            }
        }
    }

    pub struct Raw;

    impl Raw {
        pub fn enter() -> std::io::Result<Raw> {
            let (mut i, mut o) = (0u32, 0u32);
            // SAFETY: plain mode queries and updates on our own console.
            unsafe {
                let (hi, ho) = (GetStdHandle(STDIN), GetStdHandle(STDOUT));
                if GetConsoleMode(hi, &mut i) == 0 || GetConsoleMode(ho, &mut o) == 0 {
                    return Err(std::io::Error::last_os_error());
                }
                SAVED.get_or_init(|| (i, o));
                // Input: escape sequences and mouse, no echo, lines or Ctrl-C.
                SetConsoleMode(hi, (i | 0x200 | 0x80) & !(0x1 | 0x2 | 0x4 | 0x40));
                SetConsoleMode(ho, o | 0x4);
            }
            let hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                restore();
                hook(info);
            }));
            print!("\x1b[?1049h\x1b[?25l\x1b[?1000h\x1b[?1006h");
            std::io::stdout().flush()?;
            Ok(Raw)
        }
    }

    impl Drop for Raw {
        fn drop(&mut self) {
            restore();
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod term {
    pub fn size() -> Option<(usize, usize)> {
        None
    }
    pub fn wait(_: i32) -> bool {
        false
    }
    pub struct Raw;
    impl Raw {
        pub fn enter() -> std::io::Result<Raw> {
            Err(std::io::Error::other(
                "no terminal support on this platform",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use repx_core::image::Image;

    fn app(w: usize, h: usize) -> App {
        let a = Analysis::run(
            Image::load(include_bytes!("../../repx-core/tests/fixtures/mind_x64.o")).unwrap(),
        );
        App::new(a, "mind_x64.o".into(), Project::default(), (w, h))
    }

    fn keys(a: &mut App, s: &str) {
        s.chars().for_each(|c| a.key(Key::Char(c)));
    }

    #[test]
    fn shows_list_listing_and_pseudo_c_side_by_side() {
        let mut a = app(160, 40);
        a.key(Key::Char(':'));
        keys(&mut a, "call_home");
        a.key(Key::Enter);
        let t = a.draw().text();
        for want in [
            "repX  mind_x64.o  ELF x86-64  call_home",
            "1functions",
            "hash_name",
            "call_home:",
            "call     connect",
            "socket(2, 1, 0)",
            "send(",
        ] {
            assert!(t.contains(want), "missing {want:?} in\n{t}");
        }
    }

    #[test]
    fn following_and_going_back() {
        let mut a = app(160, 60);
        a.submit(Ask::Goto, "start".into());
        // Walk to the call to `die` and follow it.
        let i = a
            .code
            .iter()
            .position(|r| r.spans.iter().any(|s| s.1.contains(" die")))
            .expect("call die");
        a.line = i;
        a.key(Key::Enter);
        assert!(a.draw().row(0).ends_with("die"));
        a.key(Key::Back);
        assert!(a.draw().row(0).ends_with("start"));
        assert_eq!(a.line, i, "the cursor returns to the call");
    }

    #[test]
    fn emulating_a_function_in_both_directions() {
        let mut a = app(170, 44);
        a.key(Key::Char(':'));
        keys(&mut a, "tree_sum");
        a.key(Key::Enter);
        a.key(Key::Char('d'));
        keys(&mut a, "0");
        a.key(Key::Enter);
        let t = a.draw().text();
        assert!(
            t.contains("emulated: ready") && t.contains("rdi") && t.contains(" stack"),
            "{t}"
        );
        assert!(t.contains('▶'), "{t}");
        a.key(Key::Char('s'));
        a.key(Key::F(7, false));
        assert!(a.message.contains("stepped"), "{}", a.message);
        a.key(Key::Char('B'));
        a.key(Key::F(7, true));
        assert_eq!(a.state.get("count").and_then(Json::as_u64), Some(0));
        a.key(Key::Down);
        a.key(Key::Down);
        a.key(Key::Char('b'));
        assert!(a.stops.len() == 1 && a.draw().text().contains('●'));
        a.key(Key::Char('b'));
        a.key(Key::Char('c'));
        while a.running() {
            a.tick();
        }
        assert!(a.message.contains("returned 0x0"), "{}", a.message);
        a.key(Key::Char('D'));
        assert!(a.draw().text().contains("tree_sum("), "pseudo-C is back");
        a.key(Key::Char('d'));
        keys(&mut a, "run away");
        a.key(Key::Enter);
        assert!(a.message.contains("isn't a program"), "{}", a.message);
    }

    #[test]
    fn filter_rename_comment_and_xrefs() {
        let dir = std::env::temp_dir().join(format!("repx-tui-{}", std::process::id()));
        std::env::set_var("REPX_PROJECTS", &dir);
        let mut a = app(150, 40);
        a.project = Project::open(0x77);
        a.key(Key::Char('/'));
        keys(&mut a, "sort");
        a.key(Key::Enter);
        assert_eq!(a.rows.len(), 1);
        a.key(Key::Enter);
        a.key(Key::Char('n'));
        for _ in 0.."sort_ints".len() {
            a.key(Key::Back);
        }
        keys(&mut a, "bubble sort");
        a.key(Key::Enter);
        assert!(a.message.contains("can't be a name"), "{}", a.message);
        a.key(Key::Char('n'));
        for _ in 0..20 {
            a.key(Key::Back);
        }
        keys(&mut a, "bubble");
        a.key(Key::Enter);
        assert!(a.draw().row(0).ends_with("bubble"), "{}", a.message);
        a.key(Key::Char(';'));
        keys(&mut a, "slow");
        a.key(Key::Enter);
        assert_eq!(Project::open(0x77).names, a.project.names);
        assert_eq!(Project::open(0x77).comments.len(), 1);

        a.submit(Ask::Goto, "die".into());
        a.line = 0;
        a.key(Key::Char('x'));
        let t = a.draw().text();
        assert!(
            t.contains("reference(s) to die") && t.contains("start+0x"),
            "{t}"
        );
        a.key(Key::Enter);
        assert!(a.draw().row(0).ends_with("start"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn questions_open_a_list_that_leads_somewhere() {
        let mut a = app(150, 40);
        a.key(Key::Char('?'));
        keys(&mut a, "who calls malloc?");
        a.key(Key::Enter);
        let t = a.draw().text();
        assert!(
            t.contains("who calls malloc?") && t.contains("new_buffer"),
            "{t}"
        );
        a.key(Key::Enter);
        assert!(a.draw().row(0).ends_with("new_buffer"));
    }

    #[test]
    fn agents_work_while_the_screen_stays_usable() {
        let mut a = app(150, 44);
        a.key(Key::Char('A'));
        for i in 0..1200 {
            if !a.busy() {
                break;
            }
            a.tick();
            // Moving about in the middle of it is fine.
            a.key(if i % 2 == 0 { Key::Down } else { Key::Up });
            a.draw();
        }
        assert!(!a.busy());
        assert!(a.message.contains("agents have finished"), "{}", a.message);
        a.key(Key::Char('A'));
        let t = a.draw().text();
        assert!(t.contains("Lead 1") && t.contains("done"), "{t}");
        a.key(Key::Enter);
        assert!(a.popup.is_none(), "a report leads to a place");
    }

    #[test]
    fn hostile_text_cannot_reach_the_terminal() {
        let mut s = Screen::new(30, 1);
        s.line(
            0,
            0,
            30,
            &[(Style::Text, "a\x1b]0;pwn\x07b\u{202e}c\nd".into())],
            false,
        );
        let out = s.update(None);
        assert!(
            !out.contains("\x1b]")
                && !out.contains('\x07')
                && !out.contains('\n')
                && !out.contains('\u{202e}'),
            "{out:?}"
        );
        assert!(s.row(0).starts_with("a·]0;pwn·b·c·d"));
    }

    #[test]
    fn every_size_and_key_is_safe() {
        let all = [
            Key::Up,
            Key::Down,
            Key::PageDown,
            Key::End,
            Key::PageUp,
            Key::Home,
            Key::Tab,
            Key::Enter,
            Key::Char('v'),
            Key::Char('h'),
            Key::Char('x'),
            Key::Enter,
            Key::Back,
            Key::Esc,
            Key::Char('2'),
            Key::Enter,
            Key::Char('3'),
            Key::Enter,
            Key::Char('4'),
            Key::Enter,
            Key::Char('H'),
            Key::Click(3, 3),
            Key::Click(60, 5),
            Key::Click(60, 5),
            Key::Wheel(1, 1),
            Key::Char('1'),
        ];
        for (w, h) in [(1, 1), (39, 7), (40, 8), (80, 24), (91, 10), (200, 70)] {
            let mut a = app(w, h);
            for k in all.iter().chain(&all) {
                a.key(*k);
                let s = a.draw();
                assert_eq!(s.cells.len(), w * h);
            }
        }
    }

    #[test]
    fn input_bytes_become_keys() {
        for (b, want) in [
            (&b"\x1b[A"[..], Some(Key::Up)),
            (b"\x1b[6~", Some(Key::PageDown)),
            (b"\x1bOP", Some(Key::Char('H'))),
            (b"\x1b[<0;5;7M", Some(Key::Click(4, 6))),
            (b"\x1b[<65;1;1M", Some(Key::Wheel(1, 1))),
            ("é".as_bytes(), Some(Key::Char('é'))),
            (b"\x03", Some(Key::Quit)),
        ] {
            assert_eq!(parse_key(b), (b.len(), want), "{b:?}");
        }
        // Split across reads: wait for the rest.
        assert_eq!(parse_key(b"\x1b["), (0, None));
        assert_eq!(parse_key(&[0xc3]), (0, None));
    }
}
