//! `repx tui <file>`: the full-screen terminal interface.
//!
//! [`App`] holds all state and knows nothing about terminals: it takes a
//! [`Key`] and draws into a [`Screen`] of styled cells, which is how the tests
//! drive it. [`term`] is the small platform layer: raw mode, size, and input.

use repx_assist::project::Project;
use repx_assist::{Mind, Session};
use repx_core::analysis::{Analysis, RefKind};
use repx_core::decompile;
use repx_core::disasm::{Flow, Operand};
use std::collections::BTreeMap;
use std::fmt::Write as _;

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
    /// ANSI colors only, so the terminal's own theme decides the palette.
    fn sgr(self) -> &'static str {
        match self {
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
        }
    }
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
                    let _ = write!(out, "\x1b[{}{}m", s.sgr(), if sel { ";7" } else { "" });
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
            message: "? ask · / filter · : go to · x xrefs · n rename · ; comment · v view · Tab pane · F1 keys".into(),
            size,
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

    fn question(&mut self, q: &str) {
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
            Ask::Rename(addr) => match self.project.rename(&mut self.a, addr, &text) {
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
        }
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

    fn help(&mut self) {
        let rows = [
            "↑ ↓ PgUp PgDn Home End   move          Enter   follow call, jump or data",
            "Tab                      switch pane   Backspace   go back",
            "1 functions  2 strings  3 imports  4 sections",
            "/   filter the list      :   go to a name or address",
            "x   cross-references     h   hex at the cursor",
            "v   listing + C / listing / C",
            "n   rename (suggests a name from what the function does)",
            ";   comment              ?   ask a question about the program",
            "q   quit                 the mouse works too",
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
        if split {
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
pub fn run(a: Analysis, title: String, project: Project) -> std::io::Result<()> {
    use std::io::{Read, Write};
    let size = term::size().ok_or_else(|| std::io::Error::other("the terminal interface needs a terminal; use `repx disasm` or `repx decompile` in scripts"))?;
    let mut app = App::new(a, title, project, size);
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
        if !term::wait(250) {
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
            t.contains("what uses malloc?") && t.contains("new_buffer"),
            "{t}"
        );
        a.key(Key::Enter);
        assert!(a.draw().row(0).ends_with("new_buffer"));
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
