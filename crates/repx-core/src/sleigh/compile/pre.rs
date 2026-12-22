//! The SLEIGH preprocessor: `@include`, `@define`, `@undef`, `@ifdef`,
//! `@ifndef`, `@if`/`@elif` with `defined()`, `==`, `!=`, `&&`, `||`, `^^`,
//! `@else`, `@endif`, and `$(NAME)` expansion, as Ghidra's `slghscan.l`
//! does them.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Fences a macro expansion: a token boundary that is not whitespace.
pub const SEP: char = '\u{1}';

/// Preprocessed text with the origin of every line.
pub struct Source {
    pub text: String,
    /// `(file, line)` for each line of `text`.
    pub lines: Vec<(u16, u32)>,
    pub files: Vec<String>,
}

struct If {
    /// Text in this branch is kept.
    active: bool,
    /// Some branch of this `@if` was already taken.
    taken: bool,
    seen_else: bool,
    /// The enclosing region is kept.
    outer: bool,
}

pub struct Pre {
    pub defines: HashMap<String, String>,
    out: Source,
    stack: Vec<If>,
}

impl Pre {
    pub fn new(defines: HashMap<String, String>) -> Pre {
        Pre {
            defines,
            out: Source {
                text: String::new(),
                lines: Vec::new(),
                files: Vec::new(),
            },
            stack: Vec::new(),
        }
    }

    fn active(&self) -> bool {
        self.stack.last().map_or(true, |i| i.active && i.outer)
    }

    pub fn run(mut self, path: &Path) -> Result<Source, String> {
        // Like Ghidra, conditionals are one stack across files and an
        // unclosed `@if` is not an error (ARMv8.sinc relies on both).
        self.file(path, 0)?;
        Ok(self.out)
    }

    fn file(&mut self, path: &Path, depth: u32) -> Result<(), String> {
        if depth > 32 {
            return Err(format!("{}: includes nested too deeply", path.display()));
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let id = self.out.files.len() as u16;
        let name = path
            .file_name()
            .map_or(String::new(), |n| n.to_string_lossy().into_owned());
        self.out.files.push(name.clone());
        let dir = path.parent().map(Path::to_path_buf).unwrap_or_default();
        for (n, line) in text.lines().enumerate() {
            let line = line.strip_suffix('\r').unwrap_or(line);
            let at = || format!("{name}:{}", n + 1);
            if let Some(rest) = line.strip_prefix('@') {
                self.directive(rest, &dir, depth)
                    .map_err(|e| format!("{}: {e}", at()))?;
                self.push_line("", id, n as u32 + 1);
            } else if self.active() {
                let expanded = self
                    .expand(line, true)
                    .map_err(|e| format!("{}: {e}", at()))?;
                self.push_line(&expanded, id, n as u32 + 1);
            } else {
                self.push_line("", id, n as u32 + 1);
            }
        }
        Ok(())
    }

    fn push_line(&mut self, s: &str, file: u16, line: u32) {
        self.out.text.push_str(s);
        self.out.text.push('\n');
        self.out.lines.push((file, line));
    }

    /// Replace `$(NAME)` by its definition, rescanning the result. In
    /// source text each expansion is fenced by [`SEP`], because Ghidra lexes
    /// a macro's value as its own buffer: `export$(X)` is `export` then the
    /// value, never one identifier. Quoted strings are left alone, as the
    /// scanner reads them whole. Unknown names are kept: Ghidra only
    /// complains if the lexer reaches them, which never happens in a comment.
    fn expand(&self, line: &str, fence: bool) -> Result<String, String> {
        if !line.contains("$(") {
            return Ok(line.to_string());
        }
        let mut s = line.to_string();
        for _ in 0..64 {
            let mut out = String::with_capacity(s.len() + 8);
            let mut changed = false;
            let mut quoted = false;
            let mut i = 0;
            while i < s.len() {
                let rest = &s[i..];
                let c = rest.as_bytes()[0];
                if fence && c == b'"' {
                    quoted = !quoted;
                }
                if !quoted && rest.starts_with("$(") {
                    let after = &rest[2..];
                    let n = after
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
                        .unwrap_or(after.len());
                    let name = &after[..n];
                    if let (true, Some(v)) = (after[n..].starts_with(')'), self.defines.get(name)) {
                        if !name.is_empty() {
                            if fence {
                                out.push(SEP);
                            }
                            out.push_str(v);
                            if fence {
                                out.push(SEP);
                            }
                            i += 2 + n + 1;
                            changed = true;
                            continue;
                        }
                    }
                }
                let ch = rest.chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
            if !changed {
                return Ok(out);
            }
            s = out;
        }
        Err("recursive macro expansion".into())
    }

    fn directive(&mut self, line: &str, dir: &Path, depth: u32) -> Result<(), String> {
        // Ghidra cuts the directive at the first '#'.
        let line = line.split('#').next().unwrap_or("");
        let mut c = Cursor::new(line);
        let kind = c.ident();
        match kind.as_str() {
            "include" => {
                if self.active() {
                    let name = c.string()?;
                    let name = self.expand(&name, false)?;
                    let path: PathBuf = dir.join(name);
                    self.file(&path, depth + 1)?;
                }
            }
            "define" => {
                if self.active() {
                    let name = c.ident();
                    if name.is_empty() {
                        return Err("bad @define".into());
                    }
                    c.ws();
                    let value = if c.peek() == Some('"') {
                        c.string()?
                    } else {
                        c.ident()
                    };
                    self.defines.insert(name, value);
                }
            }
            "undef" => {
                if self.active() {
                    let name = c.ident();
                    self.defines.remove(&name);
                }
            }
            "ifdef" | "ifndef" => {
                let outer = self.active();
                let name = c.ident();
                let truth = self.defines.contains_key(&name) == (kind == "ifdef");
                self.stack.push(If {
                    active: truth,
                    taken: truth,
                    seen_else: false,
                    outer,
                });
            }
            "if" => {
                let outer = self.active();
                let truth = outer && self.condition(&mut c)?;
                self.stack.push(If {
                    active: truth,
                    taken: truth,
                    seen_else: false,
                    outer,
                });
            }
            "elif" => {
                let Some(top) = self.stack.last() else {
                    return Err("@elif without @if".into());
                };
                if top.seen_else {
                    return Err("@elif after @else".into());
                }
                let (taken, outer) = (top.taken, top.outer);
                let truth = !taken && outer && self.condition(&mut c)?;
                let top = self.stack.last_mut().unwrap();
                top.active = truth;
                top.taken |= truth;
            }
            "else" => {
                let Some(top) = self.stack.last_mut() else {
                    return Err("@else without @if".into());
                };
                if top.seen_else {
                    return Err("second @else".into());
                }
                top.seen_else = true;
                top.active = !top.taken;
                top.taken = true;
            }
            "endif" => {
                if self.stack.pop().is_none() {
                    return Err("@endif without @if".into());
                }
            }
            other => return Err(format!("unknown directive @{other}")),
        }
        Ok(())
    }

    /// `clause (op clause)*`, evaluated left to right like Ghidra.
    fn condition(&self, c: &mut Cursor) -> Result<bool, String> {
        let mut v = self.clause(c)?;
        loop {
            c.ws();
            match c.peek() {
                None | Some(')') => return Ok(v),
                _ => {}
            }
            let op = c.take(2);
            let r = self.clause(c)?;
            v = match op.as_str() {
                "&&" => v & r,
                "||" => v | r,
                "^^" => v ^ r,
                _ => return Err(format!("bad operator {op:?} in @if")),
            };
        }
    }

    fn clause(&self, c: &mut Cursor) -> Result<bool, String> {
        c.ws();
        if c.peek() == Some('(') {
            c.take(1);
            let v = self.condition(c)?;
            c.ws();
            if c.take(1) != ")" {
                return Err("unbalanced parentheses in @if".into());
            }
            return Ok(v);
        }
        let lhs = if c.peek() == Some('"') {
            c.string()?
        } else {
            let id = c.ident();
            if id == "defined" {
                c.ws();
                if c.take(1) != "(" {
                    return Err("bad defined()".into());
                }
                let name = c.ident();
                c.ws();
                if c.take(1) != ")" {
                    return Err("bad defined()".into());
                }
                return Ok(self.defines.contains_key(&name));
            }
            self.defines
                .get(&id)
                .cloned()
                .ok_or_else(|| format!("undefined macro {id} in @if"))?
        };
        c.ws();
        let op = c.take(2);
        c.ws();
        let rhs = if c.peek() == Some('"') {
            c.string()?
        } else {
            let id = c.ident();
            self.defines
                .get(&id)
                .cloned()
                .ok_or_else(|| format!("undefined macro {id} in @if"))?
        };
        match op.as_str() {
            "==" => Ok(lhs == rhs),
            "!=" => Ok(lhs != rhs),
            _ => Err(format!("bad comparison {op:?} in @if")),
        }
    }
}

struct Cursor<'a> {
    s: &'a str,
    at: usize,
}

impl<'a> Cursor<'a> {
    fn new(s: &'a str) -> Self {
        Cursor { s, at: 0 }
    }
    fn peek(&self) -> Option<char> {
        self.s[self.at..].chars().next()
    }
    fn ws(&mut self) {
        while self.peek().is_some_and(char::is_whitespace) {
            self.at += 1;
        }
    }
    fn take(&mut self, n: usize) -> String {
        let r: String = self.s[self.at..].chars().take(n).collect();
        self.at += r.len();
        r
    }
    fn ident(&mut self) -> String {
        self.ws();
        let start = self.at;
        while self
            .peek()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            self.at += 1;
        }
        self.s[start..self.at].to_string()
    }
    fn string(&mut self) -> Result<String, String> {
        self.ws();
        if self.peek() != Some('"') {
            return Err("expected a quoted string".into());
        }
        self.at += 1;
        let start = self.at;
        let Some(end) = self.s[start..].find('"') else {
            return Err("unterminated string".into());
        };
        self.at = start + end + 1;
        Ok(self.s[start..start + end].to_string())
    }
}
