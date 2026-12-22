//! Regular expressions, for searching text whose exact spelling isn't known.
//!
//! A Pike virtual machine: every possible match advances one character at a
//! time in lockstep, so matching takes time linear in the text whatever the
//! pattern is. A hostile string in a binary can't stall a search the way
//! backtracking engines can be made to.
//!
//! The syntax is the common core of Perl and POSIX extended expressions:
//! `.` `[a-z]` `[^…]` `\d \w \s \D \W \S \b \B` `^ $` `( )` `(?: )` `(?i)` `|`
//! and the quantifiers `* + ? {n} {n,} {n,m}`, each lazy with a trailing `?`.
//! Escapes `\n \t \r \0 \xHH \.` and friends name single characters.

/// A compiled expression.
#[derive(Clone, Debug)]
pub struct Regex {
    prog: Vec<Inst>,
    ignore_case: bool,
}

#[derive(Clone, Debug)]
enum Inst {
    Char(char),
    /// Any character but a line break.
    Any,
    Class(Box<Class>),
    /// Try the first, then the second.
    Split(usize, usize),
    Jmp(usize),
    Bol,
    Eol,
    Word(bool),
    Match,
}

#[derive(Clone, Debug, Default)]
struct Class {
    ranges: Vec<(char, char)>,
    negated: bool,
}

impl Class {
    fn has(&self, c: char, ignore_case: bool) -> bool {
        let inside = |c: char| self.ranges.iter().any(|&(a, b)| a <= c && c <= b);
        let hit = inside(c)
            || (ignore_case && (c.to_lowercase().any(inside) || c.to_uppercase().any(inside)));
        hit != self.negated
    }
}

#[derive(Clone, Debug)]
enum Node {
    Empty,
    Char(char),
    Any,
    Class(Class),
    Bol,
    Eol,
    Word(bool),
    Cat(Vec<Node>),
    Alt(Vec<Node>),
    Rep {
        node: Box<Node>,
        min: u32,
        max: Option<u32>,
        greedy: bool,
    },
}

/// Patterns larger than this many instructions are refused.
const MAX_PROGRAM: usize = 20_000;
const MAX_DEPTH: u32 = 200;
const MAX_REPEAT: u32 = 1000;

struct Parser<'p> {
    s: &'p [char],
    i: usize,
    ignore_case: bool,
    depth: u32,
}

fn digit_class(negated: bool) -> Class {
    Class {
        ranges: vec![('0', '9')],
        negated,
    }
}

fn word_class(negated: bool) -> Class {
    Class {
        ranges: vec![('a', 'z'), ('A', 'Z'), ('0', '9'), ('_', '_')],
        negated,
    }
}

fn space_class(negated: bool) -> Class {
    Class {
        ranges: vec![('\t', '\r'), (' ', ' ')],
        negated,
    }
}

impl Parser<'_> {
    fn peek(&self) -> Option<char> {
        self.s.get(self.i).copied()
    }

    fn eat(&mut self, c: char) -> bool {
        if self.peek() == Some(c) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn err<T>(&self, what: &str) -> Result<T, String> {
        Err(format!("{what} at character {}", self.i + 1))
    }

    fn alt(&mut self) -> Result<Node, String> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return self.err("the pattern nests too deeply");
        }
        let mut arms = vec![self.cat()?];
        while self.eat('|') {
            arms.push(self.cat()?);
        }
        self.depth -= 1;
        Ok(if arms.len() == 1 {
            arms.pop().unwrap_or(Node::Empty)
        } else {
            Node::Alt(arms)
        })
    }

    fn cat(&mut self) -> Result<Node, String> {
        let mut out = Vec::new();
        while let Some(c) = self.peek() {
            if c == '|' || c == ')' {
                break;
            }
            let atom = self.atom()?;
            out.push(self.quantified(atom)?);
        }
        Ok(match out.len() {
            0 => Node::Empty,
            1 => out.pop().unwrap_or(Node::Empty),
            _ => Node::Cat(out),
        })
    }

    fn number(&mut self) -> Option<u32> {
        let start = self.i;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.i += 1;
        }
        let text: String = self.s[start..self.i].iter().collect();
        text.parse().ok()
    }

    fn quantified(&mut self, atom: Node) -> Result<Node, String> {
        let mut node = atom;
        loop {
            let (min, max) = match self.peek() {
                Some('*') => (0, None),
                Some('+') => (1, None),
                Some('?') => (0, Some(1)),
                Some('{') => {
                    let back = self.i;
                    self.i += 1;
                    let Some(min) = self.number() else {
                        // A brace that starts no count is a plain character.
                        self.i = back;
                        return Ok(node);
                    };
                    let max = if self.eat(',') {
                        if self.peek() == Some('}') {
                            None
                        } else {
                            Some(self.number().ok_or("a count needs a number")?)
                        }
                    } else {
                        Some(min)
                    };
                    if self.peek() != Some('}') {
                        return self.err("a count isn't closed with }");
                    }
                    if max.is_some_and(|m| m < min) || min > MAX_REPEAT || max > Some(MAX_REPEAT) {
                        return self.err("that count isn't allowed");
                    }
                    (min, max)
                }
                _ => return Ok(node),
            };
            self.i += 1;
            if matches!(node, Node::Bol | Node::Eol | Node::Word(_) | Node::Empty) {
                return self.err("nothing to repeat");
            }
            let greedy = !self.eat('?');
            node = Node::Rep {
                node: Box::new(node),
                min,
                max,
                greedy,
            };
        }
    }

    fn escape(&mut self) -> Result<Node, String> {
        let Some(c) = self.peek() else {
            return self.err("a pattern can't end with \\");
        };
        self.i += 1;
        Ok(match c {
            'd' => Node::Class(digit_class(false)),
            'D' => Node::Class(digit_class(true)),
            'w' => Node::Class(word_class(false)),
            'W' => Node::Class(word_class(true)),
            's' => Node::Class(space_class(false)),
            'S' => Node::Class(space_class(true)),
            'b' => Node::Word(true),
            'B' => Node::Word(false),
            c => Node::Char(self.char_escape(c)?),
        })
    }

    fn char_escape(&mut self, c: char) -> Result<char, String> {
        Ok(match c {
            'n' => '\n',
            't' => '\t',
            'r' => '\r',
            '0' => '\0',
            'f' => '\u{c}',
            'v' => '\u{b}',
            'x' => {
                let hex: String = self
                    .s
                    .get(self.i..self.i + 2)
                    .unwrap_or(&[])
                    .iter()
                    .collect();
                let v = u8::from_str_radix(&hex, 16)
                    .or_else(|_| self.err("\\x needs two hex digits"))?;
                self.i += 2;
                v as char
            }
            c if c.is_ascii_alphanumeric() => return self.err(&format!("\\{c} isn't known")),
            c => c,
        })
    }

    fn class(&mut self) -> Result<Node, String> {
        let mut class = Class {
            negated: self.eat('^'),
            ..Class::default()
        };
        let mut first = true;
        loop {
            let Some(c) = self.peek() else {
                return self.err("a [ isn't closed");
            };
            self.i += 1;
            if c == ']' && !first {
                break;
            }
            first = false;
            let lo = if c == '\\' {
                let Some(e) = self.peek() else {
                    return self.err("a [ isn't closed");
                };
                self.i += 1;
                let set = match e {
                    'd' => Some(digit_class(false)),
                    'w' => Some(word_class(false)),
                    's' => Some(space_class(false)),
                    _ => None,
                };
                if let Some(s) = set {
                    class.ranges.extend(s.ranges);
                    continue;
                }
                self.char_escape(e)?
            } else {
                c
            };
            if self.peek() == Some('-') && self.s.get(self.i + 1).is_some_and(|c| *c != ']') {
                self.i += 1;
                let mut hi = self.peek().unwrap_or(lo);
                self.i += 1;
                if hi == '\\' {
                    let e = self.peek().unwrap_or('\\');
                    self.i += 1;
                    hi = self.char_escape(e)?;
                }
                if hi < lo {
                    return self.err("a range runs backwards");
                }
                class.ranges.push((lo, hi));
            } else {
                class.ranges.push((lo, lo));
            }
        }
        Ok(Node::Class(class))
    }

    fn atom(&mut self) -> Result<Node, String> {
        let Some(c) = self.peek() else {
            return Ok(Node::Empty);
        };
        self.i += 1;
        match c {
            '.' => Ok(Node::Any),
            '^' => Ok(Node::Bol),
            '$' => Ok(Node::Eol),
            '\\' => self.escape(),
            '[' => self.class(),
            '(' => {
                if self.eat('?') {
                    if self.eat('i') {
                        if !self.eat(')') {
                            return self.err("only (?i) is understood");
                        }
                        self.ignore_case = true;
                        return Ok(Node::Empty);
                    }
                    if !self.eat(':') {
                        return self.err("only (?: and (?i) are understood");
                    }
                }
                let inner = self.alt()?;
                if !self.eat(')') {
                    return self.err("a ( isn't closed");
                }
                Ok(inner)
            }
            ')' => self.err("a ) has no ("),
            '*' | '+' | '?' => self.err("nothing to repeat"),
            c => Ok(Node::Char(c)),
        }
    }
}

struct Compiler {
    prog: Vec<Inst>,
}

impl Compiler {
    fn emit(&mut self, i: Inst) -> Result<usize, String> {
        if self.prog.len() >= MAX_PROGRAM {
            return Err("the pattern is too large".into());
        }
        self.prog.push(i);
        Ok(self.prog.len() - 1)
    }

    fn node(&mut self, n: &Node) -> Result<(), String> {
        match n {
            Node::Empty => {}
            Node::Char(c) => {
                self.emit(Inst::Char(*c))?;
            }
            Node::Any => {
                self.emit(Inst::Any)?;
            }
            Node::Class(c) => {
                self.emit(Inst::Class(Box::new(c.clone())))?;
            }
            Node::Bol => {
                self.emit(Inst::Bol)?;
            }
            Node::Eol => {
                self.emit(Inst::Eol)?;
            }
            Node::Word(b) => {
                self.emit(Inst::Word(*b))?;
            }
            Node::Cat(v) => {
                for x in v {
                    self.node(x)?;
                }
            }
            Node::Alt(arms) => {
                let mut ends = Vec::new();
                for (k, arm) in arms.iter().enumerate() {
                    if k + 1 < arms.len() {
                        let split = self.emit(Inst::Split(0, 0))?;
                        self.node(arm)?;
                        ends.push(self.emit(Inst::Jmp(0))?);
                        let next = self.prog.len();
                        self.prog[split] = Inst::Split(split + 1, next);
                    } else {
                        self.node(arm)?;
                    }
                }
                let end = self.prog.len();
                for j in ends {
                    self.prog[j] = Inst::Jmp(end);
                }
            }
            Node::Rep {
                node,
                min,
                max,
                greedy,
            } => {
                for _ in 0..*min {
                    self.node(node)?;
                }
                match max {
                    None => {
                        // L: split body, out; body; jmp L
                        let split = self.emit(Inst::Split(0, 0))?;
                        self.node(node)?;
                        self.emit(Inst::Jmp(split))?;
                        let out = self.prog.len();
                        self.prog[split] = if *greedy {
                            Inst::Split(split + 1, out)
                        } else {
                            Inst::Split(out, split + 1)
                        };
                    }
                    Some(max) => {
                        let mut holes = Vec::new();
                        for _ in *min..*max {
                            holes.push(self.emit(Inst::Split(0, 0))?);
                            self.node(node)?;
                        }
                        let out = self.prog.len();
                        for h in holes {
                            self.prog[h] = if *greedy {
                                Inst::Split(h + 1, out)
                            } else {
                                Inst::Split(out, h + 1)
                            };
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn is_word(c: Option<char>) -> bool {
    c.is_some_and(|c| c.is_alphanumeric() || c == '_')
}

impl Regex {
    /// Compile a pattern; `ignore_case` is the same as starting it with `(?i)`.
    pub fn new(pattern: &str, ignore_case: bool) -> Result<Regex, String> {
        let chars: Vec<char> = pattern.chars().collect();
        let mut p = Parser {
            s: &chars,
            i: 0,
            ignore_case,
            depth: 0,
        };
        let tree = p.alt()?;
        if p.i < chars.len() {
            return p.err("a ) has no (");
        }
        let mut c = Compiler { prog: Vec::new() };
        c.node(&tree)?;
        c.emit(Inst::Match)?;
        Ok(Regex {
            prog: c.prog,
            ignore_case: p.ignore_case,
        })
    }

    pub fn is_match(&self, text: &str) -> bool {
        self.find(text).is_some()
    }

    /// The leftmost match, as a byte range of `text`. Among matches starting
    /// there, the one a backtracking engine would find first.
    pub fn find(&self, text: &str) -> Option<std::ops::Range<usize>> {
        let chars: Vec<(usize, char)> = text.char_indices().collect();
        let n = self.prog.len();
        let mut clist: Vec<(usize, usize)> = Vec::new();
        let mut nlist: Vec<(usize, usize)> = Vec::new();
        let mut mark = vec![usize::MAX; n];
        let mut best: Option<(usize, usize)> = None;
        let byte = |k: usize| chars.get(k).map_or(text.len(), |c| c.0);
        for k in 0..=chars.len() {
            if best.is_none() {
                // A new attempt starts here, below every older one.
                self.add(&mut clist, &mut mark, k, 0, k, &chars);
            }
            if clist.is_empty() {
                if best.is_some() {
                    break;
                }
                continue;
            }
            let c = chars.get(k).map(|c| c.1);
            for &(pc, start) in &clist {
                let step = match &self.prog[pc] {
                    Inst::Match => {
                        best = Some((start, k));
                        // Lower-priority threads can't win any more.
                        break;
                    }
                    Inst::Char(x) => c.is_some_and(|c| {
                        c == *x || (self.ignore_case && c.to_lowercase().eq(x.to_lowercase()))
                    }),
                    Inst::Any => c.is_some_and(|c| c != '\n'),
                    Inst::Class(cl) => c.is_some_and(|c| cl.has(c, self.ignore_case)),
                    _ => false,
                };
                if step {
                    self.add(&mut nlist, &mut mark, k + 1, pc + 1, start, &chars);
                }
            }
            std::mem::swap(&mut clist, &mut nlist);
            nlist.clear();
        }
        best.map(|(s, e)| byte(s)..byte(e))
    }

    /// Add a thread and every thread its jumps and checks reach, in
    /// priority order. `mark` holds the position each was last added at.
    fn add(
        &self,
        list: &mut Vec<(usize, usize)>,
        mark: &mut [usize],
        at: usize,
        pc: usize,
        start: usize,
        chars: &[(usize, char)],
    ) {
        // An explicit stack: patterns from the analyst may be large.
        let mut todo = vec![pc];
        while let Some(pc) = todo.pop() {
            if mark[pc] == at {
                continue;
            }
            mark[pc] = at;
            let before = at.checked_sub(1).and_then(|k| chars.get(k)).map(|c| c.1);
            let here = chars.get(at).map(|c| c.1);
            match self.prog[pc] {
                Inst::Jmp(t) => todo.push(t),
                Inst::Split(a, b) => {
                    todo.push(b);
                    todo.push(a);
                }
                Inst::Bol => {
                    if before.map_or(true, |c| c == '\n') {
                        todo.push(pc + 1);
                    }
                }
                Inst::Eol => {
                    if here.map_or(true, |c| c == '\n') {
                        todo.push(pc + 1);
                    }
                }
                Inst::Word(want) => {
                    if (is_word(before) != is_word(here)) == want {
                        todo.push(pc + 1);
                    }
                }
                _ => list.push((pc, start)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn find<'t>(p: &str, t: &'t str) -> Option<&'t str> {
        Regex::new(p, false).unwrap().find(t).map(|r| &t[r])
    }

    #[test]
    fn regex_matches_like_perl() {
        assert_eq!(find("abc", "xxabcxx"), Some("abc"));
        assert_eq!(find("a.c", "abc a\nc"), Some("abc"));
        assert_eq!(find("^GET /", "GET /index"), Some("GET /"));
        assert_eq!(find("^GET", "xGET"), None);
        assert_eq!(find("end$", "the end"), Some("end"));
        assert_eq!(find("[0-9]+", "port 8080!"), Some("8080"));
        assert_eq!(find("[^a-z ]+", "abc DEF"), Some("DEF"));
        assert_eq!(find(r"\d{3}-\d{4}", "call 555-1234 now"), Some("555-1234"));
        assert_eq!(find(r"\bcat\b", "concat cat"), Some("cat"));
        assert_eq!(find("colou?r", "color"), Some("color"));
        assert_eq!(find("(ab)+", "xababab"), Some("ababab"));
        assert_eq!(find("a+?", "aaa"), Some("a"));
        assert_eq!(find("<.*>", "<a><b>"), Some("<a><b>"));
        assert_eq!(find("<.*?>", "<a><b>"), Some("<a>"));
        assert_eq!(find("cat|dog", "hotdog"), Some("dog"));
        assert_eq!(find("(?:http|ftp)s?://", "see https://x"), Some("https://"));
        assert_eq!(find(r"\x41\.", "A."), Some("A."));
        assert_eq!(find("(?i)hello", "HeLLo"), Some("HeLLo"));
        assert!(Regex::new("HELLO", true).unwrap().is_match("hello"));
        assert_eq!(
            find(r"[\w.]+@[\w.]+", "mail bob@example.com."),
            Some("bob@example.com.")
        );
        assert_eq!(find("x{2,3}", "xxxxx"), Some("xxx"));
        assert_eq!(find("é+", "café"), Some("é"));
        assert_eq!(find("", "abc"), Some(""));
    }

    #[test]
    fn regex_refuses_bad_patterns_and_stays_linear() {
        for bad in [
            "(", ")", "[a", "a{2", "*a", r"\q", "a{5,2}", "(?=x)", "x{99999}",
        ] {
            assert!(Regex::new(bad, false).is_err(), "{bad}");
        }
        // The classic catastrophic pattern for backtracking engines.
        let r = Regex::new("(a+)+$", false).unwrap();
        let text = "a".repeat(5000) + "!";
        let t = std::time::Instant::now();
        assert!(!r.is_match(&text));
        assert!(t.elapsed().as_secs() < 2);
    }
}
