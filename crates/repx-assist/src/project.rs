//! What the analyst has worked out about one file: names, comments and types.
//!
//! Saved as JSON under `~/.repx/projects/` (or `$REPX_PROJECTS`), keyed by the
//! file's content hash, so it follows the file wherever it is moved and the
//! terminal, web and command-line interfaces all see the same work. The
//! binary itself is never modified.

use repx_core::analysis::Analysis;
use repx_core::types::{Declared, Local, Type, Types, Typing};
use repx_core::Json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Project {
    path: PathBuf,
    /// Function or data address -> name.
    pub names: BTreeMap<u64, String>,
    pub comments: BTreeMap<u64, String>,
    /// Declared types, as C.
    pub types: String,
    /// Function address -> its prototype, as C.
    pub signatures: BTreeMap<u64, String>,
    /// Function address -> variable as the decompiler names it -> the name
    /// and type given to it.
    pub locals: BTreeMap<u64, BTreeMap<String, Given>>,
    /// Global address -> its type, as C.
    pub data: BTreeMap<u64, String>,
    /// Address -> what it marks.
    pub bookmarks: BTreeMap<u64, String>,
    /// Functions the analyst said start here.
    pub entries: BTreeSet<u64>,
    /// Instruction address -> how its constant is shown: hex, dec, signed,
    /// oct, bin, char, `enum:T` or `offset:T` (see [`crate::operand`]).
    pub formats: BTreeMap<u64, String>,
    // ---- phase 1: more of what IDA and Ghidra keep ----
    /// Comments of other kinds, by kind: `repeatable` (shown wherever the
    /// address is used), `pre` and `post` (lines before and after),
    /// `plate` (a box above), `function` (by function) and `pseudo` (a block
    /// comment above a line of pseudo-C).
    pub notes: BTreeMap<String, BTreeMap<u64, String>>,
    /// Instruction or data address -> a colour, `#rrggbb`.
    pub colors: BTreeMap<u64, String>,
    /// Function address -> a colour, `#rrggbb`.
    pub fcolors: BTreeMap<u64, String>,
    /// Ranges folded away in the listing: start -> end (exclusive).
    pub hidden: BTreeMap<u64, u64>,
    /// Functions the analyst deleted.
    pub deleted: BTreeSet<u64>,
    /// Function -> where the analyst says it ends.
    pub bounds: BTreeMap<u64, u64>,
    /// Function -> code elsewhere that belongs to it: start -> end.
    pub tails: BTreeMap<u64, BTreeMap<u64, u64>>,
    /// Function -> whether it returns, where the analyst says.
    pub noreturn: BTreeMap<u64, bool>,
    /// Instruction -> how much it moves the stack pointer, where the
    /// analyst corrects the analysis.
    pub sp: BTreeMap<u64, i64>,
    /// Function -> register -> the name it is shown by there.
    pub regs: BTreeMap<u64, BTreeMap<String, String>>,
    /// Instruction -> operand text the analyst wrote instead.
    pub manual: BTreeMap<u64, String>,
    /// Named constants: name -> value. Formats `equ:NAME` show them.
    pub equates: BTreeMap<String, u64>,
    /// Starts of code the analyst made outside any function.
    pub code: BTreeSet<u64>,
    /// Alignment directives: address -> alignment.
    pub aligns: BTreeMap<u64, u64>,
    /// Typed data that is a Pascal string: a length, then the characters.
    pub pascal: BTreeSet<u64>,
    /// Function -> its tags.
    pub tags: BTreeMap<u64, BTreeSet<String>>,
    /// Free text about the whole file.
    pub notepad: String,
    /// Snapshots the analyst took, by name: the project then, as JSON.
    pub snapshots: BTreeMap<String, String>,
    /// Pseudo-C line address -> a number as written there -> how to show it.
    pub pnums: BTreeMap<u64, BTreeMap<String, String>>,
    /// Function -> definitions of a variable the analyst split off, by the
    /// address of the instruction that makes them.
    pub splits: BTreeMap<u64, BTreeSet<u64>>,
    /// Type libraries in use, or `None` for those the file's format uses.
    pub libs: Option<BTreeSet<String>>,
}

/// A variable's given name and type; empty means unchanged. `map` names
/// another variable of the function that this one is really the same as.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Given {
    pub name: String,
    pub ty: String,
    pub map: String,
}

/// Names become part of listings and pseudo-C, so keep them to one word.
pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && !s.starts_with(|c: char| c.is_ascii_digit())
        && s.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | ':' | '.' | '$' | '~' | '<' | '>'))
}

impl Project {
    /// Open the project for a file's content hash. A missing or damaged file
    /// is an empty project.
    pub fn open(content_hash: u64) -> Project {
        let dir = std::env::var_os("REPX_PROJECTS")
            .map(PathBuf::from)
            .unwrap_or_else(|| crate::workspace::home().join("projects"));
        Self::open_in(&dir, content_hash)
    }

    /// The same, kept in `dir`: a workspace keeps its files' work inside it.
    pub fn open_in(dir: &Path, content_hash: u64) -> Project {
        let path = dir.join(format!("{content_hash:016x}.json"));
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        Project {
            path,
            ..Self::from_json(&text).unwrap_or_default()
        }
    }

    pub fn from_json(text: &str) -> Option<Project> {
        let j = Json::parse(text).ok()?;
        let map = |k: &str| -> BTreeMap<u64, String> {
            let Some(Json::Object(f)) = j.get(k) else {
                return BTreeMap::new();
            };
            f.iter()
                .filter_map(|(a, v)| {
                    Some((
                        u64::from_str_radix(a.strip_prefix("0x")?, 16).ok()?,
                        v.as_str()?.to_string(),
                    ))
                })
                .collect()
        };
        let mut names = map("names");
        names.retain(|_, n| valid_name(n));
        let mut locals: BTreeMap<u64, BTreeMap<String, Given>> = BTreeMap::new();
        if let Some(Json::Object(fs)) = j.get("locals") {
            for (a, vars) in fs {
                let Some(a) = a
                    .strip_prefix("0x")
                    .and_then(|h| u64::from_str_radix(h, 16).ok())
                else {
                    continue;
                };
                let Json::Object(vars) = vars else { continue };
                for (k, v) in vars {
                    let text = |f: &str| v.get(f).and_then(Json::as_str).unwrap_or("").to_string();
                    let g = Given {
                        name: text("name"),
                        ty: text("type"),
                        map: text("map"),
                    };
                    if valid_name(k)
                        && (g.name.is_empty() || valid_name(&g.name))
                        && (g.map.is_empty() || valid_name(&g.map))
                    {
                        locals.entry(a).or_default().insert(k.clone(), g);
                    }
                }
            }
        }
        Some(Project {
            path: PathBuf::new(),
            names,
            comments: map("comments"),
            types: j
                .get("types")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string(),
            signatures: map("signatures"),
            locals,
            data: map("data"),
            bookmarks: map("bookmarks"),
            formats: {
                let mut f = map("formats");
                f.retain(|_, h| crate::operand::known(h));
                f
            },
            entries: set(j.get("functions")),
            notes: {
                let mut n = BTreeMap::new();
                if let Some(Json::Object(kinds)) = j.get("notes") {
                    for (k, v) in kinds {
                        let m = addr_map(Some(v));
                        if NOTE_KINDS.contains(&k.as_str()) && !m.is_empty() {
                            n.insert(k.clone(), m);
                        }
                    }
                }
                n
            },
            colors: colors(map("colors")),
            fcolors: colors(map("fcolors")),
            hidden: span_map(j.get("hidden")),
            deleted: set(j.get("deleted")),
            bounds: span_map(j.get("bounds")),
            tails: nested(j.get("tails"), |v| {
                let m = span_map(Some(v));
                (!m.is_empty()).then_some(m)
            }),
            noreturn: {
                let mut m = BTreeMap::new();
                if let Some(Json::Object(f)) = j.get("noreturn") {
                    for (a, v) in f {
                        if let (Some(a), Some(b)) = (hex_key(a), v.as_bool()) {
                            m.insert(a, b);
                        }
                    }
                }
                m
            },
            sp: {
                let mut m = BTreeMap::new();
                if let Some(Json::Object(f)) = j.get("sp") {
                    for (a, v) in f {
                        let d = match v {
                            Json::I64(d) => Some(*d),
                            Json::U64(d) => i64::try_from(*d).ok(),
                            _ => None,
                        };
                        if let (Some(a), Some(d)) = (hex_key(a), d) {
                            if d.unsigned_abs() <= MAX_SP_DELTA {
                                m.insert(a, d);
                            }
                        }
                    }
                }
                m
            },
            regs: nested(j.get("regs"), |v| {
                let Json::Object(r) = v else { return None };
                let m: BTreeMap<String, String> = r
                    .iter()
                    .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                    .filter(|(k, v)| valid_name(k) && valid_name(v))
                    .collect();
                (!m.is_empty()).then_some(m)
            }),
            manual: map("manual"),
            equates: {
                let mut m = BTreeMap::new();
                if let Some(Json::Object(f)) = j.get("equates") {
                    for (k, v) in f {
                        if let (true, Some(v)) = (valid_name(k), v.as_u64()) {
                            m.insert(k.clone(), v);
                        }
                    }
                }
                m
            },
            code: set(j.get("code")),
            aligns: {
                let mut m = span_map(j.get("aligns"));
                m.retain(|_, a| a.is_power_of_two() && *a <= 4096);
                m
            },
            pascal: set(j.get("pascal")),
            tags: nested(j.get("tags"), |v| {
                let t: BTreeSet<String> = v
                    .as_array()?
                    .iter()
                    .filter_map(|t| Some(t.as_str()?.to_string()))
                    .filter(|t| valid_tag(t))
                    .collect();
                (!t.is_empty()).then_some(t)
            }),
            notepad: j
                .get("notepad")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string(),
            snapshots: match j.get("snapshots") {
                Some(Json::Object(m)) => m
                    .iter()
                    .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                    .collect(),
                _ => BTreeMap::new(),
            },
            pnums: nested(j.get("pnums"), |v| {
                let Json::Object(r) = v else { return None };
                let m: BTreeMap<String, String> = r
                    .iter()
                    .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_string())))
                    .filter(|(k, v)| !k.is_empty() && k.len() < 40 && crate::operand::known(v))
                    .collect();
                (!m.is_empty()).then_some(m)
            }),
            splits: nested(j.get("splits"), |v| {
                let s = set(Some(v));
                (!s.is_empty()).then_some(s)
            }),
            libs: j.get("libs").and_then(Json::as_array).map(|l| {
                l.iter()
                    .filter_map(|v| v.as_str())
                    .filter(|v| repx_core::types::library::library(v).is_some())
                    .map(str::to_string)
                    .collect()
            }),
        })
    }

    pub fn to_json(&self) -> Json {
        let map = |m: &BTreeMap<u64, String>| {
            Json::Object(
                m.iter()
                    .map(|(a, s)| (format!("0x{a:x}"), Json::str(s.clone())))
                    .collect(),
            )
        };
        let locals = Json::Object(
            self.locals
                .iter()
                .map(|(a, vars)| {
                    let vars = vars
                        .iter()
                        .map(|(k, g)| {
                            let mut v = vec![
                                ("name".into(), Json::str(g.name.clone())),
                                ("type".into(), Json::str(g.ty.clone())),
                            ];
                            if !g.map.is_empty() {
                                v.push(("map".into(), Json::str(g.map.clone())));
                            }
                            (k.clone(), Json::Object(v))
                        })
                        .collect();
                    (format!("0x{a:x}"), Json::Object(vars))
                })
                .collect(),
        );
        Json::Object(vec![
            ("repx_project".into(), Json::U64(1)),
            ("names".into(), map(&self.names)),
            ("comments".into(), map(&self.comments)),
            ("types".into(), Json::str(self.types.clone())),
            ("signatures".into(), map(&self.signatures)),
            ("locals".into(), locals),
            ("data".into(), map(&self.data)),
            ("bookmarks".into(), map(&self.bookmarks)),
            ("formats".into(), map(&self.formats)),
            ("functions".into(), set_json(&self.entries)),
            (
                "notes".into(),
                Json::Object(
                    self.notes
                        .iter()
                        .map(|(k, m)| (k.clone(), map(m)))
                        .collect(),
                ),
            ),
            ("colors".into(), map(&self.colors)),
            ("fcolors".into(), map(&self.fcolors)),
            ("hidden".into(), span_json(&self.hidden)),
            ("deleted".into(), set_json(&self.deleted)),
            ("bounds".into(), span_json(&self.bounds)),
            (
                "tails".into(),
                Json::Object(
                    self.tails
                        .iter()
                        .map(|(a, t)| (format!("0x{a:x}"), span_json(t)))
                        .collect(),
                ),
            ),
            (
                "noreturn".into(),
                Json::Object(
                    self.noreturn
                        .iter()
                        .map(|(a, b)| (format!("0x{a:x}"), Json::Bool(*b)))
                        .collect(),
                ),
            ),
            (
                "sp".into(),
                Json::Object(
                    self.sp
                        .iter()
                        .map(|(a, d)| (format!("0x{a:x}"), Json::I64(*d)))
                        .collect(),
                ),
            ),
            (
                "regs".into(),
                Json::Object(
                    self.regs
                        .iter()
                        .map(|(a, r)| {
                            let r = r
                                .iter()
                                .map(|(k, v)| (k.clone(), Json::str(v.clone())))
                                .collect();
                            (format!("0x{a:x}"), Json::Object(r))
                        })
                        .collect(),
                ),
            ),
            ("manual".into(), map(&self.manual)),
            (
                "equates".into(),
                Json::Object(
                    self.equates
                        .iter()
                        .map(|(k, v)| (k.clone(), Json::U64(*v)))
                        .collect(),
                ),
            ),
            ("code".into(), set_json(&self.code)),
            ("aligns".into(), span_json(&self.aligns)),
            ("pascal".into(), set_json(&self.pascal)),
            (
                "tags".into(),
                Json::Object(
                    self.tags
                        .iter()
                        .map(|(a, t)| {
                            let t = t.iter().map(|x| Json::str(x.clone())).collect();
                            (format!("0x{a:x}"), Json::Array(t))
                        })
                        .collect(),
                ),
            ),
            ("notepad".into(), Json::str(self.notepad.clone())),
            (
                "snapshots".into(),
                Json::Object(
                    self.snapshots
                        .iter()
                        .map(|(k, v)| (k.clone(), Json::str(v.clone())))
                        .collect(),
                ),
            ),
            (
                "pnums".into(),
                Json::Object(
                    self.pnums
                        .iter()
                        .map(|(a, r)| {
                            let r = r
                                .iter()
                                .map(|(k, v)| (k.clone(), Json::str(v.clone())))
                                .collect();
                            (format!("0x{a:x}"), Json::Object(r))
                        })
                        .collect(),
                ),
            ),
            (
                "splits".into(),
                Json::Object(
                    self.splits
                        .iter()
                        .map(|(a, s)| (format!("0x{a:x}"), set_json(s)))
                        .collect(),
                ),
            ),
            (
                "libs".into(),
                self.libs.as_ref().map_or(Json::Null, |l| {
                    Json::Array(l.iter().map(|x| Json::str(x.clone())).collect())
                }),
            ),
        ])
    }

    /// Whether the two differ in what decides where functions are, so the
    /// program must be analysed again between them.
    pub fn shapes_differ(&self, o: &Project) -> bool {
        self.entries != o.entries
            || self.deleted != o.deleted
            || self.bounds != o.bounds
            || self.tails != o.tails
            || self.noreturn != o.noreturn
            || self.code != o.code
    }

    /// What analysis must take as given.
    pub fn hints(&self) -> repx_core::analysis::Hints {
        repx_core::analysis::Hints {
            noreturn: self
                .noreturn
                .iter()
                .filter(|(_, n)| **n)
                .map(|(a, _)| *a)
                .collect(),
            returns: self
                .noreturn
                .iter()
                .filter(|(_, n)| !**n)
                .map(|(a, _)| *a)
                .collect(),
            ..Default::default()
        }
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Save where `other` saves.
    pub fn path_from(&mut self, other: &Project) {
        self.path = other.path.clone();
    }

    /// Write to a temporary file, then swap it in, so a crash can't lose work.
    pub fn save(&self) -> std::io::Result<()> {
        if let Some(d) = self.path.parent() {
            std::fs::create_dir_all(d)?;
        }
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, self.to_json().to_string_pretty(2))?;
        std::fs::rename(&tmp, &self.path)
    }

    /// Name an address; an empty name restores the original.
    pub fn rename(&mut self, a: &mut Analysis, addr: u64, name: &str) -> Result<(), String> {
        let name = name.trim();
        if name.is_empty() {
            self.names.remove(&addr);
        } else if !valid_name(name) {
            return Err(format!(
                "{name:?} can't be a name: use letters, digits and _ : . $ ~ < >"
            ));
        } else if a
            .functions
            .values()
            .any(|f| f.name == name && f.addr != addr)
        {
            return Err(format!("{name} is already the name of another function"));
        } else {
            self.names.insert(addr, name.to_string());
        }
        self.apply_one(a, addr);
        Ok(())
    }

    /// Mark an address; empty text removes the mark.
    pub fn bookmark(&mut self, addr: u64, text: &str) {
        let text = text.trim();
        if text.is_empty() {
            self.bookmarks.remove(&addr);
        } else {
            self.bookmarks.insert(addr, text.to_string());
        }
    }

    /// Put this project's names and types into an analysis that had
    /// `before`'s: names only `before` gave go back to what the file says.
    pub fn reapply(&self, a: &mut Analysis, before: &Project) {
        for &addr in before.names.keys().chain(self.names.keys()) {
            self.apply_one(a, addr);
        }
        self.apply_types(a);
    }

    /// Comment an address; empty text removes the comment.
    pub fn comment(&mut self, addr: u64, text: &str) {
        if text.trim().is_empty() {
            self.comments.remove(&addr);
        } else {
            self.comments.insert(addr, text.trim().to_string());
        }
    }

    fn apply_one(&self, a: &mut Analysis, addr: u64) {
        // First as the file has it, then as the analyst does.
        match a.image.renamed.remove(&addr) {
            Some(Some(n)) => _ = a.image.names.insert(addr, n),
            Some(None) => _ = a.image.names.remove(&addr),
            None => {}
        }
        let given = self.names.get(&addr);
        let original = || a.image.names.get(&addr).cloned();
        if let Some(f) = a.functions.get(&addr) {
            let name = given.cloned().or_else(original).or_else(|| f.thunk.clone());
            let named = name.is_some();
            let name = name.unwrap_or_else(|| format!("sub_{addr:x}"));
            if let Some(f) = a.functions.get_mut(&addr) {
                (f.name, f.named) = (name, named);
            }
        } else if let Some(n) = given {
            let was = a.image.names.insert(addr, n.clone());
            a.image.renamed.insert(addr, was);
        }
    }

    /// Put every saved name and type into an analysis.
    pub fn apply(&self, a: &mut Analysis) {
        for &addr in self.names.keys() {
            self.apply_one(a, addr);
        }
        self.apply_types(a);
    }

    /// Rebuild the analysis's types from what is saved. Anything that no
    /// longer reads, because a type it used was removed, is kept here but
    /// left out.
    pub fn apply_types(&self, a: &mut Analysis) {
        let mut t = Typing::new(a.types.lib.target);
        // The libraries' declarations first, so the analyst's own replace
        // any of the same name.
        let ids: Vec<&str> = match &self.libs {
            Some(l) => l.iter().map(String::as_str).collect(),
            None => repx_core::types::library::automatic(a.image.program.format),
        };
        let mut called: BTreeSet<String> = a.image.imports.values().cloned().collect();
        called.extend(
            a.functions
                .values()
                .filter(|f| f.named)
                .map(|f| f.name.clone()),
        );
        let mine = Types::new(t.lib.target);
        let mut user = mine.clone();
        user.declare(&self.types);
        called.retain(|n| user.function(n).is_none());
        t.library = repx_core::types::library::apply(&mut t.lib, &ids, &called);
        // The file's own debug information comes next: its types, the
        // prototypes of its functions and the types of its globals. What the
        // analyst declares or gives still comes after, and wins.
        if let Some(d) = &a.debug {
            t.lib.declare(&d.declarations());
            for f in d.functions.iter().filter(|f| !f.name.is_empty()) {
                if let Ok(p) = prototype(&t.lib, &d.prototype(f)) {
                    t.signatures.insert(f.addr, p);
                }
            }
            for g in &d.globals {
                if let (Some(at), Ok(ty)) = (g.addr, t.lib.parse_type(&d.c_type(g.ty, ""))) {
                    t.data.insert(at, ty);
                }
            }
        }
        t.lib.declare(&self.types);
        for (addr, text) in &self.signatures {
            if let Ok(p) = prototype(&t.lib, text) {
                t.signatures.insert(*addr, p);
            }
        }
        for (f, vars) in &self.locals {
            for (k, g) in vars {
                let ty = (!g.ty.is_empty())
                    .then(|| t.lib.parse_type(&g.ty).ok())
                    .flatten();
                let name = (!g.name.is_empty()).then(|| g.name.clone());
                let map = (!g.map.is_empty()).then(|| g.map.clone());
                if ty.is_some() || name.is_some() || map.is_some() {
                    t.locals
                        .entry(*f)
                        .or_default()
                        .insert(k.clone(), Local { name, ty, map });
                }
            }
        }
        for (addr, text) in &self.data {
            if let Ok(ty) = t.lib.parse_type(text) {
                t.data.insert(*addr, ty);
            }
        }
        t.splits = self.splits.clone();
        a.types = t;
    }

    /// The analyst's own declarations, without the libraries'.
    fn own_types(&self, a: &Analysis) -> Types {
        let mut u = Types::new(a.types.lib.target);
        u.declare(&self.types);
        u
    }

    /// Declare C types; what can't be read is reported and left out.
    pub fn declare(&mut self, a: &mut Analysis, c: &str) -> Declared {
        let mut u = self.own_types(a);
        let d = u.declare(c);
        self.types = u.to_c();
        self.apply_types(a);
        d
    }

    /// Remove a declared type, function prototype or variable by name.
    pub fn undeclare(&mut self, a: &mut Analysis, name: &str) -> Result<(), String> {
        let mut u = self.own_types(a);
        if !u.remove(name) {
            return Err(format!("nothing called {name} is declared"));
        }
        self.types = u.to_c();
        self.apply_types(a);
        Ok(())
    }

    /// Give a function a prototype, such as `int parse(struct conn *c)`; an
    /// empty one removes it.
    pub fn sign(&mut self, a: &mut Analysis, addr: u64, text: &str) -> Result<(), String> {
        let text = text.trim().trim_end_matches(';').trim();
        if text.is_empty() {
            self.signatures.remove(&addr);
        } else {
            let p = prototype(&a.types.lib, text)?;
            let name = a.name_of(addr).unwrap_or("f").to_string();
            let c = a.types.lib.declarator(&Type::Func(Box::new(p)), &name);
            self.signatures.insert(addr, c);
        }
        self.apply_types(a);
        Ok(())
    }

    /// Name or type a variable of a function, by the name the decompiler
    /// gives it. Empty text leaves that part as the decompiler has it.
    pub fn local(
        &mut self,
        a: &mut Analysis,
        func: u64,
        key: &str,
        name: &str,
        ty: &str,
    ) -> Result<(), String> {
        let (name, ty) = (name.trim(), ty.trim().trim_end_matches(';').trim());
        if !valid_name(key) {
            return Err(format!("{key:?} isn't a variable"));
        }
        if !name.is_empty() && !valid_name(name) {
            return Err(format!(
                "{name:?} can't be a name: use letters, digits and _"
            ));
        }
        let ty = if ty.is_empty() {
            String::new()
        } else {
            let t = a.types.lib.parse_type(ty)?;
            a.types.lib.name(&t)
        };
        let vars = self.locals.entry(func).or_default();
        let map = vars.get(key).map(|g| g.map.clone()).unwrap_or_default();
        if name.is_empty() && ty.is_empty() && map.is_empty() {
            vars.remove(key);
        } else {
            vars.insert(
                key.to_string(),
                Given {
                    name: name.to_string(),
                    ty,
                    map,
                },
            );
        }
        if vars.is_empty() {
            self.locals.remove(&func);
        }
        self.apply_types(a);
        Ok(())
    }

    /// Give a global a type; empty text removes it.
    pub fn data(&mut self, a: &mut Analysis, addr: u64, text: &str) -> Result<(), String> {
        self.data_at(a, &[addr], text)
    }

    /// [`data`](Self::data) of one type at every one of these addresses.
    pub fn data_at(&mut self, a: &mut Analysis, at: &[u64], text: &str) -> Result<(), String> {
        let text = text.trim().trim_end_matches(';').trim();
        if text.is_empty() {
            at.iter().for_each(|at| {
                self.data.remove(at);
            });
        } else {
            let t = a.types.lib.parse_type(text)?;
            if a.types.lib.size_of(&t).is_none() {
                return Err(format!("{} has no size", a.types.lib.name(&t)));
            }
            let name = a.types.lib.name(&t);
            self.data.extend(at.iter().map(|at| (*at, name.clone())));
        }
        self.apply_types(a);
        Ok(())
    }
}

/// The kinds of comment kept in [`Project::notes`].
pub const NOTE_KINDS: [&str; 6] = ["repeatable", "pre", "post", "plate", "function", "pseudo"];

/// The most a stack pointer change may be said to be.
pub const MAX_SP_DELTA: u64 = 1 << 24;

/// A tag is a short word or two: letters, digits, spaces, `_ - . :`.
pub fn valid_tag(t: &str) -> bool {
    !t.trim().is_empty()
        && t.len() <= 40
        && t.chars()
            .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '_' | '-' | '.' | ':'))
}

/// `#rrggbb`.
pub fn valid_color(c: &str) -> bool {
    c.len() == 7 && c.starts_with('#') && c[1..].chars().all(|x| x.is_ascii_hexdigit())
}

fn colors(mut m: BTreeMap<u64, String>) -> BTreeMap<u64, String> {
    m.retain(|_, c| valid_color(c));
    m
}

fn hex_key(a: &str) -> Option<u64> {
    u64::from_str_radix(a.strip_prefix("0x")?, 16).ok()
}

fn addr_map(v: Option<&Json>) -> BTreeMap<u64, String> {
    let Some(Json::Object(f)) = v else {
        return BTreeMap::new();
    };
    f.iter()
        .filter_map(|(a, v)| Some((hex_key(a)?, v.as_str()?.to_string())))
        .collect()
}

fn set(v: Option<&Json>) -> BTreeSet<u64> {
    v.and_then(Json::as_array)
        .unwrap_or(&[])
        .iter()
        .filter_map(|v| hex_key(v.as_str()?))
        .collect()
}

fn set_json(s: &BTreeSet<u64>) -> Json {
    Json::Array(s.iter().map(|a| Json::str(format!("0x{a:x}"))).collect())
}

/// `{"0x10": "0x20"}`: an address to an address or a number.
fn span_map(v: Option<&Json>) -> BTreeMap<u64, u64> {
    let Some(Json::Object(f)) = v else {
        return BTreeMap::new();
    };
    f.iter()
        .filter_map(|(a, v)| {
            let to = match v {
                Json::U64(n) => *n,
                v => hex_key(v.as_str()?)?,
            };
            Some((hex_key(a)?, to))
        })
        .collect()
}

fn span_json(m: &BTreeMap<u64, u64>) -> Json {
    Json::Object(
        m.iter()
            .map(|(a, b)| (format!("0x{a:x}"), Json::str(format!("0x{b:x}"))))
            .collect(),
    )
}

/// `{"0x10": …}` read with `f`, keeping what it accepts.
fn nested<T>(v: Option<&Json>, f: impl Fn(&Json) -> Option<T>) -> BTreeMap<u64, T> {
    let Some(Json::Object(m)) = v else {
        return BTreeMap::new();
    };
    m.iter()
        .filter_map(|(a, v)| Some((hex_key(a)?, f(v)?)))
        .collect()
}

/// A function type from `int f(int)` or `int (int)`.
pub fn prototype(lib: &Types, text: &str) -> Result<repx_core::types::Proto, String> {
    let ty = match lib.parse_decl(text) {
        Ok((_, t)) => t,
        Err(e) => lib.parse_type(text).map_err(|_| e)?,
    };
    match ty {
        Type::Func(p) => Ok(*p),
        t => Err(format!("{} isn't a function type", lib.name(&t))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use repx_core::image::Image;

    fn analysis() -> Analysis {
        Analysis::run(
            Image::load(include_bytes!("../../repx-core/tests/fixtures/mind_x64.o")).unwrap(),
        )
    }

    #[test]
    fn names_apply_persist_and_revert() {
        let mut a = analysis();
        let addr = a.find("sort_ints").unwrap().addr;
        let mut p = Project::default();
        p.rename(&mut a, addr, "bubble").unwrap();
        assert_eq!(a.find("bubble").unwrap().addr, addr);
        p.comment(addr, " O(n^2) ");

        let q = Project::from_json(&p.to_json().to_string()).unwrap();
        assert_eq!((&q.names, &q.comments), (&p.names, &p.comments));
        let mut b = analysis();
        q.apply(&mut b);
        assert_eq!(b.find("bubble").unwrap().addr, addr);

        p.rename(&mut a, addr, "").unwrap();
        assert_eq!(a.functions[&addr].name, "sort_ints");
    }

    #[test]
    fn types_persist_and_reapply() {
        let mut a = Analysis::run(
            Image::load(include_bytes!("../../repx-core/tests/fixtures/types_x64.o")).unwrap(),
        );
        let mut p = Project::default();
        let d = p.declare(
            &mut a,
            "struct conn { int fd; int state; char pad[8]; long sent[4]; struct conn *next; };",
        );
        assert!(d.problems.is_empty() && d.added == ["conn"], "{d:?}");
        let f = a.find("conn_fd").unwrap().addr;
        p.sign(&mut a, f, "int conn_fd(struct conn *c);").unwrap();
        assert!(p.sign(&mut a, f, "struct conn").is_err());
        assert!(p.sign(&mut a, f, "int (struct nope *)").is_err());
        let t = a.find("total_sent").unwrap().addr;
        p.local(&mut a, t, "a1", "conns", "struct conn *").unwrap();
        assert!(p.local(&mut a, t, "a2", "two words", "").is_err());

        let q = Project::from_json(&p.to_json().to_string()).unwrap();
        assert_eq!(
            q,
            Project {
                path: PathBuf::new(),
                ..p.clone()
            }
        );
        let mut b = analysis_of(include_bytes!("../../repx-core/tests/fixtures/types_x64.o"));
        q.apply(&mut b);
        let text =
            |a: &Analysis, n: &str| repx_core::decompile::decompile(a, a.find(n).unwrap()).text();
        assert!(
            text(&b, "conn_fd").contains("return c->fd;"),
            "{}",
            text(&b, "conn_fd")
        );
        assert!(
            text(&b, "total_sent").contains("conns->sent["),
            "{}",
            text(&b, "total_sent")
        );

        // Removing the structure leaves the signature saved but unused.
        p.undeclare(&mut a, "struct conn").unwrap();
        assert!(p.signatures.contains_key(&f));
        assert!(!text(&a, "conn_fd").contains("->"));
        assert!(p.undeclare(&mut a, "nothing").is_err());
    }

    fn analysis_of(bytes: &[u8]) -> Analysis {
        Analysis::run(Image::load(bytes).unwrap())
    }

    #[test]
    fn bad_names_are_refused() {
        let mut a = analysis();
        let addr = a.find("sort_ints").unwrap().addr;
        let mut p = Project::default();
        for bad in ["two words", "1st", "a;b", "matmul"] {
            assert!(p.rename(&mut a, addr, bad).is_err(), "{bad}");
        }
        assert!(p.names.is_empty() && a.functions[&addr].name == "sort_ints");
        // A hand-edited project can't smuggle one in either.
        let q = Project::from_json(r#"{"names":{"0x10":"x y","zz":"ok","0x20":"fine"}}"#).unwrap();
        assert_eq!(q.names.into_values().collect::<Vec<_>>(), ["fine"]);
        assert!(Project::from_json("not json").is_none());
    }
}
