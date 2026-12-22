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
}

/// A variable's given name and type; empty means unchanged.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Given {
    pub name: String,
    pub ty: String,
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
                    };
                    if valid_name(k) && (g.name.is_empty() || valid_name(&g.name)) {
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
            entries: j
                .get("functions")
                .and_then(Json::as_array)
                .unwrap_or(&[])
                .iter()
                .filter_map(|v| u64::from_str_radix(v.as_str()?.strip_prefix("0x")?, 16).ok())
                .collect(),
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
                            let v = Json::Object(vec![
                                ("name".into(), Json::str(g.name.clone())),
                                ("type".into(), Json::str(g.ty.clone())),
                            ]);
                            (k.clone(), v)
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
            (
                "functions".into(),
                Json::Array(
                    self.entries
                        .iter()
                        .map(|a| Json::str(format!("0x{a:x}")))
                        .collect(),
                ),
            ),
        ])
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
            a.image.names.insert(addr, n.clone());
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
                if ty.is_some() || name.is_some() {
                    t.locals
                        .entry(*f)
                        .or_default()
                        .insert(k.clone(), Local { name, ty });
                }
            }
        }
        for (addr, text) in &self.data {
            if let Ok(ty) = t.lib.parse_type(text) {
                t.data.insert(*addr, ty);
            }
        }
        a.types = t;
    }

    /// Declare C types; what can't be read is reported and left out.
    pub fn declare(&mut self, a: &mut Analysis, c: &str) -> Declared {
        let d = a.types.lib.declare(c);
        self.types = a.types.lib.to_c();
        self.apply_types(a);
        d
    }

    /// Remove a declared type, function prototype or variable by name.
    pub fn undeclare(&mut self, a: &mut Analysis, name: &str) -> Result<(), String> {
        if !a.types.lib.remove(name) {
            return Err(format!("nothing called {name} is declared"));
        }
        self.types = a.types.lib.to_c();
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
        if name.is_empty() && ty.is_empty() {
            vars.remove(key);
        } else {
            vars.insert(
                key.to_string(),
                Given {
                    name: name.to_string(),
                    ty,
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
        let text = text.trim().trim_end_matches(';').trim();
        if text.is_empty() {
            self.data.remove(&addr);
        } else {
            let t = a.types.lib.parse_type(text)?;
            if a.types.lib.size_of(&t).is_none() {
                return Err(format!("{} has no size", a.types.lib.name(&t)));
            }
            self.data.insert(addr, a.types.lib.name(&t));
        }
        self.apply_types(a);
        Ok(())
    }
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
