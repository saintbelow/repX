//! What the analyst has worked out about one file: names and comments.
//!
//! Saved as JSON under `~/.repx/projects/` (or `$REPX_PROJECTS`), keyed by the
//! file's content hash, so it follows the file wherever it is moved and the
//! terminal, web and command-line interfaces all see the same work. The
//! binary itself is never modified.

use repx_core::analysis::Analysis;
use repx_core::Json;
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Project {
    path: PathBuf,
    /// Function or data address -> name.
    pub names: BTreeMap<u64, String>,
    pub comments: BTreeMap<u64, String>,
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
            .unwrap_or_else(|| {
                let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
                home.map_or_else(|| PathBuf::from("."), PathBuf::from)
                    .join(".repx")
                    .join("projects")
            });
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
        Some(Project {
            path: PathBuf::new(),
            names,
            comments: map("comments"),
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
        Json::Object(vec![
            ("repx_project".into(), Json::U64(1)),
            ("names".into(), map(&self.names)),
            ("comments".into(), map(&self.comments)),
        ])
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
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

    /// Put every saved name into an analysis.
    pub fn apply(&self, a: &mut Analysis) {
        for &addr in self.names.keys() {
            self.apply_one(a, addr);
        }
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
