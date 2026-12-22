//! Projects: a folder that keeps several files and everything worked out
//! about them.
//!
//! ```text
//! <folder>/
//!   repx-project.json   name, files, which one was open
//!   files/              copies of the files, so the project opens anywhere
//!   work/               names, comments, types and bookmarks, per file
//! ```
//!
//! Copying the folder copies the project. New projects go under
//! `~/.repx/workspaces/` (or `$REPX_WORKSPACES`); one elsewhere opens by path.

use crate::project::Project;
use repx_core::Json;
use std::path::{Path, PathBuf};

const FILE: &str = "repx-project.json";
/// Files larger than this aren't copied in.
pub const MAX_FILE: usize = 1 << 30;

/// `~/.repx`, or the current folder where there is no home.
pub fn home() -> PathBuf {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
    home.map_or_else(|| PathBuf::from("."), PathBuf::from)
        .join(".repx")
}

/// Where new projects are made.
pub fn root() -> PathBuf {
    std::env::var_os("REPX_WORKSPACES")
        .map(PathBuf::from)
        .unwrap_or_else(|| home().join("workspaces"))
}

#[derive(Clone, Debug, PartialEq)]
pub struct Member {
    pub title: String,
    pub hash: u64,
    /// Inside `files/`.
    pub file: String,
    pub added: u64,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Workspace {
    pub dir: PathBuf,
    pub name: String,
    pub created: u64,
    pub files: Vec<Member>,
    /// The file that was open last.
    pub active: Option<u64>,
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A name as a folder name: letters, digits, `-` and `_`.
fn slug(name: &str) -> String {
    slug_keeping(name, &['-', '_'])
}

/// The same for a file, which keeps its dots.
fn file_slug(name: &str) -> String {
    slug_keeping(name, &['-', '_', '.'])
        .trim_start_matches('.')
        .to_string()
}

fn slug_keeping(name: &str, keep: &[char]) -> String {
    let s: String = name
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || keep.contains(&c) {
                c
            } else {
                '-'
            }
        })
        .collect();
    let mut s = s.trim_matches('-').to_string();
    while s.contains("--") {
        s = s.replace("--", "-");
    }
    if s.is_empty() {
        "project".into()
    } else {
        s.chars().take(64).collect()
    }
}

fn check_name(name: &str) -> Result<&str, String> {
    let name = name.trim();
    if name.is_empty() || name.len() > 120 || name.chars().any(char::is_control) {
        return Err("a project needs a name of up to 120 characters".into());
    }
    Ok(name)
}

impl Workspace {
    /// A new, empty project under [`root`].
    pub fn create(name: &str) -> Result<Workspace, String> {
        Self::create_in(&root(), name)
    }

    pub fn create_in(parent: &Path, name: &str) -> Result<Workspace, String> {
        let name = check_name(name)?;
        let base = slug(name);
        let mut dir = parent.join(&base);
        let mut n = 2;
        while dir.exists() {
            dir = parent.join(format!("{base}-{n}"));
            n += 1;
        }
        let w = Workspace {
            dir,
            name: name.to_string(),
            created: now(),
            files: Vec::new(),
            active: None,
        };
        for d in [w.dir.join("files"), w.dir.join("work")] {
            std::fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        w.save()?;
        Ok(w)
    }

    /// Open the project in `dir`, or the folder holding a `repx-project.json`
    /// given directly.
    pub fn open(dir: &Path) -> Result<Workspace, String> {
        let dir = if dir.file_name().is_some_and(|n| n == FILE) {
            dir.parent().unwrap_or(dir)
        } else {
            dir
        };
        let path = dir.join(FILE);
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let j = Json::parse(&text).map_err(|e| format!("{}: {e}", path.display()))?;
        let hash = |v: &Json| {
            v.as_str()
                .and_then(|s| u64::from_str_radix(s.strip_prefix("0x")?, 16).ok())
        };
        let files = j
            .get("files")
            .and_then(Json::as_array)
            .unwrap_or(&[])
            .iter()
            .filter_map(|f| {
                let file = f.get("file")?.as_str()?.to_string();
                // Only plain names inside files/.
                if file.is_empty() || file.contains(['/', '\\']) || file.starts_with('.') {
                    return None;
                }
                Some(Member {
                    title: f.get("title")?.as_str()?.to_string(),
                    hash: hash(f.get("hash")?)?,
                    file,
                    added: f.get("added").and_then(Json::as_u64).unwrap_or(0),
                })
            })
            .collect();
        Ok(Workspace {
            dir: dir.to_path_buf(),
            name: j
                .get("name")
                .and_then(Json::as_str)
                .unwrap_or("project")
                .to_string(),
            created: j.get("created").and_then(Json::as_u64).unwrap_or(0),
            files,
            active: j.get("active").and_then(hash),
        })
    }

    /// Open a project by its folder, or by the name of one under [`root`].
    pub fn find(q: &str) -> Result<Workspace, String> {
        let p = Path::new(q);
        if p.join(FILE).exists() || p.file_name().is_some_and(|n| n == FILE) {
            return Self::open(p);
        }
        Self::list()
            .into_iter()
            .find(|w| w.name == q || w.dir.file_name().is_some_and(|n| n == q))
            .ok_or_else(|| format!("no project {q:?}; `repx project list` shows them"))
    }

    /// Every project under [`root`], most recently changed first.
    pub fn list() -> Vec<Workspace> {
        let Ok(dirs) = std::fs::read_dir(root()) else {
            return vec![];
        };
        let mut found: Vec<(std::time::SystemTime, Workspace)> = dirs
            .flatten()
            .filter_map(|d| {
                let w = Self::open(&d.path()).ok()?;
                let t = std::fs::metadata(d.path().join(FILE))
                    .and_then(|m| m.modified())
                    .ok()?;
                Some((t, w))
            })
            .collect();
        found.sort_by_key(|x| std::cmp::Reverse(x.0));
        found.into_iter().map(|x| x.1).collect()
    }

    pub fn to_json(&self) -> Json {
        let hex = |v: u64| Json::str(format!("0x{v:016x}"));
        Json::Object(vec![
            ("repx_workspace".into(), Json::U64(1)),
            ("name".into(), Json::str(self.name.clone())),
            ("created".into(), Json::U64(self.created)),
            (
                "files".into(),
                Json::Array(
                    self.files
                        .iter()
                        .map(|f| {
                            Json::Object(vec![
                                ("title".into(), Json::str(f.title.clone())),
                                ("hash".into(), hex(f.hash)),
                                ("file".into(), Json::str(f.file.clone())),
                                ("added".into(), Json::U64(f.added)),
                            ])
                        })
                        .collect(),
                ),
            ),
            ("active".into(), self.active.map_or(Json::Null, hex)),
        ])
    }

    /// Written through a temporary file, so a crash can't lose it.
    pub fn save(&self) -> Result<(), String> {
        let path = self.dir.join(FILE);
        let tmp = self.dir.join(format!("{FILE}.tmp"));
        std::fs::write(&tmp, self.to_json().to_string_pretty(2))
            .and_then(|()| std::fs::rename(&tmp, &path))
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    pub fn rename(&mut self, name: &str) -> Result<(), String> {
        self.name = check_name(name)?.to_string();
        self.save()
    }

    /// Copy a file in. A file already there is not copied twice.
    pub fn add(&mut self, title: &str, bytes: &[u8]) -> Result<u64, String> {
        if bytes.len() > MAX_FILE {
            return Err("that file is too large to add".into());
        }
        let hash = repx_core::triage(bytes).content_hash;
        if self.files.iter().any(|f| f.hash == hash) {
            return Ok(hash);
        }
        let title = title.rsplit(['/', '\\']).next().unwrap_or(title).trim();
        let title = if title.is_empty() { "file" } else { title };
        let file = format!("{hash:016x}-{}", file_slug(title));
        let files = self.dir.join("files");
        std::fs::create_dir_all(&files).map_err(|e| format!("{}: {e}", files.display()))?;
        std::fs::write(files.join(&file), bytes).map_err(|e| format!("{file}: {e}"))?;
        self.files.push(Member {
            title: title.to_string(),
            hash,
            file,
            added: now(),
        });
        self.save()?;
        Ok(hash)
    }

    /// Take a file out; its copy and its work are deleted.
    pub fn remove(&mut self, hash: u64) -> Result<(), String> {
        let at = self
            .files
            .iter()
            .position(|f| f.hash == hash)
            .ok_or("that file isn't in the project")?;
        let m = self.files.remove(at);
        let _ = std::fs::remove_file(self.dir.join("files").join(&m.file));
        let _ = std::fs::remove_file(self.work().join(format!("{hash:016x}.json")));
        if self.active == Some(hash) {
            self.active = self.files.first().map(|f| f.hash);
        }
        self.save()
    }

    pub fn member(&self, hash: u64) -> Option<&Member> {
        self.files.iter().find(|f| f.hash == hash)
    }

    /// A file's bytes.
    pub fn read(&self, hash: u64) -> Result<Vec<u8>, String> {
        let m = self.member(hash).ok_or("that file isn't in the project")?;
        let path = self.dir.join("files").join(&m.file);
        std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// Where the files' work is kept.
    pub fn work(&self) -> PathBuf {
        self.dir.join("work")
    }

    /// A file's names, comments, types and bookmarks.
    pub fn project(&self, hash: u64) -> Project {
        Project::open_in(&self.work(), hash)
    }

    pub fn set_active(&mut self, hash: u64) -> Result<(), String> {
        if self.member(hash).is_none() {
            return Err("that file isn't in the project".into());
        }
        self.active = Some(hash);
        self.save()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("repx-ws-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn create_add_reopen_remove() {
        let parent = scratch("life");
        let mut w = Workspace::create_in(&parent, "Router firmware / v2").unwrap();
        assert!(w.dir.ends_with("Router-firmware-v2"));
        let a = w.add("bin/one", b"first file").unwrap();
        let b = w.add("two.exe", b"second file").unwrap();
        assert_eq!(w.add("again", b"first file").unwrap(), a);
        assert_eq!(w.files.len(), 2);
        w.set_active(b).unwrap();
        let mut p = w.project(a);
        p.comment(0x10, "checked");
        p.save().unwrap();

        let back = Workspace::open(&w.dir).unwrap();
        assert_eq!(back, w);
        assert_eq!(back.read(a).unwrap(), b"first file");
        assert_eq!(back.project(a).comments[&0x10], "checked");
        assert_eq!(back.files[0].title, "one");

        let mut back = back;
        back.remove(b).unwrap();
        assert_eq!(back.active, Some(a));
        assert!(back.read(b).is_err());
        assert!(Workspace::create_in(&parent, "  ").is_err());
        // A second project with the same name gets its own folder.
        let again = Workspace::create_in(&parent, "Router firmware / v2").unwrap();
        assert_ne!(again.dir, w.dir);
        let _ = std::fs::remove_dir_all(parent);
    }

    #[test]
    fn a_damaged_project_file_cannot_escape_its_folder() {
        let parent = scratch("escape");
        let w = Workspace::create_in(&parent, "p").unwrap();
        std::fs::write(
            w.dir.join(FILE),
            r#"{"name":"p","files":[{"title":"x","hash":"0x1","file":"../../etc/passwd"},{"title":"y","hash":"0x2","file":"ok"}]}"#,
        )
        .unwrap();
        let back = Workspace::open(&w.dir).unwrap();
        assert_eq!(back.files.len(), 1);
        assert_eq!(back.files[0].file, "ok");
        assert!(Workspace::open(&parent.join("missing")).is_err());
        let _ = std::fs::remove_dir_all(parent);
    }
}
