//! Choices that outlive one run: the theme, shared by every interface.
//!
//! Kept in `~/.repx/settings.json` (or `$REPX_SETTINGS`). `REPX_THEME`
//! overrides the saved theme for one run.

use crate::palettes::{Palette, DEFAULT, PALETTES};
use crate::{design, Args};
use repx_core::Json;
use std::path::PathBuf;
use std::process::ExitCode;

pub(crate) fn path() -> PathBuf {
    std::env::var_os("REPX_SETTINGS").map_or_else(
        || {
            let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE"));
            home.map_or_else(|| PathBuf::from("."), PathBuf::from)
                .join(".repx")
                .join("settings.json")
        },
        PathBuf::from,
    )
}

fn load() -> Option<Json> {
    Json::parse(&std::fs::read_to_string(path()).ok()?).ok()
}

pub fn find(id: &str) -> Option<&'static Palette> {
    let id = id.to_lowercase();
    PALETTES
        .iter()
        .find(|p| p.id == id)
        .or_else(|| PALETTES.iter().find(|p| p.id.split('/').any(|w| w == id)))
}

/// The theme chosen with `repx theme` or in the GUI, if any.
pub fn theme() -> Option<&'static Palette> {
    let env = std::env::var("REPX_THEME").ok().and_then(|t| find(&t));
    env.or_else(|| find(load()?.get("theme")?.as_str()?))
}

pub fn palette() -> &'static Palette {
    theme().or_else(|| find(DEFAULT)).unwrap_or(&PALETTES[0])
}

/// Every choice, as it is saved.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Choices {
    pub theme: Option<&'static str>,
    /// Scanlines, bloom and other decoration.
    pub effects: bool,
    /// Whether interfaces animate; `None` follows the system.
    pub motion: Option<bool>,
    /// Whether agents begin when a file is opened in the GUI.
    pub scout: bool,
    /// Whether to use the larger model where it is installed.
    pub brain: bool,
    /// Whether it may learn by itself while nobody is using it.
    pub learn: bool,
    /// Whether Claude answers, over the internet. Only `repx claude` and the
    /// GUI's switch for it change this.
    pub claude: bool,
}

impl Choices {
    pub fn read(j: &Json) -> Choices {
        let set = |k: &str| j.get(k).and_then(Json::as_bool);
        Choices {
            theme: j
                .get("theme")
                .and_then(Json::as_str)
                .and_then(find)
                .map(|p| p.id),
            effects: set("effects").unwrap_or(true),
            motion: set("motion"),
            scout: set("scout").unwrap_or(false),
            brain: set("brain").unwrap_or(true),
            learn: set("learn").unwrap_or(true),
            claude: set("claude").unwrap_or(false),
        }
    }

    pub fn now() -> Choices {
        Choices::read(&load().unwrap_or(Json::Null))
    }

    pub fn to_json(self) -> Json {
        let mut v = vec![];
        v.extend(self.theme.map(|t| ("theme".to_string(), Json::str(t))));
        v.extend(self.motion.map(|m| ("motion".to_string(), Json::Bool(m))));
        for (k, on) in [
            ("effects", self.effects),
            ("scout", self.scout),
            ("brain", self.brain),
            ("learn", self.learn),
            ("claude", self.claude),
        ] {
            v.push((k.to_string(), Json::Bool(on)));
        }
        Json::Object(v)
    }

    pub fn save(self) -> Result<(), String> {
        let path = path();
        let write = || {
            if let Some(d) = path.parent() {
                std::fs::create_dir_all(d)?;
            }
            std::fs::write(&path, self.to_json().to_string_pretty(2))
        };
        write().map_err(|e| format!("{}: {e}", path.display()))
    }
}

/// `repx theme [NAME]`.
pub fn run_theme(args: &Args) -> ExitCode {
    if let Some(name) = args.at(1) {
        let saved = match (name, find(name)) {
            ("auto", _) => Choices {
                theme: None,
                ..Choices::now()
            }
            .save(),
            (_, Some(p)) => Choices {
                theme: Some(p.id),
                ..Choices::now()
            }
            .save(),
            _ => Err(format!("there is no theme {name:?}; run `repx theme`")),
        };
        if let Err(e) = saved {
            eprintln!("{} {e}", design::paint_err("err", "error:"));
            return ExitCode::FAILURE;
        }
    }
    let now = theme().map(|p| p.id);
    for p in PALETTES {
        let mark = if now == Some(p.id) { "●" } else { " " };
        let swatch: String = [
            p.accent, p.second, p.call, p.jump, p.ret, p.string, p.num, p.kw,
        ]
        .iter()
        .map(|c| design::color(*c, "██"))
        .collect();
        println!("{mark} {:<18} {swatch}  {}", p.id, p.label);
    }
    if now.is_none() {
        println!("\nNone chosen, so the GUI follows your system and the terminal uses {DEFAULT}.");
    }
    println!("\nSet one with `repx theme NAME`, or go back with `repx theme auto`.");
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn themes_are_found_by_full_or_short_name() {
        assert_eq!(find("crt/amber").map(|p| p.id), Some("crt/amber"));
        assert_eq!(find("Amber").map(|p| p.id), Some("crt/amber"));
        assert!(find(DEFAULT).is_some());
        assert!(find("mauve").is_none());
    }
}
