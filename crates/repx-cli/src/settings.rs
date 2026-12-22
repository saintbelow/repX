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
#[derive(Clone, Debug)]
pub struct Choices {
    pub theme: Option<&'static str>,
    /// Scanlines, bloom and other decoration.
    pub effects: bool,
    /// Whether interfaces animate; `None` follows the system.
    pub motion: Option<bool>,
    /// Whether interfaces make sounds; `None` follows the theme.
    pub sound: Option<bool>,
    /// How loud, from 0 to 100; `None` is the design's own level.
    pub volume: Option<u8>,
    /// Whether typing into a field clicks, where the theme has a sound for it.
    pub typing: bool,
    /// What the workspace page keeps for itself: layouts, keymap, fonts.
    /// repX only stores it.
    pub ui: Option<Json>,
}

impl PartialEq for Choices {
    fn eq(&self, o: &Choices) -> bool {
        self.to_json().to_string() == o.to_json().to_string()
    }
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
            sound: set("sound"),
            volume: j
                .get("volume")
                .and_then(Json::as_u64)
                .map(|v| v.min(100) as u8),
            typing: set("typing").unwrap_or(false),
            ui: j
                .get("ui")
                .filter(|u| matches!(u, Json::Object(_)))
                .filter(|u| u.to_string().len() <= 1 << 20)
                .cloned(),
        }
    }

    pub fn now() -> Choices {
        Choices::read(&load().unwrap_or(Json::Null))
    }

    pub fn to_json(&self) -> Json {
        let mut v = vec![];
        v.extend(self.theme.map(|t| ("theme".to_string(), Json::str(t))));
        v.extend(self.motion.map(|m| ("motion".to_string(), Json::Bool(m))));
        v.push(("effects".to_string(), Json::Bool(self.effects)));
        v.extend(self.sound.map(|s| ("sound".to_string(), Json::Bool(s))));
        v.extend(
            self.volume
                .map(|n| ("volume".to_string(), Json::U64(n.into()))),
        );
        v.push(("typing".to_string(), Json::Bool(self.typing)));
        v.extend(self.ui.clone().map(|u| ("ui".to_string(), u)));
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
    fn sound_choices_are_kept_and_volume_is_capped() {
        let j = Json::parse(r#"{"sound":false,"volume":250,"typing":true}"#).unwrap();
        let c = Choices::read(&j);
        assert_eq!(
            (c.sound, c.volume, c.typing),
            (Some(false), Some(100), true)
        );
        let back = Choices::read(&c.to_json());
        assert_eq!(back, c);
        // Nothing chosen: the theme decides, and nothing is written for it.
        let none = Choices::read(&Json::parse("{}").unwrap());
        assert_eq!((none.sound, none.volume), (None, None));
        assert!(none.to_json().get("sound").is_none());
    }

    #[test]
    fn themes_are_found_by_full_or_short_name() {
        assert_eq!(find("crt/amber").map(|p| p.id), Some("crt/amber"));
        assert_eq!(find("Amber").map(|p| p.id), Some("crt/amber"));
        assert!(find(DEFAULT).is_some());
        assert!(find("mauve").is_none());
    }
}
