//! Choices that outlive one run: the theme, shared by every interface.
//!
//! Kept in `~/.repx/settings.json` (or `$REPX_SETTINGS`). `REPX_THEME`
//! overrides the saved theme for one run.

use crate::palettes::{Palette, DEFAULT, PALETTES};
use crate::{design, Args};
use repx_core::Json;
use std::path::PathBuf;
use std::process::ExitCode;

fn path() -> PathBuf {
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

/// Whether scanlines, bloom and other decoration are wanted.
pub fn effects() -> bool {
    !matches!(
        load().as_ref().and_then(|j| j.get("effects")),
        Some(Json::Bool(false))
    )
}

/// Whether interfaces should animate; `None` follows the system.
pub fn motion() -> Option<bool> {
    match load()?.get("motion") {
        Some(Json::Bool(b)) => Some(*b),
        _ => None,
    }
}

pub fn save(theme: Option<&str>, effects: bool, motion: Option<bool>) -> Result<(), String> {
    let mut v = vec![];
    if let Some(t) = theme {
        let p = find(t).ok_or_else(|| format!("there is no theme {t:?}"))?;
        v.push(("theme".to_string(), Json::str(p.id)));
    }
    v.push(("effects".to_string(), Json::Bool(effects)));
    v.extend(motion.map(|m| ("motion".to_string(), Json::Bool(m))));
    let path = path();
    let write = || {
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(&path, Json::Object(v).to_string_pretty(2))
    };
    write().map_err(|e| format!("{}: {e}", path.display()))
}

/// `repx theme [NAME]`.
pub fn run_theme(args: &Args) -> ExitCode {
    if let Some(name) = args.at(1) {
        let saved = match (name, find(name)) {
            ("auto", _) => save(None, effects(), motion()),
            (_, Some(p)) => save(Some(p.id), effects(), motion()),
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
