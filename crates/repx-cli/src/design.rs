//! Terminal presentation layer: banner, colors, and a small spinner.
//!
//! Assets live in `designs-assets/` and are embedded at build time so the
//! `repx` binary is self-contained. Color is disabled automatically when
//! `NO_COLOR` is set or stdout is not a TTY, keeping piped output clean.

use std::collections::HashMap;
use std::io::{IsTerminal, Write};
use std::time::Duration;

const BANNER: &str = include_str!("../../../designs-assets/banner.txt");
const SPINNER: &str = include_str!("../../../designs-assets/spinner.txt");
const PALETTE: &str = include_str!("../../../designs-assets/palette.txt");

/// Whether ANSI color should be emitted to stdout right now.
pub fn color_enabled() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    std::io::stdout().is_terminal()
}

/// Parse `palette.txt` into name -> SGR code.
fn palette() -> HashMap<&'static str, &'static str> {
    let mut m = HashMap::new();
    for line in PALETTE.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((name, code)) = line.split_once('=') {
            m.insert(name.trim(), code.trim());
        }
    }
    m
}

/// Wrap `text` in the palette color named `name`, honoring `color_enabled()`.
pub fn paint(name: &str, text: &str) -> String {
    if !color_enabled() {
        return text.to_string();
    }
    let pal = palette();
    match pal.get(name) {
        Some(code) => format!("\x1b[{code}m{text}\x1b[0m"),
        None => text.to_string(),
    }
}

/// Print the banner, colorized when possible.
pub fn print_banner() {
    if color_enabled() {
        // Tint the logo body with the accent color, leave the tagline muted.
        let mut lines = BANNER.lines().peekable();
        while let Some(line) = lines.next() {
            let is_last = lines.peek().is_none();
            if is_last
                && line
                    .trim_start()
                    .starts_with(|c: char| c.is_ascii_alphabetic())
            {
                println!("{}", paint("muted", line));
            } else {
                println!("{}", paint("accent", line));
            }
        }
    } else {
        print!("{BANNER}");
        if !BANNER.ends_with('\n') {
            println!();
        }
    }
}

/// The spinner frames parsed from `spinner.txt`.
pub fn spinner_frames() -> Vec<&'static str> {
    SPINNER.lines().filter(|l| !l.trim().is_empty()).collect()
}

/// Animate a labeled spinner for a fixed duration, then clear the line.
///
/// No-ops into a single printed line when stdout is not a TTY, so logs and
/// pipes never accumulate spinner spam.
pub fn spin_for(label: &str, dur: Duration) {
    if !std::io::stdout().is_terminal() {
        println!("{label}...");
        return;
    }
    let frames = spinner_frames();
    if frames.is_empty() {
        return;
    }
    let frame_time = Duration::from_millis(80);
    let iters = (dur.as_millis() / frame_time.as_millis().max(1)).max(1) as usize;
    let mut out = std::io::stdout();
    for i in 0..iters {
        let f = frames[i % frames.len()];
        let _ = write!(out, "\r{} {}", paint("accent", f), label);
        let _ = out.flush();
        std::thread::sleep(frame_time);
    }
    // Clear the spinner line.
    let _ = write!(out, "\r\x1b[2K");
    let _ = out.flush();
}
