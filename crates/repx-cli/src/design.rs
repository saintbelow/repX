//! Terminal presentation layer: banner, colors, and a small spinner.
//!
//! Assets live in `designs-assets/` and are embedded at build time so the
//! `repx` binary is self-contained. Color is disabled automatically when
//! `NO_COLOR` is set or stdout is not a TTY, keeping piped output clean.

use crate::palettes::{Palette, Rgb};
use crate::settings;
use std::io::{IsTerminal, Write};
use std::sync::OnceLock;
use std::time::Duration;

const BANNER: &str = include_str!("../../../designs-assets/banner.txt");
const SPINNER: &str = include_str!("../../../designs-assets/spinner.txt");

/// Whether ANSI color should be emitted to stdout right now.
pub fn color_enabled() -> bool {
    if std::env::var_os("NO_COLOR").is_some() {
        return false;
    }
    std::io::stdout().is_terminal()
}

/// Whether the terminal says it can show any colour.
fn truecolor() -> bool {
    std::env::var("COLORTERM").is_ok_and(|c| c.contains("truecolor") || c.contains("24bit"))
}

/// The parameters that select a foreground (38) or background (48) colour,
/// as the nearest of 256 where that is all the terminal has.
pub fn sgr(layer: u8, (r, g, b): Rgb) -> String {
    if truecolor() {
        return format!("{layer};2;{r};{g};{b}");
    }
    let cube = |v: u8| {
        if v < 48 {
            0
        } else if v < 115 {
            1
        } else {
            (v as u16 - 35) / 40
        }
    };
    let level = |i: u16| if i == 0 { 0 } else { 55 + i as i32 * 40 };
    let c = [r, g, b].map(cube);
    let far = |x: [i32; 3]| -> i32 {
        x.iter()
            .zip([r, g, b])
            .map(|(a, b)| (a - b as i32).pow(2))
            .sum()
    };
    let grey = ((r as u16 + g as u16 + b as u16) / 3).saturating_sub(3) / 10;
    let grey = grey.min(23);
    let n = if far([8 + grey as i32 * 10; 3]) < far(c.map(level)) {
        232 + grey
    } else {
        16 + 36 * c[0] + 6 * c[1] + c[2]
    };
    format!("{layer};5;{n}")
}

/// `text` in an exact colour, when colour is on.
pub fn color(c: Rgb, text: &str) -> String {
    if color_enabled() {
        format!("\x1b[{}m{text}\x1b[0m", sgr(38, c))
    } else {
        text.to_string()
    }
}

/// What the names used around the CLI mean in the chosen theme.
fn named(name: &str) -> Option<Rgb> {
    static NOW: OnceLock<&'static Palette> = OnceLock::new();
    let p = NOW.get_or_init(settings::palette);
    Some(match name {
        "accent" => p.accent,
        "accent2" => p.call,
        "ok" => p.second,
        "warn" => p.jump,
        "err" => p.ret,
        "muted" => p.dim,
        _ => return None,
    })
}

/// Wrap `text` in the palette color named `name`, honoring `color_enabled()`.
pub fn paint(name: &str, text: &str) -> String {
    if !color_enabled() {
        return text.to_string();
    }
    named(name).map_or_else(|| text.to_string(), |c| color(c, text))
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

/// Run `work` while animating a spinner with elapsed seconds, then clear it.
///
/// The spinner goes to **stderr** (and only when stderr is a TTY), so stdout
/// stays clean for pipes and `--json` even during long model calls.
pub fn spin_while<T: Send>(label: &str, work: impl FnOnce() -> T + Send) -> T {
    use std::sync::atomic::{AtomicBool, Ordering};
    if !std::io::stderr().is_terminal() {
        return work();
    }
    let frames = spinner_frames();
    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            let start = std::time::Instant::now();
            let mut err = std::io::stderr();
            let mut i = 0usize;
            while !done.load(Ordering::Relaxed) {
                let f = frames.get(i % frames.len().max(1)).copied().unwrap_or("*");
                let _ = write!(
                    err,
                    "\r{} {} {}",
                    paint_err("accent", f),
                    label,
                    paint_err("muted", &format!("{}s", start.elapsed().as_secs()))
                );
                let _ = err.flush();
                i += 1;
                std::thread::sleep(Duration::from_millis(80));
            }
            let _ = write!(err, "\r\x1b[2K");
            let _ = err.flush();
        });
        let out = work();
        done.store(true, Ordering::Relaxed);
        out
    })
}

/// Like [`paint`], but decides on color from stderr's TTY status.
pub fn paint_err(name: &str, text: &str) -> String {
    if std::env::var_os("NO_COLOR").is_some() || !std::io::stderr().is_terminal() {
        return text.to_string();
    }
    match named(name) {
        Some(c) => format!("\x1b[{}m{text}\x1b[0m", sgr(38, c)),
        None => text.to_string(),
    }
}
