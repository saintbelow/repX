//! `repx app`: the workspace in a window of its own, and repX as a desktop app.
//!
//! The page is the one `repx gui` serves, from this process. On macOS the
//! windows and menus are AppKit's, and the system's WebKit draws the page
//! ([`mac`]). On Windows and Linux the window is Edge, Chrome, Chromium or
//! Brave in app mode, with a profile of its own, so it has no tabs or address
//! bar.
//!
//!     repx app [FILE | --project NAME]   open the workspace in its window
//!     repx app --install                 add repX to Applications, or to the app menu
//!     repx app --bundle DIR              make DIR/repX.app (macOS), for a release
//!     repx app --check [-o PICTURE.png]  prove the window works, behind the others
//!
//! # What the page and its host say to each other
//!
//! The host, the program around the page, opens it with `?desktop=1`, and
//! `gui/native.js` then puts away what belongs to a browser. A host that can
//! hear the page takes JSON text through a message handler named `repx`; each
//! message says what it is in `do`:
//!
//!     look {bg, dark}        the theme's colour is on: show the window in it
//!     ready {commands}       the page has started and will answer
//!     state {title, unsaved} the open file's name, and whether closing now
//!                            would lose something
//!     proxy {x, middle, shown}  where the title bar has room for the file's icon
//!     drag, double           an empty part of the title bar was pressed, or
//!                            double-clicked
//!     fullscreen             go in or out of full screen
//!     save {name, data}      ask where to save a file, given in base64
//!     link {url}             open one of the author's pages in the browser
//!     menus {menus}          the page's menus, for the host's menu bar: each has a
//!                            name and items, an item being {} for a rule,
//!                            {name, items} or {ref, name, keys}
//!     states {states}        what changed of the lines, by ref: [off, on, name]
//!     field {on}             a text field has the keyboard, or lost it
//!     asking                 the analyst is being asked, after close or quit
//!     close, quit            the analyst agreed: close the window, or all of them
//!
//! The host calls functions on the page's `repxHost`:
//!
//!     run(ref)               run a menu's line, or a command by its id
//!     fresh()                a menu is opening: say what changed now
//!     open([{name, grant}])  open files; the server knows each `grant` once,
//!                            so the page never names a path
//!     frame({left, full})    how much of the page's top row the window's
//!                            buttons take, and whether it is full screen
//!     proxy(on)              keep room before the file's name for its icon
//!     said(text)             how saving a file went
//!     close(n), quit(n)      ask to close this window, or repX and its n windows

use crate::{design, gui, Args};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[cfg(target_os = "macos")]
mod mac;

/// The author's pages, the only addresses that open outside repX's window.
#[cfg(target_os = "macos")]
const LINKS: &[&str] = &["https://github.com/saintbelow"];

/// The server behind one window, as the window needs it.
#[cfg(target_os = "macos")]
struct Server {
    /// The page's address, with the word that lets it in.
    url: String,
    /// Put the file down as the window closes.
    stop: Box<dyn Fn()>,
    /// Let the page open one file, by its path, once: gives the word for it.
    grant: Box<dyn Fn(&str) -> String>,
    /// Where the open file is, if it was opened by path.
    path: Box<dyn Fn() -> Option<String>>,
}

#[cfg(target_os = "macos")]
impl Server {
    /// Start serving `served` to a window.
    fn of(served: gui::Served) -> Server {
        let server = Server {
            url: served.url("?desktop=1"),
            stop: Box::new(served.stopper()),
            grant: Box::new(served.granter()),
            path: Box::new(served.path()),
        };
        std::thread::spawn(move || served.serve());
        server
    }
}

/// The icon, drawn from crates/repx-cli/app/icon.svg by tools/app_icon.mjs.
const ICON_512: &[u8] = include_bytes!("../app/icon-512.png");
const ICON_256: &[u8] = include_bytes!("../app/icon-256.png");
const ICON_64: &[u8] = include_bytes!("../app/icon-64.png");

pub fn run_app(args: &Args) -> ExitCode {
    if args.install {
        return install();
    }
    if let Some(dir) = &args.bundle {
        return match bundle(Path::new(dir)) {
            Ok(app) => {
                println!("{} {}", design::paint("accent", "made"), app.display());
                ExitCode::SUCCESS
            }
            Err(e) => fail(&e),
        };
    }
    let served = match gui::start(args) {
        Ok(s) => s,
        Err(code) => return code,
    };
    if !args.check {
        println!(
            "{} {}",
            design::paint("accent", "repx app →"),
            design::paint("muted", "the workspace is open in its own window")
        );
    }
    if args.check {
        // A test: the page must start in the window, and soon.
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(45));
            eprintln!("error: the workspace didn't start in the window");
            std::process::exit(1);
        });
    }
    window(served, args)
}

fn fail(m: &str) -> ExitCode {
    eprintln!("{} {m}", design::paint_err("err", "error:"));
    ExitCode::FAILURE
}

#[cfg(target_os = "macos")]
fn window(served: gui::Served, args: &Args) -> ExitCode {
    let another = || gui::start(&Args::default()).ok().map(Server::of);
    let picture = args.out.as_deref().filter(|_| args.check);
    mac::run(
        Server::of(served),
        Box::new(another),
        ICON_512,
        args.check,
        picture,
    )
}

/// Edge, Chrome, Chromium or Brave in app mode: a window with only the page.
#[cfg(not(target_os = "macos"))]
fn window(served: gui::Served, args: &Args) -> ExitCode {
    let check = args.check;
    let url = &served.url("?desktop=1");
    let (stop, connected) = (served.stopper(), served.connected());
    std::thread::spawn(move || served.serve());
    let Some(browser) = chromium() else {
        eprintln!(
            "{} no Edge, Chrome or Chromium here, so the workspace opens in your browser",
            design::paint("muted", "note:")
        );
        gui::browse(url);
        return wait_forever();
    };
    let profile = crate::settings::path().with_file_name("app-window");
    let started = std::time::Instant::now();
    let mut command = std::process::Command::new(&browser);
    command
        .arg(format!("--app={url}"))
        .arg(format!("--user-data-dir={}", profile.display()))
        .args([
            "--no-first-run",
            "--no-default-browser-check",
            "--password-store=basic",
            "--window-size=1440,900",
            "--class=repX",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(if check {
            std::process::Stdio::piped()
        } else {
            std::process::Stdio::null()
        });
    // CI runners restrict the browser's sandbox, as tools/gui_check.mjs knows.
    if check && std::env::var_os("CI").is_some() {
        command.arg("--no-sandbox");
    }
    // A check shows what the browser said if the page never starts.
    if check {
        command.args(["--enable-logging=stderr", "--v=0"]);
    }
    let child = command.spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => return fail(&format!("{}: {e}", browser.display())),
    };
    if check {
        for _ in 0..450 {
            if connected() {
                println!("window ok: the workspace started in {}", browser.display());
                let _ = child.kill();
                stop();
                return ExitCode::SUCCESS;
            }
            // The browser gave up: say why, rather than waiting on.
            if let Ok(Some(status)) = child.try_wait() {
                return fail(&format!(
                    "{} ended ({status}) before the workspace started:\n{}",
                    browser.display(),
                    said(&mut child)
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
        return fail(&format!(
            "the workspace didn't start in {}'s window:\n{}",
            browser.display(),
            said(&mut child)
        ));
    }
    let _ = child.wait();
    // A browser already running with this profile takes the window and its
    // first process ends at once; keep serving that window.
    if started.elapsed() < std::time::Duration::from_secs(3) {
        return wait_forever();
    }
    stop();
    ExitCode::SUCCESS
}

/// The last of what the browser wrote to its error output.
#[cfg(not(target_os = "macos"))]
fn said(child: &mut std::process::Child) -> String {
    use std::io::Read;
    let mut text = String::new();
    if let Some(mut e) = child.stderr.take() {
        let _ = e.read_to_string(&mut text);
    }
    let lines: Vec<&str> = text.lines().collect();
    lines[lines.len().saturating_sub(15)..].join("\n")
}

#[cfg(not(target_os = "macos"))]
fn wait_forever() -> ExitCode {
    loop {
        std::thread::park();
    }
}

/// The first Chromium-family browser installed.
#[cfg(not(target_os = "macos"))]
fn chromium() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("REPX_BROWSER") {
        return Some(PathBuf::from(p));
    }
    if cfg!(windows) {
        let roots = ["ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"]
            .iter()
            .filter_map(std::env::var_os)
            .map(PathBuf::from)
            .collect::<Vec<_>>();
        let apps = [
            "Microsoft\\Edge\\Application\\msedge.exe",
            "Google\\Chrome\\Application\\chrome.exe",
            "Chromium\\Application\\chrome.exe",
            "BraveSoftware\\Brave-Browser\\Application\\brave.exe",
        ];
        return apps
            .iter()
            .flat_map(|a| roots.iter().map(move |r| r.join(a)))
            .find(|p| p.is_file());
    }
    let names = [
        "microsoft-edge",
        "microsoft-edge-stable",
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
        "brave-browser",
    ];
    let path = std::env::var_os("PATH")?;
    names.iter().find_map(|n| {
        std::env::split_paths(&path)
            .map(|d| d.join(n))
            .find(|p| p.is_file())
    })
}

/// Started from repX.app, by Finder, the Dock or `open`: no arguments but the
/// process serial number older macOS adds.
pub fn launched_as_app(raw: &[String]) -> bool {
    cfg!(target_os = "macos")
        && raw.iter().all(|a| a.starts_with("-psn_"))
        && std::env::current_exe()
            .map(|p| p.to_string_lossy().contains(".app/Contents/MacOS/"))
            .unwrap_or(false)
}

// ---- installing ----

fn install() -> ExitCode {
    let home = match std::env::var_os("HOME") {
        Some(h) => PathBuf::from(h),
        None if cfg!(windows) => {
            return fail("repx app --install isn't available on Windows yet; run repx app")
        }
        None => return fail("HOME isn't set"),
    };
    let done = if cfg!(target_os = "macos") {
        bundle(&home.join("Applications")).map(|app| {
            format!(
                "{} is in Applications: open it from Launchpad, Spotlight or the Dock",
                app.display()
            )
        })
    } else if cfg!(windows) {
        Err("repx app --install isn't available on Windows yet; run repx app".into())
    } else {
        menu_entry(&home).map(|f| {
            format!(
                "repX is in your app menu ({}); it opens the workspace in its own window",
                f.display()
            )
        })
    };
    match done {
        Ok(m) => {
            println!("{} {m}", design::paint("accent", "installed"));
            ExitCode::SUCCESS
        }
        Err(e) => fail(&e),
    }
}

/// `DIR/repX.app`, holding a copy of this repx.
fn bundle(dir: &Path) -> Result<PathBuf, String> {
    if !cfg!(target_os = "macos") {
        return Err("repX.app is for macOS; on Linux use repx app --install".into());
    }
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let app = dir.join("repX.app");
    let contents = app.join("Contents");
    let say = |e: std::io::Error| format!("{}: {e}", app.display());
    std::fs::create_dir_all(contents.join("MacOS")).map_err(say)?;
    std::fs::create_dir_all(contents.join("Resources")).map_err(say)?;
    let exe = contents.join("MacOS").join("repx");
    // Copying over a running copy of itself would fail; there's nothing to do.
    if std::fs::canonicalize(&me).ok() != std::fs::canonicalize(&exe).ok() {
        let _ = std::fs::remove_file(&exe);
        std::fs::copy(&me, &exe).map_err(say)?;
    }
    std::fs::write(contents.join("Info.plist"), info_plist()).map_err(say)?;
    std::fs::write(contents.join("Resources").join("repX.icns"), icns()).map_err(say)?;
    // Seal the bundle with an ad hoc signature, as Apple silicon wants.
    let _ = std::process::Command::new("codesign")
        .args(["--force", "--sign", "-"])
        .arg(&app)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    Ok(app)
}

fn info_plist() -> String {
    let v = env!("CARGO_PKG_VERSION");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>repX</string>
  <key>CFBundleDisplayName</key><string>repX</string>
  <key>CFBundleIdentifier</key><string>io.github.saintbelow.repx</string>
  <key>CFBundleExecutable</key><string>repx</string>
  <key>CFBundleIconFile</key><string>repX</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>{v}</string>
  <key>CFBundleVersion</key><string>{v}</string>
  <key>LSMinimumSystemVersion</key><string>11.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSAppTransportSecurity</key>
  <dict><key>NSAllowsLocalNetworking</key><true/></dict>
</dict>
</plist>
"#
    )
}

/// An .icns of PNGs, which macOS has read since 10.7: 512, 256 and 64
/// points, and the 256 and 512 again as the Retina 128 and 256.
fn icns() -> Vec<u8> {
    let parts: [(&[u8; 4], &[u8]); 5] = [
        (b"ic09", ICON_512),
        (b"ic14", ICON_512),
        (b"ic08", ICON_256),
        (b"ic13", ICON_256),
        (b"ic12", ICON_64),
    ];
    let mut body = Vec::new();
    for (kind, png) in parts {
        body.extend_from_slice(kind);
        body.extend_from_slice(&(png.len() as u32 + 8).to_be_bytes());
        body.extend_from_slice(png);
    }
    let mut out = b"icns".to_vec();
    out.extend_from_slice(&(body.len() as u32 + 8).to_be_bytes());
    out.extend(body);
    out
}

/// A freedesktop menu entry and its icons, for this user.
fn menu_entry(home: &Path) -> Result<PathBuf, String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    let data = std::env::var_os("XDG_DATA_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join(".local").join("share"));
    for (size, png) in [(512, ICON_512), (256, ICON_256), (64, ICON_64)] {
        let d = data
            .join("icons/hicolor")
            .join(format!("{size}x{size}"))
            .join("apps");
        std::fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
        std::fs::write(d.join("repx.png"), png).map_err(|e| e.to_string())?;
    }
    let apps = data.join("applications");
    std::fs::create_dir_all(&apps).map_err(|e| format!("{}: {e}", apps.display()))?;
    let file = apps.join("repx.desktop");
    std::fs::write(&file, desktop_entry(&me)).map_err(|e| format!("{}: {e}", file.display()))?;
    Ok(file)
}

fn desktop_entry(exe: &Path) -> String {
    // The Exec key quotes with double quotes, escaping \ " ` and $.
    let mut q = String::new();
    for c in exe.to_string_lossy().chars() {
        if matches!(c, '\\' | '"' | '`' | '$') {
            q.push('\\');
        }
        q.push(c);
    }
    format!(
        "[Desktop Entry]\nType=Application\nName=repX\nGenericName=Reverse engineering workspace\n\
         Comment=Disassembler, decompiler and debugger\nExec=\"{q}\" app %f\nIcon=repx\n\
         Terminal=false\nCategories=Development;Debugger;\nStartupWMClass=repX\n"
    )
}

/// Standard base64, as the page sends files to save to the macOS window.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn base64(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' | b'\n' | b'\r' => continue,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_icon_plist_and_menu_entry_are_well_formed() {
        let i = icns();
        assert_eq!(&i[..4], b"icns");
        assert_eq!(
            u32::from_be_bytes(i[4..8].try_into().unwrap()) as usize,
            i.len()
        );
        // Each entry: a kind, its length, then a PNG.
        let mut at = 8;
        let mut kinds = Vec::new();
        while at < i.len() {
            let len = u32::from_be_bytes(i[at + 4..at + 8].try_into().unwrap()) as usize;
            assert_eq!(&i[at + 8..at + 16], b"\x89PNG\r\n\x1a\n");
            kinds.push(String::from_utf8_lossy(&i[at..at + 4]).into_owned());
            at += len;
        }
        assert_eq!(at, i.len());
        assert_eq!(kinds, ["ic09", "ic14", "ic08", "ic13", "ic12"]);
        // The PNGs are the sizes their kinds say.
        let side = |png: &[u8]| u32::from_be_bytes(png[16..20].try_into().unwrap());
        assert_eq!(
            (side(ICON_512), side(ICON_256), side(ICON_64)),
            (512, 256, 64)
        );

        let p = info_plist();
        assert!(p.contains("<key>CFBundleExecutable</key><string>repx</string>"));
        assert!(p.contains(env!("CARGO_PKG_VERSION")));
        assert_eq!(p.matches("<dict>").count(), p.matches("</dict>").count());

        let d = desktop_entry(Path::new("/opt/my \"tools\"/repx"));
        assert!(d.starts_with("[Desktop Entry]\n"));
        assert!(d.contains("Exec=\"/opt/my \\\"tools\\\"/repx\" app %f\n"));
        assert!(d.contains("Icon=repx\n"));
    }

    #[test]
    fn base64_reads_what_a_browser_writes() {
        assert_eq!(base64("aGVsbG8gd29ybGQ=").unwrap(), b"hello world");
        assert_eq!(base64("AAEC/w==").unwrap(), [0, 1, 2, 255]);
        assert_eq!(base64("").unwrap(), b"");
        assert!(base64("not*base64").is_none());
    }

    #[test]
    fn only_the_bundle_starts_the_app_by_itself() {
        // This test's own executable isn't inside an .app.
        assert!(!launched_as_app(&[]));
        assert!(!launched_as_app(&["gui".into()]));
    }
}
