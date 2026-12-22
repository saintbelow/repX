//! The debugger's features against a real process. Needs a C compiler and a
//! debug server (Apple's debugserver, or gdbserver), so it runs where both
//! are and says it skipped elsewhere. CI's live-debugging job runs the same
//! checks through `examples/audit.rs` on Linux and macOS.

mod common;

#[cfg(unix)]
#[test]
fn live_debugging_features() {
    use std::process::Command;
    let dir = std::env::temp_dir().join(format!("repx-live-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let exe = dir.join("audit");
    let src = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tools/audit.c");
    let built = Command::new("cc")
        .args(["-O2", "-w", "-o"])
        .arg(&exe)
        .arg(src)
        .status();
    if !built.is_ok_and(|s| s.success()) {
        eprintln!("skipped: no C compiler");
        return;
    }
    let path = exe.to_str().unwrap();
    let a = repx_core::analysis::Analysis::run(
        repx_core::image::Image::load(&std::fs::read(&exe).unwrap()).unwrap(),
    );
    if let Err(e) = repx_debug::Session::launch(&a, path, &[]) {
        eprintln!("skipped: {e}");
        return;
    }
    match common::live::live_features(path) {
        Ok(done) => {
            for d in done {
                eprintln!("ok: {d}");
            }
        }
        Err(e) => panic!("{e}"),
    }
    let _ = std::fs::remove_dir_all(&dir);
}
