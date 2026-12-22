//! The session interface over both engines.

use repx_core::{analysis::Analysis, image::Image, Json};
use repx_debug::{Session, Status};

const X64: &[u8] = include_bytes!("../../repx-core/tests/fixtures/mind_x64.o");
const A64: &[u8] = include_bytes!("../../repx-core/tests/fixtures/mind_a64.o");

fn open(b: &[u8]) -> Analysis {
    Analysis::run(Image::load(b).expect("image"))
}

fn settle(s: &mut Session) {
    while s.status == Status::Running {
        s.poll().expect("poll");
    }
}

#[test]
fn emulation_steps_both_ways_and_stops_where_told() {
    for bytes in [X64, A64] {
        let a = open(bytes);
        // tree_sum(NULL) returns 0 without touching memory.
        let f = a.find("tree_sum").expect("tree_sum").clone();
        let mut s = Session::emulate(&a, f.addr, &[0]);
        assert_eq!((s.mode(), s.pc()), ("emulated", f.addr));
        let start = s.registers();
        s.step().unwrap();
        s.step().unwrap();
        assert_ne!(s.registers(), start);
        s.back().unwrap();
        s.back().unwrap();
        assert_eq!(s.registers(), start, "undone exactly");
        s.go().unwrap();
        settle(&mut s);
        assert_eq!((s.status, &*s.reason), (Status::Ended, "returned 0x0"));
        assert!(s.step().is_err(), "ended");
        // A finished run can still be rewound, then stopped at a breakpoint.
        s.run_back().unwrap();
        assert_eq!(s.registers(), start);
        let last = f.blocks.last().unwrap().start;
        assert!(s.toggle_breakpoint(last).unwrap());
        s.go().unwrap();
        settle(&mut s);
        assert!(
            s.pc() == last && s.reason == "breakpoint" || s.status == Status::Ended,
            "{}",
            s.reason
        );
        // A pointer to nothing is reported, not followed.
        let mut s = Session::emulate(&a, f.addr, &[0x1234_5000]);
        s.go().unwrap();
        settle(&mut s);
        assert!(
            s.reason.contains("unmapped memory at 0x12345"),
            "{}",
            s.reason
        );
    }
}

#[test]
fn state_is_complete_json() {
    let a = open(X64);
    let f = a.find("new_buffer").expect("new_buffer").addr;
    let mut s = Session::emulate(&a, f, &[64]);
    s.step().unwrap();
    let j = Json::parse(&s.state(&a).to_string()).expect("JSON");
    for k in [
        "mode",
        "status",
        "reason",
        "pc",
        "registers",
        "stack",
        "frames",
        "flags",
        "breakpoints",
        "count",
    ] {
        assert!(j.get(k).is_some(), "{k}");
    }
    assert_eq!(
        j.get("registers")
            .and_then(Json::as_array)
            .map(<[Json]>::len),
        Some(17)
    );
}

/// Needs a C compiler and Apple's debugserver, so it only runs where both are.
#[cfg(target_os = "macos")]
#[test]
fn a_live_process() {
    use std::process::Command;
    let dir = std::env::temp_dir().join(format!("repx-debug-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (src, exe) = (dir.join("t.c"), dir.join("t"));
    std::fs::write(
        &src,
        "#include <stdio.h>\n#include <string.h>\nint seen;\n\
         __attribute__((noinline)) int add(int a, int b) { seen = a; return a * 3 + b; }\n\
         __attribute__((noinline)) int down(int n) { if (n == 0) return 0; int r = down(n - 1); return add(r, n); }\n\
         int main(int c, char **v) { printf(\"hello %d\\n\", (int)strlen(v[1])); fflush(stdout); return down(4) & 127; }\n",
    )
    .unwrap();
    let built = Command::new("cc")
        .args(["-O1", "-o"])
        .args([&exe, &src])
        .status();
    if !built.is_ok_and(|s| s.success()) {
        eprintln!("skipped: no C compiler");
        return;
    }
    let path = exe.to_str().unwrap();
    let a = open(&std::fs::read(&exe).unwrap());
    let mut s = match Session::launch(&a, path, &["four".into()]) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("skipped: {e}");
            return;
        }
    };
    let find = |n: &str| a.find(n).expect("symbol").addr;
    assert_eq!(
        (s.mode(), s.pc()),
        ("live", a.image.entry.unwrap()),
        "{}",
        s.reason
    );
    s.toggle_breakpoint(find("add")).unwrap();
    s.go().unwrap();
    settle(&mut s);
    assert_eq!((s.pc(), &*s.reason), (find("add"), "breakpoint"));
    let text = s.state(&a).to_string();
    assert!(
        text.contains("\"down") && text.contains("\"main"),
        "backtrace: {text}"
    );
    // add(down(0), 1) = 1, then add(1, 2) = 5.
    s.toggle_breakpoint(find("add")).unwrap();
    s.out(&a).unwrap();
    settle(&mut s);
    assert_eq!(s.registers().0[0] as u32, 1, "{}", s.reason);

    // Run ahead in a fork; the process must not move.
    let here = s.registers();
    s.fork().unwrap();
    s.run_to(find("add")).unwrap();
    settle(&mut s);
    assert_eq!((s.mode(), s.pc()), ("forked", find("add")), "{}", s.reason);
    s.out(&a).unwrap();
    settle(&mut s);
    assert_eq!(s.registers().0[0] as u32, 5, "{}", s.reason);
    s.run_back().unwrap();
    assert_eq!(s.registers(), here);
    s.rejoin().unwrap();
    assert_eq!(s.registers(), here);

    // Step over a recursive function: down() calls itself at the same address.
    s.run_to(find("main")).ok();
    settle(&mut s);
    assert_eq!(
        (s.status, &*s.reason),
        (Status::Ended, "exited with code 58")
    );

    // Steps worked out here must match the CPU's, and reach the process.
    let mut s = Session::launch(&a, path, &["four".into()]).unwrap();
    let mut matched = 0;
    for _ in 0..400 {
        match s.audit_step().unwrap() {
            Some(Ok(())) => matched += 1,
            Some(Err(e)) => panic!("{e}"),
            None => {}
        }
    }
    assert!(matched > 200, "{matched} of 400");
    s.quick = true;
    for _ in 0..300 {
        s.step().unwrap();
    }
    s.go().unwrap();
    settle(&mut s);
    assert_eq!(
        (s.status, &*s.reason),
        (Status::Ended, "exited with code 58")
    );

    let mut s = Session::launch(&a, path, &["four".into()]).unwrap();
    s.run_to(find("down")).unwrap();
    settle(&mut s);
    let deep = s.registers().0[if a.image.arch() == repx_core::Arch::AArch64 {
        31
    } else {
        4
    }];
    s.out(&a).unwrap();
    settle(&mut s);
    assert_eq!(
        s.registers().0[0] as u32,
        58,
        "the outer call returned, not an inner one: {}",
        s.reason
    );
    assert!(
        s.registers().0[if a.image.arch() == repx_core::Arch::AArch64 {
            31
        } else {
            4
        }] >= deep
    );
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}
