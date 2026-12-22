// The debugger's features against a real process: `tools/audit.c` run as
// `audit features`, and as `audit wait` to attach to. Shared by
// tests/live.rs and examples/audit.rs (`audit PROGRAM features`), which CI's
// live-debugging job runs on Linux with gdbserver and on macOS with Apple's
// debugserver. Returns what it checked, or the first thing that failed.

#[allow(dead_code)]
pub fn live_features(exe: &str) -> Result<Vec<String>, String> {
    use repx_core::{analysis::Analysis, image::Image, Json};
    use repx_debug::{Session, Status};
    use std::time::{Duration, Instant};

    let bytes = std::fs::read(exe).map_err(|e| format!("{exe}: {e}"))?;
    let a = Analysis::run(Image::load(&bytes).ok_or("not a program")?);
    let find = |n: &str| a.find(n).map(|f| f.addr).ok_or(format!("no {n} in {exe}"));
    let settle = |s: &mut Session| -> Result<(), String> {
        let end = Instant::now() + Duration::from_secs(30);
        while s.status == Status::Running && Instant::now() < end {
            s.poll()?;
        }
        Ok(())
    };
    let ask = |s: &mut Session, r: &str| -> Result<Json, String> {
        s.request(&a, &Json::parse(r).map_err(|e| format!("{r}: {e}"))?)
    };
    let field = |j: &Json, k: &str| j.get(k).and_then(Json::as_str).unwrap_or("").to_string();
    let rows = |j: &Json| {
        j.get("rows")
            .and_then(Json::as_array)
            .map(<[Json]>::to_vec)
            .unwrap_or_default()
    };
    let log_of = |j: &Json| -> Vec<String> {
        j.get("log")
            .and_then(Json::as_array)
            .unwrap_or(&[])
            .iter()
            .filter_map(|l| l.as_str().map(str::to_string))
            .collect()
    };
    let check = |ok: bool, what: String| if ok { Ok(()) } else { Err(what) };
    let ok = |done: &mut Vec<String>, what: String| {
        eprintln!("ok    {what}");
        done.push(what);
    };
    let mut done = Vec::new();
    let arm = a.image.arch() == repx_core::Arch::AArch64;
    let arg0 = if arm { "x0" } else { "rdi" };

    // Started with an environment variable, stopped at the entry point.
    let env = [("REPX_CHECK".to_string(), "from-repx".to_string())];
    let mut s = Session::launch_with(&a, exe, &["features".into()], &env, true)?;
    check(s.status == Status::Stopped, format!("launch: {}", s.reason))?;
    ok(
        &mut done,
        "launched with arguments and an environment variable".into(),
    );

    // The memory map shows the program and a stack.
    let map = rows(&ask(&mut s, r#"{"act":"memmap"}"#)?);
    let pc = s.registers().1;
    check(
        map.iter().any(|r| {
            let at = r
                .get("addr")
                .and_then(Json::as_str)
                .and_then(repx_debug::session::parse_number)
                .unwrap_or(0);
            let size = r.get("size").and_then(Json::as_u64).unwrap_or(0);
            pc.wrapping_sub(at) < size && field(r, "perms").contains('x')
        }),
        format!("the memory map has no executable region at the pc 0x{pc:x}: {map:?}"),
    )?;
    check(
        map.iter().any(|r| field(r, "perms").starts_with("rw")),
        "no writable region in the map".into(),
    )?;
    ok(&mut done, format!("memory map: {} regions", map.len()));

    // A conditional breakpoint with log text pauses on the third hit.
    let tick = find("tick")?;
    let j = ask(
        &mut s,
        &format!(
            r#"{{"act":"point","kind":"software","addr":"0x{tick:x}","condition":"$hits == 3","log":"tick {{d:{arg0}}}"}}"#
        ),
    )?;
    let _ = j;
    s.go()?;
    settle(&mut s)?;
    let j = s.state(&a);
    let pc = s.pc();
    check(
        pc == tick && s.reason == "breakpoint",
        format!("conditional breakpoint: {} at 0x{pc:x}", s.reason),
    )?;
    let log = log_of(&j);
    check(
        log == ["tick 1", "tick 2", "tick 3"],
        format!("log text: {log:?}"),
    )?;
    // gdbserver leaves the program's output on its own terminal, so read it.
    let env_seen = s
        .command(None, "log {s:[env_seen]}")
        .or_else(|_| s.command(None, "log {s:[_env_seen]}"))?;
    check(
        env_seen == "\"from-repx\"",
        format!("the program's environment: {env_seen}"),
    )?;
    check(s.points()[0].hits == 3, "hit count".into())?;
    ok(
        &mut done,
        "conditional breakpoint with log text paused on hit 3".into(),
    );

    // Disabled, it doesn't stop; a hardware breakpoint does.
    ask(&mut s, r#"{"act":"points-enable","on":false}"#)?;
    ask(
        &mut s,
        &format!(r#"{{"act":"point","kind":"hardware","addr":"0x{tick:x}"}}"#),
    )?;
    s.go()?;
    settle(&mut s)?;
    check(
        s.pc() == tick && s.reason == "breakpoint",
        format!("hardware breakpoint: {}", s.reason),
    )?;
    check(s.eval(arg0)? == 4, "the fourth call".into())?;
    ask(&mut s, r#"{"act":"points-clear"}"#)?;
    ok(&mut done, "hardware execute breakpoint".into());

    // A watchpoint on the counter stops when it is written.
    let counter = s.eval("counter").or_else(|_| s.eval("_counter"))?;
    ask(
        &mut s,
        &format!(r#"{{"act":"point","kind":"write","addr":"0x{counter:x}","size":4}}"#),
    )?;
    s.go()?;
    settle(&mut s)?;
    check(
        s.reason.contains("written"),
        format!("write watchpoint: {}", s.reason),
    )?;
    // tick(4) writes it: x86 reports the write once made, AArch64 just before.
    let n = s
        .eval("dword [counter]")
        .or_else(|_| s.eval("dword [_counter]"))?;
    check(n == 10 || n == 6, format!("the counter at tick(4): {n}"))?;
    ask(&mut s, r#"{"act":"points-clear"}"#)?;
    ok(&mut done, "write watchpoint".into());

    // SIGUSR1 stops, and is passed on, so the program's handler runs.
    s.go()?;
    settle(&mut s)?;
    check(
        s.reason.contains("SIGUSR1"),
        format!("signal stop: {}", s.reason),
    )?;
    ok(&mut done, "stopped on SIGUSR1".into());

    // In the worker thread: the threads are listed, and can be switched.
    let in_thread = find("in_thread")?;
    ask(
        &mut s,
        &format!(r#"{{"act":"point","addr":"0x{in_thread:x}","kind":"software","once":true}}"#),
    )?;
    s.go()?;
    settle(&mut s)?;
    check(s.pc() == in_thread, format!("in the thread: {}", s.reason))?;
    check(
        s.points().is_empty(),
        "a one-shot breakpoint goes once it has paused".into(),
    )?;
    let threads = rows(&ask(&mut s, r#"{"act":"threads"}"#)?);
    check(threads.len() >= 2, format!("threads: {threads:?}"))?;
    let other = threads
        .iter()
        .find(|t| !matches!(t.get("current"), Some(Json::Bool(true))))
        .and_then(|t| t.get("id").and_then(Json::as_u64))
        .ok_or("no other thread")?;
    let me_ = threads
        .iter()
        .find(|t| matches!(t.get("current"), Some(Json::Bool(true))))
        .and_then(|t| t.get("id").and_then(Json::as_u64))
        .ok_or("no current thread")?;
    ask(&mut s, &format!(r#"{{"act":"thread","id":{other}}}"#))?;
    check(s.pc() != in_thread, "the other thread is elsewhere".into())?;
    ask(&mut s, &format!(r#"{{"act":"thread","id":{me_}}}"#))?;
    check(s.pc() == in_thread, "back in the worker".into())?;
    ok(
        &mut done,
        format!("{} threads listed and switched", threads.len()),
    );

    // Handles: the program opened /dev/null.
    let h = rows(&ask(&mut s, r#"{"act":"handles"}"#)?);
    check(
        h.iter().any(|h| field(h, "name") == "/dev/null"),
        format!("handles: {h:?}"),
    )?;
    ok(&mut done, format!("{} handles", h.len()));

    // Symbols from a library's file: libc on Linux; on macOS the program's
    // own, as system libraries are only in the shared cache there.
    let mods = rows(&ask(&mut s, r#"{"act":"modules"}"#)?);
    let lib = mods
        .iter()
        .map(|m| field(m, "path"))
        .find(|p| {
            if cfg!(target_os = "linux") {
                p.contains("libc.so")
            } else {
                p.ends_with("/audit")
            }
        })
        .ok_or(format!("no library to read symbols from: {mods:?}"))?;
    let j = ask(&mut s, &format!(r#"{{"act":"symbols","module":"{lib}"}}"#))?;
    let said = log_of(&j).join(" ");
    check(
        said.contains(" symbols from ") && !said.starts_with("0 "),
        format!("symbols: {said}"),
    )?;
    ok(&mut done, said);

    // Search memory for text in the program.
    let found = rows(&ask(
        &mut s,
        r#"{"act":"find","pattern":"\"repx-worker\"","limit":1}"#,
    )?);
    check(!found.is_empty(), "the thread's name in memory".into())?;
    ok(&mut done, "pattern search".into());

    // Allocating: Apple's server can, gdbserver can't, and says so.
    match ask(&mut s, r#"{"act":"alloc","size":4096,"perms":"rw"}"#) {
        Ok(j) => {
            let at = field(&j, "addr");
            ask(
                &mut s,
                &format!(r#"{{"act":"fill","addr":"{at}","len":16,"with":"ab"}}"#),
            )?;
            check(s.eval(&format!("byte [{at}+15]"))? == 0xab, "filled".into())?;
            ask(&mut s, &format!(r#"{{"act":"free","addr":"{at}"}}"#))?;
            ok(&mut done, "allocated, filled and freed memory".into());
        }
        Err(e) => {
            check(e.contains("can't allocate"), format!("allocation: {e}"))?;
            ok(&mut done, format!("allocation refused honestly: {e}"));
        }
    }

    // A library breakpoint stops when libz loads.
    ask(&mut s, r#"{"act":"point","kind":"library","name":"libz"}"#)?;
    s.go()?;
    settle(&mut s)?;
    check(
        s.reason.contains("libz"),
        format!("library breakpoint: {}", s.reason),
    )?;
    let m = rows(&ask(&mut s, r#"{"act":"modules"}"#)?);
    check(
        m.iter().any(|m| field(m, "path").contains("libz")),
        "libz is listed".into(),
    )?;
    ask(&mut s, r#"{"act":"points-clear"}"#)?;
    ok(&mut done, "library load breakpoint".into());
    // In the loader now: run back to the program, after its dlopen.
    check(
        a.function_at(s.pc()).is_none(),
        "stopped in the loader".into(),
    )?;
    let frames = s.frames(&a);
    s.run_to_user(&a).map_err(|e| format!("{e}: {frames:x?}"))?;
    settle(&mut s)?;
    let back = s.pc();
    check(
        // features() is inlined into main.
        a.function_at(back).is_some(),
        format!(
            "run to user code from the loader: {} at 0x{back:x}",
            s.reason
        ),
    )?;
    ok(
        &mut done,
        "ran from the loader back to the program's code".into(),
    );

    // To the end, through the command line.
    let said = s.command(Some(&a), &format!("bp 0x{:x} + $slide; run", find("done")?))?;
    let _ = said;
    settle(&mut s)?;
    check(
        s.pc() == find("done")?,
        format!("command line breakpoint: {}", s.reason),
    )?;
    // The handler saw the system's own number for SIGUSR1.
    let usr1 = if cfg!(target_os = "linux") { 10 } else { 30 };
    check(
        s.eval(arg0)? == 15 + usr1 + 1 + 1,
        format!("done({})", s.eval(arg0)?),
    )?;
    // From inside a library function, back to the program's own code. A
    // fortifying compiler, as Ubuntu's is by default, calls __printf_chk.
    let printf = if a.image.imports.values().any(|n| n.contains("__printf_chk")) {
        "__printf_chk"
    } else {
        "printf"
    };
    ask(
        &mut s,
        &format!(r#"{{"act":"point-import","name":"{printf}"}}"#),
    )?;
    s.go()?;
    settle(&mut s)?;
    check(
        s.reason == "breakpoint",
        format!("at {printf}: {}", s.reason),
    )?;
    let last = s.points().len() - 1;
    ask(
        &mut s,
        &format!(r#"{{"act":"point-remove","index":{last}}}"#),
    )?;
    for _ in 0..50 {
        if a.function_at(s.pc()).is_none() {
            break;
        }
        s.step()?;
    }
    check(
        a.function_at(s.pc()).is_none(),
        "stepped into the library".into(),
    )?;
    s.run_to_user(&a)?;
    settle(&mut s)?;
    let back = s.pc();
    check(
        a.function_at(back).is_some(),
        format!("run to user code: {} at 0x{back:x}", s.reason),
    )?;
    ok(
        &mut done,
        format!(
            "ran from printf back to {}",
            a.function_at(back).map_or("?", |f| f.name.as_str())
        ),
    );

    // Snapshot, step, and the difference shows.
    ask(&mut s, r#"{"act":"snapshot"}"#)?;
    s.step()?;
    let d = ask(&mut s, r#"{"act":"snapshot-diff"}"#)?;
    let regs = d
        .get("registers")
        .and_then(Json::as_array)
        .map_or(0, <[Json]>::len);
    check(regs > 0, format!("snapshot difference: {d}"))?;
    ok(&mut done, "snapshot and difference".into());
    s.go()?;
    settle(&mut s)?;
    let out = field(&s.state(&a), "output");
    check(
        s.reason == "exited with code 0",
        format!("end: {}", s.reason),
    )?;
    let _ = out;
    ok(
        &mut done,
        "ran to the end: the signal reached the program's handler".into(),
    );

    // Restarted, with its breakpoints.
    s.restart(&a)?;
    check(
        s.status == Status::Stopped && s.points().len() == 1,
        format!("restart: {} {:?}", s.reason, s.points()),
    )?;
    // This time SIGUSR1 goes straight to the program.
    ask(
        &mut s,
        r#"{"act":"signals","signal":30,"stop":false,"pass":true}"#,
    )?;
    s.go()?;
    settle(&mut s)?;
    check(
        s.pc() == find("done")?,
        format!("after restarting: {}", s.reason),
    )?;
    check(
        s.eval(arg0)? == 15 + usr1 + 1 + 1,
        "the handler ran without a stop".into(),
    )?;
    let log = log_of(&s.state(&a));
    check(
        log.iter().any(|l| l.contains("SIGUSR1 passed")),
        format!("the log says so: {log:?}"),
    )?;
    drop(s);
    ok(
        &mut done,
        "restarted with the same breakpoints; a signal passed without stopping".into(),
    );

    // Attach to a running copy, stop it at a breakpoint, and let it go.
    let mut child = std::process::Command::new(exe)
        .arg("wait")
        .stdout(std::process::Stdio::null())
        .spawn()
        .map_err(|e| e.to_string())?;
    std::thread::sleep(Duration::from_millis(300));
    let listed = repx_debug::system::processes()
        .iter()
        .any(|p| p.pid == child.id());
    let attached = Session::attach(&a, child.id());
    let result = (|| -> Result<(), String> {
        check(listed, "the process list has the child".into())?;
        let mut s = attached?;
        s.toggle_breakpoint(tick)?;
        s.go()?;
        settle(&mut s)?;
        check(s.pc() == tick, format!("attached, at tick: {}", s.reason))?;
        s.detach()?;
        std::thread::sleep(Duration::from_millis(200));
        Ok(())
    })();
    let alive = child.try_wait().map(|w| w.is_none()).unwrap_or(false);
    let _ = child.kill();
    let _ = child.wait();
    result?;
    check(alive, "the process runs on after detaching".into())?;
    ok(
        &mut done,
        "attached from the process list, stopped, detached".into(),
    );

    // Pausing when a thread starts: gdbserver reports it; Apple's server
    // can't, and that is said.
    // Started where the system first stops it, before the entry point.
    let mut s = Session::launch_with(&a, exe, &["features".into()], &[], false)?;
    let entry = a.image.entry.ok_or("no entry point")?;
    check(
        s.pc() != entry && s.reason.contains("before the program's own code"),
        format!("not at the entry: {}", s.reason),
    )?;
    ok(
        &mut done,
        "stopped before the entry point, where the system first stops".into(),
    );
    let on = ask(&mut s, r#"{"act":"events","thread":true}"#);
    if cfg!(target_os = "macos") {
        let e = on.err().unwrap_or_default();
        check(
            e.contains("can't report new threads"),
            format!("thread events on macOS: {e}"),
        )?;
        ok(
            &mut done,
            "thread start events refused honestly by Apple's server".into(),
        );
    } else {
        on?;
        for _ in 0..3 {
            s.go()?;
            settle(&mut s)?;
            if s.reason == "a thread started" {
                break;
            }
        }
        check(
            s.reason == "a thread started",
            format!("thread start: {}", s.reason),
        )?;
        ok(&mut done, "paused when a thread started".into());
    }
    Ok(done)
}
