//! The debugger against a real Windows program: this test binary itself,
//! started again with an argument that makes it the program being debugged.
//! These run on Windows only, in CI's `test (windows-latest)` and
//! `live-debugging-windows` jobs.

use super::*;
use std::io::{BufRead, Read};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Makes the copy run [`windows_child_program`].
const CHILD: &str = "repx-windows-child";
/// Makes the copy run [`windows_waiting_program`].
const WAITING: &str = "repx-windows-waiting";

static WATCHED: AtomicU64 = AtomicU64::new(0);
static HANDLED: AtomicBool = AtomicBool::new(false);

#[inline(never)]
extern "C" fn mark(n: u32) -> u32 {
    std::hint::black_box(n).wrapping_mul(3)
}

#[repr(C)]
struct ExceptionPointers {
    record: *const ExceptionRecord,
    context: *mut c_void,
}

#[link(name = "kernel32")]
extern "system" {
    fn OutputDebugStringA(s: *const u8);
    fn IsDebuggerPresent() -> i32;
    fn RaiseException(code: u32, flags: u32, count: u32, args: *const usize);
    fn AddVectoredExceptionHandler(
        first: u32,
        handler: extern "system" fn(*mut ExceptionPointers) -> i32,
    ) -> *mut c_void;
    fn GetModuleHandleW(name: *const u16) -> isize;
}

extern "system" fn handler(p: *mut ExceptionPointers) -> i32 {
    // SAFETY: Windows passes the exception's record.
    if unsafe { (*(*p).record).code } == 0xE000_0001 {
        HANDLED.store(true, Ordering::SeqCst);
        return -1; // EXCEPTION_CONTINUE_EXECUTION
    }
    0
}

fn say(s: &str) {
    let c = format!("{s}\0");
    // SAFETY: a NUL-terminated string.
    unsafe { OutputDebugStringA(c.as_ptr()) }
}

/// What the debugged program does.
#[test]
fn windows_child_program() {
    if !std::env::args().any(|a| a == CHILD) {
        return;
    }
    say("repx child: started");
    let _ = std::hint::black_box(mark(1));
    // SAFETY: plain calls.
    let seen = unsafe { IsDebuggerPresent() } != 0;
    say(if seen {
        "repx child: debugger seen"
    } else {
        "repx child: debugger hidden"
    });
    WATCHED.store(0x1234_5678, Ordering::SeqCst);
    let _ = std::thread::spawn(|| std::hint::black_box(mark(2))).join();
    // SAFETY: the handler is a function that lives as long as the program.
    unsafe {
        AddVectoredExceptionHandler(1, handler);
        RaiseException(0xE000_0001, 0, 0, std::ptr::null());
    }
    say(if HANDLED.load(Ordering::SeqCst) {
        "repx child: handler ran"
    } else {
        "repx child: exception swallowed"
    });
    let _ = std::hint::black_box(mark(3));
    // Hidden from it, a program's debug strings no longer reach the
    // debugger, so what it saw is in its exit code too.
    std::process::exit(if seen { 42 } else { 41 });
}

/// A program that waits for its input to end, to be attached to.
#[test]
fn windows_waiting_program() {
    if !std::env::args().any(|a| a == WAITING) {
        return;
    }
    println!("ready");
    let mut s = String::new();
    let _ = std::io::stdin().read_to_string(&mut s);
    let _ = std::hint::black_box(mark(5));
    std::process::exit(7);
}

fn args(name: &str, mode: &str) -> Vec<String> {
    [
        &format!("windows::live::tests::{name}"),
        "--exact",
        "--nocapture",
        "--test-threads=1",
        mode,
    ]
    .map(String::from)
    .to_vec()
}

fn exe() -> String {
    std::env::current_exe()
        .expect("own path")
        .to_string_lossy()
        .into_owned()
}

fn child() -> Process {
    Process::launch(&exe(), &args("windows_child_program", CHILD)).expect("launch")
}

/// Where something of this program is in the copy being debugged.
fn there(p: &mut Process, here: usize) -> u64 {
    // SAFETY: a plain call for this program's own base.
    let own = unsafe { GetModuleHandleW(std::ptr::null()) } as u64;
    p.program_base().expect("base") + (here as u64 - own)
}

fn act(a: &str) -> Json {
    Json::Object(vec![("act".into(), Json::str(a))])
}

fn go(p: &mut Process) -> Halt {
    p.start_continue().expect("continue");
    p.wait(Duration::from_secs(60))
        .expect("wait")
        .expect("stopped in time")
}

/// Go on to the end: why it stopped each time, its exit code, its output.
fn run_out(p: &mut Process) -> (Vec<String>, u8, String) {
    let (mut stops, mut out) = (Vec::new(), String::new());
    for _ in 0..50 {
        let h = go(p);
        out += &p.take_output();
        if let Halt::Exited(c) = h {
            return (stops, c, out);
        }
        stops.push(p.stop_reason().unwrap_or_else(|| format!("{h:?}")));
    }
    panic!("the program didn't end: {stops:?}");
}

fn rows(j: &Json) -> Vec<Json> {
    j.get("rows")
        .and_then(Json::as_array)
        .unwrap_or(&[])
        .to_vec()
}

fn text(j: &Json, k: &str) -> String {
    j.get(k).and_then(Json::as_str).unwrap_or("").to_string()
}

#[test]
fn a_windows_program_launches_stops_and_exits() {
    let mut p = child();
    assert_eq!(p.arch(), Arch::X86_64);
    let modules = p.modules();
    let named = |n: &str| {
        modules
            .iter()
            .find(|m| short(&m.path).eq_ignore_ascii_case(n))
            .cloned()
    };
    let ntdll = named("ntdll.dll").expect("ntdll.dll is loaded");
    assert!(named("kernel32.dll").is_some(), "{modules:?}");
    assert!(ntdll.path.contains('\\'), "a full path: {}", ntdll.path);
    let base = p.program_base().expect("base");
    assert!(modules
        .iter()
        .any(|m| m.base == base && m.path.to_lowercase().ends_with(".exe")));
    let mut mz = [0u8; 2];
    assert!(p.read(base, &mut mz) && &mz == b"MZ");
    // Stopped at the system's breakpoint, in the loader.
    let rip = p.register("rip").expect("rip") as u64;
    assert!(
        rip.wrapping_sub(ntdll.base) < ntdll.ranges[0].1,
        "0x{rip:x}"
    );
    assert!(p.register("rsp").unwrap() != 0 && p.has("xmm15") && p.has("gs_base"));
    assert_ne!(p.register("gs_base").unwrap(), 0, "the TEB");
    assert!(!p.threads().is_empty());
    let (stops, code, _) = run_out(&mut p);
    assert_eq!(code, 42, "{stops:?}");
}

#[test]
fn debug_strings_and_events_are_kept() {
    let mut p = child();
    let (stops, code, out) = run_out(&mut p);
    assert_eq!(code, 42, "{stops:?}");
    for line in ["repx child: started", "debugger seen", "handler ran"] {
        assert!(out.contains(line), "{line:?} in {out:?}");
    }
    assert!(
        stops
            .iter()
            .any(|s| s.starts_with("first-chance exception 0xe0000001")),
        "{stops:?}"
    );
    let events: Vec<String> = rows(&p.inspect(&act("events")).unwrap())
        .iter()
        .filter_map(|e| e.as_str().map(str::to_string))
        .collect();
    for want in [
        "process ",
        "loaded ",
        "thread ",
        "debug string: repx child: started",
    ] {
        assert!(
            events
                .iter()
                .any(|e| e.starts_with(want) || e.contains(want)),
            "{want}: {events:?}"
        );
    }
}

#[test]
fn int3_breakpoints_stop_are_hidden_and_stepped_over() {
    let mut p = child();
    let at = there(&mut p, mark as *const () as usize);
    let (mut before, mut after) = ([0u8; 8], [0u8; 8]);
    assert!(p.read(at, &mut before));
    p.point(true, 0, at, 1).unwrap();
    assert!(p.read(at, &mut after));
    assert_eq!(before, after, "the int3 is not seen");
    assert_eq!(go(&mut p), Halt::Signal(5));
    assert_eq!(
        p.register("rip").unwrap() as u64,
        at,
        "back on the breakpoint"
    );
    assert_eq!(p.stop_reason(), None);
    // Continuing steps off it, and it stops the second call, on another thread.
    assert_eq!(go(&mut p), Halt::Signal(5));
    assert_eq!(p.register("rip").unwrap() as u64, at);
    p.point(false, 0, at, 1).unwrap();
    let (stops, code, _) = run_out(&mut p);
    assert_eq!(code, 42, "{stops:?}");
    assert_eq!(stops.len(), 1, "only the exception: {stops:?}");
}

#[test]
fn the_trap_flag_steps_one_instruction() {
    let mut p = child();
    let at = there(&mut p, mark as *const () as usize);
    p.point(true, 0, at, 1).unwrap();
    go(&mut p);
    let mut b = [0u8; 16];
    assert!(p.read(at, &mut b));
    let i = repx_core::disasm::decode(Arch::X86_64, &b, at).expect("instruction");
    let sp = p.register("rsp").unwrap();
    p.start_step().unwrap();
    assert_eq!(
        p.wait(Duration::from_secs(30)).unwrap(),
        Some(Halt::Signal(5))
    );
    let rip = p.register("rip").unwrap() as u64;
    let want = match i.flow {
        repx_core::disasm::Flow::Next => Some(i.next()),
        _ => i.target,
    };
    assert_ne!(rip, at);
    if let Some(w) = want {
        assert_eq!(rip, w, "after {i}");
    }
    assert_eq!(
        p.register("rflags").unwrap() & 0x100,
        0,
        "no trap flag left"
    );
    assert!(p.register("rsp").unwrap().abs_diff(sp) <= 0x1000);
    p.point(false, 0, at, 1).unwrap();
    assert_eq!(run_out(&mut p).1, 42);
}

#[test]
fn debug_registers_stop_on_execution_and_writes() {
    let mut p = child();
    let at = there(&mut p, mark as *const () as usize);
    let watched = there(&mut p, &WATCHED as *const AtomicU64 as usize);
    p.point(true, 1, at, 1).unwrap();
    assert_eq!(go(&mut p), Halt::Signal(5));
    assert_eq!(p.register("rip").unwrap() as u64, at);
    let why = p.stop_reason().unwrap_or_default();
    assert!(why.starts_with("hardware breakpoint at"), "{why}");
    assert_ne!(p.register("dr7").unwrap() & 1, 0, "DR7 enables DR0");
    p.point(false, 1, at, 1).unwrap();
    p.point(true, 2, watched, 8).unwrap();
    assert_eq!(go(&mut p), Halt::Signal(5));
    assert_eq!(
        p.stop_reason().as_deref(),
        Some(&*format!("0x{watched:x} was written"))
    );
    let mut v = [0u8; 8];
    assert!(p.read(watched, &mut v));
    assert_eq!(u64::from_le_bytes(v), 0x1234_5678);
    p.point(false, 2, watched, 8).unwrap();
    // Set again, it stops a thread that starts later, and is stepped over.
    p.point(true, 1, at, 1).unwrap();
    assert_eq!(go(&mut p), Halt::Signal(5));
    assert_eq!(p.register("rip").unwrap() as u64, at);
    let stops = run_out(&mut p).0;
    assert!(stops.iter().any(|s| s.contains("0xe0000001")), "{stops:?}");
    assert!(
        stops.iter().any(|s| s.starts_with("hardware breakpoint")),
        "mark(3): {stops:?}"
    );
}

#[test]
fn the_memory_map_is_labelled() {
    let mut p = child();
    let map = p.inspect(&act("regions")).unwrap();
    let rows = rows(&map);
    let has = |f: &dyn Fn(&Json) -> bool| rows.iter().any(f);
    assert!(has(&|r| text(r, "label").ends_with(" .text")
        && text(r, "type") == "image"
        && text(r, "protect") == "r-x"));
    assert!(has(&|r| text(r, "label").starts_with("stack of thread")));
    assert!(has(&|r| text(r, "label") == "PEB"));
    assert!(has(&|r| text(r, "label").starts_with("ntdll.dll")));
    assert_eq!(run_out(&mut p).1, 42);
}

#[test]
fn memory_is_allocated_protected_and_freed() {
    let mut p = child();
    let mut ask = |j: &str| p.inspect(&Json::parse(j).unwrap());
    let a = ask(r#"{"act":"alloc","size":4096,"protect":"rw"}"#).unwrap();
    let addr = crate::session::parse_number(&text(&a, "addr")).unwrap();
    assert!(p.writable(addr));
    p.write(addr, b"repx").unwrap();
    let mut b = [0u8; 4];
    assert!(p.read(addr, &mut b) && &b == b"repx");
    let r = p
        .inspect(
            &Json::parse(&format!(
                r#"{{"act":"protect","addr":"0x{addr:x}","size":4096,"protect":"r"}}"#
            ))
            .unwrap(),
        )
        .unwrap();
    assert_eq!(text(&r, "old"), "rw-");
    assert!(!p.writable(addr));
    // A debugger writes where the program itself can't.
    p.write(addr, b"RE").unwrap();
    assert!(p.read(addr, &mut b) && &b == b"REpx");
    p.inspect(&Json::parse(&format!(r#"{{"act":"free","addr":"0x{addr:x}"}}"#)).unwrap())
        .unwrap();
    assert!(!p.read(addr, &mut b), "freed");
    assert_eq!(run_out(&mut p).1, 42);
}

#[test]
fn hiding_the_debugger_clears_the_peb() {
    let mut p = child();
    let j = p.inspect(&act("hide")).unwrap();
    let r = &rows(&j)[0];
    assert_eq!(r.get("being_debugged").and_then(Json::as_u64), Some(1));
    let peb = crate::session::parse_number(&text(r, "peb")).unwrap();
    let mut b = [9u8; 1];
    assert!(p.read(peb + 2, &mut b));
    assert_eq!(b[0], 0);
    let (_, code, out) = run_out(&mut p);
    assert_eq!(code, 41, "the program saw the debugger: {out}");
    assert!(!out.contains("debugger seen"), "{out}");
}

#[test]
fn handles_are_listed_with_their_types() {
    let mut p = child();
    let j = p.inspect(&act("handles")).unwrap();
    assert!(j.get("count").and_then(Json::as_u64).unwrap_or(0) > 0);
    let rows = rows(&j);
    assert!(j.get("note").is_some() || !rows.is_empty(), "{j}");
    let kinds: Vec<String> = rows.iter().map(|r| text(r, "type")).collect();
    assert!(
        rows.is_empty()
            || kinds
                .iter()
                .any(|k| ["File", "Directory", "Event", "Key"].contains(&k.as_str())),
        "{kinds:?}"
    );
    assert_eq!(run_out(&mut p).1, 42);
}

#[test]
fn seh_on_x64_lists_each_frames_handler() {
    let mut p = child();
    let at = there(&mut p, mark as *const () as usize);
    p.point(true, 0, at, 1).unwrap();
    go(&mut p);
    let j = p.inspect(&act("seh")).unwrap();
    assert_eq!(text(&j, "kind"), "x64");
    let rows = rows(&j);
    assert!(rows.len() >= 4, "{j}");
    assert_eq!(text(&rows[0], "pc"), format!("0x{at:x}"));
    assert!(
        rows.iter()
            .any(|r| r.get("handler").is_some_and(|h| !matches!(h, Json::Null))),
        "some frame has a handler: {j}"
    );
    assert!(
        rows.iter().any(|r| text(r, "at").starts_with("ntdll.dll+")),
        "unwound into ntdll: {j}"
    );
    p.point(false, 0, at, 1).unwrap();
    assert_eq!(run_out(&mut p).1, 42);
}

#[test]
fn exceptions_are_passed_on_or_swallowed() {
    for swallow in [false, true] {
        let mut p = child();
        loop {
            let h = go(&mut p);
            let why = p.stop_reason().unwrap_or_default();
            if why.contains("0xe0000001") {
                assert_eq!(h, Halt::Signal(6));
                assert!(why.starts_with("first-chance"), "{why}");
                break;
            }
            assert!(
                !matches!(h, Halt::Exited(_)),
                "never stopped at the exception"
            );
        }
        if swallow {
            p.inspect(&act("swallow")).unwrap();
        }
        let (_, code, out) = run_out(&mut p);
        assert_eq!(code, 42);
        let want = if swallow {
            "repx child: exception swallowed"
        } else {
            "repx child: handler ran"
        };
        assert!(out.contains(want), "{want}: {out}");
    }
}

#[test]
fn attaching_pausing_and_detaching() {
    let mut c = std::process::Command::new(exe())
        .args(args("windows_waiting_program", WAITING))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("start");
    let mut line = String::new();
    let mut out = std::io::BufReader::new(c.stdout.take().expect("stdout"));
    while !line.contains("ready") {
        line.clear();
        assert!(out.read_line(&mut line).unwrap() > 0, "it said nothing");
    }
    let mut p = Process::attach(c.id()).expect("attach");
    assert_eq!(p.id(), c.id());
    assert!(!p.threads().is_empty());
    assert!(p
        .modules()
        .iter()
        .any(|m| short(&m.path).eq_ignore_ascii_case("ntdll.dll")));
    let base = p.program_base().unwrap();
    let mut mz = [0u8; 2];
    assert!(p.read(base, &mut mz) && &mz == b"MZ");
    // Running, it can be paused.
    p.start_continue().unwrap();
    assert_eq!(
        p.wait(Duration::from_millis(300)).unwrap(),
        None,
        "still waiting"
    );
    p.interrupt().unwrap();
    assert_eq!(
        p.wait(Duration::from_secs(30)).unwrap(),
        Some(Halt::Signal(2))
    );
    // A breakpoint left behind would end it when its input ends.
    let at = there(&mut p, mark as *const () as usize);
    let watched = there(&mut p, &WATCHED as *const AtomicU64 as usize);
    p.point(true, 0, at, 1).unwrap();
    p.point(true, 2, watched, 8).unwrap();
    drop(p);
    assert!(c.try_wait().unwrap().is_none(), "detached, it runs on");
    drop(c.stdin.take());
    assert_eq!(c.wait().unwrap().code(), Some(7), "no int3 was left");
}
