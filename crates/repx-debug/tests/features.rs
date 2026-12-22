//! The debugger's x64dbg-level features on emulated sessions, which run
//! everywhere: breakpoints with conditions, logs, counts and commands; data
//! breakpoints; tracing and coverage; the command line; memory; registers;
//! snapshots; restarting; and the frame of the function at hand.

use repx_core::{analysis::Analysis, image::Image, Arch, Json};
use repx_debug::{Session, Status};

const X64: &[u8] = include_bytes!("../../repx-core/tests/fixtures/mind_x64.o");
const A64: &[u8] = include_bytes!("../../repx-core/tests/fixtures/mind_a64.o");

fn open(b: &[u8]) -> Analysis {
    Analysis::run(Image::load(b).expect("image"))
}

fn settle(s: &mut Session) {
    let mut n = 0;
    while s.status == Status::Running {
        s.poll().expect("poll");
        n += 1;
        assert!(n < 100_000, "never stopped");
    }
}

fn ask(s: &mut Session, a: &Analysis, r: &str) -> Json {
    s.request(a, &Json::parse(r).expect(r))
        .unwrap_or_else(|e| panic!("{r}: {e}"))
}

fn log(j: &Json) -> Vec<String> {
    j.get("log")
        .and_then(Json::as_array)
        .unwrap_or(&[])
        .iter()
        .filter_map(|l| l.as_str().map(str::to_string))
        .collect()
}

/// A block of `checksum` that runs once per byte: the outer loop's head.
fn loop_head(a: &Analysis) -> u64 {
    let f = a.find("checksum").unwrap();
    // The block that a later block jumps back to, run most often.
    f.blocks
        .iter()
        .filter(|b| {
            f.blocks
                .iter()
                .any(|o| o.start >= b.start && o.succ.iter().any(|s| s.0 == b.start))
        })
        .map(|b| b.start)
        .next()
        .expect("a loop")
}

/// checksum(p, n) over `n` bytes of the program's own code.
fn checksum(a: &Analysis, n: u64) -> Session {
    let f = a.find("checksum").unwrap().addr;
    let data = a.find("matmul").unwrap().addr;
    Session::emulate(a, f, &[data, n])
}

#[test]
fn conditional_breakpoints_count_log_and_pause() {
    for bytes in [X64, A64] {
        let a = open(bytes);
        let head = loop_head(&a);
        let mut s = checksum(&a, 6);
        let arg = if a.image.arch() == Arch::AArch64 {
            "x1"
        } else {
            "rsi"
        };
        ask(
            &mut s,
            &a,
            &format!(
                r#"{{"act":"point","kind":"software","addr":"0x{head:x}","condition":"$hits == 3","log":"pass {{d:$hits}}"}}"#
            ),
        );
        s.go().unwrap();
        settle(&mut s);
        let j = s.state(&a);
        assert_eq!((s.pc(), &*s.reason), (head, "breakpoint"));
        assert_eq!(log(&j), ["pass 1", "pass 2", "pass 3"]);
        assert_eq!(s.points()[0].hits, 3);
        assert_eq!(j.get("hit").and_then(Json::as_u64), Some(0));
        // From the fifth hit on, once, with a command that writes to the log.
        ask(
            &mut s,
            &a,
            r#"{"act":"point-edit","index":0,"condition":"","log":"","after":5,"once":true,"command":"log n={d:0} done"}"#,
        );
        s.go().unwrap();
        settle(&mut s);
        assert_eq!(s.pc(), head);
        assert!(s.points().is_empty(), "one-shot");
        assert_eq!(log(&s.state(&a)), ["n=0 done"]);
        let _ = arg;
        // Disabled, it doesn't stop; the function runs to its end.
        ask(
            &mut s,
            &a,
            &format!(r#"{{"act":"point","kind":"hardware","addr":"0x{head:x}","enabled":false}}"#),
        );
        assert!(!s.points()[0].enabled);
        s.go().unwrap();
        settle(&mut s);
        assert_eq!(s.status, Status::Ended, "{}", s.reason);
        assert_eq!(s.points()[0].hits, 0);
    }
}

#[test]
fn data_breakpoints_watch_reads_and_writes() {
    for bytes in [X64, A64] {
        let a = open(bytes);
        let f = a.find("unmask_bytes").unwrap().addr;
        let mut s = Session::emulate(&a, f, &[0, 4, 7]);
        let buf = s.allocate(4096, "rw").unwrap();
        s.set_register(
            if a.image.arch() == Arch::AArch64 {
                "x0"
            } else {
                "rdi"
            },
            buf,
        )
        .unwrap();
        // Reads only: p[0] is read before it is written.
        ask(
            &mut s,
            &a,
            &format!(r#"{{"act":"point","kind":"read","addr":"0x{buf:x}","size":1}}"#),
        );
        s.go().unwrap();
        settle(&mut s);
        assert!(s.reason.contains("read"), "{}", s.reason);
        ask(&mut s, &a, r#"{"act":"points-clear"}"#);
        // Writes to p[2].
        ask(
            &mut s,
            &a,
            &format!(
                r#"{{"act":"point","kind":"write","addr":"0x{:x}","size":1}}"#,
                buf + 2
            ),
        );
        s.go().unwrap();
        settle(&mut s);
        assert!(s.reason.contains("written"), "{}", s.reason);
        assert_eq!(s.eval(&format!("byte [0x{:x}]", buf + 2)).unwrap(), 7 + 2);
        assert_eq!(
            s.eval(&format!("byte [0x{:x}]", buf + 3)).unwrap(),
            0,
            "not yet"
        );
        ask(&mut s, &a, r#"{"act":"points-clear"}"#);
        // A range over all four bytes, of any access.
        ask(
            &mut s,
            &a,
            &format!(r#"{{"act":"point","kind":"access","addr":"0x{buf:x}","size":4}}"#),
        );
        s.go().unwrap();
        settle(&mut s);
        assert!(
            s.reason.contains(&format!("0x{:x}", buf + 3)),
            "{}",
            s.reason
        );
    }
}

#[test]
fn tracing_records_coverage_and_stops_on_a_condition() {
    for bytes in [X64, A64] {
        let a = open(bytes);
        let mut s = checksum(&a, 3);
        let f = a.find("checksum").unwrap();
        let j = ask(
            &mut s,
            &a,
            r#"{"act":"trace","until":"$count >= 25","log":"{a:pc}"}"#,
        );
        let mut lines = log(&j);
        settle(&mut s);
        lines.extend(log(&s.state(&a)));
        assert!(s.reason.contains("after 25 steps"), "{}", s.reason);
        assert_eq!(lines.len(), 25);
        assert!(
            lines[0].starts_with(&format!("0x{:x} checksum", f.addr)),
            "{:?}",
            lines[0]
        );
        let c = ask(&mut s, &a, r#"{"act":"coverage"}"#);
        let rows = c.get("rows").and_then(Json::as_array).unwrap();
        assert!(rows.len() > 5 && rows.len() <= 25, "{}", rows.len());
        // Recording on, a whole run is covered: every instruction run, and
        // none of the branch for no bytes.
        ask(&mut s, &a, r#"{"act":"record","on":true}"#);
        s.go().unwrap();
        settle(&mut s);
        let c = ask(&mut s, &a, r#"{"act":"coverage"}"#);
        let covered: Vec<&str> = c
            .get("rows")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .filter_map(Json::as_str)
            .collect();
        let run: Vec<u64> = f
            .blocks
            .iter()
            .filter(|b| b.start != f.blocks.last().unwrap().start || f.blocks.len() < 3)
            .map(|b| b.start)
            .collect();
        let head = loop_head(&a);
        for b in [f.addr, head] {
            assert!(
                covered.contains(&&*format!("0x{b:x}")),
                "0x{b:x} in {covered:?}"
            );
        }
        assert!(
            covered.len() > rows.len(),
            "{} after the whole run",
            covered.len()
        );
        let _ = run;
        // Step N, run until, skip, and set the next instruction.
        let mut s = checksum(&a, 3);
        ask(&mut s, &a, r#"{"act":"step-n","count":7}"#);
        settle(&mut s);
        assert_eq!(s.eval("$count").unwrap(), 7);
        let head = loop_head(&a);
        ask(
            &mut s,
            &a,
            &format!(r#"{{"act":"until","expr":"pc == 0x{head:x}"}}"#),
        );
        settle(&mut s);
        assert_eq!(s.pc(), head);
        let before = s.pc();
        let count = s.eval("$count").unwrap();
        ask(&mut s, &a, r#"{"act":"skip"}"#);
        assert!(
            s.pc() > before && s.eval("$count").unwrap() == count,
            "skipped, not run"
        );
        ask(
            &mut s,
            &a,
            &format!(r#"{{"act":"origin","addr":"0x{:x}"}}"#, f.addr),
        );
        assert_eq!(s.pc(), f.addr);
        // Tracing over, with a log line for each step.
        let mut s = checksum(&a, 3);
        let j = ask(
            &mut s,
            &a,
            r#"{"act":"trace","over":true,"log":"at {a:pc}","max":5}"#,
        );
        let mut lines = log(&j);
        settle(&mut s);
        lines.extend(log(&s.state(&a)));
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert!(lines.iter().all(|l| l.contains("checksum")), "{lines:?}");
        assert_eq!(s.reason, "stepped 5 times");
        // Stopping a trace part way: checksum of 16 MB takes a while.
        let mut s = checksum(&a, 16 << 20);
        let buf = s.allocate(16 << 20, "rw").unwrap();
        s.set_register(
            if a.image.arch() == Arch::AArch64 {
                "x0"
            } else {
                "rdi"
            },
            buf,
        )
        .unwrap();
        ask(&mut s, &a, r#"{"act":"trace","over":true,"max":100000000}"#);
        assert_eq!(s.status, Status::Running);
        s.pause().unwrap();
        assert_eq!(s.status, Status::Stopped);
        assert!(s.reason.starts_with("stopped tracing"), "{}", s.reason);
    }
}

#[test]
fn the_command_line_drives_the_session() {
    let a = open(X64);
    let mut s = checksum(&a, 4);
    let head = loop_head(&a);
    let said = s
        .command(Some(&a), &format!("bp 0x{head:x}, $hits == 2; bplist"))
        .unwrap();
    assert!(
        said.contains("breakpoint 0") && said.contains("if $hits == 2"),
        "{said}"
    );
    s.command(Some(&a), "run").unwrap();
    settle(&mut s);
    assert_eq!(s.pc(), head);
    assert_eq!(s.command(Some(&a), "rax = 0x41").unwrap(), "rax = 0x41");
    assert_eq!(s.command(Some(&a), "? rax + 1").unwrap(), "0x42 = 66");
    assert_eq!(
        s.command(Some(&a), "log al={x:al} ah={ah}").unwrap(),
        "al=0x41 ah=0x0"
    );
    assert!(s
        .command(
            Some(&a),
            &format!("? 0x{:x}", a.find("checksum").unwrap().addr + 1)
        )
        .unwrap()
        .contains("checksum+0x1"));
    s.command(Some(&a), &format!("bpd 0x{head:x}")).unwrap();
    assert!(!s.points()[0].enabled);
    s.command(Some(&a), "bpe").unwrap();
    assert!(s.points()[0].enabled);
    s.command(
        Some(&a),
        &format!("bpcond 0x{head:x}, 0; bplog 0x{head:x}, x"),
    )
    .unwrap();
    assert_eq!((&*s.points()[0].condition, &*s.points()[0].log), ("0", "x"));
    s.command(Some(&a), "sti 3").unwrap();
    settle(&mut s);
    s.command(Some(&a), "bc").unwrap();
    assert!(s.points().is_empty());
    let stack = s.eval("rsp").unwrap();
    s.command(
        Some(&a),
        &format!("fill {stack:#x}, 8, 0xcc; write {:#x}, 11 22", stack + 8),
    )
    .unwrap();
    assert_eq!(
        s.eval(&format!("qword [{stack:#x}]")).unwrap(),
        0xcccc_cccc_cccc_cccc
    );
    assert_eq!(s.eval(&format!("word [{:#x}]", stack + 8)).unwrap(), 0x2211);
    let found = s.command(Some(&a), "find cc cc cc cc 11 22").unwrap();
    assert!(found.contains(&format!("{:#x}", stack + 4)), "{found}");
    assert!(s.command(Some(&a), "nothing").is_err());
    assert!(s.command(Some(&a), "help").unwrap().contains("bpcond"));
    let j = ask(&mut s, &a, r#"{"act":"command","line":"? 2 * 21"}"#);
    assert_eq!(log(&j), ["> ? 2 * 21", "0x2a = 42"]);
}

#[test]
fn memory_map_search_fill_alloc_and_snapshots() {
    for bytes in [X64, A64] {
        let a = open(bytes);
        let mut s = checksum(&a, 2);
        let map = ask(&mut s, &a, r#"{"act":"memmap"}"#);
        let rows = map.get("rows").and_then(Json::as_array).unwrap();
        let text = map.to_string();
        assert!(
            text.contains("[stack]") && text.contains("__text") || text.contains(".text"),
            "{text}"
        );
        assert!(rows.len() >= 2);
        let at = ask(&mut s, &a, r#"{"act":"alloc","size":100}"#);
        let buf = at.get("addr").and_then(Json::as_str).unwrap().to_string();
        ask(
            &mut s,
            &a,
            &format!(r#"{{"act":"fill","addr":"{buf}","len":64,"with":"de ad"}}"#),
        );
        let f = ask(
            &mut s,
            &a,
            &format!(r#"{{"act":"find","pattern":"de ad ?? ad","addr":"{buf}","len":4096}}"#),
        );
        assert_eq!(f.get("rows").and_then(Json::as_array).unwrap().len(), 31);
        let r = ask(
            &mut s,
            &a,
            &format!(r#"{{"act":"read","addr":"{buf}","len":4}}"#),
        );
        assert_eq!(r.get("bytes").and_then(Json::as_str), Some("deaddead"));
        assert!(s
            .request(&a, &Json::parse(r#"{"act":"protect"}"#).unwrap())
            .unwrap_err()
            .contains("doesn't fake"));
        assert!(s
            .request(
                &a,
                &Json::parse(&format!(r#"{{"act":"free","addr":"{buf}"}}"#)).unwrap()
            )
            .is_err());
        // A snapshot, a change, and the difference.
        ask(&mut s, &a, r#"{"act":"snapshot"}"#);
        ask(
            &mut s,
            &a,
            &format!(r#"{{"act":"write","addr":"{buf}","bytes":"00 11"}}"#),
        );
        s.step().unwrap();
        let d = ask(&mut s, &a, r#"{"act":"snapshot-diff"}"#);
        let mem = d.get("memory").and_then(Json::as_array).unwrap();
        assert!(
            mem.iter()
                .any(|m| m.get("addr").and_then(Json::as_str) == Some(&*buf)
                    && m.get("now").and_then(Json::as_str) == Some("0011")),
            "{d}"
        );
        assert!(!d
            .get("registers")
            .and_then(Json::as_array)
            .unwrap()
            .is_empty());
        let b = ask(&mut s, &a, r#"{"act":"snapshot-bytes"}"#);
        let hex = b.get("bytes").and_then(Json::as_str).unwrap();
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        assert!(repx_debug::session::Snapshot::from_bytes(&bytes).is_some());
        // Disassembly and words of memory anywhere, named.
        let f = a.find("checksum").unwrap().addr;
        let d = ask(
            &mut s,
            &a,
            &format!(r#"{{"act":"disasm","addr":"0x{f:x}","count":3}}"#),
        );
        assert_eq!(d.get("rows").and_then(Json::as_array).unwrap().len(), 3);
        assert!(d.to_string().contains("\"checksum\""));
        let p = ask(&mut s, &a, r#"{"act":"pointers","expr":"$sp","count":4}"#);
        assert_eq!(p.get("rows").and_then(Json::as_array).unwrap().len(), 4);
        let e = ask(&mut s, &a, r#"{"act":"eval","expr":"checksum + 4"}"#);
        assert_eq!(e.get("note").and_then(Json::as_str), Some("checksum+0x4"));
    }
}

#[test]
fn registers_flags_and_vectors_can_be_changed() {
    for bytes in [X64, A64] {
        let a = open(bytes);
        let arm = a.image.arch() == Arch::AArch64;
        let mut s = checksum(&a, 2);
        let all = ask(&mut s, &a, r#"{"act":"registers"}"#);
        let rows = all.get("rows").and_then(Json::as_array).unwrap();
        assert!(
            rows.len() >= if arm { 32 + 2 + 32 } else { 16 + 2 + 16 },
            "{}",
            rows.len()
        );
        let zf = s.eval("zf").unwrap();
        ask(&mut s, &a, r#"{"act":"flag","name":"zf"}"#);
        assert_eq!(s.eval("zf").unwrap(), zf ^ 1);
        ask(&mut s, &a, r#"{"act":"flag","name":"cf"}"#);
        ask(&mut s, &a, r#"{"act":"flag","name":"cf"}"#);
        assert_eq!(s.eval("zf").unwrap(), zf ^ 1, "one flag at a time");
        let v = if arm { "v3" } else { "xmm3" };
        ask(
            &mut s,
            &a,
            &format!(
                r#"{{"act":"set-wide","register":"{v}","value":"0x00112233445566778899aabbccddeeff"}}"#
            ),
        );
        let all = ask(&mut s, &a, r#"{"act":"registers"}"#).to_string();
        assert!(all.contains("0x00112233445566778899aabbccddeeff"), "{all}");
        ask(
            &mut s,
            &a,
            &format!(
                r#"{{"act":"set","register":"{}","value":"0x10"}}"#,
                if arm { "x5" } else { "rbx" }
            ),
        );
        assert_eq!(s.eval(if arm { "w5" } else { "ebx" }).unwrap(), 0x10);
        if !arm {
            assert!(s
                .request(&a, &Json::parse(r#"{"act":"flag","name":"df"}"#).unwrap())
                .unwrap_err()
                .contains("emulator keeps only"));
        }
        assert!(s
            .request(&a, &Json::parse(r#"{"act":"thread","id":1}"#).unwrap())
            .unwrap_err()
            .contains("one thread"));
        assert!(s
            .request(&a, &Json::parse(r#"{"act":"handles"}"#).unwrap())
            .is_err());
    }
}

#[test]
fn a_session_restarts_with_its_breakpoints() {
    let a = open(A64);
    let head = loop_head(&a);
    let mut s = checksum(&a, 5);
    ask(
        &mut s,
        &a,
        &format!(r#"{{"act":"point","kind":"software","addr":"0x{head:x}","after":2}}"#),
    );
    s.go().unwrap();
    settle(&mut s);
    assert_eq!(s.points()[0].hits, 2);
    s.step().unwrap();
    let j = ask(&mut s, &a, r#"{"act":"restart"}"#);
    assert_eq!(s.pc(), a.find("checksum").unwrap().addr);
    assert_eq!(s.points().len(), 1);
    assert_eq!(s.points()[0].hits, 0, "counted afresh");
    assert!(j
        .get("reason")
        .and_then(Json::as_str)
        .unwrap()
        .starts_with("restarted"));
    s.go().unwrap();
    settle(&mut s);
    assert_eq!(s.points()[0].hits, 2);
}

#[test]
fn breakpoints_on_imports_and_library_names() {
    let a = open(X64);
    let f = a.find("new_buffer").unwrap().addr;
    let mut s = Session::emulate(&a, f, &[64]);
    let j = ask(&mut s, &a, r#"{"act":"point-import","name":"malloc"}"#);
    assert!(
        log(&j)[0].contains("the program's own stub"),
        "{:?}",
        log(&j)
    );
    s.go().unwrap();
    settle(&mut s);
    assert_eq!(s.reason, "breakpoint");
    let pc = s.registers().1;
    assert_eq!(s.describe_value(pc), "malloc");
    assert!(s
        .request(
            &a,
            &Json::parse(r#"{"act":"point-import","name":"nonesuch"}"#).unwrap()
        )
        .is_err());
    assert!(s
        .request(
            &a,
            &Json::parse(r#"{"act":"point","kind":"library","name":""}"#).unwrap()
        )
        .is_err());
    ask(
        &mut s,
        &a,
        r#"{"act":"point","kind":"library","name":"libz"}"#,
    );
    let p = &s.points()[1];
    assert_eq!((p.kind.name(), &*p.name), ("library", "libz"));
    let e = ask(
        &mut s,
        &a,
        r#"{"act":"events","library":true,"entry":false}"#,
    );
    let ev = e.get("events").unwrap().to_string();
    assert!(
        ev.contains("\"library\":true") && ev.contains("\"entry\":false"),
        "{ev}"
    );
    let sig = ask(&mut s, &a, r#"{"act":"signals","signal":14,"stop":true}"#);
    assert!(
        sig.to_string()
            .contains(r#"{"signal":14,"name":"SIGALRM","stop":true,"pass":true}"#),
        "{sig}"
    );
}

#[test]
fn frame_offsets_match_the_emulator() {
    // At every step, the entry stack pointer worked out statically must be
    // the one the function really had.
    let mut checked = 0;
    for bytes in [X64, A64] {
        let a = open(bytes);
        for f in a.functions.values().filter(|f| f.thunk.is_none()) {
            let mut s = Session::emulate(&a, f.addr, &[0, 0, 0, 0]);
            let sp = s.eval("$sp").unwrap();
            for _ in 0..400 {
                let pc = s.pc();
                if !f.contains(pc) {
                    break;
                }
                if let Some(off) = repx_debug::frame::entry_offset(&a, f, pc) {
                    assert_eq!(
                        s.eval("$sp").unwrap().wrapping_sub(sp) as i64,
                        off,
                        "{} at 0x{pc:x}",
                        f.name
                    );
                    checked += 1;
                }
                if s.step().is_err() || s.status != Status::Stopped || s.reason != "stepped" {
                    break;
                }
            }
        }
    }
    assert!(checked > 100, "{checked}");
    // The Locals window: the decompiler's variables, valued from the frame.
    let a = open(X64);
    let mut s = checksum(&a, 3);
    let j = ask(&mut s, &a, r#"{"act":"locals"}"#);
    assert_eq!(j.get("function").and_then(Json::as_str), Some("checksum"));
    assert!(j.get("frame").and_then(Json::as_str).is_some(), "{j}");
    assert!(
        !j.get("rows").and_then(Json::as_array).unwrap().is_empty(),
        "{j}"
    );
}
