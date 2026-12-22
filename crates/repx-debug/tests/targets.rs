//! A session drives any [`Target`]: here a scripted one, on every system.

use repx_core::{analysis::Analysis, image::Image, Arch, Json};
use repx_debug::target::{Halt, Module, Target};
use repx_debug::{Session, Status};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const FILE_BASE: u64 = 0x1_4000_0000;
/// Loaded elsewhere, as Windows does with address randomisation.
const BASE: u64 = 0x1_4001_0000;
const STACK: u64 = 0x7000_0000;

/// push rbp; mov rbp, rsp; call +5; xor eax, eax; pop rbp; ret; nop;
/// mov eax, 7; ret.
const CODE: &[u8] = &[
    0x55, 0x48, 0x89, 0xe5, 0xe8, 0x05, 0, 0, 0, 0x31, 0xc0, 0x5d, 0xc3, 0x90, 0xb8, 7, 0, 0, 0,
    0xc3,
];

/// A minimal PE32+ whose .text holds CODE at its entry point.
fn program() -> Vec<u8> {
    let mut b = vec![0u8; 0x600];
    b[..2].copy_from_slice(b"MZ");
    b[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    b[0x80..0x84].copy_from_slice(b"PE\0\0");
    let coff = 0x84;
    b[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    b[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    b[coff + 16..coff + 18].copy_from_slice(&0xf0u16.to_le_bytes());
    let opt = coff + 20;
    b[opt..opt + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    b[opt + 16..opt + 20].copy_from_slice(&0x1000u32.to_le_bytes());
    b[opt + 24..opt + 32].copy_from_slice(&FILE_BASE.to_le_bytes());
    b[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes());
    b[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
    let s = opt + 0xf0;
    b[s..s + 5].copy_from_slice(b".text");
    b[s + 8..s + 12].copy_from_slice(&0x200u32.to_le_bytes());
    b[s + 12..s + 16].copy_from_slice(&0x1000u32.to_le_bytes());
    b[s + 16..s + 20].copy_from_slice(&0x200u32.to_le_bytes());
    b[s + 20..s + 24].copy_from_slice(&0x400u32.to_le_bytes());
    b[s + 36..s + 40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    b[0x400..0x400 + CODE.len()].copy_from_slice(CODE);
    b
}

fn page(start: &[u8]) -> Vec<u8> {
    let mut p = start.to_vec();
    p.resize(0x1000, 0);
    p
}

/// What the scripted process was asked to do.
#[derive(Default)]
struct Log {
    points: Vec<(bool, u8, u64, u8)>,
    finished: bool,
}

/// A process that exists only in this test.
struct Scripted {
    regs: Vec<(String, u64)>,
    memory: Vec<(u64, Vec<u8>)>,
    breaks: Vec<u64>,
    watch: Option<u64>,
    running: bool,
    stepping: bool,
    reason: Option<String>,
    output: String,
    log: Arc<Mutex<Log>>,
}

impl Scripted {
    fn new(log: Arc<Mutex<Log>>) -> Scripted {
        let mut regs: Vec<(String, u64)> = [
            "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11",
            "r12", "r13", "r14", "r15",
        ]
        .iter()
        .map(|n| (n.to_string(), 0))
        .collect();
        regs.push(("rip".into(), BASE + 0x1000));
        regs.push(("rflags".into(), 0x202));
        let mut s = Scripted {
            regs,
            // Whole pages, as a process has them.
            memory: vec![(BASE + 0x1000, page(CODE)), (STACK, page(&[]))],
            breaks: vec![],
            watch: None,
            running: false,
            stepping: false,
            reason: None,
            output: "hello from the program\n".into(),
            log,
        };
        s.put("rsp", STACK + 0x800);
        // Inside the module, outside anything the file maps.
        s.put("rbx", BASE + 0x1f00);
        s
    }

    fn get(&self, n: &str) -> u64 {
        self.regs.iter().find(|r| r.0 == n).map_or(0, |r| r.1)
    }

    fn put(&mut self, n: &str, v: u64) -> bool {
        match self.regs.iter_mut().find(|r| r.0 == n) {
            Some(r) => {
                r.1 = v;
                true
            }
            None => false,
        }
    }
}

impl Target for Scripted {
    fn arch(&self) -> Arch {
        Arch::X86_64
    }
    fn known_as(&self, name: &str) -> String {
        name.into()
    }
    fn has(&self, name: &str) -> bool {
        self.regs.iter().any(|r| r.0 == name)
    }
    fn register(&mut self, name: &str) -> Result<u128, String> {
        Ok(self.get(name) as u128)
    }
    fn set_register(&mut self, name: &str, v: u64) -> Result<(), String> {
        if self.put(name, v) {
            Ok(())
        } else {
            Err(format!("no register {name}"))
        }
    }
    fn read(&mut self, at: u64, out: &mut [u8]) -> bool {
        let n = out.len() as u64;
        match self
            .memory
            .iter()
            .find(|(s, b)| at >= *s && at + n <= s + b.len() as u64)
        {
            Some((s, b)) => {
                out.copy_from_slice(&b[(at - s) as usize..(at - s + n) as usize]);
                true
            }
            None => false,
        }
    }
    fn write(&mut self, at: u64, b: &[u8]) -> Result<(), String> {
        let n = b.len() as u64;
        let (s, m) = self
            .memory
            .iter_mut()
            .find(|(s, m)| at >= *s && at + n <= s + m.len() as u64)
            .ok_or("unmapped")?;
        m[(at - *s) as usize..(at - *s + n) as usize].copy_from_slice(b);
        Ok(())
    }
    fn writable(&mut self, at: u64) -> bool {
        (STACK..STACK + 0x1000).contains(&at)
    }
    fn point(&mut self, set: bool, kind: u8, at: u64, size: u8) -> Result<(), String> {
        self.log.lock().unwrap().points.push((set, kind, at, size));
        match (kind, set) {
            (0, true) => self.breaks.push(at),
            (0, false) => self.breaks.retain(|b| *b != at),
            (_, true) => self.watch = Some(at),
            (_, false) => self.watch = None,
        }
        Ok(())
    }
    fn start_step(&mut self) -> Result<(), String> {
        (self.running, self.stepping) = (true, true);
        Ok(())
    }
    fn start_continue(&mut self) -> Result<(), String> {
        self.running = true;
        Ok(())
    }
    fn wait(&mut self, _: Duration) -> Result<Option<Halt>, String> {
        if !std::mem::take(&mut self.running) {
            return Ok(None);
        }
        let pc = self.get("rip");
        if std::mem::take(&mut self.stepping) {
            let mut b = [0u8; 15];
            let n = (1..=15)
                .rev()
                .find(|&n| self.read(pc, &mut b[..n]))
                .unwrap_or(0);
            let i = repx_core::disasm::decode(Arch::X86_64, &b[..n], pc).ok_or("no code")?;
            self.put("rip", i.next());
            return Ok(Some(Halt::Signal(5)));
        }
        if let Some(w) = self.watch {
            self.reason = Some(format!("0x{w:x} was written"));
            return Ok(Some(Halt::Signal(5)));
        }
        if let Some(b) = self.breaks.iter().copied().find(|b| *b != pc) {
            self.put("rip", b);
            return Ok(Some(Halt::Signal(5)));
        }
        Ok(Some(Halt::Exited(3)))
    }
    fn interrupt(&mut self) -> Result<(), String> {
        Ok(())
    }
    fn take_output(&mut self) -> String {
        std::mem::take(&mut self.output)
    }
    fn threads(&mut self) -> Vec<u64> {
        vec![0x10, 0x14]
    }
    fn modules(&mut self) -> Vec<Module> {
        vec![Module {
            base: BASE,
            path: r"C:\fake\prog.exe".into(),
            ranges: vec![(BASE, 0x2000)],
        }]
    }
    fn program_base(&mut self) -> Option<u64> {
        Some(BASE)
    }
    fn stop_reason(&mut self) -> Option<String> {
        self.reason.take()
    }
    fn inspect(&mut self, r: &Json) -> Result<Json, String> {
        let act = r
            .get("act")
            .and_then(Json::as_str)
            .unwrap_or("")
            .to_string();
        Ok(Json::Object(vec![
            ("act".into(), Json::str(act.clone())),
            ("detached".into(), Json::Bool(act == "detach")),
            ("rows".into(), Json::Array(vec![Json::str("a row")])),
        ]))
    }
    fn finish(&mut self) {
        self.log.lock().unwrap().finished = true;
    }
}

impl Drop for Scripted {
    fn drop(&mut self) {
        self.finish();
    }
}

fn settle(s: &mut Session) {
    while s.status == Status::Running {
        s.poll().expect("poll");
    }
}

fn act(a: &Analysis, s: &mut Session, j: &str) -> Json {
    s.request(a, &Json::parse(j).unwrap()).expect(j)
}

#[test]
fn a_session_drives_any_target() {
    let a = Analysis::run(Image::load(&program()).expect("image"));
    let log = Arc::new(Mutex::new(Log::default()));
    let mut s = Session::live(&a, Box::new(Scripted::new(log.clone()))).expect("live");
    assert_eq!(s.mode(), "live");
    // A Windows program moved by ASLR: its file addresses are shown.
    assert_eq!(s.pc(), FILE_BASE + 0x1000, "where the target was loaded");
    let callee = FILE_BASE + 0x100e;
    assert!(s.toggle_breakpoint(callee).unwrap());
    assert_eq!(
        log.lock().unwrap().points,
        vec![(true, 0, BASE + 0x100e, 1)]
    );
    s.go().unwrap();
    settle(&mut s);
    assert_eq!((s.pc(), &*s.reason), (callee, "breakpoint"));
    let state = s.state(&a);
    assert!(
        state.get("output").and_then(Json::as_str) == Some("hello from the program\n"),
        "{state}"
    );
    // A value in the module but outside the file is named by the module,
    // whose path has Windows' separators.
    let rbx = state
        .get("registers")
        .and_then(Json::as_array)
        .and_then(|r| {
            r.iter()
                .find(|r| r.get("name").and_then(Json::as_str) == Some("rbx"))
        })
        .and_then(|r| r.get("note"))
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    assert_eq!(rbx, "prog.exe+0x1f00");
    // `mov eax, 7` is worked out here, then written back before going on.
    s.step().unwrap();
    assert_eq!((s.pc(), s.registers().0[0]), (callee + 5, 7));
    s.set_register("rcx", 0x55).unwrap();
    // Changing a register first wrote the worked-out step to the target.
    assert_eq!(s.registers().0[..2], [7, 0x55]);
    let mem = act(
        &a,
        &mut s,
        &format!(r#"{{"act":"memory","addr":"0x{STACK:x}","len":32}}"#),
    );
    assert_eq!(
        mem.get("rows").and_then(Json::as_array).map(<[Json]>::len),
        Some(2)
    );
    let threads = act(&a, &mut s, r#"{"act":"threads"}"#);
    assert_eq!(
        threads
            .get("rows")
            .and_then(Json::as_array)
            .map(<[Json]>::len),
        Some(2)
    );
    let modules = act(&a, &mut s, r#"{"act":"modules"}"#);
    assert!(
        modules.to_string().contains(r#"C:\\fake\\prog.exe"#),
        "{modules}"
    );
    // A watchpoint's stop is told in the target's words.
    s.watch(STACK + 0x10, 8, false).unwrap();
    s.go().unwrap();
    settle(&mut s);
    assert_eq!(s.reason, format!("0x{:x} was written", STACK + 0x10));
    // Views only some targets have go to the target as they are.
    let regions = act(&a, &mut s, r#"{"act":"regions"}"#);
    assert_eq!(regions.get("act").and_then(Json::as_str), Some("regions"));
    let detached = act(&a, &mut s, r#"{"act":"detach"}"#);
    assert!(matches!(detached.get("detached"), Some(Json::Bool(true))));
    assert_eq!(s.status, Status::Ended);
    drop(s);
    assert!(log.lock().unwrap().finished, "the target is let go");
}

#[test]
fn views_need_a_live_process() {
    let a = Analysis::run(Image::load(&program()).expect("image"));
    let mut s = Session::emulate(&a, FILE_BASE + 0x100e, &[]);
    let e = s
        .request(&a, &Json::parse(r#"{"act":"handles"}"#).unwrap())
        .unwrap_err();
    assert!(
        e.contains("live process") || e.contains("start the program"),
        "{e}"
    );
    // Elsewhere than Windows, attaching says what to do instead.
    if !cfg!(windows) {
        let e = repx_debug::target::attach(1).err().unwrap_or_default();
        assert!(e.contains("--connect"), "{e}");
    }
}
