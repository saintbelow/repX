//! `repx debug`: the debugger at a prompt, or driven by a script on stdin.

use crate::{design, native_cmd, Args};
use repx_core::analysis::Analysis;
use repx_core::{decompile, disasm, Json};
use repx_debug::session::parse_number;
use repx_debug::{Session, Status};
use std::io::{BufRead, IsTerminal, Write};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);

/// Ctrl-C stops the program being debugged; a second one, with nothing
/// running, ends repX.
#[cfg(unix)]
fn catch_interrupts() {
    extern "C" {
        fn signal(signum: i32, handler: usize) -> usize;
        fn _exit(code: i32) -> !;
    }
    extern "C" fn on_interrupt(_: i32) {
        if INTERRUPTED.swap(true, Ordering::SeqCst) {
            // SAFETY: _exit is async-signal-safe.
            unsafe { _exit(130) }
        }
    }
    let handler: extern "C" fn(i32) = on_interrupt;
    // SAFETY: the handler only touches an atomic and may call _exit; both are
    // allowed in a signal handler. SIGINT is 2 on every Unix.
    unsafe {
        signal(2, handler as usize);
    }
}

/// On Windows the console calls a handler on a thread of its own; the
/// program being debugged was started without Ctrl C of its own.
#[cfg(windows)]
fn catch_interrupts() {
    extern "system" fn on_control(kind: u32) -> i32 {
        if kind != 0 {
            return 0; // Ctrl Break and closing go on as usual
        }
        if INTERRUPTED.swap(true, Ordering::SeqCst) {
            std::process::exit(130);
        }
        1
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn SetConsoleCtrlHandler(handler: extern "system" fn(u32) -> i32, add: i32) -> i32;
    }
    // SAFETY: the handler only touches an atomic, or ends repX.
    unsafe {
        SetConsoleCtrlHandler(on_control, 1);
    }
}

#[cfg(not(any(unix, windows)))]
fn catch_interrupts() {}

const COMMANDS: &str = "\
  s  step              into calls       c  go          until something stops it
  n  over              step over calls  o  out         until this function returns
  t  to PLACE          run to a place   b  break PLACE set or clear a breakpoint
  r  regs              registers        k  stack       stack and call chain
  l  list [PLACE]      code             p  pseudo      pseudo-C of this function
  x  mem ADDR [LEN]    memory           set REG VALUE  change a register
  watch ADDR [SIZE]    stop on writes   write ADDR HEX change memory
  fork                 try it in the emulator, from here     join  drop the fork
  regions  seh  handles  events   memory map, exception handlers, handles, debug events
  hide                 clear what tells the program it's debugged   (Windows)
  swallow              don't pass this exception to the program     detach  let it run
  bk back              undo a step      rw rewind      undo to a breakpoint or the start
  ans VALUE            return value for a library call the emulator can't make
  q  quit              PLACE is a name or address; ADDR also takes a register";

fn place(a: &Analysis, s: &str) -> Result<u64, String> {
    a.find(s)
        .map(|f| f.addr)
        .or_else(|| parse_number(s))
        .ok_or_else(|| format!("nothing is called {s:?}"))
}

struct Prompt {
    a: Analysis,
    s: Session,
}

impl Prompt {
    fn field(j: &Json, k: &str) -> String {
        j.get(k).and_then(Json::as_str).unwrap_or("").to_string()
    }

    /// Lines the debugger logged: breakpoint log text, events, commands.
    fn log(j: &Json) {
        for l in j.get("log").and_then(Json::as_array).unwrap_or(&[]) {
            println!("  {}", design::paint("muted", l.as_str().unwrap_or("")));
        }
    }

    /// Say where we are: why it stopped, what changed, and what comes next.
    fn show(&mut self, j: &Json) {
        print!("{}", Self::field(j, "output"));
        Self::log(j);
        let took = j.get("took_us").and_then(Json::as_u64).unwrap_or(0);
        let count = j.get("count").and_then(Json::as_u64);
        let mut head = format!("[{}] {}", Self::field(j, "mode"), Self::field(j, "reason"));
        if let Some(n) = count {
            head += &format!("  ·  {n} instructions in");
        }
        if took > 0 {
            head += &format!("  ·  {:.1} ms", took as f64 / 1000.0);
        }
        println!("{}", design::paint("accent", &head));
        if self.s.status != Status::Stopped {
            return;
        }
        let changed: Vec<String> = j
            .get("registers")
            .and_then(Json::as_array)
            .unwrap_or(&[])
            .iter()
            .filter(|r| matches!(r.get("changed"), Some(Json::Bool(true))))
            .filter(|r| Self::field(r, "name") != "pc")
            .map(|r| {
                let note = Self::field(r, "note");
                let note = if note.is_empty() {
                    note
                } else {
                    format!(" {note}")
                };
                format!(
                    "{}={}{note}",
                    Self::field(r, "name"),
                    Self::field(r, "value")
                )
            })
            .collect();
        if !changed.is_empty() {
            println!("  {}", design::paint("warn", &changed.join("  ")));
        }
        let pc = self.s.pc();
        self.list(pc, 4);
    }

    fn list(&mut self, at: u64, n: usize) {
        let pc = self.s.pc();
        if let Some(f) = self.a.function_at(at).cloned() {
            println!("{}", design::paint("muted", &format!("{}:", f.name)));
            let all: Vec<_> = f.blocks.iter().flat_map(|b| self.a.insns(b)).collect();
            let from = all.iter().position(|i| i.addr >= at).unwrap_or(0);
            for i in &all[from..(from + n).min(all.len())] {
                let note = self
                    .a
                    .comment(&f, i)
                    .map_or(String::new(), |c| format!("  ; {c}"));
                let line = format!(
                    "{} {:>10x}  {i}",
                    if i.addr == pc { "→" } else { " " },
                    i.addr
                );
                println!("{line}{}", design::paint("muted", &note));
            }
            return;
        }
        // Outside the file, for example in a system library.
        let here = self.s.registers().1;
        let start = if at == pc { here } else { at };
        let mut b = [0u8; 64];
        let got = [64, 16, 4]
            .into_iter()
            .find(|&k| self.s.read(start, &mut b[..k]));
        let mut off = 0usize;
        for _ in 0..n {
            let Some(i) = b
                .get(off..got.unwrap_or(0))
                .and_then(|b| disasm::decode(self.s.arch, b, start + off as u64))
            else {
                break;
            };
            let mark = if i.addr == here { "→" } else { " " };
            println!("{mark} {:>10x}  {i}", i.addr);
            off += i.len as usize;
        }
    }

    fn table(j: &Json, key: &str, columns: [&str; 3]) {
        for r in j.get(key).and_then(Json::as_array).unwrap_or(&[]) {
            let [a, b, c] = columns.map(|k| Self::field(r, k));
            println!("  {a:<18} {b:<20} {}", design::paint("muted", &c));
        }
    }

    /// A view's rows, one line each, with its note and how it ended.
    fn rows(j: &Json) {
        if let Some(n) = j.get("note").and_then(Json::as_str) {
            println!("  {}", design::paint("muted", n));
        }
        for r in j.get("rows").and_then(Json::as_array).unwrap_or(&[]) {
            let line = match r {
                Json::Object(f) => f
                    .iter()
                    .filter(|(_, v)| !matches!(v, Json::Null) && v.as_str() != Some(""))
                    .map(|(k, v)| {
                        format!("{k}={}", v.as_str().map_or(v.to_string(), str::to_string))
                    })
                    .collect::<Vec<_>>()
                    .join("  "),
                v => v.as_str().map_or(v.to_string(), str::to_string),
            };
            println!("  {line}");
        }
        for k in ["count", "end", "addr", "old", "swallowed", "detached"] {
            if let Some(v) = j.get(k) {
                println!(
                    "  {k}: {}",
                    v.as_str().map_or(v.to_string(), str::to_string)
                );
            }
        }
    }

    fn memory(&mut self, at: &str, len: &str) -> Result<(), String> {
        let (regs, pc) = self.s.registers();
        let named = self.s.register_names().iter().position(|n| n == at);
        let at = match named {
            Some(n) => regs[n],
            None if at == "pc" => pc,
            None => parse_number(at).ok_or_else(|| format!("{at:?} is not an address"))?,
        };
        let len = parse_number(len).unwrap_or(64).min(4096);
        for row in 0..len.div_ceil(16) {
            let p = at.wrapping_add(row * 16);
            let mut b = [0u8; 16];
            if !self.s.read(p, &mut b) {
                println!("  {p:x}  not mapped");
                break;
            }
            let hex: Vec<String> = b.iter().map(|b| format!("{b:02x}")).collect();
            let text: String = b
                .iter()
                .map(|&c| {
                    if (32..127).contains(&c) {
                        c as char
                    } else {
                        '.'
                    }
                })
                .collect();
            println!("  {p:>12x}  {}  {text}", hex.join(" "));
        }
        Ok(())
    }

    /// Act on one line. `Ok(false)` ends the session.
    fn act(&mut self, line: &str) -> Result<bool, String> {
        let w: Vec<&str> = line.split_whitespace().collect();
        let arg = |n: usize| w.get(n).copied().unwrap_or("");
        let act = match arg(0) {
            "" => return Ok(true),
            "q" | "quit" | "exit" => return Ok(false),
            "h" | "help" | "?" if w.len() == 1 => {
                println!("{COMMANDS}");
                println!("\nAnd x64dbg's, with addresses as the process has them:");
                println!("{}", self.s.command(Some(&self.a), "help")?);
                return Ok(true);
            }
            "s" | "step" => "step",
            "n" | "over" | "next" => "over",
            "o" | "out" | "finish" => "out",
            "c" | "go" | "continue" => "go",
            "bk" | "back" => "back",
            "rw" | "rewind" => "rewind",
            "fork" => "fork",
            "join" | "rejoin" => "rejoin",
            "t" | "to" => {
                self.s.run_to(place(&self.a, arg(1))?)?;
                "poll"
            }
            "b" | "break" => {
                let at = place(&self.a, arg(1))?;
                let on = self.s.toggle_breakpoint(at)?;
                println!(
                    "  breakpoint {} at 0x{at:x}",
                    if on { "set" } else { "cleared" }
                );
                return Ok(true);
            }
            "r" | "regs" => {
                let j = self.s.state(&self.a);
                Self::table(&j, "registers", ["name", "value", "note"]);
                if let Some(Json::Object(f)) = j.get("flags") {
                    let on: Vec<&str> = f
                        .iter()
                        .filter(|x| matches!(x.1, Json::Bool(true)))
                        .map(|x| x.0.as_str())
                        .collect();
                    println!("  flags: {}", on.join(" "));
                }
                return Ok(true);
            }
            "k" | "stack" | "bt" => {
                let j = self.s.state(&self.a);
                Self::table(&j, "frames", ["addr", "name", ""]);
                println!();
                Self::table(&j, "stack", ["addr", "value", "note"]);
                return Ok(true);
            }
            "l" | "list" => {
                let at = if w.len() > 1 {
                    place(&self.a, arg(1))?
                } else {
                    self.s.pc()
                };
                self.list(at, 16);
                return Ok(true);
            }
            "p" | "pseudo" => {
                let pc = self.s.pc();
                let f = self
                    .a
                    .function_at(pc)
                    .ok_or("this code isn't in the open file")?;
                let d = decompile::decompile(&self.a, f);
                // A statement has the address of the instruction completing it.
                let end = f
                    .blocks
                    .iter()
                    .filter_map(|b| self.a.insns(b).last().map(|i| (b.start, i.addr)))
                    .find(|b| b.0 <= pc && pc <= b.1)
                    .map_or(pc, |b| b.1);
                let known = || d.lines.iter().filter_map(|l| l.addr);
                let here = known()
                    .filter(|a| (pc..=end).contains(a))
                    .min()
                    .or_else(|| known().filter(|a| *a <= pc).max());
                for l in &d.lines {
                    let mark = if l.addr.is_some() && l.addr == here {
                        "→"
                    } else {
                        " "
                    };
                    println!("{mark} {}{}", "    ".repeat(l.indent as usize), l.text);
                }
                return Ok(true);
            }
            "x" | "mem" => {
                self.memory(arg(1), arg(2))?;
                return Ok(true);
            }
            "set" => {
                let v = parse_number(arg(2)).ok_or("usage: set REGISTER VALUE")?;
                self.s.set_register(arg(1), v)?;
                "state"
            }
            "watch" => {
                let at = parse_number(arg(1)).ok_or("usage: watch ADDR [SIZE]")?;
                let n = parse_number(arg(2)).unwrap_or(8).clamp(1, 8) as u8;
                self.s.watch(at, n, false)?;
                println!("  stops when {n} bytes at 0x{at:x} are written");
                return Ok(true);
            }
            "write" => {
                let r = Json::Object(vec![
                    ("act".into(), Json::str("write")),
                    ("addr".into(), Json::str(arg(1))),
                    (
                        "bytes".into(),
                        Json::str(w.get(2..).unwrap_or(&[]).concat()),
                    ),
                ]);
                self.s.request(&self.a, &r)?;
                return Ok(true);
            }
            "regions" | "map" | "seh" | "handles" | "events" | "log" | "hide" | "swallow"
            | "detach" => {
                let act = match arg(0) {
                    "map" => "regions",
                    "log" => "events",
                    a => a,
                };
                let r = Json::Object(vec![("act".into(), Json::str(act))]);
                let j = self.s.request(&self.a, &r)?;
                Self::rows(&j);
                return Ok(act != "detach");
            }
            "ans" | "answer" => {
                self.s
                    .answer_import(parse_number(arg(1)).ok_or("usage: ans VALUE")?)?;
                "state"
            }
            _ => {
                // Everything else is a debugger command, as in x64dbg.
                let before = (self.s.registers(), self.s.reason.clone());
                let said = self.s.command(Some(&self.a), line)?;
                if !said.is_empty() {
                    println!("{said}");
                }
                if self.s.status != Status::Running {
                    let j = self.s.state(&self.a);
                    if (self.s.registers(), self.s.reason.clone()) != before {
                        self.show(&j);
                    } else {
                        Self::log(&j);
                    }
                    return Ok(true);
                }
                "poll"
            }
        };
        let request = |act: &str| Json::Object(vec![("act".into(), Json::str(act))]);
        INTERRUPTED.store(false, Ordering::SeqCst);
        let mut j = self.s.request(&self.a, &request(act))?;
        while self.s.status == Status::Running {
            print!("{}", Self::field(&j, "output"));
            let _ = std::io::stdout().flush();
            let stop = INTERRUPTED.swap(false, Ordering::SeqCst);
            j = self
                .s
                .request(&self.a, &request(if stop { "pause" } else { "poll" }))?;
        }
        self.show(&j);
        Ok(true)
    }
}

pub fn run_debug(bytes: &[u8], args: &Args) -> ExitCode {
    let fail = |e: String| {
        eprintln!("{} {e}", design::paint_err("err", "error:"));
        ExitCode::FAILURE
    };
    let a = match native_cmd::open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let path = args.at(1).unwrap_or("");
    let s = if let Some(f) = &args.emulate {
        let values: Option<Vec<u64>> = args.positional[2..]
            .iter()
            .chain(&args.rest)
            .map(|v| parse_number(v))
            .collect();
        match (place(&a, f), values) {
            (Ok(at), Some(v)) if a.image.is_code(at) => Ok(Session::emulate(&a, at, &v)),
            (Ok(at), Some(_)) => Err(format!("there is no code at 0x{at:x}")),
            (Err(e), _) => Err(e),
            (_, None) => Err("arguments to an emulated function must be numbers".into()),
        }
    } else if let Some(to) = &args.connect {
        Session::connect(&a, to)
    } else if let Some(pid) = &args.attach {
        pid.parse::<u32>()
            .map_err(|_| format!("{pid} is not a process id"))
            .and_then(repx_debug::target::attach)
            .and_then(|t| Session::live(&a, t))
    } else {
        let mut words = args.positional[2..].to_vec();
        words.extend(args.rest.iter().cloned());
        std::fs::canonicalize(path)
            .map_err(|_| format!("{path} is not a file this computer can run"))
            .and_then(|p| Session::launch(&a, &p.to_string_lossy(), &words))
    };
    let s = match s {
        Ok(s) => s,
        Err(e) => return fail(e),
    };
    catch_interrupts();
    let mut p = Prompt { a, s };
    let first = p.s.state(&p.a);
    p.show(&first);
    let talk = std::io::stdin().is_terminal();
    if talk {
        println!(
            "{}",
            design::paint(
                "muted",
                "type help for commands; Enter repeats the last one"
            )
        );
    }
    let (mut last, mut ok) = (String::new(), true);
    loop {
        if talk {
            print!("{} ", design::paint("accent", "debug>"));
            let _ = std::io::stdout().flush();
        }
        let mut line = String::new();
        match std::io::stdin().lock().read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let line = if line.trim().is_empty() && talk {
            last.clone()
        } else {
            line.trim().to_string()
        };
        if line.starts_with('#') {
            continue;
        }
        match p.act(&line) {
            Ok(true) => ok = true,
            Ok(false) => break,
            Err(e) => {
                ok = false;
                eprintln!("{} {e}", design::paint_err("err", "error:"));
            }
        }
        last = line;
    }
    if ok || talk {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
