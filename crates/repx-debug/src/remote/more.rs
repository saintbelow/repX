//! What x64dbg does beyond stepping, over the same protocol: attaching and
//! detaching, the memory map, allocating, threads, every register the
//! server describes, signals, and libraries. Each is a packet some servers
//! answer and others don't; an empty reply means "not supported", and is
//! reported as that, never guessed around.

#[cfg(target_os = "macos")]
use super::Link;
use super::{hex, le, unhex, Halt, Module, Remote};
use repx_core::Arch;
use std::process::{Command, Stdio};
use std::time::Duration;

/// One region of the process's memory.
#[derive(Clone, Debug, PartialEq)]
pub struct Region {
    pub start: u64,
    pub size: u64,
    /// `rwx` with `-` for what is missing; empty if not mapped.
    pub perms: String,
    /// What the server or the system calls it: a file, `[stack]`, `heap`.
    pub name: String,
}

impl Region {
    pub fn mapped(&self) -> bool {
        !self.perms.is_empty()
    }
    pub fn readable(&self) -> bool {
        self.perms.starts_with('r')
    }
    pub fn writable(&self) -> bool {
        self.perms.contains('w')
    }
}

impl Remote {
    /// Take over a running process by its id. It stops where it is, and is
    /// left running when the session ends.
    pub fn attach(pid: u32, arch: Arch) -> Result<Remote, String> {
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::process::CommandExt;
            let server = super::apple_server(arch).ok_or("no debugserver found; install Apple's command-line tools with `xcode-select --install`")?;
            let (mine, theirs) =
                std::os::unix::net::UnixStream::pair().map_err(|e| e.to_string())?;
            super::no_sigpipe(&mine);
            let child = Command::new(server)
                .arg("--fd=0")
                .arg(format!("--attach={pid}"))
                .stdin(Stdio::from(std::os::fd::OwnedFd::from(theirs)))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn()
                .map_err(|e| format!("could not start debugserver: {e}"))?;
            let mut r = Remote::new(Link::Unix(mine), arch, Some(child));
            r.attached = true;
            r.handshake().map_err(|e| {
                format!("{e}. macOS lets a debugger attach only to programs signed to allow it, and never to its own")
            })?;
            Ok(r)
        }
        #[cfg(not(target_os = "macos"))]
        {
            use std::io::{BufRead, BufReader};
            let mut child = Command::new(
                std::env::var("REPX_DEBUGSERVER").unwrap_or_else(|_| "gdbserver".into()),
            )
            .args(["--once", "--attach", "127.0.0.1:0", &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("could not start gdbserver ({e})"))?;
            let err = child.stderr.take().ok_or("gdbserver has no output")?;
            let mut said = Vec::new();
            let port = BufReader::new(err)
                .lines()
                .map_while(Result::ok)
                .take(50)
                .find_map(|l| {
                    let p = l
                        .strip_prefix("Listening on port ")?
                        .trim()
                        .parse::<u16>()
                        .ok();
                    if p.is_none() {
                        said.push(l);
                    }
                    p
                });
            let Some(port) = port else {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!(
                    "gdbserver could not attach to {pid} ({}); Linux may only allow tracing your own children: see /proc/sys/kernel/yama/ptrace_scope",
                    said.join("; ")
                ));
            };
            let mut r = Remote::connect(&format!("127.0.0.1:{port}"), arch).inspect_err(|_| {
                let _ = child.kill();
                let _ = child.wait();
            })?;
            r.server = Some(child);
            r.attached = true;
            Ok(r)
        }
    }

    /// Let the process go on without the debugger.
    pub fn detach(&mut self) -> Result<(), String> {
        self.attached = false;
        let r = self.ask("D")?;
        if !r.starts_with(b"OK") && !r.is_empty() {
            return Err("the server would not let the process go".into());
        }
        if let Some(mut c) = self.server.take() {
            // It has nothing left to do; make sure it goes.
            std::thread::sleep(Duration::from_millis(50));
            let _ = c.kill();
            let _ = c.wait();
        }
        Ok(())
    }

    /// Whether the server runs on this computer, started by repX.
    pub fn local(&self) -> bool {
        self.server.is_some()
    }

    /// The process's id.
    pub fn pid(&mut self) -> Option<u64> {
        if let Ok(r) = self.ask("qProcessInfo") {
            let t = String::from_utf8_lossy(&r).into_owned();
            if let Some(p) = t
                .split(';')
                .find_map(|kv| kv.strip_prefix("pid:"))
                .and_then(|v| u64::from_str_radix(v, 16).ok())
            {
                return Some(p);
            }
        }
        // gdbserver: a thread's group is the process, on this computer.
        #[cfg(target_os = "linux")]
        if self.local() {
            for t in self.threads() {
                let s = std::fs::read_to_string(format!("/proc/{t}/status")).unwrap_or_default();
                if let Some(g) = s
                    .lines()
                    .find_map(|l| l.strip_prefix("Tgid:"))
                    .and_then(|v| v.trim().parse().ok())
                {
                    return Some(g);
                }
            }
        }
        None
    }

    /// The region at an address, as the server describes it. `None` if the
    /// server can't say.
    pub fn region(&mut self, at: u64) -> Option<Region> {
        let r = self.ask(&format!("qMemoryRegionInfo:{at:x}")).ok()?;
        let t = String::from_utf8_lossy(&r).into_owned();
        let get = |k: &str| {
            t.split(';')
                .find_map(|p| p.strip_prefix(k)?.strip_prefix(':'))
        };
        let n = |k: &str| get(k).and_then(|v| u64::from_str_radix(v, 16).ok());
        let (start, size) = (n("start")?, n("size")?);
        let p = get("permissions").unwrap_or("");
        let perms = if p.is_empty() {
            String::new()
        } else {
            ['r', 'w', 'x']
                .iter()
                .map(|c| if p.contains(*c) { *c } else { '-' })
                .collect()
        };
        let name = get("name")
            .and_then(|h| unhex(h.as_bytes()))
            .map(|b| String::from_utf8_lossy(&b).into_owned())
            .or_else(|| get("type").map(|t| format!("[{t}]")))
            .unwrap_or_default();
        Some(Region {
            start,
            size,
            perms,
            name,
        })
    }

    /// Every region, mapped or not, lowest first. Empty if the server can't
    /// describe memory.
    pub fn regions(&mut self) -> Vec<Region> {
        let mut out: Vec<Region> = Vec::new();
        let mut at = 0u64;
        while out.len() < 50_000 {
            let Some(r) = self.region(at) else { break };
            if r.size == 0 || r.start.saturating_add(r.size) <= at {
                break;
            }
            let next = r.start.saturating_add(r.size);
            out.push(r);
            if next == u64::MAX || next >= 1 << 63 {
                break;
            }
            at = next;
        }
        out
    }

    /// Ask the server to map memory in the process: Apple's can, gdbserver
    /// can't. `perms` is some of `rwx`.
    pub fn allocate(&mut self, size: u64, perms: &str) -> Result<u64, String> {
        let r = self.ask(&format!("_M{size:x},{perms}"))?;
        if r.is_empty() {
            return Err("this debug server can't allocate memory in the process".into());
        }
        let t = String::from_utf8_lossy(&r).into_owned();
        if t.starts_with('E') {
            return Err(format!("the server could not allocate {size} bytes"));
        }
        let at = u64::from_str_radix(&t, 16).map_err(|_| format!("odd reply {t:?}"))?;
        self.regions.clear();
        Ok(at)
    }

    pub fn deallocate(&mut self, at: u64) -> Result<(), String> {
        let r = self.ask(&format!("_m{at:x}"))?;
        self.pages.clear();
        self.regions.clear();
        match &*r {
            b"OK" => Ok(()),
            b"" => Err("this debug server can't free memory in the process".into()),
            _ => Err(format!("the server could not free 0x{at:x}")),
        }
    }

    /// How many watchpoints the CPU has, where the server says.
    pub fn watch_slots(&mut self) -> Option<u32> {
        let r = self.ask("qWatchpointSupportInfo:").ok()?;
        String::from_utf8_lossy(&r)
            .split(';')
            .find_map(|kv| kv.strip_prefix("num:"))
            .and_then(|v| v.parse().ok())
    }

    /// A thread's name, where the server gives one.
    pub fn thread_name(&mut self, t: u64) -> String {
        let Ok(r) = self.ask(&format!("qThreadExtraInfo,{t:x}")) else {
            return String::new();
        };
        unhex(&r)
            .map(|b| {
                String::from_utf8_lossy(&b)
                    .trim_end_matches('\0')
                    .to_string()
            })
            .unwrap_or_default()
    }

    /// Make a thread the one registers and steps are about.
    pub fn select(&mut self, t: u64) -> Result<(), String> {
        let r = self.ask(&format!("Hg{t:x}"))?;
        if r != b"OK" && !r.is_empty() {
            return Err(format!("there is no thread {t}"));
        }
        self.thread = Some(t);
        self.values.clear();
        self.complete = false;
        Ok(())
    }

    /// Read a register of another thread, then come back.
    pub fn register_of(&mut self, t: u64, name: &str) -> Option<u128> {
        let was = self.thread;
        let (values, complete) = (std::mem::take(&mut self.values), self.complete);
        self.complete = false;
        let v = self.select(t).ok().and_then(|_| self.register(name).ok());
        if let Some(w) = was {
            let _ = self.ask(&format!("Hg{w:x}"));
        }
        self.thread = was;
        self.values = values;
        self.complete = complete;
        v
    }

    /// Signals the server should hand to the program without stopping.
    /// `false` if it can't.
    pub fn pass_signals(&mut self, signals: &[u8]) -> bool {
        let list: Vec<String> = signals.iter().map(|s| format!("{s:x}")).collect();
        self.ask(&format!("QPassSignals:{}", list.join(";")))
            .is_ok_and(|r| r == b"OK")
    }

    /// Ask to stop when a thread starts. `false` if the server can't.
    pub fn thread_events(&mut self, on: bool) -> bool {
        self.ask(&format!("QThreadEvents:{}", on as u8))
            .is_ok_and(|r| r == b"OK")
    }

    /// Every register the server describes: name and size in bytes.
    pub fn register_list(&self) -> Vec<(String, usize)> {
        self.registers
            .iter()
            .map(|r| (r.name.clone(), r.bytes))
            .collect()
    }

    /// A register's bytes, little-endian, whatever its size.
    pub fn register_bytes(&mut self, name: &str) -> Option<Vec<u8>> {
        let n = self.find(name)?.number;
        self.register(name).ok()?;
        self.values.get(&n).cloned()
    }

    /// Set a register of any size from little-endian bytes.
    pub fn set_register_bytes(&mut self, name: &str, b: &[u8]) -> Result<(), String> {
        let r = self
            .find(name)
            .cloned()
            .ok_or_else(|| format!("no register {name}"))?;
        let mut bytes = b.to_vec();
        bytes.resize(r.bytes, 0);
        if r.bytes <= 8 {
            return self.set_register(name, le(&bytes) as u64);
        }
        let suffix = self.suffix();
        let mut reply = self.ask(&format!("P{:x}={}{suffix}", r.number, hex(&bytes)))?;
        if reply != b"OK" {
            reply = self.ask(&format!("P{:x}={}", r.number, hex(&bytes)))?;
        }
        if reply.is_empty() {
            self.fetch_registers()?;
            let place = r.offset..r.offset + r.bytes;
            self.block
                .get_mut(place)
                .ok_or_else(|| format!("the server didn't send {name}"))?
                .copy_from_slice(&bytes);
            reply = self.ask(&format!("G{}", hex(&self.block)))?;
        }
        if reply != b"OK" {
            return Err(format!("the server would not change {name}"));
        }
        self.values.insert(r.number, bytes);
        Ok(())
    }

    /// A `qXfer` object read whole.
    fn xfer(&mut self, object: &str, annex: &str) -> Option<String> {
        let mut text = String::new();
        while text.len() < 4 << 20 {
            let r = self
                .ask(&format!("qXfer:{object}:read:{annex}:{:x},ffb", text.len()))
                .ok()?;
            match r.first() {
                Some(b'm') | Some(b'l') => {
                    text.push_str(&String::from_utf8_lossy(&r[1..]));
                }
                _ => return None,
            }
            if r[0] == b'l' {
                break;
            }
        }
        Some(text)
    }

    /// Libraries as GDB's servers list them on Linux: each with its load
    /// bias. The program itself has no name there and is left out.
    fn svr4_modules(&mut self) -> Vec<Module> {
        let Some(x) = self.xfer("libraries-svr4", "") else {
            return vec![];
        };
        let maps = self.maps();
        let mut v: Vec<Module> = x
            .split("<library ")
            .skip(1)
            .filter_map(|tag| {
                let attr = |k: &str| {
                    tag.split(&format!(" {k}=\""))
                        .nth(1)
                        .or_else(|| tag.strip_prefix(&format!("{k}=\"")))
                        .and_then(|v| v.split('"').next())
                };
                let path = attr("name").filter(|n| !n.is_empty())?.to_string();
                let bias = attr("l_addr")
                    .and_then(|a| u64::from_str_radix(a.trim_start_matches("0x"), 16).ok())
                    .unwrap_or(0);
                let ranges: Vec<(u64, u64)> = maps
                    .iter()
                    .filter(|m| m.name == path)
                    .map(|m| (m.start, m.size))
                    .collect();
                let base = ranges.iter().map(|r| r.0).min().unwrap_or(bias);
                Some(Module { base, path, ranges })
            })
            .collect();
        v.sort_by_key(|m| m.base);
        v
    }

    /// The memory map from the system, when the process is on this computer.
    pub fn maps(&mut self) -> Vec<Region> {
        if !self.local() {
            return vec![];
        }
        match self.pid() {
            Some(p) => crate::system::maps(p as u32),
            None => vec![],
        }
    }

    /// Loaded libraries, where the server can list them.
    pub fn modules(&mut self) -> Vec<Module> {
        let v = self.apple_modules();
        if !v.is_empty() {
            return v;
        }
        self.svr4_modules()
    }

    /// Where the system's loader tells a debugger that libraries changed:
    /// a function it calls each time. Apple's `dyld` names it in its image
    /// list; Linux's loader in `r_debug`, found through the program's
    /// dynamic section.
    pub fn library_hook(&mut self) -> Option<u64> {
        let word = if self.arch == Arch::X86 { 4 } else { 8 };
        let ptr = |r: &mut Remote, at: u64| {
            let mut b = [0u8; 8];
            r.read(at, &mut b[..word]).then(|| u64::from_le_bytes(b))
        };
        if let Ok(r) = self.ask("qShlibInfoAddr") {
            if let Ok(at) = u64::from_str_radix(&String::from_utf8_lossy(&r), 16) {
                // dyld_all_image_infos: version, count, array, then notifier.
                let f = ptr(self, at + 8 + word as u64)?;
                return Some(f & 0x0000_7fff_ffff_ffff);
            }
        }
        // AT_PHDR and AT_PHNUM, then PT_DYNAMIC, then DT_DEBUG's r_brk.
        let (phdr, count) = (self.auxv(3)?, self.auxv(5)?);
        let size = if word == 8 { 56 } else { 32 };
        let mut dynamic = None;
        let mut bias = None;
        for k in 0..count.min(64) {
            let at = phdr + k * size;
            let mut h = [0u8; 56];
            if !self.read(at, &mut h[..size as usize]) {
                return None;
            }
            let kind = u32::from_le_bytes(h[..4].try_into().ok()?);
            let vaddr = if word == 8 {
                u64::from_le_bytes(h[16..24].try_into().ok()?)
            } else {
                u32::from_le_bytes(h[8..12].try_into().ok()?) as u64
            };
            match kind {
                6 => bias = Some(phdr.wrapping_sub(vaddr)), // PT_PHDR
                2 => dynamic = Some(vaddr),
                _ => {}
            }
        }
        let mut d = dynamic?.wrapping_add(bias.unwrap_or(0));
        for _ in 0..512 {
            let (tag, val) = (ptr(self, d)?, ptr(self, d + word as u64)?);
            if tag == 0 {
                return None;
            }
            if tag == 21 && val != 0 {
                // struct r_debug { int version; link_map *map; addr r_brk; }
                return ptr(self, val + 2 * word as u64).filter(|&b| b != 0);
            }
            d += 2 * word as u64;
        }
        None
    }

    /// Run a step or continue and wait, for tests and short checks.
    pub fn step_and_wait(&mut self) -> Result<Option<Halt>, String> {
        self.start_step()?;
        self.wait(Duration::from_secs(10))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    /// A scripted server that also keeps what it was sent.
    fn recording(script: Vec<(&'static str, &'static str)>) -> (String, Arc<Mutex<Vec<String>>>) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap().to_string();
        let log = Arc::new(Mutex::new(Vec::new()));
        let heard = log.clone();
        std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let mut buf = Vec::new();
            let mut b = [0u8; 4096];
            while let Ok(n) = s.read(&mut b) {
                if n == 0 {
                    return;
                }
                buf.extend(&b[..n]);
                while let Some(end) = buf
                    .iter()
                    .position(|&c| c == b'#')
                    .filter(|e| buf.len() >= e + 3)
                {
                    let start = buf.iter().position(|&c| c == b'$').unwrap_or(0);
                    let q = String::from_utf8_lossy(&buf[start + 1..end]).into_owned();
                    buf.drain(..end + 3);
                    heard.lock().unwrap().push(q.clone());
                    let reply = script
                        .iter()
                        .find(|(k, _)| q.starts_with(k))
                        .map_or("", |x| x.1);
                    let sum = reply.bytes().fold(0u8, |a, b| a.wrapping_add(b));
                    let _ = s.write_all(format!("${reply}#{sum:02x}").as_bytes());
                }
            }
        });
        (at, log)
    }

    const XML: &str = "l<target><reg name=\"rax\" bitsize=\"64\"/><reg name=\"rip\" bitsize=\"64\" regnum=\"16\"/><reg name=\"eflags\" bitsize=\"32\"/><reg name=\"xmm0\" bitsize=\"128\"/></target>";

    fn base() -> Vec<(&'static str, &'static str)> {
        vec![
            ("QStartNoAckMode", "OK"),
            ("qSupported", "PacketSize=1000;qXfer:features:read+"),
            ("qXfer:features", XML),
            ("?", "T05thread:2a;10:0010400000000000;"),
            ("Hg", "OK"),
            (
                "g",
                "0500000000000000001040000000000046020000ffeeddccbbaa99887766554433221100",
            ),
        ]
    }

    #[test]
    fn regions_allocation_and_registers_over_the_protocol() {
        let mut s = base();
        s.extend([
            ("qMemoryRegionInfo:0", "start:0;size:400000;"),
            (
                "qMemoryRegionInfo:400000",
                "start:400000;size:1000;permissions:rx;name:2f62696e2f74;",
            ),
            (
                "qMemoryRegionInfo:401000",
                "start:401000;size:2000;permissions:rw;type:stack;",
            ),
            (
                "qMemoryRegionInfo:403000",
                "start:403000;size:fffffffffbfcfff;",
            ),
            ("_M1000,rw", "7000"),
            ("_m7000", "OK"),
            ("qWatchpointSupportInfo", "num:4;"),
            ("qThreadExtraInfo,2a", "6d61696e"),
            ("qProcessInfo", "pid:4d2;ptrsize:8;"),
            ("QPassSignals", "OK"),
            ("QThreadEvents", ""),
            ("G", "OK"),
        ]);
        let (at, log) = recording(s);
        let mut r = Remote::connect(&at, Arch::X86_64).unwrap();
        let m = r.regions();
        assert_eq!(m.len(), 4, "{m:?}");
        assert!(!m[0].mapped());
        assert_eq!((&*m[1].perms, &*m[1].name), ("r-x", "/bin/t"));
        assert!(m[2].writable() && m[2].name == "[stack]");
        assert_eq!(r.allocate(0x1000, "rw"), Ok(0x7000));
        assert_eq!(r.deallocate(0x7000), Ok(()));
        assert_eq!(r.watch_slots(), Some(4));
        assert_eq!(r.thread_name(0x2a), "main");
        assert_eq!(r.pid(), Some(1234));
        assert!(r.pass_signals(&[14, 20]));
        assert!(!r.thread_events(true), "an empty reply is no");
        let names: Vec<String> = r.register_list().into_iter().map(|x| x.0).collect();
        assert_eq!(names, ["rax", "rip", "eflags", "xmm0"]);
        assert_eq!(
            r.register_bytes("xmm0"),
            Some((0..16u8).rev().map(|k| k * 0x11).collect())
        );
        r.set_register_bytes("xmm0", &[1; 16]).unwrap();
        assert_eq!(r.register_bytes("xmm0"), Some(vec![1; 16]));
        let sent = log.lock().unwrap().clone();
        assert!(sent.iter().any(|p| p == "QPassSignals:e;14"), "{sent:?}");
        assert!(
            sent.iter()
                .any(|p| p.starts_with("G") && p.ends_with(&"01".repeat(16))),
            "the whole block goes back with the new xmm0: {sent:?}"
        );
    }

    #[test]
    fn unsupported_requests_say_so() {
        let (at, _) = recording(base());
        let mut r = Remote::connect(&at, Arch::X86_64).unwrap();
        assert!(r.regions().is_empty());
        assert!(r.allocate(16, "rw").unwrap_err().contains("can't allocate"));
        assert!(r.deallocate(16).unwrap_err().contains("can't free"));
        assert_eq!(r.watch_slots(), None);
        assert!(!r.pass_signals(&[14]));
        assert_eq!(r.pid(), None);
    }

    #[test]
    fn continuing_passes_signals_and_keeps_threads_suspended() {
        let mut s = base();
        s.extend([
            ("qfThreadInfo", "m2a,2b,2c"),
            ("qsThreadInfo", "l"),
            ("vCont", "T05thread:2a;watch:7ffe0010;"),
        ]);
        let (at, log) = recording(s);
        let mut r = Remote::connect(&at, Arch::X86_64).unwrap();
        r.signal = Some(11);
        r.suspended.insert(0x2b);
        r.start_continue().unwrap();
        assert_eq!(
            r.wait(Duration::from_secs(5)).unwrap(),
            Some(Halt::Signal(5))
        );
        assert_eq!(r.watched, Some(0x7ffe_0010), "the address a watchpoint saw");
        r.signal = Some(2);
        r.start_step().unwrap();
        r.wait(Duration::from_secs(5)).unwrap();
        let sent = log.lock().unwrap().clone();
        assert!(
            sent.contains(&"vCont;C0b:2a;c:2c".to_string()),
            "SIGSEGV goes to the thread that stopped, 2b stays: {sent:?}"
        );
        assert!(sent.contains(&"vCont;S02:2a".to_string()), "{sent:?}");
    }

    #[test]
    fn apple_watchpoint_stops_name_the_address() {
        let mut s = base();
        // "4198400 0 4198400" in hex.
        s.push((
            "vCont",
            "T05thread:2a;reason:watchpoint;description:3431393834303020302034313938343030;",
        ));
        let (at, _) = recording(s);
        let mut r = Remote::connect(&at, Arch::X86_64).unwrap();
        r.start_continue().unwrap();
        r.wait(Duration::from_secs(5)).unwrap();
        assert_eq!(r.event.as_deref(), Some("watchpoint"));
        assert_eq!(r.watched, Some(4198400));
    }

    #[test]
    fn linux_libraries_come_from_svr4() {
        let mut s = base();
        s.extend([
            ("jGetLoaded", ""),
            (
                "qXfer:libraries-svr4",
                "l<library-list-svr4 version=\"1.0\"><library name=\"\" lm=\"0x1\" l_addr=\"0x0\" l_ld=\"0x2\"/><library name=\"/lib/libc.so.6\" lm=\"0x3\" l_addr=\"0x7f0000000000\" l_ld=\"0x4\"/></library-list-svr4>",
            ),
        ]);
        let (at, _) = recording(s);
        let mut r = Remote::connect(&at, Arch::X86_64).unwrap();
        let m = r.modules();
        assert_eq!(m.len(), 1, "the unnamed program is left out");
        assert_eq!(
            (m[0].base, &*m[0].path),
            (0x7f00_0000_0000, "/lib/libc.so.6")
        );
    }
}
