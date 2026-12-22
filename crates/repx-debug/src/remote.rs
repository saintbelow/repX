//! A client for the GDB remote serial protocol, tuned for latency.
//!
//! Acknowledgements are switched off, registers arriving with a stop are used
//! instead of asked for again, and memory read during one stop is cached until
//! the process moves. Replies come from another program, so every field is
//! parsed as untrusted text.

use repx_core::{Arch, Json};
use std::collections::{BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod more;
pub use more::Region;

const REPLY: Duration = Duration::from_secs(10);
const PAGE: u64 = 4096;

enum Link {
    Tcp(TcpStream),
    #[cfg(target_os = "macos")]
    Unix(std::os::unix::net::UnixStream),
}

impl Link {
    fn timeout(&self, d: Duration) -> std::io::Result<()> {
        let d = Some(d.max(Duration::from_micros(100)));
        match self {
            Link::Tcp(s) => s.set_read_timeout(d),
            #[cfg(target_os = "macos")]
            Link::Unix(s) => s.set_read_timeout(d),
        }
    }
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Link::Tcp(s) => s.read(b),
            #[cfg(target_os = "macos")]
            Link::Unix(s) => s.read(b),
        }
    }
    fn write(&mut self, b: &[u8]) -> std::io::Result<()> {
        match self {
            Link::Tcp(s) => s.write_all(b),
            #[cfg(target_os = "macos")]
            Link::Unix(s) => s.write_all(b),
        }
    }
}

/// Why the process is stopped.
#[derive(Clone, Debug, PartialEq)]
pub enum Halt {
    Signal(u8),
    Exited(u8),
    Killed(u8),
}

#[derive(Clone, Debug)]
struct Register {
    name: String,
    number: u32,
    bytes: usize,
    /// Place in the `g` packet.
    offset: usize,
}

/// A loaded library or program.
#[derive(Clone, Debug)]
pub struct Module {
    pub base: u64,
    pub path: String,
    /// Where its segments are: start and size.
    pub ranges: Vec<(u64, u64)>,
}

pub struct Remote {
    link: Link,
    buf: Vec<u8>,
    acks: bool,
    registers: Vec<Register>,
    /// Values known for the current stop, by register number.
    values: HashMap<u32, Vec<u8>>,
    complete: bool,
    /// All registers as last sent by `g`, for servers that only take all of
    /// them back.
    block: Vec<u8>,
    pages: HashMap<u64, Option<Box<[u8]>>>,
    binary_reads: bool,
    /// Whether `p` reads one register. Apple's `g` sends 27 kB.
    single: bool,
    /// Memory regions seen since the process last ran: start, size, writable.
    regions: Vec<(u64, u64, bool)>,
    pub thread: Option<u64>,
    /// What the program printed since last taken.
    pub output: String,
    pub arch: Arch,
    server: Option<Child>,
    /// Print the conversation, when `REPX_TRACE` is set.
    trace: bool,
    /// Packets sent, for measuring.
    pub packets: u64,
    /// repX attached to a process it didn't start: leave it running at the end.
    attached: bool,
    /// Threads kept stopped while the others run.
    pub suspended: BTreeSet<u64>,
    /// A signal to deliver when the process next moves.
    pub signal: Option<u8>,
    /// The data address a watchpoint stopped on, from the last stop.
    pub watched: Option<u64>,
    /// Something besides a signal the last stop reports: `create` for a new
    /// thread, `library` for a library loaded, `fork`.
    pub event: Option<String>,
}

fn unhex(s: &[u8]) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 {
        return None;
    }
    let d = |c: u8| (c as char).to_digit(16).map(|v| v as u8);
    s.chunks(2)
        .map(|p| Some(d(p[0])? << 4 | d(p[1])?))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn le(b: &[u8]) -> u128 {
    b.iter().take(16).rev().fold(0, |v, &x| v << 8 | x as u128)
}

/// Apple's server, which is the only one allowed to debug on macOS without
/// special signing.
#[cfg(target_os = "macos")]
fn apple_server(arch: Arch) -> Option<String> {
    if let Ok(p) = std::env::var("REPX_DEBUGSERVER") {
        return Some(p);
    }
    let rest = "LLDB.framework/Versions/A/Resources/debugserver";
    let mut paths = Vec::new();
    if arch == Arch::X86_64 && cfg!(target_arch = "aarch64") {
        paths.push("/Library/Apple/usr/libexec/oah/debugserver".to_string());
    }
    if let Ok(o) = Command::new("xcode-select").arg("-p").output() {
        let dev = String::from_utf8_lossy(&o.stdout).trim().to_string();
        paths.push(format!("{dev}/../SharedFrameworks/{rest}"));
        paths.push(format!("{dev}/Library/PrivateFrameworks/{rest}"));
    }
    paths.push(format!(
        "/Library/Developer/CommandLineTools/Library/PrivateFrameworks/{rest}"
    ));
    paths.push(format!(
        "/Applications/Xcode.app/Contents/SharedFrameworks/{rest}"
    ));
    paths
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
}

/// Make writing to a server that has gone an error, not a signal that ends
/// repX: the `repx` program restores the default action for broken pipes.
#[cfg(target_os = "macos")]
fn no_sigpipe(s: &std::os::unix::net::UnixStream) {
    use std::os::fd::AsRawFd;
    extern "C" {
        fn setsockopt(fd: i32, level: i32, name: i32, value: *const i32, len: u32) -> i32;
    }
    const SOL_SOCKET: i32 = 0xffff;
    const SO_NOSIGPIPE: i32 = 0x1022;
    let on = 1i32;
    // SAFETY: the descriptor is open, and `value` points to one i32 of the
    // length given.
    unsafe {
        setsockopt(s.as_raw_fd(), SOL_SOCKET, SO_NOSIGPIPE, &on, 4);
    }
}

impl Remote {
    fn new(link: Link, arch: Arch, server: Option<Child>) -> Remote {
        Remote {
            link,
            buf: Vec::new(),
            acks: true,
            registers: Vec::new(),
            values: HashMap::new(),
            complete: false,
            block: Vec::new(),
            pages: HashMap::new(),
            binary_reads: false,
            single: false,
            regions: Vec::new(),
            thread: None,
            output: String::new(),
            arch,
            server,
            trace: std::env::var_os("REPX_TRACE").is_some(),
            packets: 0,
            attached: false,
            suspended: BTreeSet::new(),
            signal: None,
            watched: None,
            event: None,
        }
    }

    /// Start a program, stopped before its first instruction.
    pub fn launch(path: &str, args: &[String], arch: Arch) -> Result<Remote, String> {
        Remote::launch_with(path, args, &[], arch)
    }

    /// [`launch`](Self::launch) with more environment variables. The program
    /// gets repX's environment, with these added or replaced.
    pub fn launch_with(
        path: &str,
        args: &[String],
        env: &[(String, String)],
        arch: Arch,
    ) -> Result<Remote, String> {
        #[cfg(target_os = "macos")]
        {
            use std::os::unix::process::CommandExt;
            let server = apple_server(arch).ok_or("no debugserver found; install Apple's command-line tools with `xcode-select --install`")?;
            let (mine, theirs) =
                std::os::unix::net::UnixStream::pair().map_err(|e| e.to_string())?;
            no_sigpipe(&mine);
            let child = Command::new(server)
                .arg("--fd=0")
                // The program sees this server's environment, set below.
                .args(if env.is_empty() {
                    None
                } else {
                    Some("--forward-env")
                })
                .arg(path)
                .args(args)
                .envs(env.iter().map(|(k, v)| (k, v)))
                .stdin(Stdio::from(std::os::fd::OwnedFd::from(theirs)))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                // Ctrl-C in repX's terminal is for repX to handle.
                .process_group(0)
                .spawn()
                .map_err(|e| format!("could not start debugserver: {e}"))?;
            let mut r = Remote::new(Link::Unix(mine), arch, Some(child));
            r.handshake().map_err(|e| format!("{e}. macOS doesn't allow debugging its own programs, or ones signed without permission; emulating still works"))?;
            Ok(r)
        }
        #[cfg(not(target_os = "macos"))]
        {
            use std::io::{BufRead, BufReader};
            // gdbserver picks a free port and says which.
            let mut child = Command::new(
                std::env::var("REPX_DEBUGSERVER").unwrap_or_else(|_| "gdbserver".into()),
            )
            .args(["--once", "--no-startup-with-shell", "127.0.0.1:0", path])
            .args(args)
            .envs(env.iter().map(|(k, v)| (k, v)))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| {
                format!(
                    "could not start gdbserver ({e}); install it, or connect to a running server"
                )
            })?;
            let err = child.stderr.take().ok_or("gdbserver has no output")?;
            let mut lines = BufReader::new(err).lines();
            let port = lines.by_ref().map_while(Result::ok).take(50).find_map(|l| {
                l.strip_prefix("Listening on port ")?
                    .trim()
                    .parse::<u16>()
                    .ok()
            });
            let Some(port) = port else {
                let _ = child.kill();
                return Err("gdbserver did not start listening".into());
            };
            // What it says explains why it went, if it goes.
            let said = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
            let heard = said.clone();
            let ears = std::thread::spawn(move || {
                for l in lines.map_while(Result::ok) {
                    if let Ok(mut v) = heard.lock() {
                        v.push(l);
                        if v.len() > 6 {
                            v.remove(0);
                        }
                    }
                }
            });
            let mut r = match Remote::connect(&format!("127.0.0.1:{port}"), arch) {
                Ok(r) => r,
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = ears.join();
                    let said = said.lock().map(|v| v.join("; ")).unwrap_or_default();
                    return Err(format!("{e} (gdbserver said: {said})"));
                }
            };
            r.server = Some(child);
            Ok(r)
        }
    }

    /// Talk to a server that is already running: `host:port`.
    pub fn connect(address: &str, arch: Arch) -> Result<Remote, String> {
        let s = TcpStream::connect(address).map_err(|e| format!("{address}: {e}"))?;
        s.set_nodelay(true).map_err(|e| e.to_string())?;
        let mut r = Remote::new(Link::Tcp(s), arch, None);
        r.handshake()?;
        Ok(r)
    }

    fn handshake(&mut self) -> Result<(), String> {
        if self.ask("QStartNoAckMode")? == b"OK" {
            self.acks = false;
        }
        let s = self.ask("qSupported:xmlRegisters=i386,arm,aarch64;swbreak+;hwbreak+")?;
        let features = String::from_utf8_lossy(&s).into_owned();
        self.ask("QThreadSuffixSupported")?;
        self.ask("QListThreadsInStopReply")?;
        self.describe_registers(&features)?;
        // lldb servers read memory as raw bytes, half the size of hex.
        self.binary_reads = self.ask("x0,0")? == b"OK";
        let stop = self.ask("?")?;
        match self.stop_reply(&stop) {
            Some(Halt::Signal(_)) => Ok(()),
            Some(h) => Err(format!(
                "the program ended before it could be stopped ({h:?})"
            )),
            None => Err(format!(
                "the server would not start the program ({})",
                String::from_utf8_lossy(&stop)
            )),
        }
    }

    // ---- packets ----

    fn send(&mut self, body: &[u8]) -> Result<(), String> {
        let sum = body.iter().fold(0u8, |a, b| a.wrapping_add(*b));
        let mut p = Vec::with_capacity(body.len() + 4);
        p.push(b'$');
        p.extend(body);
        p.extend(format!("#{sum:02x}").bytes());
        self.packets += 1;
        self.show('>', body);
        self.link
            .write(&p)
            .map_err(|e| format!("the debug server went away: {e}"))
    }

    fn show(&self, way: char, body: &[u8]) {
        if self.trace {
            let start = &body[..body.len().min(160)];
            eprintln!("{way} {}", start.escape_ascii());
        }
    }

    /// The next packet's body, or `None` if none arrives in time.
    fn receive(&mut self, wait: Duration) -> Result<Option<Vec<u8>>, String> {
        let end = Instant::now() + wait;
        loop {
            if let Some(start) = self.buf.iter().position(|&c| c == b'$') {
                if let Some(n) = self.buf[start..]
                    .iter()
                    .position(|&c| c == b'#')
                    .filter(|n| self.buf.len() >= start + n + 3)
                {
                    let raw: Vec<u8> = self.buf[start + 1..start + n].to_vec();
                    self.buf.drain(..start + n + 3);
                    if self.acks {
                        let _ = self.link.write(b"+");
                    }
                    self.show('<', &raw);
                    return Ok(Some(expand(&raw)));
                }
            } else {
                self.buf.clear(); // acknowledgements and noise
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            self.link.timeout(left).map_err(|e| e.to_string())?;
            let mut b = [0u8; 16 * 1024];
            match self.link.read(&mut b) {
                Ok(0) => return Err("the debug server closed the connection".into()),
                Ok(n) => self.buf.extend(&b[..n]),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(format!("the debug server went away: {e}")),
            }
        }
    }

    fn answer(&mut self) -> Result<Vec<u8>, String> {
        self.receive(REPLY)?
            .ok_or_else(|| "the debug server did not answer".to_string())
    }

    fn ask(&mut self, q: &str) -> Result<Vec<u8>, String> {
        self.send(q.as_bytes())?;
        self.answer()
    }

    // ---- registers ----

    fn describe_registers(&mut self, features: &str) -> Result<(), String> {
        let field = |t: &str, k: &str| {
            t.split(';')
                .find_map(|p| p.strip_prefix(k)?.strip_prefix(':').map(str::to_string))
        };
        let mut next = 0;
        for n in 0..600u32 {
            let r = self.ask(&format!("qRegisterInfo{n:x}"))?;
            let t = String::from_utf8_lossy(&r).into_owned();
            let Some(name) = field(&t, "name") else { break };
            let bytes = field(&t, "bitsize")
                .and_then(|b| b.parse::<usize>().ok())
                .unwrap_or(0)
                / 8;
            let offset = field(&t, "offset")
                .and_then(|o| o.parse().ok())
                .unwrap_or(next);
            // Registers contained in others (w0 in x0) repeat their bytes.
            if field(&t, "container-regs").is_none() {
                self.registers.push(Register {
                    name,
                    number: n,
                    bytes,
                    offset,
                });
            }
            next = offset + bytes;
        }
        self.single = !self.registers.is_empty();
        if self.registers.is_empty() && features.contains("qXfer:features:read+") {
            // gdbserver describes the current thread, and has none until asked.
            self.ask("Hg0")?;
            let xml = self.document("target.xml", 0)?;
            let (mut number, mut offset) = (0, 0);
            for tag in xml.split("<reg ").skip(1) {
                let tag = tag.split('>').next().unwrap_or("");
                let attr = |k: &str| {
                    tag.split(&format!("{k}=\""))
                        .nth(1)
                        .and_then(|v| v.split('"').next())
                };
                let (Some(name), Some(bits)) = (
                    attr("name"),
                    attr("bitsize").and_then(|b| b.parse::<usize>().ok()),
                ) else {
                    continue;
                };
                number = attr("regnum")
                    .and_then(|n| n.parse().ok())
                    .unwrap_or(number);
                self.registers.push(Register {
                    name: name.into(),
                    number,
                    bytes: bits / 8,
                    offset,
                });
                number += 1;
                offset += bits / 8;
            }
        }
        if self
            .find("pc")
            .or(self.find("rip"))
            .or(self.find("eip"))
            .is_none()
        {
            return Err("the server did not describe its registers".into());
        }
        // Believe the server about what is running.
        self.arch = if self.find("rip").is_some() {
            Arch::X86_64
        } else if self.find("eip").is_some() {
            Arch::X86
        } else {
            Arch::AArch64
        };
        Ok(())
    }

    /// A target description, with its includes spliced in.
    fn document(&mut self, name: &str, depth: u8) -> Result<String, String> {
        let mut text = String::new();
        while text.len() < 1 << 20 {
            let r = self.ask(&format!("qXfer:features:read:{name}:{:x},ffb", text.len()))?;
            text.push_str(&String::from_utf8_lossy(r.get(1..).unwrap_or(&[])));
            if r.first() != Some(&b'm') {
                break;
            }
        }
        while let Some(i) = text.find("<xi:include") {
            let end = text[i..].find('>').map_or(text.len(), |e| i + e + 1);
            let href = text[i..end]
                .split("href=\"")
                .nth(1)
                .and_then(|h| h.split('"').next())
                .map(str::to_string);
            let inner = match href {
                Some(h) if depth < 4 => self.document(&h, depth + 1)?,
                _ => String::new(),
            };
            text.replace_range(i..end, &inner);
        }
        Ok(text)
    }

    fn find(&self, name: &str) -> Option<&Register> {
        self.registers.iter().find(|r| r.name == name)
    }

    fn suffix(&self) -> String {
        self.thread
            .map(|t| format!(";thread:{t:x};"))
            .unwrap_or_default()
    }

    fn fetch_registers(&mut self) -> Result<(), String> {
        if self.complete {
            return Ok(());
        }
        let suffix = self.suffix();
        let mut r = self.ask(&format!("g{suffix}"))?;
        if r.first() == Some(&b'E') || r.is_empty() {
            r = self.ask("g")?;
        }
        // `x` digits mark registers that can't be read.
        let raw: Vec<u8> = r
            .iter()
            .map(|&c| if c == b'x' { b'0' } else { c })
            .collect();
        let b = unhex(&raw).ok_or("unreadable registers")?;
        for d in &self.registers {
            if let Some(v) = b.get(d.offset..d.offset + d.bytes) {
                self.values.insert(d.number, v.to_vec());
            }
        }
        self.block = b;
        self.complete = true;
        Ok(())
    }

    /// The server's name for a register: Apple's calls `x29` and `x30` by
    /// their roles, and GDB's calls `rflags` `eflags`.
    pub fn known_as(&self, name: &str) -> String {
        let role = match name {
            "x29" => "fp",
            "x30" => "lr",
            "rflags" => "eflags",
            n => n,
        };
        if self.find(name).is_none() && self.find(role).is_some() {
            return role.into();
        }
        name.into()
    }

    /// Whether the server has a register of this name.
    pub fn has(&self, name: &str) -> bool {
        self.find(name).is_some()
    }

    /// Read a register by name; 0 if the server doesn't have it.
    pub fn register(&mut self, name: &str) -> Result<u128, String> {
        let Some(n) = self.find(name).map(|r| r.number) else {
            return Ok(0);
        };
        if !self.values.contains_key(&n) && self.single {
            let suffix = self.suffix();
            let r = self.ask(&format!("p{n:x}{suffix}"))?;
            if let Some(b) = unhex(&r).filter(|b| !b.is_empty()) {
                self.values.insert(n, b);
            }
        }
        if !self.values.contains_key(&n) {
            self.fetch_registers()?;
        }
        Ok(self.values.get(&n).map_or(0, |v| le(v)))
    }

    pub fn set_register(&mut self, name: &str, v: u64) -> Result<(), String> {
        let r = self
            .find(name)
            .cloned()
            .ok_or_else(|| format!("no register {name}"))?;
        let mut bytes = v.to_le_bytes().to_vec();
        bytes.resize(r.bytes, 0);
        let suffix = self.suffix();
        let mut reply = self.ask(&format!("P{:x}={}{suffix}", r.number, hex(&bytes)))?;
        if reply != b"OK" {
            reply = self.ask(&format!("P{:x}={}", r.number, hex(&bytes)))?;
        }
        if reply.is_empty() {
            // gdbserver has no `P`: change this one among all of them.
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

    // ---- memory ----

    /// Copy memory out; `false` if any of it can't be read.
    pub fn read(&mut self, at: u64, out: &mut [u8]) -> bool {
        let mut done = 0;
        while done < out.len() {
            let a = at.wrapping_add(done as u64);
            let (page, off) = (a & !(PAGE - 1), (a % PAGE) as usize);
            if !self.pages.contains_key(&page) {
                let got = self.read_raw(page, PAGE as usize);
                self.pages.insert(page, got.map(Vec::into_boxed_slice));
            }
            let Some(Some(p)) = self.pages.get(&page) else {
                return false;
            };
            let n = (PAGE as usize - off).min(out.len() - done);
            let Some(src) = p.get(off..off + n) else {
                return false;
            };
            out[done..done + n].copy_from_slice(src);
            done += n;
        }
        true
    }

    fn read_raw(&mut self, at: u64, n: usize) -> Option<Vec<u8>> {
        if self.binary_reads {
            let r = self.ask(&format!("x{at:x},{n:x}")).ok()?;
            return (r.len() == n).then_some(r);
        }
        // Small enough for any server's packet limit.
        let mut v = Vec::with_capacity(n);
        while v.len() < n {
            let r = self
                .ask(&format!(
                    "m{:x},{:x}",
                    at + v.len() as u64,
                    (n - v.len()).min(1024)
                ))
                .ok()?;
            let b = unhex(&r).filter(|b| !b.is_empty() && r.first() != Some(&b'E'))?;
            v.extend(b);
        }
        Some(v)
    }

    pub fn write(&mut self, at: u64, b: &[u8]) -> Result<(), String> {
        for (k, part) in b.chunks(512).enumerate() {
            let r = self.ask(&format!(
                "M{:x},{:x}:{}",
                at + k as u64 * 512,
                part.len(),
                hex(part)
            ))?;
            if r != b"OK" {
                return Err(format!("could not write to 0x{at:x}"));
            }
        }
        for (k, v) in b.iter().enumerate() {
            let a = at.wrapping_add(k as u64);
            if let Some(Some(p)) = self.pages.get_mut(&(a & !(PAGE - 1))) {
                if let Some(x) = p.get_mut((a % PAGE) as usize) {
                    *x = *v;
                }
            }
        }
        Ok(())
    }

    /// Whether the process itself could write here. `false` if unknown.
    pub fn writable(&mut self, at: u64) -> bool {
        if let Some(r) = self.regions.iter().find(|r| at.wrapping_sub(r.0) < r.1) {
            return r.2;
        }
        let Ok(r) = self.ask(&format!("qMemoryRegionInfo:{at:x}")) else {
            return false;
        };
        let t = String::from_utf8_lossy(&r).into_owned();
        let get = |k: &str| {
            t.split(';')
                .find_map(|p| p.strip_prefix(k)?.strip_prefix(':'))
        };
        let n = |k: &str| get(k).and_then(|v| u64::from_str_radix(v, 16).ok());
        let (Some(start), Some(size)) = (n("start"), n("size")) else {
            return false;
        };
        let w = get("permissions").is_some_and(|p| p.contains('w'));
        self.regions.push((start, size, w));
        w
    }

    // ---- control ----

    /// Set or clear a breakpoint (`kind` 0) or a watchpoint (2 write, 4 any).
    pub fn point(&mut self, set: bool, kind: u8, at: u64, size: u8) -> Result<(), String> {
        let r = self.ask(&format!(
            "{}{kind},{at:x},{size:x}",
            if set { 'Z' } else { 'z' }
        ))?;
        // Servers may show the trap instruction in memory.
        self.pages.remove(&(at & !(PAGE - 1)));
        if r == b"OK" {
            Ok(())
        } else {
            Err(format!(
                "the server would not {} at 0x{at:x}",
                if set { "stop" } else { "clear the stop" }
            ))
        }
    }

    fn moving(&mut self) {
        self.values.clear();
        self.complete = false;
        self.pages.clear();
        self.regions.clear();
        self.watched = None;
        self.event = None;
    }

    pub fn start_step(&mut self) -> Result<(), String> {
        self.moving();
        let s = match self.signal.take() {
            Some(n) => format!("S{n:02x}"),
            None => "s".into(),
        };
        let p = self
            .thread
            .map_or(format!("vCont;{s}"), |t| format!("vCont;{s}:{t:x}"));
        self.send(p.as_bytes())
    }

    pub fn start_continue(&mut self) -> Result<(), String> {
        self.moving();
        let mut p = String::from("vCont");
        if let (Some(n), Some(t)) = (self.signal.take(), self.thread) {
            p += &format!(";C{n:02x}:{t:x}");
        }
        if self.suspended.is_empty() {
            p += ";c";
        } else {
            // Threads with no action stay where they are.
            let all = self.threads();
            for t in all.iter().filter(|t| !self.suspended.contains(t)) {
                if !p.contains(&format!(":{t:x}")) {
                    p += &format!(";c:{t:x}");
                }
            }
        }
        self.send(p.as_bytes())
    }

    /// Wait for a running process to stop. `None` if it is still running.
    pub fn wait(&mut self, time: Duration) -> Result<Option<Halt>, String> {
        let end = Instant::now() + time;
        loop {
            let Some(p) = self.receive(end.saturating_duration_since(Instant::now()))? else {
                return Ok(None);
            };
            if p.first() == Some(&b'O') {
                if let Some(b) = unhex(&p[1..]) {
                    self.output.push_str(&String::from_utf8_lossy(&b));
                }
            } else if let Some(h) = self.stop_reply(&p) {
                return Ok(Some(h));
            } else if p.first() == Some(&b'E') || p.is_empty() {
                return Err("the server could not run the program".into());
            }
        }
    }

    /// Ask a running process to stop; [`wait`](Self::wait) reports when it has.
    pub fn interrupt(&mut self) -> Result<(), String> {
        self.link.write(&[3]).map_err(|e| e.to_string())
    }

    fn stop_reply(&mut self, p: &[u8]) -> Option<Halt> {
        let code = std::str::from_utf8(p.get(1..3)?)
            .ok()
            .and_then(|c| u8::from_str_radix(c, 16).ok())?;
        match p[0] {
            b'W' => return Some(Halt::Exited(code)),
            b'X' => return Some(Halt::Killed(code)),
            b'S' => return Some(Halt::Signal(code)),
            b'T' => {}
            _ => return None,
        }
        let mut described = None;
        for kv in p[3..].split(|&c| c == b';') {
            let Some(i) = kv.iter().position(|&c| c == b':') else {
                continue;
            };
            let (k, v) = (&kv[..i], &kv[i + 1..]);
            let key = std::str::from_utf8(k).unwrap_or("");
            if matches!(key, "watch" | "rwatch" | "awatch") {
                self.watched = u64::from_str_radix(&String::from_utf8_lossy(v), 16).ok();
            } else if matches!(key, "create" | "library" | "fork" | "vfork" | "exec") {
                self.event = Some(key.to_string());
            } else if key == "reason" && v == b"watchpoint" {
                self.event.get_or_insert_with(|| "watchpoint".into());
            } else if key == "description" {
                // Apple's, for a watchpoint: the watched address, its slot,
                // the address hit.
                let d = unhex(v).map(|d| String::from_utf8_lossy(&d).into_owned());
                let first = d.as_deref().and_then(|d| d.split_whitespace().next());
                described = first.and_then(|f| f.parse::<u64>().ok());
            } else if key == "thread" {
                // gdbserver writes `p<pid>.<tid>`.
                let t = String::from_utf8_lossy(v);
                self.thread = u64::from_str_radix(t.rsplit('.').next().unwrap_or(&t), 16).ok();
            } else if let (Ok(n), Some(b)) = (u32::from_str_radix(key, 16), unhex(v)) {
                if self
                    .registers
                    .iter()
                    .any(|r| r.number == n && r.bytes == b.len())
                {
                    self.values.insert(n, b);
                }
            }
        }
        if self.event.as_deref() == Some("watchpoint") && self.watched.is_none() {
            self.watched = described;
        }
        Some(Halt::Signal(code))
    }

    // ---- about the process ----

    pub fn threads(&mut self) -> Vec<u64> {
        let mut out = Vec::new();
        let mut q = "qfThreadInfo";
        while let Ok(r) = self.ask(q) {
            let t = String::from_utf8_lossy(&r).into_owned();
            let Some(list) = t.strip_prefix('m').filter(|_| out.len() < 4096) else {
                break;
            };
            out.extend(
                list.split(',')
                    .filter_map(|x| u64::from_str_radix(x.rsplit('.').next()?, 16).ok()),
            );
            q = "qsThreadInfo";
        }
        out
    }

    /// Loaded libraries, as Apple's server lists them.
    fn apple_modules(&mut self) -> Vec<Module> {
        let Ok(r) = self.ask("jGetLoadedDynamicLibrariesInfos:{\"fetch_all_solibs\":true}]") else {
            return vec![];
        };
        let Some(j) = std::str::from_utf8(&r)
            .ok()
            .and_then(|t| Json::parse(t).ok())
        else {
            return vec![];
        };
        let mut v: Vec<Module> = j
            .get("images")
            .and_then(Json::as_array)
            .unwrap_or(&[])
            .iter()
            .filter_map(|i| {
                let base = i.get("load_address")?.as_u64()?;
                let segments: Vec<(&str, u64, u64)> = i
                    .get("segments")
                    .and_then(Json::as_array)
                    .unwrap_or(&[])
                    .iter()
                    .filter_map(|s| {
                        let n = |k: &str| s.get(k).and_then(Json::as_u64);
                        Some((s.get("name")?.as_str()?, n("vmaddr")?, n("vmsize")?))
                    })
                    .filter(|s| s.0 != "__PAGEZERO")
                    .collect();
                let text = segments
                    .iter()
                    .find(|s| s.0 == "__TEXT")
                    .map_or(base, |s| s.1);
                Some(Module {
                    base,
                    path: i.get("pathname")?.as_str()?.to_string(),
                    ranges: segments
                        .iter()
                        // Every library in the shared cache lists the same one.
                        .filter(|s| s.0 != "__LINKEDIT")
                        .map(|s| (s.1.wrapping_add(base.wrapping_sub(text)), s.2))
                        .collect(),
                })
            })
            .collect();
        v.sort_by_key(|m| m.base);
        v
    }

    /// An entry of the ELF auxiliary vector, e.g. 9 for the entry point.
    pub fn auxv(&mut self, want: u64) -> Option<u64> {
        let r = self.ask("qXfer:auxv:read::0,1000").ok()?;
        let word = if self.arch == Arch::X86 { 4 } else { 8 };
        r.get(1..)?
            .chunks(word * 2)
            .filter(|c| c.len() == word * 2)
            .find(|c| le(&c[..word]) as u64 == want)
            .map(|c| le(&c[word..]) as u64)
    }

    /// End the program if repX started it, else leave it running.
    pub fn finish(&mut self) {
        if self.attached {
            self.attached = false;
            let _ = self.send(b"D");
            let _ = self.receive(Duration::from_millis(500));
            if let Some(mut c) = self.server.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        } else if let Some(mut c) = self.server.take() {
            let _ = self.send(b"k");
            let _ = self.receive(Duration::from_millis(500));
            let _ = c.kill();
            let _ = c.wait();
        } else {
            let _ = self.send(b"D");
            let _ = self.receive(Duration::from_millis(500));
        }
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        self.finish();
    }
}

/// Undo the protocol's escapes (`}` then xor 0x20) and run lengths (`0* `).
fn expand(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut it = raw.iter().copied();
    while let Some(c) = it.next() {
        match c {
            b'}' => out.extend(it.next().map(|c| c ^ 0x20)),
            b'*' => {
                if let (Some(n), Some(&last)) = (it.next(), out.last()) {
                    out.extend(std::iter::repeat(last).take(n.saturating_sub(29) as usize));
                }
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packets_are_unescaped_and_expanded() {
        assert_eq!(expand(b"0* 1"), b"00001");
        assert_eq!(expand(&[b'}', 0x03, b'a']), b"#a");
        assert_eq!(expand(b"*"), b"");
        assert_eq!(expand(b"}"), b"");
        assert_eq!(unhex(b"0fF0"), Some(vec![0x0f, 0xf0]));
        assert_eq!(unhex(b"0"), None);
        assert_eq!(unhex(b"zz"), None);
    }

    /// A scripted server, so the client is tested everywhere.
    pub(super) fn fake(script: Vec<(&'static str, &'static str)>) -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = l.local_addr().unwrap().to_string();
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
                    .windows(1)
                    .position(|w| w == b"#")
                    .filter(|e| buf.len() >= e + 3)
                {
                    let start = buf.iter().position(|&c| c == b'$').unwrap_or(0);
                    let q = String::from_utf8_lossy(&buf[start + 1..end]).into_owned();
                    buf.drain(..end + 3);
                    let reply = script
                        .iter()
                        .find(|(k, _)| q.starts_with(k))
                        .map_or("", |x| x.1);
                    let sum = reply.bytes().fold(0u8, |a, b| a.wrapping_add(b));
                    s.write_all(format!("${reply}#{sum:02x}").as_bytes())
                        .unwrap();
                }
            }
        });
        at
    }

    #[test]
    fn talks_to_a_gdb_style_server() {
        let xml = "l<target><reg name=\"rax\" bitsize=\"64\"/><reg name=\"rip\" bitsize=\"64\" regnum=\"16\"/><reg name=\"eflags\" bitsize=\"32\"/></target>";
        let at = fake(vec![
            ("QStartNoAckMode", "OK"),
            ("qSupported", "PacketSize=1000;qXfer:features:read+"),
            ("qXfer:features", xml),
            ("?", "T05thread:p1.2a;10:0010400000000000;"),
            ("g", "0500000000000000ffffffffffffffff"),
            // As gdbserver does: no `P`, and `G` must carry every register.
            ("G07000000000000", "OK"),
            ("m1000,", "E01"),
            ("m401000,", "c3*\"90"),
            ("vCont;s", "T05thread:p1.2a;10:0110400000000000;"),
        ]);
        let mut r = Remote::connect(&at, Arch::X86_64).unwrap();
        assert_eq!(r.thread, Some(0x2a));
        // Sent with the stop, so no request is needed.
        let before = r.packets;
        assert_eq!(r.register("rip").unwrap(), 0x401000);
        assert_eq!(r.packets, before);
        assert_eq!(r.register("rax").unwrap(), 5);
        // Computed steps depend on the flags, whatever the server calls them.
        assert_eq!(r.known_as("rflags"), "eflags");
        assert!(r.has("eflags") && !r.has("rflags") && !r.has("cpsr"));
        r.set_register("rax", 7).unwrap();
        assert_eq!(r.register("rax").unwrap(), 7);
        assert!(!r.read(0x1000, &mut [0; 4]), "an error reply is not memory");
        r.start_step().unwrap();
        assert_eq!(r.wait(REPLY).unwrap(), Some(Halt::Signal(5)));
        assert_eq!(r.register("rip").unwrap(), 0x401001);
    }

    #[test]
    fn a_silent_or_absent_server_is_an_error() {
        assert!(Remote::connect("127.0.0.1:1", Arch::X86_64).is_err());
        let at = fake(vec![]);
        assert!(
            Remote::connect(&at, Arch::X86_64).is_err(),
            "no registers described"
        );
    }
}
