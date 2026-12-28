//! Deterministic, offline findings over an inspection.
//!
//! These rules are the engine's ground truth: cheap, explainable, and
//! testable. Each [`Finding`] names a stable rule `id` and carries concrete
//! evidence (addresses, section names, matched imports) so a human can check
//! it. Capability findings describe what a
//! binary *can* do, not intent: plenty of benign tools open sockets.

use repx_core::parse::Program;
use repx_core::strings::FoundString;
use repx_core::{Format, Inspection, Json};
use std::collections::BTreeSet;

/// How much attention a finding deserves. Ordered: `Info < Notice < Warning`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Severity {
    Info,
    Notice,
    Warning,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Notice => "notice",
            Severity::Warning => "warn",
        }
    }
}

/// One rule hit with the facts that triggered it.
#[derive(Clone, Debug)]
pub struct Finding {
    pub severity: Severity,
    /// Stable rule identifier, e.g. `wx-segment`.
    pub id: &'static str,
    pub title: String,
    pub evidence: Vec<String>,
}

impl Finding {
    fn new(severity: Severity, id: &'static str, title: impl Into<String>) -> Self {
        Finding {
            severity,
            id,
            title: title.into(),
            evidence: Vec::new(),
        }
    }

    fn with(mut self, evidence: impl IntoIterator<Item = String>) -> Self {
        self.evidence.extend(evidence);
        self
    }

    pub fn to_json(&self) -> Json {
        Json::Object(vec![
            ("severity".into(), Json::str(self.severity.label())),
            ("id".into(), Json::str(self.id)),
            ("title".into(), Json::str(self.title.clone())),
            (
                "evidence".into(),
                Json::Array(self.evidence.iter().map(|e| Json::str(e.clone())).collect()),
            ),
        ])
    }
}

/// Max evidence lines per finding, so one noisy rule can't flood the report.
const MAX_EVIDENCE: usize = 8;

/// String needles are stored XOR-masked, like repx-core's signature table.
/// In plaintext they would sit in repX's own binary (and in anything built
/// with this crate), so repX analyzing itself would report its own rules as
/// a UPX marker, a shell reference, and a URL.
const MASK: u8 = 0x5a;

const fn m<const N: usize>(plain: &[u8; N]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = plain[i] ^ MASK;
        i += 1;
    }
    out
}

/// The plain needle, in memory only.
fn unmask(masked: &[u8]) -> String {
    masked.iter().map(|b| char::from(b ^ MASK)).collect()
}

const UPX_MAGIC: [u8; 4] = m(b"UPX!");
const UPX_INFO: [u8; 39] = m(b"$Info: This file is packed with the UPX");
const URL_SCHEMES: [&[u8]; 2] = [&m(b"http://"), &m(b"https://")];
const SHELLS: [&[u8]; 4] = [
    &m(b"/bin/sh"),
    &m(b"/bin/bash"),
    &m(b"cmd.exe"),
    &m(b"powershell"),
];

/// Overall entropy at or above this suggests packing/compression/encryption.
const HIGH_ENTROPY: f64 = 7.2;

/// Run every rule. Results are sorted most-severe first, then by rule id.
pub fn analyze(ins: &Inspection, strings: &[FoundString]) -> Vec<Finding> {
    let mut out = Vec::new();
    let t = &ins.triage;

    if t.entropy >= HIGH_ENTROPY {
        out.push(
            Finding::new(
                Severity::Notice,
                "high-entropy",
                "File entropy is near random: packed, compressed, encrypted or other dense data",
            )
            .with([format!("{:.3} bits/byte over {} bytes", t.entropy, t.size)]),
        );
    }

    if let Some(p) = &ins.program {
        wx_segments(p, &mut out);
        packer_markers(p, strings, &mut out);
        entry_outside_code(p, &mut out);
        object_or_static(p, &mut out);
        stripped(p, &mut out);
        capabilities(p, &mut out);
    }
    indicators(strings, &mut out);

    out.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.id.cmp(b.id)));
    out
}

fn wx_segments(p: &Program, out: &mut Vec<Finding>) {
    let hits: Vec<String> = p
        .segments
        .iter()
        .filter(|s| s.perms.w && s.perms.x)
        .map(|s| {
            format!(
                "segment {} @ 0x{:x} size 0x{:x} is {}",
                s.name, s.vaddr, s.vsize, s.perms
            )
        })
        .collect();
    if !hits.is_empty() {
        out.push(
            Finding::new(
                Severity::Warning,
                "wx-segment",
                "Memory that is both writable and executable (self-modifying code, unpacking stub, or JIT)",
            )
            .with(hits.into_iter().take(MAX_EVIDENCE)),
        );
    }
}

fn packer_markers(p: &Program, strings: &[FoundString], out: &mut Vec<Finding>) {
    let mut ev: Vec<String> = p
        .sections
        .iter()
        .filter(|s| {
            let n = s.name.trim_start_matches('.');
            n.starts_with("UPX") || n.contains(",UPX") // Mach-O "__XHDR,upx"-style names
        })
        .map(|s| format!("section {}", s.name))
        .collect();
    ev.extend(
        p.segments
            .iter()
            .filter(|s| s.name.starts_with("UPX") || s.name == "__XHDR")
            .map(|s| format!("segment {}", s.name)),
    );
    let (magic, info) = (unmask(&UPX_MAGIC), unmask(&UPX_INFO));
    ev.extend(
        strings
            .iter()
            .filter(|s| s.text.contains(&magic) || s.text.contains(&info))
            .take(2)
            .map(|s| format!("string @0x{:x}: {}", s.offset, clip(&s.text, 60))),
    );
    if !ev.is_empty() {
        out.push(
            Finding::new(
                Severity::Warning,
                "packer-upx",
                "UPX packer markers present",
            )
            .with(ev.into_iter().take(MAX_EVIDENCE)),
        );
    }
}

/// Entry point that does not land in any executable region.
fn entry_outside_code(p: &Program, out: &mut Vec<Finding>) {
    let entry = match p.entry {
        Some(e) => e,
        None => return,
    };
    // Each format expresses the entry in a different space; compare like
    // with like and skip when the needed table is missing.
    let inside = match p.format {
        Format::Elf => {
            let loads: Vec<_> = p.segments.iter().filter(|s| s.name == "LOAD").collect();
            if loads.is_empty() {
                return;
            }
            loads
                .iter()
                .any(|s| s.perms.x && entry >= s.vaddr && entry < s.vaddr.saturating_add(s.vsize))
        }
        // LC_MAIN entryoff is a file offset within the image; segment
        // file_off is image-relative too.
        Format::MachO => {
            if p.segments.is_empty() {
                return;
            }
            p.segments.iter().any(|s| {
                s.perms.x && entry >= s.file_off && entry < s.file_off.saturating_add(s.file_size)
            })
        }
        Format::Pe => {
            let base = match p.image_base {
                Some(b) => b,
                None => return,
            };
            if p.sections.is_empty() {
                return;
            }
            let rva = entry.wrapping_sub(base);
            p.sections
                .iter()
                .any(|s| s.perms.x && rva >= s.addr && rva < s.addr.saturating_add(s.size.max(1)))
        }
        _ => return,
    };
    if !inside {
        out.push(
            Finding::new(
                Severity::Warning,
                "entry-outside-code",
                "Entry point is not inside any executable section or segment",
            )
            .with([format!("entry 0x{entry:x}")]),
        );
    }
}

fn object_or_static(p: &Program, out: &mut Vec<Finding>) {
    if p.format != Format::Elf {
        return;
    }
    let has_load = p.segments.iter().any(|s| s.name == "LOAD");
    if !has_load && !p.sections.is_empty() {
        out.push(
            Finding::new(
                Severity::Info,
                "relocatable-object",
                "Relocatable object file (.o): not linked, has no entry point or load segments",
            )
            .with([format!("{} sections, no LOAD segments", p.sections.len())]),
        );
    } else if has_load && p.libraries.is_empty() {
        let interp = p.segments.iter().any(|s| s.name == "INTERP");
        if !interp {
            out.push(
                Finding::new(
                    Severity::Notice,
                    "static-or-packed",
                    "No dynamic libraries or interpreter: statically linked, or a packer hides imports",
                )
                .with([format!("{} LOAD segment(s), 0 DT_NEEDED", p.segments.iter().filter(|s| s.name == "LOAD").count())]),
            );
        }
    }
}

fn stripped(p: &Program, out: &mut Vec<Finding>) {
    let defined = p.symbols.iter().filter(|s| s.defined).count();
    let is_object = p.format == Format::Elf && !p.segments.iter().any(|s| s.name == "LOAD");
    if !is_object && defined <= 2 && !p.sections.is_empty() {
        out.push(
            Finding::new(
                Severity::Info,
                "stripped",
                "Few or no local symbols: names must come from imports, strings, and analysis",
            )
            .with([format!(
                "{defined} defined symbol(s), {} import(s)",
                p.import_count()
            )]),
        );
    }
}

/// Capability families keyed on imported symbol names and linked libraries.
struct Capability {
    id: &'static str,
    title: &'static str,
    severity: Severity,
    symbols: &'static [&'static str],
    /// Case-insensitive substrings of library names.
    libraries: &'static [&'static str],
}

const CAPABILITIES: &[Capability] = &[
    Capability {
        id: "cap-network",
        title: "Can use the network",
        severity: Severity::Info,
        symbols: &[
            "socket",
            "connect",
            "bind",
            "listen",
            "accept",
            "getaddrinfo",
            "gethostbyname",
            "sendto",
            "recvfrom",
            "WSAStartup",
            "InternetOpenA",
            "InternetOpenW",
            "WinHttpOpen",
            "curl_easy_init",
        ],
        libraries: &["ws2_32", "wininet", "winhttp", "libcurl"],
    },
    Capability {
        id: "cap-exec",
        title: "Can start other programs",
        severity: Severity::Info,
        symbols: &[
            "execve",
            "execv",
            "execvp",
            "execl",
            "execlp",
            "system",
            "popen",
            "fork",
            "vfork",
            "posix_spawn",
            "posix_spawnp",
            "CreateProcessA",
            "CreateProcessW",
            "ShellExecuteA",
            "ShellExecuteW",
            "WinExec",
        ],
        libraries: &[],
    },
    Capability {
        id: "cap-dynload",
        title: "Loads code or resolves symbols at runtime",
        severity: Severity::Info,
        symbols: &[
            "dlopen",
            "dlsym",
            "LoadLibraryA",
            "LoadLibraryW",
            "LoadLibraryExA",
            "LoadLibraryExW",
            "GetProcAddress",
            "NSCreateObjectFileImageFromMemory",
        ],
        libraries: &[],
    },
    Capability {
        id: "cap-memprotect",
        title: "Changes memory protection at runtime",
        severity: Severity::Info,
        symbols: &[
            "mprotect",
            "VirtualProtect",
            "VirtualProtectEx",
            "vm_protect",
            "mach_vm_protect",
        ],
        libraries: &[],
    },
    Capability {
        id: "cap-crypto",
        title: "Uses cryptography libraries",
        severity: Severity::Info,
        symbols: &[
            "CCCrypt",
            "CryptEncrypt",
            "CryptDecrypt",
            "BCryptEncrypt",
            "EVP_EncryptInit_ex",
            "EVP_DecryptInit_ex",
        ],
        libraries: &["libcrypto", "libssl", "bcrypt.dll", "crypt32", "libsodium"],
    },
    Capability {
        id: "cap-antidebug",
        title: "References debugger-detection APIs",
        severity: Severity::Notice,
        symbols: &[
            "ptrace",
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
        ],
        libraries: &[],
    },
    Capability {
        id: "cap-cross-process",
        title: "Can read or write another process's memory",
        severity: Severity::Notice,
        symbols: &[
            "WriteProcessMemory",
            "ReadProcessMemory",
            "VirtualAllocEx",
            "CreateRemoteThread",
            "process_vm_writev",
            "process_vm_readv",
            "task_for_pid",
            "mach_vm_write",
        ],
        libraries: &[],
    },
];

fn capabilities(p: &Program, out: &mut Vec<Finding>) {
    // Normalize imported names: Mach-O prefixes C symbols with '_'.
    let imports: BTreeSet<&str> = p
        .symbols
        .iter()
        .filter(|s| !s.defined)
        .map(|s| {
            if p.format == Format::MachO {
                s.name.strip_prefix('_').unwrap_or(&s.name)
            } else {
                s.name.as_str()
            }
        })
        .collect();
    for cap in CAPABILITIES {
        let mut ev: Vec<String> = cap
            .symbols
            .iter()
            .filter(|n| imports.contains(**n))
            .map(|n| format!("imports {n}"))
            .collect();
        ev.extend(
            p.libraries
                .iter()
                .filter(|l| {
                    let l = l.to_ascii_lowercase();
                    cap.libraries.iter().any(|m| l.contains(m))
                })
                .map(|l| format!("links {l}")),
        );
        if !ev.is_empty() {
            out.push(
                Finding::new(cap.severity, cap.id, cap.title)
                    .with(ev.into_iter().take(MAX_EVIDENCE)),
            );
        }
    }
}

fn indicators(strings: &[FoundString], out: &mut Vec<Finding>) {
    let schemes: Vec<String> = URL_SCHEMES.iter().map(|n| unmask(n)).collect();
    let urls = unique_hits(strings, |t| url_in(t, &schemes).map(|u| clip(u, 100)));
    if !urls.is_empty() {
        out.push(
            Finding::new(
                Severity::Info,
                "ind-url",
                format!("{} distinct embedded URL(s)", urls.len()),
            )
            .with(urls.into_iter().take(MAX_EVIDENCE)),
        );
    }

    let ips = unique_hits(strings, ipv4_in);
    if !ips.is_empty() {
        out.push(
            Finding::new(
                Severity::Info,
                "ind-ipv4",
                format!(
                    "{} distinct IPv4-address-like string(s) (may also be version numbers)",
                    ips.len()
                ),
            )
            .with(ips.into_iter().take(MAX_EVIDENCE)),
        );
    }

    let shell_names: Vec<String> = SHELLS.iter().map(|n| unmask(n)).collect();
    let shells = unique_hits(strings, |t| {
        let l = t.to_ascii_lowercase();
        shell_names
            .iter()
            .any(|m| l.contains(m))
            .then(|| clip(t, 100))
    });
    if !shells.is_empty() {
        out.push(
            Finding::new(Severity::Info, "ind-shell", "References a command shell")
                .with(shells.into_iter().take(MAX_EVIDENCE)),
        );
    }
}

/// Evidence lines for strings where `matcher` yields a display value, one per
/// distinct value at its first offset. Fat binaries repeat every string per
/// slice; counting those twice would overstate the signal.
fn unique_hits(strings: &[FoundString], matcher: impl Fn(&str) -> Option<String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    strings
        .iter()
        .filter_map(|s| {
            let v = matcher(&s.text)?;
            seen.insert(v.clone())
                .then(|| format!("@0x{:x} {v}", s.offset))
        })
        .collect()
}

/// The first URL inside `s`: from a scheme to the next whitespace, quote, or
/// bracket. A string that merely contains a URL reports the URL, not prose.
fn url_in<'a>(s: &'a str, schemes: &[String]) -> Option<&'a str> {
    let start = schemes.iter().filter_map(|sc| s.find(sc.as_str())).min()?;
    let rest = &s[start..];
    let end = rest
        .find(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`' | ')' | ']' | '}')
        })
        .unwrap_or(rest.len());
    // A host must follow the scheme: "http://https://" is two scheme names.
    let url = rest[..end].trim_end_matches(['.', ',', ';', ':']);
    let host = schemes
        .iter()
        .find_map(|sc| url.strip_prefix(sc.as_str()))?;
    let starts_ok = host.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '[');
    (starts_ok && !host.contains("://")).then_some(url)
}

/// First dotted-quad (each octet 0..=255, no leading zeros) inside `s`.
fn ipv4_in(s: &str) -> Option<String> {
    s.split(|c: char| !(c.is_ascii_digit() || c == '.'))
        .find(|tok| {
            let parts: Vec<&str> = tok.split('.').collect();
            parts.len() == 4
                && parts.iter().all(|p| {
                    !p.is_empty()
                        && p.len() <= 3
                        && !(p.len() > 1 && p.starts_with('0'))
                        && p.parse::<u16>().map(|v| v <= 255).unwrap_or(false)
                })
        })
        .map(str::to_string)
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max - 1).collect();
        t.push('…');
        t
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use repx_core::parse::{Perms, Section, Segment, SymKind, Symbol};
    use repx_core::{Arch, Endianness, WordSize};

    fn program(format: Format) -> Program {
        Program {
            format,
            arch: Arch::X86_64,
            endianness: Endianness::Little,
            word_size: WordSize::Bits64,
            entry: None,
            image_base: None,
            code_signature: None,
            segments: vec![],
            sections: vec![],
            symbols: vec![],
            libraries: vec![],
            file_base: 0,
            starts: vec![],
            slots: vec![],
            slot_library: Vec::new(),
            pointers: Vec::new(),
            callbacks: Vec::new(),
            notes: vec![],
        }
    }

    fn seg(name: &str, vaddr: u64, size: u64, perms: Perms) -> Segment {
        Segment {
            name: name.into(),
            vaddr,
            vsize: size,
            file_off: vaddr,
            file_size: size,
            perms,
        }
    }

    fn import(name: &str) -> Symbol {
        Symbol {
            name: name.into(),
            value: 0,
            size: 0,
            kind: SymKind::Other,
            global: true,
            defined: false,
            lib_ordinal: None,
        }
    }

    fn inspection(bytes: &[u8], p: Program) -> Inspection {
        Inspection {
            triage: repx_core::triage(bytes),
            program: Some(p),
        }
    }

    fn ids(f: &[Finding]) -> Vec<&'static str> {
        f.iter().map(|f| f.id).collect()
    }

    #[test]
    fn flags_wx_and_entry_outside_code_for_elf() {
        let mut p = program(Format::Elf);
        p.segments = vec![
            seg("LOAD", 0x400000, 0x1000, Perms::rwx(true, false, true)),
            seg("LOAD", 0x600000, 0x1000, Perms::rwx(true, true, true)),
        ];
        p.libraries = vec!["libc.so.6".into()];
        p.entry = Some(0x700000); // outside both
        let f = analyze(&inspection(&[0; 16], p), &[]);
        assert!(ids(&f).contains(&"wx-segment"));
        assert!(ids(&f).contains(&"entry-outside-code"));
        // Most severe first.
        assert_eq!(f[0].severity, Severity::Warning);
    }

    #[test]
    fn entry_inside_code_is_quiet() {
        let mut p = program(Format::Elf);
        p.segments = vec![seg("LOAD", 0x400000, 0x1000, Perms::rwx(true, false, true))];
        p.libraries = vec!["libc.so.6".into()];
        p.entry = Some(0x400100);
        assert!(!ids(&analyze(&inspection(&[0; 16], p), &[])).contains(&"entry-outside-code"));
    }

    #[test]
    fn pe_entry_uses_image_base_and_rvas() {
        let mut p = program(Format::Pe);
        p.image_base = Some(0x1_4000_0000);
        p.sections = vec![Section {
            name: ".text".into(),
            addr: 0x1000,
            offset: 0x400,
            size: 0x200,
            kind: String::new(),
            perms: Perms::rwx(true, false, true),
        }];
        p.entry = Some(0x1_4000_1010);
        assert!(
            !ids(&analyze(&inspection(&[0; 16], p.clone()), &[])).contains(&"entry-outside-code")
        );
        p.entry = Some(0x1_4000_9000);
        assert!(ids(&analyze(&inspection(&[0; 16], p), &[])).contains(&"entry-outside-code"));
    }

    #[test]
    fn capabilities_from_imports_and_libraries() {
        let mut p = program(Format::MachO);
        p.symbols = vec![
            import("_socket"),
            import("_connect"),
            import("_ptrace"),
            import("_printf"),
        ];
        p.libraries = vec!["/usr/lib/libcrypto.dylib".into()];
        let f = analyze(&inspection(&[0; 16], p), &[]);
        let net = f.iter().find(|f| f.id == "cap-network").expect("network");
        assert!(net.evidence.contains(&"imports socket".to_string()));
        assert!(ids(&f).contains(&"cap-antidebug"));
        assert!(ids(&f).contains(&"cap-crypto"));
        assert!(!ids(&f).contains(&"cap-exec"));
    }

    #[test]
    fn upx_markers_by_section_and_string() {
        let mut p = program(Format::Elf);
        p.sections = vec![Section {
            name: "UPX0".into(),
            addr: 0,
            offset: 0,
            size: 0,
            kind: String::new(),
            perms: Perms::default(),
        }];
        let s = vec![FoundString {
            offset: 0x40,
            text: "UPX!".into(),
            encoding: "ascii",
        }];
        let f = analyze(&inspection(&[0; 16], p), &s);
        let upx = f.iter().find(|f| f.id == "packer-upx").unwrap();
        assert_eq!(upx.evidence.len(), 2);
    }

    #[test]
    fn high_entropy_from_triage() {
        let noisy: Vec<u8> = (0..4096u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        let ins = Inspection {
            triage: repx_core::triage(&noisy),
            program: None,
        };
        assert!(
            ins.triage.entropy > HIGH_ENTROPY,
            "fixture entropy {}",
            ins.triage.entropy
        );
        assert!(ids(&analyze(&ins, &[])).contains(&"high-entropy"));
    }

    #[test]
    fn string_indicators() {
        let s = |t: &str| FoundString {
            offset: 0,
            text: t.into(),
            encoding: "ascii",
        };
        let strings = vec![
            s("GET https://example.invalid/x"),
            s("connect 10.0.0.1:443"),
            s("/bin/sh -c"),
            s("v1.02.3"),
        ];
        let f = analyze(
            &Inspection {
                triage: repx_core::triage(b"x"),
                program: None,
            },
            &strings,
        );
        assert!(ids(&f).contains(&"ind-url"));
        assert!(ids(&f).contains(&"ind-shell"));
        let url = f.iter().find(|f| f.id == "ind-url").unwrap();
        assert_eq!(url.evidence, vec!["@0x0 https://example.invalid/x"]);
        let ip = f.iter().find(|f| f.id == "ind-ipv4").unwrap();
        assert_eq!(ip.evidence.len(), 1, "{:?}", ip.evidence);
        assert_eq!(ipv4_in("999.1.1.1"), None);
        assert_eq!(ipv4_in("01.2.3.4"), None);
    }

    #[test]
    fn urls_are_extracted_not_quoted() {
        let schemes: Vec<String> = URL_SCHEMES.iter().map(|n| unmask(n)).collect();
        let u = |s: &'static str| url_in(s, &schemes);
        assert_eq!(
            u("See http://go/deadlock for details."),
            Some("http://go/deadlock")
        );
        assert_eq!(u("(\"https://a.invalid/x\")"), Some("https://a.invalid/x"));
        assert_eq!(u("https://a.invalid/x."), Some("https://a.invalid/x"));
        // Rule text that just names schemes is not a URL.
        assert_eq!(u("http://https://"), None);
        assert_eq!(u("http:// or https://"), None);
        assert_eq!(u("no url"), None);
    }

    /// The rules' own needles must not be findable in plaintext, or repX
    /// analyzing itself reports its rules (the bug this masking fixed).
    #[test]
    fn needles_are_masked() {
        for n in [&UPX_MAGIC[..], &UPX_INFO[..], URL_SCHEMES[0], SHELLS[3]] {
            let plain = unmask(n);
            assert!(!n.windows(plain.len()).any(|w| w == plain.as_bytes()));
            assert!(plain.is_ascii());
        }
        assert_eq!(unmask(&UPX_MAGIC), "UPX!");
        assert_eq!(unmask(SHELLS[1]), "/bin/bash");
    }

    #[test]
    fn duplicate_strings_count_once() {
        let s = |off: usize, t: &str| FoundString {
            offset: off,
            text: t.into(),
            encoding: "ascii",
        };
        // Same URL in two fat slices plus one distinct URL.
        let strings = vec![
            s(0x10, "http://a.invalid/x"),
            s(0x9010, "http://a.invalid/x"),
            s(0x20, "https://b.invalid"),
        ];
        let f = analyze(
            &Inspection {
                triage: repx_core::triage(b"x"),
                program: None,
            },
            &strings,
        );
        let url = f.iter().find(|f| f.id == "ind-url").unwrap();
        assert_eq!(
            url.evidence,
            vec!["@0x10 http://a.invalid/x", "@0x20 https://b.invalid"]
        );
        assert!(url.title.starts_with("2 distinct"));
    }

    #[test]
    fn real_object_file_is_reported_as_relocatable() {
        let b = include_bytes!("../../repx-core/tests/fixtures/hello_x64.o");
        let ins = repx_core::inspect(b);
        let strings = repx_core::strings::extract(b, 4);
        let f = analyze(&ins, &strings);
        assert!(ids(&f).contains(&"relocatable-object"), "{:?}", ids(&f));
        assert!(!ids(&f).contains(&"stripped"));
    }
}
