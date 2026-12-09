//! Identification: what built this, what's packed or embedded in it, and
//! where an analyst should start.
//!
//! Most of the time spent reverse engineering an unknown file goes into the
//! first question — *what is it?* — because the answer decides the whole
//! approach: a Go binary keeps its function names in `pclntab`, a .NET
//! assembly should be decompiled rather than disassembled, a PyInstaller
//! bundle must be extracted first, a firmware blob needs carving. `identify`
//! answers it in one static pass and turns the answer into a [`Step`]-by-step
//! playbook.
//!
//! Sources of evidence, all static:
//! - one multi-pattern scan over the raw bytes (magic numbers, marker strings,
//!   crypto constant tables), validated per signature to cut false positives;
//! - the structural [`Program`] (section names, symbols, linked libraries).
//!
//! Identification is not attribution: a match says a toolchain, library, or
//! table is present, with the evidence that shows it.

use crate::arch::Endianness::{Big, Little};
use crate::parse::Program;
use crate::read::{u16_at, u32_at, u64_at};
use crate::{Format, Inspection, Json};
use std::collections::BTreeMap;

/// What a [`Hit`] identifies. Ordered by how early it matters in triage.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Kind {
    Installer,
    Packer,
    Runtime,
    Toolchain,
    Library,
    Crypto,
    Embedded,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Installer => "installer",
            Kind::Packer => "packer",
            Kind::Runtime => "runtime",
            Kind::Toolchain => "toolchain",
            Kind::Library => "library",
            Kind::Crypto => "crypto",
            Kind::Embedded => "embedded",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Confidence {
    Medium,
    High,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

/// One identification with the facts behind it.
#[derive(Clone, Debug)]
pub struct Hit {
    pub kind: Kind,
    pub name: String,
    pub version: Option<String>,
    pub confidence: Confidence,
    /// File offset of the first piece of byte-level evidence, if any.
    pub offset: Option<usize>,
    /// Size in bytes when the format records it (embedded files).
    pub size: Option<u64>,
    pub evidence: Vec<String>,
}

/// One playbook entry: what to do next and why.
#[derive(Clone, Debug)]
pub struct Step {
    pub title: String,
    pub detail: String,
    /// Commands or tools that do this step (repx commands first).
    pub tools: Vec<String>,
}

/// The result of [`identify`].
#[derive(Clone, Debug, Default)]
pub struct Ident {
    pub hits: Vec<Hit>,
    pub playbook: Vec<Step>,
}

const MAX_EVIDENCE: usize = 6;
const MAX_EMBEDDED_PER_TYPE: usize = 8;
const MAX_EMBEDDED: usize = 48;

// ---------------------------------------------------------------------------
// Signature table
// ---------------------------------------------------------------------------

/// How a raw pattern match is confirmed and described.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Check {
    /// Marker string; the identification rules below interpret it.
    Marker,
    /// A crypto constant table; `&'static str` is the byte order.
    Table(&'static str),
    Elf,
    Pe,
    MachO,
    Zip,
    Gzip,
    Bzip2,
    Xz,
    SevenZip,
    Zstd,
    Lz4,
    Png,
    Jpeg,
    Gif,
    Pdf,
    Sqlite,
    Squashfs,
    Cpio,
    UImage,
    Dtb,
    Wasm,
    Dex,
    DerCert,
    Pem,
}

struct Sig {
    id: &'static str,
    name: &'static str,
    /// XOR-masked with [`MASK`]; use [`Sig::pattern`] for the real bytes.
    pat: &'static [u8],
    check: Check,
}

impl Sig {
    fn pattern(&self) -> Vec<u8> {
        self.pat.iter().map(|b| b ^ MASK).collect()
    }

    fn first_byte(&self) -> u8 {
        self.pat[0] ^ MASK
    }
}

const fn sig(id: &'static str, name: &'static str, pat: &'static [u8], check: Check) -> Sig {
    Sig {
        id,
        name,
        pat,
        check,
    }
}

/// Signatures are stored XOR-masked and unmasked only in memory at scan time
/// (the way AV engines store theirs). Otherwise every signature would sit in
/// plaintext in repX's own binary — and in anything else built with this
/// crate — and `repx id` would "find" all of them in itself.
const MASK: u8 = 0xa5;

/// Mask a literal at compile time; only the masked bytes reach the binary.
const fn m<const N: usize>(plain: &[u8; N]) -> [u8; N] {
    let mut out = [0u8; N];
    let mut i = 0;
    while i < N {
        out[i] = plain[i] ^ MASK;
        i += 1;
    }
    out
}

#[rustfmt::skip]
static SIGS: &[Sig] = &[
    // --- markers interpreted by the rules ---
    sig("go-buildinf", "", &m(b"\xff Go buildinf:"), Check::Marker),
    sig("go-version", "", &m(b"go1."), Check::Marker),
    sig("rustc-path", "", &m(b"/rustc/"), Check::Marker),
    sig("rust-unwrap", "", &m(b"called `Option::unwrap()` on a `None` value"), Check::Marker),
    sig("rust-backtrace", "", &m(b"RUST_BACKTRACE"), Check::Marker),
    sig("rustc-version", "", &m(b"rustc version "), Check::Marker),
    sig("gcc", "", &m(b"GCC: ("), Check::Marker),
    sig("clang", "", &m(b"clang version "), Check::Marker),
    sig("mingw", "", &m(b"Mingw-w64 runtime failure"), Check::Marker),
    sig("dotnet-bsjb", "", &m(b"BSJB"), Check::Marker),
    sig("dotnet-corexe", "", &m(b"_CorExeMain"), Check::Marker),
    sig("dotnet-cordll", "", &m(b"_CorDllMain"), Check::Marker),
    sig("pyinstaller", "", &m(b"MEI\x0c\x0b\x0a\x0b\x0e"), Check::Marker),
    sig("python-lib", "", &m(b"python3"), Check::Marker),
    sig("electron-asar", "", &m(b"electron.asar"), Check::Marker),
    sig("electron-node", "", &m(b"ELECTRON_RUN_AS_NODE"), Check::Marker),
    sig("node-pkg", "", &m(b"pkg/prelude/bootstrap.js"), Check::Marker),
    sig("node-sea", "", &m(b"NODE_SEA_FUSE_"), Check::Marker),
    sig("nim", "", &m(b"NimMainModule"), Check::Marker),
    sig("delphi", "", &m(b"Borland\\Delphi"), Check::Marker),
    sig("autoit", "", &m(b"AU3!EA06"), Check::Marker),
    sig("nsis", "", &m(b"NullsoftInst"), Check::Marker),
    sig("inno", "", &m(b"Inno Setup Setup Data ("), Check::Marker),
    sig("upx", "", &m(b"UPX!"), Check::Marker),
    sig("vermagic", "", &m(b"vermagic="), Check::Marker),
    sig("zlib-inflate", "", &m(b" inflate "), Check::Marker),
    sig("zlib-deflate", "", &m(b" deflate "), Check::Marker),
    sig("openssl", "", &m(b"OpenSSL "), Check::Marker),
    sig("libressl", "", &m(b"LibreSSL "), Check::Marker),
    // Never the bare word: it is also the display name below, so repX itself
    // (and any binary that merely mentions BoringSSL) would match.
    sig("boringssl", "", &m(b"compatible; BoringSSL"), Check::Marker),
    sig("boringssl-src", "", &m(b"third_party/boringssl/"), Check::Marker),
    sig("mbedtls", "", &m(b"mbed TLS "), Check::Marker),
    sig("libcurl", "", &m(b"libcurl/"), Check::Marker),
    sig("libpng", "", &m(b"libpng version "), Check::Marker),
    sig("lua", "", &m(b"Lua 5."), Check::Marker),

    // --- crypto constant tables (both byte orders where layout varies) ---
    sig("aes-sbox", "AES S-box", &m(b"\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5\x30\x01\x67\x2b\xfe\xd7\xab\x76"), Check::Table("byte")),
    sig("aes-inv-sbox", "AES inverse S-box", &m(b"\x52\x09\x6a\xd5\x30\x36\xa5\x38\xbf\x40\xa3\x9e\x81\xf3\xd7\xfb"), Check::Table("byte")),
    sig("aes-te0-le", "AES T-tables", &m(b"\xa5\x63\x63\xc6\x84\x7c\x7c\xf8"), Check::Table("little-endian")),
    sig("aes-te0-be", "AES T-tables", &m(b"\xc6\x63\x63\xa5\xf8\x7c\x7c\x84"), Check::Table("big-endian")),
    sig("sha256-k-le", "SHA-256 round constants", &m(b"\x98\x2f\x8a\x42\x91\x44\x37\x71\xcf\xfb\xc0\xb5"), Check::Table("little-endian")),
    sig("sha256-k-be", "SHA-256 round constants", &m(b"\x42\x8a\x2f\x98\x71\x37\x44\x91\xb5\xc0\xfb\xcf"), Check::Table("big-endian")),
    sig("sha256-h-le", "SHA-256 initial hash", &m(b"\x67\xe6\x09\x6a\x85\xae\x67\xbb"), Check::Table("little-endian")),
    sig("sha256-h-be", "SHA-256 initial hash", &m(b"\x6a\x09\xe6\x67\xbb\x67\xae\x85"), Check::Table("big-endian")),
    sig("sha512-k-le", "SHA-512 round constants", &m(b"\x22\xae\x28\xd7\x98\x2f\x8a\x42\xcd\x65\xef\x23"), Check::Table("little-endian")),
    sig("sha512-k-be", "SHA-512 round constants", &m(b"\x42\x8a\x2f\x98\xd7\x28\xae\x22\x71\x37\x44\x91"), Check::Table("big-endian")),
    sig("md5-t-le", "MD5 sine table", &m(b"\x78\xa4\x6a\xd7\x56\xb7\xc7\xe8"), Check::Table("little-endian")),
    sig("md5-t-be", "MD5 sine table", &m(b"\xd7\x6a\xa4\x78\xe8\xc7\xb7\x56"), Check::Table("big-endian")),
    sig("md5sha1-iv-le", "MD5/SHA-1 initial state", &m(b"\x01\x23\x45\x67\x89\xab\xcd\xef\xfe\xdc\xba\x98\x76\x54\x32\x10"), Check::Table("little-endian")),
    sig("md5sha1-iv-be", "MD5/SHA-1 initial state", &m(b"\x67\x45\x23\x01\xef\xcd\xab\x89\x98\xba\xdc\xfe\x10\x32\x54\x76"), Check::Table("big-endian")),
    sig("crc32-le", "CRC-32 table", &m(b"\x00\x00\x00\x00\x96\x30\x07\x77\x2c\x61\x0e\xee\xba\x51\x09\x99"), Check::Table("little-endian")),
    sig("crc32-be", "CRC-32 table", &m(b"\x00\x00\x00\x00\x77\x07\x30\x96\xee\x0e\x61\x2c\x99\x09\x51\xba"), Check::Table("big-endian")),
    sig("chacha-32", "ChaCha20/Salsa20 constant", &m(b"expand 32-byte k"), Check::Table("ASCII")),
    sig("chacha-16", "ChaCha20/Salsa20 constant", &m(b"expand 16-byte k"), Check::Table("ASCII")),
    sig("blowfish-le", "Blowfish P-array", &m(b"\x88\x6a\x3f\x24\xd3\x08\xa3\x85"), Check::Table("little-endian")),
    sig("blowfish-be", "Blowfish P-array", &m(b"\x24\x3f\x6a\x88\x85\xa3\x08\xd3"), Check::Table("big-endian")),
    sig("base64", "Base64 alphabet", &m(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"), Check::Table("ASCII")),

    // --- embedded files (carving) ---
    sig("emb-elf", "ELF executable", &m(b"\x7fELF"), Check::Elf),
    sig("emb-pe", "PE executable", &m(b"MZ"), Check::Pe),
    sig("emb-macho-le64", "Mach-O executable", &m(b"\xcf\xfa\xed\xfe"), Check::MachO),
    sig("emb-macho-le32", "Mach-O executable", &m(b"\xce\xfa\xed\xfe"), Check::MachO),
    sig("emb-macho-be64", "Mach-O executable", &m(b"\xfe\xed\xfa\xcf"), Check::MachO),
    sig("emb-macho-be32", "Mach-O executable", &m(b"\xfe\xed\xfa\xce"), Check::MachO),
    sig("emb-zip", "ZIP archive", &m(b"PK\x03\x04"), Check::Zip),
    sig("emb-gzip", "gzip stream", &m(b"\x1f\x8b\x08"), Check::Gzip),
    sig("emb-bzip2", "bzip2 stream", &m(b"BZh"), Check::Bzip2),
    sig("emb-xz", "xz stream", &m(b"\xfd7zXZ\x00"), Check::Xz),
    sig("emb-7z", "7-Zip archive", &m(b"7z\xbc\xaf\x27\x1c"), Check::SevenZip),
    sig("emb-zstd", "zstd frame", &m(b"\x28\xb5\x2f\xfd"), Check::Zstd),
    sig("emb-lz4", "LZ4 frame", &m(b"\x04\x22\x4d\x18"), Check::Lz4),
    sig("emb-png", "PNG image", &m(b"\x89PNG\r\n\x1a\n"), Check::Png),
    sig("emb-jpeg", "JPEG image", &m(b"\xff\xd8\xff"), Check::Jpeg),
    sig("emb-gif89", "GIF image", &m(b"GIF89a"), Check::Gif),
    sig("emb-gif87", "GIF image", &m(b"GIF87a"), Check::Gif),
    sig("emb-pdf", "PDF document", &m(b"%PDF-"), Check::Pdf),
    sig("emb-sqlite", "SQLite database", &m(b"SQLite format 3\x00"), Check::Sqlite),
    sig("emb-squashfs", "SquashFS filesystem", &m(b"hsqs"), Check::Squashfs),
    sig("emb-cpio", "cpio archive", &m(b"07070"), Check::Cpio),
    sig("emb-uimage", "U-Boot image", &m(b"\x27\x05\x19\x56"), Check::UImage),
    sig("emb-dtb", "device tree blob", &m(b"\xd0\x0d\xfe\xed"), Check::Dtb),
    sig("emb-wasm", "WebAssembly module", &m(b"\x00asm\x01\x00\x00\x00"), Check::Wasm),
    sig("emb-dex", "Android DEX", &m(b"dex\n0"), Check::Dex),
    sig("emb-der", "X.509 certificate (DER)", &m(b"\x30\x82"), Check::DerCert),
    sig("emb-pem", "PEM block", &m(b"-----BEGIN "), Check::Pem),
];

/// Single pass over `hay` finding up to `cap` offsets for every signature.
/// Patterns are bucketed by first byte so each position checks only the few
/// signatures that could start there.
fn scan(hay: &[u8], cap: usize) -> Vec<Vec<usize>> {
    let pats: Vec<Vec<u8>> = SIGS.iter().map(Sig::pattern).collect();
    let mut by_first: Vec<Vec<usize>> = vec![Vec::new(); 256];
    for (i, p) in pats.iter().enumerate() {
        by_first[p[0] as usize].push(i);
    }
    let mut out: Vec<Vec<usize>> = vec![Vec::new(); SIGS.len()];
    for (pos, &b) in hay.iter().enumerate() {
        for &i in &by_first[b as usize] {
            if out[i].len() < cap && hay[pos..].starts_with(&pats[i]) {
                out[i].push(pos);
            }
        }
    }
    out
}

/// Scan results keyed by signature id.
struct Found<'a> {
    bytes: &'a [u8],
    at: BTreeMap<&'static str, Vec<usize>>,
}

impl Found<'_> {
    fn all(&self, id: &str) -> &[usize] {
        self.at.get(id).map(Vec::as_slice).unwrap_or(&[])
    }

    fn first(&self, id: &str) -> Option<usize> {
        self.all(id).first().copied()
    }

    /// Version-like token right after the marker `id` (first match that has one).
    fn version(&self, id: &str, marker_len: usize) -> Option<(usize, String)> {
        self.all(id)
            .iter()
            .find_map(|&p| version_at(self.bytes, p + marker_len).map(|v| (p, v)))
    }
}

/// A version token starting exactly at `pos`: `digits(.digits)+` followed by
/// an optional short suffix — `1.2.13`, `1.0.2k`, `3.0.13-fips`,
/// `11.4.0-1ubuntu1~22.04`. Rejects look-alikes such as `1.BSJB`.
fn version_at(b: &[u8], pos: usize) -> Option<String> {
    fn digits(s: &[u8], i: &mut usize) -> bool {
        let start = *i;
        while *i < s.len() && s[*i].is_ascii_digit() && *i - start < 6 {
            *i += 1;
        }
        *i > start
    }
    let s = b.get(pos..)?;
    let mut i = 0;
    if !digits(s, &mut i) {
        return None;
    }
    let mut parts = 1;
    while s.get(i) == Some(&b'.') {
        let save = i;
        i += 1;
        if !digits(s, &mut i) {
            i = save;
            break;
        }
        parts += 1;
    }
    if parts < 2 {
        return None;
    }
    let core = i;
    while i < s.len()
        && i - core < 24
        && (s[i].is_ascii_alphanumeric() || matches!(s[i], b'.' | b'-' | b'+' | b'_' | b'~'))
    {
        i += 1;
    }
    let v = String::from_utf8_lossy(&s[..i]).into_owned();
    Some(v.trim_end_matches(['.', '-', '_']).to_string())
}

/// What may follow the version in a library's own banner: end of string, a
/// line break or closing paren, or a space leading into a date, feature list,
/// or copyright (digit, capital, `-`, `(`, or a second space). Lowercase prose
/// ("3.4 or later") means the version was merely mentioned.
fn banner_end_ok(b: &[u8], end: usize) -> bool {
    match b.get(end) {
        None | Some(0 | b'\n' | b'\r' | b')' | b',' | b'"') => true,
        Some(b' ') => {
            matches!(b.get(end + 1), Some(c) if c.is_ascii_digit() || c.is_ascii_uppercase() || matches!(c, b'-' | b'(' | b' '))
        }
        _ => false,
    }
}

/// Structural checks for markers whose bare string could appear by accident
/// (in docs, help text, or a binary that merely *mentions* the format).
fn marker_ok(id: &str, b: &[u8], p: usize) -> bool {
    let byte = |o: usize| b.get(p + o).copied();
    match id {
        // NSIS firstheader: flags u32, 0xDEADBEEF, then "NullsoftInst".
        "nsis" => p >= 4 && b[p - 4..p] == [0xef, 0xbe, 0xad, 0xde],
        // UPX headers carry a version (9..14 in the wild) and a format id,
        // right after the magic (PackHeader) or after a u16 size (l_info).
        "upx" => {
            let fmt = |v: Option<u8>, f: Option<u8>| {
                matches!(v, Some(9..=14)) && matches!(f, Some(1..=45))
            };
            fmt(byte(4), byte(5)) || fmt(byte(6), byte(7))
        }
        // Go build info: magic, then pointer size 4 or 8.
        "go-buildinf" => matches!(byte(14), Some(4 | 8)),
        // PyInstaller cookie: magic + 4×u32, then the Python library name.
        "pyinstaller" => b
            .get(p + 24..p + 30)
            .is_some_and(|n| n.eq_ignore_ascii_case(b"python") || n.starts_with(b"libpyt")),
        // Node's SEA fuse is flipped to ":1" only in a single-executable app;
        // every plain `node` binary carries the same fuse ending in ":0".
        "node-sea" => {
            b.get(p + 14..p + 46)
                .is_some_and(|h| h.iter().all(u8::is_ascii_hexdigit))
                && b.get(p + 46..p + 48) == Some(b":1")
        }
        // These always carry a version; without one it's not the real banner.
        "vermagic" => version_at(b, p + 9).is_some(),
        "inno" => version_at(b, p + 23).is_some(),
        _ => true,
    }
}

/// Text markers that begin with a letter must start a token: the byte before
/// them may not be alphanumeric. Real markers follow a NUL, quote, slash, or
/// binary data; a signature *database* (scanners, repX itself) packs its
/// literals back to back, and this keeps those from matching.
fn at_token_start(b: &[u8], p: usize, s: &Sig) -> bool {
    let textual = matches!(s.check, Check::Marker | Check::Table("ASCII"));
    !textual
        || !s.first_byte().is_ascii_alphanumeric()
        || p == 0
        || !b[p - 1].is_ascii_alphanumeric()
}

/// The printable token surrounding `pos` (stops at whitespace/NUL/quotes).
fn token_at(b: &[u8], pos: usize) -> String {
    let ok = |c: u8| c.is_ascii_graphic() && !matches!(c, b'"' | b'\'' | b'`');
    let mut start = pos;
    while start > 0 && pos - start < 48 && ok(b[start - 1]) {
        start -= 1;
    }
    let mut end = pos;
    while end < b.len() && end - pos < 48 && ok(b[end]) {
        end += 1;
    }
    String::from_utf8_lossy(&b[start..end]).into_owned()
}

// ---------------------------------------------------------------------------
// Identification
// ---------------------------------------------------------------------------

/// Identify toolchains, runtimes, packers, libraries, crypto tables, and
/// embedded files in `bytes`, and build a playbook. `ins` must come from the
/// same bytes.
pub fn identify(bytes: &[u8], ins: &Inspection) -> Ident {
    let raw = scan(bytes, 64);
    let found = Found {
        bytes,
        at: SIGS
            .iter()
            .zip(raw)
            .map(|(s, v)| {
                (
                    s.id,
                    v.into_iter()
                        .filter(|&p| {
                            at_token_start(bytes, p, s)
                                && (s.check != Check::Marker || marker_ok(s.id, bytes, p))
                        })
                        .collect(),
                )
            })
            .collect(),
    };
    let prog = ins.program.as_ref();
    let mut hits: Vec<Hit> = Vec::new();
    let mut add = |kind,
                   name: &str,
                   version: Option<String>,
                   confidence,
                   offset: Option<usize>,
                   evidence: Vec<String>| {
        hits.push(Hit {
            kind,
            name: name.to_string(),
            version,
            confidence,
            offset,
            size: None,
            evidence,
        })
    };
    let at = |p: usize| format!("@0x{p:x}");

    // ---- runtimes & toolchains ----
    let go_sections = prog
        .map(|p| {
            section_names(
                p,
                &["gopclntab", "go.buildinfo", "go_buildinfo", "gosymtab"],
            )
        })
        .unwrap_or_default();
    if found.first("go-buildinf").is_some() || !go_sections.is_empty() {
        let mut ev = go_sections;
        if let Some(p) = found.first("go-buildinf") {
            ev.insert(0, format!("Go build-info header {}", at(p)));
        }
        let version = found.version("go-version", 2).map(|(_, v)| v);
        add(
            Kind::Toolchain,
            "Go",
            version,
            Confidence::High,
            found.first("go-buildinf"),
            ev,
        );
    }

    let rust_syms = prog.map(rust_symbol_evidence).unwrap_or_default();
    let rustc_commit = found.all("rustc-path").iter().find_map(|&p| {
        let h = bytes.get(p + 7..p + 47)?;
        (h.iter().all(u8::is_ascii_hexdigit) && bytes.get(p + 47) == Some(&b'/'))
            .then(|| (p, String::from_utf8_lossy(h).into_owned()))
    });
    let rust_strings = ["rust-unwrap", "rust-backtrace"]
        .iter()
        .filter_map(|id| found.first(id))
        .collect::<Vec<_>>();
    if rustc_commit.is_some()
        || !rust_syms.is_empty()
        || rust_strings.len() == 2
        || found.first("rustc-version").is_some()
    {
        let mut ev = rust_syms;
        if let Some((p, h)) = &rustc_commit {
            ev.insert(
                0,
                format!("rustc source path {} (commit {})", at(*p), &h[..12]),
            );
        }
        for p in &rust_strings {
            ev.push(format!("Rust runtime string {}", at(*p)));
        }
        let version = found
            .version("rustc-version", 14)
            .map(|(_, v)| v)
            .or_else(|| {
                rustc_commit
                    .as_ref()
                    .map(|(_, h)| format!("rustc {}", &h[..9]))
            });
        let off = rustc_commit
            .as_ref()
            .map(|(p, _)| *p)
            .or(rust_strings.first().copied());
        add(Kind::Toolchain, "Rust", version, Confidence::High, off, ev);
    }

    if let Some(p) = prog {
        let cxx = cxx_evidence(p);
        if !cxx.is_empty() {
            add(Kind::Toolchain, "C++", None, Confidence::High, None, cxx);
        }
        let swift = swift_evidence(p);
        if !swift.is_empty() {
            add(
                Kind::Toolchain,
                "Swift",
                None,
                Confidence::High,
                None,
                swift,
            );
        }
        let objc = objc_evidence(p);
        if !objc.is_empty() {
            add(
                Kind::Toolchain,
                "Objective-C",
                None,
                Confidence::High,
                None,
                objc,
            );
        }
        if p.libraries
            .iter()
            .any(|l| l.contains("liblog.so") || l.contains("libandroid.so"))
        {
            add(
                Kind::Runtime,
                "Android NDK native code",
                None,
                Confidence::High,
                None,
                vec!["links Android system libraries (liblog/libandroid)".into()],
            );
        }
    }

    // Compilers named in embedded version strings (ELF .comment and friends).
    // "GCC: (<distro build>) <version>" — the version is mandatory.
    let gcc = found.all("gcc").iter().find_map(|&p| {
        let close = bytes[p..].iter().take(96).position(|&c| c == b')')?;
        version_at(bytes, p + close + 2).map(|v| (p, v))
    });
    if let Some((p, version)) = gcc {
        add(
            Kind::Toolchain,
            "GCC",
            Some(version),
            Confidence::High,
            Some(p),
            vec![format!(
                "compiler string {} {:?}",
                at(p),
                clip(&token_line(bytes, p), 72)
            )],
        );
    }
    if let Some((p, v)) = found.version("clang", 14) {
        let apple = p >= 6 && &bytes[p - 6..p] == b"Apple ";
        add(
            Kind::Toolchain,
            if apple { "Apple clang" } else { "clang" },
            Some(v),
            Confidence::High,
            Some(p),
            vec![format!("compiler string {}", at(p))],
        );
    }
    if ins.triage.detection.format == Format::Pe {
        if let Some(rich) = rich_header(bytes) {
            add(
                Kind::Toolchain,
                "MSVC",
                None,
                Confidence::High,
                Some(rich),
                vec![format!("Rich header {} (Microsoft linker)", at(rich))],
            );
        }
    }
    if let Some(p) = found.first("mingw") {
        add(
            Kind::Toolchain,
            "MinGW-w64",
            None,
            Confidence::High,
            Some(p),
            vec![format!("runtime string {}", at(p))],
        );
    }
    if let Some(p) = found.first("nim").or_else(|| {
        prog.and_then(|pr| {
            pr.symbols
                .iter()
                .any(|s| s.name.contains("NimMain"))
                .then_some(0)
        })
    }) {
        add(
            Kind::Toolchain,
            "Nim",
            None,
            Confidence::High,
            (p != 0).then_some(p),
            vec!["NimMain entry glue".into()],
        );
    }
    if let Some(p) = found.first("delphi") {
        add(
            Kind::Toolchain,
            "Delphi",
            None,
            Confidence::Medium,
            Some(p),
            vec![format!("Delphi RTL registry path {}", at(p))],
        );
    }

    // .NET: metadata root "BSJB" with version 1.1, or the CLR entry stub.
    let bsjb = found.all("dotnet-bsjb").iter().copied().find(|&p| {
        u16_at(bytes, p + 4, Little) == Some(1) && u16_at(bytes, p + 6, Little) == Some(1)
    });
    let cor = found
        .first("dotnet-corexe")
        .or(found.first("dotnet-cordll"));
    let mscoree = prog.is_some_and(|p| {
        p.libraries
            .iter()
            .any(|l| l.eq_ignore_ascii_case("mscoree.dll"))
    });
    if bsjb.is_some() || (cor.is_some() && mscoree) {
        let mut ev = Vec::new();
        if let Some(p) = bsjb {
            ev.push(format!("CLR metadata root \"BSJB\" {}", at(p)));
        }
        if mscoree {
            ev.push("imports mscoree.dll".into());
        }
        add(
            Kind::Runtime,
            ".NET (CLR)",
            None,
            Confidence::High,
            bsjb,
            ev,
        );
    }

    match ins.triage.detection.format {
        Format::JavaClass => add(
            Kind::Runtime,
            "Java bytecode",
            None,
            Confidence::High,
            Some(0),
            vec!["class file magic".into()],
        ),
        Format::Zip(crate::ZipKind::Jar) => add(
            Kind::Runtime,
            "Java archive (JAR)",
            None,
            Confidence::High,
            Some(0),
            vec!["ZIP with META-INF/MANIFEST.MF".into()],
        ),
        Format::Zip(crate::ZipKind::Apk) => add(
            Kind::Runtime,
            "Android app (APK)",
            None,
            Confidence::High,
            Some(0),
            vec!["ZIP with AndroidManifest.xml / classes.dex".into()],
        ),
        Format::Dex => add(
            Kind::Runtime,
            "Android DEX bytecode",
            None,
            Confidence::High,
            Some(0),
            vec!["dex magic".into()],
        ),
        Format::Wasm => add(
            Kind::Runtime,
            "WebAssembly module",
            None,
            Confidence::High,
            Some(0),
            vec!["\\0asm magic".into()],
        ),
        _ => {}
    }

    // WebAssembly says who built it: the `producers` section, plus the host
    // ABI visible in import names.
    if ins.triage.detection.format == Format::Wasm {
        if let Ok(m) = crate::wasm::parse_module(bytes) {
            for (field, vals) in &m.producers {
                for (name, ver) in vals {
                    let what = match field.as_str() {
                        "language" => "language",
                        "processed-by" => "processed by",
                        "sdk" => "SDK",
                        other => other,
                    };
                    add(
                        Kind::Toolchain,
                        name,
                        version_at(ver.as_bytes(), 0),
                        Confidence::High,
                        None,
                        vec![format!(
                            "producers section: {what} {name}{}",
                            if ver.is_empty() {
                                String::new()
                            } else {
                                format!(" {ver}")
                            }
                        )],
                    );
                }
            }
            let any = |p: &dyn Fn(&crate::wasm::Import) -> bool| m.imports.iter().find(|i| p(i));
            if let Some(i) = any(&|i| i.module.starts_with("wasi")) {
                add(
                    Kind::Runtime,
                    "WASI",
                    None,
                    Confidence::High,
                    None,
                    vec![format!("imports from {}", i.module)],
                );
            }
            if let Some(i) =
                any(&|i| i.field.starts_with("emscripten_") || i.field.starts_with("__syscall_"))
            {
                add(
                    Kind::Toolchain,
                    "Emscripten",
                    None,
                    Confidence::High,
                    None,
                    vec![format!("imports {}.{}", i.module, i.field)],
                );
            }
            if let Some(i) = any(&|i| {
                i.module == "wbg" || i.module.ends_with("_bg.js") || i.field.starts_with("__wbg_")
            }) {
                add(
                    Kind::Toolchain,
                    "wasm-bindgen",
                    None,
                    Confidence::High,
                    None,
                    vec![format!("imports {}.{}", i.module, i.field)],
                );
            }
            if let Some(i) = any(&|i| i.module == "go" || i.module == "gojs") {
                add(
                    Kind::Toolchain,
                    "Go (js/wasm)",
                    None,
                    Confidence::High,
                    None,
                    vec![format!("imports from {}", i.module)],
                );
            }
        }
    }

    if let Some(p) = found.first("pyinstaller") {
        let py = found
            .first("python-lib")
            .map(|q| token_at(bytes, q))
            .filter(|t| t.len() < 40);
        let mut ev = vec![format!("PyInstaller archive cookie {}", at(p))];
        if let Some(t) = &py {
            ev.push(format!("bundles {t}"));
        }
        add(
            Kind::Runtime,
            "Python (PyInstaller bundle)",
            None,
            Confidence::High,
            Some(p),
            ev,
        );
    }
    let electron: Vec<usize> = ["electron-asar", "electron-node"]
        .iter()
        .filter_map(|id| found.first(id))
        .collect();
    if !electron.is_empty() {
        add(
            Kind::Runtime,
            "Electron",
            None,
            Confidence::High,
            electron.first().copied(),
            electron
                .iter()
                .map(|p| format!("Electron runtime string {}", at(*p)))
                .collect(),
        );
    }
    if let Some(p) = found.first("node-sea") {
        add(
            Kind::Runtime,
            "Node.js single-executable app",
            None,
            Confidence::High,
            Some(p),
            vec![format!("SEA fuse set to 1 {}", at(p))],
        );
    }
    if let Some(p) = found.first("node-pkg") {
        add(
            Kind::Runtime,
            "Node.js (vercel/pkg bundle)",
            None,
            Confidence::High,
            Some(p),
            vec![format!("pkg bootstrap path {}", at(p))],
        );
    }
    if let Some(p) = found.first("autoit") {
        add(
            Kind::Runtime,
            "AutoIt compiled script",
            None,
            Confidence::High,
            Some(p),
            vec![format!("AutoIt script header {}", at(p))],
        );
    }
    if let Some(p) = found.first("vermagic") {
        add(
            Kind::Runtime,
            "Linux kernel module",
            None,
            Confidence::High,
            Some(p),
            vec![clip(&token_line(bytes, p), 96)],
        );
    }

    // ---- installers & packers ----
    if let Some(p) = found.first("nsis") {
        add(
            Kind::Installer,
            "NSIS installer",
            None,
            Confidence::High,
            Some(p),
            vec![format!("NullsoftInst header {}", at(p))],
        );
    }
    if let Some((p, v)) = found
        .version("inno", 23)
        .or_else(|| found.first("inno").map(|p| (p, String::new())))
    {
        add(
            Kind::Installer,
            "Inno Setup installer",
            (!v.is_empty()).then_some(v),
            Confidence::High,
            Some(p),
            vec![format!("setup data marker {}", at(p))],
        );
    }
    // Section names need a parsed image; the UPX magic doesn't — and packed
    // files are exactly the ones whose structure may not parse.
    {
        for (marks, name, protector) in PACKER_SECTIONS {
            let ev: Vec<String> = prog
                .map(|p| {
                    p.sections
                        .iter()
                        .map(|s| s.name.rsplit(',').next().unwrap_or(&s.name).to_string())
                        .chain(p.segments.iter().map(|s| s.name.clone()))
                        .filter(|n| marks.iter().any(|m| n.eq_ignore_ascii_case(m)))
                        .map(|n| format!("section {n}"))
                        .collect()
                })
                .unwrap_or_default();
            let upx_magic = (*name == "UPX").then(|| found.first("upx")).flatten();
            if !ev.is_empty() || upx_magic.is_some() {
                let mut ev = ev;
                if let Some(m) = upx_magic {
                    ev.push(format!("UPX header magic {}", at(m)));
                }
                let kind_name = if *protector {
                    format!("{name} (protector)")
                } else {
                    name.to_string()
                };
                add(
                    Kind::Packer,
                    &kind_name,
                    None,
                    Confidence::High,
                    upx_magic,
                    ev,
                );
            }
        }
    }

    // ---- libraries with versions ----
    for (id, name, marker_len) in [
        ("openssl", "OpenSSL", 8usize),
        ("libressl", "LibreSSL", 9),
        ("mbedtls", "Mbed TLS", 9),
        ("libcurl", "libcurl", 8),
        ("libpng", "libpng", 15),
        ("lua", "Lua", 4),
    ] {
        // Only a real banner counts: "OpenSSL 1.1.1w  11 Sep 2023",
        // "LibreSSL 3.3.6\0", "libcurl/8.4.0 SecureTransport …" — not prose
        // that mentions a version ("requires OpenSSL 3.4 or later").
        let banner = found.all(id).iter().find_map(|&p| {
            let v = version_at(bytes, p + marker_len)?;
            let end = p + marker_len + v.len();
            // "OpenSSL 1.1.1 (compatible; BoringSSL)" is BoringSSL's banner.
            let compat = bytes
                .get(end..)
                .is_some_and(|t| t.starts_with(b" (compatible;"));
            (!compat && banner_end_ok(bytes, end)).then_some((p, v))
        });
        if let Some((p, v)) = banner {
            add(
                Kind::Library,
                name,
                Some(v),
                Confidence::High,
                Some(p),
                vec![format!(
                    "version string {} {:?}",
                    at(p),
                    clip(&token_line(bytes, p), 64)
                )],
            );
        }
    }
    // BoringSSL reports itself through OpenSSL's version text; Chromium-based
    // builds (Electron, CEF) also keep its source paths in assertions.
    let boring = found
        .first("boringssl")
        .map(|p| (p, "version text"))
        .or_else(|| found.first("boringssl-src").map(|p| (p, "source path")));
    if let Some((p, why)) = boring {
        add(
            Kind::Library,
            "BoringSSL",
            None,
            Confidence::Medium,
            Some(p),
            vec![format!(
                "{why} {} {:?}",
                at(p),
                clip(&token_line(bytes, p), 64)
            )],
        );
    }
    // zlib embeds " inflate 1.2.13 Copyright 1995-2022 Mark Adler".
    let zlib = ["zlib-inflate", "zlib-deflate"].iter().find_map(|id| {
        found.all(id).iter().find_map(|&p| {
            let v = version_at(bytes, p + 9)?;
            bytes[p + 9 + v.len()..]
                .starts_with(b" Copyright")
                .then_some((p, v))
        })
    });
    if let Some((p, v)) = zlib {
        add(
            Kind::Library,
            "zlib",
            Some(v),
            Confidence::High,
            Some(p),
            vec![format!("copyright banner {}", at(p))],
        );
    }
    if let Some(p) = prog {
        if p.symbols
            .iter()
            .any(|s| s.defined && s.name.trim_start_matches('_').starts_with("sqlite3_open"))
            && !hits.iter().any(|h| h.name == "SQLite")
        {
            hits.push(Hit {
                kind: Kind::Library,
                name: "SQLite".into(),
                version: None,
                confidence: Confidence::High,
                offset: None,
                size: None,
                evidence: vec!["defines sqlite3_open* (statically linked)".into()],
            });
        }
        if p.libraries
            .iter()
            .any(|l| l.contains("QtCore") || l.contains("Qt5Core") || l.contains("Qt6Core"))
        {
            hits.push(Hit {
                kind: Kind::Library,
                name: "Qt".into(),
                version: None,
                confidence: Confidence::High,
                offset: None,
                size: None,
                evidence: vec!["links QtCore".into()],
            });
        }
    }

    // ---- crypto tables (one hit per algorithm) ----
    let mut crypto: BTreeMap<&'static str, Vec<String>> = BTreeMap::new();
    let mut crypto_first: BTreeMap<&'static str, usize> = BTreeMap::new();
    for s in SIGS {
        if let Check::Table(order) = s.check {
            for &p in found.all(s.id).iter().take(3) {
                crypto
                    .entry(s.name)
                    .or_default()
                    .push(format!("{order} table {}", at(p)));
                let e = crypto_first.entry(s.name).or_insert(p);
                *e = (*e).min(p);
            }
        }
    }
    // SHA-1 extends the MD5 IV with a fifth word; name it when present.
    let sha1 = ["md5sha1-iv-le", "md5sha1-iv-be"].iter().any(|id| {
        found.all(id).iter().any(|&p| {
            let tail = bytes.get(p + 16..p + 20);
            tail == Some(&[0xf0, 0xe1, 0xd2, 0xc3]) || tail == Some(&[0xc3, 0xd2, 0xe1, 0xf0])
        })
    });
    for (name, ev) in crypto {
        let shown = if name == "MD5/SHA-1 initial state" && sha1 {
            "SHA-1 initial state"
        } else {
            name
        };
        hits.push(Hit {
            kind: Kind::Crypto,
            name: shown.into(),
            version: None,
            confidence: Confidence::High,
            offset: crypto_first.get(name).copied(),
            size: None,
            evidence: ev.into_iter().take(MAX_EVIDENCE).collect(),
        });
    }

    // ---- embedded files ----
    hits.extend(embedded(bytes, ins, &found));

    // Merge duplicates (same kind+name), keep most informative version.
    let mut merged: Vec<Hit> = Vec::new();
    for h in hits {
        if h.kind == Kind::Embedded {
            merged.push(h);
            continue;
        }
        match merged
            .iter_mut()
            .find(|m| m.kind == h.kind && m.name == h.name)
        {
            Some(m) => {
                if m.version.is_none() {
                    m.version = h.version;
                }
                m.offset = m.offset.or(h.offset);
                for e in h.evidence {
                    if m.evidence.len() < MAX_EVIDENCE && !m.evidence.contains(&e) {
                        m.evidence.push(e);
                    }
                }
            }
            None => merged.push(h),
        }
    }
    merged.sort_by(|a, b| {
        a.kind.cmp(&b.kind).then(
            a.offset
                .unwrap_or(usize::MAX)
                .cmp(&b.offset.unwrap_or(usize::MAX)),
        )
    });
    for h in &mut merged {
        h.evidence.truncate(MAX_EVIDENCE);
    }

    let playbook = playbook(&merged, ins);
    Ident {
        hits: merged,
        playbook,
    }
}

/// (section/segment names, display name, is_commercial_protector)
static PACKER_SECTIONS: &[(&[&str], &str, bool)] = &[
    (&["UPX0", "UPX1", "UPX2", ".UPX0", ".UPX1"], "UPX", false),
    (&[".MPRESS1", ".MPRESS2"], "MPRESS", false),
    (&[".aspack", ".adata"], "ASPack", false),
    (
        &["PEC2", "pec1", "pec2", "PEC2TO", "PEC2MO"],
        "PECompact",
        false,
    ),
    (&[".petite"], "Petite", false),
    (&[".themida", ".winlice"], "Themida/WinLicense", true),
    (&[".vmp0", ".vmp1", ".vmp2"], "VMProtect", true),
    (&[".enigma1", ".enigma2"], "Enigma Protector", true),
];

fn section_names(p: &Program, needles: &[&str]) -> Vec<String> {
    p.sections
        .iter()
        .filter(|s| needles.iter().any(|n| s.name.contains(n)))
        .map(|s| format!("section {}", s.name))
        .take(3)
        .collect()
}

/// Legacy Rust mangling ends in `17h<16 hex>E`; v0 mangling starts `_R`.
fn rust_symbol_evidence(p: &Program) -> Vec<String> {
    // Byte-wise: names come from untrusted binaries and may not be ASCII, so
    // never slice the &str at computed offsets.
    let legacy = |n: &str| {
        let b = n.trim_start_matches('_').as_bytes();
        let l = b.len();
        l > 22
            && b.starts_with(b"ZN")
            && b[l - 1] == b'E'
            && &b[l - 20..l - 17] == b"17h"
            && b[l - 17..l - 1].iter().all(u8::is_ascii_hexdigit)
    };
    let v0 = |n: &str| {
        n.trim_start_matches('_').starts_with("RNv")
            || n.trim_start_matches('_').starts_with("RINv")
    };
    let named = |n: &str| {
        n.contains("rust_begin_unwind") || n.contains("rust_panic") || n.contains("__rust_alloc")
    };
    let count = p
        .symbols
        .iter()
        .filter(|s| legacy(&s.name) || v0(&s.name) || named(&s.name))
        .count();
    if count == 0 {
        return Vec::new();
    }
    vec![format!("{count} Rust-mangled or Rust-runtime symbol(s)")]
}

fn cxx_evidence(p: &Program) -> Vec<String> {
    let mut ev = Vec::new();
    let std = p
        .symbols
        .iter()
        .filter(|s| {
            let n = s.name.trim_start_matches('_');
            n.starts_with("ZNSt")
                || n.starts_with("ZNKSt")
                || n.starts_with("ZTVSt")
                || n == "cxa_throw"
                || n == "gxx_personality_v0"
        })
        .count();
    if std > 0 {
        ev.push(format!("{std} C++ standard-library / ABI symbol(s)"));
    }
    for l in &p.libraries {
        let l2 = l.to_ascii_lowercase();
        if l2.contains("libstdc++")
            || l2.contains("libc++.")
            || l2.contains("msvcp")
            || l2.contains("vcruntime")
        {
            ev.push(format!("links {l}"));
        }
    }
    ev
}

fn swift_evidence(p: &Program) -> Vec<String> {
    let mut ev: Vec<String> = p
        .libraries
        .iter()
        .filter(|l| l.contains("libswiftCore"))
        .map(|l| format!("links {l}"))
        .collect();
    if p.sections.iter().any(|s| s.name.contains("__swift5_")) {
        ev.push("__swift5_* metadata sections".into());
    }
    ev
}

fn objc_evidence(p: &Program) -> Vec<String> {
    let mut ev = Vec::new();
    if p.sections
        .iter()
        .any(|s| s.name.contains("__objc_classlist") || s.name.contains("__objc_methname"))
    {
        ev.push("__objc_* metadata sections".into());
    }
    if p.symbols
        .iter()
        .any(|s| !s.defined && s.name.trim_start_matches('_') == "objc_msgSend")
    {
        ev.push("imports objc_msgSend".into());
    }
    ev
}

/// Offset of the "Rich" marker in a PE's DOS-stub area (MSVC linker).
fn rich_header(b: &[u8]) -> Option<usize> {
    let pe_off = u32_at(b, 0x3c, Little)? as usize;
    let end = pe_off.min(b.len()).min(0x1000);
    (0x80..end.saturating_sub(4)).find(|&i| &b[i..i + 4] == b"Rich")
}

/// The printable run containing `pos`, for showing a whole banner line.
fn token_line(b: &[u8], pos: usize) -> String {
    let ok = |c: u8| (0x20..0x7f).contains(&c);
    let mut start = pos;
    while start > 0 && pos - start < 80 && ok(b[start - 1]) {
        start -= 1;
    }
    let mut end = pos;
    while end < b.len() && end - pos < 120 && ok(b[end]) {
        end += 1;
    }
    String::from_utf8_lossy(&b[start..end]).into_owned()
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

// ---------------------------------------------------------------------------
// Embedded files
// ---------------------------------------------------------------------------

/// Suffix for embedded hits inside a code-signature blob.
pub const IN_CODE_SIGNATURE: &str = " (code signature)";

fn embedded(b: &[u8], ins: &Inspection, found: &Found<'_>) -> Vec<Hit> {
    let container = ins.triage.detection.format;
    // Code-signature blobs of every slice: their certificates are signing
    // metadata, labeled as such rather than reported as carvable content.
    let codesig: Vec<(u64, u64)> = if container == Format::MachOFat {
        (0..32)
            .map_while(|i| crate::parse::macho::parse_fat_slice(b, i))
            .filter_map(|p| p.code_signature)
            .collect()
    } else {
        ins.program
            .iter()
            .filter_map(|p| p.code_signature)
            .collect()
    };
    let in_sig = |p: usize| {
        codesig
            .iter()
            .any(|&(o, s)| (p as u64) >= o && (p as u64) < o.saturating_add(s))
    };
    let mut out: Vec<Hit> = Vec::new();
    for s in SIGS {
        let mut taken = 0;
        for &p in found.all(s.id) {
            if out.len() >= MAX_EMBEDDED || taken >= MAX_EMBEDDED_PER_TYPE {
                break;
            }
            if p == 0 {
                continue; // that's the file itself
            }
            // Members of the container format are not "embedded" finds.
            match (container, s.check) {
                (Format::MachOFat, Check::MachO) | (Format::Zip(_), Check::Zip) => continue,
                _ => {}
            }
            if let Some((name, size)) = validate(b, p, s) {
                taken += 1;
                let name = if in_sig(p) {
                    format!("{name}{IN_CODE_SIGNATURE}")
                } else {
                    name
                };
                out.push(Hit {
                    kind: Kind::Embedded,
                    name,
                    version: None,
                    confidence: Confidence::High,
                    offset: Some(p),
                    size,
                    evidence: vec![format!("{} @0x{p:x}", hex_preview(b, p))],
                });
            }
        }
    }
    out.sort_by_key(|h| h.offset);
    out
}

fn hex_preview(b: &[u8], p: usize) -> String {
    b[p..b.len().min(p + 8)]
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Confirm a candidate at `p`; returns the display name and size if known.
fn validate(b: &[u8], p: usize, s: &Sig) -> Option<(String, Option<u64>)> {
    let name = s.name.to_string();
    let get = |o: usize| b.get(p + o).copied();
    let ok = match s.check {
        Check::Marker | Check::Table(_) => return None,
        Check::Elf => {
            matches!(get(4), Some(1 | 2)) && matches!(get(5), Some(1 | 2)) && get(6) == Some(1)
        }
        Check::Pe => {
            let e = u32_at(b, p + 0x3c, Little)? as usize;
            (0x40..=0x1000).contains(&e) && b.get(p + e..p + e + 4) == Some(b"PE\0\0")
        }
        Check::MachO => {
            let end = if b[p] == 0xfe { Big } else { Little };
            let cpu = u32_at(b, p + 4, end)?;
            let ftype = u32_at(b, p + 12, end)?;
            matches!(cpu & !0x0100_0000, 7 | 12 | 18) && (1..=12).contains(&ftype)
        }
        Check::Zip => {
            u16_at(b, p + 4, Little)? <= 63
                && matches!(
                    u16_at(b, p + 8, Little)?,
                    0 | 8 | 9 | 12 | 14 | 93 | 95 | 99
                )
        }
        // Every decoder carries its format's magic as a constant, so magic
        // alone is not a file: each check below looks past it at structure.
        // gzip: flags, then XFL (0/2/4) and OS (0..13 or 255) after mtime.
        Check::Gzip => {
            get(3)? & 0xe0 == 0
                && matches!(get(8), Some(0 | 2 | 4))
                && matches!(get(9), Some(0..=13 | 255))
        }
        Check::Bzip2 => {
            matches!(get(3), Some(b'1'..=b'9'))
                && b.get(p + 4..p + 10) == Some(&[0x31, 0x41, 0x59, 0x26, 0x53, 0x59])
        }
        // xz stream header: flags (zero byte + known check type) followed by
        // the CRC-32 of those two flag bytes — a definitive test.
        Check::Xz => {
            get(6) == Some(0)
                && matches!(get(7), Some(0 | 1 | 4 | 10))
                && u32_at(b, p + 8, Little)? == crc32(b.get(p + 6..p + 8)?)
        }
        // 7z signature header version 0.x.
        Check::SevenZip => get(6) == Some(0) && matches!(get(7), Some(0..=4)),
        // GIF: walk the block chain to the 0x3B trailer (like PNG's IEND).
        Check::Gif => return gif_size(b, p).map(|size| (name, Some(size))),
        // SQLite header: power-of-two page size, file formats 1/2, and the
        // fixed payload fractions 64/32/32.
        Check::Sqlite => {
            let page = u16_at(b, p + 16, Big)?;
            (page == 1 || (page >= 512 && page.is_power_of_two()))
                && matches!(get(18), Some(1 | 2))
                && matches!(get(19), Some(1 | 2))
                && b.get(p + 21..p + 24) == Some(&[64, 32, 32])
        }
        // Wasm: the first section id must be a defined one (0..=13).
        Check::Wasm => matches!(get(8), Some(0..=13)),
        Check::Zstd => zstd_frame_ok(b, p),
        Check::Lz4 => get(4)? >> 6 == 1,
        // PNG: the chunk chain must reach IEND.
        Check::Png => return png_size(b, p).map(|size| (name, Some(size))),
        Check::Jpeg => {
            (get(3) == Some(0xe0) && b.get(p + 6..p + 11) == Some(b"JFIF\0"))
                || (get(3) == Some(0xe1) && b.get(p + 6..p + 11) == Some(b"Exif\0"))
        }
        // PDF: header line, then an indirect object soon after.
        Check::Pdf => {
            matches!(b.get(p + 5..p + 7), Some(b"1.") | Some(b"2."))
                && matches!(get(8), Some(b'\r' | b'\n'))
                && b[p..b.len().min(p + 1024)].windows(4).any(|w| w == b" obj")
        }
        Check::Squashfs => {
            if u16_at(b, p + 28, Little)? != 4 {
                return None;
            }
            return Some((name, u64_at(b, p + 40, Little)));
        }
        Check::Cpio => {
            matches!(get(5), Some(b'1' | b'2'))
                && b.get(p + 6..p + 14)?.iter().all(u8::is_ascii_hexdigit)
        }
        Check::UImage => {
            let data = u32_at(b, p + 12, Big)? as u64;
            if data == 0 || data > b.len() as u64 {
                return None;
            }
            return Some((name, Some(data + 64)));
        }
        Check::Dtb => {
            let total = u32_at(b, p + 4, Big)? as u64;
            let ver = u32_at(b, p + 20, Big)?;
            if !(0x40..=(b.len() - p) as u64).contains(&total) || !(16..=17).contains(&ver) {
                return None;
            }
            return Some((name, Some(total)));
        }
        Check::Dex => {
            b.get(p + 5..p + 7)
                .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
                && get(7) == Some(0)
        }
        Check::DerCert => {
            if b.get(p + 4..p + 6) != Some(&[0x30, 0x82])
                || b.get(p + 8..p + 13) != Some(&[0xa0, 0x03, 0x02, 0x01, 0x02])
            {
                return None;
            }
            return Some((name, u16_at(b, p + 2, Big).map(|l| l as u64 + 4)));
        }
        Check::Pem => {
            let rest = b.get(p + 11..b.len().min(p + 60))?;
            let end = rest.windows(5).position(|w| w == b"-----")?;
            let label = &rest[..end];
            if label.is_empty() || !label.iter().all(|&c| c.is_ascii_uppercase() || c == b' ') {
                return None;
            }
            // Real PEM has a base64 body; a bare header is a parser constant.
            let body = p + 11 + end + 5;
            let body = b.get(body..).map(|r| {
                r.iter()
                    .skip_while(|&&c| c == b'\r' || c == b'\n')
                    .take(16)
                    .collect::<Vec<_>>()
            })?;
            if body.len() < 16
                || !body
                    .iter()
                    .all(|&&c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
            {
                return None;
            }
            let label = String::from_utf8_lossy(label).into_owned();
            return Some((format!("PEM {}", label.to_ascii_lowercase()), None));
        }
    };
    ok.then_some((name, None))
}

/// CRC-32 (IEEE, reflected) — used to confirm xz stream headers.
fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// A zstd frame header followed by a plausible first block header: the
/// reserved FHD bit clear, block type not "reserved", size ≤ 128 KiB.
fn zstd_frame_ok(b: &[u8], p: usize) -> bool {
    let Some(&fhd) = b.get(p + 4) else {
        return false;
    };
    if fhd & 0x08 != 0 {
        return false;
    }
    let single = fhd & 0x20 != 0;
    let dict = [0usize, 1, 2, 4][(fhd & 3) as usize];
    let fcs = match fhd >> 6 {
        0 => usize::from(single),
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let block = p + 5 + usize::from(!single) + dict + fcs;
    let Some(h) = b.get(block..block + 3) else {
        return false;
    };
    let header = u32::from(h[0]) | u32::from(h[1]) << 8 | u32::from(h[2]) << 16;
    let kind = (header >> 1) & 3;
    let size = header >> 3;
    kind != 3 && size <= 128 * 1024
}

/// Total size of a GIF by walking its blocks to the trailer (bounded).
/// Rejects implausible screens and any malformed block.
fn gif_size(b: &[u8], p: usize) -> Option<u64> {
    let w = u16_at(b, p + 6, Little)?;
    let h = u16_at(b, p + 8, Little)?;
    if w == 0 || h == 0 || w > 16384 || h > 16384 {
        return None;
    }
    let table = |packed: u8| {
        if packed & 0x80 != 0 {
            3usize << ((packed & 7) + 1)
        } else {
            0
        }
    };
    let mut o = p + 13 + table(*b.get(p + 10)?);
    let mut images = 0;
    for _ in 0..65_536 {
        match *b.get(o)? {
            0x3b => return (images > 0).then_some((o + 1 - p) as u64),
            0x21 => o += 2, // extension: introducer + label
            0x2c => {
                // image descriptor (10 bytes), local color table, LZW min size
                let packed = *b.get(o + 9)?;
                o += 10 + table(packed);
                if !(2..=8).contains(b.get(o)?) {
                    return None;
                }
                o += 1;
                images += 1;
            }
            _ => return None,
        }
        // data sub-blocks, terminated by a zero-length block
        loop {
            let n = *b.get(o)? as usize;
            o += 1 + n;
            if n == 0 {
                break;
            }
        }
    }
    None
}

/// Total size of a PNG stream by walking chunks to IEND (bounded).
fn png_size(b: &[u8], p: usize) -> Option<u64> {
    let mut o = p + 8;
    for _ in 0..4096 {
        let len = u32_at(b, o, Big)? as usize;
        let typ = b.get(o + 4..o + 8)?;
        o = o.checked_add(12)?.checked_add(len)?;
        if o > b.len() {
            return None;
        }
        if typ == b"IEND" {
            return Some((o - p) as u64);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// Playbook
// ---------------------------------------------------------------------------

fn step(title: &str, detail: impl Into<String>, tools: &[&str]) -> Step {
    Step {
        title: title.into(),
        detail: detail.into(),
        tools: tools.iter().map(|t| t.to_string()).collect(),
    }
}

fn playbook(hits: &[Hit], ins: &Inspection) -> Vec<Step> {
    let has = |n: &str| hits.iter().any(|h| h.name.starts_with(n));
    let kind = |k: Kind| hits.iter().filter(move |h| h.kind == k);
    let mut steps = Vec::new();

    // 1. Things that must be undone before anything else is meaningful.
    if has("NSIS") || has("Inno Setup") {
        steps.push(step(
            "Unpack the installer first",
            "This is an installer wrapper. The program you care about is inside its payload — extract it, then analyze the extracted files.",
            &["7z x <file>", "innoextract <file>"],
        ));
    }
    for h in kind(Kind::Packer) {
        if h.name.contains("protector") {
            steps.push(step(
                "Expect a protected binary",
                format!("{} obfuscates code and resists analysis, so this static view is partial. It ships in both commercial software and malware; prefer behavioral analysis in an isolated VM.", h.name.trim_end_matches(" (protector)")),
                &[],
            ));
        } else if h.name == "UPX" {
            steps.push(step(
                "Decompress UPX before reading code",
                "Code and imports are compressed. Restore the original image, then re-run repX on the result. If decompression fails, the UPX headers were likely tampered with.",
                &["upx -d -o unpacked <file>", "repx id unpacked"],
            ));
        } else {
            steps.push(step(
                "Unpack before static analysis",
                format!("{} compresses the real code; imports and strings you see now belong to the unpacking stub.", h.name),
                &[],
            ));
        }
    }

    // 2. Managed/bundled runtimes: decompile, don't disassemble.
    if has(".NET") {
        steps.push(step("Decompile the IL, don't disassemble", ".NET assemblies carry full type and method metadata; a decompiler recovers near-source C#.", &["ILSpy", "dnSpyEx", "ilspycmd <file>"]));
    }
    if has("Java") || has("Android app") || has("Android DEX") {
        steps.push(step("Decompile the bytecode", "JVM/Dalvik bytecode decompiles back to readable Java/Kotlin with names intact unless obfuscated.", &["jadx <file>", "CFR"]));
    }
    if has("Python (PyInstaller") {
        steps.push(step("Extract the bundled Python", "The executable is a bootloader plus an archive of .pyc files. Extract the archive, then decompile the entry-point .pyc.", &["pyinstxtractor <file>", "pycdc / decompyle3"]));
    }
    if has("Electron") {
        steps.push(step("Read the JavaScript, not the binary", "Electron apps keep their logic in resources/app.asar next to this executable; the native binary is the stock Electron runtime.", &["npx @electron/asar extract app.asar out/"]));
    }
    if has("Node.js") {
        steps.push(step(
            "Recover the embedded JavaScript",
            "The application source (or a V8 snapshot of it) is bundled inside the executable.",
            &["repx strings <file> --min 12"],
        ));
    }
    if has("AutoIt") {
        steps.push(step("Extract the AutoIt script", "The logic is a compiled AutoIt script resource; decompile it instead of reading the interpreter.", &["AutoIt-Ripper"]));
    }
    if has("Linux kernel module") {
        steps.push(step("Treat it as kernel code", "Check vermagic for the exact kernel it targets; analyze init/exit functions and exported symbols first.", &["repx symbols <file> init", "modinfo <file>"]));
    }
    if has("WebAssembly module") {
        steps.push(step(
            "Read the WebAssembly instruction by instruction",
            "repX decodes every instruction. Start from the exports (what the host calls) and the imports (everything the module can do outside its sandbox), then follow the calls.",
            &["repx disasm <file>", "repx disasm <file> --func <export>", "repx callgraph <file> --func <export> --depth 2"],
        ));
    }

    // 3. Native toolchains: how to get names and structure back.
    if has("Go") {
        steps.push(step("Recover Go function names", "Go binaries keep function names and source lines in pclntab even when stripped. Restore them before reading code.", &["GoReSym <file>", "redress info <file>"]));
    }
    if has("Rust") {
        steps.push(step("Demangle Rust symbols, read panic paths", "Demangled names give crate/module structure; panic messages carry source file paths that map code back to crates.", &["repx symbols <file> | rustfilt", "repx strings <file> --min 8"]));
    }
    if has("Swift") || has("Objective-C") {
        steps.push(step("Dump class metadata", "Objective-C/Swift metadata names classes, methods, and protocols — a map of the app before reading code.", &["class-dump / dsdump <file>", "swift-demangle"]));
    }
    if has("C++") {
        steps.push(step(
            "Demangle and find the vtables",
            "C++ names demangle to full signatures; vtables and RTTI reveal the class hierarchy.",
            &["repx symbols <file> | c++filt"],
        ));
    }

    // 4. Contents and cross-references.
    // Signing certificates are metadata, not content worth carving.
    let emb: Vec<&Hit> = kind(Kind::Embedded)
        .filter(|h| !h.name.ends_with(IN_CODE_SIGNATURE))
        .collect();
    if !emb.is_empty() {
        let first = emb.iter().filter_map(|h| h.offset).next().unwrap_or(0);
        let firmware = matches!(ins.triage.detection.format, Format::Unknown)
            && emb.iter().any(|h| {
                h.name.contains("SquashFS")
                    || h.name.contains("U-Boot")
                    || h.name.contains("device tree")
                    || h.name.contains("cpio")
            });
        let title = if firmware {
            "Carve the firmware image"
        } else {
            "Carve the embedded files"
        };
        steps.push(step(
            title,
            format!("{} embedded object(s) found at known offsets. Inspect each one in place, then extract and run repX on it.", emb.len()),
            &[&format!("repx hex <file> --at 0x{first:x}"), "binwalk -e <file>", "dd if=<file> of=part bs=1 skip=<offset>"],
        ));
    }
    if emb.iter().any(|h| h.name.contains("private key")) {
        steps.push(step("Review hard-coded key material", "A PEM private key is embedded in the file. Determine what it authenticates; shipped private keys are a common finding in audits.", &[]));
    }
    let crypto: Vec<&Hit> = kind(Kind::Crypto)
        .filter(|h| h.name != "Base64 alphabet")
        .collect();
    if !crypto.is_empty() {
        let names: Vec<&str> = crypto.iter().map(|h| h.name.as_str()).collect();
        steps.push(step(
            "Follow the crypto constants",
            format!("{} present. Code that references these tables is the crypto implementation; keys and data flow into it.", names.join(", ")),
            &["Ghidra: find references to the table address"],
        ));
    }
    let libs: Vec<String> = kind(Kind::Library)
        .filter_map(|h| h.version.as_ref().map(|v| format!("{} {v}", h.name)))
        .collect();
    if !libs.is_empty() {
        steps.push(step(
            "Check embedded library versions",
            format!(
                "{} — look these up for known vulnerabilities; static copies are rarely patched.",
                libs.join(", ")
            ),
            &[],
        ));
    }

    // 5. Default: plain native code.
    if steps.is_empty() {
        let stripped = ins
            .program
            .as_ref()
            .is_some_and(|p| p.symbols.iter().filter(|s| s.defined).count() <= 2);
        steps.push(step(
            "Start from imports and strings",
            if stripped {
                "No special runtime or packing detected and the binary is stripped. Imported APIs and the strings near them are the fastest map of behavior."
            } else {
                "No special runtime or packing detected. Defined symbols plus imported APIs give you the program's structure directly."
            },
            &["repx explain <file>", "repx symbols <file>", "Ghidra / IDA for code"],
        ));
    }
    steps
}

// ---------------------------------------------------------------------------
// JSON
// ---------------------------------------------------------------------------

impl Hit {
    pub fn to_json(&self) -> Json {
        Json::Object(vec![
            ("kind".into(), Json::str(self.kind.label())),
            ("name".into(), Json::str(self.name.clone())),
            (
                "version".into(),
                self.version.clone().map(Json::Str).unwrap_or(Json::Null),
            ),
            ("confidence".into(), Json::str(self.confidence.label())),
            (
                "offset".into(),
                self.offset
                    .map(|o| Json::str(format!("0x{o:x}")))
                    .unwrap_or(Json::Null),
            ),
            (
                "size".into(),
                self.size.map(Json::U64).unwrap_or(Json::Null),
            ),
            (
                "evidence".into(),
                Json::Array(self.evidence.iter().map(|e| Json::str(e.clone())).collect()),
            ),
        ])
    }
}

impl Ident {
    pub fn to_json(&self) -> Json {
        Json::Object(vec![
            (
                "hits".into(),
                Json::Array(self.hits.iter().map(Hit::to_json).collect()),
            ),
            (
                "playbook".into(),
                Json::Array(
                    self.playbook
                        .iter()
                        .map(|s| {
                            Json::Object(vec![
                                ("title".into(), Json::str(s.title.clone())),
                                ("detail".into(), Json::str(s.detail.clone())),
                                (
                                    "tools".into(),
                                    Json::Array(
                                        s.tools.iter().map(|t| Json::str(t.clone())).collect(),
                                    ),
                                ),
                            ])
                        })
                        .collect(),
                ),
            ),
        ])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(bytes: &[u8]) -> Ident {
        identify(bytes, &crate::inspect(bytes))
    }

    fn names(i: &Ident) -> Vec<String> {
        i.hits.iter().map(|h| h.name.clone()).collect()
    }

    /// Unknown-format filler with `parts` placed at the given offsets.
    fn blob(len: usize, parts: &[(usize, &[u8])]) -> Vec<u8> {
        let mut b = vec![0xeeu8; len]; // non-text filler: markers stay at token starts
        for (off, p) in parts {
            b[*off..*off + p.len()].copy_from_slice(p);
        }
        b
    }

    #[test]
    fn real_object_names_its_compiler() {
        let b = include_bytes!("../tests/fixtures/hello_x64.o");
        let i = id(b);
        let cc = i
            .hits
            .iter()
            .find(|h| h.name.contains("clang"))
            .expect("clang from .comment");
        assert_eq!(cc.kind, Kind::Toolchain);
        assert!(
            cc.version
                .as_deref()
                .is_some_and(|v| v.starts_with(|c: char| c.is_ascii_digit())),
            "{cc:?}"
        );
        assert!(!i.playbook.is_empty());
    }

    #[test]
    fn go_buildinfo_with_version() {
        // Real header: magic, pointer size 8, flags.
        let b = blob(
            4096,
            &[(100, b"\xff Go buildinf:\x08\x02"), (200, b"go1.22.1\0")],
        );
        let i = id(&b);
        let go = i.hits.iter().find(|h| h.name == "Go").unwrap();
        assert_eq!(go.version.as_deref(), Some("1.22.1"));
        assert_eq!(go.offset, Some(100));
        assert!(i
            .playbook
            .iter()
            .any(|s| s.title.contains("Go function names")));
    }

    #[test]
    fn rust_from_rustc_path() {
        let path = b"/rustc/ed61e7d7e242494fb7057f2657300d9e77bb4fcb/library/core/src/option.rs";
        let i = id(&blob(4096, &[(64, path)]));
        let r = i.hits.iter().find(|h| h.name == "Rust").unwrap();
        assert_eq!(r.version.as_deref(), Some("rustc ed61e7d7e"));
    }

    #[test]
    fn crypto_tables_in_both_byte_orders() {
        let b = blob(
            8192,
            &[
                (1000, b"\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5\x30\x01\x67\x2b\xfe\xd7\xab\x76"),
                (2000, b"\x42\x8a\x2f\x98\x71\x37\x44\x91\xb5\xc0\xfb\xcf"),
                (3000, b"\x01\x23\x45\x67\x89\xab\xcd\xef\xfe\xdc\xba\x98\x76\x54\x32\x10\xf0\xe1\xd2\xc3"),
                (4000, b"expand 32-byte k"),
            ],
        );
        let i = id(&b);
        let n = names(&i);
        for want in [
            "AES S-box",
            "SHA-256 round constants",
            "SHA-1 initial state",
            "ChaCha20/Salsa20 constant",
        ] {
            assert!(n.iter().any(|x| x == want), "missing {want}: {n:?}");
        }
        let sha = i
            .hits
            .iter()
            .find(|h| h.name == "SHA-256 round constants")
            .unwrap();
        assert!(sha.evidence[0].starts_with("big-endian"));
        assert!(i
            .playbook
            .iter()
            .any(|s| s.title == "Follow the crypto constants"));
    }

    #[test]
    fn md5_iv_without_sha1_tail_stays_ambiguous() {
        let b = blob(
            512,
            &[(
                64,
                b"\x01\x23\x45\x67\x89\xab\xcd\xef\xfe\xdc\xba\x98\x76\x54\x32\x10\x00\x00\x00\x00",
            )],
        );
        assert!(names(&id(&b)).contains(&"MD5/SHA-1 initial state".to_string()));
    }

    #[test]
    fn library_versions() {
        let b = blob(
            4096,
            &[
                (100, b"OpenSSL 1.0.2k  26 Jan 2017\0"),
                (300, b" inflate 1.2.11 Copyright 1995-2017 Mark Adler \0"),
                (500, b"OpenSSL error\0"),
            ],
        );
        let i = id(&b);
        let ssl = i.hits.iter().find(|h| h.name == "OpenSSL").unwrap();
        assert_eq!(ssl.version.as_deref(), Some("1.0.2k"));
        let z = i.hits.iter().find(|h| h.name == "zlib").unwrap();
        assert_eq!(z.version.as_deref(), Some("1.2.11"));
        assert!(i
            .playbook
            .iter()
            .any(|s| s.detail.contains("OpenSSL 1.0.2k")));
    }

    #[test]
    fn carves_validated_embedded_files_only() {
        let elf = include_bytes!("../tests/fixtures/hello_x64.o");
        let mut png = b"\x89PNG\r\n\x1a\n".to_vec();
        png.extend_from_slice(&[0, 0, 0, 0]);
        png.extend_from_slice(b"IEND");
        png.extend_from_slice(&[0xae, 0x42, 0x60, 0x82]);
        let b = blob(
            16384,
            &[
                (0x1000, &elf[..]),
                (0x2000, &png),
                // gzip: method 8, no flags, mtime 0, XFL 0, OS 3 (Unix).
                (0x3000, b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\x03"),
                // xz with a correct flags CRC, and one with a wrong CRC.
                (0x3800, b"\xfd7zXZ\x00\x00\x04\xe6\xd6\xb4\x46"),
                (0x3900, b"\xfd7zXZ\x00\x00\x04\x00\x00\x00\x00"),
                (0x3100, b"\x7fELF\x09\x09\x09"), // bad class/data: rejected
                (0x3200, b"MZ"),                  // no PE header: rejected
                (0x3300, b"-----BEGIN CERTIFICATE-----\0"), // header only: rejected
                (
                    0x3400,
                    b"-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAx",
                ),
            ],
        );
        let i = id(&b);
        let emb: Vec<(String, Option<usize>)> = i
            .hits
            .iter()
            .filter(|h| h.kind == Kind::Embedded)
            .map(|h| (h.name.clone(), h.offset))
            .collect();
        assert!(
            emb.contains(&("ELF executable".into(), Some(0x1000))),
            "{emb:?}"
        );
        assert!(emb.contains(&("PNG image".into(), Some(0x2000))), "{emb:?}");
        assert!(
            emb.contains(&("gzip stream".into(), Some(0x3000))),
            "{emb:?}"
        );
        assert!(emb.contains(&("xz stream".into(), Some(0x3800))), "{emb:?}");
        assert!(
            !emb.iter().any(|(_, o)| *o == Some(0x3900)),
            "bad xz CRC accepted: {emb:?}"
        );
        assert!(
            emb.contains(&("PEM rsa private key".into(), Some(0x3400))),
            "{emb:?}"
        );
        assert!(
            !emb.iter()
                .any(|(_, o)| matches!(o, Some(0x3100 | 0x3200 | 0x3300))),
            "{emb:?}"
        );
        let png_hit = i.hits.iter().find(|h| h.name == "PNG image").unwrap();
        assert_eq!(png_hit.size, Some(png.len() as u64));
        assert!(i.playbook.iter().any(|s| s.title.contains("Carve")));
        assert!(i.playbook.iter().any(|s| s.title.contains("key material")));
    }

    #[test]
    fn gif_must_walk_to_its_trailer() {
        // Smallest valid GIF: 1x1, 2-colour table, one image, trailer.
        let gif: &[u8] = b"GIF89a\x01\x00\x01\x00\x80\x00\x00\x00\x00\x00\xff\xff\xff\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x44\x01\x00\x3b";
        let i = id(&blob(512, &[(64, gif)]));
        let g = i
            .hits
            .iter()
            .find(|h| h.name == "GIF image")
            .expect("valid GIF");
        assert_eq!((g.offset, g.size), (Some(64), Some(gif.len() as u64)));
        // A decoder's bare "GIF89a" constant followed by junk is rejected.
        let junk = id(&blob(
            512,
            &[(64, b"GIF89a\x68\x74\x74\x70\x00\x2c\x01\x02")],
        ));
        assert!(!names(&junk).contains(&"GIF image".to_string()));
    }

    #[test]
    fn container_members_are_not_embedded_finds() {
        if let Ok(b) = std::fs::read("/bin/ls") {
            if crate::detect(&b).format == Format::MachOFat {
                let i = id(&b);
                assert!(
                    !i.hits.iter().any(|h| h.name == "Mach-O executable"),
                    "fat slices reported as embedded"
                );
            }
        }
    }

    #[test]
    fn installers_and_packers_lead_the_playbook() {
        let b = blob(
            4096,
            &[
                (10, b"\xef\xbe\xad\xdeNullsoftInst"),
                (
                    200,
                    b"\x01\x23\x45\x67\x89\xab\xcd\xef\xfe\xdc\xba\x98\x76\x54\x32\x10",
                ),
            ],
        );
        let i = id(&b);
        assert_eq!(i.hits[0].kind, Kind::Installer);
        assert_eq!(i.playbook[0].title, "Unpack the installer first");
    }

    #[test]
    fn plain_input_gets_default_step_and_never_panics() {
        let i = id(b"");
        assert!(i.hits.is_empty());
        assert_eq!(i.playbook.len(), 1);
        // Signature prefixes at the very end of a buffer must not read past it.
        for s in SIGS {
            let _ = id(&s.pattern());
            let mut b = vec![0u8; 3];
            b.extend_from_slice(&s.pattern());
            let _ = id(&b);
        }
    }

    #[test]
    fn non_ascii_symbol_names_do_not_panic() {
        use crate::parse::{SymKind, Symbol};
        let mut ins = crate::inspect(include_bytes!("../tests/fixtures/hello_x64.o"));
        let p = ins.program.as_mut().unwrap();
        for name in [
            "_ZN\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}17h\u{e9}E",
            "_ZN4core3fmt5write17h0123456789abcdefE",
            "\u{1f600}",
        ] {
            p.symbols.push(Symbol {
                name: name.into(),
                value: 0,
                size: 0,
                kind: SymKind::Function,
                global: true,
                defined: true,
                lib_ordinal: None,
            });
        }
        let i = identify(include_bytes!("../tests/fixtures/hello_x64.o"), &ins);
        // The one well-formed legacy Rust symbol is recognized.
        assert!(i.hits.iter().any(|h| h.name == "Rust"), "{:?}", i.hits);
    }

    #[test]
    fn version_grammar() {
        let v = |s: &[u8]| version_at(s, 0);
        assert_eq!(v(b"1.2.13 Copyright"), Some("1.2.13".into()));
        assert_eq!(v(b"1.0.2k  26 Jan"), Some("1.0.2k".into()));
        assert_eq!(v(b"3.0.13-fips\0"), Some("3.0.13-fips".into()));
        assert_eq!(
            v(b"11.4.0-1ubuntu1~22.04)"),
            Some("11.4.0-1ubuntu1~22.04".into())
        );
        assert_eq!(v(b"1.BSJBnsisinno"), None);
        assert_eq!(v(b"5.SQLite version"), None);
        assert_eq!(v(b"42"), None);
        assert_eq!(v(b""), None);
    }

    #[test]
    fn packed_signature_literals_do_not_self_match() {
        // How a signature table sits in .rodata: literals back to back.
        let b = blob(
            1024,
            &[(64, b"electron-asarelectron.asarnode-seaNODE_SEA_BLOBautoitNullsoftInstupxvermagic=zlib")],
        );
        let i = id(&b);
        assert!(i.hits.is_empty(), "self-matched: {:?}", names(&i));
        // The same markers as real, NUL-delimited strings are found.
        let b = blob(
            1024,
            &[(
                64,
                b"\0electron.asar\0NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1\0vermagic=6.1.0 SMP mod_unload\0",
            )],
        );
        let n = names(&id(&b));
        for want in [
            "Electron",
            "Node.js single-executable app",
            "Linux kernel module",
        ] {
            assert!(n.iter().any(|x| x == want), "missing {want}: {n:?}");
        }
    }

    #[test]
    fn structural_marker_checks() {
        let n = |b: &[u8]| names(&id(&blob(512, &[(64, b)])));
        // Plain `node` carries the SEA fuse unset (":0") — not an SEA app.
        assert!(!n(b"\0NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:0\0")
            .iter()
            .any(|x| x.contains("single-executable")));
        // "NullsoftInst" needs the 0xDEADBEEF that precedes it in a real header.
        assert!(!n(b"\0NullsoftInst\0").iter().any(|x| x.contains("NSIS")));
        assert!(n(b"\0\0\0\0\xef\xbe\xad\xdeNullsoftInst")
            .iter()
            .any(|x| x.contains("NSIS")));
        // UPX magic needs plausible version/format bytes after it.
        assert!(!n(b"\0UPX!\0\0\0\0").contains(&"UPX".to_string()));
        assert!(n(b"\0UPX!\x0d\x0c\x02\x08").contains(&"UPX".to_string()));
        // Go build info needs a pointer-size byte.
        assert!(!n(b"\xff Go buildinf:\x00").contains(&"Go".to_string()));
        // A PyInstaller cookie must name its Python library.
        let mut cookie = b"MEI\x0c\x0b\x0a\x0b\x0e".to_vec();
        cookie.extend_from_slice(&[0; 16]);
        cookie.extend_from_slice(b"python311.dll\0");
        assert!(n(&cookie).iter().any(|x| x.contains("PyInstaller")));
        assert!(!n(b"MEI\x0c\x0b\x0a\x0b\x0e")
            .iter()
            .any(|x| x.contains("PyInstaller")));
    }

    #[test]
    fn library_mentions_are_not_banners() {
        let n = |b: &[u8]| id(&blob(512, &[(64, b)]));
        // Help text that mentions a version is not the library's banner.
        assert!(
            !names(&n(b"\0--foo requires OpenSSL 3.4 or later\0")).contains(&"OpenSSL".to_string())
        );
        // Real banners: date suffix, NUL-terminated, feature list.
        let v = |b: &[u8], lib: &str| {
            n(b).hits
                .into_iter()
                .find(|h| h.name == lib)
                .and_then(|h| h.version)
        };
        assert_eq!(
            v(b"\0OpenSSL 3.0.13 30 Jan 2024\0", "OpenSSL").as_deref(),
            Some("3.0.13")
        );
        assert_eq!(
            v(b"\0LibreSSL 3.3.6\0", "LibreSSL").as_deref(),
            Some("3.3.6")
        );
        assert_eq!(
            v(b"\0libcurl/8.4.0 SecureTransport zlib/1.2.12\0", "libcurl").as_deref(),
            Some("8.4.0")
        );
    }

    #[test]
    fn boringssl_needs_its_version_context() {
        let n = |b: &[u8]| names(&id(&blob(512, &[(64, b)])));
        let boring = |b: &[u8]| n(b).iter().any(|x| x == "BoringSSL");
        assert!(!boring(b"\0BoringSSL\0"));
        assert!(!boring(b"\0openSSLIsBoringSSL\0"));
        assert!(boring(b"\0OpenSSL 1.1.1 (compatible; BoringSSL)\0"));
        assert!(boring(
            b"\0../../third_party/boringssl/src/ssl/ssl_lib.cc\0"
        ));
        // Its banner is not an OpenSSL 1.1.1 sighting.
        assert!(!n(b"\0OpenSSL 1.1.1 (compatible; BoringSSL)\0").contains(&"OpenSSL".to_string()));
    }

    #[test]
    fn wasm_producers_and_abi() {
        let b = crate::wasm::tests::sample_module();
        let i = id(&b);
        let n = names(&i);
        for want in ["WebAssembly module", "Rust", "rustc"] {
            assert!(n.iter().any(|x| x == want), "missing {want}: {n:?}");
        }
        let rustc = i.hits.iter().find(|h| h.name == "rustc").unwrap();
        assert_eq!(rustc.version.as_deref(), Some("1.91.1"));
        assert!(i.playbook.iter().any(|s| s.title.contains("WebAssembly")));
    }

    #[test]
    fn json_shape() {
        let b = blob(512, &[(64, b"expand 32-byte k")]);
        let s = id(&b).to_json().to_string();
        assert!(s.starts_with("{\"hits\":[{\"kind\":\"crypto\""), "{s}");
        assert!(s.contains("\"offset\":\"0x40\""), "{s}");
        assert!(s.contains("\"playbook\":["), "{s}");
    }
}
