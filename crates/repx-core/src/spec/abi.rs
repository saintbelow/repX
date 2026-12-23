//! Calling conventions for repX's decompiler and convention detection, read
//! from Ghidra's compiler specifications instead of written into repX: the
//! registers a model passes integer arguments in, in order, and the
//! general registers a call leaves as they were.
//!
//! Only the CPUs repX decompiles (x86-64, x86, AArch64). Registers are
//! repX's general-register numbers (x86: `rax` 0 .. `r15` 15; AArch64: `x0`
//! 0 .. `x30` 30); the stack pointer, flags, vector and other registers are
//! left out.
//!
//! Follows the prototype models of Ghidra 12.0.3's x86-64-gcc.cspec,
//! x86-64-win.cspec, x86gcc.cspec, x86win.cspec, AARCH64.cspec,
//! AARCH64_win.cspec and AARCH64_apple.cspec (Apache-2.0); see
//! third_party/ghidra/NOTICE.

use super::cspec::{Cspec, Model};
use crate::format::Format;
use crate::Arch;
use std::sync::OnceLock;

/// The language and compiler Ghidra's loaders pick for a CPU and format
/// (`tests` check the opinions give these for real files).
pub fn target(arch: Arch, format: Format) -> Option<(&'static str, &'static str)> {
    let windows = matches!(format, Format::Pe | Format::Coff);
    Some(match arch {
        Arch::X86_64 if windows => ("x86:LE:64:default", "windows"),
        Arch::X86_64 => ("x86:LE:64:default", "gcc"),
        Arch::X86 if windows => ("x86:LE:32:default", "windows"),
        Arch::X86 => ("x86:LE:32:default", "gcc"),
        Arch::AArch64 if windows => ("AARCH64:LE:64:v8A", "windows"),
        Arch::AArch64 if matches!(format, Format::MachO | Format::MachOFat) => {
            ("AARCH64:LE:64:AppleSilicon", "default")
        }
        Arch::AArch64 => ("AARCH64:LE:64:v8A", "default"),
        _ => return None,
    })
}

/// A compiler specification, read once.
pub fn cspec(language: &str, compiler: &str) -> Option<&'static Cspec> {
    static CACHE: OnceLock<std::sync::Mutex<Vec<(String, &'static Cspec)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let key = format!("{language} {compiler}");
    let mut c = cache.lock().ok()?;
    if let Some(x) = c.iter().find(|x| x.0 == key) {
        return Some(x.1);
    }
    let parsed = super::language(language)?.cspec(compiler).ok()?;
    let leaked: &'static Cspec = Box::leak(Box::new(parsed));
    c.push((key, leaked));
    Some(leaked)
}

/// repX's number for a general register Ghidra names, on a CPU.
pub fn gpr(arch: Arch, name: &str) -> Option<u8> {
    let n = name.to_ascii_lowercase();
    match arch {
        Arch::X86 | Arch::X86_64 => {
            const R: [&str; 8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
            if let Some(r) = n.strip_prefix('r').or_else(|| n.strip_prefix('e')) {
                if let Some(i) = R.iter().position(|x| *x == r) {
                    return Some(i as u8);
                }
            }
            n.strip_prefix('r')
                .and_then(|k| k.parse::<u8>().ok())
                .filter(|k| (8..16).contains(k))
        }
        Arch::AArch64 => n
            .strip_prefix('x')
            .or_else(|| n.strip_prefix('w'))
            .and_then(|k| k.parse::<u8>().ok())
            .filter(|k| *k <= 30),
        _ => None,
    }
}

/// A model's integer argument registers, in order: its `general` input
/// entries that are registers.
pub fn int_args(arch: Arch, m: &Model) -> Vec<u8> {
    m.input
        .entries
        .iter()
        .filter(|e| e.storage == "general")
        .filter_map(|e| e.loc.register().and_then(|r| gpr(arch, r)))
        .collect()
}

/// The general registers a model leaves as they were (`unaffected`),
/// without the stack pointer.
pub fn preserved(arch: Arch, m: &Model) -> Vec<u8> {
    let sp = match arch {
        Arch::AArch64 => None,
        _ => Some(4),
    };
    let mut v: Vec<u8> = m
        .unaffected
        .iter()
        .filter_map(|l| l.register().and_then(|r| gpr(arch, r)))
        .filter(|r| Some(*r) != sp)
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// What the decompiler needs of a target's default calling convention.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Abi {
    pub language: &'static str,
    pub compiler: &'static str,
    pub model: String,
    /// Integer argument registers, in order; empty when arguments go on the
    /// stack.
    pub args: Vec<u8>,
    /// General registers a call preserves.
    pub saved: Vec<u8>,
}

type Known = Vec<(Arch, Format, Option<&'static Abi>)>;

/// The default convention of a CPU and format, from Ghidra's `.cspec`.
pub fn of(arch: Arch, format: Format) -> Option<&'static Abi> {
    static CACHE: OnceLock<std::sync::Mutex<Known>> = OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let mut c = cache.lock().ok()?;
    if let Some(x) = c.iter().find(|x| x.0 == arch && x.1 == format) {
        return x.2;
    }
    let made = (|| {
        let (language, compiler) = target(arch, format)?;
        let cs = cspec(language, compiler)?;
        let m = cs.default_proto()?;
        let mut saved = preserved(arch, m);
        // x18, the platform register: repX's decompiler treats it as
        // preserved too, where Ghidra's model leaves it out.
        if arch == Arch::AArch64 && !saved.contains(&18) {
            saved.push(18);
            saved.sort_unstable();
        }
        Some(&*Box::leak(Box::new(Abi {
            language,
            compiler,
            model: m.name.clone(),
            args: int_args(arch, m),
            saved,
        })))
    })();
    c.push((arch, format, made));
    made
}
