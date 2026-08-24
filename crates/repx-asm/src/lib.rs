//! repX native ASM <-> Rust pipeline.
//!
//! This crate is the seed of repX's "instructions over asm and rust back and
//! forth" idea. It hosts small, hand-written assembly primitives that Rust
//! calls directly, plus a pure-Rust reference implementation of each so we can
//! cross-check the assembly on every `cargo test`.
//!
//! Today there is exactly one primitive: a 64-bit FNV-1a hash, written in
//! **AArch64** and **x86-64** assembly and injected with [`core::arch::global_asm!`].
//! It is deliberately tiny — the point is to prove the calling convention,
//! symbol decoration, and Rust<->asm boundary end to end so larger kernels
//! (byte scanners, entropy windows, disassembly hot loops) can follow the same
//! pattern.
//!
//! On architectures we have not written assembly for yet, the public API
//! transparently falls back to the Rust reference so the whole workspace still
//! builds everywhere.

/// FNV-1a 64-bit offset basis.
pub const FNV64_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
/// FNV-1a 64-bit prime.
pub const FNV64_PRIME: u64 = 0x0000_0100_0000_01b3;

/// Pure-Rust reference implementation of FNV-1a 64.
///
/// The assembly primitive is validated against this on every test run.
pub mod reference {
    use super::{FNV64_OFFSET_BASIS, FNV64_PRIME};

    /// Compute the FNV-1a 64-bit hash of `data` in portable Rust.
    #[inline]
    pub fn fnv1a64(data: &[u8]) -> u64 {
        let mut hash = FNV64_OFFSET_BASIS;
        for &byte in data {
            hash ^= byte as u64;
            hash = hash.wrapping_mul(FNV64_PRIME);
        }
        hash
    }
}

// ---------------------------------------------------------------------------
// Assembly backend
// ---------------------------------------------------------------------------
//
// The label needs the platform's C symbol decoration: Mach-O (macOS) prepends
// a leading underscore; ELF (Linux/BSD) does not. We build the referenced
// label with `concat!` so the same body works on both.

// Unused on targets without a compiled-in asm kernel (e.g. Windows x86-64,
// which falls back to the Rust reference); allow that rather than fail -D warnings.
#[cfg(target_os = "macos")]
#[allow(unused_macros)]
macro_rules! asm_sym {
    () => {
        "_repx_fnv1a64_asm"
    };
}
#[cfg(not(target_os = "macos"))]
#[allow(unused_macros)]
macro_rules! asm_sym {
    () => {
        "repx_fnv1a64_asm"
    };
}

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".text",
    concat!(".globl ", asm_sym!()),
    ".p2align 2",
    concat!(asm_sym!(), ":"),
    // x0 = *const u8 (data), x1 = usize (len) -> x0 = u64 hash
    "    movz x2, #0x2325", // hash  = FNV offset basis
    "    movk x2, #0x8422, lsl #16",
    "    movk x2, #0x9ce4, lsl #32",
    "    movk x2, #0xcbf2, lsl #48",
    "    movz x3, #0x01b3", // prime = 0x100000001b3 (bit 40 -> 0x0100 @ [47:32])
    "    movk x3, #0x0100, lsl #32",
    "    cbz  x1, 2f", // len == 0 -> return basis
    "1:",
    "    ldrb w4, [x0], #1", // byte = *data++ (post-increment)
    "    eor  x2, x2, x4",   // hash ^= byte
    "    mul  x2, x2, x3",   // hash *= prime
    "    subs x1, x1, #1",
    "    b.ne 1b",
    "2:",
    "    mov  x0, x2",
    "    ret",
);

// The x86-64 kernel uses the System V AMD64 ABI (args in rdi/rsi). Windows x64
// uses a different convention (rcx/rdx) and treats rdi/rsi as callee-saved, so
// this exact body is not portable there — on Windows we compile it out and use
// the Rust reference instead (identical result, guaranteed by the cross-check).
#[cfg(all(target_arch = "x86_64", not(target_os = "windows")))]
core::arch::global_asm!(
    ".text",
    concat!(".globl ", asm_sym!()),
    ".p2align 4",
    concat!(asm_sym!(), ":"),
    // System V AMD64: rdi = data, rsi = len -> rax = hash
    "    movabs rax, 0xcbf29ce484222325",
    "    movabs rcx, 0x100000001b3",
    "    test   rsi, rsi",
    "    je     2f",
    "1:",
    "    movzx  edx, byte ptr [rdi]",
    "    xor    rax, rdx",
    "    imul   rax, rcx",
    "    inc    rdi",
    "    dec    rsi",
    "    jne    1b",
    "2:",
    "    ret",
);

#[cfg(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", not(target_os = "windows"))
))]
extern "C" {
    fn repx_fnv1a64_asm(data: *const u8, len: usize) -> u64;
}

/// `true` when a hand-written assembly backend is compiled in for this target.
pub const HAS_ASM_BACKEND: bool = cfg!(any(
    target_arch = "aarch64",
    all(target_arch = "x86_64", not(target_os = "windows"))
));

/// Human-readable name of the active hash backend.
pub const fn active_backend() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "aarch64 assembly (global_asm!)"
    } else if cfg!(all(target_arch = "x86_64", not(target_os = "windows"))) {
        "x86-64 assembly (global_asm!)"
    } else {
        "portable Rust reference"
    }
}

/// Compute FNV-1a 64 using the assembly backend when available.
///
/// Falls back to [`reference::fnv1a64`] on targets without an assembly
/// implementation, so the result is identical everywhere.
#[inline]
pub fn fnv1a64(data: &[u8]) -> u64 {
    #[cfg(any(
        target_arch = "aarch64",
        all(target_arch = "x86_64", not(target_os = "windows"))
    ))]
    {
        // SAFETY: the assembly reads exactly `len` bytes starting at `data`,
        // which is the length and start of a valid Rust slice. A zero length
        // is handled inside the routine and never dereferences the pointer.
        unsafe { repx_fnv1a64_asm(data.as_ptr(), data.len()) }
    }
    #[cfg(not(any(
        target_arch = "aarch64",
        all(target_arch = "x86_64", not(target_os = "windows"))
    )))]
    {
        reference::fnv1a64(data)
    }
}

/// A short, printable description of the live asm<->rust pipeline, used by the
/// CLI's `asm` subcommand to make the boundary visible to the user.
pub fn pipeline_report() -> String {
    let probe = b"repX";
    let asm = fnv1a64(probe);
    let reference = reference::fnv1a64(probe);
    format!(
        "repX asm<->rust pipeline\n\
         ------------------------\n\
         active backend : {}\n\
         asm compiled   : {}\n\
         probe          : {:?} ({} bytes)\n\
         asm  fnv1a64   : 0x{:016x}\n\
         rust fnv1a64   : 0x{:016x}\n\
         cross-check    : {}",
        active_backend(),
        HAS_ASM_BACKEND,
        core::str::from_utf8(probe).unwrap_or("<bin>"),
        probe.len(),
        asm,
        reference,
        if asm == reference { "PASS" } else { "FAIL" },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // Known-answer vectors for FNV-1a 64 (well-published constants).
    #[test]
    fn known_answers() {
        assert_eq!(reference::fnv1a64(b""), FNV64_OFFSET_BASIS);
        assert_eq!(reference::fnv1a64(b"a"), 0xaf63dc4c8601ec8c);
        assert_eq!(reference::fnv1a64(b"foobar"), 0x85944171f73967e8);
    }

    #[test]
    fn asm_matches_reference_small() {
        for input in [
            &b""[..],
            b"a",
            b"repX",
            b"foobar",
            b"The quick brown fox jumps over the lazy dog",
        ] {
            assert_eq!(
                fnv1a64(input),
                reference::fnv1a64(input),
                "mismatch on {input:?}"
            );
        }
    }

    #[test]
    fn asm_matches_reference_fuzzy() {
        // Deterministic pseudo-random byte streams of varied length.
        let mut state: u64 = 0x1234_5678_9abc_def0;
        for len in 0..512usize {
            let mut buf = Vec::with_capacity(len);
            for _ in 0..len {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                buf.push((state >> 33) as u8);
            }
            assert_eq!(fnv1a64(&buf), reference::fnv1a64(&buf), "len={len}");
        }
    }

    #[test]
    fn backend_string_matches_flag() {
        if HAS_ASM_BACKEND {
            assert!(active_backend().contains("assembly"));
        } else {
            assert!(active_backend().contains("reference"));
        }
    }
}
