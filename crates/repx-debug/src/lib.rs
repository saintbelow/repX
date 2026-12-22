//! repX's debugger.
//!
//! One [`Session`] drives either of two engines:
//!
//! - **Live** ([`remote`]): a real process, through the GDB remote serial
//!   protocol. Apple's `debugserver`, `gdbserver`, `lldb-server`, QEMU and most
//!   embedded probes all speak it.
//! - **Emulated** ([`repx_core::emulate`]): the code runs inside repX. Nothing
//!   executes on the CPU, stepping is tens of thousands of times faster, and
//!   every step can be undone.
//!
//! A stopped live process can be **forked** into the emulator: its registers
//! and memory are copied as they are touched, so you can run ahead, look
//! around, step back, and return to a process that never moved.

#[cfg(not(target_family = "wasm"))]
pub mod remote;
pub mod session;
#[cfg(not(target_family = "wasm"))]
pub mod target;
/// Windows' own debugging interface. The layouts and decoders build
/// everywhere, so they are tested everywhere; the process needs Windows.
#[cfg(not(target_family = "wasm"))]
pub mod windows;

pub use session::{Session, Status};
#[cfg(not(target_family = "wasm"))]
pub use target::Target;
