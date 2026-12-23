//! repX's side of tools/ghidra_oracle/sleigh_dump.cc: every instruction
//! of a raw file from `base` on, with its p-code, in the same format, so
//! the two can be compared line for line (development only).
//!
//!     cargo run -p repx-core --example pcode_dump -- <language id> <raw file> <base>
//!
//! `base` is in the code space's units, as sleigh_dump takes it.

use repx_core::sleigh::{pcode_listing, Language};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 4 {
        eprintln!("usage: pcode_dump <language id> <raw file> <base>");
        std::process::exit(2);
    }
    let Some(lang) = Language::get(&args[1]) else {
        eprintln!("{} isn't embedded", args[1]);
        std::process::exit(1);
    };
    let bytes = std::fs::read(&args[2]).expect("read the file");
    let base = match args[3].strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).expect("a hex base"),
        None => args[3].parse().expect("a base"),
    };
    print!("{}", pcode_listing(lang, &bytes, base, usize::MAX));
}
