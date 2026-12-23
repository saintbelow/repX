//! repX's side of tools/ghidra_oracle/sleigh_dump.cc: every instruction
//! of a raw file from `base` on, with its p-code, in the same format, so
//! the two can be compared line for line (development only).
//!
//!     cargo run -p repx-core --example pcode_dump -- <language id> <raw file> <base>

use repx_core::pcode;
use repx_core::sleigh::{Failure, Language, Translator};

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
    // The base is in the code space's units, as sleigh_dump takes it.
    let base = parse(&args[3]) * lang.word();
    print!("{}", dump(lang, &bytes, base));
}

fn parse(s: &str) -> u64 {
    match s.strip_prefix("0x") {
        Some(h) => u64::from_str_radix(h, 16).unwrap(),
        None => s.parse().unwrap(),
    }
}

fn dump(lang: Language, bytes: &[u8], base: u64) -> String {
    let spaces = lang.spaces();
    let align = lang.alignment();
    let word = lang.word();
    let mut t = Translator::new(lang);
    let mut out = String::new();
    let mut at = 0u64;
    // Zeros past the end, as Ghidra's loader pads.
    let mut bytes = bytes.to_vec();
    let n = bytes.len();
    bytes.resize(n + 64, 0);
    while (at as usize) < n {
        let addr = base + at;
        let unit = addr / word;
        match t.translate(&bytes[at as usize..], addr) {
            Ok(i) => {
                out.push_str(&pcode::show(
                    &pcode::Insn {
                        addr: unit,
                        ..i.clone()
                    },
                    &spaces,
                ));
                at += i.len as u64;
            }
            Err(Failure::Unimpl { len, text }) => {
                let len = if len > 0 { len as u64 } else { align };
                out.push_str(&format!("0x{unit:x} {len} unimpl {text}\n"));
                at += len;
            }
            Err(Failure::Bad) => {
                out.push_str(&format!("0x{unit:x} {align} bad\n"));
                at += align;
            }
            Err(Failure::Error(_)) => {
                out.push_str(&format!("0x{unit:x} {align} error\n"));
                at += align;
            }
        }
    }
    out
}
