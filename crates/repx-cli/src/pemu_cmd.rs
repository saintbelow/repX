//! `repx emulate FILE FUNC [NUMBER]...`: run one function to its return in
//! an emulator, and print what it returned.
//!
//! `--engine pcode` runs it in repX's port of Ghidra's p-code emulator,
//! which works for any CPU Ghidra has a language for; `--pcode DUMP` gives
//! it Ghidra's p-code for the program until repX's SLEIGH translates to
//! p-code itself. `--engine native` (the default where it applies: x86,
//! x86-64 and AArch64) runs repX's own emulator.

use crate::design;
use crate::native_cmd;
use crate::Args;
use repx_core::pemu::run::{self, Engine, Request};
use std::process::ExitCode;
use std::sync::Arc;

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("{} {msg}", design::paint("err", "error:"));
    ExitCode::FAILURE
}

pub fn run(bytes: &[u8], args: &Args) -> ExitCode {
    let a = match native_cmd::open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let Some(func) = args.positional.get(2) else {
        return fail("usage: repx emulate <file> FUNC [NUMBER]... [--engine pcode|native]");
    };
    let entry = match a
        .find(func)
        .map(|f| f.addr)
        .or_else(|| repx_debug::session::parse_number(func))
    {
        Some(e) => e,
        None => return fail(format!("nothing is called {func:?}")),
    };
    let values: Option<Vec<u64>> = args.positional[3..]
        .iter()
        .chain(&args.rest)
        .map(|v| repx_debug::session::parse_number(v))
        .collect();
    let Some(values) = values else {
        return fail("arguments to an emulated function must be numbers");
    };
    let native = matches!(
        a.image.arch(),
        repx_core::Arch::X86 | repx_core::Arch::X86_64 | repx_core::Arch::AArch64
    );
    let engine = match args.engine.as_deref() {
        Some(e) => match Engine::parse(e) {
            Some(e) => e,
            None => return fail(format!("--engine is pcode or native, not {e}")),
        },
        None if native && args.pcode.is_none() => Engine::Native,
        None => Engine::Pcode,
    };
    let pcode = match &args.pcode {
        Some(p) => match std::fs::read_to_string(p) {
            Ok(t) => Some(t),
            Err(e) => return fail(format!("{p}: {e}")),
        },
        None => None,
    };
    let req = Request {
        image: Arc::new(a.image.clone()),
        entry,
        args: &values,
        engine,
        lang: args.lang.as_deref(),
        pcode: pcode.as_deref(),
        limit: args.limit.unwrap_or(10_000_000) as u64,
        trace: args.trace,
    };
    let out = match run::emulate(&req) {
        Ok(o) => o,
        Err(e) => return fail(e),
    };
    if args.json {
        println!("{}", out.to_json());
    } else {
        for at in &out.trace {
            println!("  {}", design::paint("muted", &format!("0x{at:x}")));
        }
        let ops = if out.engine == Engine::Pcode {
            format!(", {} p-code ops", out.ops)
        } else {
            String::new()
        };
        println!(
            "{} {} on {} ({} engine): {}, {} instructions{ops}",
            design::paint("accent", "emulated"),
            func,
            out.lang,
            out.engine.name(),
            out.stop,
            out.instructions
        );
        match out.result {
            Some(r) => println!("{} 0x{r:x} ({})", design::paint("ok", "returned"), r as i64),
            None => return ExitCode::FAILURE,
        }
    }
    if out.result.is_some() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
