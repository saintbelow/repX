//! Prints how repX's p-code emulator sets up each call of a check program,
//! for tools/ghidra_oracle/emulate_dump.cc to run the same calls in Ghidra's
//! own emulator. Used by tools/make_pemu_programs.py.
//!
//!     pemu_calls PROGRAM.elf LANGUAGE-ID LANG-DESCRIPTION < cases
//!
//! Input: the cases file (`sig` lines, then `name args = result : bits`).
//! Output: `name args | entry exit retreg reg=value... @addr=bytes...`.

use repx_core::image::Image;
use repx_core::pemu::{call, Convention, Lang};
use std::collections::HashMap;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let image = Image::load(&std::fs::read(&a[1]).expect("program")).expect("image");
    let lang = Lang::parse(&std::fs::read_to_string(&a[3]).expect("language")).expect("language");
    let conv = Convention::for_lang(&a[2], false).expect("convention");
    let narrow = lang.pointer_size() < 8;
    let ty = |t: &str| {
        (
            if t.contains("64") { 64u32 } else { 32 },
            t.starts_with('i'),
        )
    };
    let mut sigs: HashMap<String, (u32, Vec<(u32, bool)>)> = HashMap::new();
    for line in std::io::stdin().lines().map_while(Result::ok) {
        if let Some(s) = line.strip_prefix("sig ") {
            let w: Vec<&str> = s.split(' ').collect();
            sigs.insert(
                w[0].into(),
                (ty(w[1]).0, w[2..].iter().map(|t| ty(t)).collect()),
            );
            continue;
        }
        let call_text = line.split(" = ").next().unwrap();
        let mut w = call_text.split(' ');
        let name = w.next().unwrap();
        let (ret, params) = &sigs[name];
        if narrow && (*ret == 64 || params.iter().any(|p| p.0 == 64)) {
            continue;
        }
        let entry = *image
            .names
            .iter()
            .find(|(_, n)| *n == name)
            .expect("function")
            .0;
        let args: Vec<u64> = w
            .zip(params)
            .map(|(v, (bits, signed))| conv.arg(v.parse::<i64>().unwrap() as u64, *bits, *signed))
            .collect();
        let s = call::setup(&lang, &conv, entry, &args);
        let mut out = format!("{call_text} | {:x} {:x} {}", s.entry, s.exit, conv.ret);
        for (r, v) in &s.regs {
            out.push_str(&format!(" {r}={v:x}"));
        }
        for (at, b) in &s.mem {
            let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
            out.push_str(&format!(" @{at:x}={hex}"));
        }
        println!("{out}");
    }
}
