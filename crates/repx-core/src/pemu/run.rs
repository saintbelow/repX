//! Emulating one function of a program, on either of repX's engines: what
//! `repx emulate` and the workbench's `emulate-function` request run.
//!
//! - `pcode`: this module's p-code machine, for any CPU Ghidra has a
//!   language for, with p-code from a [`PcodeSource`]. Until repX's SLEIGH
//!   translates to p-code (workstream A), the source is Ghidra's own p-code
//!   for the program, as `tools/ghidra_oracle/pcode_dump` prints it.
//! - `native`: [`crate::emulate::Machine`], repX's own emulator of x86, x86-64
//!   and AArch64, which steps backwards too.

use super::call::{self, Convention};
use super::lang::Lang;
use super::machine::{Machine, Stop};
use super::source::{DumpSource, PcodeSource};
use crate::image::Image;
use crate::Json;
use std::sync::Arc;

/// Which emulator runs the function.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Engine {
    Pcode,
    Native,
}

impl Engine {
    pub fn parse(s: &str) -> Option<Engine> {
        match s {
            "pcode" | "p-code" | "ghidra" => Some(Engine::Pcode),
            "native" | "repx" => Some(Engine::Native),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Engine::Pcode => "pcode",
            Engine::Native => "native",
        }
    }
}

/// The Ghidra language of a program's CPU, if repX knows one.
pub fn language_of(image: &Image) -> Option<String> {
    use crate::Arch;
    Some(match image.arch() {
        Arch::X86_64 => "x86:LE:64:default".to_string(),
        Arch::X86 => "x86:LE:32:default".to_string(),
        Arch::AArch64 => "AARCH64:LE:64:v8A".to_string(),
        a => a.sleigh_id()?.to_string(),
    })
}

/// How an emulated call ended.
#[derive(Clone, PartialEq, Debug)]
pub struct Outcome {
    pub engine: Engine,
    pub lang: String,
    /// The return register's value, if the function returned.
    pub result: Option<u64>,
    /// Why it stopped, in words.
    pub stop: String,
    pub instructions: u64,
    /// P-code operations (the p-code engine only).
    pub ops: u64,
    /// Addresses of the instructions run, if a trace was asked for (at
    /// most the first 10,000).
    pub trace: Vec<u64>,
}

impl Outcome {
    pub fn to_json(&self) -> Json {
        let mut v = vec![
            ("engine".into(), Json::str(self.engine.name())),
            ("lang".into(), Json::str(self.lang.clone())),
            (
                "result".into(),
                self.result
                    .map_or(Json::Null, |r| Json::str(format!("0x{r:x}"))),
            ),
            ("stop".into(), Json::str(self.stop.clone())),
            ("instructions".into(), Json::U64(self.instructions)),
            ("ops".into(), Json::U64(self.ops)),
        ];
        if !self.trace.is_empty() {
            v.push((
                "trace".into(),
                Json::Array(
                    self.trace
                        .iter()
                        .map(|a| Json::str(format!("0x{a:x}")))
                        .collect(),
                ),
            ));
        }
        Json::Object(v)
    }
}

/// What to emulate and how.
pub struct Request<'a> {
    pub image: Arc<Image>,
    pub entry: u64,
    pub args: &'a [u64],
    pub engine: Engine,
    /// A Ghidra language id; else the program's own.
    pub lang: Option<&'a str>,
    /// Ghidra's p-code for the program (pcode_dump's output), for the
    /// p-code engine; without it, repX's own SLEIGH translates each
    /// instruction as the machine reaches it.
    pub pcode: Option<&'a str>,
    /// Instructions to run at most.
    pub limit: u64,
    pub trace: bool,
}

const TRACE: usize = 10_000;

#[cfg(feature = "sleigh")]
fn live(lang_id: &str) -> Result<(Lang, Box<dyn PcodeSource + Send>), String> {
    let sl = crate::sleigh::Language::get(lang_id)
        .ok_or_else(|| format!("repX's SLEIGH has no language {lang_id}"))?;
    let (lang, source) = super::source::SleighSource::new(sl);
    Ok((lang, Box::new(source)))
}

#[cfg(not(feature = "sleigh"))]
fn live(_: &str) -> Result<(Lang, Box<dyn PcodeSource + Send>), String> {
    Err("this build has no SLEIGH tables: give Ghidra's p-code with --pcode".into())
}

/// Emulate a call of `req.entry` to its return.
pub fn emulate(req: &Request) -> Result<Outcome, String> {
    let lang_id = match req.lang {
        Some(l) => l.to_string(),
        None => language_of(&req.image).ok_or("repX knows no Ghidra language for this CPU")?,
    };
    match req.engine {
        Engine::Native => native(req, lang_id),
        Engine::Pcode => pcode(req, lang_id),
    }
}

fn native(req: &Request, lang: String) -> Result<Outcome, String> {
    use crate::emulate::{Machine as Native, Stop as N};
    let mut m = Native::call(&req.image, req.entry, req.args);
    let mut trace = Vec::new();
    let stop = if req.trace {
        let mut s = N::Limit;
        for _ in 0..req.limit {
            if trace.len() < TRACE {
                trace.push(m.pc);
            }
            s = m.step();
            if s != N::Step {
                break;
            }
        }
        s
    } else {
        m.run(req.limit)
    };
    let (result, stop) = match stop {
        N::Returned(v) => (Some(v), "returned".to_string()),
        N::Limit | N::Step => (None, format!("ran {} instructions", req.limit)),
        s => (None, format!("{s:?} at 0x{:x}", m.pc)),
    };
    Ok(Outcome {
        engine: Engine::Native,
        lang,
        result,
        stop,
        instructions: m.count,
        ops: 0,
        trace,
    })
}

fn pcode(req: &Request, lang_id: String) -> Result<Outcome, String> {
    let (lang, source): (Lang, Box<dyn PcodeSource + Send>) = match req.pcode {
        // Ghidra's p-code, run with the language as Ghidra describes it.
        Some(text) => {
            let lang =
                Lang::get(&lang_id).ok_or_else(|| format!("repX has no language {lang_id}"))?;
            let source = Box::new(DumpSource::parse(text, &lang.spaces)?);
            (lang, source)
        }
        // repX's own SLEIGH, with the language from the same tables.
        None => live(&lang_id)?,
    };
    let windows = req.image.program.format == crate::Format::Pe;
    let conv = Convention::for_lang(&lang_id, windows)
        .ok_or_else(|| format!("repX knows no calling convention for {lang_id} yet"))?;
    if !conv.fits(&lang) {
        return Err(format!("{} doesn't fit {lang_id}", conv.name));
    }
    let mut m = Machine::new(Arc::new(lang), source);
    m.load(req.image.clone());
    let exit = call::prepare(&mut m, &conv, req.entry, req.args)?;
    let mut trace = Vec::new();
    let mut stop = Stop::Limit;
    let start = m.count;
    while m.count - start < req.limit {
        if req.trace && trace.len() < TRACE && m.op_index() == 0 {
            trace.push(m.pc);
        }
        stop = m.step();
        if stop != Stop::Step {
            break;
        }
        stop = Stop::Limit;
    }
    let (result, stop) = match stop {
        Stop::Reached(a) if a == exit => (m.reg(conv.ret), "returned".to_string()),
        Stop::Limit => (None, format!("ran {} instructions", req.limit)),
        Stop::Error(f) => (None, f.to_string()),
        s => (None, format!("{s:?} at 0x{:x}", m.pc)),
    };
    Ok(Outcome {
        engine: Engine::Pcode,
        lang: lang_id,
        result,
        stop,
        instructions: m.count,
        ops: m.ops,
        trace,
    })
}
