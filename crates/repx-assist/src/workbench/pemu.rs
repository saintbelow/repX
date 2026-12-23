//! Phase 6: the `emulate-function` request, which runs one function to its
//! return on either emulator: repX's port of Ghidra's p-code emulator, for
//! any CPU (`"engine":"pcode"`, with `"pcode"`: Ghidra's p-code for the file
//! until repX's SLEIGH produces it), or repX's own (`"engine":"native"`).
//!
//! ```text
//! {"do":"emulate-function","func":"t_fib","args":[10],"engine":"pcode",
//!  "pcode":"0x1000 4 ...","lang":"x86:LE:64:default","limit":100000}
//! ```

use super::{addr, text, Reply, Workbench};
use repx_core::pemu::run::{self, Engine, Request};
use repx_core::Json;
use std::sync::Arc;

impl Workbench {
    pub(super) fn emulate_function(&mut self, r: &Json) -> Reply {
        let entry = match r.get("func").and_then(Json::as_str) {
            Some(name) => self
                .a
                .find(name)
                .map(|f| f.addr)
                .ok_or_else(|| format!("nothing is called {name:?}"))?,
            None => addr(r, "addr")?,
        };
        let args: Vec<u64> = r
            .get("args")
            .and_then(Json::as_array)
            .unwrap_or(&[])
            .iter()
            .map(|v| match v {
                Json::U64(n) => Ok(*n),
                v => v
                    .as_str()
                    .and_then(repx_debug::session::parse_number)
                    .ok_or_else(|| format!("{v} is not a number")),
            })
            .collect::<Result<_, _>>()?;
        let engine = match text(r, "engine") {
            "" => Engine::Pcode,
            e => Engine::parse(e).ok_or_else(|| format!("engine is pcode or native, not {e:?}"))?,
        };
        let limit = match r.get("limit") {
            Some(Json::U64(n)) => (*n).min(100_000_000),
            _ => 10_000_000,
        };
        let req = Request {
            image: Arc::new(self.a.image.clone()),
            entry,
            args: &args,
            engine,
            lang: r.get("lang").and_then(Json::as_str),
            pcode: r.get("pcode").and_then(Json::as_str),
            limit,
            trace: matches!(r.get("trace"), Some(Json::Bool(true))),
        };
        run::emulate(&req).map(|o| o.to_json())
    }
}

#[cfg(test)]
mod tests {
    use super::super::Workbench;

    const PROG: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/pemu/x64-O2.elf");
    const PCODE: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/pemu/x64-O2.pcode.xz");

    #[test]
    fn workbench_emulates_a_function_on_either_engine() {
        let mut w = Workbench::open("x64-O2.elf", PROG, None).unwrap();
        let pcode = repx_core::compress::xz::decompress(PCODE, 1 << 24).unwrap();
        let pcode = String::from_utf8(pcode).unwrap();
        let req = |engine: &str, with_pcode: bool| {
            let mut fields = vec![
                ("do".to_string(), repx_core::Json::str("emulate-function")),
                ("func".to_string(), repx_core::Json::str("t_gcd")),
                (
                    "args".to_string(),
                    repx_core::Json::Array(vec![
                        repx_core::Json::U64(1071),
                        repx_core::Json::U64(462),
                    ]),
                ),
                ("engine".to_string(), repx_core::Json::str(engine)),
            ];
            if with_pcode {
                fields.push(("pcode".to_string(), repx_core::Json::str(pcode.clone())));
            }
            repx_core::Json::Object(fields)
        };
        // gcd(1071, 462) = 21, on both engines.
        let p = w.call(&req("pcode", true));
        assert_eq!(
            p.get("result").and_then(|j| j.as_str()),
            Some("0x15"),
            "{p}"
        );
        assert_eq!(p.get("engine").and_then(|j| j.as_str()), Some("pcode"));
        let n = w.call(&req("native", false));
        assert_eq!(
            n.get("result").and_then(|j| j.as_str()),
            Some("0x15"),
            "{n}"
        );
        // Without p-code the p-code engine says what it needs.
        let e = w.call(&req("pcode", false));
        assert!(
            e.get("error")
                .and_then(|j| j.as_str())
                .unwrap_or("")
                .contains("p-code"),
            "{e}"
        );
        let bad = w.call(&req("quantum", false));
        assert!(bad.get("error").is_some());
    }
}
