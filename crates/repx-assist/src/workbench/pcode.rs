//! Phase 6: an instruction's p-code, as Ghidra's SLEIGH builds it, for the
//! listing's p-code lines (Ghidra's Display PCode) and for scripts.

use super::{addr, hex, num, obj, Reply, Workbench};
use repx_core::Json;

impl Workbench {
    /// `{"do": "pcode", "addr": A, "count": N}`: the p-code of `count`
    /// instructions (1 by default, at most 4096) from `addr` on. Each has
    /// its address, length, Ghidra's disassembly, its ops as Ghidra's
    /// `pcode_dump` prints them (`ops`) and with registers named (`named`),
    /// and `fail` (`bad`, `unimpl`, `error`) where Ghidra translates none.
    pub(super) fn pcode(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        let count = match r.get("count") {
            Some(Json::U64(n)) => (*n as usize).clamp(1, 4096),
            _ => 1,
        };
        let Some((lang, rows)) = repx_core::sleigh::pcode_rows(&self.a.image, at, count) else {
            return Err(format!(
                "no SLEIGH language describes {}",
                self.a.image.arch()
            ));
        };
        let spaces = lang.spaces();
        let insns = rows
            .iter()
            .map(|row| {
                let mut v = vec![
                    ("addr", hex(row.addr)),
                    ("len", num(row.len as usize)),
                    ("text", Json::str(row.text.clone())),
                    (
                        "ops",
                        Json::Array(row.ops.iter().map(|o| Json::str(o.show(&spaces))).collect()),
                    ),
                    (
                        "named",
                        Json::Array(
                            row.ops
                                .iter()
                                .map(|o| {
                                    Json::str(repx_core::sleigh::show_named(&lang, &spaces, o))
                                })
                                .collect(),
                        ),
                    ),
                ];
                if let Some(f) = row.fail {
                    v.push(("fail", Json::str(f)));
                }
                obj(v)
            })
            .collect();
        Ok(obj(vec![
            ("language", Json::str(lang.def.id)),
            ("insns", Json::Array(insns)),
        ]))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Workbench;
    use repx_core::Json;

    const FIX: &str = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../repx-core/tests/fixtures/pcode/"
    );

    /// The workbench's p-code for a corpus is Ghidra 12.0.3's own, line for
    /// line (repx-core/tests/fixtures/pcode).
    #[test]
    fn workbench_pcode_is_ghidras() {
        let code = std::fs::read(format!("{FIX}x86_LE_64_default.gen.bin")).unwrap();
        let xz = std::fs::read(format!("{FIX}x86_LE_64_default.gen.dump.xz")).unwrap();
        let want =
            String::from_utf8(repx_core::compress::xz::decompress(&xz, 1 << 28).unwrap()).unwrap();
        let mut w = Workbench::open_raw("raw", &code, repx_core::Arch::X86_64, 0x1000).unwrap();
        let r = w.call(&Json::parse(r#"{"do":"pcode","addr":"0x1000","count":4096}"#).unwrap());
        let r = r.get("result").unwrap_or(&r);
        assert_eq!(
            r.get("language").and_then(Json::as_str),
            Some("x86:LE:64:default")
        );
        let Some(Json::Array(insns)) = r.get("insns") else {
            panic!("{r}");
        };
        let mut got = String::new();
        for i in insns {
            let s = |k: &str| i.get(k).and_then(Json::as_str).unwrap_or("").to_string();
            let a = u64::from_str_radix(s("addr").trim_start_matches("0x"), 16).unwrap();
            let len = match i.get("len") {
                Some(Json::U64(n)) => *n,
                _ => 0,
            };
            match i.get("fail").and_then(Json::as_str) {
                Some("unimpl") => got.push_str(&format!("0x{a:x} {len} unimpl {}\n", s("text"))),
                Some(f) => got.push_str(&format!("0x{a:x} {len} {f}\n")),
                None => got.push_str(&format!("0x{a:x} {len} {}\n", s("text"))),
            }
            if let Some(Json::Array(ops)) = i.get("ops") {
                for o in ops {
                    got.push_str(&format!("  {}\n", o.as_str().unwrap()));
                }
            }
        }
        assert_eq!(got, want);
    }
}
