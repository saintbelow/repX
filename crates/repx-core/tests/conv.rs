//! Calling conventions of 32-bit x86, against the decorations MSVC's
//! mangling puts on each name of tests/fixtures/conv.cpp: _f is cdecl,
//! _f@N stdcall, @f@N fastcall, ?f@C@@QAE… thiscall; N is the bytes of
//! arguments.

use repx_core::analysis::Analysis;
use repx_core::image::Image;

#[test]
fn conventions_agree_with_their_decorated_names() {
    let b = std::fs::read(format!(
        "{}/tests/fixtures/conv_x86.obj",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let a = Analysis::run(Image::load(&b).unwrap());
    let mut checked = 0;
    for f in a.functions.values() {
        let raw = a
            .image
            .mangled
            .get(&f.addr)
            .cloned()
            .unwrap_or_else(|| f.name.clone());
        let (want, args): (&str, Option<u32>) = if raw.starts_with('?') && raw.contains("@@QAE") {
            ("__thiscall", None)
        } else if let Some(rest) = raw.strip_prefix('@') {
            (
                "__fastcall",
                rest.rsplit_once('@').and_then(|x| x.1.parse().ok()),
            )
        } else if raw.contains('@') {
            (
                "__stdcall",
                raw.rsplit_once('@').and_then(|x| x.1.parse().ok()),
            )
        } else {
            ("__cdecl", None)
        };
        let got =
            repx_core::conv::detect(&a, f).unwrap_or_else(|| panic!("no convention for {raw}"));
        assert_eq!(got.name, want, "{raw}");
        // What the decoration says the arguments take, in all.
        if let (Some(bytes), Some(stack)) = (args, got.stack) {
            assert_eq!(stack * 4 + got.regs.len() as u32 * 4, bytes, "{raw}");
        }
        checked += 1;
    }
    assert_eq!(checked, 9);
}

#[test]
fn other_cpus_have_none() {
    for f in ["hello_x64.o", "mind_a64.o"] {
        let b =
            std::fs::read(format!("{}/tests/fixtures/{f}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let a = Analysis::run(Image::load(&b).unwrap());
        assert!(
            a.functions
                .values()
                .all(|x| repx_core::conv::detect(&a, x).is_none()),
            "{f}"
        );
    }
}
