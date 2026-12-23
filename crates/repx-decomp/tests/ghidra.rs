//! Ghidra's decompiler regression tests, against Ghidra's own output.
//! Fixtures: tools/decomp_fixtures.py (from Ghidra 12.0.3).

use repx_decomp::datatest::run_test;
use repx_decomp::fixtures::Fixtures;

/// The harness, run on Ghidra's own output for each test, passes every
/// check Ghidra's runner does (597 of 599; the two Toy tests can't be
/// loaded by Ghidra either).
#[test]
fn datatest_harness_passes_ghidras_own_output() {
    let fx = Fixtures::load().unwrap();
    let (mut applied, mut passed, mut files) = (0, 0, 0);
    for (t, _) in &fx.tests {
        if fx.skipped.contains(&t.name) {
            continue;
        }
        let out = fx.outputs.get(&t.name).expect("reference output");
        files += 1;
        for p in &t.properties {
            applied += 1;
            if p.check(out).unwrap() {
                passed += 1;
            } else {
                eprintln!("{}: {}", t.name, p.name);
            }
        }
    }
    assert_eq!((files, applied, passed), (78, 597, 597));
}

/// Tests whose p-code after Ghidra's "firstpass" action group (flow,
/// heritage and the other "base" actions) is identical to Ghidra's.
const FIRSTPASS_IDENTICAL: &[&str] = &[
    "boolless",
    "ccmp",
    "concat",
    "concatsplit",
    "condconst",
    "condconstsub",
    "condmulti",
    "convert",
    "deadvolatile",
    "deindirect",
    "deindirect2",
    "divopt",
    "doublemove",
    "dupptr",
    "elseif",
    "enum",
    "floatcast",
    "floatconv",
    "floatprint",
    "forloop1",
    "forloop_loaditer",
    "forloop_thruspecial",
    "forloop_varused",
    "forloop_withskip",
    "gp",
    "heapstring",
    "impliedfield",
    "indproto",
    "longdouble",
    "loopcomment",
    "lzcount",
    "mixfloatint",
    "modulo",
    "modulo2",
    "multiret",
    "namespace",
    "nan",
    "nestedoffset",
    "noforloop_alias",
    "noforloop_globcall",
    "noforloop_iterused",
    "offsetarray",
    "orcompare",
    "packstructaccess",
    "partialmerge",
    "partialsplit",
    "partialunion",
    "piecestruct",
    "pointercmp",
    "pointersub",
    "promotecompare",
    "ptrtoarray",
    "readvolatile",
    "retspecial",
    "revisit",
    "sbyte",
    "stackreturn",
    "stackstring",
    "statuscmp",
    "threedim",
    "twodim",
    "union_datatype",
    "varcross",
    "wayoffarray",
];

#[test]
fn firstpass_flow_and_heritage_match_ghidra() {
    let fx = Fixtures::load().unwrap();
    let mut same = Vec::new();
    for (t, _) in &fx.tests {
        if fx.skipped.contains(&t.name) {
            continue;
        }
        let Ok(arch) = fx.arch(t) else { continue };
        let out = run_test(t, arch, "firstpass", true);
        if Some(&out.output) == fx.firstpass.get(&t.name) {
            same.push(t.name.clone());
        }
    }
    for n in FIRSTPASS_IDENTICAL {
        assert!(same.iter().any(|s| s == n), "{n} no longer matches Ghidra");
    }
    assert_eq!(
        same.len(),
        FIRSTPASS_IDENTICAL.len(),
        "update the list: {same:?}"
    );
    eprintln!(
        "firstpass identical to Ghidra: {} of 78: {:?}",
        same.len(),
        same
    );
}

/// Every integer and boolean p-code operation computes what Ghidra's
/// opbehavior.cc computes, over 43,000 evaluations at sizes 1 to 8
/// (tools/ghidra_oracle/opbehave_ref.cc).
#[test]
fn pcode_integer_semantics_match_ghidras_opbehavior() {
    use repx_core::pcode::Opcode;
    use repx_decomp::opbehavior::{evaluate_binary, evaluate_unary, is_unary};
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let xz = std::fs::read(root.join("tests/ghidra/opbehavior.xz")).unwrap();
    let text =
        String::from_utf8(repx_core::compress::xz::decompress(&xz, 16 << 20).unwrap()).unwrap();
    let hex = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
    let (mut n, mut bad) = (0, 0);
    for line in text.lines() {
        let f: Vec<&str> = line.split(' ').collect();
        let opc = Opcode::from_name(f[0]).unwrap();
        let (so, si): (i32, i32) = (f[1].parse().unwrap(), f[2].parse().unwrap());
        let (got, want) = if is_unary(opc) {
            (evaluate_unary(opc, so, si, hex(f[3])), f[4])
        } else {
            (evaluate_binary(opc, so, si, hex(f[3]), hex(f[4])), f[5])
        };
        let got = match got {
            Ok(v) => format!("0x{v:x}"),
            Err(_) => "err".to_string(),
        };
        n += 1;
        if got != want {
            bad += 1;
            if bad < 10 {
                eprintln!("{line}: got {got}");
            }
        }
    }
    assert_eq!((n, bad), (43774, 0));
}

/// The datatests whose vector registers Ghidra splits into lanes
/// (ActionLaneDivide) come out of the firstpass group exactly as Ghidra's.
#[test]
fn vector_lanes_split_as_ghidra_splits_them() {
    let fx = Fixtures::load().unwrap();
    let lanes = [
        "concatsplit",
        "floatcast",
        "floatprint",
        "heapstring",
        "impliedfield",
        "mixfloatint",
        "modulo",
        "stackstring",
    ];
    for (t, _) in fx
        .tests
        .iter()
        .filter(|(t, _)| lanes.contains(&t.name.as_str()))
    {
        let out = run_test(t, fx.arch(t).unwrap(), "firstpass", true);
        assert_eq!(Some(&out.output), fx.firstpass.get(&t.name), "{}", t.name);
    }
}
