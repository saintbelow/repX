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
    "concatsplit",
    "condconst",
    "condconstsub",
    "condmulti",
    "deadvolatile",
    "deindirect",
    "deindirect2",
    "divopt",
    "doublemove",
    "dupptr",
    "elseif",
    "enum",
    "floatcast",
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
    "partialsplit",
    "piecestruct",
    "pointercmp",
    "pointersub",
    "promotecompare",
    "ptrtoarray",
    "readvolatile",
    "retspecial",
    "revisit",
    "sbyte",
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
    eprintln!(
        "firstpass identical to Ghidra: {} of 78: {:?}",
        same.len(),
        same
    );
}
