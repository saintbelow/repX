//! `repx emulate`: one function, run to its return, on either engine.

use std::process::Command;

fn fixture(name: &str) -> String {
    format!(
        "{}/../repx-core/tests/fixtures/pemu/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn repx(args: &[&str]) -> (bool, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_repx"))
        .args(args)
        .output()
        .unwrap();
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stdout).into(),
        String::from_utf8_lossy(&o.stderr).into(),
    )
}

#[test]
fn emulate_runs_a_function_on_the_pcode_and_native_engines() {
    // Ghidra's p-code for the RISC-V program, as pcode_dump printed it.
    let dir = std::env::temp_dir().join(format!("repx-emulate-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let pcode = dir.join("rv64.pcode");
    let xz = std::fs::read(fixture("rv64-O2.pcode.xz")).unwrap();
    std::fs::write(
        &pcode,
        repx_core::compress::xz::decompress(&xz, 1 << 24).unwrap(),
    )
    .unwrap();
    let rv = fixture("rv64-O2.elf");
    let p = pcode.to_str().unwrap();
    // gcd(1071, 462) = 21 on RISC-V, through p-code.
    let (ok, out, err) = repx(&["emulate", &rv, "t_gcd", "1071", "462", "--pcode", p]);
    assert!(ok, "{out}{err}");
    assert!(out.contains("RISCV:LE:64:default (pcode engine)"), "{out}");
    assert!(out.contains("returned 0x15 (21)"), "{out}");
    let (ok, out, _) = repx(&[
        "emulate", &rv, "t_gcd", "1071", "462", "--pcode", p, "--json",
    ]);
    assert!(ok && out.contains("\"result\":\"0x15\""), "{out}");
    // The native engine on x86-64; RISC-V has none.
    let (ok, out, err) = repx(&[
        "emulate",
        &fixture("x64-O2.elf"),
        "t_gcd",
        "1071",
        "462",
        "--engine",
        "native",
    ]);
    assert!(ok && out.contains("returned 0x15"), "{out}{err}");
    // Without Ghidra's p-code, repX's own SLEIGH translates it, on RISC-V
    // and on MIPS (whose 12.2 specification switches ISA mode by a user op).
    let (ok, out, err) = repx(&["emulate", &rv, "t_gcd", "1071", "462"]);
    assert!(
        ok && out.contains("(pcode engine)") && out.contains("returned 0x15 (21)"),
        "{out}{err}"
    );
    // (t_max3 takes 32-bit numbers: 32-bit MIPS passes 64-bit ones in pairs.)
    let mips = fixture("mips-O2.elf");
    let (ok, out, err) = repx(&["emulate", &mips, "t_max3", "3", "9", "4"]);
    assert!(
        ok && out.contains("MIPS:BE:32:default") && out.contains("returned 0x9 (9)"),
        "{out}{err}"
    );
    // Bad engines fail.
    let (ok, _, err) = repx(&["emulate", &rv, "t_gcd", "1", "--engine", "warp"]);
    assert!(!ok && err.contains("--engine"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}
