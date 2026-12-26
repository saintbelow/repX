//! Progress report: run Ghidra's datatests through the port.
//!     cargo run -p repx-decomp --example datatests -- firstpass|decompile [name] [-v]
//!     cargo run -p repx-decomp --example datatests -- stage <action> [name] [-v]
//! "stage" runs the "decompile" root cut off after its member <action>,
//! printing raw p-code, and compares it with Ghidra's at the same point,
//! from target/decomp-ref/decomp_stage (tools/ghidra_oracle/decomp_stage.cc;
//! set GHIDRA to the release folder).
use repx_decomp::datatest::{run_test, run_test_until};
use repx_decomp::fixtures::Fixtures;

fn ghidra_stage(fx: &Fixtures, name: &str, action: &str) -> Option<String> {
    let exe = fx.root.join("target/decomp-ref/decomp_stage");
    let ghidra = std::env::var("GHIDRA").ok()?;
    let xml = fx.root.join(format!(
        "third_party/ghidra/decompiler/datatests/{name}.xml"
    ));
    let out = std::process::Command::new(exe)
        .arg(ghidra)
        .arg(xml)
        .arg(action)
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    // Drop the "# members:" line.
    Some(
        text.split_once('\n')
            .map(|x| x.1.to_string())
            .unwrap_or_default(),
    )
}

fn show_diff(ours: &str, want: &str) {
    let a: Vec<&str> = ours.lines().collect();
    let b: Vec<&str> = want.lines().collect();
    let first = a
        .iter()
        .zip(b.iter())
        .position(|(x, y)| x != y)
        .unwrap_or(a.len().min(b.len()));
    for k in first..(first + 6).min(a.len().max(b.len())) {
        println!("  ours  {}", a.get(k).unwrap_or(&""));
        println!(
            "  ghidra{}",
            b.get(k).map(|s| format!(" {s}")).unwrap_or_default()
        );
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().cloned().unwrap_or_else(|| "firstpass".into());
    let (action, rest) = if mode == "stage" {
        (args.get(1).cloned(), &args[2.min(args.len())..])
    } else {
        (None, &args[1.min(args.len())..])
    };
    let only = rest.first().filter(|a| !a.starts_with('-')).cloned();
    let verbose = args.iter().any(|a| a == "-v");
    let fx = Fixtures::load().expect("fixtures");
    let (mut same, mut total, mut applied, mut passed) = (0, 0, 0, 0);
    let mut full = Vec::new();
    for (t, _) in &fx.tests {
        if fx.skipped.contains(&t.name) {
            continue;
        }
        if let Some(o) = &only {
            if &t.name != o {
                continue;
            }
        }
        total += 1;
        let arch = match fx.arch(t) {
            Ok(a) => a,
            Err(e) => {
                println!("{:24} arch error: {e}", t.name);
                continue;
            }
        };
        if mode == "firstpass" || mode == "stage" {
            let (out, want) = if mode == "firstpass" {
                let out = run_test(t, arch, "firstpass", true);
                (out, fx.firstpass.get(&t.name).cloned().unwrap_or_default())
            } else {
                let act = action.clone().unwrap_or_else(|| "fullloop".into());
                let out = run_test_until(t, arch, "decompile", true, Some(&act));
                let want = ghidra_stage(&fx, &t.name, &act).unwrap_or_default();
                (out, want)
            };
            let ok = out.output == want;
            // STAGE_DUMP=<dir> writes both outputs out for a full diff.
            if let Ok(dir) = std::env::var("STAGE_DUMP") {
                let _ = std::fs::write(format!("{dir}/{}.ours", t.name), &out.output);
                let _ = std::fs::write(format!("{dir}/{}.ghidra", t.name), &want);
            }
            if ok {
                same += 1;
            }
            println!(
                "{:24} {} {}",
                t.name,
                if ok { "SAME" } else { "diff" },
                out.error.clone().unwrap_or_default()
            );
            if !ok && verbose {
                show_diff(&out.output, &want);
                print!("{}", out.console);
            }
        } else {
            let out = run_test(t, arch, "decompile", false);
            applied += t.properties.len();
            passed += out.passed;
            if out.passed == t.properties.len() {
                full.push(t.name.clone());
            }
            println!(
                "{:24} {}/{} {}",
                t.name,
                out.passed,
                t.properties.len(),
                out.error.clone().unwrap_or_default()
            );
            if verbose {
                print!("{}{}", out.output, out.console);
                for f in &out.failed_names {
                    println!("  failed: {f}");
                }
            }
        }
    }
    if mode == "firstpass" {
        println!("firstpass identical to Ghidra: {same} of {total}");
    } else if mode == "stage" {
        println!("identical to Ghidra after the stage: {same} of {total}");
    } else {
        println!("datatest checks passing: {passed} of {applied}");
        println!("files passing every check: {}: {:?}", full.len(), full);
    }
}
