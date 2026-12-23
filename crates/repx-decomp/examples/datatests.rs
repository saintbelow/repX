//! Progress report: run Ghidra's datatests through the port.
//!     cargo run -p repx-decomp --example datatests -- [firstpass|decompile] [name] [-v]
use repx_decomp::datatest::run_test;
use repx_decomp::fixtures::Fixtures;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mode = args.first().cloned().unwrap_or_else(|| "firstpass".into());
    let only = args.get(1).filter(|a| !a.starts_with('-')).cloned();
    let verbose = args.iter().any(|a| a == "-v");
    let fx = Fixtures::load().expect("fixtures");
    let (mut same, mut total, mut applied, mut passed) = (0, 0, 0, 0);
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
        if mode == "firstpass" {
            let out = run_test(t, arch, "firstpass", true);
            let want = fx.firstpass.get(&t.name).cloned().unwrap_or_default();
            let ok = out.output == want;
            if ok {
                same += 1;
            }
            let first_diff = out
                .output
                .lines()
                .zip(want.lines())
                .position(|(a, b)| a != b)
                .unwrap_or(out.output.lines().count().min(want.lines().count()));
            println!(
                "{:24} {} {}",
                t.name,
                if ok { "SAME" } else { "diff" },
                out.error.clone().unwrap_or_default()
            );
            if !ok && verbose {
                let a: Vec<&str> = out.output.lines().collect();
                let b: Vec<&str> = want.lines().collect();
                for k in first_diff.saturating_sub(3)..(first_diff + 12).min(a.len().max(b.len())) {
                    println!("  ours  {}", a.get(k).unwrap_or(&""));
                    println!(
                        "  ghidra{}",
                        b.get(k).map(|s| format!(" {s}")).unwrap_or_default()
                    );
                }
                print!("{}", out.console);
            }
        } else {
            let out = run_test(t, arch, "decompile", false);
            applied += t.properties.len();
            passed += out.passed;
            println!(
                "{:24} {}/{} {}",
                t.name,
                out.passed,
                t.properties.len(),
                out.error.clone().unwrap_or_default()
            );
            if verbose {
                print!("{}{}", out.output, out.console);
            }
        }
    }
    if mode == "firstpass" {
        println!("firstpass identical to Ghidra: {same} of {total}");
    } else {
        println!("datatest checks passing: {passed} of {applied}");
    }
}
