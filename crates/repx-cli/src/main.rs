//! `repx` — the repX mainframe CLI.
//!
//! First-pass, dependency-free triage of a binary plus demos of the pieces that
//! already work: the asm<->rust pipeline, the IR/CFG graph, and the trnX node
//! registry. Run `repx help` for the command list.

mod design;

use repx_core::ir::{Cfg, EdgeKind};
use repx_core::{triage, Triage};
use std::process::ExitCode;
use std::time::Duration;
use trnx_node::{Capability, NodeRegistry};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("help");

    match cmd {
        "banner" => {
            design::spin_for("warming up repX", Duration::from_millis(700));
            design::print_banner();
            ExitCode::SUCCESS
        }
        "info" => match args.get(1) {
            Some(path) => run_over_file(path, false),
            None => usage_error("info <file>"),
        },
        "scan" => match args.get(1) {
            Some(path) => run_over_file(path, true),
            None => usage_error("scan <file>"),
        },
        "asm" => {
            println!("{}", repx_asm::pipeline_report());
            ExitCode::SUCCESS
        }
        "ir" => {
            print!("{}", sample_cfg().to_dot());
            eprintln!(
                "{}",
                design::paint("muted", "# render with:  repx ir | dot -Tpng -o cfg.png")
            );
            ExitCode::SUCCESS
        }
        "nodes" => {
            demo_nodes();
            ExitCode::SUCCESS
        }
        "version" | "-V" | "--version" => {
            println!("repx {VERSION}");
            ExitCode::SUCCESS
        }
        "help" | "-h" | "--help" => {
            print_help();
            ExitCode::SUCCESS
        }
        other => {
            eprintln!(
                "{} unknown command: {other}",
                design::paint("err", "error:")
            );
            print_help();
            ExitCode::FAILURE
        }
    }
}

fn usage_error(usage: &str) -> ExitCode {
    eprintln!("{} usage: repx {usage}", design::paint("err", "error:"));
    ExitCode::FAILURE
}

fn run_over_file(path: &str, full: bool) -> ExitCode {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{} cannot read {path}: {e}", design::paint("err", "error:"));
            return ExitCode::FAILURE;
        }
    };
    if full {
        design::spin_for(&format!("analyzing {path}"), Duration::from_millis(500));
    }
    let t = triage(&bytes);
    print_triage(path, &t, full);
    ExitCode::SUCCESS
}

fn print_triage(path: &str, t: &Triage, full: bool) {
    let d = &t.detection;
    println!("{} {}", design::paint("accent", "file    :"), path);
    println!("{} {} bytes", design::paint("accent", "size    :"), t.size);
    println!("{} {}", design::paint("accent", "format  :"), d.format);
    if d.slices.is_empty() {
        println!("{} {}", design::paint("accent", "arch    :"), d.arch);
        println!(
            "{} {} / {}",
            design::paint("accent", "layout  :"),
            d.word_size,
            d.endianness
        );
    } else {
        let names: Vec<String> = d.slices.iter().map(|a| a.to_string()).collect();
        println!(
            "{} {} slices: {}",
            design::paint("accent", "arch    :"),
            d.slices.len(),
            names.join(", ")
        );
    }
    println!(
        "{} 0x{:016x} ({})",
        design::paint("accent", "hash    :"),
        t.content_hash,
        t.hash_backend
    );
    if full {
        println!(
            "{} {:.3} bits/byte — {}",
            design::paint("accent", "entropy :"),
            t.entropy,
            t.entropy_label
        );
        println!("{} {}", design::paint("accent", "magic   :"), t.magic);
    }
    if !d.notes.is_empty() {
        for note in &d.notes {
            println!("{} {}", design::paint("muted", "note    :"), note);
        }
    }
}

/// A small sample control-flow graph used by `repx ir` to demonstrate `to_dot`.
fn sample_cfg() -> Cfg {
    let mut g = Cfg::new("sample_fn");
    let entry = g.add_block(0x1000);
    let then_b = g.add_block(0x1018);
    let else_b = g.add_block(0x1030);
    let merge = g.add_block(0x1044);
    g.push_instruction(entry, "sub sp, sp, #0x20");
    g.push_instruction(entry, "cmp w0, #0");
    g.push_instruction(entry, "b.le 0x1030");
    g.push_instruction(then_b, "mov w0, #1");
    g.push_instruction(else_b, "mov w0, #0");
    g.push_instruction(merge, "add sp, sp, #0x20");
    g.push_instruction(merge, "ret");
    g.connect(entry, then_b, EdgeKind::BranchNotTaken);
    g.connect(entry, else_b, EdgeKind::BranchTaken);
    g.connect(then_b, merge, EdgeKind::Jump);
    g.connect(else_b, merge, EdgeKind::Fallthrough);
    g
}

/// Demonstrate the trnX registry with a few illustrative nodes.
fn demo_nodes() {
    let mut reg = NodeRegistry::new();
    reg.register(
        "workstation-0",
        "author's laptop (aarch64)",
        vec![Capability::Static, Capability::Inference],
    )
    .ok();
    reg.register(
        "pi-lab-1",
        "Raspberry Pi 5",
        vec![Capability::Static, Capability::Dynamic],
    )
    .ok();
    reg.register("vault-0", "sample/library store", vec![Capability::Storage])
        .ok();
    reg.heartbeat("workstation-0", 3).ok();
    reg.heartbeat("pi-lab-1", 1).ok();
    reg.heartbeat("vault-0", 0).ok();

    println!("{}", design::paint("accent", "trnX node registry"));
    println!(
        "{} {} node(s), {} online",
        design::paint("muted", "state   :"),
        reg.nodes().len(),
        reg.online_count()
    );
    for (node, health) in reg.nodes() {
        let caps: Vec<String> = node.capabilities.iter().map(|c| format!("{c:?}")).collect();
        let color = match health {
            trnx_node::Health::Online => "ok",
            trnx_node::Health::Stale => "warn",
            trnx_node::Health::Offline => "err",
        };
        println!(
            "  {:<14} [{}] jobs={} {} {}",
            node.id,
            design::paint(color, &format!("{health:?}")),
            node.active_jobs,
            design::paint("muted", &node.label),
            caps.join("+")
        );
    }
    match reg.pick_worker(Capability::Static) {
        Ok(id) => println!(
            "{} Static job -> {}",
            design::paint("accent", "schedule:"),
            design::paint("ok", &id)
        ),
        Err(e) => println!("{} {e}", design::paint("err", "schedule:")),
    }
}

fn print_help() {
    design::print_banner();
    println!(
        "repx {VERSION} — open-source reverse-engineering toolkit (foundation)\n\
         author: Rishi Saha · MIT\n\
         \n\
         USAGE:\n\
         \x20 repx <command> [args]\n\
         \n\
         COMMANDS:\n\
         \x20 info  <file>   detect container format, architecture, layout, hash\n\
         \x20 scan  <file>   full triage: adds entropy + magic-byte dump\n\
         \x20 asm            show the live asm<->rust hash pipeline & cross-check\n\
         \x20 ir             emit a sample control-flow graph as Graphviz DOT\n\
         \x20 nodes          demo the trnX node registry & job scheduling\n\
         \x20 banner         print the animated repX banner\n\
         \x20 version        print version\n\
         \x20 help           this message\n\
         \n\
         Analyze only binaries you own or are authorized to examine. See SECURITY.md."
    );
}
