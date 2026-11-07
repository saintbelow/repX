//! `repx` — the repX mainframe CLI.
//!
//! Dependency-free triage and structural inspection of a binary, plus demos of
//! the pieces that already work: the asm<->rust pipeline, the IR/CFG graph, and
//! the trnX node registry. Run `repx help` for the command list.

mod design;

use repx_core::ir::{Cfg, EdgeKind};
use repx_core::parse::Program;
use repx_core::{inspect, strings, Inspection};
use std::process::ExitCode;
use std::time::Duration;
use trnx_node::{Capability, NodeRegistry};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn main() -> ExitCode {
    let raw: Vec<String> = std::env::args().skip(1).collect();
    // Split flags (--json, --min N, substring filters) from positionals.
    let args = Args::parse(&raw);
    if !args.errors.is_empty() {
        for e in &args.errors {
            eprintln!("{} {e}", design::paint("err", "error:"));
        }
        eprintln!("run `repx help` for usage");
        return ExitCode::FAILURE;
    }
    let cmd = args
        .positional
        .first()
        .map(String::as_str)
        .unwrap_or("help");

    match cmd {
        "explain" => with_file(&args, 1, run_explain),
        "banner" => {
            design::spin_for("warming up repX", Duration::from_millis(700));
            design::print_banner();
            ExitCode::SUCCESS
        }
        "info" => with_file(&args, 1, |b, a| run_inspect(b, a, false)),
        "scan" => with_file(&args, 1, |b, a| run_inspect(b, a, true)),
        "sections" => with_file(&args, 1, run_sections),
        "symbols" => with_file(&args, 1, run_symbols),
        "strings" => with_file(&args, 1, run_strings),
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

/// Minimal flag parser. Unknown `--flags` and missing/invalid values are
/// collected in `errors` rather than silently treated as positionals.
#[derive(Default)]
struct Args {
    positional: Vec<String>,
    json: bool,
    min: Option<usize>,
    /// Fat/universal Mach-O slice to parse instead of the host-preferred one.
    slice: Option<usize>,
    // `explain` options
    ask: Option<String>,
    model: Option<String>,
    endpoint: Option<String>,
    offline: bool,
    prompt_only: bool,
    allow_remote: bool,
    errors: Vec<String>,
}

impl Args {
    fn parse(raw: &[String]) -> Args {
        let mut a = Args::default();
        let mut it = raw.iter();
        while let Some(arg) = it.next() {
            let mut value = |name: &str| -> Option<String> {
                let v = it.next().cloned();
                if v.is_none() {
                    a.errors.push(format!("{name} needs a value"));
                }
                v
            };
            match arg.as_str() {
                "--json" => a.json = true,
                "--offline" => a.offline = true,
                "--prompt" => a.prompt_only = true,
                "--allow-remote" => a.allow_remote = true,
                "--min" => {
                    a.min = value("--min").and_then(|v| parse_num(&mut a.errors, "--min", &v))
                }
                "--slice" => {
                    a.slice = value("--slice").and_then(|v| parse_num(&mut a.errors, "--slice", &v))
                }
                "--ask" => a.ask = value("--ask"),
                "--model" => a.model = value("--model"),
                "--endpoint" => a.endpoint = value("--endpoint"),
                // Command aliases are handled as positional[0].
                "--help" | "--version" => a.positional.push(arg.clone()),
                s if s.starts_with("--") => a.errors.push(format!("unknown option {s}")),
                _ => a.positional.push(arg.clone()),
            }
        }
        a
    }

    /// The positional at `idx` (0 = command), if present.
    fn at(&self, idx: usize) -> Option<&str> {
        self.positional.get(idx).map(String::as_str)
    }
}

fn parse_num(errors: &mut Vec<String>, name: &str, v: &str) -> Option<usize> {
    let n = v.parse().ok();
    if n.is_none() {
        errors.push(format!("{name} expects a number, got {v:?}"));
    }
    n
}

/// Read the file named by positional `path_idx` and hand its bytes to `f`.
fn with_file(args: &Args, path_idx: usize, f: impl FnOnce(&[u8], &Args) -> ExitCode) -> ExitCode {
    let path = match args.at(path_idx) {
        Some(p) => p,
        None => {
            eprintln!(
                "{} usage: repx {} <file> [--json]",
                design::paint("err", "error:"),
                args.at(0).unwrap_or("info")
            );
            return ExitCode::FAILURE;
        }
    };
    match std::fs::read(path) {
        Ok(b) => f(&b, args),
        Err(e) => {
            eprintln!("{} cannot read {path}: {e}", design::paint("err", "error:"));
            ExitCode::FAILURE
        }
    }
}

/// [`inspect`], honoring `--slice N` for fat/universal Mach-O images.
fn inspect_args(bytes: &[u8], args: &Args) -> Result<Inspection, ExitCode> {
    let mut ins = inspect(bytes);
    if let Some(n) = args.slice {
        if ins.triage.detection.format != repx_core::Format::MachOFat {
            eprintln!(
                "{} --slice only applies to fat/universal Mach-O files",
                design::paint("err", "error:")
            );
            return Err(ExitCode::FAILURE);
        }
        match repx_core::parse::macho::parse_fat_slice(bytes, n) {
            Some(p) => ins.program = Some(p),
            None => {
                eprintln!(
                    "{} no slice {n} (file has {})",
                    design::paint("err", "error:"),
                    ins.triage.detection.slices.len()
                );
                return Err(ExitCode::FAILURE);
            }
        }
    }
    Ok(ins)
}

fn run_inspect(bytes: &[u8], args: &Args, full: bool) -> ExitCode {
    let path = args.at(1).unwrap_or("<file>");
    if full && !args.json {
        design::spin_for(&format!("analyzing {path}"), Duration::from_millis(500));
    }
    let ins = match inspect_args(bytes, args) {
        Ok(i) => i,
        Err(code) => return code,
    };
    if args.json {
        println!("{}", ins.to_json().to_string_pretty(2));
    } else {
        print_inspection(path, &ins, full);
    }
    ExitCode::SUCCESS
}

fn print_inspection(path: &str, ins: &Inspection, full: bool) {
    let t = &ins.triage;
    let d = &t.detection;
    let field = |k: &str| design::paint("accent", k);
    println!("{} {}", field("file    :"), path);
    println!("{} {} bytes", field("size    :"), t.size);
    println!("{} {}", field("format  :"), d.format);
    if d.slices.is_empty() {
        println!("{} {}", field("arch    :"), d.arch);
        println!("{} {} / {}", field("layout  :"), d.word_size, d.endianness);
    } else {
        let names: Vec<String> = d.slices.iter().map(|a| a.to_string()).collect();
        println!(
            "{} {} slices: {}",
            field("arch    :"),
            d.slices.len(),
            names.join(", ")
        );
    }
    println!(
        "{} 0x{:016x} ({})",
        field("hash    :"),
        t.content_hash,
        t.hash_backend
    );
    if full {
        println!(
            "{} {:.3} bits/byte — {}",
            field("entropy :"),
            t.entropy,
            t.entropy_label
        );
        println!("{} {}", field("magic   :"), t.magic);
    }

    if let Some(p) = &ins.program {
        print_structure(p, &field);
    }
    for note in &d.notes {
        println!("{} {}", design::paint("muted", "note    :"), note);
    }
}

fn print_structure(p: &Program, field: &impl Fn(&str) -> String) {
    if let Some(entry) = p.entry {
        println!("{} 0x{entry:x}", field("entry   :"));
    }
    if !p.segments.is_empty() {
        println!(
            "{} {} ({} loadable)",
            field("segments:"),
            p.segments.len(),
            p.segments.iter().filter(|s| s.file_size > 0).count()
        );
    }
    if !p.sections.is_empty() {
        println!("{} {}", field("sections:"), p.sections.len());
    }
    if !p.symbols.is_empty() {
        println!(
            "{} {} total — {} defined funcs, {} imports",
            field("symbols :"),
            p.symbols.len(),
            p.function_count(),
            p.import_count()
        );
    }
    if !p.libraries.is_empty() {
        let shown: Vec<&str> = p.libraries.iter().take(6).map(String::as_str).collect();
        let more = p.libraries.len().saturating_sub(shown.len());
        let suffix = if more > 0 {
            format!(" (+{more} more)")
        } else {
            String::new()
        };
        println!("{} {}{}", field("libs    :"), shown.join(", "), suffix);
    }
    if p.has_wx_segment() {
        println!(
            "{} a segment is writable AND executable (self-modifying / packer / shellcode smell)",
            design::paint("warn", "⚠ W^X   :")
        );
    }
    for note in &p.notes {
        println!("{} {}", design::paint("muted", "pnote   :"), note);
    }
}

fn run_sections(bytes: &[u8], args: &Args) -> ExitCode {
    let ins = match inspect_args(bytes, args) {
        Ok(i) => i,
        Err(code) => return code,
    };
    let p = match &ins.program {
        Some(p) => p,
        None => return not_parsable(&ins),
    };
    if args.json {
        println!("{}", ins.to_json().to_string_pretty(2));
        return ExitCode::SUCCESS;
    }
    println!(
        "{}  {:<24} {:>16} {:>12} {:>5}  {}",
        design::paint("accent", "#"),
        "name",
        "addr",
        "size",
        "perms",
        design::paint("muted", "kind")
    );
    for (i, s) in p.sections.iter().enumerate() {
        println!(
            "{i:<2} {:<24} {:>16x} {:>12} {:>5}  {}",
            truncate(&s.name, 24),
            s.addr,
            s.size,
            s.perms.to_string(),
            design::paint("muted", &s.kind)
        );
    }
    println!(
        "{} {} section(s)",
        design::paint("muted", "total   :"),
        p.sections.len()
    );
    ExitCode::SUCCESS
}

fn run_symbols(bytes: &[u8], args: &Args) -> ExitCode {
    let ins = match inspect_args(bytes, args) {
        Ok(i) => i,
        Err(code) => return code,
    };
    let p = match &ins.program {
        Some(p) => p,
        None => return not_parsable(&ins),
    };
    if args.json {
        println!("{}", ins.to_json().to_string_pretty(2));
        return ExitCode::SUCCESS;
    }
    // Optional substring filter as positional 2 (e.g. `repx symbols a.out main`).
    let filter = args.at(2);
    let matches: Vec<_> = p
        .symbols
        .iter()
        .filter(|s| filter.map(|f| s.name.contains(f)).unwrap_or(true))
        .collect();
    const CAP: usize = 400;
    for s in matches.iter().take(CAP) {
        let scope = if s.global { "GLOBAL" } else { "local " };
        let state = if s.defined {
            design::paint("ok", "def")
        } else {
            design::paint("warn", "UND")
        };
        println!(
            "{:>16x} {:<7} {} {:<6} {}",
            s.value,
            s.kind.to_string(),
            state,
            scope,
            s.name
        );
    }
    let shown = matches.len().min(CAP);
    println!(
        "{} {} shown of {} match(es), {} total{}",
        design::paint("muted", "symbols :"),
        shown,
        matches.len(),
        p.symbols.len(),
        if matches.len() > CAP {
            " — use --json or a filter for all"
        } else {
            ""
        }
    );
    ExitCode::SUCCESS
}

fn run_strings(bytes: &[u8], args: &Args) -> ExitCode {
    let min = args.min.unwrap_or(4).max(1);
    let found = strings::extract(bytes, min);
    if args.json {
        let arr = repx_core::Json::Array(
            found
                .iter()
                .map(|s| {
                    repx_core::Json::Object(vec![
                        ("offset".into(), repx_core::Json::U64(s.offset as u64)),
                        ("encoding".into(), repx_core::Json::str(s.encoding)),
                        ("text".into(), repx_core::Json::str(s.text.clone())),
                    ])
                })
                .collect(),
        );
        println!("{}", arr.to_string_pretty(2));
        return ExitCode::SUCCESS;
    }
    for s in &found {
        println!(
            "{:>10x}  {}  {}",
            s.offset,
            design::paint("muted", s.encoding),
            s.text
        );
    }
    println!(
        "{} {} string(s), min length {}",
        design::paint("muted", "strings :"),
        found.len(),
        min
    );
    ExitCode::SUCCESS
}

/// `repx explain`: deterministic findings, then (optionally) a local model's
/// proposals over the same facts.
fn run_explain(bytes: &[u8], args: &Args) -> ExitCode {
    use repx_assist::prompt::Budget;
    let path = args.at(1).unwrap_or("<file>");
    let ins = match inspect_args(bytes, args) {
        Ok(i) => i,
        Err(code) => return code,
    };
    let found = strings::extract(bytes, 5);
    let findings = repx_assist::analyze(&ins, &found);
    let prompt = repx_assist::build_prompt(
        path,
        &ins,
        &found,
        &findings,
        args.ask.as_deref(),
        Budget::default(),
    );

    if args.prompt_only {
        println!(
            "=== system ===\n{}\n\n=== user ===\n{}",
            prompt.system, prompt.user
        );
        eprintln!(
            "{} {} chars — printed only, nothing was sent",
            design::paint_err("muted", "prompt  :"),
            prompt.len()
        );
        return ExitCode::SUCCESS;
    }

    let answer = (!args.offline).then(|| ask_model(args, &prompt));
    // An explicit question that went unanswered is a failure; plain explain
    // still succeeded because the findings stand on their own.
    let code = match &answer {
        Some(Err(_)) if args.ask.is_some() => ExitCode::FAILURE,
        _ => ExitCode::SUCCESS,
    };

    if args.json {
        use repx_core::Json;
        let assistant = match &answer {
            None => Json::Null,
            Some(Ok((model, text))) => Json::Object(vec![
                ("model".into(), Json::str(model.clone())),
                ("text".into(), Json::str(text.clone())),
            ]),
            Some(Err(e)) => Json::Object(vec![("error".into(), Json::str(e.to_string()))]),
        };
        let out = Json::Object(vec![
            ("file".into(), Json::str(path)),
            (
                "findings".into(),
                Json::Array(findings.iter().map(|f| f.to_json()).collect()),
            ),
            ("assistant".into(), assistant),
        ]);
        println!("{}", out.to_string_pretty(2));
        return code;
    }

    let d = &ins.triage.detection;
    let field = |k: &str| design::paint("accent", k);
    println!("{} {}", field("explain :"), path);
    let arch = ins.program.as_ref().map(|p| p.arch).unwrap_or(d.arch);
    println!(
        "{} {} · {} · {} bytes",
        field("target  :"),
        d.format,
        arch,
        ins.triage.size
    );
    println!(
        "{} {} {}",
        field("findings:"),
        findings.len(),
        design::paint("muted", "(rule-based, offline)")
    );
    for f in &findings {
        let sev = match f.severity {
            repx_assist::Severity::Warning => design::paint("warn", "warn  "),
            repx_assist::Severity::Notice => design::paint("accent2", "notice"),
            repx_assist::Severity::Info => design::paint("muted", "info  "),
        };
        println!("  {sev} {:<20} {}", f.id, f.title);
        for e in &f.evidence {
            println!("         {} {}", design::paint("muted", "·"), e);
        }
    }

    match answer {
        None => {}
        Some(Ok((model, text))) => {
            println!();
            println!("{} {}", field("assistant:"), model);
            println!(
                "           {}",
                design::paint(
                    "warn",
                    "proposals only — check each against the evidence before acting"
                )
            );
            println!("{}", design::paint("muted", &"─".repeat(64)));
            println!("{text}");
        }
        Some(Err(e)) => {
            println!();
            println!(
                "{} {} {e}",
                field("assistant:"),
                design::paint("err", "unavailable —")
            );
            println!(
                "           {}",
                design::paint(
                    "muted",
                    "the findings above stand on their own. For model analysis, start a local\n           \
                     OpenAI-compatible server (e.g. `ollama serve`) or pass --offline to skip."
                )
            );
        }
    }
    code
}

/// Resolve endpoint + model (flags, then env, then defaults) and ask it.
fn ask_model(
    args: &Args,
    prompt: &repx_assist::Prompt,
) -> Result<(String, String), repx_assist::AssistError> {
    use repx_assist::client::{DEFAULT_ENDPOINT, DEFAULT_TIMEOUT};
    use repx_assist::{AssistError, Model, OpenAiCompat};
    let endpoint = args
        .endpoint
        .clone()
        .or_else(|| std::env::var("REPX_ENDPOINT").ok())
        .unwrap_or_else(|| DEFAULT_ENDPOINT.to_string());
    let (model, auto) = match args
        .model
        .clone()
        .or_else(|| std::env::var("REPX_MODEL").ok())
    {
        Some(m) => (m, false),
        None => {
            let models =
                OpenAiCompat::list_models(&endpoint, args.allow_remote, Duration::from_secs(5))?;
            (models.into_iter().next().ok_or(AssistError::NoModel)?, true)
        }
    };
    let mut client = OpenAiCompat::new(&endpoint, &model, args.allow_remote)?;
    client.timeout = DEFAULT_TIMEOUT;
    let text = design::spin_while(&format!("asking {model}"), || client.complete(prompt))?;
    let mut name = client.name();
    if auto {
        name.push_str("  (auto-selected; set --model or REPX_MODEL)");
    }
    Ok((name, text))
}

fn not_parsable(ins: &Inspection) -> ExitCode {
    eprintln!(
        "{} repX does not structurally parse {} yet (triage only). Try `repx scan`.",
        design::paint("err", "note:"),
        ins.triage.detection.format
    );
    ExitCode::FAILURE
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
        t.push('…');
        t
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
         \x20 repx <command> [args] [--json]\n\
         \n\
         INSPECT:\n\
         \x20 info  <file>          format, arch, layout, hash + structural summary\n\
         \x20 scan  <file>          full triage: adds entropy + magic-byte dump\n\
         \x20 sections <file>       list sections (addr, size, perms)\n\
         \x20 symbols  <file> [sub] list symbols, optional name-substring filter\n\
         \x20 strings  <file>       printable strings (ASCII+UTF-16), `--min N`\n\
         \n\
         ASSIST (findings always offline; model is local-only by default):\n\
         \x20 explain <file>        rule-based findings + local-model proposals\n\
         \x20   --ask \"question\"    ask something specific instead of a general explanation\n\
         \x20   --offline           findings only, never contact a model\n\
         \x20   --prompt            print the exact prompt that would be sent, send nothing\n\
         \x20   --model M           model id (env REPX_MODEL; default: first the server lists)\n\
         \x20   --endpoint URL      OpenAI-compatible server (env REPX_ENDPOINT;\n\
         \x20                       default http://127.0.0.1:11434/v1, i.e. Ollama)\n\
         \x20   --allow-remote      permit a non-loopback endpoint (sends analysis off-box)\n\
         \n\
         DEMOS:\n\
         \x20 asm                   live asm<->rust hash pipeline & cross-check\n\
         \x20 ir                    emit a sample control-flow graph as Graphviz DOT\n\
         \x20 nodes                 demo the trnX node registry & scheduling\n\
         \x20 banner                print the animated repX banner\n\
         \n\
         \x20 --json                machine-readable output (info/scan/sections/symbols/strings)\n\
         \x20 --slice N             pick slice N of a fat/universal Mach-O (default: host arch)\n\
         \x20 version | help\n\
         \n\
         Analyze only binaries you own or are authorized to examine. See SECURITY.md."
    );
}
