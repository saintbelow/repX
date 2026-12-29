//! `repx` — the repX mainframe CLI.
//!
//! Dependency-free triage and structural inspection of a binary, plus demos of
//! the pieces that already work: the asm<->rust pipeline, the IR/CFG graph, and
//! the trnX node registry. Run `repx help` for the command list.

mod app;
mod archive_cmd;
mod debug_cmd;
mod design;
mod ghidra_engine;
mod gui;
mod native_cmd;
mod palettes;
mod pemu_cmd;
mod pipe;
mod project_cmd;
mod serve;
mod settings;
mod spec_cmd;
mod structure_cmd;
mod table_cmd;
mod tui;
mod types_cmd;

use repx_core::ir::{Cfg, EdgeKind};
use repx_core::parse::Program;
use repx_core::{inspect, strings, Inspection, Json};
use std::process::ExitCode;
use std::time::Duration;
use trnx_node::{Capability, NodeRegistry};

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Exit quietly when the reader goes away (`repx … | head`), like other Unix
/// tools. Rust ignores SIGPIPE by default, which turns a closed pipe into a
/// "failed printing to stdout" panic.
#[cfg(unix)]
fn default_sigpipe() {
    extern "C" {
        fn signal(signum: i32, handler: usize) -> usize;
    }
    const SIGPIPE: i32 = 13; // same number on Linux and macOS
    const SIG_DFL: usize = 0;
    // SAFETY: restores the default disposition of one signal at startup,
    // before any threads exist; no Rust state depends on SIGPIPE.
    unsafe {
        signal(SIGPIPE, SIG_DFL);
    }
}

#[cfg(not(unix))]
fn default_sigpipe() {}

fn main() -> ExitCode {
    let mut raw: Vec<String> = std::env::args().skip(1).collect();
    // Opened as repX.app: the workspace, in its window.
    if app::launched_as_app(&raw) {
        raw = vec!["app".into()];
    }
    // Long-running commands outlive the connections they write to.
    if !matches!(
        raw.first().map(String::as_str),
        Some("gui" | "app" | "serve" | "tui")
    ) {
        default_sigpipe();
    }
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
        "members" => with_file(&args, 1, archive_cmd::run_members),
        "extract" => with_file(&args, 1, archive_cmd::run_extract),
        "debug" => with_file(&args, 1, debug_cmd::run_debug),
        "emulate" => with_file(&args, 1, pemu_cmd::run),
        "diff" => native_cmd::run_diff(&args),
        "gui" => gui::run_gui(&args),
        "app" => app::run_app(&args),
        "project" => project_cmd::run(&args),
        "tui" => with_file(&args, 1, native_cmd::run_tui),
        "theme" => settings::run_theme(&args),
        "serve" => serve::run_serve(&args),
        "id" | "identify" => with_file(&args, 1, run_id),
        "hex" => with_file(&args, 1, run_hex),
        "graph" => run_graph(&args),
        "disasm" => with_file(&args, 1, |b, a| {
            if a.arch.is_none() && repx_core::detect(b).format == repx_core::Format::Wasm {
                run_disasm(b, a)
            } else {
                native_cmd::run_disasm(b, a)
            }
        }),
        "funcs" => with_file(&args, 1, native_cmd::run_funcs),
        "cfg" => with_file(&args, 1, native_cmd::run_cfg),
        "decompile" | "dec" => with_file(&args, 1, native_cmd::run_decompile),
        "types" => with_file(&args, 1, types_cmd::run_types),
        "layout" => types_cmd::run_layout(&args),
        "search" => with_file(&args, 1, types_cmd::run_search),
        "signature" | "sig" => with_file(&args, 1, types_cmd::run_signature),
        "local" => with_file(&args, 1, types_cmd::run_local),
        "data" => with_file(&args, 1, types_cmd::run_data),
        "xrefs" => with_file(&args, 1, native_cmd::run_xrefs),
        "cpus" => native_cmd::run_cpus(&args),
        "languages" => spec_cmd::run(&args),
        "demangle" => native_cmd::run_demangle(&args),
        "classes" => with_file(&args, 1, native_cmd::run_classes),
        "exceptions" => with_file(&args, 1, native_cmd::run_exceptions),
        "constants" => with_file(&args, 1, native_cmd::run_constants),
        "panics" => with_file(&args, 1, native_cmd::run_panics),
        "stackstrings" => with_file(&args, 1, native_cmd::run_stackstrings),
        "apihashes" => with_file(&args, 1, native_cmd::run_apihashes),
        "xorsearch" => with_file(&args, 1, native_cmd::run_xorsearch),
        "pipe" => with_file(&args, 1, pipe::run),
        "dwarf" => with_file(&args, 1, native_cmd::run_dwarf),
        "pcode" => with_file(&args, 1, native_cmd::run_pcode),
        "pdb" => with_file(&args, 1, native_cmd::run_pdb),
        "sigmake" => native_cmd::run_sigmake(&args),
        "callgraph" => with_file(&args, 1, |b, a| {
            if a.arch.is_none() && repx_core::detect(b).format == repx_core::Format::Wasm {
                run_callgraph(b, a)
            } else {
                native_cmd::run_callgraph(b, a)
            }
        }),
        "banner" => {
            design::spin_for("warming up repX", Duration::from_millis(700));
            design::print_banner();
            ExitCode::SUCCESS
        }
        "info" => with_file(&args, 1, |b, a| run_inspect(b, a, false)),
        "scan" => with_file(&args, 1, |b, a| run_inspect(b, a, true)),
        "sections" => with_file(&args, 1, run_sections),
        "structure" | "struct" => with_file(&args, 1, structure_cmd::run_structure),
        "tables" => table_cmd::run_tables(&args),
        "table" => with_file(&args, 1, table_cmd::run_table),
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
    // `hex` options
    at: Option<usize>,
    len: Option<usize>,
    // `graph` options
    format: Option<String>,
    detail: bool,
    // `disasm` / `callgraph` options
    func: Option<String>,
    arch: Option<String>,
    base: Option<usize>,
    depth: Option<usize>,
    // `note` / `notes` options
    file: Option<String>,
    forget: Option<u64>,
    // `serve` options
    port: Option<u16>,
    site: Option<String>,
    no_open: bool,
    /// `app --install`, `app --bundle DIR`, `app --check`.
    install: bool,
    bundle: Option<String>,
    check: bool,
    // `extract` options
    out: Option<String>,
    // `debug` options
    emulate: Option<String>,
    connect: Option<String>,
    attach: Option<String>,
    /// How mangled names show: short, full or off.
    names: Option<String>,
    /// A program database to read with a Windows program.
    pdb: Option<String>,
    /// Library signature files to name functions with.
    sig: Vec<String>,
    // type options
    /// `--types FILE`: C declarations for this run only.
    types: Option<String>,
    /// `decompile --engine repx|ghidra`; `emulate --engine native|pcode`.
    engine: Option<String>,
    import: Option<String>,
    remove: Option<String>,
    show: Option<String>,
    c: bool,
    name: Option<String>,
    ty: Option<String>,
    target: Option<String>,
    /// `gui --project NAME|DIR`.
    project: Option<String>,
    // `emulate` options (and `engine`, above)
    pcode: Option<String>,
    lang: Option<String>,
    limit: Option<usize>,
    trace: bool,
    // `table` options
    columns: Option<String>,
    sort: Option<String>,
    of: Option<String>,
    all: bool,
    wide: bool,
    /// Everything after `--`.
    rest: Vec<String>,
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
                // Accepted for scripts from older repX; repX is offline.
                "--offline" | "--no-model" => {}
                "--no-open" => a.no_open = true,
                "--install" => a.install = true,
                "--bundle" => a.bundle = value("--bundle"),
                "--check" => a.check = true,
                "-o" | "--out" => a.out = value("--out"),
                "--min" => {
                    a.min = value("--min").and_then(|v| parse_num(&mut a.errors, "--min", &v))
                }
                "--slice" => {
                    a.slice = value("--slice").and_then(|v| parse_num(&mut a.errors, "--slice", &v))
                }
                "--at" => a.at = value("--at").and_then(|v| parse_num(&mut a.errors, "--at", &v)),
                "--len" => {
                    a.len = value("--len").and_then(|v| parse_num(&mut a.errors, "--len", &v))
                }
                "--format" => a.format = value("--format"),
                "--detail" => a.detail = true,
                "--func" => a.func = value("--func"),
                "--arch" => a.arch = value("--arch"),
                "--base" => {
                    a.base = value("--base").and_then(|v| parse_num(&mut a.errors, "--base", &v))
                }
                "--depth" => {
                    a.depth = value("--depth").and_then(|v| parse_num(&mut a.errors, "--depth", &v))
                }
                "--file" => a.file = value("--file"),
                "--forget" => {
                    a.forget = value("--forget")
                        .and_then(|v| parse_num(&mut a.errors, "--forget", &v))
                        .map(|n| n as u64)
                }
                "--port" => {
                    a.port = value("--port")
                        .and_then(|v| parse_num(&mut a.errors, "--port", &v))
                        .and_then(|n| {
                            let p = u16::try_from(n).ok();
                            if p.is_none() {
                                a.errors.push(format!("--port {n} is out of range"));
                            }
                            p
                        })
                }
                "--site" => a.site = value("--site"),
                "--emulate" => a.emulate = value("--emulate"),
                "--types" => a.types = value("--types"),
                "--engine" => a.engine = value("--engine"),
                "--import" => a.import = value("--import"),
                "--show" => a.show = value("--show"),
                "--c" => a.c = true,
                "--name" => a.name = value("--name"),
                "--type" => a.ty = value("--type"),
                "--target" => a.target = value("--target"),
                "--project" => a.project = value("--project"),
                // Takes a name for `types`; alone elsewhere.
                "--remove" => {
                    a.remove = Some(match it.clone().next() {
                        Some(v)
                            if !v.starts_with("--")
                                && a.positional.first().map(String::as_str) == Some("types") =>
                        {
                            it.next().cloned().unwrap_or_default()
                        }
                        _ => String::new(),
                    })
                }
                "--connect" => a.connect = value("--connect"),
                "--attach" => a.attach = value("--attach"),
                "--names" => a.names = value("--names"),
                "--pdb" => a.pdb = value("--pdb"),
                "--sig" => a.sig.extend(value("--sig")),
                "--no-patterns" => repx_core::analysis::set_patterns(false),
                "--pcode" => a.pcode = value("--pcode"),
                "--lang" => a.lang = value("--lang"),
                "--limit" => {
                    a.limit = value("--limit").and_then(|v| parse_num(&mut a.errors, "--limit", &v))
                }
                "--trace" => a.trace = true,
                "--columns" => a.columns = value("--columns"),
                "--sort" => a.sort = value("--sort"),
                "--of" => a.of = value("--of"),
                "--all" => a.all = true,
                "--wide" => a.wide = true,
                "--" => a.rest.extend(it.by_ref().cloned()),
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

/// Decimal or `0x`-prefixed hex (offsets are usually copied as hex).
fn parse_num(errors: &mut Vec<String>, name: &str, v: &str) -> Option<usize> {
    let n = match v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
        Some(h) => usize::from_str_radix(h, 16).ok(),
        None => v.parse().ok(),
    };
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
    match archive_cmd::read(path) {
        Ok(b) => f(&b, args),
        Err(e) => {
            eprintln!("{} {e}", design::paint("err", "error:"));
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
    let work = || inspect_args(bytes, args);
    let ins = match if full && !args.json {
        design::spin_while(&format!("analyzing {path}"), work)
    } else {
        work()
    } {
        Ok(i) => i,
        Err(code) => return code,
    };
    let findings = if full {
        repx_assist::analyze(&ins, &strings::extract(bytes, 5))
    } else {
        vec![]
    };
    if args.json {
        let mut j = ins.to_json();
        if full {
            if let Json::Object(v) = &mut j {
                v.push((
                    "findings".into(),
                    Json::Array(findings.iter().map(|f| f.to_json()).collect()),
                ));
            }
        }
        println!("{}", j.to_string_pretty(2));
    } else {
        print_inspection(path, &ins, full);
        if full {
            print_findings(&findings);
        }
    }
    ExitCode::SUCCESS
}

/// The deterministic findings: what is worth a person's attention, with
/// evidence. Shown by `scan`.
fn print_findings(findings: &[repx_assist::Finding]) {
    let field = |k: &str| design::paint("accent", k);
    println!("{} {}", field("findings:"), findings.len());
    for f in findings {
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

/// `repx id`: what built this, what's inside, and where to start.
fn run_id(bytes: &[u8], args: &Args) -> ExitCode {
    let path = args.at(1).unwrap_or("<file>");
    let ins = match inspect_args(bytes, args) {
        Ok(i) => i,
        Err(code) => return code,
    };
    let id = repx_core::ident::identify(bytes, &ins);
    if args.json {
        use repx_core::Json;
        let out = Json::Object(vec![
            ("file".into(), Json::str(path)),
            ("ident".into(), id.to_json()),
        ]);
        println!("{}", out.to_string_pretty(2));
        return ExitCode::SUCCESS;
    }

    let d = &ins.triage.detection;
    let field = |k: &str| design::paint("accent", k);
    let arch = ins.program.as_ref().map(|p| p.arch).unwrap_or(d.arch);
    println!("{} {}", field("id      :"), path);
    println!(
        "{} {} · {} · {} bytes",
        field("target  :"),
        d.format,
        arch,
        ins.triage.size
    );
    if id.hits.is_empty() {
        println!(
            "{} {}",
            field("found   :"),
            design::paint(
                "muted",
                "no toolchain, packer, library, crypto, or embedded-file signatures"
            )
        );
    }
    let mut last = None;
    for h in &id.hits {
        if last != Some(h.kind) {
            println!(
                "{}",
                design::paint("accent2", &format!("\n[{}]", h.kind.label()))
            );
            last = Some(h.kind);
        }
        let ver = h
            .version
            .as_deref()
            .map(|v| format!(" {v}"))
            .unwrap_or_default();
        let off = h.offset.map(|o| format!(" @0x{o:x}")).unwrap_or_default();
        let size = h.size.map(|s| format!(" ({s} bytes)")).unwrap_or_default();
        println!(
            "  {}{}{}{} {}",
            design::paint("ok", &h.name),
            ver,
            design::paint("muted", &off),
            design::paint("muted", &size),
            design::paint("muted", &format!("[{}]", h.confidence.label()))
        );
        // Embedded hits carry only a byte preview; skip it to keep the list tight.
        if h.kind != repx_core::ident::Kind::Embedded {
            for e in &h.evidence {
                println!("      {} {}", design::paint("muted", "·"), e);
            }
        }
    }

    println!("{}", design::paint("accent2", "\n[next steps]"));
    for (i, s) in id.playbook.iter().enumerate() {
        println!(
            "  {} {}",
            design::paint("accent", &format!("{}.", i + 1)),
            s.title
        );
        println!("     {}", design::paint("muted", &s.detail));
        for t in &s.tools {
            // Runnable commands get a prompt; bare tool names get an arrow.
            let cmd = t.contains("<file>") || t.starts_with("repx ") || t.starts_with("npx ");
            let mark = if cmd {
                design::paint("ok", "$")
            } else {
                design::paint("muted", "→")
            };
            println!("     {mark} {}", t.replace("<file>", path));
        }
    }
    ExitCode::SUCCESS
}

/// `repx hex`: an xxd-style dump at `--at` for `--len` bytes, labeled with the
/// section or segment that contains the offset.
fn run_hex(bytes: &[u8], args: &Args) -> ExitCode {
    let at = args.at.unwrap_or(0);
    let len = args.len.unwrap_or(256).clamp(1, 1 << 20);
    if at >= bytes.len() {
        eprintln!(
            "{} offset 0x{at:x} is past the end of the file (0x{:x} bytes)",
            design::paint("err", "error:"),
            bytes.len()
        );
        return ExitCode::FAILURE;
    }
    let end = at.saturating_add(len).min(bytes.len());
    let ins = repx_core::inspect(bytes);
    if let Some(p) = &ins.program {
        let off = at as u64;
        let sect = p
            .sections
            .iter()
            .find(|s| s.size > 0 && off >= s.offset && off < s.offset.saturating_add(s.size));
        let seg = p.segments.iter().find(|s| {
            s.file_size > 0 && off >= s.file_off && off < s.file_off.saturating_add(s.file_size)
        });
        let place = match (sect, seg) {
            (Some(s), _) => format!("in section {} ({})", s.name, s.perms),
            (None, Some(s)) => format!("in segment {} ({})", s.name, s.perms),
            _ => "outside any mapped section".into(),
        };
        eprintln!(
            "{}",
            design::paint("muted", &format!("# 0x{at:x}..0x{end:x} {place}"))
        );
    }
    let mut out = String::new();
    for (row, chunk) in bytes[at..end].chunks(16).enumerate() {
        let off = at + row * 16;
        let mut hex = String::new();
        for i in 0..16 {
            if i == 8 {
                hex.push(' ');
            }
            match chunk.get(i) {
                Some(b) => hex.push_str(&format!("{b:02x} ")),
                None => hex.push_str("   "),
            }
        }
        let ascii: String = chunk
            .iter()
            .map(|&b| {
                if (0x20..0x7f).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        out.push_str(&format!(
            "{}  {hex} |{ascii}|\n",
            design::paint("muted", &format!("{off:08x}"))
        ));
    }
    print!("{out}");
    ExitCode::SUCCESS
}

/// Limits for directory walks, so pointing `graph` at `/` can't run away.
const GRAPH_MAX_FILES: usize = 4096;
const GRAPH_MAX_FILE_BYTES: u64 = 256 * 1024 * 1024;

/// One input for `graph`: where to read it and the name it gets in the graph.
struct GraphInput {
    path: std::path::PathBuf,
    name: String,
    /// Found by walking a directory (unrecognized formats are skipped).
    walked: bool,
}

/// Expand files and directories into inputs. Directories are walked
/// recursively in sorted order without following symlinks; their files are
/// named relative to the directory, so library basenames still match.
fn collect_graph_inputs(roots: &[String], skipped: &mut Vec<String>) -> Vec<GraphInput> {
    use std::path::Path;
    let mut out = Vec::new();
    for root in roots {
        let rp = Path::new(root);
        if !rp.is_dir() {
            out.push(GraphInput {
                path: rp.to_path_buf(),
                name: root.clone(),
                walked: false,
            });
            continue;
        }
        let mut stack = vec![rp.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let mut entries: Vec<_> = match std::fs::read_dir(&dir) {
                Ok(rd) => rd.filter_map(Result::ok).map(|e| e.path()).collect(),
                Err(e) => {
                    skipped.push(format!("{}: {e}", dir.display()));
                    continue;
                }
            };
            entries.sort();
            // Reverse so popping visits entries in sorted order.
            for p in entries.into_iter().rev() {
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() {
                    continue;
                } else if meta.is_dir() {
                    stack.push(p);
                } else if meta.is_file() {
                    if meta.len() > GRAPH_MAX_FILE_BYTES {
                        skipped.push(format!("{}: larger than 256 MiB", p.display()));
                        continue;
                    }
                    let name = p
                        .strip_prefix(rp)
                        .unwrap_or(&p)
                        .to_string_lossy()
                        .replace('\\', "/");
                    out.push(GraphInput {
                        path: p,
                        name,
                        walked: true,
                    });
                }
            }
            if out.len() > GRAPH_MAX_FILES {
                break;
            }
        }
    }
    if out.len() > GRAPH_MAX_FILES {
        skipped.push(format!("stopped after {GRAPH_MAX_FILES} files"));
        out.truncate(GRAPH_MAX_FILES);
    }
    out
}

/// `repx graph <file|dir>...`: how a set of files connects.
fn run_graph(args: &Args) -> ExitCode {
    use repx_core::graph::{EdgeKind, GraphBuilder, NodeKind, Options};
    use std::collections::BTreeMap;
    let roots = &args.positional[1..];
    if roots.is_empty() {
        eprintln!(
            "{} usage: repx graph <file|dir>... [--format text|json|dot|graphml] [--detail]",
            design::paint("err", "error:")
        );
        return ExitCode::FAILURE;
    }
    let format = args
        .format
        .as_deref()
        .unwrap_or(if args.json { "json" } else { "text" });
    if !matches!(format, "text" | "json" | "dot" | "graphml") {
        eprintln!(
            "{} --format must be text, json, dot, or graphml",
            design::paint("err", "error:")
        );
        return ExitCode::FAILURE;
    }

    let mut skipped = Vec::new();
    let inputs = collect_graph_inputs(roots, &mut skipped);
    let mut b = GraphBuilder::new();
    let mut unrecognized = 0usize;
    for input in &inputs {
        let bytes = match std::fs::read(&input.path) {
            Ok(b) => b,
            Err(e) => {
                skipped.push(format!("{}: {e}", input.path.display()));
                continue;
            }
        };
        if input.walked && repx_core::detect(&bytes).format == repx_core::Format::Unknown {
            unrecognized += 1;
            continue;
        }
        b.add(&input.name, &bytes);
    }
    if b.is_empty() {
        eprintln!(
            "{} no recognized files to graph",
            design::paint("err", "error:")
        );
        for s in &skipped {
            eprintln!("  {s}");
        }
        return ExitCode::FAILURE;
    }
    let g = b.build(Options {
        detail: args.detail,
    });

    match format {
        "json" => println!("{}", g.to_json().to_string_pretty(2)),
        "dot" => print!("{}", g.to_dot()),
        "graphml" => print!("{}", g.to_graphml()),
        _ => {
            let field = |k: &str| design::paint("accent", k);
            println!(
                "{} {} file(s) → {} nodes, {} edges",
                field("graph   :"),
                b.len(),
                g.nodes.len(),
                g.edges.len()
            );
            let nk = [
                NodeKind::Binary,
                NodeKind::Library,
                NodeKind::Ident,
                NodeKind::Embedded,
                NodeKind::Section,
            ];
            let ek = [
                EdgeKind::Links,
                EdgeKind::Resolves,
                EdgeKind::Identifies,
                EdgeKind::Contains,
            ];
            let fmt_counts = |pairs: Vec<(usize, &str)>| {
                pairs
                    .into_iter()
                    .filter(|(n, _)| *n > 0)
                    .map(|(n, l)| format!("{n} {l}"))
                    .collect::<Vec<_>>()
                    .join(" · ")
            };
            println!(
                "{} {}",
                field("nodes   :"),
                fmt_counts(nk.iter().map(|k| (g.count(*k), k.label())).collect())
            );
            println!(
                "{} {}",
                field("edges   :"),
                fmt_counts(ek.iter().map(|k| (g.edge_count(*k), k.label())).collect())
            );

            let label_of = |id: &str| {
                g.nodes
                    .iter()
                    .find(|n| n.id == id)
                    .map(|n| n.label.clone())
                    .unwrap_or_default()
            };
            let cross: Vec<_> = g
                .edges
                .iter()
                .filter(|e| {
                    e.target.starts_with("bin:")
                        && matches!(e.kind, EdgeKind::Links | EdgeKind::Resolves)
                })
                .collect();
            if !cross.is_empty() {
                println!("{}", field("between your files:"));
                for e in cross.iter().take(40) {
                    let detail = if e.kind == EdgeKind::Resolves {
                        e.label.clone()
                    } else {
                        String::new()
                    };
                    println!(
                        "  {} {} {}  {}",
                        label_of(&e.source),
                        design::paint("muted", &format!("─{}→", e.kind.label())),
                        label_of(&e.target),
                        design::paint("muted", &detail)
                    );
                }
                if cross.len() > 40 {
                    println!(
                        "  {}",
                        design::paint(
                            "muted",
                            &format!("… {} more (use --format json)", cross.len() - 40)
                        )
                    );
                }
            }
            // The most shared nodes: what ties the set together.
            let mut indegree: BTreeMap<&str, usize> = BTreeMap::new();
            for e in &g.edges {
                if matches!(e.kind, EdgeKind::Identifies | EdgeKind::Links)
                    && !e.target.starts_with("bin:")
                {
                    *indegree.entry(e.target.as_str()).or_default() += 1;
                }
            }
            let mut shared: Vec<(&str, usize)> =
                indegree.into_iter().filter(|(_, n)| *n > 1).collect();
            shared.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(b.0)));
            if !shared.is_empty() {
                let list: Vec<String> = shared
                    .iter()
                    .take(8)
                    .map(|(id, n)| format!("{} ← {n}", label_of(id)))
                    .collect();
                println!("{} {}", field("shared  :"), list.join(" · "));
            }
            if unrecognized > 0 {
                println!(
                    "{} {unrecognized} unrecognized file(s) in directories",
                    design::paint("muted", "skipped :")
                );
            }
            println!(
                "{}",
                design::paint(
                    "muted",
                    "export  : --format json | dot | graphml   (add --detail for sections)"
                )
            );
        }
    }
    for s in &skipped {
        eprintln!("{} {s}", design::paint("muted", "skipped:"));
    }
    ExitCode::SUCCESS
}

/// Parse a WebAssembly module or explain why `disasm` can't help yet.
fn wasm_module(bytes: &[u8]) -> Result<repx_core::wasm::Module, ExitCode> {
    let fmt = repx_core::detect(bytes).format;
    if fmt == repx_core::Format::Unknown {
        let e = repx_core::entropy::shannon(bytes);
        let why = if e >= 7.5 {
            format!("; entropy {e:.2} bits/byte suggests it's encrypted or compressed as stored")
        } else {
            String::new()
        };
        eprintln!(
            "{} not a WebAssembly module as stored (no \\0asm magic){why}",
            design::paint("err", "error:")
        );
        return Err(ExitCode::FAILURE);
    }
    if fmt != repx_core::Format::Wasm {
        eprintln!(
            "{} repX disassembles WebAssembly today; this is {fmt}. Native ISAs (x86-64, AArch64) are on the roadmap (v0.3).",
            design::paint("err", "error:")
        );
        return Err(ExitCode::FAILURE);
    }
    repx_core::wasm::parse_module(bytes).map_err(|e| {
        eprintln!("{} {e}", design::paint("err", "error:"));
        ExitCode::FAILURE
    })
}

/// Resolve `--func` (an index, or a function/export name) to an index.
/// `repx disasm <file.wasm> [--func N|name] [--len lines]`.
fn run_disasm(bytes: &[u8], args: &Args) -> ExitCode {
    use repx_core::wasm;
    let m = match wasm_module(bytes) {
        Ok(m) => m,
        Err(c) => return c,
    };
    if let Some(q) = &args.func {
        let Some(idx) = m.find_func(q) else {
            eprintln!(
                "{} no function {q:?} ({} functions)",
                design::paint("err", "error:"),
                m.funcs.len()
            );
            return ExitCode::FAILURE;
        };
        let l = wasm::disassemble(&m, bytes, idx, args.len.unwrap_or(20_000));
        println!("{}", design::paint("accent", &l.header));
        if !l.locals.is_empty() {
            println!("  {}", design::paint("muted", &format!(";; {}", l.locals)));
        }
        for x in &l.lines {
            println!(
                "  {}  {}{}",
                design::paint("muted", &format!("{:08x}", x.offset)),
                "  ".repeat(x.depth as usize),
                x.text
            );
        }
        if l.truncated {
            println!(
                "  {}",
                design::paint("muted", ";; … listing cut (raise --len)")
            );
        }
        if let Some(e) = &l.error {
            println!("  {}", design::paint("warn", &format!(";; {e}")));
        }
        println!("{}", design::paint("accent", ")"));
        return if l.error.is_some() && l.lines.is_empty() {
            ExitCode::FAILURE
        } else {
            ExitCode::SUCCESS
        };
    }

    if args.json {
        println!("{}", wasm::module_json(&m, bytes).to_string_pretty(2));
        return ExitCode::SUCCESS;
    }
    let (defined, ok) = wasm::decode_health(&m, bytes);
    let field = |k: &str| design::paint("accent", k);
    println!(
        "{} WebAssembly v{} · {} sections",
        field("module  :"),
        m.version,
        m.sections.len()
    );
    println!(
        "{} {} total · {} imported · {defined} defined ({ok} decoded completely)",
        field("funcs   :"),
        m.funcs.len(),
        m.imported_funcs()
    );
    println!(
        "{} {} types · {} imports · {} exports · {} memories{}{} · {} tables · {} globals",
        field("shape   :"),
        m.types.len(),
        m.imports.len(),
        m.exports.len(),
        m.memories,
        if m.memory64 { " (64-bit)" } else { "" },
        if m.shared_memory {
            " (shared/threads)"
        } else {
            ""
        },
        m.tables,
        m.globals
    );
    if let Some(st) = m.start {
        println!("{} func {st} <{}>", field("start   :"), m.func_name(st));
    }
    for (k, vals) in &m.producers {
        let v: Vec<String> = vals
            .iter()
            .map(|(n, v)| {
                if v.is_empty() {
                    n.clone()
                } else {
                    format!("{n} {v}")
                }
            })
            .collect();
        println!("{} {k}: {}", field("produced:"), v.join(", "));
    }
    for n in &m.notes {
        println!("{} {n}", design::paint("muted", "note    :"));
    }
    println!(
        "{}",
        design::paint(
            "accent2",
            &format!(
                "{:>6}  {:<6} {:>8}  {:<40} {}",
                "index", "kind", "size", "name", "signature"
            )
        )
    );
    let limit = args.len.unwrap_or(400);
    for f in m.funcs.iter().take(limit) {
        let kind = if f.import.is_some() {
            "import"
        } else if !f.exports.is_empty() {
            "export"
        } else {
            ""
        };
        let name = m.func_name(f.index);
        println!(
            "{:>6}  {:<6} {:>8}  {:<40} {}",
            f.index,
            kind,
            f.body.map_or(String::new(), |(_, l)| l.to_string()),
            if name.chars().count() > 40 {
                format!("{}…", name.chars().take(39).collect::<String>())
            } else {
                name
            },
            design::paint(
                "muted",
                &m.func_type(f.index)
                    .map(|t| t.signature())
                    .unwrap_or_default()
            )
        );
    }
    if m.funcs.len() > limit {
        println!(
            "{}",
            design::paint(
                "muted",
                &format!(
                    "… {} more (raise --len, or --json for all)",
                    m.funcs.len() - limit
                )
            )
        );
    }
    println!(
        "{}",
        design::paint("muted", "listing : repx disasm <file> --func <index|name>")
    );
    ExitCode::SUCCESS
}

/// `repx callgraph <file.wasm> [--func N|name --depth D] [--format …]`.
fn run_callgraph(bytes: &[u8], args: &Args) -> ExitCode {
    let m = match wasm_module(bytes) {
        Ok(m) => m,
        Err(c) => return c,
    };
    let root = match &args.func {
        Some(q) => match m.find_func(q) {
            Some(i) => Some(i),
            None => {
                eprintln!("{} no function {q:?}", design::paint("err", "error:"));
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    let g = repx_core::wasm::call_graph(
        &m,
        bytes,
        root,
        args.depth.unwrap_or(2) as u32,
        args.len.unwrap_or(400),
    );
    print_callgraph(&g, args)
}

fn print_callgraph(g: &repx_core::graph::Graph, args: &Args) -> ExitCode {
    match args
        .format
        .as_deref()
        .unwrap_or(if args.json { "json" } else { "text" })
    {
        "json" => println!("{}", g.to_json().to_string_pretty(2)),
        "dot" => print!("{}", g.to_dot()),
        "graphml" => print!("{}", g.to_graphml()),
        "text" => {
            let label: std::collections::HashMap<&str, &str> = g
                .nodes
                .iter()
                .map(|n| (n.id.as_str(), n.label.as_str()))
                .collect();
            println!(
                "{} {} functions, {} call edges",
                design::paint("accent", "callgraph:"),
                g.nodes.len(),
                g.edges.len()
            );
            for e in g.edges.iter().take(args.len.unwrap_or(400)) {
                println!(
                    "  {} {} {}",
                    label[e.source.as_str()],
                    design::paint("muted", "→"),
                    label[e.target.as_str()]
                );
            }
        }
        other => {
            eprintln!(
                "{} --format must be text, json, dot, or graphml (got {other})",
                design::paint("err", "error:")
            );
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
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
        "repx {VERSION}: reverse engineering for programs, libraries and object files\n{HELP}"
    );
}

const HELP: &str = "
USAGE
  repx <command> <file> [options]        a file can be inside another:
                                         app.apk!lib/x86_64/libfoo.so

WORK IN
  gui [file]              the workspace, in your browser, on this computer
  gui --project NAME      with a project: several files and their work
  app [file]              the workspace in a window of its own (takes --project too)
  app --install           add repX to Applications (macOS) or the app menu (Linux)
  tui <file>              the same in a terminal
  project new NAME [FILE...] | list | add NAME FILE... | show NAME

ORIENT
  id <file>               compiler, packer, libraries, crypto, embedded files
  info | scan <file>      format and layout; scan adds entropy and findings

RUN IT
  debug <file> [-- ARGS]         start it, stopped at its entry point
  debug <file> --emulate FUNC [NUMBER]...    run one function inside repX; it can
                                 step backwards, and nothing runs for real
  emulate <file> FUNC [NUMBER]...            run one function to its return, on any
                                 CPU: --engine pcode (Ghidra's emulator, ported;
                                 --pcode DUMP gives Ghidra's p-code for the file)
                                 or native; --lang ID --limit N --trace
  debug <file> --connect HOST:PORT           use gdbserver, QEMU or a probe
  debug <file> --attach PID      debug a running program (Windows)

READ CODE
  funcs <file> [filter]   functions
  disasm <file>           a function's instructions        --func NAME|0xADDR
  pcode <file> [0xADDR]   each instruction's p-code, as Ghidra's SLEIGH builds it
  decompile <file>        a function as pseudo-C           --func NAME|0xADDR
  cfg <file>              its control flow                 --format dot|text
  callgraph <file>        who calls whom                   --func --depth N
  xrefs <file> <name>     everything that refers to a function, import or address
  search <file> bytes|text|value|insn QUERY   bytes take ?? for any byte
  diff <old> <new>        functions that changed between two builds
  cpus [filter]           the CPUs repX decodes, with their --arch names
  classes <file> [filter] C++ classes from RTTI: bases, offsets and vtables
  exceptions <file>       try blocks: the code covered and what each catches, or
                          a Windows __try's __except filter or __finally
  constants <file>        constants of hashes, checksums, ciphers and random numbers
                          in code, and their tables in data
  panics <file>           Rust panic locations: the source file and line of each
                          function that can panic, stripped or not
  stackstrings <file>     strings code builds on its stack a piece at a time
  apihashes <file>        constants that hash a Windows function's name (ror13,
                          djb2, sdbm, FNV-1a, CRC-32): functions found by hash
  xorsearch <file> <text> text hidden by a one-byte XOR, ADD or rotation
  dwarf <file> [--c]      debug information: units, functions with prototypes and
                          source lines, globals; --c prints its types as C
  pdb <program> <pdb> [--c]   the same from a Windows program's PDB
     --pdb FILE                          read a Windows program with its PDB
  sigmake <lib.a|file.o>... [--name N]   signatures of a library's functions, to
                          name them in programs linked with it (> lib.sig)
     --sig FILE                          name functions with a signature file
  pipe <file>             every workbench request as JSON lines on stdin and stdout
                          (or JSON-RPC 2.0), for scripts; clients/python/repx.py
  languages [FILTER]      Ghidra's language variants and their compilers;
                          `languages ID [COMPILER]` shows one's specification,
                          `languages --file FILE` the one Ghidra would load it as
     --no-patterns                       find functions without Ghidra's
                                         function-start patterns
  demangle [NAME...]      C++ (GCC, Clang, MSVC) and Rust names in their language;
                          reads lines when given none, as c++filt does
     --names short|full|off              how commands show mangled names
     --types HEADER                      read with these C declarations too

TYPES        kept with the file's names and comments
  types <file>            what is declared; --import HEADER, --show NAME,
                          --c to print it all, --remove NAME
  signature <file> FUNC ['int f(struct conn *c)']    a function's prototype
  local <file> --func F VAR [--name N] [--type T]    name or type a variable
  data <file> NAME|0xADDR ['struct config']          type a global, read it
  layout <header.h> [NAME...] [--target T]           offsets and sizes
     --arch NAME --base ADDR             treat the file as raw code (names: cpus)
     --slice N                           pick from a universal Mach-O

READ DATA
  structure <file> [PATH]                every header and table, with offsets:
                                         PE, ELF, Mach-O, .NET, Java, DEX, firmware,
                                         dumps; PATH picks a part: Resources,
                                         --depth N, --out DIR writes its pictures
  table <file> [TABLE [FILTER]]          any of 34 tables: symbols, calls, strings,
                                         memory, types…; `repx tables` lists them.
                                         size>4k, name:recv, -library:*, /^sub/
     --columns a,b --sort -refs          the columns to show, and their order
     --format csv|tsv|md|json -o FILE    as a file; --of NAME for references to it
  sections | symbols | strings <file>    symbols takes a filter, strings --min N
  hex <file>                             --at OFFSET --len N
  graph <file|dir>...                    how files link and resolve each other

ARCHIVES     .a .lib .rlib .zip .apk .jar .gz .tar .xz .lzma .7z .bz2 .zst,
             and the images of a dyld shared cache
  members <file> [filter]                list
  extract <file>!<member> [-o OUT]       unpack one; never overwrites

OTHER
  theme [NAME]                           colours for every interface; lists them
  serve [--port N] [--site DIR]          the website and Malware Atlas, locally
  asm | ir | nodes | banner | version    demos and version

  --json works with most commands; callgraph and graph also take
  --format json|dot|graphml. Analyze only what you own or may examine.";
