//! `types`, `layout`, `signature`, `local` and `data`: declaring C types and
//! applying them to a program.

use crate::{design, native_cmd, Args};
use repx_assist::project::Project;
use repx_core::analysis::Analysis;
use repx_core::types::{Target, Type, Types, TARGETS};
use repx_core::Json;
use std::process::ExitCode;

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("{} {msg}", design::paint_err("err", "error:"));
    ExitCode::FAILURE
}

fn saved(p: &Project) -> ExitCode {
    match p.save() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(format!("couldn't save to {}: {e}", p.path().display())),
    }
}

fn read_text(path: &str) -> Result<String, ExitCode> {
    std::fs::read(path)
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .map_err(|e| fail(format!("{path}: {e}")))
}

fn report(d: &repx_core::types::Declared, from: &str) {
    for p in &d.problems {
        eprintln!(
            "{} {from}:{}: {}, so it was skipped",
            design::paint_err("warn", "note:"),
            p.line,
            p.text
        );
    }
    if d.includes > 0 {
        eprintln!(
            "{} {} #include lines were not followed; for system headers, import `cc -E` output",
            design::paint_err("warn", "note:"),
            d.includes
        );
    }
}

/// `repx types <file>`: what is declared for it; `--import`, `--remove`,
/// `--show NAME`, `--c`.
pub fn run_types(bytes: &[u8], args: &Args) -> ExitCode {
    let (mut a, mut p) = match native_cmd::open_project(bytes, args) {
        Ok(x) => x,
        Err(c) => return c,
    };
    if let Some(h) = &args.import {
        let text = match read_text(h) {
            Ok(t) => t,
            Err(c) => return c,
        };
        let d = p.declare(&mut a, &text);
        report(&d, h);
        println!(
            "{} {} declared from {h}{}",
            design::paint("ok", "types:"),
            d.added.len(),
            if d.problems.is_empty() {
                String::new()
            } else {
                format!(", {} skipped", d.problems.len())
            }
        );
        return saved(&p);
    }
    if let Some(n) = &args.remove {
        if let Err(e) = p.undeclare(&mut a, n) {
            return fail(e);
        }
        return saved(&p);
    }
    let lib = &a.types.lib;
    if let Some(n) = &args.show {
        return match lib.describe(n) {
            Some(d) => {
                print!("{d}");
                ExitCode::SUCCESS
            }
            None => fail(format!("nothing called {n} is declared")),
        };
    }
    if args.c {
        print!("{}", lib.to_c());
        return ExitCode::SUCCESS;
    }
    let names = lib.names();
    if args.json {
        let rows = names
            .iter()
            .map(|(k, n)| {
                Json::Object(vec![
                    ("kind".into(), Json::str(*k)),
                    ("name".into(), Json::str(n.clone())),
                ])
            })
            .collect();
        println!(
            "{}",
            Json::Object(vec![
                ("target".into(), Json::str(lib.target.name)),
                ("declared".into(), Json::Array(rows)),
                ("signatures".into(), Json::U64(p.signatures.len() as u64)),
                ("globals".into(), Json::U64(p.data.len() as u64)),
            ])
            .to_string_pretty(2)
        );
        return ExitCode::SUCCESS;
    }
    if names.is_empty() {
        println!("nothing declared; import a header with `repx types <file> --import header.h`");
    }
    for (k, n) in &names {
        let ty = match *k {
            "struct" | "union" | "enum" => lib.tag(n),
            "typedef" => Some(Type::Typedef(n.clone())),
            _ => None,
        };
        let size = ty
            .and_then(|t| lib.size_of(&t))
            .map_or(String::new(), |s| format!("{s:>6} bytes"));
        println!("{:<9} {:<40} {size}", design::paint("muted", k), n);
    }
    println!(
        "{} {} declared for {}; {} signatures, {} typed globals, variables typed in {} functions",
        design::paint("muted", "total   :"),
        names.len(),
        lib.target.name,
        p.signatures.len(),
        p.data.len(),
        p.locals.len()
    );
    ExitCode::SUCCESS
}

fn target_of(args: &Args) -> Result<Target, ExitCode> {
    match args.target.as_deref() {
        None => Ok(Target::of(
            repx_core::Arch::X86_64,
            if cfg!(target_os = "macos") {
                repx_core::Format::MachO
            } else if cfg!(windows) {
                repx_core::Format::Pe
            } else {
                repx_core::Format::Elf
            },
        )),
        Some(t) => Target::named(t).ok_or_else(|| {
            let names: Vec<&str> = TARGETS.iter().map(|t| t.name).collect();
            fail(format!(
                "--target {t}: expected one of {}",
                names.join(", ")
            ))
        }),
    }
}

/// `repx layout <header.h> [NAME...]`: offsets and sizes, with no program.
pub fn run_layout(args: &Args) -> ExitCode {
    let Some(path) = args.at(1) else {
        return fail("usage: repx layout <header.h> [NAME...] [--target T] [--json]");
    };
    let target = match target_of(args) {
        Ok(t) => t,
        Err(c) => return c,
    };
    let text = match read_text(path) {
        Ok(t) => t,
        Err(c) => return c,
    };
    let mut lib = Types::new(target);
    let d = lib.declare(&text);
    if !args.json {
        report(&d, path);
    }
    let wanted: Vec<&str> = args.positional.iter().skip(2).map(String::as_str).collect();
    if args.json {
        println!("{}", layout_json(&lib, &d).to_string_pretty(1));
        return ExitCode::SUCCESS;
    }
    let names = lib.names();
    let mut shown = 0;
    for (k, n) in &names {
        let show = if wanted.is_empty() {
            matches!(*k, "struct" | "union")
        } else {
            wanted.iter().any(|w| w == n || *w == format!("{k} {n}"))
        };
        if show {
            if let Some(text) = lib
                .describe(&format!("{k} {n}"))
                .or_else(|| lib.describe(n))
            {
                print!("{text}");
                shown += 1;
            }
        }
    }
    if shown == 0 {
        return fail(if wanted.is_empty() {
            "the header declares no structures".to_string()
        } else {
            format!("none of {} is declared", wanted.join(", "))
        });
    }
    ExitCode::SUCCESS
}

/// Every structure, union, enum and typedef with its size, alignment and
/// field offsets: what `tools/types_check.py` compares with clang.
fn layout_json(lib: &Types, d: &repx_core::types::Declared) -> Json {
    let mut records = Vec::new();
    for (i, r) in lib.records.iter().enumerate() {
        let (Some(name), Some(l)) = (&r.name, lib.layout(i)) else {
            continue;
        };
        if !r.complete {
            continue;
        }
        let fields = r
            .fields
            .iter()
            .zip(&l.fields)
            .filter_map(|(f, p)| {
                Some(Json::Object(vec![
                    ("name".into(), Json::str(f.name.clone()?)),
                    ("bit".into(), Json::U64(p.bit)),
                    (
                        "bits".into(),
                        p.bits.map_or(Json::Null, |b| Json::U64(b as u64)),
                    ),
                ]))
            })
            .collect();
        records.push(Json::Object(vec![
            (
                "kind".into(),
                Json::str(if r.union { "union" } else { "struct" }),
            ),
            ("name".into(), Json::str(name.clone())),
            ("size".into(), Json::U64(l.size)),
            ("align".into(), Json::U64(l.align)),
            ("fields".into(), Json::Array(fields)),
        ]));
    }
    let sizes = lib
        .names()
        .into_iter()
        .filter_map(|(k, n)| {
            let t = match k {
                "enum" => lib.tag(&n)?,
                "typedef" => Type::Typedef(n.clone()),
                _ => return None,
            };
            let name = if k == "enum" { format!("enum {n}") } else { n };
            Some(Json::Object(vec![
                ("name".into(), Json::str(name)),
                ("size".into(), Json::U64(lib.size_of(&t)?)),
                ("align".into(), Json::U64(lib.align_of(&t))),
            ]))
        })
        .collect();
    let problems = d
        .problems
        .iter()
        .map(|p| Json::str(format!("{}: {}", p.line, p.text)))
        .collect();
    Json::Object(vec![
        ("target".into(), Json::str(lib.target.name)),
        ("records".into(), Json::Array(records)),
        ("types".into(), Json::Array(sizes)),
        ("problems".into(), Json::Array(problems)),
    ])
}

fn function(a: &Analysis, q: &str) -> Result<u64, ExitCode> {
    a.find(q)
        .map(|f| f.addr)
        .ok_or_else(|| fail(format!("no function {q:?}; see `repx funcs`")))
}

/// `repx signature <file> FUNC ['PROTOTYPE']`: show or set; `--remove`
/// clears it.
pub fn run_signature(bytes: &[u8], args: &Args) -> ExitCode {
    let Some(q) = args.at(2) else {
        return fail("usage: repx signature <file> FUNC ['int f(struct conn *c)'] [--remove]");
    };
    let (mut a, mut p) = match native_cmd::open_project(bytes, args) {
        Ok(x) => x,
        Err(c) => return c,
    };
    let f = match function(&a, q) {
        Ok(f) => f,
        Err(c) => return c,
    };
    let text = match (args.at(3), args.remove.is_some()) {
        (Some(t), _) => t.to_string(),
        (None, true) => String::new(),
        (None, false) => {
            match p.signatures.get(&f) {
                Some(s) => println!("{s};"),
                None => {
                    let d = repx_core::decompile::decompile(&a, &a.functions[&f]);
                    let first = d.lines.first().map_or("", |l| l.text.as_str());
                    println!("{first};   // as the decompiler sees it; no signature given");
                }
            }
            return ExitCode::SUCCESS;
        }
    };
    if let Err(e) = p.sign(&mut a, f, &text) {
        return fail(e);
    }
    if let Some(s) = p.signatures.get(&f) {
        println!("{s};");
    }
    saved(&p)
}

/// `repx local <file> --func F VAR [--name N] [--type T]`: name or type a
/// variable; `--remove` restores it.
pub fn run_local(bytes: &[u8], args: &Args) -> ExitCode {
    let (Some(q), Some(var)) = (args.func.as_deref(), args.at(2)) else {
        return fail("usage: repx local <file> --func F VAR [--name NEW] [--type 'struct conn *'] [--remove]");
    };
    let (mut a, mut p) = match native_cmd::open_project(bytes, args) {
        Ok(x) => x,
        Err(c) => return c,
    };
    let f = match function(&a, q) {
        Ok(f) => f,
        Err(c) => return c,
    };
    // A variable can be named by what is shown or by its original name.
    let d = repx_core::decompile::decompile(&a, &a.functions[&f]);
    let Some(key) = d
        .vars
        .iter()
        .find(|v| v.key == var || v.name == var)
        .map(|v| v.key.clone())
    else {
        let all: Vec<&str> = d.vars.iter().map(|v| v.name.as_str()).collect();
        return fail(format!(
            "{q} has no variable {var}; it has {}",
            all.join(", ")
        ));
    };
    let old = p
        .locals
        .get(&f)
        .and_then(|m| m.get(&key))
        .cloned()
        .unwrap_or_default();
    let (name, ty) = if args.remove.is_some() {
        (String::new(), String::new())
    } else {
        (
            args.name.clone().unwrap_or(old.name),
            args.ty.clone().unwrap_or(old.ty),
        )
    };
    if let Err(e) = p.local(&mut a, f, &key, &name, &ty) {
        return fail(e);
    }
    print!(
        "{}",
        repx_core::decompile::decompile(&a, &a.functions[&f]).text()
    );
    saved(&p)
}

/// `repx data <file> ADDR [TYPE]`: give a global a type and read it.
pub fn run_data(bytes: &[u8], args: &Args) -> ExitCode {
    let Some(q) = args.at(2) else {
        return fail("usage: repx data <file> NAME|0xADDR ['struct config'] [--remove]");
    };
    let (mut a, mut p) = match native_cmd::open_project(bytes, args) {
        Ok(x) => x,
        Err(c) => return c,
    };
    let at = match q
        .strip_prefix("0x")
        .and_then(|h| u64::from_str_radix(h, 16).ok())
    {
        Some(v) => v,
        None => match a.image.names.iter().find(|(_, n)| n.as_str() == q) {
            Some((v, _)) => *v,
            None => return fail(format!("no symbol {q}; give an address as 0x…")),
        },
    };
    let change = match (args.at(3), args.remove.is_some()) {
        (Some(t), _) => Some(t.to_string()),
        (None, true) => Some(String::new()),
        (None, false) => None,
    };
    if let Some(t) = &change {
        if let Err(e) = p.data(&mut a, at, t) {
            return fail(e);
        }
    }
    let lib = &a.types.lib;
    let name = a
        .name_of(at)
        .map_or_else(|| format!("g_{at:x}"), str::to_string);
    let ty = a
        .types
        .data
        .get(&at)
        .cloned()
        .or_else(|| lib.variable(&name).cloned());
    match ty {
        Some(t) => {
            let bytes = a.image.bytes(at);
            let size = lib.size_of(&t).unwrap_or(0) as usize;
            let stored = bytes.len().min(size);
            let value = lib.format_value(&t, &bytes[..stored]);
            println!(
                "{}  {} = {value};",
                design::paint("muted", &format!("{at:#x}")),
                lib.declarator(&t, &name)
            );
            if stored < size {
                println!(
                    "{} only {stored} of its {size} bytes are in the file; the rest start as zero",
                    design::paint_err("warn", "note:")
                );
            }
        }
        None if change.is_some() => println!("{name} has no type"),
        None => {
            return fail(format!(
                "{name} has no type; give one: repx data <file> {q} 'struct config'"
            ))
        }
    }
    if change.is_some() {
        return saved(&p);
    }
    ExitCode::SUCCESS
}

/// `repx search <file> bytes|text|value|insn QUERY`.
pub fn run_search(bytes: &[u8], args: &Args) -> ExitCode {
    let (Some(what), Some(q)) = (args.at(2), args.at(3)) else {
        return fail(
            "usage: repx search <file> bytes|text|value|insn QUERY   e.g. bytes '48 8b ?? 05'",
        );
    };
    let w = match args.arch.as_deref() {
        Some(a) => native_cmd::arch_name(a).and_then(|arch| {
            repx_assist::Workbench::open_raw("file", bytes, arch, args.base.unwrap_or(0) as u64)
        }),
        None => repx_assist::Workbench::open("file", bytes, args.slice),
    };
    let mut w = match w {
        Ok(w) => w,
        Err(e) => return fail(e),
    };
    w.attach(Project::open(w.hash()));
    let limit = args.len.unwrap_or(200);
    let r = w.call(&Json::Object(vec![
        ("do".into(), Json::str("search")),
        ("what".into(), Json::str(what)),
        ("q".into(), Json::str(q)),
        ("limit".into(), Json::U64(limit as u64)),
    ]));
    if let Some(e) = r.get("error").and_then(Json::as_str) {
        return fail(e);
    }
    if args.json {
        println!("{}", r.to_string_pretty(2));
        return ExitCode::SUCCESS;
    }
    let rows = r.get("rows").and_then(Json::as_array).unwrap_or(&[]);
    let s = |j: &Json, k: &str| j.get(k).and_then(Json::as_str).unwrap_or("").to_string();
    for h in rows {
        println!(
            "{:>18}  {:<32} {}",
            s(h, "addr"),
            s(h, "where"),
            design::paint("muted", &s(h, "text"))
        );
    }
    let more = matches!(r.get("more"), Some(Json::Bool(true)));
    println!(
        "{} {}{} found{}",
        design::paint("muted", "total   :"),
        rows.len(),
        if more { "+" } else { "" },
        if more {
            " (raise --len to see more)"
        } else {
            ""
        }
    );
    ExitCode::SUCCESS
}
