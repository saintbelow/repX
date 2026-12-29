//! `funcs`, `disasm`, `cfg`, `xrefs` for native code.

use crate::{design, Args};
use repx_core::analysis::{Analysis, Function};
use repx_core::image::Image;
use repx_core::ir::EdgeKind;
use repx_core::{Arch, Json};
use std::process::ExitCode;

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("{} {msg}", design::paint_err("err", "error:"));
    ExitCode::FAILURE
}

pub fn arch_name(a: &str) -> Result<Arch, String> {
    Arch::from_name(a).ok_or_else(|| {
        format!("--arch {a}: expected x64, x86, arm64, arm, thumb, mips, mipsel, mips64, riscv64, ppc, ppc64le, sparc, avr, msp430, sh4, m68k, z80, 6502, 8051, bpf, loongarch64, ... or a Ghidra language id (`repx cpus` lists them)")
    })
}

/// `repx cpus [filter]`: every CPU repX decodes, its `--arch` name and the
/// decoder behind it.
pub fn run_cpus(args: &Args) -> ExitCode {
    let filter = args.at(1).map(str::to_ascii_lowercase);
    let keep = |s: &str| {
        filter
            .as_ref()
            .map_or(true, |f| s.to_ascii_lowercase().contains(f))
    };
    let mut rows: Vec<(String, String, String)> = vec![
        ("x86-64".into(), "repX".into(), "x86-64".into()),
        ("x86".into(), "repX".into(), "32-bit x86".into()),
        (
            "aarch64".into(),
            "repX".into(),
            "ARMv8-A and later, 64-bit".into(),
        ),
    ];
    for (arch, id) in repx_core::arch::SLEIGH_ARCHES {
        let desc = repx_core::sleigh::languages()
            .iter()
            .find(|l| l.id == *id)
            .map_or("", |l| l.desc);
        rows.push((arch.to_string(), format!("Ghidra {id}"), desc.into()));
    }
    for l in repx_core::sleigh::languages() {
        if !repx_core::arch::SLEIGH_ARCHES
            .iter()
            .any(|(_, id)| *id == l.id)
        {
            rows.push((l.id.into(), "Ghidra".into(), l.desc.into()));
        }
    }
    rows.retain(|r| keep(&r.0) || keep(&r.1) || keep(&r.2));
    if args.json {
        let list = rows
            .iter()
            .map(|(a, d, t)| {
                Json::Object(vec![
                    ("arch".into(), Json::str(a.clone())),
                    ("decoder".into(), Json::str(d.clone())),
                    ("description".into(), Json::str(t.clone())),
                ])
            })
            .collect();
        println!("{}", Json::Array(list));
        return ExitCode::SUCCESS;
    }
    for (a, d, t) in &rows {
        println!("  {a:<28} {d:<34} {t}");
    }
    println!(
        "{}",
        design::paint(
            "muted",
            &format!(
                "{} CPUs; pass the first column to --arch for raw code",
                rows.len()
            )
        )
    );
    ExitCode::SUCCESS
}

/// Load and analyze, honoring `--slice`, or `--arch`/`--base` for raw code.
pub fn open(bytes: &[u8], args: &Args) -> Result<Analysis, ExitCode> {
    let image = match args.arch.as_deref() {
        Some(a) => {
            let arch = arch_name(a).map_err(fail)?;
            Image::raw(bytes, arch, args.base.unwrap_or(0) as u64)
        }
        None => {
            let ins = crate::inspect_args(bytes, args)?;
            let fmt = ins.triage.detection.format;
            let Some(im) = ins.program.and_then(|p| Image::from_program(bytes, p)) else {
                if let Some(hint) = crate::archive_cmd::hint(bytes, args) {
                    return Err(fail(hint));
                }
                return Err(fail(format!("{fmt} has no native code to analyze; for raw code pass --arch NAME [--base ADDR] (`repx cpus` lists the names)")));
            };
            im
        }
    };
    if !repx_core::disasm::supported(image.arch()) {
        return Err(fail(format!(
            "no decoder for {} yet (`repx cpus` lists the CPUs repX decodes)",
            image.arch()
        )));
    }
    let hash = repx_core::triage(bytes).content_hash;
    let mut a = design::spin_while("analyzing", || Analysis::run(image));
    if let Some(n) = &args.names {
        let style = repx_core::demangle::Style::parse(n)
            .ok_or_else(|| fail(format!("--names takes short, full or off, not {n:?}")))?;
        repx_core::demangle::show(&mut a, style);
    }
    if let Some(path) = &args.pdb {
        let pdb = std::fs::read(path).map_err(|e| fail(format!("{path}: {e}")))?;
        if !repx_core::pdb::matches(bytes, &pdb) {
            eprintln!(
                "{} {path} isn't the PDB this program was built with; reading it anyway",
                design::paint_err("warn", "note:")
            );
        }
        let d = repx_core::pdb::read(&pdb, &a.image).map_err(|e| fail(format!("{path}: {e}")))?;
        a.use_debug(d);
    }
    for path in &args.sig {
        let t = std::fs::read_to_string(path).map_err(|e| fail(format!("{path}: {e}")))?;
        let lib = repx_core::sigs::from_text(&t).map_err(|e| fail(format!("{path}: {e}")))?;
        for (at, name) in repx_core::sigs::apply(&a, &[lib]) {
            if let Some(f) = a.functions.get_mut(&at) {
                (f.name, f.named) = (name.clone(), true);
            }
            a.image.names.insert(at, name);
        }
    }
    repx_assist::project::Project::open(hash).apply(&mut a);
    if let Some(path) = &args.types {
        let text = std::fs::read(path).map_err(|e| fail(format!("{path}: {e}")))?;
        let d = a.types.lib.declare(&String::from_utf8_lossy(&text));
        for p in d.problems.iter().take(5) {
            eprintln!(
                "{} {path}:{}: {}, so it was skipped",
                design::paint_err("warn", "note:"),
                p.line,
                p.text
            );
        }
        if d.problems.len() > 5 {
            eprintln!(
                "{} {} more were skipped",
                design::paint_err("warn", "note:"),
                d.problems.len() - 5
            );
        }
    }
    Ok(a)
}

/// [`open`], with the file's project to change.
pub fn open_project(
    bytes: &[u8],
    args: &Args,
) -> Result<(Analysis, repx_assist::project::Project), ExitCode> {
    let a = open(bytes, args)?;
    Ok((
        a,
        repx_assist::project::Project::open(repx_core::triage(bytes).content_hash),
    ))
}

fn pick<'a>(a: &'a Analysis, args: &Args) -> Result<&'a Function, ExitCode> {
    let Some(q) = &args.func else {
        // No entry point (libraries, object files): `main`, else the first.
        let f = a
            .image
            .entry
            .and_then(|e| a.functions.get(&e))
            .or_else(|| a.find("main"));
        return f
            .or_else(|| a.functions.values().next())
            .ok_or_else(|| fail("no functions found"));
    };
    a.find(q).ok_or_else(|| {
        fail(format!(
            "no function {q:?} ({} known; see `repx funcs`)",
            a.functions.len()
        ))
    })
}

pub fn run_funcs(bytes: &[u8], args: &Args) -> ExitCode {
    let a = match open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let filter = args.at(2).unwrap_or("");
    let hits: Vec<&Function> = a
        .functions
        .values()
        .filter(|f| f.name.contains(filter))
        .collect();
    if args.json {
        let rows = hits.iter().map(|f| function_json(&a, f)).collect();
        println!("{}", Json::Array(rows).to_string_pretty(2));
        return ExitCode::SUCCESS;
    }
    println!(
        "{}",
        design::paint(
            "accent2",
            &format!(
                "{:>16} {:>8} {:>6} {:>6} {:>6}  name",
                "address", "bytes", "blocks", "calls", "xrefs"
            )
        )
    );
    let limit = args.len.unwrap_or(400);
    for f in hits.iter().take(limit) {
        let calls = f
            .refs
            .iter()
            .filter(|r| r.kind <= repx_core::analysis::RefKind::TailCall)
            .count();
        println!(
            "{:>16x} {:>8} {:>6} {:>6} {:>6}  {}",
            f.addr,
            f.size(),
            f.blocks.len(),
            calls,
            a.xrefs_to(f.addr).len(),
            f.name
        );
    }
    let (named, insns) = (
        hits.iter().filter(|f| f.named).count(),
        hits.iter().map(|f| f.insn_count()).sum::<usize>(),
    );
    let (bad, unresolved) = (
        hits.iter().filter(|f| f.bad.is_some()).count(),
        hits.iter().map(|f| f.unresolved_jumps).sum::<u32>(),
    );
    println!(
        "{} {} functions ({named} named), {insns} instructions; {unresolved} unresolved indirect jumps, {bad} incomplete{}",
        design::paint("muted", "total   :"),
        hits.len(),
        if hits.len() > limit { " (raise --len to list all)" } else { "" }
    );
    ExitCode::SUCCESS
}

pub fn function_json(a: &Analysis, f: &Function) -> Json {
    let hex = |v: u64| Json::str(format!("0x{v:x}"));
    Json::Object(vec![
        ("addr".into(), hex(f.addr)),
        ("name".into(), Json::str(f.name.clone())),
        ("named".into(), Json::Bool(f.named)),
        ("size".into(), Json::U64(f.size())),
        ("blocks".into(), Json::U64(f.blocks.len() as u64)),
        ("instructions".into(), Json::U64(f.insn_count() as u64)),
        ("complexity".into(), Json::U64(f.complexity().max(0) as u64)),
        ("noreturn".into(), Json::Bool(f.noreturn)),
        ("callers".into(), Json::U64(a.xrefs_to(f.addr).len() as u64)),
        (
            "complete".into(),
            Json::Bool(f.bad.is_none() && f.unresolved_jumps == 0),
        ),
    ])
}

pub fn run_disasm(bytes: &[u8], args: &Args) -> ExitCode {
    let a = match open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let f = match pick(&a, args) {
        Ok(f) => f,
        Err(c) => return c,
    };
    println!(
        "{}",
        design::paint(
            "accent",
            &format!(
                "{} @ 0x{:x}  ({} bytes, {} blocks)",
                f.name,
                f.addr,
                f.size(),
                f.blocks.len()
            )
        )
    );
    let mut left = args.len.unwrap_or(20_000);
    for b in &f.blocks {
        println!(
            "{}",
            design::paint("accent2", &format!("loc_{:x}:", b.start))
        );
        for i in a.insns(b) {
            if left == 0 {
                println!(
                    "  {}",
                    design::paint("muted", "; … listing cut (raise --len)")
                );
                return ExitCode::SUCCESS;
            }
            left -= 1;
            let note = a
                .comment(f, &i)
                .map(|c| design::paint("muted", &format!("  ; {c}")))
                .unwrap_or_default();
            println!(
                "  {}  {}{note}",
                design::paint("muted", &format!("{:x}", i.addr)),
                i
            );
        }
    }
    if let Some(bad) = f.bad {
        println!(
            "  {}",
            design::paint(
                "warn",
                &format!("; undefined bytes at 0x{bad:x}: listing is incomplete")
            )
        );
    }
    ExitCode::SUCCESS
}

/// `repx pcode <file> [ADDRESS|NAME]`: each instruction's p-code as
/// Ghidra's SLEIGH builds it, in the format of Ghidra's `pcode_dump`. From
/// an address, `--len` instructions on (40 by default); otherwise the
/// function `--func` names, or the entry point's.
pub fn run_pcode(bytes: &[u8], args: &Args) -> ExitCode {
    let a = match open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let from = args.at(2).and_then(|q| {
        q.strip_prefix("0x")
            .and_then(|h| u64::from_str_radix(h, 16).ok())
            .filter(|_| args.func.is_none())
    });
    // Ranges to translate: from an address, or each block of a function.
    let mut ranges: Vec<(u64, u64, usize)> = Vec::new();
    match from {
        Some(at) => ranges.push((at, u64::MAX, args.len.unwrap_or(40))),
        None => {
            let f = match args.at(2).filter(|_| args.func.is_none()) {
                Some(q) => match a.find(q) {
                    Some(f) => f,
                    None => return fail(format!("no function {q:?} (see `repx funcs`)")),
                },
                None => match pick(&a, args) {
                    Ok(f) => f,
                    Err(c) => return c,
                },
            };
            for b in &f.blocks {
                ranges.push((b.start, b.end, (b.end - b.start) as usize));
            }
        }
    }
    let mut out = Vec::new();
    let mut lang = None;
    let mut left = args.len.unwrap_or(20_000);
    for (start, end, count) in ranges {
        let Some((l, rows)) = repx_core::sleigh::pcode_rows(&a.image, start, count.min(left))
        else {
            return fail(format!(
                "no SLEIGH language describes {} (`repx cpus` lists them)",
                a.image.arch()
            ));
        };
        lang = Some(l);
        for r in rows.into_iter().take_while(|r| r.addr < end) {
            left = left.saturating_sub(1);
            out.push(r);
        }
    }
    let Some(lang) = lang else {
        return fail("nothing to translate");
    };
    let spaces = lang.spaces();
    if args.json {
        let rows = out
            .iter()
            .map(|r| {
                let mut v = vec![
                    ("addr".to_string(), Json::str(format!("0x{:x}", r.addr))),
                    ("len".to_string(), Json::U64(r.len as u64)),
                    ("text".to_string(), Json::str(r.text.clone())),
                    (
                        "ops".to_string(),
                        Json::Array(r.ops.iter().map(|o| Json::str(o.show(&spaces))).collect()),
                    ),
                ];
                if let Some(f) = r.fail {
                    v.push(("fail".to_string(), Json::str(f)));
                }
                Json::Object(v)
            })
            .collect();
        println!(
            "{}",
            Json::Object(vec![
                ("language".to_string(), Json::str(lang.def.id)),
                ("instructions".to_string(), Json::Array(rows)),
            ])
            .to_string_pretty(2)
        );
        return ExitCode::SUCCESS;
    }
    println!("{}", design::paint("muted", &format!("# {}", lang.def.id)));
    for r in &out {
        let head = match r.fail {
            None => r.text.clone(),
            Some("unimpl") => format!("unimpl {}", r.text),
            Some(f) => f.to_string(),
        };
        println!(
            "{} {} {head}",
            design::paint("muted", &format!("0x{:x}", r.addr / lang.word())),
            r.len
        );
        for o in &r.ops {
            println!("  {}", o.show(&spaces));
        }
    }
    ExitCode::SUCCESS
}

/// `repx callgraph <file> [--func F] [--depth N]` for native code.
pub fn run_callgraph(bytes: &[u8], args: &Args) -> ExitCode {
    let a = match open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let root = match &args.func {
        None => None,
        Some(_) => match pick(&a, args) {
            Ok(f) => Some(f.addr),
            Err(c) => return c,
        },
    };
    let g = repx_core::analysis::call_graph(
        &a,
        root,
        args.depth.unwrap_or(2) as u32,
        args.len.unwrap_or(400),
    );
    crate::print_callgraph(&g, args)
}

pub fn run_cfg(bytes: &[u8], args: &Args) -> ExitCode {
    let a = match open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let f = match pick(&a, args) {
        Ok(f) => f,
        Err(c) => return c,
    };
    let mut g = repx_core::ir::Cfg::new(f.name.clone());
    let ids: std::collections::HashMap<u64, _> = f
        .blocks
        .iter()
        .map(|b| (b.start, g.add_block(b.start)))
        .collect();
    for b in &f.blocks {
        for i in a.insns(b) {
            g.push_instruction(ids[&b.start], format!("{:x}  {i}", i.addr));
        }
        for (t, k) in &b.succ {
            if let Some(t) = ids.get(t) {
                g.connect(ids[&b.start], *t, *k);
            }
        }
    }
    match args.format.as_deref().unwrap_or("dot") {
        "dot" => print!("{}", g.to_dot()),
        "text" => {
            for b in &f.blocks {
                let out: Vec<String> = b
                    .succ
                    .iter()
                    .map(|(t, k)| {
                        format!(
                            "{}:{t:x}",
                            match k {
                                EdgeKind::BranchTaken => "true",
                                EdgeKind::BranchNotTaken => "false",
                                EdgeKind::Jump => "jump",
                                _ => "next",
                            }
                        )
                    })
                    .collect();
                println!(
                    "{:x}..{:x}  {} insns  -> {}",
                    b.start,
                    b.end,
                    b.insns,
                    if out.is_empty() {
                        "exit".into()
                    } else {
                        out.join(" ")
                    }
                );
            }
        }
        o => return fail(format!("--format must be dot or text (got {o})")),
    }
    ExitCode::SUCCESS
}

/// Where a reference is: in a function, or in data by its name or section.
pub(crate) fn place(a: &Analysis, at: u64, func: u64) -> String {
    if let Some(f) = a.functions.get(&func) {
        return format!("{}+0x{:x}", f.name, at.wrapping_sub(func));
    }
    match (a.name_of(at), a.image.region(at)) {
        (Some(n), _) => n.to_string(),
        (_, Some(r)) => format!("{}+0x{:x}", r.name, at - r.va),
        _ => format!("0x{at:x}"),
    }
}

/// `repx xrefs <file> <name|0xaddr>`: who refers to it.
pub fn run_xrefs(bytes: &[u8], args: &Args) -> ExitCode {
    let Some(q) = args.at(2) else {
        return fail("usage: repx xrefs <file> <function|import|0xaddress>");
    };
    let a = match open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let mut targets: Vec<u64> = a
        .functions
        .values()
        .filter(|f| f.name == q)
        .map(|f| f.addr)
        .collect();
    targets.extend(
        a.image
            .imports
            .iter()
            .filter(|(_, n)| *n == q)
            .map(|(a, _)| *a),
    );
    targets.extend(
        a.image
            .names
            .iter()
            .filter(|(_, n)| *n == q)
            .map(|(a, _)| *a),
    );
    if targets.is_empty() {
        targets.extend(
            q.strip_prefix("0x")
                .and_then(|h| u64::from_str_radix(h, 16).ok()),
        );
    }
    targets.sort_unstable();
    targets.dedup();
    if targets.is_empty() {
        return fail(format!("nothing named {q:?}"));
    }
    let mut n = 0;
    for t in targets {
        for x in a.xrefs_to(t) {
            println!(
                "{:>16x}  {:<9} {}",
                x.from,
                x.kind.label(),
                place(&a, x.from, x.func)
            );
            n += 1;
        }
    }
    println!("{} {n}", design::paint("muted", "xrefs   :"));
    ExitCode::SUCCESS
}

/// `repx decompile <file> [--func F]`: pseudo-C.
pub fn run_decompile(bytes: &[u8], args: &Args) -> ExitCode {
    match args.engine.as_deref() {
        None | Some("repx") => {}
        Some("ghidra") => return crate::ghidra_engine::decompile(bytes, args),
        Some(other) => return fail(format!("unknown decompiler engine {other}: repx or ghidra")),
    }
    let a = match open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let f = match pick(&a, args) {
        Ok(f) => f,
        Err(c) => return c,
    };
    let d = repx_core::decompile::decompile(&a, f);
    for n in &d.notes {
        println!("{}", design::paint("warn", &format!("// note: {n}")));
    }
    print!("{}", d.text());
    ExitCode::SUCCESS
}

/// `repx tui <file>`: the full-screen interface.
pub fn run_tui(bytes: &[u8], args: &Args) -> ExitCode {
    let a = match open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let path = args.at(1).unwrap_or("");
    let title = std::path::Path::new(path)
        .file_name()
        .map_or(path.into(), |n| n.to_string_lossy().into_owned());
    let project = repx_assist::project::Project::open(repx_core::triage(bytes).content_hash);
    // Only a whole file on disk can be run, not an archive member.
    let full = std::fs::canonicalize(path).ok();
    let full = full.map(|p| p.to_string_lossy().into_owned());
    match crate::tui::run(a, title, project, full, bytes.to_vec()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(e),
    }
}

/// `repx diff <old> <new>`: pair functions between two builds, structurally.
pub fn run_diff(args: &Args) -> ExitCode {
    let (Some(old), Some(new)) = (args.at(1), args.at(2)) else {
        return fail("usage: repx diff <old> <new>");
    };
    let mut loaded = Vec::new();
    for p in [old, new] {
        match crate::archive_cmd::read(p) {
            Ok(b) => match open(&b, args) {
                Ok(a) => loaded.push(a),
                Err(c) => return c,
            },
            Err(e) => return fail(e),
        }
    }
    let (a, b) = (&loaded[0], &loaded[1]);
    if a.image.arch() != b.image.arch() {
        eprintln!(
            "{} {} and {} are different architectures; only names can match",
            design::paint_err("warn", "note:"),
            a.image.arch(),
            b.image.arch()
        );
    }
    let matches = repx_core::diff::diff(a, b);
    let name =
        |x: &Analysis, v: Option<u64>| v.and_then(|v| x.name_of(v)).unwrap_or("-").to_string();
    if args.json {
        let hex = |v: Option<u64>| v.map_or(Json::Null, |v| Json::str(format!("0x{v:x}")));
        let rows = matches
            .iter()
            .map(|m| {
                Json::Object(vec![
                    ("old".into(), hex(m.old)),
                    ("old_name".into(), Json::str(name(a, m.old))),
                    ("new".into(), hex(m.new)),
                    ("new_name".into(), Json::str(name(b, m.new))),
                    (
                        "similarity".into(),
                        Json::F64((m.similarity as f64 * 1000.0).round() / 1000.0),
                    ),
                ])
            })
            .collect();
        println!("{}", Json::Array(rows).to_string_pretty(2));
        return ExitCode::SUCCESS;
    }
    let same = matches.iter().filter(|m| m.similarity >= 1.0).count();
    let (gone, added): (Vec<_>, Vec<_>) = matches
        .iter()
        .filter(|m| m.old.is_none() || m.new.is_none())
        .partition(|m| m.new.is_none());
    let changed: Vec<_> = matches
        .iter()
        .filter(|m| m.old.is_some() && m.new.is_some() && m.similarity < 1.0)
        .collect();
    println!(
        "{} {same} identical, {} changed, {} removed, {} added",
        design::paint("accent", "diff    :"),
        changed.len(),
        gone.len(),
        added.len()
    );
    let limit = args.len.unwrap_or(60);
    for m in changed.iter().take(limit) {
        println!(
            "  {} {:>5.1}%  {} → {}",
            design::paint("warn", "~"),
            m.similarity * 100.0,
            name(a, m.old),
            name(b, m.new)
        );
    }
    for m in gone.iter().take(limit) {
        println!("  {} {}", design::paint("err", "-"), name(a, m.old));
    }
    for m in added.iter().take(limit) {
        println!("  {} {}", design::paint("ok", "+"), name(b, m.new));
    }
    ExitCode::SUCCESS
}

/// `repx demangle [NAME...]`: each name in its language. With no names,
/// every line of standard input, mangled words in it read in place.
pub fn run_demangle(args: &Args) -> ExitCode {
    let style = match args.names.as_deref().map(repx_core::demangle::Style::parse) {
        None => repx_core::demangle::Style::Full,
        Some(Some(s)) => s,
        Some(None) => {
            eprintln!("--names takes short, full or off");
            return ExitCode::from(2);
        }
    };
    let read = |w: &str| -> String {
        let got = match style {
            repx_core::demangle::Style::Full => repx_core::demangle::demangle(w),
            repx_core::demangle::Style::Short => repx_core::demangle::short(w),
            repx_core::demangle::Style::Off => None,
        };
        got.unwrap_or_else(|| w.to_string())
    };
    let names: Vec<&str> = args.positional.iter().skip(1).map(String::as_str).collect();
    if !names.is_empty() {
        for n in names {
            println!("{}", read(n));
        }
        return ExitCode::SUCCESS;
    }
    // A filter: words made of name characters are read where they stand.
    use std::io::BufRead;
    let word = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '.' | '?' | '@');
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        let mut out = String::new();
        let mut cur = String::new();
        for c in line.chars() {
            if word(c) {
                cur.push(c);
            } else {
                out.push_str(&read(&cur));
                cur.clear();
                out.push(c);
            }
        }
        out.push_str(&read(&cur));
        println!("{out}");
    }
    ExitCode::SUCCESS
}

/// `repx classes FILE [filter]`: classes from RTTI, as a tree.
pub fn run_classes(bytes: &[u8], args: &Args) -> ExitCode {
    let a = match open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let q = args.at(2).map(str::to_lowercase);
    let shown: Vec<&repx_core::rtti::Class> = a
        .classes
        .iter()
        .filter(|c| {
            q.as_ref()
                .map_or(true, |q| c.name.to_lowercase().contains(q))
        })
        .collect();
    if args.json {
        let rows: Vec<Json> = shown
            .iter()
            .map(|c| {
                Json::Object(vec![
                    ("name".into(), Json::str(c.name.clone())),
                    ("kind".into(), Json::str(c.kind)),
                    ("typeinfo".into(), Json::str(format!("0x{:x}", c.typeinfo))),
                    (
                        "bases".into(),
                        Json::Array(
                            c.bases
                                .iter()
                                .map(|b| {
                                    Json::str(format!(
                                        "{}{}@{}",
                                        if b.virtual_ { "virtual " } else { "" },
                                        b.name,
                                        b.offset
                                    ))
                                })
                                .collect(),
                        ),
                    ),
                    (
                        "vtables".into(),
                        Json::Array(
                            c.vtables
                                .iter()
                                .map(|v| {
                                    Json::str(format!(
                                        "0x{:x}+{}:{}",
                                        v.addr,
                                        v.offset,
                                        v.functions.len()
                                    ))
                                })
                                .collect(),
                        ),
                    ),
                ])
            })
            .collect();
        println!("{}", Json::Array(rows));
        return ExitCode::SUCCESS;
    }
    if shown.is_empty() {
        println!("no C++ classes: the file has no RTTI (built without it, or not C++)");
        return ExitCode::SUCCESS;
    }
    for c in shown {
        let bases: Vec<String> = c
            .bases
            .iter()
            .map(|b| {
                format!(
                    "{}{}{} at {}",
                    if b.public { "" } else { "private " },
                    if b.virtual_ { "virtual " } else { "" },
                    b.name,
                    b.offset
                )
            })
            .collect();
        println!(
            "{}{}",
            design::paint_err("info", &c.name),
            if bases.is_empty() {
                String::new()
            } else {
                format!(" : {}", bases.join(", "))
            }
        );
        for v in &c.vtables {
            let what = match &v.within {
                Some(w) => format!("construction vtable in {w}"),
                None if v.offset == 0 => "vtable".into(),
                None => format!("vtable at {}", v.offset),
            };
            println!(
                "  {what} 0x{:x}, {} slot{}",
                v.addr,
                v.functions.len(),
                if v.functions.len() == 1 { "" } else { "s" }
            );
            for (k, &f) in v.functions.iter().enumerate() {
                let n = if f == 0 {
                    "pure virtual".to_string()
                } else {
                    a.name_of(f)
                        .map_or_else(|| format!("0x{f:x}"), str::to_string)
                };
                println!("    [{k}] 0x{f:x} {n}");
            }
        }
    }
    ExitCode::SUCCESS
}

/// `repx exceptions FILE`: C++ try blocks and their catches.
pub fn run_exceptions(bytes: &[u8], args: &Args) -> ExitCode {
    let a = match open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    if a.tries.is_empty() {
        println!("no exception data: nothing in the file is inside a try");
        return ExitCode::SUCCESS;
    }
    for t in &a.tries {
        let name = a
            .name_of(t.function)
            .map_or_else(|| format!("0x{:x}", t.function), str::to_string);
        let ranges: Vec<String> = t
            .ranges
            .iter()
            .map(|(s, e)| format!("0x{s:x}-0x{e:x}"))
            .collect();
        println!(
            "{} try {}",
            design::paint_err("info", &name),
            ranges.join(", ")
        );
        if t.landing != 0 {
            println!("  landing pad 0x{:x}", t.landing);
        }
        if t.cleanup {
            println!("  cleanup only");
        }
        for c in &t.catches {
            let ty = c.ty.clone().unwrap_or_else(|| "...".into());
            if c.handler != 0 {
                println!("  catch ({ty}) at 0x{:x}", c.handler);
            } else {
                println!("  catch ({ty})");
            }
        }
        match &t.seh {
            Some(repx_core::eh::Seh::Except {
                filter,
                constant,
                block,
            }) => {
                let f = match constant {
                    Some(1) => "1: always handled".to_string(),
                    Some(0) => "0: passed on".to_string(),
                    Some(n) => format!("{n}: retried"),
                    None => a
                        .name_of(*filter)
                        .map_or_else(|| format!("0x{filter:x}"), str::to_string),
                };
                println!("  __except ({f}) at 0x{block:x}");
            }
            Some(repx_core::eh::Seh::Finally { handler }) => {
                let h = a
                    .name_of(*handler)
                    .map_or_else(|| format!("0x{handler:x}"), str::to_string);
                println!("  __finally {h}");
            }
            None => {}
        }
    }
    ExitCode::SUCCESS
}

/// `repx pdb PROGRAM PDB [--c]`: what a Windows program's PDB says.
pub fn run_pdb(bytes: &[u8], args: &Args) -> ExitCode {
    let Some(path) = args.at(2) else {
        eprintln!("usage: repx pdb <program> <pdb> [--c]");
        return ExitCode::from(2);
    };
    let pdb = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("{path}: {e}");
            return ExitCode::from(2);
        }
    };
    let Some(im) = repx_core::image::Image::load(bytes) else {
        eprintln!("that program can't be read");
        return ExitCode::from(2);
    };
    match repx_core::pdb::wanted(bytes) {
        Some((_, age, want)) if repx_core::pdb::matches(bytes, &pdb) => {
            println!("{path} is the PDB the program names ({want}, age {age})")
        }
        Some((_, _, want)) => println!(
            "{} the program names {want}, and {path} has another GUID",
            design::paint_err("warn", "note:")
        ),
        None => println!(
            "{} the program names no PDB",
            design::paint_err("warn", "note:")
        ),
    }
    match repx_core::pdb::read(&pdb, &im) {
        Ok(d) => show_debug(&d, args),
        Err(e) => {
            eprintln!("{path}: {e}");
            ExitCode::from(1)
        }
    }
}

/// `repx dwarf FILE [--c]`: what the file's DWARF says.
pub fn run_dwarf(bytes: &[u8], args: &Args) -> ExitCode {
    let a = match open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let Some(d) = &a.debug else {
        println!("no DWARF debug information: the file was built without -g, or it was stripped");
        return ExitCode::SUCCESS;
    };
    show_debug(d, args)
}

/// Debug information, as `repx dwarf` and `repx pdb` print it.
fn show_debug(d: &repx_core::dwarf::Debug, args: &Args) -> ExitCode {
    if args.c {
        print!("{}", d.declarations());
        for g in &d.globals {
            println!("{};", d.c_type(g.ty, &g.name));
        }
        for f in &d.functions {
            println!("{};", d.prototype(f));
        }
        return ExitCode::SUCCESS;
    }
    for u in &d.units {
        println!(
            "{} DWARF {}, 0x{:x}-0x{:x}, {}",
            design::paint_err("info", &u.name),
            u.version,
            u.low,
            u.high,
            u.producer
        );
    }
    println!();
    for f in &d.functions {
        println!(
            "0x{:x}  {}  {}:{}",
            f.addr,
            d.prototype(f),
            f.file.trim_start_matches("./"),
            f.line
        );
        for i in &f.inlined {
            println!(
                "          inlined {} from {}:{}",
                i.name,
                i.file.trim_start_matches("./"),
                i.line
            );
        }
    }
    if !d.globals.is_empty() {
        println!();
        for g in &d.globals {
            println!("0x{:x}  {}", g.addr.unwrap_or(0), d.c_type(g.ty, &g.name));
        }
    }
    println!(
        "\n{} functions, {} globals, {} types, {} line rows in {} files",
        d.functions.len(),
        d.globals.len(),
        d.types.len(),
        d.lines.len(),
        d.files.len()
    );
    ExitCode::SUCCESS
}

/// `repx sigmake LIB.a|FILE.o... [--name N]`: a signature file on stdout.
pub fn run_sigmake(args: &Args) -> ExitCode {
    let paths: Vec<&str> = args.positional.iter().skip(1).map(String::as_str).collect();
    if paths.is_empty() {
        eprintln!("usage: repx sigmake <lib.a|file.o>... [--name NAME] > lib.sig");
        return ExitCode::from(2);
    }
    let mut objects = Vec::new();
    for p in &paths {
        let b = match std::fs::read(p) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("{p}: {e}");
                return ExitCode::from(2);
            }
        };
        match repx_core::container::members(&b) {
            Ok(ms) => {
                for m in &ms {
                    if let Ok(x) = repx_core::container::extract(&b, m) {
                        objects.push((m.name.clone(), x));
                    }
                }
            }
            Err(_) => objects.push((p.to_string(), b)),
        }
    }
    let name = args.name.clone().unwrap_or_else(|| {
        let stem = paths[0].rsplit(['/', '\\']).next().unwrap_or("library");
        stem.split('.').next().unwrap_or(stem).to_string()
    });
    let lib = repx_core::sigs::make(&name, &objects);
    if lib.sigs.is_empty() {
        eprintln!(
            "no functions to sign: give object files or an archive of them, with their symbols"
        );
        return ExitCode::from(1);
    }
    print!("{}", repx_core::sigs::to_text(&lib));
    eprintln!(
        "{} signatures from {} object files",
        lib.sigs.len(),
        objects.len()
    );
    ExitCode::SUCCESS
}

/// `repx constants FILE`: the magic numbers of hashes, checksums, ciphers and
/// random number generators that code uses, and their tables in data.
pub fn run_constants(bytes: &[u8], args: &Args) -> ExitCode {
    let a = match open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let (uses, tables) = (repx_core::consts::find(&a), repx_core::consts::tables(&a));
    if uses.is_empty() && tables.is_empty() {
        println!("no known constants");
        return ExitCode::SUCCESS;
    }
    for (at, v, what) in uses {
        let f = a
            .function_at(at)
            .map_or_else(String::new, |f| format!("  in {}", f.name));
        println!("0x{at:x}  0x{v:x}  {}{f}", design::paint_err("info", what));
    }
    for (at, what) in tables {
        let readers: Vec<String> = a
            .xrefs_to(at)
            .iter()
            .filter_map(|x| a.function_at(x.from).map(|f| f.name.clone()))
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let by = if readers.is_empty() {
            String::new()
        } else {
            format!("  read by {}", readers.join(", "))
        };
        println!("0x{at:x}  {}{by}", design::paint_err("info", what));
    }
    ExitCode::SUCCESS
}

/// `repx panics FILE`: Rust panic locations, by source file, with the
/// functions whose code uses each.
pub fn run_panics(bytes: &[u8], args: &Args) -> ExitCode {
    let a = match open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    if a.panics.is_empty() {
        println!("no Rust panic locations");
        return ExitCode::SUCCESS;
    }
    let uses = repx_core::panics::uses(&a, &a.panics);
    let mut locs: Vec<&repx_core::panics::Location> = a.panics.iter().collect();
    locs.sort_by(|x, y| (&x.file, x.line, x.col).cmp(&(&y.file, y.line, y.col)));
    for l in locs {
        let mut by: Vec<String> = uses
            .iter()
            .filter(|u| u.2.addr == l.addr)
            .map(|u| {
                a.name_of(u.1)
                    .map_or_else(|| format!("0x{:x}", u.1), str::to_string)
            })
            .collect();
        by.dedup();
        let by = if by.is_empty() {
            String::new()
        } else {
            format!("  {}", by.join(", "))
        };
        println!(
            "{}{by}",
            design::paint_err("info", &format!("{}:{}:{}", l.file, l.line, l.col))
        );
    }
    ExitCode::SUCCESS
}

/// `repx stackstrings FILE`: strings code builds in its stack a piece at a
/// time, which `repx strings` can't see.
pub fn run_stackstrings(bytes: &[u8], args: &Args) -> ExitCode {
    let a = match open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let found = repx_core::obfus::stack_strings(&a);
    if found.is_empty() {
        println!("no stack strings");
    }
    for s in found {
        let f = a
            .name_of(s.function)
            .map_or_else(|| format!("0x{:x}", s.function), str::to_string);
        let wide = if s.wide { "  (UTF-16)" } else { "" };
        println!(
            "0x{:x}  {}  in {f}{wide}",
            s.addr,
            design::paint_err("info", &format!("{:?}", s.text))
        );
    }
    ExitCode::SUCCESS
}

/// `repx apihashes FILE`: constants that are a hash of a Windows function's
/// name, as code that finds functions without importing them uses.
pub fn run_apihashes(bytes: &[u8], args: &Args) -> ExitCode {
    let a = match open(bytes, args) {
        Ok(a) => a,
        Err(c) => return c,
    };
    let found = repx_core::obfus::api_hashes(&a);
    if found.is_empty() {
        println!("no API hashes");
    }
    for h in found {
        let f = a
            .function_at(h.addr)
            .map_or_else(String::new, |f| format!("  in {}", f.name));
        println!(
            "0x{:x}  0x{:08x}  {} ({}){f}",
            h.addr,
            h.value,
            design::paint_err("info", h.api),
            h.algorithm
        );
    }
    ExitCode::SUCCESS
}

/// `repx xorsearch FILE TEXT`: TEXT hidden anywhere in the file by a
/// one-byte XOR, ADD or rotation, as Didier Stevens' XORSearch finds it.
pub fn run_xorsearch(bytes: &[u8], args: &Args) -> ExitCode {
    let Some(needle) = args.at(2) else {
        eprintln!("usage: repx xorsearch <file> <text>");
        return ExitCode::from(2);
    };
    if needle.len() < 3 {
        eprintln!("give at least 3 characters to look for");
        return ExitCode::from(2);
    }
    let hits = repx_core::obfus::xor_search(bytes, needle.as_bytes(), 200);
    if hits.is_empty() {
        println!("not found under any one-byte XOR, ADD or rotation");
    }
    for h in hits {
        println!(
            "0x{:x}  {}  {:?}",
            h.offset,
            design::paint_err("info", &h.encoding.name()),
            h.text
        );
    }
    ExitCode::SUCCESS
}
