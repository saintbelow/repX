//! Files inside files: `outer!inner` paths, `members`, and `extract`.

use crate::{design, Args};
use repx_core::container;
use repx_core::Json;
use std::process::ExitCode;

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("{} {msg}", design::paint_err("err", "error:"));
    ExitCode::FAILURE
}

/// Read a path, following `!` into containers: `app.apk!lib/x86_64/libx.so`.
/// A file whose own name contains `!` still opens normally.
pub fn read(path: &str) -> Result<Vec<u8>, String> {
    let direct = match std::fs::read(path) {
        Ok(b) => return Ok(b),
        Err(e) => format!("cannot read {path}: {e}"),
    };
    for (i, _) in path.match_indices('!') {
        let outer = &path[..i];
        if std::path::Path::new(outer).is_file() {
            let bytes = std::fs::read(outer).map_err(|e| format!("cannot read {outer}: {e}"))?;
            return container::open_path(bytes, path[i + 1..].split('!'))
                .map_err(|e| format!("{outer}: {e}"));
        }
    }
    Err(direct)
}

/// For a command that needs code but was given a container.
pub fn hint(bytes: &[u8], args: &Args) -> Option<String> {
    let list = container::members(bytes).ok()?;
    let path = args.at(1).unwrap_or("FILE");
    let code = list.iter().find(|m| {
        let n = m.name.rsplit('/').next().unwrap_or("");
        [".so", ".o", ".dll", ".exe", ".dylib", ".node"]
            .iter()
            .any(|e| n.ends_with(e) || n.contains(&format!("{e}.")))
    });
    let example = code.or(list.first())?;
    Some(format!("this is a container with {} members; name one, e.g. \"{path}!{}\" (list them with `repx members`)", list.len(), example.name))
}

/// `repx members <file> [filter]`.
pub fn run_members(bytes: &[u8], args: &Args) -> ExitCode {
    let list = match container::members(bytes) {
        Ok(l) => l,
        Err(e) => return fail(e),
    };
    let want = args.at(2).unwrap_or("").to_lowercase();
    let hits: Vec<_> = list
        .iter()
        .filter(|m| m.name.to_lowercase().contains(&want))
        .collect();
    if args.json {
        let rows = hits
            .iter()
            .map(|m| {
                Json::Object(vec![
                    ("name".into(), Json::str(m.name.clone())),
                    ("size".into(), Json::U64(m.size)),
                    ("packed".into(), Json::U64(m.packed as u64)),
                    ("offset".into(), Json::U64(m.offset as u64)),
                    ("compressed".into(), Json::Bool(m.compressed())),
                    ("encrypted".into(), Json::Bool(m.encrypted)),
                ])
            })
            .collect();
        println!("{}", Json::Array(rows).to_string_pretty(2));
        return ExitCode::SUCCESS;
    }
    for m in &hits {
        let kind = match container::extract(bytes, m).map(|b| repx_core::detect(&b)) {
            Err(e) => design::paint("err", &e),
            Ok(d) if d.format == repx_core::Format::Unknown => String::new(),
            Ok(d) if matches!(d.arch, repx_core::Arch::Unknown(_)) => d.format.to_string(),
            Ok(d) => format!("{} {}", d.format, d.arch),
        };
        println!(
            "{:>12}  {}  {}",
            m.size,
            m.name,
            design::paint("muted", &kind)
        );
    }
    println!(
        "{} {} of {}",
        design::paint("muted", "members :"),
        hits.len(),
        list.len()
    );
    ExitCode::SUCCESS
}

/// `repx extract <file>!<member> [-o out]`: the path has already been followed,
/// so `bytes` is the member.
pub fn run_extract(bytes: &[u8], args: &Args) -> ExitCode {
    let path = args.at(1).unwrap_or("");
    let Some((_, inner)) = path.rsplit_once('!') else {
        return fail("usage: repx extract <file>!<member> [-o OUT]");
    };
    // Only the last component: a member called `../../x` must not escape.
    let base = inner
        .rsplit(['/', '\\'])
        .next()
        .filter(|n| !matches!(*n, "" | "." | ".."))
        .unwrap_or("member");
    let out = args.out.as_deref().unwrap_or(base);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(out);
    match file.and_then(|mut f| std::io::Write::write_all(&mut f, bytes)) {
        Ok(()) => {
            println!("{out}: {} bytes", bytes.len());
            ExitCode::SUCCESS
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            fail(format!("{out} already exists; choose another name with -o"))
        }
        Err(e) => fail(format!("cannot write {out}: {e}")),
    }
}
