//! `repx table`: every table of the workspace on the command line, with its
//! filters, its columns and its files.

use crate::{design, gui, Args};
use repx_core::Json;
use std::io::Write;
use std::process::ExitCode;

fn fail(e: impl std::fmt::Display) -> ExitCode {
    eprintln!("{} {e}", design::paint_err("err", "error:"));
    ExitCode::FAILURE
}

fn text<'j>(j: &'j Json, k: &str) -> &'j str {
    j.get(k).and_then(Json::as_str).unwrap_or("")
}

fn list<'j>(j: &'j Json, k: &str) -> &'j [Json] {
    j.get(k).and_then(Json::as_array).unwrap_or(&[])
}

/// `repx tables [TABLE]`: what there is, or the columns of one.
pub fn run_tables(args: &Args) -> ExitCode {
    let all = repx_assist::tables();
    let Some(want) = args.at(1) else {
        if args.json {
            println!("{}", all.to_string_pretty(2));
            return ExitCode::SUCCESS;
        }
        for t in list(&all, "tables") {
            println!(
                "{:<14} {}  {}",
                text(t, "id"),
                text(t, "about"),
                design::paint("muted", &format!("({})", text(t, "like")))
            );
        }
        println!(
            "\n{} repx table <file> <table>; `repx tables <table>` lists its columns",
            design::paint("muted", "use     :")
        );
        return ExitCode::SUCCESS;
    };
    let Some(t) = list(&all, "tables").iter().find(|t| text(t, "id") == want) else {
        return fail(format!("no table {want:?}; `repx tables` lists them"));
    };
    if args.json {
        println!("{}", t.to_string_pretty(2));
        return ExitCode::SUCCESS;
    }
    let begins: Vec<&str> = list(t, "begins").iter().filter_map(Json::as_str).collect();
    for c in list(t, "columns") {
        let id = text(c, "id");
        println!(
            "{} {id:<12} {}",
            if begins.contains(&id) { "*" } else { " " },
            text(c, "about")
        );
    }
    println!(
        "\n{} * shown unless --columns says otherwise",
        design::paint("muted", "columns :")
    );
    ExitCode::SUCCESS
}

/// `repx table <file> [TABLE [FILTER…]]`: a table of a file, or how many rows
/// each has.
pub fn run_table(bytes: &[u8], args: &Args) -> ExitCode {
    let title = args.at(1).unwrap_or("file");
    let mut w = match gui::load(title, bytes, Some(args)) {
        Ok(w) => w,
        Err(e) => return fail(e),
    };
    let mut ask = |fields: Vec<(&str, Json)>| -> Result<Json, String> {
        let fields = fields.into_iter().map(|(k, v)| (k.to_string(), v));
        let r = w.call(&Json::Object(fields.collect()));
        match r.get("error").and_then(Json::as_str) {
            Some(e) => Err(e.to_string()),
            None => Ok(r),
        }
    };
    if let Some(n) = &args.names {
        if let Err(e) = ask(vec![("do", Json::str("names")), ("style", Json::str(n))]) {
            return fail(e);
        }
    }
    let Some(what) = args.at(2) else {
        for t in list(&repx_assist::tables(), "tables") {
            let id = text(t, "id");
            let r = ask(vec![
                ("do", Json::str("table")),
                ("what", Json::str(id)),
                ("count", Json::U64(0)),
            ]);
            // References need a place, and the selection needs a listing.
            let n = r.ok().and_then(|r| r.get("all")?.as_u64()).unwrap_or(0);
            if n > 0 {
                println!("{n:>9}  {id:<14} {}", text(t, "about"));
            }
        }
        return ExitCode::SUCCESS;
    };
    let mut r = vec![
        ("do", Json::str("table-text")),
        ("what", Json::str(what)),
        ("filter", Json::str(args.positional[3..].join(" "))),
    ];
    let words = |s: &str| -> Vec<String> {
        s.split(',')
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty())
            .collect()
    };
    if let Some(c) = &args.columns {
        let known = repx_assist::tables();
        let sheet = list(&known, "tables")
            .iter()
            .find(|t| text(t, "id") == what);
        let ids: Vec<&str> = sheet
            .map_or(&[][..], |t| list(t, "columns"))
            .iter()
            .map(|c| text(c, "id"))
            .collect();
        let mut chosen = words(c);
        if chosen == ["all"] {
            chosen = ids.iter().map(|c| c.to_string()).collect();
        }
        if let Some(bad) = chosen.iter().find(|c| !ids.contains(&c.as_str())) {
            return fail(format!(
                "{what} has no column {bad:?}; `repx tables {what}` lists them"
            ));
        }
        r.push((
            "columns",
            Json::Array(chosen.into_iter().map(Json::str).collect()),
        ));
    }
    if let Some(s) = &args.sort {
        let by = words(s).into_iter().map(|c| {
            let (down, c) = match c.strip_prefix('-') {
                Some(c) => (true, c.to_string()),
                None => (false, c),
            };
            Json::Array(vec![Json::str(c), Json::Bool(down)])
        });
        r.push(("sort", Json::Array(by.collect())));
    }
    if let Some(q) = &args.of {
        match ask(vec![("do", Json::str("locate")), ("q", Json::str(q))]) {
            Ok(at) => r.push(("of", at.get("addr").cloned().unwrap_or(Json::Null))),
            Err(e) => return fail(e),
        }
    }
    if let Some(n) = args.min {
        r.push(("min", Json::U64(n as u64)));
    }
    r.push(("all", Json::Bool(args.all)));
    r.push(("wide", Json::Bool(args.wide)));
    if let Some(n) = args.limit {
        let first = (0..n as u64).map(Json::U64).collect();
        r.push(("rows", Json::Array(first)));
    }
    let how = match (&args.format, args.json) {
        (Some(f), _) => f.as_str(),
        (None, true) => "json",
        // A file named for its kind is written as that kind.
        (None, false) => match args.out.as_deref().and_then(|o| o.rsplit_once('.')) {
            Some((_, e)) if ["csv", "tsv", "md", "json"].contains(&e) => e,
            _ => "text",
        },
    };
    r.push(("as", Json::str(how)));
    // A mistake in the filter lets everything through: say so instead.
    let mut check: Vec<(&str, Json)> = r.iter().map(|(k, v)| (*k, v.clone())).collect();
    check[0].1 = Json::str("table");
    check.push(("count", Json::U64(0)));
    match ask(check) {
        Ok(j) => {
            if let Some(e) = j.get("problem").and_then(Json::as_str) {
                return fail(format!("in the filter: {e}"));
            }
        }
        Err(e) => return fail(e),
    }
    let t = match ask(r) {
        Ok(t) => t,
        Err(e) => return fail(e),
    };
    let rows = t.get("rows").and_then(Json::as_u64).unwrap_or(0);
    if let Some(path) = &args.out {
        let file = std::fs::File::options()
            .write(true)
            .create_new(true)
            .open(path);
        let wrote = file.and_then(|mut f| f.write_all(text(&t, "text").as_bytes()));
        return match wrote {
            Ok(()) => {
                eprintln!("{rows} rows written to {path}");
                ExitCode::SUCCESS
            }
            Err(e) => fail(format!("{path}: {e}")),
        };
    }
    let out = text(&t, "text");
    print!("{out}");
    if !out.ends_with('\n') {
        println!();
    }
    if how == "text" {
        eprintln!("{} {rows} rows", design::paint_err("muted", "total   :"));
    }
    ExitCode::SUCCESS
}
