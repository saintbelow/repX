//! Phase 5: the work done in repX, written for other tools, and theirs read
//! back. Exports: an IDA script (IDC), a Ghidra script (Python), an x64dbg
//! database, a radare2 script, a CSV of functions, an HTML report and SARIF
//! findings. Imports: IDC scripts, x64dbg databases, radare2 scripts and
//! symbol maps (IDA's, GNU ld's and plain "address name" lines).

use super::{obj, text, Reply, Workbench};
use repx_core::Json;
use std::collections::BTreeMap;
use std::fmt::Write;

/// One name and the comment the analyst gave an address, for export.
struct Mark {
    name: Option<String>,
    comment: Option<String>,
    function: Option<u64>,
}

fn c_string(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(o, "\\x{:02x}", c as u32);
            }
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// A name another tool can take: as the file spells it where it's mangled
/// (IDA, Ghidra and x64dbg demangle for themselves), else letters, digits,
/// `_`, `.`, `$`, `@`, `?` and `:` kept and the rest made `_`.
fn tool_name(s: &str) -> String {
    let t: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "_.$@?:".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    if t.is_empty() || t.starts_with(|c: char| c.is_ascii_digit()) {
        format!("_{t}")
    } else {
        t
    }
}

impl Workbench {
    /// What the analysis and the analyst named and said, by address.
    fn marks(&self) -> BTreeMap<u64, Mark> {
        let mut m: BTreeMap<u64, Mark> = BTreeMap::new();
        for f in self
            .a
            .functions
            .values()
            .filter(|f| f.named || self.project.names.contains_key(&f.addr))
        {
            let given = self.project.names.get(&f.addr);
            let name = given
                .cloned()
                .or_else(|| self.a.image.mangled.get(&f.addr).cloned())
                .unwrap_or_else(|| f.name.clone());
            m.insert(
                f.addr,
                Mark {
                    name: Some(name),
                    comment: None,
                    function: Some(f.addr),
                },
            );
        }
        for (&a, n) in &self.project.names {
            m.entry(a)
                .or_insert(Mark {
                    name: None,
                    comment: None,
                    function: None,
                })
                .name = Some(n.clone());
        }
        for (&a, c) in &self.project.comments {
            m.entry(a)
                .or_insert(Mark {
                    name: None,
                    comment: None,
                    function: None,
                })
                .comment = Some(c.clone());
        }
        m
    }

    fn stem(&self) -> String {
        self.title
            .rsplit(['/', '\\', '!'])
            .next()
            .unwrap_or("program")
            .to_string()
    }

    /// The base addresses other tools count from: the image base for PE,
    /// else 0.
    fn base(&self) -> u64 {
        self.a.image.program.image_base.unwrap_or(0)
    }

    /// Exports named by `what`: idc, ghidra, x64dbg, r2, csv, html, sarif.
    pub(super) fn export_interop(&self, what: &str) -> Result<(String, String), String> {
        let stem = self.stem();
        let marks = self.marks();
        let v = env!("CARGO_PKG_VERSION");
        Ok(match what {
            "idc" => {
                let mut s = format!("// {stem}: names and comments from repX {v}. File > Script file in IDA.\n#include <idc.idc>\n\nstatic main() {{\n");
                for (a, m) in &marks {
                    if let Some(f) = m.function {
                        let _ = writeln!(s, "  add_func(0x{f:X});");
                    }
                    if let Some(n) = &m.name {
                        let _ = writeln!(
                            s,
                            "  set_name(0x{a:X}, {}, SN_NOWARN | SN_NOCHECK);",
                            c_string(&tool_name(n))
                        );
                    }
                    if let Some(c) = &m.comment {
                        let _ = writeln!(s, "  set_cmt(0x{a:X}, {}, 0);", c_string(c));
                    }
                }
                s.push_str("}\n");
                (format!("{stem}.idc"), s)
            }
            "ghidra" => {
                let mut s = format!(
                    "# {stem}: names and comments from repX {v}.\n# Ghidra: Window > Script Manager, then run this script.\n# @category repX\nfrom ghidra.program.model.symbol import SourceType\nfrom ghidra.program.model.listing import CodeUnit\n\ndef at(a):\n    return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(a)\n\n"
                );
                for (a, m) in &marks {
                    if let Some(f) = m.function {
                        let _ = writeln!(s, "if getFunctionAt(at(0x{f:x})) is None:\n    createFunction(at(0x{f:x}), None)");
                    }
                    if let Some(n) = &m.name {
                        let _ = writeln!(
                            s,
                            "createLabel(at(0x{a:x}), {}, True, SourceType.USER_DEFINED)",
                            c_string(&tool_name(n))
                        );
                    }
                    if let Some(c) = &m.comment {
                        let _ = writeln!(s, "setEOLComment(at(0x{a:x}), {})", c_string(c));
                    }
                }
                (format!("{stem}.py"), s)
            }
            "x64dbg" => {
                // x64dbg's database: addresses are offsets from the module's base.
                let base = self.base();
                let module = Json::str(stem.clone());
                let mut labels = Vec::new();
                let mut comments = Vec::new();
                let mut functions = Vec::new();
                for (a, m) in &marks {
                    let rva = Json::str(format!("0x{:X}", a.wrapping_sub(base)));
                    let entry = |k: &str, t: &str| {
                        Json::Object(vec![
                            ("module".into(), module.clone()),
                            ("address".into(), rva.clone()),
                            ("manual".into(), Json::Bool(true)),
                            (k.into(), Json::str(t)),
                        ])
                    };
                    if let Some(n) = &m.name {
                        labels.push(entry("text", n));
                    }
                    if let Some(c) = &m.comment {
                        comments.push(entry("text", c));
                    }
                }
                // Every function, named or not, with its extent.
                for f in self.a.functions.values().filter(|f| f.thunk.is_none()) {
                    let end = f.blocks.iter().map(|b| b.end).max().unwrap_or(f.addr);
                    functions.push(Json::Object(vec![
                        ("module".into(), module.clone()),
                        (
                            "start".into(),
                            Json::str(format!("0x{:X}", f.addr.wrapping_sub(base))),
                        ),
                        (
                            "end".into(),
                            Json::str(format!("0x{:X}", end.saturating_sub(1).wrapping_sub(base))),
                        ),
                        ("manual".into(), Json::Bool(true)),
                        (
                            "icount".into(),
                            Json::str(format!("0x{:X}", f.insn_count())),
                        ),
                    ]));
                }
                let bookmarks = self
                    .project
                    .bookmarks
                    .keys()
                    .map(|a| {
                        Json::Object(vec![
                            ("module".into(), module.clone()),
                            (
                                "address".into(),
                                Json::str(format!("0x{:X}", a.wrapping_sub(base))),
                            ),
                            ("manual".into(), Json::Bool(true)),
                        ])
                    })
                    .collect();
                let db = Json::Object(vec![
                    ("labels".into(), Json::Array(labels)),
                    ("comments".into(), Json::Array(comments)),
                    ("bookmarks".into(), Json::Array(bookmarks)),
                    ("functions".into(), Json::Array(functions)),
                ]);
                let ext = if self.a.image.ptr_size() == 8 {
                    "dd64"
                } else {
                    "dd32"
                };
                (format!("{stem}.{ext}"), db.to_string_pretty(1))
            }
            "r2" => {
                let mut s = format!(
                    "# {stem}: names and comments from repX {v}. In radare2: . {stem}.r2\n"
                );
                for (a, m) in &marks {
                    if let Some(f) = m.function {
                        let _ = writeln!(s, "af @ 0x{f:x}");
                    }
                    if let Some(n) = &m.name {
                        let _ = writeln!(s, "f {} @ 0x{a:x}", tool_name(n).replace(':', "_"));
                    }
                    if let Some(c) = &m.comment {
                        // CCu replaces a comment; base64 keeps any character.
                        let _ = writeln!(s, "CCu base64:{} @ 0x{a:x}", base64(c.as_bytes()));
                    }
                }
                (format!("{stem}.r2"), s)
            }
            "csv" => {
                let mut s = String::from(
                    "address,name,mangled,size,blocks,instructions,references,noreturn\n",
                );
                let q = |t: &str| format!("\"{}\"", t.replace('"', "\"\""));
                for f in self.a.functions.values() {
                    let _ = writeln!(
                        s,
                        "0x{:x},{},{},{},{},{},{},{}",
                        f.addr,
                        q(&f.name),
                        q(self.a.image.mangled.get(&f.addr).map_or("", String::as_str)),
                        f.size(),
                        f.blocks.len(),
                        f.insn_count(),
                        self.a.xrefs_to(f.addr).len(),
                        f.noreturn
                    );
                }
                (format!("{stem}.csv"), s)
            }
            "html" => (format!("{stem}.html"), self.report_html()),
            "sarif" => (format!("{stem}.sarif"), self.sarif().to_string_pretty(2)),
            w => return Err(format!("can't export {w:?}")),
        })
    }

    fn report_html(&self) -> String {
        let im = &self.a.image;
        let stem = html(&self.stem());
        let f = self.findings();
        let mut s = format!(
            "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>{stem} · repX report</title>\n<style>body{{font:14px/1.5 system-ui,sans-serif;max-width:1100px;margin:2em auto;padding:0 1em;color:#1b1f24}}h1{{font-size:24px}}h2{{font-size:17px;margin-top:2em;border-bottom:1px solid #ddd}}table{{border-collapse:collapse;width:100%}}td,th{{text-align:left;padding:3px 8px;border-bottom:1px solid #eee;font-variant-numeric:tabular-nums}}code,td.m{{font-family:ui-monospace,Menlo,monospace;font-size:12.5px}}.dim{{color:#667}}</style></head><body>\n<h1>{stem}</h1>\n<p class=\"dim\">A report from repX {}: what the file is, and what is in it.</p>\n",
            env!("CARGO_PKG_VERSION")
        );
        let _ = writeln!(
            s,
            "<table><tr><th>Format</th><td>{}</td></tr><tr><th>CPU</th><td>{}</td></tr><tr><th>Size</th><td>{} bytes</td></tr><tr><th>Hash</th><td class=\"m\">0x{:016x}</td></tr><tr><th>Entry</th><td class=\"m\">{}</td></tr><tr><th>Functions</th><td>{}</td></tr><tr><th>Imports</th><td>{}</td></tr><tr><th>Classes</th><td>{}</td></tr></table>",
            html(&im.program.format.to_string()),
            html(&im.arch().to_string()),
            self.file.len(),
            self.hash,
            im.entry.map_or("none".into(), |e| format!("0x{e:x}")),
            self.a.functions.len(),
            im.imports.len(),
            self.a.classes.len()
        );
        s.push_str("<h2>Findings</h2>\n<table>");
        for x in f.get("findings").and_then(Json::as_array).unwrap_or(&[]) {
            let g = |k: &str| html(x.get(k).and_then(Json::as_str).unwrap_or(""));
            let _ = write!(
                s,
                "<tr><td>{}</td><td>{}</td><td class=\"dim\">{}</td></tr>",
                g("severity"),
                g("title"),
                g("id")
            );
        }
        s.push_str("</table>\n<h2>Functions</h2>\n<table><tr><th>Address</th><th>Name</th><th>Size</th><th>Called from</th></tr>");
        for fun in self.a.functions.values().take(5000) {
            let _ = write!(
                s,
                "<tr><td class=\"m\">0x{:x}</td><td class=\"m\">{}</td><td>{}</td><td>{}</td></tr>",
                fun.addr,
                html(&fun.name),
                fun.size(),
                self.a.xrefs_to(fun.addr).len()
            );
        }
        s.push_str("</table>\n");
        if !self.a.classes.is_empty() {
            s.push_str("<h2>Classes</h2>\n<table>");
            for c in &self.a.classes {
                let bases: Vec<String> = c.bases.iter().map(|b| html(&b.name)).collect();
                let _ = write!(
                    s,
                    "<tr><td class=\"m\">{}</td><td>{}</td><td>{} vtable(s)</td></tr>",
                    html(&c.name),
                    bases.join(", "),
                    c.vtables.len()
                );
            }
            s.push_str("</table>\n");
        }
        let mut imports: Vec<&String> = im.imports.values().collect();
        imports.sort();
        imports.dedup();
        s.push_str("<h2>Imports</h2>\n<p class=\"m\">");
        s.push_str(
            &imports
                .iter()
                .map(|n| html(n))
                .collect::<Vec<_>>()
                .join(", "),
        );
        s.push_str("</p>\n</body></html>\n");
        s
    }

    fn sarif(&self) -> Json {
        let f = self.findings();
        let found: Vec<Json> = f
            .get("findings")
            .and_then(Json::as_array)
            .map(<[Json]>::to_vec)
            .unwrap_or_default();
        let level = |sev: &str| match sev {
            "warn" => "warning",
            "notice" => "note",
            _ => "none",
        };
        let mut rules: Vec<Json> = Vec::new();
        let mut results = Vec::new();
        for x in &found {
            let id = x
                .get("id")
                .and_then(Json::as_str)
                .unwrap_or("finding")
                .to_string();
            let title = x
                .get("title")
                .and_then(Json::as_str)
                .unwrap_or("")
                .to_string();
            if !rules
                .iter()
                .any(|r| r.get("id").and_then(Json::as_str) == Some(id.as_str()))
            {
                rules.push(Json::Object(vec![
                    ("id".into(), Json::str(id.clone())),
                    (
                        "shortDescription".into(),
                        Json::Object(vec![("text".into(), Json::str(title.clone()))]),
                    ),
                ]));
            }
            let evidence: Vec<String> = x
                .get("evidence")
                .and_then(Json::as_array)
                .unwrap_or(&[])
                .iter()
                .filter_map(|e| e.as_str().map(str::to_string))
                .collect();
            let message = if evidence.is_empty() {
                title
            } else {
                format!("{title}: {}", evidence.join("; "))
            };
            results.push(Json::Object(vec![
                ("ruleId".into(), Json::str(id)),
                (
                    "level".into(),
                    Json::str(level(
                        x.get("severity").and_then(Json::as_str).unwrap_or(""),
                    )),
                ),
                (
                    "message".into(),
                    Json::Object(vec![("text".into(), Json::str(message))]),
                ),
                (
                    "locations".into(),
                    Json::Array(vec![Json::Object(vec![(
                        "physicalLocation".into(),
                        Json::Object(vec![(
                            "artifactLocation".into(),
                            Json::Object(vec![("uri".into(), Json::str(self.stem()))]),
                        )]),
                    )])]),
                ),
            ]));
        }
        Json::Object(vec![
            (
                "$schema".into(),
                Json::str("https://json.schemastore.org/sarif-2.1.0.json"),
            ),
            ("version".into(), Json::str("2.1.0")),
            (
                "runs".into(),
                Json::Array(vec![Json::Object(vec![
                    (
                        "tool".into(),
                        Json::Object(vec![(
                            "driver".into(),
                            Json::Object(vec![
                                ("name".into(), Json::str("repX")),
                                ("version".into(), Json::str(env!("CARGO_PKG_VERSION"))),
                                (
                                    "informationUri".into(),
                                    Json::str("https://github.com/saintbelow/repX"),
                                ),
                                ("rules".into(), Json::Array(rules)),
                            ]),
                        )]),
                    ),
                    (
                        "artifacts".into(),
                        Json::Array(vec![Json::Object(vec![
                            (
                                "location".into(),
                                Json::Object(vec![("uri".into(), Json::str(self.stem()))]),
                            ),
                            ("length".into(), Json::U64(self.file.len() as u64)),
                        ])]),
                    ),
                    ("results".into(), Json::Array(results)),
                ])]),
            ),
        ])
    }

    /// `{"do":"import-script","kind":"idc|x64dbg|r2|map","text":…}`: names and
    /// comments another tool wrote, applied as one edit that can be undone.
    pub(super) fn import_script(&mut self, r: &Json) -> Reply {
        let body = text(r, "text").to_string();
        let kind = match text(r, "kind") {
            "" => guess(&body),
            k => k,
        }
        .to_string();
        let base = self.base();
        let (names, comments) = match kind.as_str() {
            "idc" => read_idc(&body),
            "x64dbg" => read_x64dbg(&body, base)?,
            "r2" => read_r2(&body),
            "map" => read_map(&body, base, &self.a.image),
            k => return Err(format!("can't read {k:?}: idc, x64dbg, r2 or map")),
        };
        if names.is_empty() && comments.is_empty() {
            return Err(format!("nothing to take from that {kind} file"));
        }
        let (mut named, mut said, mut skipped) = (0, 0, Vec::new());
        self.edit(|w| {
            for (a, n) in &names {
                let mapped = w.a.functions.contains_key(a) || w.a.image.region(*a).is_some();
                if !mapped {
                    skipped.push(format!("0x{a:x}"));
                    continue;
                }
                // Names another tool gave may not be repX's form: make them so.
                let n = n
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || "_:.$~<>".contains(c) {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect::<String>();
                if w.project.rename(&mut w.a, *a, &n).is_ok() {
                    named += 1;
                }
            }
            for (a, c) in &comments {
                w.project.comment(*a, c);
                said += 1;
            }
            Ok(obj(vec![
                ("kind", Json::str(kind.clone())),
                ("named", Json::U64(named)),
                ("comments", Json::U64(said)),
                (
                    "skipped",
                    Json::Array(
                        skipped
                            .iter()
                            .take(20)
                            .map(|s| Json::str(s.clone()))
                            .collect(),
                    ),
                ),
            ]))
        })
    }
}

impl Workbench {
    /// `{"do":"load-pdb","data":base64}`: a program database for this
    /// program, as IDA's File > Load file > PDB file. It must be the one the
    /// program names (same GUID), unless `"force":true`.
    pub(super) fn load_pdb(&mut self, r: &Json) -> Reply {
        let pdb = unbase64(text(r, "data"));
        if pdb.is_empty() {
            return Err("give the PDB's bytes as base64 in data".into());
        }
        if self.a.image.program.format != repx_core::Format::Pe {
            return Err("a PDB goes with a Windows program, and this isn't one".into());
        }
        let wanted = repx_core::pdb::wanted(&self.file);
        let same = repx_core::pdb::matches(&self.file, &pdb);
        if !same && !matches!(r.get("force"), Some(Json::Bool(true))) {
            return Err(match wanted {
                Some((_, _, path)) => format!("that PDB isn't the one this program was built with ({path}); load it anyway with force"),
                None => "this program names no PDB; load it anyway with force".into(),
            });
        }
        let d = repx_core::pdb::read(&pdb, &self.a.image)?;
        let (funcs, globals, types) = (d.functions.len(), d.globals.len(), d.types.len());
        self.a.use_debug(d);
        self.project.apply(&mut self.a);
        Ok(obj(vec![
            ("functions", Json::U64(funcs as u64)),
            ("globals", Json::U64(globals as u64)),
            ("types", Json::U64(types as u64)),
            ("matched", Json::Bool(same)),
        ]))
    }
}

type Taken = (Vec<(u64, String)>, Vec<(u64, String)>);

fn guess(t: &str) -> &'static str {
    let s = t.trim_start();
    if s.starts_with('{') {
        "x64dbg"
    } else if t.contains("set_name(") || t.contains("MakeName(") || t.contains("#include <idc.idc>")
    {
        "idc"
    } else if t
        .lines()
        .any(|l| l.trim_start().starts_with("f ") && l.contains(" @ "))
    {
        "r2"
    } else {
        "map"
    }
}

fn number(s: &str) -> Option<u64> {
    let s = s.trim().trim_end_matches(['L', 'l', 'u', 'U']);
    match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok(),
        None if s.chars().all(|c| c.is_ascii_hexdigit()) && s.len() >= 8 => {
            u64::from_str_radix(s, 16).ok()
        }
        None => s.parse().ok(),
    }
}

/// A C string literal's text, from just after its opening quote.
fn c_literal(s: &str) -> Option<(String, &str)> {
    let mut o = String::new();
    let mut it = s.char_indices();
    while let Some((i, c)) = it.next() {
        match c {
            '"' => return Some((o, &s[i + 1..])),
            '\\' => match it.next()?.1 {
                'n' => o.push('\n'),
                't' => o.push('\t'),
                'r' => o.push('\r'),
                'x' => {
                    let h: String = [it.next()?.1, it.next()?.1].iter().collect();
                    o.push(u8::from_str_radix(&h, 16).ok()? as char);
                }
                c => o.push(c),
            },
            c => o.push(c),
        }
    }
    None
}

/// IDC: set_name / MakeName / MakeNameEx and set_cmt / MakeComm / MakeRptCmt.
fn read_idc(t: &str) -> Taken {
    let (mut names, mut comments) = (Vec::new(), Vec::new());
    for line in t.lines() {
        let l = line.trim();
        let call = [
            "set_name(",
            "MakeName(",
            "MakeNameEx(",
            "set_cmt(",
            "MakeComm(",
            "MakeRptCmt(",
        ]
        .iter()
        .find(|c| l.starts_with(**c));
        let Some(call) = call else { continue };
        let rest = &l[call.len()..];
        let Some((addr, rest)) = rest.split_once(',') else {
            continue;
        };
        let Some(a) = number(addr) else { continue };
        let Some(q) = rest.find('"') else { continue };
        let Some((s, _)) = c_literal(&rest[q + 1..]) else {
            continue;
        };
        if call.contains("ame") {
            names.push((a, s));
        } else {
            comments.push((a, s));
        }
    }
    (names, comments)
}

/// x64dbg's database: labels and comments at offsets from the module base.
fn read_x64dbg(t: &str, base: u64) -> Result<Taken, String> {
    let j = Json::parse(t).map_err(|e| format!("not an x64dbg database: {e}"))?;
    let take = |k: &str| -> Vec<(u64, String)> {
        j.get(k)
            .and_then(Json::as_array)
            .unwrap_or(&[])
            .iter()
            .filter_map(|e| {
                let a = number(e.get("address")?.as_str()?)?;
                Some((base.wrapping_add(a), e.get("text")?.as_str()?.to_string()))
            })
            .collect()
    };
    Ok((take("labels"), take("comments")))
}

/// radare2: `f name @ addr` flags and `CC text @ addr` / `CCu base64:… @ addr`.
fn read_r2(t: &str) -> Taken {
    let (mut names, mut comments) = (Vec::new(), Vec::new());
    for line in t.lines() {
        let l = line.trim();
        let Some((cmd, at)) = l.rsplit_once(" @ ") else {
            continue;
        };
        let Some(a) = number(at) else { continue };
        if let Some(n) = cmd.strip_prefix("f ") {
            let n = n.split_whitespace().next().unwrap_or("");
            if !n.is_empty() {
                names.push((a, n.trim_start_matches("sym.").to_string()));
            }
        } else if let Some(c) = cmd.strip_prefix("CCu ").or_else(|| cmd.strip_prefix("CC ")) {
            let c = match c.strip_prefix("base64:") {
                Some(b) => String::from_utf8_lossy(&unbase64(b)).into_owned(),
                None => c.to_string(),
            };
            comments.push((a, c));
        }
    }
    (names, comments)
}

/// Symbol maps: IDA's and MSVC's `0001:00001000  name` (section:offset),
/// GNU ld's `0x0000000000401000  name`, and plain `address name` lines.
fn read_map(t: &str, base: u64, im: &repx_core::image::Image) -> Taken {
    let mut names = Vec::new();
    let sections: Vec<u64> = im.program.sections.iter().map(|s| s.addr).collect();
    for line in t.lines() {
        let mut w = line.split_whitespace();
        let (Some(at), Some(name)) = (w.next(), w.next()) else {
            continue;
        };
        let a = if let Some((sec, off)) = at.split_once(':') {
            let (Ok(sec), Ok(off)) = (u64::from_str_radix(sec, 16), u64::from_str_radix(off, 16))
            else {
                continue;
            };
            let Some(start) = (sec as usize).checked_sub(1).and_then(|k| sections.get(k)) else {
                continue;
            };
            base.wrapping_add(*start).wrapping_add(off)
        } else {
            match number(at) {
                Some(a) if at.starts_with("0x") || at.len() >= 8 => a,
                _ => continue,
            }
        };
        if name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || "_?$.@".contains(c))
            && !name.contains('(')
        {
            names.push((a, name.to_string()));
        }
    }
    (names, Vec::new())
}

/// The Base64 digit of `v`, worked out rather than kept as the alphabet, so
/// `repx id` doesn't find a Base64 table in repX itself.
fn b64(v: u32) -> u8 {
    match v {
        0..=25 => b'A' + v as u8,
        26..=51 => b'a' + (v - 26) as u8,
        52..=61 => b'0' + (v - 52) as u8,
        62 => b'+',
        _ => b'/',
    }
}

fn unb64(c: u8) -> Option<u32> {
    Some(match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => return None,
    } as u32)
}

pub(super) fn base64(b: &[u8]) -> String {
    let mut o = String::new();
    for c in b.chunks(3) {
        let n = (c[0] as u32) << 16
            | (*c.get(1).unwrap_or(&0) as u32) << 8
            | *c.get(2).unwrap_or(&0) as u32;
        for k in 0..4 {
            if k <= c.len() {
                o.push(b64(n >> (18 - 6 * k) & 63) as char);
            } else {
                o.push('=');
            }
        }
    }
    o
}

pub(super) fn unbase64(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let Some(v) = unb64(c) else {
            continue;
        };
        acc = acc << 6 | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::Workbench;
    use repx_core::Json;

    const ELF: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/types_x64.o");
    const DLL: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/flow_x64.dll");

    fn call(w: &mut Workbench, r: &str) -> Json {
        Json::parse(&w.call_text(r)).unwrap()
    }
    fn export(w: &mut Workbench, what: &str) -> String {
        let r = call(w, &format!(r#"{{"do":"export","what":"{what}"}}"#));
        r.get("text")
            .and_then(Json::as_str)
            .unwrap_or_else(|| panic!("{r}"))
            .to_string()
    }
    fn named(w: &mut Workbench) -> Workbench {
        let mut v = Workbench::open("types_x64.o", ELF, None).unwrap();
        let _ = w;
        call(
            &mut v,
            r#"{"do":"rename","addr":"0x400000","name":"conn_descriptor"}"#,
        );
        call(
            &mut v,
            r#"{"do":"comment","addr":"0x400000","text":"reads \"fd\"\nfrom the conn"}"#,
        );
        v
    }

    #[test]
    fn idc_and_ghidra_scripts_carry_names_and_comments() {
        let mut w = Workbench::open("types_x64.o", ELF, None).unwrap();
        let mut w = named(&mut w);
        let idc = export(&mut w, "idc");
        assert!(idc.contains("#include <idc.idc>") && idc.contains("static main() {"));
        assert!(
            idc.contains("set_name(0x400000, \"conn_descriptor\", SN_NOWARN | SN_NOCHECK);"),
            "{idc}"
        );
        assert!(
            idc.contains("set_cmt(0x400000, \"reads \\\"fd\\\"\\nfrom the conn\", 0);"),
            "{idc}"
        );
        assert!(idc.contains("add_func(0x400010);"));
        let py = export(&mut w, "ghidra");
        assert!(
            py.contains(
                "createLabel(at(0x400000), \"conn_descriptor\", True, SourceType.USER_DEFINED)"
            ),
            "{py}"
        );
        assert!(py.contains("setEOLComment(at(0x400000), \"reads \\\"fd\\\"\\nfrom the conn\")"));
        // And an IDC file reads back: names and comments, as one edit.
        let mut fresh = Workbench::open("types_x64.o", ELF, None).unwrap();
        let r = call(
            &mut fresh,
            &format!(r#"{{"do":"import-script","text":{}}}"#, Json::str(idc)),
        );
        assert_eq!(r.get("kind").and_then(Json::as_str), Some("idc"), "{r}");
        let f = call(&mut fresh, r#"{"do":"function","addr":"0x400000"}"#);
        assert_eq!(
            f.get("name").and_then(Json::as_str),
            Some("conn_descriptor"),
            "{f}"
        );
        call(&mut fresh, r#"{"do":"edit-undo"}"#);
        let f = call(&mut fresh, r#"{"do":"function","addr":"0x400000"}"#);
        assert_eq!(f.get("name").and_then(Json::as_str), Some("conn_fd"));
    }

    #[test]
    fn x64dbg_database_counts_from_the_module_base() {
        let mut w = Workbench::open("flow_x64.dll", DLL, None).unwrap();
        let at = call(&mut w, r#"{"do":"locate","q":"dispatch"}"#);
        let a = at.get("addr").and_then(Json::as_str).unwrap().to_string();
        call(
            &mut w,
            &format!(r#"{{"do":"comment","addr":"{a}","text":"the switch"}}"#),
        );
        let db = export(&mut w, "x64dbg");
        let j = Json::parse(&db).unwrap();
        let labels = j.get("labels").and_then(Json::as_array).unwrap();
        let d = labels
            .iter()
            .find(|l| l.get("text").and_then(Json::as_str) == Some("dispatch"))
            .unwrap();
        assert_eq!(
            d.get("address").and_then(Json::as_str),
            Some("0x1000"),
            "an offset from 0x180000000"
        );
        assert_eq!(d.get("module").and_then(Json::as_str), Some("flow_x64.dll"));
        assert!(j.get("functions").and_then(Json::as_array).unwrap().len() >= 10);
        let r = call(&mut w, r#"{"do":"export","what":"x64dbg"}"#);
        assert_eq!(
            r.get("name").and_then(Json::as_str),
            Some("flow_x64.dll.dd64")
        );
        // Read back into a fresh copy: the comment lands at the same address.
        let mut fresh = Workbench::open("flow_x64.dll", DLL, None).unwrap();
        let r = call(
            &mut fresh,
            &format!(r#"{{"do":"import-script","text":{}}}"#, Json::str(db)),
        );
        assert_eq!(r.get("comments").and_then(Json::as_u64), Some(1), "{r}");
        let p = call(&mut fresh, r#"{"do":"project"}"#);
        assert!(p.to_string().contains("the switch"), "{p}");
    }

    #[test]
    fn radare2_script_and_symbol_maps_read_back() {
        let mut w = Workbench::open("types_x64.o", ELF, None).unwrap();
        let mut w = named(&mut w);
        let r2 = export(&mut w, "r2");
        assert!(r2.contains("f conn_descriptor @ 0x400000"), "{r2}");
        assert!(
            r2.contains("CCu base64:cmVhZHMgImZkIgpmcm9tIHRoZSBjb25u @ 0x400000"),
            "{r2}"
        );
        let mut fresh = Workbench::open("types_x64.o", ELF, None).unwrap();
        let r = call(
            &mut fresh,
            &format!(
                r#"{{"do":"import-script","kind":"r2","text":{}}}"#,
                Json::str(r2)
            ),
        );
        assert_eq!(r.get("comments").and_then(Json::as_u64), Some(1), "{r}");
        let p = call(&mut fresh, r#"{"do":"project"}"#).to_string();
        assert!(p.contains("reads \\\"fd\\\"\\nfrom the conn"), "{p}");
        // A GNU ld map and a plain list of addresses and names.
        let mut fresh = Workbench::open("types_x64.o", ELF, None).unwrap();
        let map = " .text          0x0000000000400000       0x40 types.o\n                0x0000000000400010                sent_bytes\n0x400040 busy_count\n";
        let r = call(
            &mut fresh,
            &format!(
                r#"{{"do":"import-script","kind":"map","text":{}}}"#,
                Json::str(map)
            ),
        );
        assert_eq!(r.get("named").and_then(Json::as_u64), Some(2), "{r}");
        let f = call(&mut fresh, r#"{"do":"function","addr":"0x400040"}"#);
        assert_eq!(f.get("name").and_then(Json::as_str), Some("busy_count"));
    }

    #[test]
    fn csv_html_and_sarif_are_well_formed() {
        let mut w = Workbench::open("types_x64.o", ELF, None).unwrap();
        let csv = export(&mut w, "csv");
        let mut lines = csv.lines();
        assert_eq!(
            lines.next(),
            Some("address,name,mangled,size,blocks,instructions,references,noreturn")
        );
        assert!(
            lines.any(|l| l.starts_with("0x400000,\"conn_fd\",\"\",3,1,2,")),
            "{csv}"
        );
        let h = export(&mut w, "html");
        assert!(h.starts_with("<!DOCTYPE html>") && h.trim_end().ends_with("</html>"));
        assert!(h.contains("<td class=\"m\">conn_fd</td>") && h.contains("ELF"));
        assert_eq!(h.matches("<table").count(), h.matches("</table>").count());
        let s = Json::parse(&export(&mut w, "sarif")).unwrap();
        assert_eq!(s.get("version").and_then(Json::as_str), Some("2.1.0"));
        let run = &s.get("runs").and_then(Json::as_array).unwrap()[0];
        assert_eq!(
            run.get("tool")
                .and_then(|t| t.get("driver"))
                .and_then(|d| d.get("name"))
                .and_then(Json::as_str),
            Some("repX")
        );
        assert!(run.get("results").and_then(Json::as_array).is_some());
    }

    const PDBDLL: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/debug_x64.dll");
    const PDB: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/debug_x64.pdb");

    #[test]
    fn a_pdb_gives_names_prototypes_and_types() {
        let mut w = Workbench::open("debug_x64.dll", PDBDLL, None).unwrap();
        let b64 = super::base64(PDB);
        let r = call(&mut w, &format!(r#"{{"do":"load-pdb","data":"{b64}"}}"#));
        assert_eq!(r.get("functions").and_then(Json::as_u64), Some(4), "{r}");
        assert_eq!(
            r.get("matched").and_then(|m| if let Json::Bool(b) = m {
                Some(*b)
            } else {
                None
            }),
            Some(true)
        );
        let f = call(&mut w, r#"{"do":"function","addr":"0x180001000"}"#);
        let first = f.get("pseudo").and_then(Json::as_array).unwrap()[0]
            .get("t")
            .and_then(Json::as_str)
            .unwrap()
            .to_string();
        assert_eq!(first, "int packet_ok(struct packet *p, int limit)", "{f}");
        // Another program's PDB is refused unless forced (this one names
        // no PDB at all).
        let mut other = Workbench::open("flow_x64.dll", DLL, None).unwrap();
        let r = call(
            &mut other,
            &format!(r#"{{"do":"load-pdb","data":"{b64}"}}"#),
        );
        assert!(
            r.get("error")
                .and_then(Json::as_str)
                .is_some_and(|e| e.contains("load it anyway with force")),
            "{r}"
        );
        // And an ELF file takes none.
        let mut elf = Workbench::open("types_x64.o", ELF, None).unwrap();
        assert!(
            call(&mut elf, &format!(r#"{{"do":"load-pdb","data":"{b64}"}}"#))
                .get("error")
                .is_some()
        );
    }
}
