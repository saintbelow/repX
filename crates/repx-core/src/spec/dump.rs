//! The text `tools/ghidra_oracle/spec_dump.cc` prints with Ghidra's own C++,
//! made from repX's reading of the same files, so the two can be compared
//! line by line (`repx languages --spec` prints it too).
//!
//! Registers print by name, other locations as `space:offset:size`, and
//! lists in a fixed order. Two things differ from the reference by design:
//! `sizes` lists only the sizes the `.cspec` gives (Ghidra fills the rest in
//! from the processor's registers, which this module doesn't read), and the
//! context is taken at offset 0 of a code space the caller names.

use super::cspec::{Cspec, Entry, Loc, Model, ParamList};
use super::ldefs::Language;
use super::pspec::{context_at, context_values, ContextField, Pspec};
use std::fmt::Write as _;

/// The `language` block.
pub fn language(l: &Language) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "language {}", l.id);
    let _ = writeln!(s, " processor {}", l.processor);
    let _ = writeln!(s, " endian {}", if l.big_endian { "big" } else { "little" });
    let _ = writeln!(s, " size {}", l.size);
    let _ = writeln!(s, " variant {}", l.variant);
    let _ = writeln!(s, " version {}", l.version);
    let _ = writeln!(s, " slafile {}", l.slafile);
    let _ = writeln!(s, " processorspec {}", l.processorspec);
    let _ = writeln!(s, " deprecated {}", l.deprecated);
    let _ = writeln!(s, " description {}", l.description);
    for c in &l.compilers {
        let _ = writeln!(s, " compiler {} {} {}", c.id, c.spec, c.name);
    }
    for (space, size) in &l.truncate {
        let _ = writeln!(s, " truncate {space} {size}");
    }
    s
}

fn entry_loc(e: &Entry) -> String {
    e.loc.show(Some(e.maxsize))
}

fn entries(s: &mut String, dir: &str, p: &ParamList) {
    for e in &p.entries {
        let _ = writeln!(
            s,
            "  {dir} {} {} min={} max={} align={} ext={}",
            e.storage,
            entry_loc(e),
            e.minsize,
            e.maxsize,
            e.align,
            e.extension
        );
    }
    let _ = writeln!(
        s,
        "  {dir}rules {}",
        p.rules.len() + usize::from(p.pointer_max > 0)
    );
}

/// Register entries of a list that says `killedbycall`.
fn auto_killed(p: &ParamList, out: &mut Vec<String>) {
    if !p.killed_by_call {
        return;
    }
    for e in &p.entries {
        if !matches!(&e.loc, Loc::Addr(s, _) if s == "stack") {
            out.push(format!("  effect killedbycall {}", entry_loc(e)));
        }
    }
}

fn model(s: &mut String, c: &Cspec, m: &Model, alias_of: Option<&Model>) {
    let shown = alias_of.unwrap_or(m);
    let extrapop = shown
        .extrapop
        .map_or_else(|| "unknown".to_string(), |v| v.to_string());
    let this = shown.has_this || m.name == "__thiscall";
    let _ = write!(
        s,
        " model {} extrapop={extrapop} this={} constructor={}",
        m.name,
        u8::from(this),
        u8::from(shown.constructor)
    );
    if let Some(p) = alias_of {
        let _ = writeln!(s, " alias={}", p.name);
        return;
    }
    s.push('\n');
    entries(s, "in", &m.input);
    entries(s, "out", &m.output);
    let mut lines = Vec::new();
    auto_killed(&m.input, &mut lines);
    auto_killed(&m.output, &mut lines);
    for l in &m.unaffected {
        lines.push(format!("  effect unaffected {}", l.show(None)));
    }
    for l in &m.killed_by_call {
        lines.push(format!("  effect killedbycall {}", l.show(None)));
    }
    let ret: Vec<&Loc> = if m.return_address.is_empty() {
        c.return_address.iter().collect()
    } else {
        m.return_address.iter().collect()
    };
    for l in ret {
        lines.push(format!("  effect returnaddress {}", l.show(None)));
    }
    for l in &m.likely_trash {
        lines.push(format!("  likelytrash {}", l.show(None)));
    }
    for l in &m.internal_storage {
        lines.push(format!("  internal {}", l.show(None)));
    }
    lines.sort();
    lines.dedup();
    for l in lines {
        s.push_str(&l);
        s.push('\n');
    }
}

/// The `spec` block for a language and one of its compilers; `code_space`
/// is the space the context is read in, and `fields` how SLEIGH lays the
/// context variables out (without it, the values set are printed as set).
pub fn spec(
    l: &Language,
    compiler: &str,
    p: &Pspec,
    c: &Cspec,
    code_space: &str,
    fields: &[ContextField],
) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "spec {} {compiler}", l.id);
    if let Some(sp) = &c.stack_pointer {
        let _ = writeln!(
            s,
            " stackpointer {} growth={}",
            sp.register,
            if sp.grows_negative {
                "negative"
            } else {
                "positive"
            }
        );
    }
    if let Some(r) = &c.return_address {
        let _ = writeln!(s, " returnaddress {}", r.show(None));
    }
    let d = &c.data_org;
    let mut sizes = String::new();
    for (k, v) in [
        ("int", d.integer_size),
        ("long", d.long_size),
        ("char", d.char_size),
        ("wchar", d.wchar_size),
        ("pointer", d.pointer_size),
    ] {
        if let Some(v) = v {
            let _ = write!(sizes, " {k}={v}");
        }
    }
    let _ = writeln!(s, " sizes{sizes}");
    let map: Vec<String> = d.alignment_map().iter().map(|a| a.to_string()).collect();
    let _ = writeln!(s, " alignmap {}", map.join(" "));
    if let Some(m) = &c.default_model {
        let _ = writeln!(s, " default {m}");
    }
    let mut names: Vec<(&str, Option<&str>)> =
        c.models.iter().map(|m| (m.name.as_str(), None)).collect();
    for (a, p) in &c.aliases {
        names.push((a.as_str(), Some(p.as_str())));
    }
    for (r, _) in &c.resolve {
        names.push((r.as_str(), Some("")));
    }
    names.sort();
    names.dedup_by(|a, b| a.0 == b.0);
    for (name, parent) in names {
        match parent {
            Some("") => {
                if let Some((_, models)) = c.resolve.iter().find(|r| r.0 == name) {
                    let _ = writeln!(s, " model {name} merged={}", models.join(","));
                }
            }
            Some(p) => {
                if let Some(pm) = c.models.iter().find(|m| m.name == p) {
                    let alias = Model {
                        name: name.to_string(),
                        ..Model::default()
                    };
                    model(&mut s, c, &alias, Some(pm));
                }
            }
            None => {
                if let Some(m) = c.models.iter().find(|m| m.name == name) {
                    model(&mut s, c, m, None);
                }
            }
        }
    }
    let mut fixups: Vec<(String, Vec<String>)> = c
        .call_fixups
        .iter()
        .map(|f| {
            let mut t = f.targets.clone();
            t.sort();
            (f.name.clone(), t)
        })
        .collect();
    fixups.sort();
    for (n, t) in fixups {
        let _ = writeln!(s, " callfixup {n} targets={}", t.join(","));
    }
    let mut other: Vec<&str> = c
        .callother_fixups
        .iter()
        .map(|f| f.target_op.as_str())
        .collect();
    other.sort();
    other.dedup();
    for o in other {
        let _ = writeln!(s, " callotherfixup {o}");
    }
    let _ = writeln!(s, " contextat {code_space}");
    let mut lines = Vec::new();
    for r in &c.prefer_split {
        lines.push(format!(" prefersplit {r}"));
    }
    let mut ctx_sets = p.context.clone();
    ctx_sets.extend(c.context.iter().cloned());
    let mut tr_sets = p.tracked.clone();
    tr_sets.extend(c.tracked.iter().cloned());
    let (mut ctx, tracked) = context_at(&ctx_sets, &tr_sets, code_space, 0);
    if !fields.is_empty() {
        ctx = context_values(&ctx, fields);
    }
    for (n, v) in ctx.into_iter().filter(|c| c.1 != 0) {
        lines.push(format!(" context {n} {v:#x}"));
    }
    for (n, v) in tracked {
        lines.push(format!(" tracked {n} {v:#x}"));
    }
    lines.sort();
    for l in lines {
        s.push_str(&l);
        s.push('\n');
    }
    s
}
