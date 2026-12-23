//! A language's specification as JSON, for `repx languages --json` and the
//! workbench's `language` request: what its `.ldefs`, `.pspec` and one
//! compiler's `.cspec` say.

use super::cspec::{Cspec, Loc, Model, ParamList};
use super::ldefs::Language;
use super::pspec::Pspec;
use crate::Json;

fn s(v: impl Into<String>) -> Json {
    Json::str(v)
}

fn obj(f: Vec<(&str, Json)>) -> Json {
    Json::Object(f.into_iter().map(|(k, v)| (k.to_string(), v)).collect())
}

fn opt(v: Option<impl Into<String>>) -> Json {
    v.map_or(Json::Null, |x| Json::str(x))
}

fn num(v: Option<u32>) -> Json {
    v.map_or(Json::Null, |x| Json::U64(u64::from(x)))
}

fn locs(v: &[Loc]) -> Json {
    Json::Array(v.iter().map(|l| s(l.show(None))).collect())
}

/// One line of the language list: id, description and compilers.
pub fn summary(l: &Language) -> Json {
    obj(vec![
        ("id", s(&l.id)),
        ("processor", s(&l.processor)),
        ("endian", s(if l.big_endian { "big" } else { "little" })),
        ("size", Json::U64(u64::from(l.size))),
        ("variant", s(&l.variant)),
        ("description", s(&l.description)),
        ("deprecated", Json::Bool(l.deprecated)),
        (
            "compilers",
            Json::Array(
                l.compilers
                    .iter()
                    .map(|c| {
                        obj(vec![
                            ("id", s(&c.id)),
                            ("name", s(&c.name)),
                            ("spec", s(&c.spec)),
                        ])
                    })
                    .collect(),
            ),
        ),
    ])
}

fn params(p: &ParamList) -> Json {
    Json::Array(
        p.entries
            .iter()
            .map(|e| {
                obj(vec![
                    ("storage", s(&e.storage)),
                    ("location", s(e.loc.show(Some(e.maxsize)))),
                    ("min", Json::I64(e.minsize)),
                    ("max", Json::I64(e.maxsize)),
                    ("align", Json::I64(e.align)),
                    ("extension", s(&e.extension)),
                ])
            })
            .collect(),
    )
}

fn model(m: &Model) -> Json {
    obj(vec![
        ("name", s(&m.name)),
        ("extrapop", m.extrapop.map_or(s("unknown"), Json::I64)),
        ("this", Json::Bool(m.has_this)),
        ("input", params(&m.input)),
        ("output", params(&m.output)),
        ("unaffected", locs(&m.unaffected)),
        ("killedbycall", locs(&m.killed_by_call)),
        ("likelytrash", locs(&m.likely_trash)),
        ("returnaddress", locs(&m.return_address)),
    ])
}

/// A language with its processor specification and one compiler's.
pub fn language(l: &Language, compiler: &str, p: &Pspec, c: &Cspec) -> Json {
    let d = &c.data_org;
    let sets = |v: &[super::pspec::ContextSet]| {
        Json::Array(
            v.iter()
                .flat_map(|cs| {
                    cs.values.iter().map(move |(n, val, _)| {
                        obj(vec![
                            ("name", s(n)),
                            ("value", Json::U64(*val)),
                            ("space", s(&cs.range.space)),
                            ("first", cs.range.first.map_or(Json::Null, Json::U64)),
                            ("last", cs.range.last.map_or(Json::Null, Json::U64)),
                        ])
                    })
                })
                .collect(),
        )
    };
    obj(vec![
        ("language", summary(l)),
        ("compiler", s(compiler)),
        (
            "processor",
            obj(vec![
                ("spec", s(&l.processorspec)),
                ("programcounter", opt(p.program_counter.clone())),
                ("context", sets(&p.context)),
                ("tracked", sets(&p.tracked)),
                (
                    "registers",
                    Json::Array(
                        p.registers
                            .iter()
                            .map(|r| {
                                obj(vec![
                                    ("name", s(&r.name)),
                                    ("group", opt(r.group.clone())),
                                    ("hidden", Json::Bool(r.hidden)),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "volatile",
                    Json::Array(
                        p.volatile
                            .iter()
                            .map(|r| {
                                obj(vec![
                                    ("space", s(&r.space)),
                                    ("first", r.first.map_or(Json::Null, Json::U64)),
                                    ("last", r.last.map_or(Json::Null, Json::U64)),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "symbols",
                    Json::Array(
                        p.default_symbols
                            .iter()
                            .map(|y| obj(vec![("name", s(&y.name)), ("address", s(&y.address))]))
                            .collect(),
                    ),
                ),
                (
                    "segmented",
                    opt(p
                        .segmented_address
                        .as_ref()
                        .map(|x| format!("{} {}", x.0, x.1))),
                ),
            ]),
        ),
        (
            "compilerspec",
            obj(vec![
                (
                    "sizes",
                    obj(vec![
                        ("pointer", num(d.pointer_size)),
                        ("char", num(d.char_size)),
                        ("wchar", num(d.wchar_size)),
                        ("short", num(d.short_size)),
                        ("int", num(d.integer_size)),
                        ("long", num(d.long_size)),
                        ("longlong", num(d.long_long_size)),
                        ("float", num(d.float_size)),
                        ("double", num(d.double_size)),
                        ("longdouble", num(d.long_double_size)),
                    ]),
                ),
                (
                    "stackpointer",
                    opt(c.stack_pointer.as_ref().map(|x| x.register.clone())),
                ),
                (
                    "returnaddress",
                    opt(c.return_address.as_ref().map(|r| r.show(None))),
                ),
                ("default", opt(c.default_model.clone())),
                ("models", Json::Array(c.models.iter().map(model).collect())),
                (
                    "aliases",
                    Json::Array(
                        c.aliases
                            .iter()
                            .map(|(a, p)| obj(vec![("name", s(a)), ("model", s(p))]))
                            .collect(),
                    ),
                ),
                (
                    "callfixups",
                    Json::Array(
                        c.call_fixups
                            .iter()
                            .map(|f| {
                                obj(vec![
                                    ("name", s(&f.name)),
                                    ("targets", Json::Array(f.targets.iter().map(s).collect())),
                                    ("pcode", s(f.body.trim())),
                                ])
                            })
                            .collect(),
                    ),
                ),
                (
                    "callotherfixups",
                    Json::Array(
                        c.callother_fixups
                            .iter()
                            .map(|f| {
                                obj(vec![("op", s(&f.target_op)), ("pcode", s(f.body.trim()))])
                            })
                            .collect(),
                    ),
                ),
            ]),
        ),
    ])
}

/// A language and compiler by id (the language's first compiler when none
/// is named), as JSON.
pub fn by_id(id: &str, compiler: Option<&str>) -> Result<Json, String> {
    let l = super::language(id).ok_or_else(|| format!("no language {id:?}"))?;
    let c = match compiler {
        Some(c) => c.to_string(),
        None => l
            .compilers
            .first()
            .map(|c| c.id.clone())
            .ok_or_else(|| format!("{id} has no compiler"))?,
    };
    Ok(language(l, &c, &l.pspec()?, &l.cspec(&c)?))
}
