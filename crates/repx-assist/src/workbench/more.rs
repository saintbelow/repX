//! The workbench's requests for types, search, bookmarks, history, the call
//! tree, findings and export.

use super::{addr, hex, num, obj, text, Reply, Workbench};
use crate::project::Project;
use repx_core::analysis::{Analysis, RefKind};
use repx_core::image::Image;
use repx_core::types::{Type, Types};
use repx_core::{decompile, search, Json};
use std::collections::{BTreeMap, BTreeSet};

/// Edits that can be undone, at most.
const HISTORY: usize = 200;

/// What changed from one state of the project to the next, in a few words.
fn change(a: &Project, b: &Project) -> String {
    let named =
        |m: &BTreeMap<u64, String>, n: &BTreeMap<u64, String>, what: &str| -> Option<String> {
            let k = m.keys().chain(n.keys()).find(|k| m.get(k) != n.get(k))?;
            Some(match (m.get(k), n.get(k)) {
                (_, Some(v)) => format!("{what} 0x{k:x}: {v}"),
                (Some(_), None) => format!("{what} removed at 0x{k:x}"),
                _ => what.to_string(),
            })
        };
    named(&a.names, &b.names, "Named")
        .or_else(|| named(&a.comments, &b.comments, "Comment"))
        .or_else(|| named(&a.bookmarks, &b.bookmarks, "Bookmark"))
        .or_else(|| named(&a.signatures, &b.signatures, "Signature"))
        .or_else(|| named(&a.data, &b.data, "Type of data"))
        .or_else(|| named(&a.formats, &b.formats, "Constant shown as"))
        .or_else(|| (a.types != b.types).then(|| "Types declared or removed".to_string()))
        .or_else(|| (a.locals != b.locals).then(|| "A variable named or typed".to_string()))
        .or_else(|| (a.entries != b.entries).then(|| "A function made".to_string()))
        .or_else(|| super::edit::change(a, b))
        .unwrap_or_else(|| "Names and types taken from a file".to_string())
}

/// A number as `0x…` hex or decimal.
pub(super) fn number(s: &str) -> Option<u64> {
    let s = s.trim();
    let (neg, s) = s.strip_prefix('-').map_or((false, s), |r| (true, r));
    let v = match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        Some(h) => u64::from_str_radix(h, 16).ok()?,
        None => s.parse().ok()?,
    };
    Some(if neg { v.wrapping_neg() } else { v })
}

impl Workbench {
    /// Run an edit of the project; if it changed anything, it can be undone.
    pub(super) fn edit(&mut self, f: impl FnOnce(&mut Self) -> Reply) -> Reply {
        let before = self.project.clone();
        let r = f(self)?;
        if self.project != before {
            self.past.push(before);
            if self.past.len() > HISTORY {
                self.past.remove(0);
            }
            self.future.clear();
            self.edited = true;
        }
        Ok(r)
    }

    /// Undo or redo the last edit of names, comments, types or bookmarks.
    pub(super) fn history(&mut self, redo: bool) -> Reply {
        let (from, to) = if redo {
            (&mut self.future, &mut self.past)
        } else {
            (&mut self.past, &mut self.future)
        };
        let earlier = from.pop().ok_or(if redo {
            "there is nothing to redo"
        } else {
            "there is nothing to undo"
        })?;
        let now = std::mem::replace(&mut self.project, earlier);
        to.push(now.clone());
        self.project.path_from(&now);
        if self.project.shapes_differ(&now) {
            self.reanalyze(self.a.image.clone());
        } else {
            self.project.reapply(&mut self.a, &now);
        }
        self.edited = true;
        Ok(obj(vec![
            ("undo", num(self.past.len())),
            ("redo", num(self.future.len())),
        ]))
    }

    /// Analyze an image again, with the functions the analyst made, and put
    /// the project back on it.
    pub(super) fn reanalyze(&mut self, mut image: Image) {
        image.seeds = self.seeds.clone();
        for &e in &self.project.entries {
            if !image.seeds.contains(&e) {
                image.seeds.push(e);
            }
        }
        self.a = Analysis::run_with(image, &self.project.hints());
        crate::shape::shape(&mut self.a, &self.project);
        self.project.apply(&mut self.a);
    }

    pub(super) fn make_function(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        if !self.a.image.is_code(at) {
            return Err(format!("0x{at:x} isn't in code"));
        }
        if self.a.functions.contains_key(&at) {
            return Err(format!("a function already starts at 0x{at:x}"));
        }
        self.edit(|w| {
            w.project.entries.insert(at);
            w.reanalyze(w.a.image.clone());
            Ok(obj(vec![
                ("addr", hex(at)),
                ("name", Json::str(w.name(at))),
            ]))
        })
    }

    pub(super) fn bookmark(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        let note = text(r, "text").to_string();
        self.edit(|w| {
            w.project.bookmark(at, &note);
            Ok(obj(vec![("addr", hex(at))]))
        })
    }

    /// What each step of the undo history changed, oldest first, and what
    /// redo would bring back.
    pub(super) fn history_list(&self) -> Json {
        let mut states: Vec<&Project> = self.past.iter().collect();
        states.push(&self.project);
        let steps = states
            .windows(2)
            .map(|w| Json::str(change(w[0], w[1])))
            .collect();
        let mut ahead: Vec<&Project> = vec![&self.project];
        ahead.extend(self.future.iter().rev());
        let redo = ahead
            .windows(2)
            .map(|w| Json::str(change(w[0], w[1])))
            .collect();
        obj(vec![
            ("undo", Json::Array(steps)),
            ("redo", Json::Array(redo)),
        ])
    }

    /// What an instruction refers to.
    pub(super) fn xrefs_from(&self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        let f = self
            .a
            .function_at(at)
            .ok_or_else(|| format!("no function contains 0x{at:x}"))?;
        let whole = f.addr == at && r.get("whole").and_then(Json::as_bool).unwrap_or(false);
        let rows = f
            .refs
            .iter()
            .filter(|x| whole || x.from == at)
            .map(|x| {
                obj(vec![
                    ("addr", hex(x.to)),
                    ("from", hex(x.from)),
                    ("name", Json::str(self.place(x.to))),
                    ("kind", Json::str(x.kind.label())),
                ])
            })
            .collect();
        Ok(obj(vec![("addr", hex(at)), ("rows", Json::Array(rows))]))
    }

    /// Lines of pseudo-C that contain some text, over the first 2000
    /// functions (decompiling all of a large program takes a while).
    pub(super) fn search_pseudo(&self, q: &str, limit: usize) -> Vec<Json> {
        let want = q.trim().to_lowercase();
        let mut out = Vec::new();
        if want.is_empty() {
            return out;
        }
        for f in self
            .a
            .functions
            .values()
            .filter(|f| f.thunk.is_none())
            .take(2000)
        {
            let d = decompile::decompile(&self.a, f);
            for l in &d.lines {
                if l.text.to_lowercase().contains(&want) {
                    let at = l.addr.unwrap_or(f.addr);
                    out.push(obj(vec![
                        ("addr", hex(at)),
                        ("where", Json::str(self.place(at))),
                        ("text", Json::str(l.text.trim().to_string())),
                        ("code", Json::Bool(true)),
                    ]));
                    if out.len() >= limit {
                        return out;
                    }
                }
            }
        }
        out
    }

    /// The file as a whole: what it is, and its hashes.
    pub(super) fn file_info(&self) -> Json {
        let ins = repx_core::inspect(&self.file);
        let im = &self.a.image;
        let code: u64 = im.regions.iter().filter(|g| g.code).map(|g| g.size).sum();
        obj(vec![
            ("title", Json::str(self.title.clone())),
            ("size", num(self.file.len())),
            ("format", Json::str(im.program.format.to_string())),
            ("arch", Json::str(im.arch().to_string())),
            ("entry", im.entry.map_or(Json::Null, hex)),
            ("base", im.program.image_base.map_or(Json::Null, hex)),
            ("sections", num(im.program.sections.len())),
            ("symbols", num(im.program.symbols.len())),
            ("libraries", num(im.program.libraries.len())),
            ("functions", num(self.a.functions.len())),
            ("code", Json::U64(code)),
            (
                "entropy",
                Json::F64((ins.triage.entropy * 1000.0).round() / 1000.0),
            ),
            ("md5", Json::str(repx_core::hash::md5(&self.file))),
            ("sha1", Json::str(repx_core::hash::sha1(&self.file))),
            ("sha256", Json::str(repx_core::hash::sha256(&self.file))),
            (
                "crc32",
                Json::str(format!("{:08x}", repx_core::container::crc32(&self.file))),
            ),
            ("fnv", Json::str(format!("0x{:016x}", self.hash))),
        ])
    }

    /// The call graph, or one function's flow graph, as DOT or GraphML.
    pub(super) fn export_graph(&self, what: &str, r: &Json) -> Result<(String, String), String> {
        let stem = self
            .title
            .rsplit(['/', '\\', '!'])
            .next()
            .unwrap_or("program")
            .to_string();
        match what {
            "calls-dot" | "calls-graphml" => {
                let g = repx_core::analysis::call_graph(&self.a, None, u32::MAX, 20_000);
                Ok(if what == "calls-dot" {
                    (format!("{stem}.calls.dot"), g.to_dot())
                } else {
                    (format!("{stem}.calls.graphml"), g.to_graphml())
                })
            }
            _ => {
                let at = addr(r, "addr")?;
                let f = self
                    .a
                    .function_at(at)
                    .ok_or_else(|| format!("no function contains 0x{at:x}"))?;
                let mut g = repx_core::ir::Cfg::new(f.name.clone());
                let ids: std::collections::HashMap<u64, _> = f
                    .blocks
                    .iter()
                    .map(|b| (b.start, g.add_block(b.start)))
                    .collect();
                for b in &f.blocks {
                    for i in self.a.insns(b) {
                        g.push_instruction(ids[&b.start], format!("{:x}  {i}", i.addr));
                    }
                    for (t, k) in &b.succ {
                        if let Some(t) = ids.get(t) {
                            g.connect(ids[&b.start], *t, *k);
                        }
                    }
                }
                Ok((format!("{}.cfg.dot", f.name), g.to_dot()))
            }
        }
    }

    /// Where an address is, for lists: `main+0x14`, or its region.
    pub(super) fn place(&self, at: u64) -> String {
        if let Some(f) = self.owner(at) {
            return if f.addr == at {
                f.name.clone()
            } else {
                format!("{}+0x{:x}", f.name, at - f.addr)
            };
        }
        if let Some(n) = self.a.name_of(at) {
            return n.to_string();
        }
        self.a.image.region(at).map_or_else(
            || format!("0x{at:x}"),
            |g| format!("{}+0x{:x}", g.name, at - g.va),
        )
    }

    /// The lists beyond functions, strings and imports.
    pub(super) fn more_list(&self, what: &str, keep: &dyn Fn(&str) -> bool) -> Option<Vec<Json>> {
        let im = &self.a.image;
        let row = |a: u64, name: String, more: Vec<(&str, Json)>| {
            let mut v = vec![("addr", hex(a)), ("name", Json::str(name))];
            v.extend(more);
            obj(v)
        };
        Some(match what {
            "exports" => {
                // By the image's addresses: in an object file a symbol's
                // value is only an offset into its section.
                let fmt = im.program.format;
                let global: BTreeSet<String> = im
                    .program
                    .symbols
                    .iter()
                    .filter(|s| s.global && s.defined)
                    .map(|s| repx_core::image::plain_name(fmt, &s.name).to_string())
                    .collect();
                im.names
                    .iter()
                    .filter(|(_, n)| global.contains(n.as_str()) && keep(n))
                    .map(|(&a, n)| {
                        let refs = num(self.a.xrefs_to(a).len());
                        row(
                            a,
                            n.clone(),
                            vec![("refs", refs), ("code", Json::Bool(im.is_code(a)))],
                        )
                    })
                    .collect()
            }
            "sections" => im
                .program
                .sections
                .iter()
                .filter(|s| keep(&s.name))
                .map(|s| {
                    row(
                        s.addr,
                        s.name.clone(),
                        vec![
                            ("size", Json::U64(s.size)),
                            ("kind", Json::str(s.kind.clone())),
                            ("perms", Json::str(s.perms.to_string())),
                        ],
                    )
                })
                .collect(),
            "symbols" => im
                .names
                .iter()
                .filter(|(_, n)| keep(n))
                .map(|(&a, n)| row(a, n.clone(), vec![("code", Json::Bool(im.is_code(a)))]))
                .collect(),
            "bookmarks" | "comments" => {
                let m = if what == "bookmarks" {
                    &self.project.bookmarks
                } else {
                    &self.project.comments
                };
                m.iter()
                    .filter(|(a, t)| keep(t) || keep(&self.place(**a)))
                    .map(|(&a, t)| row(a, t.clone(), vec![("where", Json::str(self.place(a)))]))
                    .collect()
            }
            "names" | "data" => self.named_list(what, keep),
            _ => return self.views_list(what, keep),
        })
    }

    /// `{"do":"search","what":"bytes|text|value|insn","q":"…"}`.
    pub(super) fn search(&self, r: &Json) -> Reply {
        let q = text(r, "q");
        let wanted = r
            .get("limit")
            .and_then(Json::as_u64)
            .unwrap_or(500)
            .min(5000) as usize;
        // Within a selection, look further, then keep what lies inside.
        let picked = super::select::ranges_of(r, "ranges");
        let ranged = r.get("from").is_some() || r.get("to").is_some() || !picked.is_empty();
        let limit = if ranged { 100_000 } else { wanted };
        let im = &self.a.image;
        let preview = |a: u64, n: usize| -> String {
            let b = im.bytes(a);
            b[..b.len().min(n)]
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<Vec<_>>()
                .join(" ")
        };
        let hit = |a: u64, what: String| {
            obj(vec![
                ("addr", hex(a)),
                ("where", Json::str(self.place(a))),
                ("text", Json::str(what)),
                ("code", Json::Bool(im.is_code(a))),
            ])
        };
        let rows: Vec<Json> = match text(r, "what") {
            "bytes" => {
                let p = search::Pattern::parse(q)?;
                search::bytes(im, &p, limit)
                    .into_iter()
                    .map(|a| hit(a, preview(a, p.len().max(8))))
                    .collect()
            }
            "text" => {
                let case = matches!(r.get("case"), Some(Json::Bool(true)));
                search::text(im, q, !case, limit)
                    .into_iter()
                    .map(|(a, wide)| {
                        let s = if wide {
                            let b = im.bytes(a);
                            let units: Vec<u16> = b
                                .chunks_exact(2)
                                .take(80)
                                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                                .take_while(|&u| u != 0)
                                .collect();
                            format!("L{:?}", String::from_utf16_lossy(&units))
                        } else {
                            im.string(a)
                                .map_or_else(|| preview(a, 16), |s| format!("{s:?}"))
                        };
                        hit(a, s)
                    })
                    .collect()
            }
            "value" => {
                let v = number(q).ok_or_else(|| format!("{q:?} isn't a number"))?;
                let mut out: Vec<Json> = Vec::new();
                // In instructions first: where a constant is used.
                'f: for f in self.a.functions.values() {
                    for b in &f.blocks {
                        for i in self.a.insns(b) {
                            let hit_here = i.ops.iter().any(|o| match o {
                                repx_core::disasm::Operand::Imm(x)
                                | repx_core::disasm::Operand::Dec(x) => *x as u64 == v,
                                repx_core::disasm::Operand::Mem(m) => {
                                    m.disp as u64 == v && v > 0xff
                                }
                                _ => false,
                            });
                            if hit_here {
                                out.push(hit(i.addr, i.to_string()));
                                if out.len() >= limit {
                                    break 'f;
                                }
                            }
                        }
                    }
                }
                for (a, w) in search::value(im, v, limit.saturating_sub(out.len())) {
                    if !im.is_code(a) {
                        out.push(hit(a, format!("{w}-byte value")));
                    }
                }
                out
            }
            "insn" => {
                let want = q.trim().to_lowercase();
                if want.is_empty() {
                    return Err("search for some text, such as `call` or `xor eax`".into());
                }
                let mut out = Vec::new();
                'g: for f in self.a.functions.values() {
                    for b in &f.blocks {
                        for i in self.a.insns(b) {
                            let s = i.to_string();
                            let shown = match self.a.comment(f, &i) {
                                Some(c) => format!("{s}  ; {c}"),
                                None => s,
                            };
                            if shown.to_lowercase().contains(&want) {
                                out.push(hit(i.addr, shown));
                                if out.len() >= limit {
                                    break 'g;
                                }
                            }
                        }
                    }
                }
                out
            }
            "pseudo" => self.search_pseudo(q, limit),
            w => self.search_more(w, r, limit)?,
        };
        // Within a selection, as Ghidra's Search ▸ Selection does.
        let within = |k: &str| r.get(k).map(|_| addr(r, k)).transpose();
        let rows = match (within("from")?, within("to")?) {
            (None, None) => rows,
            (from, to) => rows
                .into_iter()
                .filter(|h| {
                    let a = addr(h, "addr").unwrap_or(0);
                    from.map_or(true, |f| a >= f) && to.map_or(true, |t| a < t)
                })
                .collect(),
        };
        // A selection of several pieces: `"ranges":[["0x1000","0x1010"],…]`.
        let rows: Vec<Json> = if r.get("ranges").is_some() {
            rows.into_iter()
                .filter(|h| {
                    let a = addr(h, "addr").unwrap_or(0);
                    super::select::overlaps(&picked, a, a.saturating_add(1))
                })
                .collect()
        } else {
            rows
        };
        let full = rows.len() >= wanted;
        let rows: Vec<Json> = rows.into_iter().take(wanted).collect();
        Ok(obj(vec![
            ("rows", Json::Array(rows)),
            ("more", Json::Bool(full)),
        ]))
    }

    /// Who calls a function, and whom it calls.
    pub(super) fn calls(&self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        let f = self
            .a
            .functions
            .get(&at)
            .or_else(|| self.a.function_at(at))
            .ok_or_else(|| format!("no function contains 0x{at:x}"))?;
        let call = |k: RefKind| matches!(k, RefKind::Call | RefKind::TailCall);
        let mut callers: BTreeMap<u64, usize> = BTreeMap::new();
        for x in self.a.xrefs_to(f.addr).iter().filter(|x| call(x.kind)) {
            *callers.entry(x.func).or_default() += 1;
        }
        let mut callees: BTreeMap<u64, usize> = BTreeMap::new();
        for x in f.refs.iter().filter(|x| call(x.kind)) {
            *callees.entry(x.to).or_default() += 1;
        }
        let rows = |m: BTreeMap<u64, usize>| {
            Json::Array(
                m.into_iter()
                    .map(|(a, n)| {
                        let leaf = self
                            .a
                            .functions
                            .get(&a)
                            .map_or(true, |g| !g.refs.iter().any(|x| call(x.kind)));
                        obj(vec![
                            ("addr", hex(a)),
                            ("name", Json::str(self.name(a))),
                            ("times", num(n)),
                            ("leaf", Json::Bool(leaf)),
                            ("import", Json::Bool(self.a.image.imports.contains_key(&a))),
                        ])
                    })
                    .collect(),
            )
        };
        Ok(obj(vec![
            ("addr", hex(f.addr)),
            ("name", Json::str(f.name.clone())),
            ("callers", rows(callers)),
            ("callees", rows(callees)),
        ]))
    }

    // ---- types ----

    pub(super) fn types(&self) -> Json {
        let lib = &self.a.types.lib;
        let from_libraries = &self.a.types.library.names;
        let (mine, theirs): (Vec<_>, Vec<_>) = lib
            .names()
            .into_iter()
            .partition(|(_, n)| !from_libraries.contains(n));
        let library = theirs
            .into_iter()
            .map(|(k, n)| obj(vec![("kind", Json::str(k)), ("name", Json::str(n))]))
            .collect();
        let names = mine
            .into_iter()
            .map(|(k, n)| {
                let ty = match k {
                    "struct" | "union" | "enum" => lib.tag(&n),
                    "typedef" => Some(repx_core::types::Type::Typedef(n.clone())),
                    _ => None,
                };
                let size = ty.and_then(|t| lib.size_of(&t));
                obj(vec![
                    ("kind", Json::str(k)),
                    ("name", Json::str(n)),
                    ("size", size.map_or(Json::Null, Json::U64)),
                ])
            })
            .collect();
        let sigs = self
            .project
            .signatures
            .iter()
            .map(|(a, s)| obj(vec![("addr", hex(*a)), ("text", Json::str(s.clone()))]))
            .collect();
        let data = self
            .project
            .data
            .iter()
            .map(|(a, s)| {
                obj(vec![
                    ("addr", hex(*a)),
                    ("name", Json::str(self.name(*a))),
                    ("type", Json::str(s.clone())),
                ])
            })
            .collect();
        obj(vec![
            ("target", Json::str(lib.target.name)),
            ("c", Json::str(self.project.types.clone())),
            ("declared", Json::Array(names)),
            ("library", Json::Array(library)),
            ("signatures", Json::Array(sigs)),
            ("globals", Json::Array(data)),
        ])
    }

    pub(super) fn declare(&mut self, r: &Json) -> Reply {
        let c = text(r, "c").to_string();
        self.edit(|w| {
            let d = w.project.declare(&mut w.a, &c);
            Ok(obj(vec![
                (
                    "added",
                    Json::Array(d.added.into_iter().map(Json::str).collect()),
                ),
                (
                    "problems",
                    Json::Array(
                        d.problems
                            .iter()
                            .map(|p| Json::str(format!("line {}: {}", p.line, p.text)))
                            .collect(),
                    ),
                ),
                ("includes", num(d.includes)),
            ]))
        })
    }

    pub(super) fn undeclare(&mut self, r: &Json) -> Reply {
        let name = text(r, "name").to_string();
        self.edit(|w| {
            w.project.undeclare(&mut w.a, &name)?;
            Ok(obj(vec![]))
        })
    }

    pub(super) fn describe(&self, r: &Json) -> Reply {
        let name = text(r, "name");
        self.a
            .types
            .lib
            .describe(name)
            .map(|d| obj(vec![("text", Json::str(d))]))
            .ok_or_else(|| format!("nothing called {name} is declared"))
    }

    pub(super) fn signature(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        if !self.a.functions.contains_key(&at) {
            return Err(format!("no function starts at 0x{at:x}"));
        }
        let t = text(r, "text").to_string();
        self.edit(|w| {
            w.project.sign(&mut w.a, at, &t)?;
            Ok(obj(vec![(
                "text",
                w.project
                    .signatures
                    .get(&at)
                    .map_or(Json::Null, |s| Json::str(s.clone())),
            )]))
        })
    }

    pub(super) fn local(&mut self, r: &Json) -> Reply {
        let f = addr(r, "func")?;
        if !self.a.functions.contains_key(&f) {
            return Err(format!("no function starts at 0x{f:x}"));
        }
        let (var, name, ty) = (
            text(r, "var").to_string(),
            r.get("name").and_then(Json::as_str).map(str::to_string),
            r.get("type").and_then(Json::as_str).map(str::to_string),
        );
        self.edit(|w| {
            let old = w
                .project
                .locals
                .get(&f)
                .and_then(|m| m.get(&var))
                .cloned()
                .unwrap_or_default();
            w.project.local(
                &mut w.a,
                f,
                &var,
                name.as_deref().unwrap_or(&old.name),
                ty.as_deref().unwrap_or(&old.ty),
            )?;
            Ok(obj(vec![]))
        })
    }

    /// Type a global, or with no type, read what it holds.
    pub(super) fn data(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        if self.a.image.region(at).is_none() {
            return Err(format!("nothing is mapped at 0x{at:x}"));
        }
        if let Some(t) = r.get("type").and_then(Json::as_str) {
            let t = t.to_string();
            self.edit(|w| w.project.data(&mut w.a, at, &t).map(|()| obj(vec![])))?;
        }
        let lib = &self.a.types.lib;
        let name = self.name(at);
        let ty = self
            .a
            .types
            .data
            .get(&at)
            .cloned()
            .or_else(|| lib.variable(&name).cloned());
        let Some(ty) = ty else {
            return Ok(obj(vec![("addr", hex(at)), ("name", Json::str(name))]));
        };
        let size = lib.size_of(&ty).unwrap_or(0) as usize;
        let mut bytes = self.a.image.bytes(at)[..].to_vec();
        bytes.resize(size, 0);
        bytes.truncate(size);
        Ok(obj(vec![
            ("addr", hex(at)),
            ("name", Json::str(name.clone())),
            ("type", Json::str(lib.name(&ty))),
            ("size", num(size)),
            ("decl", Json::str(lib.declarator(&ty, &name))),
            ("value", Json::str(lib.format_value(&ty, &bytes))),
        ]))
    }

    // ---- what stands out ----

    pub(super) fn findings(&self) -> Json {
        let ins = repx_core::inspect(&self.file);
        let found = crate::findings::analyze(&ins, &repx_core::strings::extract(&self.file, 5));
        let ident = repx_core::ident::identify(&self.file, &ins);
        obj(vec![
            (
                "findings",
                Json::Array(found.iter().map(|f| f.to_json()).collect()),
            ),
            ("identify", ident.to_json()),
            (
                "entropy",
                Json::F64((ins.triage.entropy * 1000.0).round() / 1000.0),
            ),
        ])
    }

    // ---- export ----

    /// `{"do":"export","what":"c|asm|map|names"}`: a whole-program file.
    pub(super) fn export_text(&self, r: &Json) -> Reply {
        let stem = self
            .title
            .rsplit(['/', '\\', '!'])
            .next()
            .unwrap_or("program")
            .to_string();
        let limit = r.get("limit").and_then(Json::as_u64).unwrap_or(5000) as usize;
        let real = || {
            self.a
                .functions
                .values()
                .filter(|f| f.thunk.is_none())
                .take(limit)
        };
        let (name, body) = match text(r, "what") {
            "c" => {
                let mut s = format!(
                    "// {stem}: pseudo-C from repX {}. It reads like C; it is not meant to be compiled whole.\n\n",
                    env!("CARGO_PKG_VERSION")
                );
                let types = self.a.types.lib.to_c();
                if !types.is_empty() {
                    s.push_str(&types);
                    s.push('\n');
                }
                for f in real() {
                    let d = decompile::decompile(&self.a, f);
                    s.push_str(&format!("// 0x{:x}\n", f.addr));
                    for n in &d.notes {
                        s.push_str(&format!("// note: {n}\n"));
                    }
                    s.push_str(&d.text());
                    s.push('\n');
                }
                (format!("{stem}.c"), s)
            }
            "asm" => {
                let mut s = format!(
                    "; {stem}: listing from repX {}\n",
                    env!("CARGO_PKG_VERSION")
                );
                for f in real() {
                    s.push_str(&format!("\n{}:\t\t; 0x{:x}\n", f.name, f.addr));
                    for b in &f.blocks {
                        if b.start != f.addr {
                            s.push_str(&format!("loc_{:x}:\n", b.start));
                        }
                        for i in self.a.insns(b) {
                            let mut line = format!("  {:>12x}  {}", i.addr, i);
                            if let Some(c) = self.a.comment(f, &i) {
                                line.push_str(&format!("\t; {c}"));
                            }
                            if let Some(c) = self.project.comments.get(&i.addr) {
                                line.push_str(&format!("\t; {c}"));
                            }
                            s.push_str(&line);
                            s.push('\n');
                        }
                    }
                }
                (format!("{stem}.asm"), s)
            }
            "map" => {
                let mut rows: BTreeMap<u64, String> = self.a.image.names.clone();
                for f in self.a.functions.values() {
                    rows.insert(f.addr, f.name.clone());
                }
                let s = rows
                    .iter()
                    .map(|(a, n)| format!("{a:016x} {n}\n"))
                    .collect::<String>();
                (format!("{stem}.map"), s)
            }
            "names" => (
                format!("{stem}.repx.json"),
                self.project.to_json().to_string_pretty(2),
            ),
            w @ ("calls-dot" | "calls-graphml" | "cfg-dot") => self.export_graph(w, r)?,
            "dif" => (format!("{stem}.dif"), self.dif()),
            w @ ("idc" | "ghidra" | "x64dbg" | "r2" | "csv" | "html" | "sarif") => self.export_interop(w)?,
            w => {
                return Err(format!(
                    "can't export {w:?}: c, asm, map, names, calls-dot, calls-graphml, cfg-dot, dif, idc, ghidra, x64dbg, r2, csv, html or sarif"
                ))
            }
        };
        Ok(obj(vec![
            ("name", Json::str(name)),
            ("text", Json::str(body)),
        ]))
    }

    /// Take names, comments, types and bookmarks from an exported project.
    pub(super) fn import_names(&mut self, r: &Json) -> Reply {
        let theirs = Project::from_json(text(r, "text")).ok_or("that isn't a repX project file")?;
        self.edit(|w| {
            let before = w.project.clone();
            let mut p = theirs;
            p.path_from(&before);
            w.project = p;
            if w.project.shapes_differ(&before) {
                w.reanalyze(w.a.image.clone());
            } else {
                w.project.reapply(&mut w.a, &before);
            }
            Ok(obj(vec![
                ("names", num(w.project.names.len())),
                ("comments", num(w.project.comments.len())),
            ]))
        })
    }
}

// ---- defining data, and editing structures and enums ----

impl Workbench {
    /// `{"do":"operand","addr":…,"as":"dec"}`: show the instruction's
    /// constant another way (see [`crate::operand`]); an empty `as` shows it
    /// as found.
    pub(super) fn operand(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        let how = text(r, "as").trim().to_string();
        let f = self
            .a
            .function_at(at)
            .ok_or_else(|| format!("0x{at:x} isn't code in a function"))?;
        let ins = f
            .blocks
            .iter()
            .flat_map(|b| self.a.insns(b))
            .find(|i| i.addr == at)
            .ok_or_else(|| format!("no instruction starts at 0x{at:x}"))?;
        let shown = ins.to_string();
        let ops = shown.split_once(' ').map_or("", |x| x.1).to_string();
        let now = if how.is_empty() {
            ops
        } else if how == "stack" {
            // K: the frame slot the memory operand is.
            let f = f.clone();
            let name = self
                .stack_names(&f)
                .remove(&at)
                .ok_or("this instruction uses no variable on the stack")?;
            match ops.find(']') {
                Some(c) => format!("{} {{{name}}}{}", &ops[..c], &ops[c..]),
                None => ops,
            }
        } else {
            self.with_ctx(|c| crate::operand::show_in(&ops, &how, c))?
        };
        self.edit(|w| {
            if how.is_empty() {
                w.project.formats.remove(&at);
            } else {
                w.project.formats.insert(at, how.clone());
            }
            Ok(obj(vec![]))
        })?;
        Ok(obj(vec![("addr", hex(at)), ("ops", Json::str(now))]))
    }

    /// `{"do":"make-string","addr":…,"wide":false}`: type the C string there
    /// as an array of its characters and the terminator, as IDA's A does.
    pub(super) fn make_string(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        if self.a.image.region(at).is_none() {
            return Err(format!("nothing is mapped at 0x{at:x}"));
        }
        if text(r, "kind") == "pascal" {
            return self.make_pascal(at);
        }
        let wide = matches!(r.get("wide"), Some(Json::Bool(true)));
        let unit = if wide { 2 } else { 1 };
        let b = self.a.image.bytes(at);
        let mut n = 0;
        loop {
            let Some(c) = b.get(n * unit..(n + 1) * unit) else {
                return Err(format!("no string ends after 0x{at:x}"));
            };
            if c.iter().all(|x| *x == 0) {
                break;
            }
            n += 1;
            if n > 65_536 {
                return Err(format!("no string ends within 64 KiB of 0x{at:x}"));
            }
        }
        let ty = format!("{}[{}]", if wide { "char16_t" } else { "char" }, n + 1);
        self.edit(|w| w.project.data(&mut w.a, at, &ty).map(|()| obj(vec![])))?;
        self.data(&obj(vec![("addr", hex(at))]))
    }

    /// The type and value of a typed global, shortened for a list.
    fn value_of(&self, a: u64) -> Option<(String, String)> {
        let lib = &self.a.types.lib;
        let ty = self.a.types.data.get(&a)?;
        let size = lib.size_of(ty).unwrap_or(0).min(4096) as usize;
        let mut bytes = self.a.image.bytes(a)[..].to_vec();
        bytes.resize(size, 0);
        let mut v = lib.format_value(ty, &bytes);
        if v.chars().count() > 120 {
            v = v.chars().take(117).collect::<String>() + "…";
        }
        Some((lib.name(ty), v))
    }

    /// Names and typed data, for the lists.
    pub(super) fn named_list(&self, what: &str, keep: &dyn Fn(&str) -> bool) -> Vec<Json> {
        let im = &self.a.image;
        let row = |a: u64, name: String, more: Vec<(&str, Json)>| {
            let mut v = vec![("addr", hex(a)), ("name", Json::str(name))];
            v.extend(more);
            obj(v)
        };
        if what == "data" {
            return self
                .project
                .data
                .keys()
                .filter_map(|&a| {
                    let (ty, v) = self.value_of(a)?;
                    let name = self.name(a);
                    (keep(&name) || keep(&ty) || keep(&v)).then(|| {
                        row(
                            a,
                            name,
                            vec![("type", Json::str(ty)), ("value", Json::str(v))],
                        )
                    })
                })
                .collect();
        }
        // Every name, as IDA's Names window has them: what the file names,
        // imports, functions, and what the analyst named.
        let code = |a: u64| if im.is_code(a) { "code" } else { "data" };
        let mut all: BTreeMap<u64, (String, &str)> = BTreeMap::new();
        for (&a, n) in &im.names {
            all.insert(a, (n.clone(), code(a)));
        }
        for (&a, n) in &im.imports {
            all.insert(a, (n.clone(), "import"));
        }
        for f in self.a.functions.values() {
            if f.named || self.project.names.contains_key(&f.addr) {
                all.insert(f.addr, (f.name.clone(), "function"));
            }
        }
        for &a in self.project.data.keys() {
            all.entry(a).or_insert_with(|| (self.name(a), "data"));
        }
        for (&a, n) in &self.project.names {
            all.entry(a).or_insert_with(|| (n.clone(), code(a))).0 = n.clone();
        }
        all.into_iter()
            .filter(|(_, (n, _))| keep(n))
            .map(|(a, (n, k))| row(a, n, vec![("kind", Json::str(k))]))
            .collect()
    }

    /// `{"do":"type-info","name":"struct conn"}`: a structure's or union's
    /// fields where they lie, or an enum's members.
    pub(super) fn type_info(&self, r: &Json) -> Reply {
        let name = text(r, "name").trim();
        let lib = &self.a.types.lib;
        let t = lib.parse_type(name)?;
        match lib.resolve(&t) {
            Type::Record(i) => {
                let rec = &lib.records[*i];
                let lay = lib.layout(*i).cloned().unwrap_or_default();
                let fields = rec
                    .fields
                    .iter()
                    .enumerate()
                    .map(|(k, f)| {
                        let p = lay.fields.get(k).copied().unwrap_or_default();
                        let mut v = vec![
                            ("name", Json::str(f.name.clone().unwrap_or_default())),
                            ("type", Json::str(lib.name(&f.ty))),
                            ("offset", Json::U64(p.offset())),
                            ("size", Json::U64(p.size)),
                        ];
                        if let Some(b) = p.bits {
                            v.push(("bits", Json::U64(u64::from(b))));
                            v.push(("bit", Json::U64(p.bit % 8)));
                        }
                        obj(v)
                    })
                    .collect();
                Ok(obj(vec![
                    (
                        "kind",
                        Json::str(if rec.union { "union" } else { "struct" }),
                    ),
                    ("name", Json::str(lib.name(&t))),
                    ("size", Json::U64(lay.size)),
                    ("align", Json::U64(lay.align)),
                    ("complete", Json::Bool(rec.complete)),
                    ("fields", Json::Array(fields)),
                ]))
            }
            Type::Enum(i) => {
                let e = &lib.enums[*i];
                let values = e
                    .values
                    .iter()
                    .map(|(n, v)| {
                        obj(vec![
                            ("name", Json::str(n.clone())),
                            ("value", Json::I64(*v)),
                        ])
                    })
                    .collect();
                Ok(obj(vec![
                    ("kind", Json::str("enum")),
                    ("flags", Json::Bool(e.flags)),
                    ("name", Json::str(lib.name(&t))),
                    ("size", Json::U64(lib.size_of(&t).unwrap_or(0))),
                    ("values", Json::Array(values)),
                ]))
            }
            _ => Err(format!("{name} isn't a structure, union or enum")),
        }
    }

    /// `{"do":"type-edit","name":"struct conn","op":…}`: change one field of a
    /// structure or one member of an enum, and declare it again. For
    /// structures: `add` (type, field), `rename` (index, to), `retype`
    /// (index, type), `remove` (index), `up` and `down` (index). For enums:
    /// `add` (member, value), `rename` (index, to), `value` (index, value),
    /// `remove` (index).
    pub(super) fn type_edit(&mut self, r: &Json) -> Reply {
        let name = text(r, "name").trim().to_string();
        let c = {
            let lib = &self.a.types.lib;
            let t = lib.parse_type(&name)?;
            match lib.resolve(&t) {
                Type::Record(i) => record_c(lib, *i, r)?,
                Type::Enum(i) => enum_c(lib, *i, r)?,
                _ => return Err(format!("{name} isn't a structure, union or enum")),
            }
        };
        // Try it on a copy first, so a mistake changes nothing.
        let mut scratch = self.a.types.lib.clone();
        if let Some(p) = scratch.declare(&c).problems.first() {
            return Err(p.text.clone());
        }
        self.edit(|w| {
            w.project.declare(&mut w.a, &c);
            Ok(obj(vec![]))
        })?;
        self.type_info(&obj(vec![("name", Json::str(name))]))
    }
}

fn index(r: &Json, len: usize) -> Result<usize, String> {
    let i = r
        .get("index")
        .and_then(Json::as_u64)
        .ok_or("which one? give an index")? as usize;
    if i >= len {
        return Err(format!("there is no member {i}"));
    }
    Ok(i)
}

fn new_name(r: &Json, key: &str) -> Result<String, String> {
    let n = text(r, key).trim().to_string();
    if !crate::project::valid_name(&n) {
        return Err(format!("{n:?} can't be a name: use letters, digits and _"));
    }
    Ok(n)
}

/// A structure or union as C, with one edit made.
fn record_c(lib: &Types, i: usize, r: &Json) -> Result<String, String> {
    let rec = &lib.records[i];
    let tag = rec
        .name
        .clone()
        .ok_or("a structure without a tag is edited as C, with Declare types")?;
    struct F {
        name: Option<String>,
        ty: Type,
        bits: Option<u32>,
        aligned: u32,
        packed: bool,
    }
    let mut fields: Vec<F> = rec
        .fields
        .iter()
        .map(|f| F {
            name: f.name.clone(),
            ty: f.ty.clone(),
            bits: f.bits,
            aligned: f.aligned,
            packed: f.packed,
        })
        .collect();
    if fields.iter().any(|f| f.name.is_none() && f.bits.is_none()) {
        return Err(format!(
            "{tag} has an anonymous member, so it is edited as C, with Declare types"
        ));
    }
    let n = fields.len();
    match text(r, "op") {
        "add" => {
            let ty = lib.parse_type(text(r, "type"))?;
            let field = new_name(r, "field")?;
            if fields.iter().any(|f| f.name.as_deref() == Some(&field)) {
                return Err(format!("{tag} already has a field called {field}"));
            }
            let f = F {
                name: Some(field),
                ty,
                bits: None,
                aligned: 0,
                packed: false,
            };
            match r.get("index").and_then(Json::as_u64) {
                Some(k) if (k as usize) <= n => fields.insert(k as usize, f),
                _ => fields.push(f),
            }
        }
        "rename" => {
            let k = index(r, n)?;
            fields[k].name = Some(new_name(r, "to")?);
        }
        "retype" => {
            let k = index(r, n)?;
            fields[k].ty = lib.parse_type(text(r, "type"))?;
        }
        "remove" => {
            let k = index(r, n)?;
            if n == 1 {
                return Err(format!("{tag} needs a field; remove the type instead"));
            }
            fields.remove(k);
        }
        "up" | "down" => {
            let k = index(r, n)?;
            let to = if text(r, "op") == "up" {
                k.checked_sub(1)
            } else {
                Some(k + 1)
            };
            match to {
                Some(j) if j < n => fields.swap(k, j),
                _ => return Err("it can't move further".into()),
            }
        }
        op => return Err(format!("{op:?} isn't an edit of a structure")),
    }
    let mut c = String::new();
    if rec.pack != 0 {
        c.push_str(&format!("#pragma pack(push, {})\n", rec.pack));
    }
    c.push_str(&format!(
        "{} {tag} {{\n",
        if rec.union { "union" } else { "struct" }
    ));
    for f in &fields {
        c.push_str("    ");
        c.push_str(&lib.declarator(&f.ty, f.name.as_deref().unwrap_or("")));
        if let Some(b) = f.bits {
            c.push_str(&format!(" : {b}"));
        }
        if f.aligned != 0 {
            c.push_str(&format!(" __attribute__((aligned({})))", f.aligned));
        }
        if f.packed {
            c.push_str(" __attribute__((packed))");
        }
        c.push_str(";\n");
    }
    c.push('}');
    if rec.packed {
        c.push_str(" __attribute__((packed))");
    }
    if rec.aligned != 0 {
        c.push_str(&format!(" __attribute__((aligned({})))", rec.aligned));
    }
    c.push_str(";\n");
    if rec.pack != 0 {
        c.push_str("#pragma pack(pop)\n");
    }
    Ok(c)
}

/// An enum as C, with one edit made.
fn enum_c(lib: &Types, i: usize, r: &Json) -> Result<String, String> {
    let e = &lib.enums[i];
    let tag = e
        .name
        .clone()
        .ok_or("an enum without a tag is edited as C, with Declare types")?;
    let mut values = e.values.clone();
    let mut flags = e.flags;
    let n = values.len();
    let value = |r: &Json| -> Result<i64, String> {
        let t = text(r, "value").trim();
        let neg = t.starts_with('-');
        let t = t.trim_start_matches('-');
        let v = match t.strip_prefix("0x") {
            Some(h) => i64::from_str_radix(h, 16),
            None => t.parse(),
        }
        .map_err(|_| format!("{t:?} isn't a number"))?;
        Ok(if neg { -v } else { v })
    };
    match text(r, "op") {
        "add" => {
            let m = new_name(r, "member")?;
            if lib.constant(&m).is_some() {
                return Err(format!("{m} is already a member of an enum"));
            }
            let v = if text(r, "value").trim().is_empty() {
                values.last().map_or(0, |l| l.1 + 1)
            } else {
                value(r)?
            };
            values.push((m, v));
        }
        "rename" => {
            let k = index(r, n)?;
            values[k].0 = new_name(r, "to")?;
        }
        "value" => {
            let k = index(r, n)?;
            values[k].1 = value(r)?;
        }
        "remove" => {
            let k = index(r, n)?;
            if n == 1 {
                return Err(format!("{tag} needs a member; remove the type instead"));
            }
            values.remove(k);
        }
        // A bit-field enum, or a plain one again.
        "flags" => flags = r.get("on").and_then(Json::as_bool).unwrap_or(true),
        op => return Err(format!("{op:?} isn't an edit of an enum")),
    }
    let base = e
        .base
        .map(|p| format!(" : {}", p.spelling()))
        .unwrap_or_default();
    let body = values
        .iter()
        .map(|(m, v)| format!("    {m} = {v}"))
        .collect::<Vec<_>>()
        .join(",\n");
    let packed = match (e.packed, flags) {
        (true, true) => " __attribute__((packed)) __attribute__((flag_enum))",
        (true, false) => " __attribute__((packed))",
        (false, true) => " __attribute__((flag_enum))",
        (false, false) => "",
    };
    Ok(format!("enum {tag}{base} {{\n{body}\n}}{packed};\n"))
}

#[cfg(test)]
mod tests {
    use super::super::Workbench;
    use repx_core::Json;

    const TYPES: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/types_x64.o");

    fn ask(w: &mut Workbench, r: &str) -> Json {
        let t = w.call_text(r);
        let j = Json::parse(&t).unwrap_or_else(|e| panic!("{e}: {t}"));
        assert!(j.get("error").is_none(), "{r} -> {j}");
        j
    }

    fn rows(j: &Json) -> &[Json] {
        j.get("rows")
            .and_then(Json::as_array)
            .unwrap_or_else(|| panic!("{j}"))
    }

    fn s<'j>(j: &'j Json, k: &str) -> &'j str {
        j.get(k)
            .and_then(Json::as_str)
            .unwrap_or_else(|| panic!("{k} in {j}"))
    }

    fn open() -> Workbench {
        Workbench::open("types_x64.o", TYPES, None).unwrap()
    }

    #[test]
    fn search_finds_bytes_text_values_and_instructions() {
        let mut w = open();
        let f = ask(&mut w, r#"{"do":"locate","q":"conn_fd"}"#);
        let at = s(&f, "addr").to_string();
        // conn_fd is `mov eax, [rdi]; ret`.
        let hits = ask(&mut w, r#"{"do":"search","what":"bytes","q":"8b 07 c3"}"#);
        assert!(rows(&hits).iter().any(|h| s(h, "addr") == at), "{hits}");
        let hits = ask(&mut w, r#"{"do":"search","what":"bytes","q":"8b ?? c3"}"#);
        assert!(!rows(&hits).is_empty());
        let hits = ask(&mut w, r#"{"do":"search","what":"insn","q":"mov eax"}"#);
        assert!(
            rows(&hits).iter().any(|h| s(h, "where") == "conn_fd"),
            "{hits}"
        );
        // `c->state == BUSY` compares with 3.
        let hits = ask(&mut w, r#"{"do":"search","what":"value","q":"3"}"#);
        assert!(
            rows(&hits)
                .iter()
                .any(|h| s(h, "where").starts_with("count_busy")),
            "{hits}"
        );
        let mut hello = Workbench::open(
            "hello_x64.o",
            include_bytes!("../../../repx-core/tests/fixtures/hello_x64.o"),
            None,
        )
        .unwrap();
        let hits = ask(
            &mut hello,
            r#"{"do":"search","what":"text","q":"ELF PROBE"}"#,
        );
        // Shown from where it matched.
        assert_eq!(s(&rows(&hits)[0], "text"), "\"elf probe %d\\n\"", "{hits}");
        let hits = ask(
            &mut hello,
            r#"{"do":"search","what":"text","q":"ELF PROBE","case":true}"#,
        );
        assert!(rows(&hits).is_empty());
        for bad in [
            r#"{"do":"search","what":"bytes","q":"zz"}"#,
            r#"{"do":"search","what":"value","q":"x"}"#,
            r#"{"do":"search","what":"nope"}"#,
        ] {
            assert!(w.call_text(bad).contains("error"), "{bad}");
        }
    }

    #[test]
    fn edits_undo_and_redo() {
        let mut w = open();
        let at = s(&ask(&mut w, r#"{"do":"locate","q":"conn_fd"}"#), "addr").to_string();
        let r = ask(
            &mut w,
            &format!(r#"{{"do":"rename","addr":"{at}","name":"fd_of"}}"#),
        );
        assert_eq!(r.get("edited").and_then(Json::as_bool), Some(true));
        assert!(w.take_edited() && !w.take_edited());
        ask(
            &mut w,
            &format!(r#"{{"do":"bookmark","addr":"{at}","text":"start here"}}"#),
        );
        ask(
            &mut w,
            &format!(r#"{{"do":"comment","addr":"{at}","text":"reads fd"}}"#),
        );
        let marks = ask(&mut w, r#"{"do":"list","what":"bookmarks"}"#);
        assert_eq!(s(&rows(&marks)[0], "where"), "fd_of");
        assert_eq!(
            rows(&ask(&mut w, r#"{"do":"list","what":"comments"}"#)).len(),
            1
        );

        ask(&mut w, r#"{"do":"edit-undo"}"#);
        ask(&mut w, r#"{"do":"edit-undo"}"#);
        assert!(rows(&ask(&mut w, r#"{"do":"list","what":"bookmarks"}"#)).is_empty());
        ask(&mut w, r#"{"do":"edit-undo"}"#);
        assert_eq!(
            s(
                &ask(&mut w, &format!(r#"{{"do":"locate","q":"{at}"}}"#)),
                "name"
            ),
            "conn_fd"
        );
        assert!(w
            .call_text(r#"{"do":"edit-undo"}"#)
            .contains("nothing to undo"));
        ask(&mut w, r#"{"do":"edit-redo"}"#);
        assert_eq!(
            s(
                &ask(&mut w, &format!(r#"{{"do":"locate","q":"{at}"}}"#)),
                "name"
            ),
            "fd_of"
        );
        // A new edit drops what could be redone.
        ask(
            &mut w,
            &format!(r#"{{"do":"comment","addr":"{at}","text":"x"}}"#),
        );
        assert!(w
            .call_text(r#"{"do":"edit-redo"}"#)
            .contains("nothing to redo"));
        // Reading changes nothing, so it isn't an edit.
        assert!(ask(&mut w, r#"{"do":"types"}"#).get("edited").is_none());
    }

    #[test]
    fn types_signatures_and_variables() {
        let mut w = open();
        let c = "struct conn { int fd; int state; char pad[8]; long sent[4]; struct conn *next; };";
        let r = ask(
            &mut w,
            &format!(r#"{{"do":"declare","c":{}}}"#, Json::str(c)),
        );
        assert_eq!(
            r.get("added").and_then(Json::as_array).map(<[Json]>::len),
            Some(1)
        );
        let bad = ask(&mut w, r#"{"do":"declare","c":"struct x { nope y; };"}"#);
        assert_eq!(
            bad.get("problems")
                .and_then(Json::as_array)
                .map(<[Json]>::len),
            Some(1)
        );
        let at = s(&ask(&mut w, r#"{"do":"locate","q":"total_sent"}"#), "addr").to_string();
        ask(
            &mut w,
            &format!(
                r#"{{"do":"signature","addr":"{at}","text":"long total_sent(struct conn *c, int n)"}}"#
            ),
        );
        let f = ask(&mut w, &format!(r#"{{"do":"function","addr":"{at}"}}"#));
        let text: String = f
            .get("pseudo")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .map(|l| s(l, "t").to_string() + "\n")
            .collect();
        assert!(text.contains("c->sent["), "{text}");
        let vars = f.get("vars").and_then(Json::as_array).unwrap();
        let sum = vars
            .iter()
            .find(|v| s(v, "name") == "v4")
            .unwrap_or_else(|| panic!("{f}"));
        assert_eq!(s(sum, "key"), "v4");
        ask(
            &mut w,
            &format!(r#"{{"do":"local","func":"{at}","var":"v4","name":"total"}}"#),
        );
        let f = ask(&mut w, &format!(r#"{{"do":"function","addr":"{at}"}}"#));
        assert!(f.to_string().contains("total += c->sent["), "{f}");
        assert!(s(
            &ask(&mut w, r#"{"do":"describe","name":"struct conn"}"#),
            "text"
        )
        .contains("0x30"));
        let g = s(&ask(&mut w, r#"{"do":"locate","q":"g_config"}"#), "addr").to_string();
        let d = ask(
            &mut w,
            &format!(r#"{{"do":"data","addr":"{g}","type":"int [4]"}}"#),
        );
        assert_eq!(s(&d, "value"), "{ 0, 0, 0, 0 }");
        let t = ask(&mut w, r#"{"do":"types"}"#);
        assert!(s(&t, "c").contains("struct conn {"));
        ask(&mut w, r#"{"do":"undeclare","name":"struct conn"}"#);
        assert!(w
            .call_text(r#"{"do":"signature","addr":"0x1","text":"int f(void)"}"#)
            .contains("error"));
    }

    #[test]
    fn calls_lists_findings_export_and_functions() {
        let mut w = open();
        let at = s(&ask(&mut w, r#"{"do":"locate","q":"announce"}"#), "addr").to_string();
        let c = ask(&mut w, &format!(r#"{{"do":"calls","addr":"{at}"}}"#));
        let callees = c.get("callees").and_then(Json::as_array).unwrap();
        assert!(callees.iter().any(|x| s(x, "name") == "send_hdr"), "{c}");
        for what in ["exports", "sections", "symbols"] {
            let l = ask(&mut w, &format!(r#"{{"do":"list","what":"{what}"}}"#));
            assert!(!rows(&l).is_empty(), "{what}");
        }
        let f = ask(&mut w, r#"{"do":"findings"}"#);
        assert!(f.get("identify").is_some() && f.get("findings").is_some());
        for (what, has) in [
            ("c", "conn_fd(char *a1)"),
            ("asm", "conn_fd:"),
            ("map", "conn_fd"),
            ("names", "repx_project"),
        ] {
            let e = ask(&mut w, &format!(r#"{{"do":"export","what":"{what}"}}"#));
            assert!(s(&e, "text").contains(has), "{what}: {e}");
        }
        // Names travel between copies of a file.
        ask(
            &mut w,
            &format!(r#"{{"do":"rename","addr":"{at}","name":"tell"}}"#),
        );
        let names = s(&ask(&mut w, r#"{"do":"export","what":"names"}"#), "text").to_string();
        let mut other = open();
        ask(
            &mut other,
            &format!(r#"{{"do":"import-names","text":{}}}"#, Json::str(names)),
        );
        assert_eq!(
            s(
                &ask(&mut other, &format!(r#"{{"do":"locate","q":"{at}"}}"#)),
                "name"
            ),
            "tell"
        );
        assert!(other
            .call_text(r#"{"do":"import-names","text":"nope"}"#)
            .contains("error"));

        // A function the analysis didn't find: the second half of conn_fd's
        // neighbour is code, not a function start.
        let fd = ask(&mut w, r#"{"do":"locate","q":"conn_fd"}"#);
        let inside = u64::from_str_radix(&s(&fd, "addr")[2..], 16).unwrap() + 2;
        let r = ask(
            &mut w,
            &format!(r#"{{"do":"make-function","addr":"0x{inside:x}"}}"#),
        );
        assert_eq!(s(&r, "addr"), format!("0x{inside:x}"));
        assert!(w
            .call_text(&format!(
                r#"{{"do":"make-function","addr":"0x{inside:x}"}}"#
            ))
            .contains("already"));
        ask(&mut w, r#"{"do":"edit-undo"}"#);
        let back = w.call_text(&format!(r#"{{"do":"calls","addr":"0x{inside:x}"}}"#));
        assert!(back.contains("conn_fd"), "{back}");
    }

    #[test]
    fn history_references_pseudo_search_info_and_graphs() {
        let mut w = open();
        let at = s(&ask(&mut w, r#"{"do":"locate","q":"announce"}"#), "addr").to_string();
        ask(
            &mut w,
            &format!(r#"{{"do":"rename","addr":"{at}","name":"tell"}}"#),
        );
        ask(
            &mut w,
            &format!(r#"{{"do":"bookmark","addr":"{at}","text":"here"}}"#),
        );
        ask(&mut w, r#"{"do":"edit-undo"}"#);
        let h = ask(&mut w, r#"{"do":"history"}"#);
        let undo = h.get("undo").and_then(Json::as_array).unwrap();
        let redo = h.get("redo").and_then(Json::as_array).unwrap();
        assert_eq!(undo.len(), 1);
        assert!(undo[0].as_str().unwrap().contains("tell"), "{h}");
        assert!(redo[0].as_str().unwrap().contains("Bookmark"), "{h}");

        let from = ask(
            &mut w,
            &format!(r#"{{"do":"xrefs-from","addr":"{at}","whole":true}}"#),
        );
        assert!(
            rows(&from).iter().any(|x| s(x, "name") == "send_hdr"),
            "{from}"
        );

        let found = ask(&mut w, r#"{"do":"search","what":"pseudo","q":"send_hdr("}"#);
        assert!(
            rows(&found)
                .iter()
                .any(|x| s(x, "where").starts_with("tell")),
            "{found}"
        );

        let i = ask(&mut w, r#"{"do":"info-file"}"#);
        assert_eq!(s(&i, "md5").len(), 32);
        assert_eq!(s(&i, "sha256").len(), 64);
        assert_eq!(s(&i, "sha256"), repx_core::hash::sha256(TYPES));

        for (what, has) in [
            ("calls-dot", "digraph"),
            ("calls-graphml", "<graphml"),
            ("cfg-dot", "digraph"),
        ] {
            let e = ask(
                &mut w,
                &format!(r#"{{"do":"export","what":"{what}","addr":"{at}"}}"#),
            );
            assert!(s(&e, "text").contains(has), "{what}: {e}");
        }
    }

    #[test]
    fn operand_formats_strings_names_and_type_editing() {
        let mut w = open();
        let c = "enum state { IDLE, BUSY = 3, DONE };\n\
                 struct hdr { int kind; int len; };\n\
                 struct conn { int fd; enum state state; struct hdr hdr; char name[24]; long sent; struct conn *next; };";
        ask(
            &mut w,
            &format!(r#"{{"do":"declare","c":{}}}"#, Json::str(c)),
        );
        let f = s(&ask(&mut w, r#"{"do":"locate","q":"count_busy"}"#), "addr").to_string();
        let listing = |w: &mut Workbench| -> Vec<(String, String)> {
            let j = ask(w, &format!(r#"{{"do":"function","addr":"{f}"}}"#));
            j.get("blocks")
                .and_then(Json::as_array)
                .unwrap()
                .iter()
                .flat_map(|b| b.get("insns").and_then(Json::as_array).unwrap().to_vec())
                .map(|i| (s(&i, "a").to_string(), s(&i, "o").to_string()))
                .collect()
        };
        let before = listing(&mut w);
        let (cmp, _) = before
            .iter()
            .find(|(_, o)| o.ends_with(", 0x3"))
            .unwrap_or_else(|| panic!("{before:?}"))
            .clone();
        let (next, _) = before
            .iter()
            .find(|(_, o)| o.contains("0x30]"))
            .unwrap()
            .clone();
        // `c->state == BUSY`, and `c->next`.
        let r = ask(
            &mut w,
            &format!(r#"{{"do":"operand","addr":"{cmp}","as":"enum:enum state"}}"#),
        );
        assert!(s(&r, "ops").ends_with(", BUSY"), "{r}");
        ask(
            &mut w,
            &format!(r#"{{"do":"operand","addr":"{next}","as":"offset:struct conn"}}"#),
        );
        let after = listing(&mut w);
        let shown = |a: &str| after.iter().find(|(x, _)| x == a).unwrap().1.clone();
        assert_eq!(shown(&cmp), "dword ptr [rdi + 0x4], BUSY");
        assert_eq!(shown(&next), "rdi, qword ptr [rdi + conn.next]");
        // Kept in the project, undone like any edit, and refused when wrong.
        assert_eq!(w.project.formats.len(), 2);
        assert!(
            crate::project::Project::from_json(&w.project.to_json().to_string())
                .unwrap()
                .formats
                .len()
                == 2
        );
        ask(&mut w, r#"{"do":"edit-undo"}"#);
        assert!(listing(&mut w).iter().any(|(_, o)| o.contains("0x30]")));
        assert!(w
            .call_text(&format!(
                r#"{{"do":"operand","addr":"{cmp}","as":"enum:struct conn"}}"#
            ))
            .contains("isn't an enum"));
        assert!(w
            .call_text(&format!(r#"{{"do":"operand","addr":"{f}","as":"dec"}}"#))
            .contains("no constant"));

        // Structures and enums, field by field.
        let t = ask(&mut w, r#"{"do":"type-info","name":"struct conn"}"#);
        let fields = t.get("fields").and_then(Json::as_array).unwrap();
        assert_eq!(s(&fields[5], "name"), "next");
        assert_eq!(fields[5].get("offset").and_then(Json::as_u64), Some(0x30));
        let t = ask(
            &mut w,
            r#"{"do":"type-edit","name":"struct conn","op":"add","type":"unsigned short","field":"port","index":1}"#,
        );
        let fields = t.get("fields").and_then(Json::as_array).unwrap();
        assert_eq!(
            (s(&fields[1], "name"), s(&fields[1], "type")),
            ("port", "unsigned short")
        );
        assert_eq!(fields[2].get("offset").and_then(Json::as_u64), Some(8));
        let t = ask(
            &mut w,
            r#"{"do":"type-edit","name":"struct conn","op":"rename","index":0,"to":"sock"}"#,
        );
        assert_eq!(
            s(
                &t.get("fields").and_then(Json::as_array).unwrap()[0],
                "name"
            ),
            "sock"
        );
        ask(
            &mut w,
            r#"{"do":"type-edit","name":"struct conn","op":"remove","index":1}"#,
        );
        ask(
            &mut w,
            r#"{"do":"type-edit","name":"struct conn","op":"retype","index":4,"type":"unsigned long long"}"#,
        );
        let t = ask(&mut w, r#"{"do":"type-info","name":"struct conn"}"#);
        assert_eq!(
            s(
                &t.get("fields").and_then(Json::as_array).unwrap()[4],
                "type"
            ),
            "unsigned long long"
        );
        assert!(w
            .call_text(r#"{"do":"type-edit","name":"struct conn","op":"retype","index":0,"type":"struct nowhere"}"#)
            .contains("error"));
        let e = ask(
            &mut w,
            r#"{"do":"type-edit","name":"enum state","op":"add","member":"GONE"}"#,
        );
        let values = e.get("values").and_then(Json::as_array).unwrap();
        assert_eq!(
            (
                s(&values[3], "name"),
                values[3].get("value").and_then(Json::as_u64)
            ),
            ("GONE", Some(5))
        );
        ask(
            &mut w,
            r#"{"do":"type-edit","name":"enum state","op":"value","index":3,"value":"0x10"}"#,
        );
        let e = ask(&mut w, r#"{"do":"type-info","name":"enum state"}"#);
        assert_eq!(
            e.get("values").and_then(Json::as_array).unwrap()[3]
                .get("value")
                .and_then(Json::as_u64),
            Some(16)
        );

        // Names, and typed data.
        let names = ask(&mut w, r#"{"do":"list","what":"names"}"#);
        assert!(
            rows(&names)
                .iter()
                .any(|r| s(r, "name") == "count_busy" && s(r, "kind") == "function"),
            "{names}"
        );
        let g = s(&ask(&mut w, r#"{"do":"locate","q":"g_config"}"#), "addr").to_string();
        ask(
            &mut w,
            &format!(r#"{{"do":"data","addr":"{g}","type":"int"}}"#),
        );
        let data = ask(&mut w, r#"{"do":"list","what":"data"}"#);
        assert!(
            rows(&data)
                .iter()
                .any(|r| s(r, "name") == "g_config" && s(r, "type") == "int"),
            "{data}"
        );
    }

    #[test]
    fn making_strings() {
        let bytes = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../repx-core/tests/fixtures/hello_x64.o"
        ))
        .unwrap();
        let mut w = Workbench::open("hello_x64.o", &bytes, None).unwrap();
        let strs = ask(&mut w, r#"{"do":"list","what":"strings"}"#);
        let hello = rows(&strs)
            .iter()
            .find(|r| s(r, "name").contains("elf probe"))
            .unwrap_or_else(|| panic!("{strs}"));
        let (at, text) = (s(hello, "addr").to_string(), s(hello, "name").to_string());
        let r = ask(&mut w, &format!(r#"{{"do":"make-string","addr":"{at}"}}"#));
        assert_eq!(s(&r, "type"), format!("char [{}]", text.len() + 1), "{r}");
        assert!(s(&r, "value").contains("elf probe"), "{r}");
        let data = ask(&mut w, r#"{"do":"list","what":"data"}"#);
        assert_eq!(rows(&data).len(), 1);
    }
}
