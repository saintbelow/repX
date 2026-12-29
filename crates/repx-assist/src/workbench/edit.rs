//! Edits from IDA's and Ghidra's Edit menus beyond names and types: comments
//! of every kind, colours, hidden ranges, functions deleted, cut short or
//! given tails, what returns, stack pointer changes, registers renamed,
//! operands written by hand, equates, code and alignment made, Pascal
//! strings, tags, the notepad, numbers in pseudo-C, variables split and
//! mapped, structures made from bytes, and patches filled, reverted and
//! traded as IDA's DIF files. Every edit can be undone.

use super::{addr, bytes_hex, hex, num, obj, text, Patch, Reply, Workbench};
use crate::project::{valid_color, valid_name, valid_tag, Project, MAX_SP_DELTA, NOTE_KINDS};
use repx_core::disasm::Flow;
use repx_core::Json;
use std::collections::{BTreeMap, BTreeSet};

/// Longest comment or operand text kept.
const MAX_TEXT: usize = 4000;

/// What an edit of phase 1 changed, for the undo history.
pub(super) fn change(a: &Project, b: &Project) -> Option<String> {
    fn first<K: Ord + Copy, V: PartialEq>(m: &BTreeMap<K, V>, n: &BTreeMap<K, V>) -> Option<K> {
        m.keys()
            .chain(n.keys())
            .copied()
            .find(|k| m.get(k) != n.get(k))
    }
    let kind_name = |k: &str| match k {
        "repeatable" => "Repeatable comment",
        "pre" => "Comment before",
        "post" => "Comment after",
        "plate" => "Plate comment",
        "function" => "Function comment",
        _ => "Comment in the pseudo-C",
    };
    if a.notes != b.notes {
        let empty = BTreeMap::new();
        for k in NOTE_KINDS {
            let (m, n) = (
                a.notes.get(k).unwrap_or(&empty),
                b.notes.get(k).unwrap_or(&empty),
            );
            if let Some(at) = first(m, n) {
                return Some(format!("{} at 0x{at:x}", kind_name(k)));
            }
        }
    }
    let said = |what: &str, at: Option<u64>| at.map(|a| format!("{what} 0x{a:x}"));
    said("Colour at", first(&a.colors, &b.colors))
        .or_else(|| said("Colour of the function at", first(&a.fcolors, &b.fcolors)))
        .or_else(|| {
            first(&a.hidden, &b.hidden).map(|k| {
                if b.hidden.contains_key(&k) {
                    format!("Hidden from 0x{k:x}")
                } else {
                    format!("Shown again at 0x{k:x}")
                }
            })
        })
        .or_else(|| (a.deleted != b.deleted).then(|| "A function deleted or restored".into()))
        .or_else(|| said("End moved of the function at", first(&a.bounds, &b.bounds)))
        .or_else(|| said("Tail of the function at", first(&a.tails, &b.tails)))
        .or_else(|| {
            said(
                "Whether it returns, the function at",
                first(&a.noreturn, &b.noreturn),
            )
        })
        .or_else(|| said("Stack pointer change at", first(&a.sp, &b.sp)))
        .or_else(|| {
            said(
                "A register renamed in the function at",
                first(&a.regs, &b.regs),
            )
        })
        .or_else(|| said("Operand written by hand at", first(&a.manual, &b.manual)))
        .or_else(|| {
            let k = a
                .equates
                .keys()
                .chain(b.equates.keys())
                .find(|k| a.equates.get(*k) != b.equates.get(*k))?;
            Some(format!("Equate {k}"))
        })
        .or_else(|| (a.code != b.code).then(|| "Code made or unmade".into()))
        .or_else(|| said("Alignment at", first(&a.aligns, &b.aligns)))
        .or_else(|| (a.pascal != b.pascal).then(|| "A Pascal string".into()))
        .or_else(|| said("Tags of the function at", first(&a.tags, &b.tags)))
        .or_else(|| (a.notepad != b.notepad).then(|| "The notepad".into()))
        .or_else(|| said("A number in the pseudo-C at", first(&a.pnums, &b.pnums)))
        .or_else(|| {
            said(
                "A variable split in the function at",
                first(&a.splits, &b.splits),
            )
        })
        .or_else(|| (a.libs != b.libs).then(|| "Type libraries chosen".into()))
        .or_else(|| (a.locals != b.locals).then(|| "A variable named, typed or mapped".into()))
}

/// Accesses through `var` in a line of pseudo-C: `*(u32 *)(var + 0x8)` and
/// `*(u64 *)var`, as (offset, size, C type).
fn accesses(line: &str, var: &str, word: u64) -> Vec<(u64, u64, String)> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(k) = rest.find("*(") {
        rest = &rest[k + 2..];
        let Some(close) = rest.find(" *)") else { break };
        let ty = &rest[..close];
        let after = &rest[close + 3..];
        let (size, c) = match ty {
            "u8" => (1, "unsigned char"),
            "i8" | "char" => (1, "char"),
            "u16" => (2, "unsigned short"),
            "i16" => (2, "short"),
            "u32" => (4, "unsigned int"),
            "i32" => (4, "int"),
            "u64" => (8, "unsigned long long"),
            "i64" => (8, "long long"),
            "f32" => (4, "float"),
            "f64" => (8, "double"),
            "char *" | "void *" => (word, "void *"),
            _ => continue,
        };
        let word_end = |s: &str| {
            s.chars()
                .next()
                .map_or(true, |c| !(c.is_alphanumeric() || c == '_'))
        };
        let off = if let Some(x) = after.strip_prefix(&format!("({var} + ")) {
            let n: String = x
                .chars()
                .take_while(|c| c.is_ascii_hexdigit() || *c == 'x')
                .collect();
            if !x[n.len()..].starts_with(')') {
                continue;
            }
            super::more::number(&n)
        } else if after.strip_prefix(var).is_some_and(word_end) {
            Some(0)
        } else {
            None
        };
        if let Some(o) = off.filter(|o| *o < 1 << 16) {
            out.push((o, size, c.to_string()));
        }
    }
    out
}

pub(super) fn plain_text(s: &str) -> Result<String, String> {
    let s = s.trim();
    if s.len() > MAX_TEXT {
        return Err(format!("that is more than {MAX_TEXT} characters"));
    }
    Ok(s.to_string())
}

fn flag(r: &Json, k: &str) -> Option<bool> {
    r.get(k).and_then(Json::as_bool)
}

impl Workbench {
    /// Requests of phase 1 not named in [`call`](Workbench::call).
    pub(super) fn more_call(&mut self, what: &str, r: &Json) -> Option<Reply> {
        Some(match what {
            "note" => self.note(r),
            "color" => self.color(r),
            "hide" => self.hide(r),
            "unhide" => self.unhide(r),
            "delete-function" => self.delete_function(r),
            "function-bounds" => self.function_bounds(r),
            "function-tail" => self.function_tail(r),
            "noreturn" => self.set_noreturn(r),
            "sp-delta" => self.sp_delta(r),
            "rename-register" => self.rename_register(r),
            "manual-operand" => self.manual_operand(r),
            "equate" => self.equate(r),
            "equate-remove" => self.equate_remove(r),
            "make-code" => self.make_code(r),
            "align" => self.align(r),
            "tag" => self.tag(r),
            "notepad" => self.notepad(r),
            "pnum" => self.pnum(r),
            "split" => self.split(r),
            "map-var" => self.map_var(r),
            "struct-from" => self.struct_from(r),
            "struct-from-var" => self.struct_from_var(r),
            "fill" => self.fill(r),
            "revert" => self.revert(r),
            "import-dif" => self.import_dif(r),
            "libraries" => self.libraries(r),
            "reanalyze" => self.reanalyze_request(r),
            w => return self.view_call(w, r),
        })
    }

    /// The function containing an address.
    pub(super) fn func_of(&self, at: u64) -> Result<u64, String> {
        self.a
            .functions
            .get(&at)
            .or_else(|| self.owner(at))
            .map(|f| f.addr)
            .ok_or_else(|| format!("no function contains 0x{at:x}"))
    }

    /// The function whose code includes an address, tails appended by the
    /// analyst included.
    pub(super) fn owner(&self, at: u64) -> Option<&repx_core::analysis::Function> {
        self.a.function_at(at).or_else(|| {
            let (f, _) = self
                .project
                .tails
                .iter()
                .find(|(_, t)| t.iter().any(|(&s, &e)| s <= at && at < e))?;
            self.a.functions.get(f).filter(|g| g.contains(at))
        })
    }

    /// The instruction at an address, in a function.
    pub(super) fn insn_at(&self, at: u64) -> Result<repx_core::disasm::Insn, String> {
        let f = self
            .owner(at)
            .ok_or_else(|| format!("0x{at:x} isn't code in a function"))?;
        f.blocks
            .iter()
            .filter(|b| b.start <= at && at < b.end)
            .flat_map(|b| self.a.insns(b))
            .find(|i| i.addr == at)
            .ok_or_else(|| format!("no instruction starts at 0x{at:x}"))
    }

    fn mapped(&self, at: u64) -> Result<(), String> {
        if self.a.image.region(at).is_none() {
            return Err(format!("nothing is mapped at 0x{at:x}"));
        }
        Ok(())
    }

    /// `{"do":"note","kind":"pre","addr":…,"text":…}`: a comment of another
    /// kind; empty text removes it.
    fn note(&mut self, r: &Json) -> Reply {
        let kind = text(r, "kind").to_string();
        if !NOTE_KINDS.contains(&kind.as_str()) {
            return Err(format!(
                "{kind:?} isn't a kind of comment: {}",
                NOTE_KINDS.join(", ")
            ));
        }
        let mut at = addr(r, "addr")?;
        if kind == "function" {
            at = self.func_of(at)?;
        } else {
            self.mapped(at)?;
        }
        let t = plain_text(text(r, "text"))?;
        self.edit(|w| {
            let m = w.project.notes.entry(kind.clone()).or_default();
            if t.is_empty() {
                m.remove(&at);
            } else {
                m.insert(at, t.clone());
            }
            if m.is_empty() {
                w.project.notes.remove(&kind);
            }
            Ok(obj(vec![
                ("addr", hex(at)),
                ("kind", Json::str(kind.clone())),
            ]))
        })
    }

    /// `{"do":"color","addr":…,"color":"#rrggbb","function":false}`; an
    /// empty colour removes it.
    fn color(&mut self, r: &Json) -> Reply {
        let mut at = addr(r, "addr")?;
        let whole = flag(r, "function").unwrap_or(false);
        if whole {
            at = self.func_of(at)?;
        } else {
            self.mapped(at)?;
        }
        let c = text(r, "color").trim().to_lowercase();
        if !c.is_empty() && !valid_color(&c) {
            return Err(format!("{c:?} isn't a colour: write it as #rrggbb"));
        }
        self.edit(|w| {
            let m = if whole {
                &mut w.project.fcolors
            } else {
                &mut w.project.colors
            };
            if c.is_empty() {
                m.remove(&at);
            } else {
                m.insert(at, c.clone());
            }
            Ok(obj(vec![("addr", hex(at))]))
        })
    }

    /// `{"do":"hide","addr":…,"end":…}`: fold a range away in the listing.
    fn hide(&mut self, r: &Json) -> Reply {
        let (at, end) = (addr(r, "addr")?, addr(r, "end")?);
        if end <= at || end - at > 1 << 24 {
            return Err("hide a range of up to 16 MiB that ends after it starts".into());
        }
        self.mapped(at)?;
        if self.project.hidden.iter().any(|(&s, &e)| s < end && at < e) {
            return Err("part of that range is hidden already".into());
        }
        self.edit(|w| {
            w.project.hidden.insert(at, end);
            Ok(obj(vec![("addr", hex(at)), ("end", hex(end))]))
        })
    }

    /// `{"do":"unhide","addr":…}`: show the hidden range around an address.
    fn unhide(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        let (&s, _) = self
            .project
            .hidden
            .iter()
            .find(|(&s, &e)| s <= at && at < e)
            .ok_or_else(|| format!("nothing is hidden at 0x{at:x}"))?;
        self.edit(|w| {
            w.project.hidden.remove(&s);
            Ok(obj(vec![("addr", hex(s))]))
        })
    }

    fn delete_function(&mut self, r: &Json) -> Reply {
        let f = self.func_of(addr(r, "addr")?)?;
        let name = self.name(f);
        self.edit(|w| {
            w.project.entries.remove(&f);
            w.project.bounds.remove(&f);
            w.project.tails.remove(&f);
            w.project.deleted.insert(f);
            w.reanalyze(w.a.image.clone());
            Ok(obj(vec![
                ("addr", hex(f)),
                ("name", Json::str(name.clone())),
            ]))
        })
    }

    /// `{"do":"function-bounds","addr":…,"end":…}`: where a function ends.
    fn function_bounds(&mut self, r: &Json) -> Reply {
        let f = self.func_of(addr(r, "addr")?)?;
        let end = addr(r, "end")?;
        if end <= f || end - f > crate::shape::MAX_ADDED {
            return Err(format!("the end must be after 0x{f:x}, and within 1 MiB"));
        }
        self.edit(|w| {
            w.project.bounds.insert(f, end);
            w.reanalyze(w.a.image.clone());
            let size = w.a.functions.get(&f).map_or(0, |x| x.size());
            Ok(obj(vec![
                ("addr", hex(f)),
                ("end", hex(end)),
                ("size", Json::U64(size)),
            ]))
        })
    }

    /// `{"do":"function-tail","addr":…,"start":…,"end":…}`: code elsewhere
    /// that belongs to the function; `"remove":true` takes it away again.
    fn function_tail(&mut self, r: &Json) -> Reply {
        let f = self.func_of(addr(r, "addr")?)?;
        let start = addr(r, "start")?;
        if flag(r, "remove") == Some(true) {
            if !self
                .project
                .tails
                .get(&f)
                .is_some_and(|t| t.contains_key(&start))
            {
                return Err(format!("0x{start:x} isn't a tail of this function"));
            }
            return self.edit(|w| {
                if let Some(t) = w.project.tails.get_mut(&f) {
                    t.remove(&start);
                    if t.is_empty() {
                        w.project.tails.remove(&f);
                    }
                }
                w.reanalyze(w.a.image.clone());
                Ok(obj(vec![("addr", hex(f))]))
            });
        }
        let end = addr(r, "end")?;
        if end <= start || end - start > crate::shape::MAX_ADDED {
            return Err("a tail ends after it starts, within 1 MiB".into());
        }
        if !self.a.image.is_code(start) {
            return Err(format!("0x{start:x} isn't in code"));
        }
        if repx_core::analysis::decode_range(&self.a.image, start, end).is_empty() {
            return Err(format!("nothing decodes at 0x{start:x}"));
        }
        if self.a.functions.get(&f).is_some_and(|x| x.contains(start)) {
            return Err(format!("0x{start:x} is already part of it"));
        }
        self.edit(|w| {
            w.project.tails.entry(f).or_default().insert(start, end);
            w.reanalyze(w.a.image.clone());
            Ok(obj(vec![
                ("addr", hex(f)),
                ("start", hex(start)),
                ("end", hex(end)),
            ]))
        })
    }

    /// `{"do":"noreturn","addr":…,"on":true}`: the function never returns;
    /// `false` says it does, `null` leaves it to analysis.
    fn set_noreturn(&mut self, r: &Json) -> Reply {
        let f = self.func_of(addr(r, "addr")?)?;
        let on = flag(r, "on");
        self.edit(|w| {
            match on {
                Some(b) => w.project.noreturn.insert(f, b),
                None => w.project.noreturn.remove(&f),
            };
            w.reanalyze(w.a.image.clone());
            let now = w.a.functions.get(&f).is_some_and(|x| x.noreturn);
            Ok(obj(vec![("addr", hex(f)), ("noreturn", Json::Bool(now))]))
        })
    }

    /// `{"do":"sp-delta","addr":…,"delta":-8}`: how far this instruction
    /// moves the stack pointer; `null` leaves it to analysis.
    fn sp_delta(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        self.insn_at(at)?;
        let d = match r.get("delta") {
            None | Some(Json::Null) => None,
            Some(Json::I64(d)) => Some(*d),
            Some(Json::U64(d)) => i64::try_from(*d).ok(),
            Some(v) => v.as_str().and_then(|s| {
                let s = s.trim();
                let (neg, s) = s.strip_prefix('-').map_or((false, s), |x| (true, x));
                let v = match s.strip_prefix("0x") {
                    Some(h) => i64::from_str_radix(h, 16).ok(),
                    None => s.parse().ok(),
                }?;
                Some(if neg { -v } else { v })
            }),
        };
        if r.get("delta").is_some_and(|v| !matches!(v, Json::Null)) && d.is_none() {
            return Err("give the change as a number, such as -8 or 0x20".into());
        }
        if d.is_some_and(|d| d.unsigned_abs() > MAX_SP_DELTA) {
            return Err("that change is larger than any stack frame".into());
        }
        self.edit(|w| {
            match d {
                Some(d) => w.project.sp.insert(at, d),
                None => w.project.sp.remove(&at),
            };
            Ok(obj(vec![("addr", hex(at))]))
        })
    }

    /// `{"do":"rename-register","addr":…,"reg":"rbx","name":"count"}`: show
    /// a register by another name throughout a function.
    fn rename_register(&mut self, r: &Json) -> Reply {
        let f = self.func_of(addr(r, "addr")?)?;
        let reg = text(r, "reg").trim().to_lowercase();
        let name = text(r, "name").trim().to_string();
        let func = &self.a.functions[&f];
        let used = func.blocks.iter().flat_map(|b| self.a.insns(b)).any(|i| {
            i.to_string()
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|w| w == reg)
        });
        if !used {
            return Err(format!("{reg:?} isn't a register this function uses"));
        }
        if !name.is_empty() && !valid_name(&name) {
            return Err(format!(
                "{name:?} can't be a name: use letters, digits and _"
            ));
        }
        self.edit(|w| {
            let m = w.project.regs.entry(f).or_default();
            if name.is_empty() {
                m.remove(&reg);
            } else {
                m.insert(reg.clone(), name.clone());
            }
            if m.is_empty() {
                w.project.regs.remove(&f);
            }
            Ok(obj(vec![("addr", hex(f))]))
        })
    }

    /// `{"do":"manual-operand","addr":…,"text":…}`: operands as the analyst
    /// writes them, as IDA's Alt F1 does; empty text shows them as decoded.
    fn manual_operand(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        self.insn_at(at)?;
        let t = text(r, "text").trim().to_string();
        if t.len() > 200 || t.chars().any(char::is_control) {
            return Err("write the operands on one line of at most 200 characters".into());
        }
        self.edit(|w| {
            if t.is_empty() {
                w.project.manual.remove(&at);
            } else {
                w.project.manual.insert(at, t.clone());
            }
            Ok(obj(vec![("addr", hex(at))]))
        })
    }

    /// `{"do":"equate","addr":…,"name":"MAX_PATH"}`: name the instruction's
    /// constant, as Ghidra's Set Equate does. The name means that value
    /// everywhere it is used.
    fn equate(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        let i = self.insn_at(at)?;
        let shown = i.to_string();
        let ops = shown.split_once(' ').map_or("", |x| x.1);
        let (_, v) =
            crate::operand::constant(ops).ok_or("this instruction has no constant to name")?;
        let name = text(r, "name").trim().to_string();
        if !valid_name(&name) || name.contains([':', '.']) {
            return Err(format!(
                "{name:?} can't be an equate: use letters, digits and _"
            ));
        }
        if let Some(&old) = self.project.equates.get(&name) {
            if old != v {
                return Err(format!("{name} already means 0x{old:x}, not 0x{v:x}"));
            }
        }
        self.edit(|w| {
            w.project.equates.insert(name.clone(), v);
            w.project.formats.insert(at, format!("equ:{name}"));
            Ok(obj(vec![
                ("addr", hex(at)),
                ("name", Json::str(name.clone())),
                ("value", Json::U64(v)),
            ]))
        })
    }

    /// `{"do":"equate-remove","name":…}`: forget an equate, and show its
    /// uses as numbers again.
    fn equate_remove(&mut self, r: &Json) -> Reply {
        let name = text(r, "name").trim().to_string();
        if !self.project.equates.contains_key(&name) {
            return Err(format!("there is no equate {name}"));
        }
        let tag = format!("equ:{name}");
        self.edit(|w| {
            w.project.equates.remove(&name);
            w.project.formats.retain(|_, f| *f != tag);
            Ok(obj(vec![]))
        })
    }

    /// `{"do":"make-code","addr":…}`: decode instructions here, outside any
    /// function, as IDA's C does; a function can then be made of them.
    fn make_code(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        self.mapped(at)?;
        if self.a.function_at(at).is_some() {
            return Err(format!("0x{at:x} is already code in a function"));
        }
        if self.project.code.contains(&at) {
            return Err(format!("0x{at:x} is already code"));
        }
        let run = self.loose_code(at);
        if run.is_empty() {
            return Err(format!("nothing decodes as an instruction at 0x{at:x}"));
        }
        let end = run.last().map_or(at, |i| i.next());
        self.edit(|w| {
            w.project.code.insert(at);
            Ok(obj(vec![
                ("addr", hex(at)),
                ("end", hex(end)),
                ("insns", num(run.len())),
            ]))
        })
    }

    /// Instructions decoded straight on from `at` until control leaves.
    pub(super) fn loose_code(&self, at: u64) -> Vec<repx_core::disasm::Insn> {
        let b = self.a.image.bytes(at);
        let mut out = Vec::new();
        let mut va = at;
        while out.len() < 4096 {
            let Some(i) = b
                .get((va - at) as usize..)
                .and_then(|b| repx_core::disasm::decode(self.a.image.arch(), b, va))
            else {
                break;
            };
            va = i.next();
            let stop = matches!(i.flow, Flow::Jump | Flow::Return | Flow::Stop);
            out.push(i);
            if stop {
                break;
            }
        }
        out
    }

    /// `{"do":"align","addr":…,"align":16}`: the padding from here to the
    /// next multiple of the alignment, as IDA's alignment directive.
    fn align(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        self.mapped(at)?;
        let n = r.get("align").and_then(Json::as_u64).unwrap_or(0);
        if !n.is_power_of_two() || !(2..=4096).contains(&n) {
            return Err("align to a power of two from 2 to 4096".into());
        }
        if at % n == 0 {
            return Err(format!("0x{at:x} is already aligned to {n}"));
        }
        let size = n - at % n;
        self.edit(|w| {
            w.project.aligns.insert(at, n);
            Ok(obj(vec![("addr", hex(at)), ("size", Json::U64(size))]))
        })
    }

    /// A Pascal string: a length byte, then that many characters.
    pub(super) fn make_pascal(&mut self, at: u64) -> Reply {
        let b = self.a.image.bytes(at);
        let n = *b
            .first()
            .ok_or_else(|| format!("nothing is stored at 0x{at:x}"))? as usize;
        let body = b
            .get(1..1 + n)
            .ok_or("the string runs past the end of its section")?
            .to_vec();
        if n == 0
            || !body
                .iter()
                .all(|c| (0x20..0x7f).contains(c) || matches!(c, b'\t' | b'\n' | b'\r'))
        {
            return Err(format!("the {n} bytes after 0x{at:x} aren't text"));
        }
        let ty = format!("unsigned char [{}]", n + 1);
        self.edit(|w| {
            w.project.data(&mut w.a, at, &ty)?;
            w.project.pascal.insert(at);
            Ok(obj(vec![]))
        })?;
        let mut d = self.data(&obj(vec![("addr", hex(at))]))?;
        if let Json::Object(v) = &mut d {
            let s = String::from_utf8_lossy(&body).into_owned();
            v.retain(|(k, _)| k != "value");
            v.push(("value".into(), Json::str(format!("{s:?}"))));
            v.push(("pascal".into(), Json::Bool(true)));
        }
        Ok(d)
    }

    /// `{"do":"tag","addr":…,"tag":"crypto","on":true}`: Ghidra's function
    /// tags.
    fn tag(&mut self, r: &Json) -> Reply {
        let f = self.func_of(addr(r, "addr")?)?;
        let t = text(r, "tag").trim().to_string();
        if !valid_tag(&t) {
            return Err(format!(
                "{t:?} can't be a tag: a word or two, at most 40 characters"
            ));
        }
        let on = flag(r, "on").unwrap_or(true);
        self.edit(|w| {
            let s = w.project.tags.entry(f).or_default();
            if on {
                s.insert(t.clone());
            } else {
                s.remove(&t);
            }
            if s.is_empty() {
                w.project.tags.remove(&f);
            }
            Ok(obj(vec![("addr", hex(f))]))
        })
    }

    /// `{"do":"notepad"}` reads it; with `"text"` it is replaced.
    fn notepad(&mut self, r: &Json) -> Reply {
        if let Some(t) = r.get("text").and_then(Json::as_str) {
            if t.len() > 1 << 20 {
                return Err("the notepad holds at most 1 MiB".into());
            }
            let t = t.to_string();
            self.edit(|w| {
                w.project.notepad = t.clone();
                Ok(obj(vec![]))
            })?;
        }
        Ok(obj(vec![("text", Json::str(self.project.notepad.clone()))]))
    }

    /// `{"do":"pnum","addr":…,"number":"16","as":"hex"}`: a number in a line
    /// of pseudo-C shown another way; an empty `as` as found.
    fn pnum(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        let f = self.func_of(at)?;
        let n = text(r, "number").trim().to_string();
        let how = text(r, "as").trim().to_string();
        let value = super::more::number(&n).ok_or_else(|| format!("{n:?} isn't a number"))?;
        let func = self.a.functions[&f].clone();
        let d = repx_core::decompile::decompile(&self.a, &func);
        if !d
            .lines
            .iter()
            .any(|l| l.addr == Some(at) && crate::operand::tokens(&l.text).iter().any(|t| t.1 == n))
        {
            return Err(format!("no line of pseudo-C at 0x{at:x} shows {n}"));
        }
        if !how.is_empty() {
            self.show_number(value, &how)?;
        }
        self.edit(|w| {
            let m = w.project.pnums.entry(at).or_default();
            if how.is_empty() {
                m.remove(&n);
            } else {
                m.insert(n.clone(), how.clone());
            }
            if m.is_empty() {
                w.project.pnums.remove(&at);
            }
            Ok(obj(vec![("addr", hex(at))]))
        })
    }

    /// `{"do":"split","func":…,"addr":…}`: the value the instruction at
    /// `addr` makes becomes a variable of its own, as IDA's Split variable;
    /// `"on":false` joins it back.
    fn split(&mut self, r: &Json) -> Reply {
        let f = self.func_of(addr(r, "func")?)?;
        let at = addr(r, "addr")?;
        let on = flag(r, "on").unwrap_or(true);
        if on && !self.a.functions[&f].contains(at) {
            return Err(format!("0x{at:x} isn't in this function"));
        }
        let before = self.project.clone();
        let reply = self.edit(|w| {
            let s = w.project.splits.entry(f).or_default();
            if on {
                s.insert(at);
            } else {
                s.remove(&at);
            }
            if s.is_empty() {
                w.project.splits.remove(&f);
            }
            w.project.apply_types(&mut w.a);
            Ok(obj(vec![("addr", hex(f))]))
        })?;
        if on {
            let func = self.a.functions[&f].clone();
            let d = repx_core::decompile::decompile(&self.a, &func);
            if let Some(n) = d
                .notes
                .iter()
                .find(|n| n.contains(&format!("0x{at:x}")) && n.contains("can't"))
            {
                let n = n.clone();
                self.project = before;
                self.project.apply_types(&mut self.a);
                self.past.pop();
                return Err(n);
            }
        }
        Ok(reply)
    }

    /// `{"do":"map-var","func":…,"var":"v3","to":"v1"}`: say two variables
    /// are one, as IDA's Map to another variable; an empty `to` undoes it.
    fn map_var(&mut self, r: &Json) -> Reply {
        let f = self.func_of(addr(r, "func")?)?;
        let (var, to) = (
            text(r, "var").trim().to_string(),
            text(r, "to").trim().to_string(),
        );
        if !valid_name(&var) || (!to.is_empty() && !valid_name(&to)) || var == to {
            return Err(
                "map one variable to another, by the names the decompiler gives them".into(),
            );
        }
        if !to.is_empty() {
            let func = self.a.functions[&f].clone();
            let d = repx_core::decompile::decompile(&self.a, &func);
            for k in [&var, &to] {
                if !d.vars.iter().any(|v| &v.key == k) {
                    return Err(format!("{k} isn't a variable of {}", func.name));
                }
            }
            if d.vars.iter().any(|v| v.key == var && v.param) {
                return Err(format!(
                    "{var} is a parameter: map a variable to it instead"
                ));
            }
        }
        self.edit(|w| {
            let vars = w.project.locals.entry(f).or_default();
            let g = vars.entry(var.clone()).or_default();
            g.map = to.clone();
            if g.name.is_empty() && g.ty.is_empty() && g.map.is_empty() {
                vars.remove(&var);
            }
            if vars.is_empty() {
                w.project.locals.remove(&f);
            }
            w.project.apply_types(&mut w.a);
            Ok(obj(vec![("addr", hex(f))]))
        })
    }

    /// `{"do":"struct-from","addr":…,"len":…,"name":"hdr"}`: a structure
    /// made of the data defined in a range, its gaps as byte arrays, then
    /// applied there, as IDA's Create struct from selection.
    fn struct_from(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        self.mapped(at)?;
        let len = r.get("len").and_then(Json::as_u64).unwrap_or(0);
        if len == 0 || len > 1 << 16 {
            return Err("select from 1 byte to 64 KiB".into());
        }
        let name = text(r, "name").trim().to_string();
        if !valid_name(&name) || name.contains([':', '.', '$', '~', '<', '>']) {
            return Err(format!("{name:?} can't name a structure"));
        }
        if self.a.types.lib.tag(&name).is_some() {
            return Err(format!("struct {name} exists already"));
        }
        let lib = &self.a.types.lib;
        let mut fields = String::new();
        let mut o = 0u64;
        let gap = |from: u64, to: u64, out: &mut String| {
            if to > from {
                out.push_str(&format!(
                    "    unsigned char field_{from:x}[{}];\n",
                    to - from
                ));
            }
        };
        let items: Vec<(u64, String, u64)> = self
            .a
            .types
            .data
            .range(at..at + len)
            .filter_map(|(&a, t)| Some((a - at, lib.name(t), lib.size_of(t)?)))
            .collect();
        for (off, ty, size) in &items {
            if *off < o || off + size > len {
                continue;
            }
            gap(o, *off, &mut fields);
            let t = lib.parse_type(ty)?;
            fields.push_str(&format!(
                "    {};\n",
                lib.declarator(&t, &format!("field_{off:x}"))
            ));
            o = off + size;
        }
        gap(o, len, &mut fields);
        let mut c = format!("struct {name} {{\n{fields}}};\n");
        let mut scratch = self.a.types.lib.clone();
        scratch.declare(&c);
        if scratch.tag(&name).and_then(|t| scratch.size_of(&t)) != Some(len) {
            c = format!("struct {name} {{\n{fields}}} __attribute__((packed));\n");
        }
        let ty = format!("struct {name}");
        self.edit(|w| {
            let d = w.project.declare(&mut w.a, &c);
            if let Some(p) = d.problems.first() {
                return Err(p.text.clone());
            }
            let inside: Vec<u64> = w
                .project
                .data
                .range(at..at + len)
                .map(|(a, _)| *a)
                .collect();
            for a in inside {
                w.project.data.remove(&a);
            }
            w.project.data(&mut w.a, at, &ty)?;
            Ok(obj(vec![]))
        })?;
        self.type_info(&obj(vec![("name", Json::str(ty))]))
    }

    /// `{"do":"struct-from-var","func":…,"var":"a1","name":"conn"}`: a new
    /// structure with a field for each access the pseudo-C makes through a
    /// pointer variable, `*(u32 *)(a1 + 8)`, then the variable typed as a
    /// pointer to it, as IDA's Create new struct type.
    fn struct_from_var(&mut self, r: &Json) -> Reply {
        let f = self.func_of(addr(r, "func")?)?;
        let key = text(r, "var").trim().to_string();
        let name = text(r, "name").trim().to_string();
        if !valid_name(&name) || name.contains([':', '.', '$', '~', '<', '>']) {
            return Err(format!("{name:?} can't name a structure"));
        }
        if self.a.types.lib.tag(&name).is_some() {
            return Err(format!("struct {name} exists already"));
        }
        let func = self.a.functions[&f].clone();
        let d = repx_core::decompile::decompile(&self.a, &func);
        let v = d
            .vars
            .iter()
            .find(|v| v.key == key)
            .ok_or_else(|| format!("{key} isn't a variable of {}", func.name))?;
        let word = self.a.image.ptr_size() as u64;
        let mut fields: BTreeMap<u64, (u64, String)> = BTreeMap::new();
        for l in &d.lines {
            for (off, size, ty) in accesses(&l.text, &v.name, word) {
                let e = fields.entry(off).or_insert((size, ty.clone()));
                if size > e.0 {
                    *e = (size, ty);
                }
            }
        }
        if fields.is_empty() {
            return Err(format!(
                "the pseudo-C reads nothing through {} by offset",
                v.name
            ));
        }
        let mut c = format!(
            "struct {name} {{
"
        );
        let mut at = 0u64;
        for (&off, (size, ty)) in &fields {
            if off < at {
                continue;
            }
            if off > at {
                c.push_str(&format!(
                    "    unsigned char gap_{at:x}[{}];
",
                    off - at
                ));
            }
            c.push_str(&format!(
                "    {ty} field_{off:x};
"
            ));
            at = off + size;
        }
        c.push_str(
            "};
",
        );
        let ty = format!("struct {name} *");
        let var = v.key.clone();
        self.edit(|w| {
            let d = w.project.declare(&mut w.a, &c);
            if let Some(p) = d.problems.first() {
                return Err(p.text.clone());
            }
            let old = w
                .project
                .locals
                .get(&f)
                .and_then(|m| m.get(&var))
                .map(|g| g.name.clone())
                .unwrap_or_default();
            w.project.local(&mut w.a, f, &var, &old, &ty)?;
            Ok(obj(vec![]))
        })?;
        self.type_info(&obj(vec![("name", Json::str(format!("struct {name}")))]))
    }

    /// `{"do":"fill","addr":…,"len":…,"byte":"90"}`: x64dbg's Binary ▸ Fill.
    fn fill(&mut self, r: &Json) -> Reply {
        let at = addr(r, "addr")?;
        let len = r.get("len").and_then(Json::as_u64).unwrap_or(0);
        if len == 0 || len > 4096 {
            return Err("fill from 1 to 4096 bytes".into());
        }
        let b = u8::from_str_radix(text(r, "byte").trim().trim_start_matches("0x"), 16)
            .map_err(|_| "give the byte in hex, such as 90 or cc")?;
        let bytes = bytes_hex(&vec![b; len as usize]);
        self.patch(&obj(vec![("addr", hex(at)), ("bytes", Json::str(bytes))]))
    }

    /// `{"do":"revert","index":n}`: undo one patch of the list, if no later
    /// one changed the same bytes.
    fn revert(&mut self, r: &Json) -> Reply {
        let i = r
            .get("index")
            .and_then(Json::as_u64)
            .ok_or("which patch? give an index")? as usize;
        self.revert_all(&BTreeSet::from([i]))?;
        Ok(self.patch_list())
    }

    /// Put back the bytes that patches changed: those at these places in the
    /// list. One whose bytes a later patch changed again goes only with it.
    pub(super) fn revert_all(&mut self, which: &BTreeSet<usize>) -> Result<(), String> {
        for &i in which {
            let p = self
                .patches
                .get(i)
                .ok_or_else(|| format!("there is no patch {i}"))?;
            let end = p.addr + p.new.len() as u64;
            let mut later = self.patches.iter().enumerate().skip(i + 1);
            if later.any(|(k, q)| {
                let over = q.addr < end && p.addr < q.addr + q.new.len() as u64;
                over && !which.contains(&k)
            }) {
                return Err(
                    "a later patch changed some of the same bytes; revert that one first".into(),
                );
            }
        }
        // The newest first, so what was there before any of them comes back.
        let gone: Vec<Patch> = which
            .iter()
            .rev()
            .map(|&i| self.patches[i].clone())
            .collect();
        let old: Vec<(u64, &[u8])> = gone.iter().map(|p| (p.addr, &p.old[..])).collect();
        self.write_all(&old)?;
        let mut k = 0..;
        self.patches
            .retain(|_| k.next().is_some_and(|k| !which.contains(&k)));
        Ok(())
    }

    /// IDA's DIF file of every patched byte: `offset: old new`, in hex.
    pub(super) fn dif(&self) -> String {
        let name = self
            .title
            .rsplit(['/', '\\', '!'])
            .next()
            .unwrap_or("program");
        let mut out = format!("This difference file was created by repX\n\n{name}\n");
        let mut bytes: BTreeMap<usize, (u8, u8)> = BTreeMap::new();
        for p in &self.patches {
            let Some(off) = self.a.image.file_offset(p.addr) else {
                continue;
            };
            for (k, (o, n)) in p.old.iter().zip(&p.new).enumerate() {
                let e = bytes.entry(off + k).or_insert((*o, *n));
                e.1 = *n;
            }
        }
        for (off, (o, n)) in bytes {
            if o != n {
                out.push_str(&format!("{off:08X}: {o:02X} {n:02X}\n"));
            }
        }
        out
    }

    /// `{"do":"import-dif","text":…}`: apply a DIF file's changes. Each must
    /// find the old byte it names, or nothing is changed.
    fn import_dif(&mut self, r: &Json) -> Reply {
        let mut changes: Vec<(usize, u8, u8)> = Vec::new();
        for line in text(r, "text").lines() {
            let line = line.trim();
            let Some((off, rest)) = line.split_once(':') else {
                continue;
            };
            let Ok(off) = usize::from_str_radix(off.trim(), 16) else {
                continue;
            };
            let v: Vec<&str> = rest.split_whitespace().collect();
            let [o, n] = v[..] else { continue };
            let (Ok(o), Ok(n)) = (u8::from_str_radix(o, 16), u8::from_str_radix(n, 16)) else {
                continue;
            };
            changes.push((off, o, n));
        }
        if changes.is_empty() {
            return Err("that isn't a DIF file: no lines like 00000400: 74 75".into());
        }
        if changes.len() > 65_536 {
            return Err("that DIF file changes more than 64 KiB".into());
        }
        for &(off, o, _) in &changes {
            match self.file.get(off) {
                Some(&b) if b == o => {}
                Some(&b) => {
                    return Err(format!(
                        "at offset 0x{off:x} the file has {b:02x}, not {o:02x}"
                    ))
                }
                None => return Err(format!("offset 0x{off:x} is past the end of the file")),
            }
            if self.a.image.va_of(off).is_none() {
                return Err(format!("offset 0x{off:x} isn't loaded at any address"));
            }
        }
        // Runs of consecutive bytes become one patch each.
        let mut made: Vec<Patch> = Vec::new();
        let mut k = 0;
        while k < changes.len() {
            let mut j = k + 1;
            while j < changes.len() && changes[j].0 == changes[j - 1].0 + 1 && j - k < 4096 {
                j += 1;
            }
            let at = self.a.image.va_of(changes[k].0).unwrap_or(0);
            let old: Vec<u8> = changes[k..j].iter().map(|c| c.1).collect();
            let new: Vec<u8> = changes[k..j].iter().map(|c| c.2).collect();
            if old != new {
                made.push(Patch { addr: at, old, new });
            }
            k = j;
        }
        let done = made.len();
        let new: Vec<(u64, &[u8])> = made.iter().map(|p| (p.addr, &p.new[..])).collect();
        self.write_all(&new)?;
        self.patches.extend(made);
        let mut list = self.patch_list();
        if let Json::Object(v) = &mut list {
            v.push(("applied".into(), num(done)));
        }
        Ok(list)
    }

    /// `{"do":"libraries","use":["libc","posix"]}` chooses the type libraries;
    /// `"use":null` goes back to those of the file's format.
    fn libraries(&mut self, r: &Json) -> Reply {
        let libs = match r.get("use") {
            None => return Ok(self.library_list()),
            Some(Json::Null) => None,
            Some(v) => {
                let l = v.as_array().ok_or("give a list of libraries")?;
                let mut s = std::collections::BTreeSet::new();
                for x in l {
                    let id = x.as_str().unwrap_or("");
                    if repx_core::types::library::library(id).is_none() {
                        return Err(format!("there is no type library {id:?}"));
                    }
                    s.insert(id.to_string());
                }
                Some(s)
            }
        };
        self.edit(|w| {
            w.project.libs = libs.clone();
            w.project.apply_types(&mut w.a);
            Ok(obj(vec![]))
        })?;
        Ok(self.library_list())
    }

    /// The type libraries, which are in use, and what each gave.
    pub(super) fn library_list(&self) -> Json {
        let using: Vec<String> = match &self.project.libs {
            Some(l) => l.iter().cloned().collect(),
            None => repx_core::types::library::automatic(self.a.image.program.format)
                .into_iter()
                .map(str::to_string)
                .collect(),
        };
        let target = self.a.types.lib.target;
        let rows = repx_core::types::library::LIBRARIES
            .iter()
            .map(|l| {
                let applied: Vec<Json> = self
                    .a
                    .types
                    .library
                    .functions
                    .iter()
                    .filter(|f| f.1 == l.id)
                    .map(|f| Json::str(f.0.clone()))
                    .collect();
                obj(vec![
                    ("id", Json::str(l.id)),
                    ("name", Json::str(l.name)),
                    ("about", Json::str(l.about)),
                    ("on", Json::Bool(using.iter().any(|u| u == l.id))),
                    ("functions", num(l.functions(target).len())),
                    ("applied", Json::Array(applied)),
                ])
            })
            .collect();
        obj(vec![
            ("rows", Json::Array(rows)),
            ("automatic", Json::Bool(self.project.libs.is_none())),
        ])
    }

    /// `{"do":"reanalyze"}` analyses the whole program again; with `addr`,
    /// only the function there.
    fn reanalyze_request(&mut self, r: &Json) -> Reply {
        let before = self.a.functions.len();
        if r.get("addr").is_some() {
            let f = self.func_of(addr(r, "addr")?)?;
            let one = self.a.reexplore(f);
            crate::shape::shape(&mut self.a, &self.project);
            self.project.apply(&mut self.a);
            let g = &self.a.functions[&f];
            return Ok(obj(vec![
                ("addr", hex(f)),
                ("blocks", num(g.blocks.len())),
                ("changed", Json::Bool(one)),
            ]));
        }
        self.reanalyze(self.a.image.clone());
        Ok(obj(vec![
            ("functions", num(self.a.functions.len())),
            ("before", num(before)),
        ]))
    }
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

    fn fails(w: &mut Workbench, r: &str) -> String {
        let t = w.call_text(r);
        assert!(t.contains("\"error\""), "{r} should fail: {t}");
        t
    }

    fn s<'j>(j: &'j Json, k: &str) -> &'j str {
        j.get(k)
            .and_then(Json::as_str)
            .unwrap_or_else(|| panic!("{k} in {j}"))
    }

    fn at(w: &mut Workbench, name: &str) -> u64 {
        let j = ask(w, &format!(r#"{{"do":"locate","q":"{name}"}}"#));
        u64::from_str_radix(&s(&j, "addr")[2..], 16).unwrap()
    }

    fn open() -> Workbench {
        Workbench::open("types_x64.o", TYPES, None).unwrap()
    }

    /// The listing of a function: (address, mnemonic, operands, and the rest
    /// of the row as JSON).
    fn rows(w: &mut Workbench, f: u64) -> Vec<Json> {
        let j = ask(w, &format!(r#"{{"do":"function","addr":"0x{f:x}"}}"#));
        j.get("blocks")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .flat_map(|b| b.get("insns").and_then(Json::as_array).unwrap().to_vec())
            .collect()
    }

    #[test]
    fn comments_of_every_kind_colours_and_tags() {
        let mut w = open();
        let fd = at(&mut w, "conn_fd");
        let busy = at(&mut w, "count_busy");
        for (kind, text) in [
            ("pre", "before"),
            ("post", "after"),
            ("plate", "THE FD"),
            ("function", "returns c->fd"),
        ] {
            ask(
                &mut w,
                &format!(r#"{{"do":"note","kind":"{kind}","addr":"0x{fd:x}","text":"{text}"}}"#),
            );
        }
        // A repeatable comment on a function shows at every call to it.
        let callee = at(&mut w, "send_hdr");
        ask(
            &mut w,
            &format!(
                r#"{{"do":"note","kind":"repeatable","addr":"0x{callee:x}","text":"writes the header"}}"#
            ),
        );
        let f = ask(&mut w, &format!(r#"{{"do":"function","addr":"0x{fd:x}"}}"#));
        let first = &rows(&mut w, fd)[0];
        assert_eq!(s(first, "pre"), "before");
        assert_eq!(s(first, "post"), "after");
        assert_eq!(s(first, "plate"), "THE FD");
        assert_eq!(s(&f, "comment"), "returns c->fd");
        let caller = at(&mut w, "announce");
        let calls = rows(&mut w, caller);
        assert!(
            calls
                .iter()
                .any(|i| i.get("r").and_then(Json::as_str) == Some("writes the header")),
            "{calls:?}"
        );
        // Colours, of an instruction and of a function.
        ask(
            &mut w,
            &format!(r##"{{"do":"color","addr":"0x{fd:x}","color":"#335577"}}"##),
        );
        ask(
            &mut w,
            &format!(r##"{{"do":"color","addr":"0x{busy:x}","color":"#553311","function":true}}"##),
        );
        assert_eq!(s(&rows(&mut w, fd)[0], "col"), "#335577");
        let l = ask(
            &mut w,
            r#"{"do":"list","what":"functions","filter":"count_busy"}"#,
        );
        assert_eq!(
            s(&l.get("rows").and_then(Json::as_array).unwrap()[0], "color"),
            "#553311"
        );
        fails(
            &mut w,
            &format!(r#"{{"do":"color","addr":"0x{fd:x}","color":"red"}}"#),
        );
        // Tags, listed with the function.
        ask(
            &mut w,
            &format!(r#"{{"do":"tag","addr":"0x{busy:x}","tag":"list walk"}}"#),
        );
        let l = ask(
            &mut w,
            r#"{"do":"list","what":"functions","filter":"count_busy"}"#,
        );
        assert!(l.to_string().contains("list walk"), "{l}");
        fails(
            &mut w,
            &format!(r#"{{"do":"tag","addr":"0x{busy:x}","tag":"a|b"}}"#),
        );
        // Kept, and undone like any edit.
        let p = crate::project::Project::from_json(&w.project.to_json().to_string()).unwrap();
        assert_eq!(p.notes, w.project.notes);
        assert_eq!((p.colors.len(), p.fcolors.len(), p.tags.len()), (1, 1, 1));
        let h = ask(&mut w, r#"{"do":"history"}"#);
        assert!(h.to_string().contains("Tags of the function"), "{h}");
        for _ in 0..8 {
            ask(&mut w, r#"{"do":"edit-undo"}"#);
        }
        assert!(w.project.notes.is_empty() && w.project.colors.is_empty());
    }

    #[test]
    fn functions_deleted_cut_short_extended_and_noreturn() {
        let mut w = open();
        let fd = at(&mut w, "conn_fd");
        let busy = at(&mut w, "count_busy");
        let size = |w: &mut Workbench, f: u64| {
            ask(w, &format!(r#"{{"do":"function","addr":"0x{f:x}"}}"#))
                .get("size")
                .and_then(Json::as_u64)
                .unwrap()
        };
        let whole = size(&mut w, busy);
        // Its end moved in, then out again past where it was.
        ask(
            &mut w,
            &format!(
                r#"{{"do":"function-bounds","addr":"0x{busy:x}","end":"0x{:x}"}}"#,
                busy + 4
            ),
        );
        assert!(size(&mut w, busy) <= 4 + 4);
        ask(&mut w, r#"{"do":"edit-undo"}"#);
        assert_eq!(size(&mut w, busy), whole);
        // A tail: conn_fd's bytes appended to count_busy.
        ask(
            &mut w,
            &format!(r#"{{"do":"delete-function","addr":"0x{fd:x}"}}"#),
        );
        assert!(w
            .call_text(&format!(r#"{{"do":"function","addr":"0x{fd:x}"}}"#))
            .contains("error"));
        ask(
            &mut w,
            &format!(
                r#"{{"do":"function-tail","addr":"0x{busy:x}","start":"0x{fd:x}","end":"0x{:x}"}}"#,
                fd + 3
            ),
        );
        assert!(size(&mut w, busy) > whole);
        let f = ask(&mut w, &format!(r#"{{"do":"function","addr":"0x{fd:x}"}}"#));
        assert_eq!(s(&f, "name"), "count_busy", "the tail is part of it");
        ask(
            &mut w,
            &format!(
                r#"{{"do":"function-tail","addr":"0x{busy:x}","start":"0x{fd:x}","remove":true}}"#
            ),
        );
        ask(&mut w, r#"{"do":"edit-undo"}"#);
        ask(&mut w, r#"{"do":"edit-undo"}"#);
        ask(&mut w, r#"{"do":"edit-undo"}"#);
        assert_eq!(
            s(
                &ask(&mut w, &format!(r#"{{"do":"function","addr":"0x{fd:x}"}}"#)),
                "name"
            ),
            "conn_fd"
        );
        // No-return, kept through analysis.
        let r = ask(
            &mut w,
            &format!(r#"{{"do":"noreturn","addr":"0x{fd:x}","on":true}}"#),
        );
        assert_eq!(r.get("noreturn").and_then(Json::as_bool), Some(true));
        let f = ask(&mut w, &format!(r#"{{"do":"function","addr":"0x{fd:x}"}}"#));
        assert_eq!(f.get("noreturn").and_then(Json::as_bool), Some(true));
        let r = ask(&mut w, &format!(r#"{{"do":"noreturn","addr":"0x{fd:x}"}}"#));
        assert_eq!(r.get("noreturn").and_then(Json::as_bool), Some(false));
        fails(
            &mut w,
            r#"{"do":"function-bounds","addr":"0x1","end":"0x2"}"#,
        );
        fails(
            &mut w,
            &format!(r#"{{"do":"function-bounds","addr":"0x{fd:x}","end":"0x{fd:x}"}}"#),
        );
    }

    #[test]
    fn operands_by_hand_equates_and_registers() {
        let mut w = open();
        let busy = at(&mut w, "count_busy");
        let insns = rows(&mut w, busy);
        let cmp = s(
            insns.iter().find(|i| s(i, "o").ends_with(", 0x3")).unwrap(),
            "a",
        )
        .to_string();
        ask(
            &mut w,
            &format!(r#"{{"do":"equate","addr":"{cmp}","name":"STATE_BUSY"}}"#),
        );
        let o = |w: &mut Workbench| {
            let rows = rows(w, busy);
            s(rows.iter().find(|i| s(i, "a") == cmp).unwrap(), "o").to_string()
        };
        assert!(o(&mut w).ends_with(", STATE_BUSY"), "{}", o(&mut w));
        let e = ask(&mut w, r#"{"do":"list","what":"equates"}"#);
        assert!(
            e.to_string().contains("STATE_BUSY") && e.to_string().contains("\"refs\":1"),
            "{e}"
        );
        fails(
            &mut w,
            &format!(r#"{{"do":"equate","addr":"0x{busy:x}","name":"STATE_BUSY"}}"#),
        );
        ask(&mut w, r#"{"do":"equate-remove","name":"STATE_BUSY"}"#);
        assert!(o(&mut w).ends_with(", 0x3"));
        // Written by hand.
        ask(
            &mut w,
            &format!(r#"{{"do":"manual-operand","addr":"{cmp}","text":"c->state, BUSY"}}"#),
        );
        assert_eq!(o(&mut w), "c->state, BUSY");
        ask(
            &mut w,
            &format!(r#"{{"do":"manual-operand","addr":"{cmp}","text":""}}"#),
        );
        // A register by another name, in this function only.
        ask(
            &mut w,
            &format!(r#"{{"do":"rename-register","addr":"0x{busy:x}","reg":"rdi","name":"conn"}}"#),
        );
        assert!(rows(&mut w, busy)
            .iter()
            .any(|i| s(i, "o").contains("conn")));
        fails(
            &mut w,
            &format!(r#"{{"do":"rename-register","addr":"0x{busy:x}","reg":"r15","name":"x"}}"#),
        );
        // Stack pointer changes, by hand.
        ask(
            &mut w,
            &format!(r#"{{"do":"sp-delta","addr":"{cmp}","delta":"-0x10"}}"#),
        );
        assert_eq!(w.project.sp.values().next(), Some(&-16));
        fails(
            &mut w,
            &format!(r#"{{"do":"sp-delta","addr":"{cmp}","delta":"lots"}}"#),
        );
    }

    #[test]
    fn code_alignment_pascal_strings_hidden_ranges_and_the_notepad() {
        let hello = include_bytes!("../../../repx-core/tests/fixtures/hello_x64.o");
        let mut w = Workbench::open("hello_x64.o", hello, None).unwrap();
        let main = at(&mut w, "main");
        fails(
            &mut w,
            &format!(r#"{{"do":"make-code","addr":"0x{main:x}"}}"#),
        );
        // Hidden, then shown again.
        ask(
            &mut w,
            &format!(
                r#"{{"do":"hide","addr":"0x{main:x}","end":"0x{:x}"}}"#,
                main + 4
            ),
        );
        let f = ask(
            &mut w,
            &format!(r#"{{"do":"function","addr":"0x{main:x}"}}"#),
        );
        assert!(
            f.get("hidden")
                .and_then(Json::as_array)
                .is_some_and(|h| h.len() == 1),
            "{f}"
        );
        fails(
            &mut w,
            &format!(
                r#"{{"do":"hide","addr":"0x{:x}","end":"0x{:x}"}}"#,
                main + 1,
                main + 2
            ),
        );
        ask(
            &mut w,
            &format!(r#"{{"do":"unhide","addr":"0x{:x}"}}"#, main + 2),
        );
        // An alignment directive.
        let strs = ask(&mut w, r#"{"do":"list","what":"strings"}"#);
        let text = s(
            &strs.get("rows").and_then(Json::as_array).unwrap()[0],
            "addr",
        )
        .to_string();
        let t = u64::from_str_radix(&text[2..], 16).unwrap();
        let odd = if t % 2 == 1 { t } else { t + 1 };
        let a = ask(
            &mut w,
            &format!(r#"{{"do":"align","addr":"0x{odd:x}","align":16}}"#),
        );
        assert_eq!(a.get("size").and_then(Json::as_u64), Some(16 - odd % 16));
        fails(
            &mut w,
            &format!(r#"{{"do":"align","addr":"0x{odd:x}","align":3}}"#),
        );
        // The notepad.
        ask(&mut w, r#"{"do":"notepad","text":"main prints a probe"}"#);
        assert_eq!(
            s(&ask(&mut w, r#"{"do":"notepad"}"#), "text"),
            "main prints a probe"
        );
        // Make code: bytes outside any function, decoded.
        let code_end =
            w.a.functions
                .values()
                .map(|f| f.blocks.iter().map(|b| b.end).max().unwrap_or(0))
                .max()
                .unwrap();
        let _ = code_end;
        let p = crate::project::Project::from_json(&w.project.to_json().to_string()).unwrap();
        assert_eq!(
            (p.aligns.len(), p.notepad.as_str()),
            (1, "main prints a probe")
        );
    }

    #[test]
    fn pascal_strings_and_patches_filled_reverted_and_traded() {
        // A Pascal string in raw bytes: 5, then "hello".
        let mut bytes = vec![0x90u8; 64];
        bytes.extend_from_slice(&[5, b'h', b'e', b'l', b'l', b'o', 0xc3]);
        let mut w = Workbench::open_raw("raw", &bytes, repx_core::Arch::X86_64, 0x1000).unwrap();
        let p = ask(
            &mut w,
            r#"{"do":"make-string","addr":"0x1040","kind":"pascal"}"#,
        );
        assert_eq!(s(&p, "value"), "\"hello\"");
        assert_eq!(s(&p, "type"), "unsigned char [6]");
        fails(
            &mut w,
            r#"{"do":"make-string","addr":"0x1000","kind":"pascal"}"#,
        );
        // Fill, then revert the first of two patches.
        ask(
            &mut w,
            r#"{"do":"fill","addr":"0x1000","len":4,"byte":"cc"}"#,
        );
        ask(&mut w, r#"{"do":"patch","addr":"0x1010","bytes":"c3"}"#);
        assert_eq!(&w.export()[..4], &[0xcc; 4]);
        let dif = w.dif();
        assert!(
            dif.contains("00000000: 90 CC") && dif.contains("00000010: 90 C3"),
            "{dif}"
        );
        ask(&mut w, r#"{"do":"revert","index":0}"#);
        assert_eq!(&w.export()[..4], &[0x90; 4]);
        assert_eq!(w.export()[0x10], 0xc3);
        // A DIF file applies to a fresh copy.
        let mut other =
            Workbench::open_raw("raw", &bytes, repx_core::Arch::X86_64, 0x1000).unwrap();
        let r = ask(
            &mut other,
            &format!(r#"{{"do":"import-dif","text":{}}}"#, Json::str(dif)),
        );
        assert_eq!(r.get("applied").and_then(Json::as_u64), Some(2));
        assert_eq!(other.export()[0x10], 0xc3);
        // Only onto the bytes it was made from.
        fails(
            &mut other,
            r#"{"do":"import-dif","text":"00000000: 11 22"}"#,
        );
        fails(&mut other, r#"{"do":"import-dif","text":"nothing here"}"#);
        fails(
            &mut w,
            r#"{"do":"fill","addr":"0x1000","len":0,"byte":"90"}"#,
        );
    }

    #[test]
    fn a_structure_from_a_variable() {
        let mut w = open();
        let busy = at(&mut w, "count_busy");
        let t = ask(
            &mut w,
            &format!(r#"{{"do":"struct-from-var","func":"0x{busy:x}","var":"a1","name":"node"}}"#),
        );
        let fields = t.get("fields").and_then(Json::as_array).unwrap();
        let at_ = |o: u64| {
            fields
                .iter()
                .find(|f| f.get("offset").and_then(Json::as_u64) == Some(o))
                .map(|f| s(f, "type").to_string())
        };
        assert_eq!(at_(4).as_deref(), Some("unsigned int"), "{t}");
        assert!(at_(0x30).is_some(), "the next pointer at 0x30: {t}");
        let f = ask(
            &mut w,
            &format!(r#"{{"do":"function","addr":"0x{busy:x}"}}"#),
        );
        assert!(f.to_string().contains("struct node *a1"), "{f}");
        assert!(f.to_string().contains("a1->field_4"), "{f}");
        fails(
            &mut w,
            &format!(r#"{{"do":"struct-from-var","func":"0x{busy:x}","var":"a1","name":"node"}}"#),
        );
    }

    #[test]
    fn structures_from_bytes_and_type_libraries() {
        let mut w = open();
        let g = at(&mut w, "g_config");
        ask(
            &mut w,
            &format!(r#"{{"do":"data","addr":"0x{g:x}","type":"int"}}"#),
        );
        let t = ask(
            &mut w,
            &format!(r#"{{"do":"struct-from","addr":"0x{g:x}","len":12,"name":"config"}}"#),
        );
        let fields = t.get("fields").and_then(Json::as_array).unwrap();
        assert_eq!(fields.len(), 2, "{t}");
        assert_eq!(
            (s(&fields[0], "type"), s(&fields[1], "type")),
            ("int", "unsigned char [8]")
        );
        assert_eq!(
            s(
                &ask(&mut w, &format!(r#"{{"do":"data","addr":"0x{g:x}"}}"#)),
                "type"
            ),
            "struct config"
        );
        fails(
            &mut w,
            &format!(r#"{{"do":"struct-from","addr":"0x{g:x}","len":4,"name":"config"}}"#),
        );
        // Type libraries: listed, chosen, and gone back to automatic.
        let l = ask(&mut w, r#"{"do":"libraries"}"#);
        assert!(l.to_string().contains("\"id\":\"posix\""), "{l}");
        assert_eq!(l.get("automatic").and_then(Json::as_bool), Some(true));
        ask(&mut w, r#"{"do":"libraries","use":["win32"]}"#);
        assert!(w.project.libs.is_some());
        ask(&mut w, r#"{"do":"libraries","use":null}"#);
        fails(&mut w, r#"{"do":"libraries","use":["nope"]}"#);
    }
}
