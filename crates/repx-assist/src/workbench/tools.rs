//! Phase 5's tools: a calculator (IDA's `?`, x64dbg's), checksums of a
//! range (Ghidra's Checksum Generator), the file's entropy as a graph
//! (Ghidra's), snapshots of the work (IDA's database snapshots), and
//! comparing this file with another, taking names across (BinDiff, Ghidra's
//! Version Tracking).

use super::{addr, obj, text, Reply, Workbench};
use repx_core::analysis::Analysis;
use repx_core::image::Image;
use repx_core::Json;

// ---- the calculator ----

/// An expression over numbers and names: + - * / % << >> & | ^ ~ ! and
/// parentheses, 0x, 0o, 0b and plain decimal, and a name for its address.
struct Calc<'a> {
    s: &'a [u8],
    i: usize,
    name: &'a dyn Fn(&str) -> Option<u64>,
}

impl Calc<'_> {
    fn ws(&mut self) {
        while self.s.get(self.i).is_some_and(|c| c.is_ascii_whitespace()) {
            self.i += 1;
        }
    }
    fn peek(&mut self) -> Option<u8> {
        self.ws();
        self.s.get(self.i).copied()
    }
    fn eat(&mut self, t: &str) -> bool {
        self.ws();
        if self.s[self.i..].starts_with(t.as_bytes()) {
            self.i += t.len();
            true
        } else {
            false
        }
    }
    /// Binary operators by precedence, loosest first.
    fn binary(&mut self, level: usize) -> Result<i128, String> {
        const LEVELS: [&[&str]; 6] = [
            &["|"],
            &["^"],
            &["&"],
            &["<<", ">>"],
            &["+", "-"],
            &["*", "/", "%"],
        ];
        if level == LEVELS.len() {
            return self.unary();
        }
        let mut v = self.binary(level + 1)?;
        'more: loop {
            for op in LEVELS[level] {
                if self.eat(op) {
                    let r = self.binary(level + 1)?;
                    v = match *op {
                        "|" => v | r,
                        "^" => v ^ r,
                        "&" => v & r,
                        "<<" => v
                            .checked_shl(u32::try_from(r).map_err(|_| "shift out of range")?)
                            .ok_or("shift out of range")?,
                        ">>" => v
                            .checked_shr(u32::try_from(r).map_err(|_| "shift out of range")?)
                            .ok_or("shift out of range")?,
                        "+" => v.checked_add(r).ok_or("too large")?,
                        "-" => v.checked_sub(r).ok_or("too large")?,
                        "*" => v.checked_mul(r).ok_or("too large")?,
                        "/" => v.checked_div(r).ok_or("division by zero")?,
                        _ => v.checked_rem(r).ok_or("division by zero")?,
                    };
                    continue 'more;
                }
            }
            return Ok(v);
        }
    }
    fn unary(&mut self) -> Result<i128, String> {
        if self.eat("-") {
            return Ok(-self.unary()?);
        }
        if self.eat("~") {
            return Ok(!self.unary()?);
        }
        if self.eat("!") {
            return Ok((self.unary()? == 0) as i128);
        }
        if self.eat("+") {
            return self.unary();
        }
        self.atom()
    }
    fn atom(&mut self) -> Result<i128, String> {
        if self.eat("(") {
            let v = self.binary(0)?;
            if !self.eat(")") {
                return Err("a ( isn't closed".into());
            }
            return Ok(v);
        }
        let start = self.i;
        match self.peek() {
            Some(c) if c.is_ascii_digit() => {
                while self
                    .s
                    .get(self.i)
                    .is_some_and(|c| c.is_ascii_alphanumeric())
                {
                    self.i += 1;
                }
                let t = std::str::from_utf8(&self.s[start..self.i])
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let (digits, radix) = if let Some(h) = t.strip_prefix("0x") {
                    (h.to_string(), 16)
                } else if let Some(b) = t.strip_prefix("0b") {
                    (b.to_string(), 2)
                } else if let Some(o) = t.strip_prefix("0o") {
                    (o.to_string(), 8)
                } else if let Some(h) = t.strip_suffix('h') {
                    (h.to_string(), 16)
                } else {
                    (t.clone(), 10)
                };
                i128::from_str_radix(&digits, radix).map_err(|_| format!("{t} isn't a number"))
            }
            Some(c) if c.is_ascii_alphabetic() || c == b'_' || c == b'.' || c == b'$' => {
                while self
                    .s
                    .get(self.i)
                    .is_some_and(|c| c.is_ascii_alphanumeric() || b"_.$@?:".contains(c))
                {
                    self.i += 1;
                }
                let n = std::str::from_utf8(&self.s[start..self.i]).unwrap_or("");
                (self.name)(n)
                    .map(|v| v as i128)
                    .ok_or_else(|| format!("nothing is named {n}"))
            }
            Some(c) => Err(format!("{} wasn't expected", c as char)),
            None => Err("the expression ends too soon".into()),
        }
    }
}

/// The ways one value reads: as numbers of each width, bytes and text.
fn readings(v: i128) -> Json {
    let u = v as u64;
    let bytes_le: Vec<String> = u.to_le_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let text: String = u
        .to_le_bytes()
        .iter()
        .take_while(|&&b| b != 0)
        .map(|&b| {
            if (0x20..0x7f).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect();
    obj(vec![
        ("hex", Json::str(format!("0x{u:x}"))),
        ("dec", Json::str(v.to_string())),
        ("unsigned", Json::str(u.to_string())),
        ("oct", Json::str(format!("0o{u:o}"))),
        ("bin", Json::str(format!("0b{u:b}"))),
        ("i8", Json::str((u as i8).to_string())),
        ("i16", Json::str((u as i16).to_string())),
        ("i32", Json::str((u as i32).to_string())),
        ("u32", Json::str((u as u32).to_string())),
        ("f32", Json::str(format!("{}", f32::from_bits(u as u32)))),
        ("f64", Json::str(format!("{}", f64::from_bits(u)))),
        ("bytes-le", Json::str(bytes_le.join(" "))),
        (
            "bytes-be",
            Json::str(
                u.to_be_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(" "),
            ),
        ),
        ("text", Json::str(text)),
    ])
}

// ---- checksums ----

fn crc32(d: &[u8]) -> u32 {
    let mut c = !0u32;
    for &b in d {
        c ^= b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                0xedb8_8320 ^ (c >> 1)
            } else {
                c >> 1
            };
        }
    }
    !c
}

fn adler32(d: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in d {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    b << 16 | a
}

impl Workbench {
    /// `{"do":"calc","expr":…}`: an expression's value, read every way.
    pub(super) fn calc(&self, r: &Json) -> Reply {
        let e = text(r, "expr");
        if e.trim().is_empty() {
            return Err("give an expression, like main + 0x10 or 0x41424344".into());
        }
        let name = |n: &str| -> Option<u64> {
            self.a.find(n).map(|f| f.addr).or_else(|| {
                self.a
                    .image
                    .names
                    .iter()
                    .find(|(_, v)| *v == n)
                    .map(|(a, _)| *a)
            })
        };
        let mut c = Calc {
            s: e.as_bytes(),
            i: 0,
            name: &name,
        };
        let v = c.binary(0)?;
        if c.peek().is_some() {
            return Err(format!("{} wasn't expected", e[c.i..].trim()));
        }
        Ok(readings(v))
    }

    /// `{"do":"checksum","addr":…,"len":…}` (or `"end"`): checksums and
    /// hashes of the bytes there, as the file holds them.
    pub(super) fn checksum(&self, r: &Json) -> Reply {
        let start = addr(r, "addr")?;
        let len = match r.get("len").and_then(Json::as_u64) {
            Some(n) => n,
            None => addr(r, "end")?
                .checked_sub(start)
                .ok_or("the end is before the start")?,
        };
        if len == 0 || len > 1 << 28 {
            return Err("give a length between 1 byte and 256 MB".into());
        }
        let d = self.a.image.bytes(start);
        let d = d
            .get(..len as usize)
            .ok_or("the range runs past what the file holds there")?;
        let sum8 = d.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        let xor8 = d.iter().fold(0u8, |a, &b| a ^ b);
        let sum32 = d.iter().fold(0u32, |a, &b| a.wrapping_add(b as u32));
        Ok(obj(vec![
            ("len", Json::U64(len)),
            ("crc32", Json::str(format!("{:08x}", crc32(d)))),
            ("adler32", Json::str(format!("{:08x}", adler32(d)))),
            ("md5", Json::str(repx_core::hash::md5(d))),
            ("sha1", Json::str(repx_core::hash::sha1(d))),
            ("sha256", Json::str(repx_core::hash::sha256(d))),
            ("sum8", Json::str(format!("{sum8:02x}"))),
            ("xor8", Json::str(format!("{xor8:02x}"))),
            ("sum32", Json::str(format!("{sum32:08x}"))),
        ]))
    }

    /// `{"do":"entropy-map","bins":N}`: entropy along the file, bin by bin,
    /// with where each section lies, for Ghidra's entropy graph.
    pub(super) fn entropy_map(&self, r: &Json) -> Reply {
        let bins = r
            .get("bins")
            .and_then(Json::as_u64)
            .unwrap_or(256)
            .clamp(8, 4096) as usize;
        let n = self.file.len();
        let step = n.div_ceil(bins).max(256);
        let values: Vec<Json> = self
            .file
            .chunks(step)
            .map(|c| Json::F64((repx_core::entropy::shannon(c) * 1000.0).round() / 1000.0))
            .collect();
        let sections: Vec<Json> = self
            .a
            .image
            .program
            .sections
            .iter()
            .filter(|s| s.size > 0)
            .map(|s| {
                obj(vec![
                    ("name", Json::str(s.name.clone())),
                    ("offset", Json::U64(s.offset)),
                    ("size", Json::U64(s.size)),
                ])
            })
            .collect();
        Ok(obj(vec![
            ("step", Json::U64(step as u64)),
            ("size", Json::U64(n as u64)),
            ("values", Json::Array(values)),
            ("sections", Json::Array(sections)),
        ]))
    }

    /// `{"do":"snapshot","name":…}` takes one; `"restore"` / `"delete"`
    /// with a name, or nothing, to list them.
    pub(super) fn snapshot(&mut self, r: &Json) -> Reply {
        let name = text(r, "name").trim().to_string();
        let list = |w: &Workbench| {
            Json::Array(
                w.project
                    .snapshots
                    .keys()
                    .map(|k| Json::str(k.clone()))
                    .collect(),
            )
        };
        match text(r, "act") {
            "" | "list" => Ok(obj(vec![("snapshots", list(self))])),
            "take" => {
                if name.is_empty() {
                    return Err("give the snapshot a name".into());
                }
                let mut now = self.project.clone();
                now.snapshots.clear();
                let json = now.to_json().to_string();
                self.edit(|w| {
                    w.project.snapshots.insert(name.clone(), json);
                    Ok(obj(vec![("snapshots", list(w))]))
                })
            }
            "restore" => {
                let saved = self
                    .project
                    .snapshots
                    .get(&name)
                    .cloned()
                    .ok_or_else(|| format!("there's no snapshot called {name}"))?;
                let then = crate::project::Project::from_json(&saved)
                    .ok_or("that snapshot can't be read")?;
                self.edit(|w| {
                    let keep = std::mem::take(&mut w.project.snapshots);
                    let mut p = then;
                    p.path_from(&w.project);
                    p.snapshots = keep;
                    let reshape = p.shapes_differ(&w.project);
                    w.project = p;
                    if reshape {
                        w.reanalyze(w.a.image.clone());
                    } else {
                        w.project.apply(&mut w.a);
                    }
                    Ok(obj(vec![("restored", Json::str(name.clone()))]))
                })
            }
            "delete" => self.edit(|w| {
                w.project
                    .snapshots
                    .remove(&name)
                    .ok_or_else(|| format!("there's no snapshot called {name}"))?;
                Ok(obj(vec![("snapshots", list(w))]))
            }),
            a => Err(format!("{a} isn't take, restore, delete or list")),
        }
    }

    /// The other file of a comparison, analyzed.
    fn other(r: &Json) -> Result<Analysis, String> {
        let bytes = super::interop::unbase64(text(r, "data"));
        if bytes.is_empty() {
            return Err("give the other file's bytes as base64 in data".into());
        }
        let im = Image::load(&bytes).ok_or("the other file can't be read")?;
        Ok(Analysis::run(im))
    }

    /// `{"do":"diff","data":base64}`: this file's functions paired with
    /// another's — by name, identical code, then likeness — as BinDiff does.
    pub(super) fn compare(&self, r: &Json) -> Reply {
        let o = Self::other(r)?;
        let m = repx_core::diff::diff(&self.a, &o);
        let name = |a: &Analysis, x: Option<u64>| {
            x.and_then(|v| a.functions.get(&v))
                .map_or(Json::Null, |f| Json::str(f.name.clone()))
        };
        let (mut same, mut changed, mut gone, mut new) = (0, 0, 0, 0);
        let rows: Vec<Json> = m
            .iter()
            .map(|x| {
                match (x.old, x.new) {
                    (Some(_), Some(_)) if x.similarity >= 0.999 => same += 1,
                    (Some(_), Some(_)) => changed += 1,
                    (Some(_), None) => gone += 1,
                    _ => new += 1,
                }
                obj(vec![
                    (
                        "here",
                        x.old.map_or(Json::Null, |v| Json::str(format!("0x{v:x}"))),
                    ),
                    (
                        "there",
                        x.new.map_or(Json::Null, |v| Json::str(format!("0x{v:x}"))),
                    ),
                    ("name", name(&self.a, x.old)),
                    ("theirs", name(&o, x.new)),
                    (
                        "similarity",
                        Json::F64((x.similarity as f64 * 1000.0).round() / 1000.0),
                    ),
                ])
            })
            .collect();
        Ok(obj(vec![
            ("identical", Json::U64(same)),
            ("changed", Json::U64(changed)),
            ("only_here", Json::U64(gone)),
            ("only_there", Json::U64(new)),
            ("rows", Json::Array(rows)),
        ]))
    }

    /// `{"do":"diff-apply","data":base64,"least":0.9}`: names from the other
    /// file for this file's unnamed functions it pairs with, as one edit.
    pub(super) fn compare_apply(&mut self, r: &Json) -> Reply {
        let o = Self::other(r)?;
        let least = match r.get("least") {
            Some(Json::F64(v)) => *v as f32,
            Some(Json::U64(v)) => *v as f32,
            _ => 0.9,
        };
        let pairs: Vec<(u64, String)> = repx_core::diff::diff(&self.a, &o)
            .into_iter()
            .filter(|m| m.similarity >= least)
            .filter_map(|m| {
                let mine = self.a.functions.get(&m.old?)?;
                let theirs = o.functions.get(&m.new?)?;
                (!mine.named && theirs.named && !self.project.names.contains_key(&mine.addr))
                    .then(|| (mine.addr, theirs.name.clone()))
            })
            .collect();
        if pairs.is_empty() {
            return Err("no unnamed function here pairs with a named one there".into());
        }
        let mut named = 0;
        self.edit(|w| {
            for (a, n) in &pairs {
                let n: String = n
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || "_:.$~<>".contains(c) {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                if w.project.rename(&mut w.a, *a, &n).is_ok() {
                    named += 1;
                }
            }
            Ok(obj(vec![("named", Json::U64(named))]))
        })
    }
}

impl Workbench {
    /// `{"do":"apply-sigs","text":…}`: a library signature file (repx
    /// sigmake), naming the functions it matches, as one edit.
    pub(super) fn apply_sigs(&mut self, r: &Json) -> Reply {
        let lib = repx_core::sigs::from_text(text(r, "text"))?;
        let found = repx_core::sigs::apply(&self.a, std::slice::from_ref(&lib));
        let mut named = Vec::new();
        self.edit(|w| {
            for (a, n) in &found {
                let n: String = n
                    .chars()
                    .map(|c| {
                        if c.is_ascii_alphanumeric() || "_:.$~<>".contains(c) {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect();
                if w.project.rename(&mut w.a, *a, &n).is_ok() {
                    named.push((*a, n));
                }
            }
            Ok(obj(vec![
                ("library", Json::str(lib.name.clone())),
                ("signatures", Json::U64(lib.sigs.len() as u64)),
                ("named", Json::U64(named.len() as u64)),
            ]))
        })
        .inspect(|_| self.sigs_applied.push((lib.name.clone(), named.clone())))
    }

    /// What signature files named this session, as IDA's Signatures window.
    pub(super) fn signatures_applied(&self) -> Json {
        Json::Array(
            self.sigs_applied
                .iter()
                .map(|(lib, named)| {
                    obj(vec![
                        ("library", Json::str(lib.clone())),
                        ("count", Json::U64(named.len() as u64)),
                        (
                            "named",
                            Json::Array(
                                named
                                    .iter()
                                    .map(|(a, n)| {
                                        obj(vec![
                                            ("addr", Json::str(format!("0x{a:x}"))),
                                            ("name", Json::str(n.clone())),
                                        ])
                                    })
                                    .collect(),
                            ),
                        ),
                    ])
                })
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::Workbench;
    use repx_core::Json;

    const ELF: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/types_x64.o");
    const STRIPPED: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/libflow_x64.so");
    const NAMED: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/flow_x64.o");

    fn call(w: &mut Workbench, r: &str) -> Json {
        Json::parse(&w.call_text(r)).unwrap()
    }
    fn s<'j>(j: &'j Json, k: &str) -> &'j str {
        j.get(k)
            .and_then(Json::as_str)
            .unwrap_or_else(|| panic!("no {k} in {j}"))
    }

    #[test]
    fn calculator_reads_numbers_names_and_operators() {
        let mut w = Workbench::open("types_x64.o", ELF, None).unwrap();
        let r = call(&mut w, r#"{"do":"calc","expr":"(0x10 + 0b11) * 2 - 0o7"}"#);
        assert_eq!(s(&r, "dec"), "31");
        assert_eq!(s(&r, "hex"), "0x1f");
        let r = call(&mut w, r#"{"do":"calc","expr":"count_busy + 4"}"#);
        assert_eq!(s(&r, "hex"), "0x400044");
        let r = call(&mut w, r#"{"do":"calc","expr":"-1"}"#);
        assert_eq!(s(&r, "hex"), "0xffffffffffffffff");
        assert_eq!(s(&r, "i8"), "-1");
        let r = call(&mut w, r#"{"do":"calc","expr":"0x44434241"}"#);
        assert_eq!(s(&r, "text"), "ABCD");
        assert_eq!(s(&r, "bytes-le"), "41 42 43 44 00 00 00 00");
        let r = call(&mut w, r#"{"do":"calc","expr":"0x3f800000"}"#);
        assert_eq!(s(&r, "f32"), "1");
        let r = call(&mut w, r#"{"do":"calc","expr":"1 << 4 | 1 & ~0 ^ 3"}"#);
        assert_eq!(s(&r, "dec"), "18");
        for bad in ["1 / 0", "nope + 1", "(1", "1 +", "1 2"] {
            assert!(
                call(&mut w, &format!(r#"{{"do":"calc","expr":"{bad}"}}"#))
                    .get("error")
                    .is_some(),
                "{bad}"
            );
        }
    }

    #[test]
    fn checksums_of_a_range() {
        let mut w = Workbench::open("types_x64.o", ELF, None).unwrap();
        // conn_fd is `mov eax, [rdi]; ret`: 8b 07 c3.
        let r = call(&mut w, r#"{"do":"checksum","addr":"0x400000","len":3}"#);
        assert_eq!(s(&r, "md5"), repx_core::hash::md5(&[0x8b, 0x07, 0xc3]));
        assert_eq!(s(&r, "sum8"), "55");
        assert_eq!(s(&r, "xor8"), "4f");
        // CRC-32 and Adler-32 of "123456789", their check values.
        assert_eq!(format!("{:08x}", super::crc32(b"123456789")), "cbf43926");
        assert_eq!(format!("{:08x}", super::adler32(b"Wikipedia")), "11e60398");
        assert!(
            call(&mut w, r#"{"do":"checksum","addr":"0x400000","len":0}"#)
                .get("error")
                .is_some()
        );
    }

    #[test]
    fn entropy_along_the_file() {
        let mut w = Workbench::open("types_x64.o", ELF, None).unwrap();
        let r = call(&mut w, r#"{"do":"entropy-map","bins":16}"#);
        let v = r.get("values").and_then(Json::as_array).unwrap();
        assert!(!v.is_empty() && v.len() <= 16);
        assert!(v
            .iter()
            .all(|x| matches!(x, Json::F64(e) if (0.0..=8.0).contains(e))));
        assert!(r
            .get("sections")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .any(|x| x.get("name").and_then(Json::as_str) == Some(".text")));
    }

    #[test]
    fn snapshots_keep_and_bring_back_the_work() {
        let mut w = Workbench::open("types_x64.o", ELF, None).unwrap();
        call(
            &mut w,
            r#"{"do":"rename","addr":"0x400000","name":"before"}"#,
        );
        call(
            &mut w,
            r#"{"do":"snapshot","act":"take","name":"first look"}"#,
        );
        call(
            &mut w,
            r#"{"do":"rename","addr":"0x400000","name":"after"}"#,
        );
        let r = call(&mut w, r#"{"do":"snapshot"}"#);
        assert_eq!(r.get("snapshots").unwrap().to_string(), r#"["first look"]"#);
        call(
            &mut w,
            r#"{"do":"snapshot","act":"restore","name":"first look"}"#,
        );
        let f = call(&mut w, r#"{"do":"function","addr":"0x400000"}"#);
        assert_eq!(s(&f, "name"), "before");
        // Restoring keeps the snapshots, and can itself be undone.
        assert_eq!(
            call(&mut w, r#"{"do":"snapshot"}"#)
                .get("snapshots")
                .unwrap()
                .to_string(),
            r#"["first look"]"#
        );
        call(&mut w, r#"{"do":"edit-undo"}"#);
        assert_eq!(
            s(
                &call(&mut w, r#"{"do":"function","addr":"0x400000"}"#),
                "name"
            ),
            "after"
        );
        call(
            &mut w,
            r#"{"do":"snapshot","act":"delete","name":"first look"}"#,
        );
        assert_eq!(
            call(&mut w, r#"{"do":"snapshot"}"#)
                .get("snapshots")
                .unwrap()
                .to_string(),
            "[]"
        );
        assert!(
            call(&mut w, r#"{"do":"snapshot","act":"restore","name":"gone"}"#)
                .get("error")
                .is_some()
        );
    }

    #[test]
    fn signature_files_name_a_stripped_program() {
        const AR: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/libsig.a");
        const PROG: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/sigprog_x64.so");
        let members: Vec<(String, Vec<u8>)> = repx_core::container::members(AR)
            .unwrap()
            .iter()
            .map(|m| {
                (
                    m.name.clone(),
                    repx_core::container::extract(AR, m).unwrap(),
                )
            })
            .collect();
        let text = repx_core::sigs::to_text(&repx_core::sigs::make("libsig", &members));
        let mut w = Workbench::open("sigprog_x64.so", PROG, None).unwrap();
        let r = call(
            &mut w,
            &format!(r#"{{"do":"apply-sigs","text":{}}}"#, Json::str(text)),
        );
        assert_eq!(r.get("named").and_then(Json::as_u64), Some(10), "{r}");
        let applied = call(&mut w, r#"{"do":"signatures"}"#);
        assert!(
            applied
                .to_string()
                .contains("\"library\":\"libsig\",\"count\":10"),
            "{applied}"
        );
        call(&mut w, r#"{"do":"edit-undo"}"#);
        let names = call(&mut w, r#"{"do":"list","what":"functions"}"#).to_string();
        assert!(!names.contains("sig_crc32"), "one edit, undone");
    }

    #[test]
    fn comparing_takes_names_from_a_build_with_symbols() {
        // The stripped library and the object it was linked from: the same
        // code, one with names.
        let mut w = Workbench::open("libflow_x64.so", STRIPPED, None).unwrap();
        let b64 = super::super::interop::base64(NAMED);
        let r = call(&mut w, &format!(r#"{{"do":"diff","data":"{b64}"}}"#));
        // Position-independent code against the object's: close, not the
        // same, and each stripped function pairs with its name.
        let pairs: Vec<(String, String)> = r
            .get("rows")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .filter_map(|x| {
                Some((
                    x.get("name")?.as_str()?.to_string(),
                    x.get("theirs")?.as_str()?.to_string(),
                ))
            })
            .collect();
        for (mine, theirs) in [
            ("sub_1830", "work"),
            ("sub_1990", "die"),
            ("sub_19b0", "fail"),
            ("sub_1930", "on_flush"),
            ("check", "check"),
        ] {
            assert!(
                pairs.iter().any(|p| p.0 == mine && p.1 == theirs),
                "{mine} doesn't pair with {theirs}: {pairs:?}"
            );
        }
        assert_eq!(
            r.get("only_here").and_then(Json::as_u64),
            Some(2),
            "the two PLT stubs: {r}"
        );
        let r = call(&mut w, &format!(r#"{{"do":"diff-apply","data":"{b64}"}}"#));
        let named = r.get("named").and_then(Json::as_u64).unwrap_or(0);
        assert!(named >= 6, "{r}");
        let names: Vec<String> = call(&mut w, r#"{"do":"list","what":"functions"}"#)
            .get("rows")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .filter_map(|x| x.get("name").and_then(Json::as_str).map(str::to_string))
            .collect();
        for n in ["work", "die", "fail", "on_flush", "on_seek", "on_sync"] {
            assert!(names.iter().any(|x| x == n), "no {n} in {names:?}");
        }
        // One edit: undone at once.
        call(&mut w, r#"{"do":"edit-undo"}"#);
        let after: Vec<String> = call(&mut w, r#"{"do":"list","what":"functions"}"#)
            .get("rows")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .filter_map(|x| x.get("name").and_then(Json::as_str).map(str::to_string))
            .collect();
        assert!(!after.iter().any(|x| x == "work"));
    }
}
