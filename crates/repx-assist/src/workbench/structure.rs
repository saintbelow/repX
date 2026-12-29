//! `{"do":"structure"}`: every header and table of the open file, as a tree
//! with file offsets and sizes, for the "File structure" panel.

use super::{hex, obj, text, Reply, Workbench};
use repx_core::structure::{self, Node};
use repx_core::{Format, Json};

impl Workbench {
    /// The tree for the file as opened (patches included), or the part at
    /// `"path"`, names joined by `/`.
    pub(super) fn structure(&self, r: &Json) -> Reply {
        let root = structure::of(&self.file);
        let path = text(r, "path");
        let node = if path.is_empty() {
            &root
        } else {
            root.get(path)
                .ok_or_else(|| format!("there is no {path:?} in this file's structure"))?
        };
        let mut j = node.to_json();
        if let Json::Object(f) = &mut j {
            f.push((
                "kind".into(),
                Json::str(structure::kind(&self.file).unwrap_or("file")),
            ));
            f.push(("nodes".into(), Json::U64(node.count() as u64)));
        }
        Ok(j)
    }
}

impl Workbench {
    /// `{"do":"relocations"}`: every relocation the file holds, as Ghidra's
    /// Relocation Table lists them: the address it changes, what it writes,
    /// and the table it is in. `filter` narrows to rows that mention it.
    /// Addresses are the program's: an object file's section offsets are
    /// placed where repX laid the section out, and a PE's RVAs get its base.
    pub(super) fn relocations(&self, r: &Json) -> Reply {
        let q = text(r, "filter").trim().to_lowercase();
        let (all, more) = self.relocated();
        let total = all.len();
        let rows = all
            .into_iter()
            .filter(|(addr, what, table)| {
                q.is_empty()
                    || what.to_lowercase().contains(&q)
                    || table.to_lowercase().contains(&q)
                    || format!("{addr:x}").contains(q.trim_start_matches("0x"))
            })
            .take(20_000)
            .map(|(addr, what, table)| {
                obj(vec![
                    ("addr", hex(addr)),
                    ("what", Json::str(what)),
                    ("table", Json::str(table)),
                    ("where", Json::str(self.place(addr))),
                ])
            })
            .collect();
        Ok(obj(vec![
            ("rows", Json::Array(rows)),
            ("total", Json::U64(total as u64)),
            ("more", Json::Bool(more)),
        ]))
    }

    /// Every relocation as (address, what it writes, its table), and whether
    /// the file holds more than are read.
    pub(super) fn relocated(&self) -> (Vec<(u64, String, String)>, bool) {
        let root = structure::of(&self.file);
        let mut tables = Vec::new();
        root.find_all("Relocations", &mut tables);
        root.find_all("Base relocations", &mut tables);
        let p = &self.a.image.program;
        let pe_base = matches!(p.format, Format::Pe).then(|| p.image_base.unwrap_or(0));
        // An ELF object has no segments, and its offsets count from a section.
        let object = matches!(p.format, Format::Elf) && p.segments.is_empty();
        let coff = matches!(p.format, Format::Coff);
        let (mut rows, mut more) = (Vec::new(), false);
        for t in tables {
            let mut entries = Vec::new();
            entries_of(t, &t.name, &mut entries, &mut more);
            for (table, e) in entries {
                let Some(at) = e
                    .name
                    .strip_prefix("0x")
                    .and_then(|h| u64::from_str_radix(h, 16).ok())
                else {
                    continue;
                };
                let addr = if let Some(base) = pe_base {
                    base.wrapping_add(at)
                } else if coff {
                    // ".text (section 5)": several may share a name.
                    let n = table.rsplit_once("(section ").map(|(_, n)| n);
                    let n = n.and_then(|n| n.trim_end_matches(')').parse::<usize>().ok());
                    let placed = &self.a.image.placed;
                    match n.and_then(|n| placed.get(n.checked_sub(1)?)) {
                        Some(&va) if va != 0 => va.wrapping_add(at),
                        // A section that isn't loaded has no address.
                        _ => continue,
                    }
                } else if object {
                    // ".rela.text (for .text)": where .text was laid out.
                    let section = table
                        .split_once("(for ")
                        .map(|(_, s)| s.trim_end_matches(')'));
                    let mut regions = self.a.image.regions.iter();
                    match section.and_then(|s| regions.find(|g| g.name == s)) {
                        Some(g) => g.va.wrapping_add(at),
                        // Debug information isn't loaded, so has no address.
                        None => continue,
                    }
                } else {
                    at
                };
                rows.push((addr, e.value.clone(), table));
            }
        }
        // A linked Mach-O calls them fixups, and packs them its own way.
        if matches!(p.format, Format::MachO | Format::MachOFat) {
            let slice = usize::try_from(p.file_base).unwrap_or(usize::MAX);
            let b = self.file.get(slice..).unwrap_or(&[]);
            let all = structure::macho::pointers(b).into_iter();
            rows.extend(all.map(|(a, what)| (a, what, "Fixups".to_string())));
        }
        (rows, more)
    }
}

/// The entries under a relocation table, with the name of the table each is
/// in: an ELF section such as `.rela.text (for .text)`, or a PE page.
fn entries_of<'n>(n: &'n Node, table: &str, out: &mut Vec<(String, &'n Node)>, more: &mut bool) {
    for c in &n.children {
        if c.name == "…" {
            *more = true;
        } else if c.children.is_empty() {
            out.push((table.to_string(), c));
        } else {
            let t = if c.name.starts_with("Page ") {
                format!("Base relocations, {}", c.name.to_lowercase())
            } else {
                c.name.clone()
            };
            entries_of(c, &t, out, more);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::Workbench;
    use repx_core::Json;

    const PE: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/formats/pe_full_x64.dll");
    const ELF: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/hello_x64.o");
    const COFF: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/panics_x64.obj");

    /// A section that isn't loaded, as debug information isn't, has no
    /// address, so neither do its relocations.
    #[test]
    fn relocations_of_sections_not_loaded_are_left_out() {
        let of = |b: &[u8]| {
            let w = Workbench::open("hello_x64.o", b, None).unwrap();
            let tables = w.relocated().0.into_iter().map(|r| r.2);
            tables.collect::<std::collections::BTreeSet<String>>()
        };
        let frames = ".rela.eh_frame (for .eh_frame)";
        assert!(of(ELF).contains(frames));
        // The same object with .eh_frame's SHF_ALLOC cleared.
        let mut b = ELF.to_vec();
        let word = |b: &[u8], o: usize, n: usize| {
            b[o..o + n]
                .iter()
                .rev()
                .fold(0usize, |v, &x| v << 8 | x as usize)
        };
        let (table, each) = (word(&b, 0x28, 8), word(&b, 0x3a, 2));
        let names = word(&b, table + word(&b, 0x3e, 2) * each + 0x18, 8);
        let at = (0..word(&b, 0x3c, 2)).map(|i| table + i * each).find(|h| {
            let name = names + word(&b, *h, 4);
            b[name..].starts_with(b".eh_frame\0")
        });
        b[at.unwrap() + 8] &= !2;
        let left = of(&b);
        assert!(!left.contains(frames) && left.contains(".rela.text (for .text)"));
    }

    /// llvm-readobj counts 32 in this object, whose sections share names.
    #[test]
    fn a_coff_objects_relocations_are_where_its_sections_went() {
        let w = Workbench::open("panics_x64.obj", COFF, None).unwrap();
        let (rows, more) = w.relocated();
        assert!(!more);
        assert_eq!(rows.len(), 32);
        let im = &w.a.image;
        for (at, what, table) in &rows {
            assert!(im.region(*at).is_some(), "0x{at:x} {what} in {table}");
            if what.starts_with("AMD64_ADDR64 ") {
                assert!(im.pointers.contains(at), "0x{at:x} holds an address");
            }
        }
    }

    fn child<'j>(j: &'j Json, name: &str) -> &'j Json {
        j.get("children")
            .and_then(Json::as_array)
            .and_then(|c| {
                c.iter()
                    .find(|n| n.get("name").and_then(Json::as_str) == Some(name))
            })
            .unwrap_or_else(|| panic!("no {name} in {j}"))
    }

    #[test]
    fn relocations_are_listed_with_their_addresses() {
        // An object file: offsets in .text, placed where repX laid it out.
        let mut w = Workbench::open("hello_x64.o", ELF, None).unwrap();
        let r = Json::parse(&w.call_text(r#"{"do":"relocations"}"#)).unwrap();
        let rows = r.get("rows").and_then(Json::as_array).unwrap();
        assert!(!rows.is_empty(), "{r}");
        let call = rows
            .iter()
            .find(|x| {
                x.get("what")
                    .and_then(Json::as_str)
                    .is_some_and(|w| w.contains("helper") || w.contains("printf"))
            })
            .unwrap_or_else(|| panic!("no call relocation in {r}"));
        let addr = call.get("addr").and_then(Json::as_str).unwrap();
        let text_at =
            w.a.image
                .regions
                .iter()
                .find(|g| g.name == ".text")
                .unwrap()
                .va;
        let at = u64::from_str_radix(addr.trim_start_matches("0x"), 16).unwrap();
        assert!(
            at > text_at && at < text_at + 0x40,
            "{addr} is inside .text"
        );
        assert!(call
            .get("table")
            .and_then(Json::as_str)
            .unwrap()
            .contains("(for .text)"));
        // A filter keeps what mentions it.
        let f = Json::parse(&w.call_text(r#"{"do":"relocations","filter":"printf"}"#)).unwrap();
        let fr = f.get("rows").and_then(Json::as_array).unwrap();
        assert!(!fr.is_empty() && fr.len() < rows.len(), "{f}");
        // A DLL's base relocations: RVAs with the image base added.
        let mut w = Workbench::open("pe_full_x64.dll", PE, None).unwrap();
        let r = Json::parse(&w.call_text(r#"{"do":"relocations"}"#)).unwrap();
        let rows = r.get("rows").and_then(Json::as_array).unwrap();
        let base = w.a.image.program.image_base.unwrap();
        assert!(!rows.is_empty(), "{r}");
        for x in rows {
            let a = x.get("addr").and_then(Json::as_str).unwrap();
            let a = u64::from_str_radix(a.trim_start_matches("0x"), 16).unwrap();
            assert!(a >= base, "{a:#x} is past the image base");
            assert!(x
                .get("table")
                .and_then(Json::as_str)
                .unwrap()
                .starts_with("Base relocations"));
        }
    }

    #[test]
    fn workbench_structure_request() {
        let mut w = Workbench::open("pe_full_x64.dll", PE, None).unwrap();
        let t = Json::parse(&w.call_text(r#"{"do":"structure"}"#)).unwrap();
        assert_eq!(t.get("kind").and_then(Json::as_str), Some("PE"));
        assert_eq!(
            t.get("value").and_then(Json::as_str),
            Some("PE32+ x86-64 DLL")
        );
        let rich = child(&t, "Rich header");
        assert_eq!(rich.get("off").and_then(Json::as_str), Some("0x80"));
        // Icons come as PNG, in base64.
        let icon =
            Json::parse(&w.call_text(r#"{"do":"structure","path":"Resources/ICON/1/1033/Icon"}"#))
                .unwrap();
        assert!(icon
            .get("png")
            .and_then(Json::as_str)
            .unwrap()
            .starts_with("iVBORw0KGgo"));
        let missing = Json::parse(&w.call_text(r#"{"do":"structure","path":"Nope"}"#)).unwrap();
        assert!(missing.get("error").is_some());
        // Any file the workbench opens has a structure.
        let mut e = Workbench::open("hello_x64.o", ELF, None).unwrap();
        let t = Json::parse(&e.call_text(r#"{"do":"structure"}"#)).unwrap();
        assert_eq!(t.get("kind").and_then(Json::as_str), Some("ELF"));
        assert!(child(&t, "Section headers").get("children").is_some());
    }
}
