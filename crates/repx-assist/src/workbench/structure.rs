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
        let root = structure::of(&self.file);
        let mut tables = Vec::new();
        root.find_all("Relocations", &mut tables);
        root.find_all("Base relocations", &mut tables);
        let p = &self.a.image.program;
        let pe_base = matches!(p.format, Format::Pe).then(|| p.image_base.unwrap_or(0));
        // An ELF object has no segments, and its offsets count from a section.
        let object = matches!(p.format, Format::Elf) && p.segments.is_empty();
        let q = text(r, "filter").trim().to_lowercase();
        let (mut rows, mut total, mut more) = (Vec::new(), 0usize, false);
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
                } else if object {
                    // ".rela.text (for .text)": where .text was laid out.
                    let section = table
                        .split_once("(for ")
                        .map(|(_, s)| s.trim_end_matches(')'));
                    section
                        .and_then(|s| self.a.image.regions.iter().find(|g| g.name == s))
                        .map_or(at, |g| g.va.wrapping_add(at))
                } else {
                    at
                };
                total += 1;
                let what = e.value.clone();
                if !q.is_empty()
                    && !what.to_lowercase().contains(&q)
                    && !table.to_lowercase().contains(&q)
                    && !format!("{addr:x}").contains(q.trim_start_matches("0x"))
                {
                    continue;
                }
                if rows.len() < 20_000 {
                    rows.push(obj(vec![
                        ("addr", hex(addr)),
                        ("what", Json::str(what)),
                        ("table", Json::str(table.clone())),
                        ("where", Json::str(self.place(addr))),
                    ]));
                }
            }
        }
        Ok(obj(vec![
            ("rows", Json::Array(rows)),
            ("total", Json::U64(total as u64)),
            ("more", Json::Bool(more)),
        ]))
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
