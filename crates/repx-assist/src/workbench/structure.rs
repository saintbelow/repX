//! `{"do":"structure"}`: every header and table of the open file, as a tree
//! with file offsets and sizes, for the "File structure" panel.

use super::{text, Reply, Workbench};
use repx_core::structure;
use repx_core::Json;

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
