//! Phase 6: Ghidra's language specifications. `{"do":"languages"}` lists
//! every language variant and its compilers; `{"do":"language"}` gives the
//! open file's (the one Ghidra's loaders would pick), or with `"id"` and
//! `"compiler"` any language's: what its .ldefs, .pspec and .cspec say.

use super::{text, Reply, Workbench};
use repx_core::{spec, Json};

impl Workbench {
    pub(super) fn languages(&self) -> Reply {
        Ok(Json::Array(
            spec::languages()
                .iter()
                .map(spec::report::summary)
                .collect(),
        ))
    }

    pub(super) fn language(&self, r: &Json) -> Reply {
        let id = text(r, "id");
        let compiler = text(r, "compiler");
        if !id.is_empty() {
            return spec::report::by_id(id, (!compiler.is_empty()).then_some(compiler));
        }
        let (l, c) = spec::for_file(&self.file, &self.a.image.program)
            .ok_or("no Ghidra loader opinion names a language for this file")?;
        spec::report::by_id(l, Some(if compiler.is_empty() { c } else { compiler }))
    }
}

#[cfg(test)]
mod tests {
    use super::super::Workbench;
    use repx_core::Json;

    const DLL: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/zoo_x64.dll");

    fn call(w: &mut Workbench, r: &str) -> Json {
        Json::parse(&w.call_text(r)).unwrap()
    }

    #[test]
    fn language_requests_read_ghidras_specs() {
        let mut w = Workbench::open("zoo_x64.dll", DLL, None).unwrap();
        let all = call(&mut w, r#"{"do":"languages"}"#);
        assert_eq!(
            all.as_array().map(|a| a.len()),
            Some(repx_core::spec::languages().len())
        );
        // The file's own: as Ghidra's PE loader picks it, clang-built.
        let r = call(&mut w, r#"{"do":"language"}"#);
        let lang = r.get("language").unwrap_or_else(|| panic!("{r}"));
        assert_eq!(
            lang.get("id").and_then(Json::as_str),
            Some("x86:LE:64:default")
        );
        assert_eq!(
            r.get("compiler").and_then(Json::as_str),
            Some("clangwindows")
        );
        let cs = r.get("compilerspec").unwrap();
        assert_eq!(cs.get("stackpointer").and_then(Json::as_str), Some("RSP"));
        // Any other by id.
        let r = call(
            &mut w,
            r#"{"do":"language","id":"AARCH64:LE:64:v8A","compiler":"default"}"#,
        );
        let cs = r.get("compilerspec").unwrap();
        assert_eq!(cs.get("default").and_then(Json::as_str), Some("__cdecl"));
        let bad = call(&mut w, r#"{"do":"language","id":"nope"}"#);
        assert!(bad.get("error").is_some(), "{bad}");
    }
}
