//! Phase 4's requests are in workbench.rs (`names`, `classes`); their tests
//! are here, on the C++ fixtures built from repx-core/tests/fixtures/classes.cpp.

#[cfg(test)]
mod tests {
    use super::super::Workbench;
    use repx_core::Json;

    const OBJ: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/cxx_x64.o");
    const LIB: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/libzoo_x86_64.so");

    fn call(w: &mut Workbench, r: &str) -> Json {
        Json::parse(&w.call_text(r)).unwrap()
    }
    fn names(w: &mut Workbench) -> Vec<String> {
        let r = call(w, r#"{"do":"list","what":"functions"}"#);
        let rows = r
            .get("rows")
            .and_then(Json::as_array)
            .unwrap_or_else(|| panic!("{r}"));
        rows.iter()
            .filter_map(|x| x.get("name").and_then(Json::as_str).map(str::to_string))
            .collect()
    }

    #[test]
    fn names_show_short_full_or_as_the_file_spells_them() {
        let mut w = Workbench::open("cxx_x64.o", OBJ, None).unwrap();
        assert!(
            names(&mut w).iter().any(|n| n == "zoo::safe_find"),
            "{:?}",
            names(&mut w)
        );
        let r = call(&mut w, r#"{"do":"list","what":"functions"}"#);
        let row = r
            .get("rows")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .find(|x| x.get("name").and_then(Json::as_str) == Some("zoo::safe_find"))
            .cloned()
            .unwrap();
        assert_eq!(
            row.get("mangled").and_then(Json::as_str),
            Some("_ZN3zoo9safe_findEi")
        );
        call(&mut w, r#"{"do":"names","style":"full"}"#);
        assert!(names(&mut w).iter().any(|n| n == "zoo::safe_find(int)"));
        call(&mut w, r#"{"do":"names","style":"off"}"#);
        assert!(names(&mut w).iter().any(|n| n == "_ZN3zoo9safe_findEi"));
        // A rename stays whatever the style.
        let at = call(&mut w, r#"{"do":"locate","q":"_ZN3zoo9safe_findEi"}"#);
        let addr = at.get("addr").and_then(Json::as_str).unwrap().to_string();
        call(
            &mut w,
            &format!(r#"{{"do":"rename","addr":"{addr}","name":"lookup"}}"#),
        );
        call(&mut w, r#"{"do":"names","style":"short"}"#);
        let n = names(&mut w);
        assert!(
            n.iter().any(|x| x == "lookup") && !n.iter().any(|x| x == "zoo::safe_find"),
            "{n:?}"
        );
        assert!(call(&mut w, r#"{"do":"names","style":"pretty"}"#)
            .get("error")
            .is_some());
    }

    #[test]
    fn classes_are_listed_with_bases_and_vtables() {
        let mut w = Workbench::open("libzoo_x86_64.so", LIB, None).unwrap();
        let r = call(&mut w, r#"{"do":"classes"}"#);
        assert_eq!(r.get("total").and_then(Json::as_u64), Some(11), "{r}");
        let r = call(&mut w, r#"{"do":"classes","filter":"duck"}"#);
        let rows = r.get("rows").and_then(Json::as_array).unwrap();
        assert_eq!(rows.len(), 1);
        let duck = &rows[0];
        let bases: Vec<&str> = duck
            .get("bases")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .filter_map(|b| b.get("name").and_then(Json::as_str))
            .collect();
        assert_eq!(bases, ["zoo::Bird", "zoo::Swimmer"]);
        let vt = duck.get("vtables").and_then(Json::as_array).unwrap();
        assert_eq!(vt.len(), 2);
        let slots = vt[0].get("functions").and_then(Json::as_array).unwrap();
        assert_eq!(
            slots[4].get("name").and_then(Json::as_str),
            Some("zoo::Duck::vfunc4")
        );
        // A filter on a base finds what derives from it.
        let r = call(&mut w, r#"{"do":"classes","filter":"zoo::animal"}"#);
        // Animal itself, and Bird and Dog, which derive from it.
        assert_eq!(r.get("rows").and_then(Json::as_array).unwrap().len(), 3);
    }

    #[test]
    fn exceptions_list_try_blocks_and_catches() {
        let mut w = Workbench::open("libzoo_x86_64.so", LIB, None).unwrap();
        let r = call(&mut w, r#"{"do":"exceptions"}"#);
        assert_eq!(r.get("total").and_then(Json::as_u64), Some(2), "{r}");
        let rows = r.get("rows").and_then(Json::as_array).unwrap();
        assert_eq!(
            rows[0].get("name").and_then(Json::as_str),
            Some("zoo::safe_find")
        );
        let types: Vec<String> = rows[0]
            .get("catches")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .map(|c| c.get("type").unwrap().to_string())
            .collect();
        assert_eq!(types, ["\"zoo::NotFound\"", "\"zoo::Error\"", "null"]);
        let r = call(&mut w, r#"{"do":"exceptions","filter":"notfound"}"#);
        assert_eq!(r.get("rows").and_then(Json::as_array).unwrap().len(), 1);
    }
}
