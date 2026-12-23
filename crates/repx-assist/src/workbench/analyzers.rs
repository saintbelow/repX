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

    const DBG: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/libdebug_x64.so");

    #[test]
    fn debug_information_names_types_and_places_the_code() {
        let mut w = Workbench::open("libdebug_x64.so", DBG, None).unwrap();
        let at = call(&mut w, r#"{"do":"locate","q":"packet_ok"}"#);
        let a = at.get("addr").and_then(Json::as_str).unwrap().to_string();
        let f = call(&mut w, &format!(r#"{{"do":"function","addr":"{a}"}}"#));
        let pseudo: Vec<String> = f
            .get("pseudo")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .filter_map(|l| l.get("t").and_then(Json::as_str).map(str::to_string))
            .collect();
        // The prototype DWARF gives, and members through it.
        assert_eq!(
            pseudo[0], "int packet_ok(struct packet *p, int limit)",
            "{pseudo:?}"
        );
        assert!(
            pseudo.iter().any(|l| l.contains("p->tag["))
                && pseudo.iter().any(|l| l.contains("p->len")),
            "{pseudo:?}"
        );
        // Statements carry their source line.
        let src: Vec<String> = f
            .get("blocks")
            .and_then(Json::as_array)
            .unwrap()
            .iter()
            .flat_map(|b| {
                b.get("insns")
                    .and_then(Json::as_array)
                    .map(<[Json]>::to_vec)
                    .unwrap_or_default()
            })
            .filter_map(|i| i.get("src").and_then(Json::as_str).map(str::to_string))
            .collect();
        assert_eq!(
            src.first().map(String::as_str),
            Some("debug.c:39"),
            "{src:?}"
        );
        assert!(
            src.iter().any(|s| s.starts_with("debug_util.h:")),
            "inlined lines come from the header: {src:?}"
        );
        // The analyst's own prototype still wins over DWARF's.
        call(
            &mut w,
            &format!(
                r#"{{"do":"signature","addr":"{a}","text":"int packet_ok(struct packet *pkt, int max)"}}"#
            ),
        );
        let f = call(&mut w, &format!(r#"{{"do":"function","addr":"{a}"}}"#));
        let first = f.get("pseudo").and_then(Json::as_array).unwrap()[0]
            .get("t")
            .and_then(Json::as_str)
            .unwrap()
            .to_string();
        assert_eq!(first, "int packet_ok(struct packet *pkt, int max)");
    }

    #[test]
    fn functions_say_their_calling_convention() {
        const OBJ86: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/conv_x86.obj");
        let mut w = Workbench::open("conv_x86.obj", OBJ86, None).unwrap();
        let conv = |w: &mut Workbench, n: &str| {
            let at = call(w, &format!(r#"{{"do":"locate","q":"{n}"}}"#));
            let a = at.get("addr").and_then(Json::as_str).unwrap().to_string();
            call(w, &format!(r#"{{"do":"function","addr":"{a}"}}"#))
                .get("conv")
                .and_then(Json::as_str)
                .map(str::to_string)
        };
        assert_eq!(
            conv(&mut w, "s_three@12").as_deref(),
            Some("__stdcall: 3 on the stack, popped by the function")
        );
        assert_eq!(
            conv(&mut w, "@f_four@16").as_deref(),
            Some("__fastcall: ecx and edx in registers, 2 on the stack")
        );
        assert_eq!(conv(&mut w, "c_add").as_deref(), Some("__cdecl"));
    }

    #[test]
    fn constants_say_what_code_computes() {
        const MIND: &[u8] = include_bytes!("../../../repx-core/tests/fixtures/mind_a64.o");
        let mut w = Workbench::open("mind_a64.o", MIND, None).unwrap();
        let r = call(&mut w, r#"{"do":"constants"}"#);
        let uses = r.get("uses").and_then(Json::as_array).unwrap();
        assert!(
            uses.iter().any(|u| u.get("what").and_then(Json::as_str)
                == Some("FNV-1a 64-bit offset basis")
                && u.get("name").and_then(Json::as_str) == Some("hash_name")),
            "{r}"
        );
        let tables = r.get("tables").and_then(Json::as_array).unwrap();
        let crc = tables
            .iter()
            .find(|t| t.get("what").and_then(Json::as_str) == Some("CRC-32 table"))
            .unwrap_or_else(|| panic!("{r}"));
        assert!(
            crc.get("readers").unwrap().to_string().contains("checksum"),
            "{r}"
        );
    }
}
