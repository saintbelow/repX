//! Classes from RTTI, against what tests/fixtures/classes.cpp declares and
//! what llvm-cxxdump reads from the same object (its _ZTV tables).

use repx_core::analysis::Analysis;
use repx_core::image::Image;
use repx_core::rtti::Class;

fn analysis(file: &str) -> Analysis {
    let b = std::fs::read(format!(
        "{}/tests/fixtures/{file}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    Analysis::run(Image::load(&b).unwrap())
}

/// One line a class: name, kind, bases, then its own tables as
/// offset:slots and construction tables as offset:slots in C.
fn show(c: &[Class]) -> Vec<String> {
    c.iter()
        .map(|c| {
            let bases: Vec<String> = c
                .bases
                .iter()
                .map(|b| {
                    format!(
                        "{}{}{}@{}",
                        if b.virtual_ { "virtual " } else { "" },
                        if b.public { "" } else { "private " },
                        b.name,
                        b.offset
                    )
                })
                .collect();
            let vt: Vec<String> = c
                .vtables
                .iter()
                .map(|v| {
                    format!(
                        "{}:{}{}",
                        v.offset,
                        v.functions.len(),
                        v.within
                            .as_ref()
                            .map_or(String::new(), |w| format!(" in {w}"))
                    )
                })
                .collect();
            format!(
                "{} {} [{}] [{}]",
                c.name,
                c.kind,
                bases.join(", "),
                vt.join(" ")
            )
        })
        .collect()
}

const HIERARCHY: [&str; 11] = [
    "zoo::Animal class []",
    "zoo::Bird single [zoo::Animal@0]",
    "zoo::Dog single [zoo::Animal@0]",
    "zoo::Duck multiple [zoo::Bird@0, zoo::Swimmer@16]",
    "zoo::Error class []",
    "zoo::Fungus multiple [virtual zoo::Living@-24]",
    "zoo::Lichen multiple [zoo::Plant@0, zoo::Fungus@8]",
    "zoo::Living class []",
    "zoo::NotFound single [zoo::Error@0]",
    "zoo::Plant multiple [virtual zoo::Living@-24]",
    "zoo::Swimmer class []",
];

#[test]
fn itanium_class_hierarchy_from_rtti() {
    // A stripped library on two CPUs, and the object it was built from.
    for f in ["libzoo_x86_64.so", "libzoo_aarch64.so", "cxx_x64.o"] {
        let got: Vec<String> = show(&analysis(f).classes)
            .iter()
            .map(|l| l.split(" [").take(2).collect::<Vec<_>>().join(" ["))
            .collect();
        assert_eq!(got, HIERARCHY, "{f}");
    }
}

#[test]
fn itanium_vtables_agree_with_llvm_cxxdump() {
    // llvm-cxxdump cxx_x64.o: each _ZTV group's offset-to-top and slots.
    let a = analysis("cxx_x64.o");
    let tables: Vec<String> = show(&a.classes)
        .iter()
        .map(|l| {
            l.rsplit_once(" [")
                .unwrap()
                .1
                .trim_end_matches(']')
                .to_string()
        })
        .collect();
    assert_eq!(
        tables,
        [
            "",
            "",
            "0:4",
            "0:5 16:3",
            "0:2",
            "0:3 in zoo::Lichen 8:2 in zoo::Lichen",
            "0:3 8:3 16:2",
            "0:2",
            "0:2",
            "0:3 in zoo::Lichen 16:2 in zoo::Lichen",
            ""
        ]
    );
    // And the functions in them, by name: Duck's tables as cxxdump lists them.
    let duck = a.classes.iter().find(|c| c.name == "zoo::Duck").unwrap();
    let names = |v: &repx_core::rtti::Vtable| {
        v.functions
            .iter()
            .map(|f| a.functions[f].name.clone())
            .collect::<Vec<_>>()
    };
    let primary = names(&duck.vtables[0]);
    assert_eq!(
        &primary[2..],
        ["zoo::Bird::legs", "zoo::Duck::sound", "zoo::Duck::depth"]
    );
    assert!(
        primary[..2].iter().all(|n| n == "zoo::Duck::~Duck"),
        "{primary:?}"
    );
    assert_eq!(
        names(&duck.vtables[1])[2],
        "non-virtual thunk to zoo::Duck::depth"
    );
    let lichen = a.classes.iter().find(|c| c.name == "zoo::Lichen").unwrap();
    assert_eq!(names(&lichen.vtables[1])[0], "zoo::Fungus::spores");
    assert!(names(&lichen.vtables[2])
        .iter()
        .all(|n| n == "virtual thunk to zoo::Lichen::~Lichen"));
}

#[test]
fn stripped_library_gets_names_from_rtti() {
    let a = analysis("libzoo_x86_64.so");
    let named = |n: &str| a.image.names.values().any(|x| x == n);
    for n in [
        "typeinfo for zoo::Duck",
        "typeinfo name for zoo::Duck",
        "vtable for zoo::Duck",
        "vtable for zoo::Duck at 16",
        "vtable for zoo::Lichen at 8",
    ] {
        assert!(named(n), "no {n}");
    }
    // Virtual functions take the name of the class whose table has them.
    let dog = a.classes.iter().find(|c| c.name == "zoo::Dog").unwrap();
    let legs = dog.vtables[0].functions[2];
    assert_eq!(a.functions[&legs].name, "zoo::Dog::vfunc2");
    let duck = a.classes.iter().find(|c| c.name == "zoo::Duck").unwrap();
    assert_eq!(
        a.functions[&duck.vtables[0].functions[4]].name,
        "zoo::Duck::vfunc4"
    );
}

#[test]
fn files_without_rtti_have_no_classes() {
    for f in ["hello_x64.o", "types_x64.o", "mind_a64.o"] {
        assert!(analysis(f).classes.is_empty(), "{f}");
    }
}
#[test]
fn microsoft_classes_from_rtti() {
    // clang-cl /GR, linked by lld-link: llvm-cxxdump reads the same tables
    // from the object (Dog: deleting destructor, legs, sound; Lichen: one
    // slot each for its Plant, Fungus and Living parts).
    let x64 = [
        "zoo::Animal struct [] []",
        "zoo::Bird struct [zoo::Animal@0] []",
        "zoo::Dog struct [zoo::Animal@0] [0:3]",
        "zoo::Duck struct [zoo::Bird@0, zoo::Swimmer@16] [0:3 16:2]",
        "zoo::Error struct [] [0:1]",
        "zoo::Fungus struct [virtual zoo::Living@0] []",
        "zoo::Lichen struct [zoo::Plant@0, zoo::Fungus@16] [0:1 32:1 16:1]",
        "zoo::Living struct [] []",
        "zoo::NotFound struct [zoo::Error@0] [0:1]",
        "zoo::Plant struct [virtual zoo::Living@0] []",
        "zoo::Swimmer struct [] []",
    ];
    assert_eq!(show(&analysis("zoo_x64.dll").classes), x64);
    let x86: Vec<String> = x64
        .iter()
        .map(|l| {
            l.replace("Swimmer@16", "Swimmer@8")
                .replace("Fungus@16", "Fungus@8")
                .replace("[0:1 32:1 16:1]", "[0:1 16:1 8:1]")
                .replace("16:2]", "8:2]")
        })
        .collect();
    assert_eq!(show(&analysis("zoo_x86.dll").classes), x86);
}

#[test]
fn microsoft_rtti_names_vftables_and_their_functions() {
    let a = analysis("zoo_x64.dll");
    let named = |n: &str| a.image.names.values().any(|x| x == n);
    for n in [
        "zoo::Dog::`vftable'",
        "zoo::Duck::`vftable' at 16",
        "zoo::Lichen::`vftable' at 32",
        "zoo::Duck `RTTI Type Descriptor'",
    ] {
        assert!(named(n), "no {n}");
    }
    let dog = a.classes.iter().find(|c| c.name == "zoo::Dog").unwrap();
    assert_eq!(
        a.functions[&dog.vtables[0].functions[1]].name,
        "zoo::Dog::vfunc1"
    );
}

#[test]
fn relative_relocations_are_applied_in_libraries() {
    // libzoo's typeinfo for Duck points at its name, "N3zoo4DuckE", only
    // once .rela.dyn's R_X86_64_RELATIVE entries are applied (lld leaves the
    // words themselves zero); the same on AArch64.
    for f in ["libzoo_x86_64.so", "libzoo_aarch64.so"] {
        let a = analysis(f);
        let duck = a.classes.iter().find(|c| c.name == "zoo::Duck").unwrap();
        let name = a.image.ptr(duck.typeinfo + 8).unwrap();
        assert_eq!(a.image.string(name).as_deref(), Some("N3zoo4DuckE"), "{f}");
        let raw =
            std::fs::read(format!("{}/tests/fixtures/{f}", env!("CARGO_MANIFEST_DIR"))).unwrap();
        let off = a.image.file_offset(duck.typeinfo + 8).unwrap();
        assert_eq!(
            &raw[off..off + 8],
            &[0; 8],
            "{f}: the file itself holds zero there"
        );
    }
}

#[test]
fn a_mangled_name_finds_its_function() {
    let a = analysis("cxx_x64.o");
    let f = a.find("_ZN3zoo9safe_findEi").unwrap();
    assert_eq!(f.name, "zoo::safe_find");
    assert_eq!(a.find("zoo::safe_find").unwrap().addr, f.addr);
}

/// A virtual function is referred to by the tables that hold it, as Ghidra
/// counts it, though no instruction names it.
#[test]
fn tables_refer_to_the_functions_they_hold() {
    use repx_core::analysis::RefKind;
    for (file, class) in [("libzoo_x86_64.so", "zoo::Dog")] {
        let a = analysis(file);
        let c = a.classes.iter().find(|c| c.name == class).unwrap();
        let t = &c.vtables[0];
        for (k, &f) in t.functions.iter().enumerate() {
            let from = a.xrefs_to(f).iter().filter(|x| x.kind == RefKind::Pointer);
            let slots: Vec<u64> = from.map(|x| x.from).collect();
            assert!(!slots.is_empty(), "{class} slot {k}: 0x{f:x}");
            assert!(slots.iter().all(|&s| a.image.ptr(s) == Some(f)));
        }
    }
}
