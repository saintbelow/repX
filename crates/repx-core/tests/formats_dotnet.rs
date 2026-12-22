//! .NET, against an assembly written per ECMA-335 by tools/make_dotnet.py
//! (no .NET SDK needed to rebuild it).

mod common;

use common::hostile;
use repx_core::structure::{self, Node};

const HELLO: &[u8] = include_bytes!("fixtures/formats/hello_dotnet.exe");

fn clr() -> Node {
    structure::of(HELLO)
        .get("CLR runtime header")
        .unwrap()
        .clone()
}

#[test]
fn dotnet_clr_header() {
    let c = clr();
    assert_eq!(c.value, ".NET assembly Hello");
    assert_eq!(c.value_of("RuntimeVersion"), "2.5");
    assert_eq!(c.value_of("Flags"), "0x1 (ILONLY)");
    assert_eq!(c.value_of("EntryPointToken"), "0x06000001 (Program::Main)");
    let m = c.get("Metadata").unwrap();
    assert_eq!(m.value, "v4.0.30319");
    assert_eq!(m.value_of("Signature"), "0x424a5342");
    let streams: Vec<&str> = m
        .get("Streams")
        .unwrap()
        .children
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(streams, ["#~", "#Strings", "#US", "#GUID", "#Blob"]);
}

#[test]
fn dotnet_metadata_tables() {
    let c = clr();
    let t = c.get("Metadata/Tables").unwrap();
    assert_eq!(t.value, "10 present, heaps small");
    assert_eq!(
        t.value_of("Module/Hello.exe"),
        "MVID 13121110-1514-1716-1819-1A1B1C1D1E1F"
    );
    assert_eq!(t.value_of("TypeRef/System.Console"), "in mscorlib");
    let program = t.get("TypeDef/Program").unwrap();
    assert_eq!(program.value, "flags 0x100001, extends System.Object");
    let members: Vec<&str> = program.children.iter().map(|m| m.value.as_str()).collect();
    assert_eq!(members, ["counter", "Main", "Add", "Pick", ".ctor"]);
    assert_eq!(t.value_of("Field/Program::counter"), "int32, flags 0x11");
    assert_eq!(
        t.value_of("MethodDef/Program::Add"),
        "int32 (int32, int32), RVA 0x2068, flags 0x91"
    );
    assert_eq!(
        t.value_of("MethodDef/Program::.ctor"),
        "instance void (), RVA 0x20b8, flags 0x1886"
    );
    assert_eq!(
        t.value_of("MemberRef/System.Console::WriteLine"),
        "void (string)"
    );
    assert_eq!(
        t.value_of("Assembly/Hello"),
        "version 1.0.0.0, hash algorithm 0x8004"
    );
    assert_eq!(
        t.value_of("AssemblyRef/mscorlib"),
        "version 4.0.0.0, public key token b77a5c561934e089"
    );
    assert_eq!(c.value_of("Metadata/#US/0x70000001"), "Hello from repX");
}

#[test]
fn dotnet_il_method_bodies() {
    let c = clr();
    let bodies = c.get("Method bodies").unwrap();
    assert_eq!(bodies.value, "4 methods");
    let main = bodies.get("Program::Main").unwrap();
    assert_eq!(main.value, "tiny header, 23 bytes of IL");
    assert_eq!(main.off, Some(0x250));
    let add = bodies.get("Program::Add").unwrap();
    assert_eq!(add.value, "fat header, 21 bytes of IL");
    assert_eq!(add.value_of("Max stack"), "2");
    assert_eq!(add.value_of("Locals"), "0x11000001, zeroed: int32");
    assert_eq!(
        add.value_of("Exception clauses/finally"),
        "try IL_0000..IL_0006, handler IL_0006..IL_0013"
    );
}

#[test]
fn dotnet_il_disassembly() {
    let c = clr();
    let il = |m: &str| {
        c.get(&format!("Method bodies/{m}/IL"))
            .unwrap()
            .text
            .clone()
            .unwrap()
    };
    assert_eq!(
        il("Program::Main"),
        "IL_0000: ldstr \"Hello from repX\"\nIL_0005: call System.Console::WriteLine\n\
         IL_000a: ldc.i4.2\nIL_000b: ldc.i4.3\nIL_000c: call Program::Add\n\
         IL_0011: stsfld Program::counter\nIL_0016: ret"
    );
    let add = il("Program::Add");
    assert!(add.contains("IL_0004: leave.s IL_0013\nIL_0006: ldsfld Program::counter"));
    assert!(add.ends_with("IL_0012: endfinally\nIL_0013: ldloc.0\nIL_0014: ret"));
    let pick = il("Program::Pick");
    assert!(pick.contains("IL_0001: switch (IL_0010, IL_0013)"));
    assert!(pick.contains("IL_0010: ldc.i4.s 10") && pick.contains("IL_0013: ldc.i4 1000"));
    assert!(il("Program::.ctor").contains("call System.Object::.ctor"));
}

#[test]
fn dotnet_hostile_input_never_panics() {
    hostile(HELLO, |m| {
        let _ = structure::of(m).to_json().to_string();
    });
}
