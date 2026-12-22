//! Java, Android, firmware and dump formats, against files javac and
//! llvm-objcopy make and files tools/fixture_gen.py writes to each format's
//! specification (see tools/make_fixtures_formats.sh).

mod common;

use common::hostile_with;
use repx_core::structure::{self, Node};

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("fixtures/formats/", $name)).as_slice()
    };
}

const CLASS: &[u8] = fixture!("Hello.class");
const DEX: &[u8] = fixture!("classes.dex");
const APK: &[u8] = fixture!("hello.apk");
const AXML: &[u8] = fixture!("AndroidManifest.xml");
const BOOT2: &[u8] = fixture!("boot_v2.img");
const BOOT4: &[u8] = fixture!("boot_v4.img");
const HEX: &[u8] = fixture!("firmware.hex");
const SREC: &[u8] = fixture!("firmware.srec");
const UIMG: &[u8] = fixture!("kernel.uimg");
const MULTI: &[u8] = fixture!("multi.uimg");
const FV: &[u8] = fixture!("firmware.fv");
const TE: &[u8] = fixture!("pe_full_x64.te");
const DMP: &[u8] = fixture!("crash.dmp");

fn tree(b: &[u8]) -> Node {
    structure::of(b)
}

/// A child by its exact name: DEX names hold slashes, which `get` splits on.
fn child<'a>(n: &'a Node, name: &str) -> &'a Node {
    n.children
        .iter()
        .find(|c| c.name == name)
        .unwrap_or_else(|| panic!("no {name} in {}", n.name))
}

#[test]
fn java_class_constant_pool_and_members() {
    let t = tree(CLASS);
    assert_eq!(t.value, "Hello (Java 27)");
    assert_eq!(t.value_of("Superclass"), "java.lang.Object");
    assert_eq!(t.value_of("Interfaces"), "java.lang.Runnable");
    assert_eq!(
        t.value_of("Constant pool/#3"),
        "Methodref java.lang.Object.<init>:()V"
    );
    assert_eq!(t.value_of("Constant pool/#9"), "String \"repX\"");
    let f = t.get("Fields").unwrap();
    assert_eq!(f.value_of("ANSWER"), "I, 0x19 (public | static | final)");
    assert_eq!(f.value_of("ANSWER/ConstantValue"), "42");
    assert_eq!(f.value_of("BIG/ConstantValue"), "1099511627776L");
    assert_eq!(f.value_of("HALF/ConstantValue"), "0.5d");
    assert_eq!(
        t.value_of("Methods/safeDivide/Exceptions"),
        "java.lang.IllegalStateException"
    );
    assert_eq!(t.value_of("Attributes/SourceFile"), "Hello.java");
    assert_eq!(
        t.value_of("Attributes/InnerClasses/Hello$Inner"),
        "in Hello, 0x8 (static)"
    );
    assert!(t
        .value_of("Attributes/BootstrapMethods/[0]")
        .contains("LambdaMetafactory.metafactory"));
}

#[test]
fn java_bytecode_disassembly() {
    let t = tree(CLASS);
    let code = |m: &str| {
        t.get(&format!("Methods/{m}/Code/Bytecode"))
            .unwrap()
            .text
            .clone()
            .unwrap()
    };
    let pick = code("pick");
    assert!(pick.contains("    1: tableswitch { 0: 28; 1: 31; 2: 34; default: 37 }"));
    assert!(pick.contains("   38: lookupswitch { 100: 64; 10000: 66; default: 68 }"));
    let main = code("main");
    assert!(main.contains(
        "    0: invokedynamic bootstrap 0: applyAsInt:()Ljava/util/function/IntUnaryOperator;"
    ));
    assert!(main.contains("    6: new Hello\n"));
    assert!(
        main.contains("   25: invokeinterface java.util.function.IntUnaryOperator.applyAsInt:(I)I")
    );
    assert!(main.contains("   38: ldc2_w 0.5d"));
    let sd = t.get("Methods/safeDivide/Code").unwrap();
    assert_eq!(sd.value, "16 bytes of bytecode, stack 4, locals 3");
    assert_eq!(
        sd.value_of("Exception table/java.lang.ArithmeticException"),
        "pc 0..3 handled at 4"
    );
    assert_eq!(
        sd.value_of("LocalVariableTable/e"),
        "Ljava/lang/ArithmeticException;, slot 2, pc 5..16"
    );
}

#[test]
fn dex_header_checksum_and_signature() {
    let t = tree(DEX);
    assert_eq!(t.value, "version 035");
    assert!(t
        .value_of("Header/Checksum")
        .ends_with("(matches the file)"));
    assert!(t
        .value_of("Header/Signature")
        .ends_with("(matches the file)"));
    let mut b = DEX.to_vec();
    b[0x200] ^= 1;
    let t = tree(&b);
    assert!(t.get("Header/Checksum").unwrap().warn && t.get("Header/Signature").unwrap().warn);
}

#[test]
fn dex_classes_and_dalvik_bytecode() {
    let t = tree(DEX);
    assert_eq!(t.value_of("Strings"), "18");
    assert_eq!(t.value_of("Methods/[4]"), "Ljava/lang/Object;-><init>()V");
    let c = child(t.get("Classes").unwrap(), "Lcom/repx/Hello;");
    assert_eq!(c.value, "extends Ljava/lang/Object;");
    assert_eq!(c.value_of("Source file"), "Hello.java");
    assert_eq!(
        child(
            c.get("Static fields").unwrap(),
            "Lcom/repx/Hello;->counter:I"
        )
        .value,
        "0xa (private | static)"
    );
    let direct = c.get("Direct methods").unwrap();
    let main = child(
        child(direct, "Lcom/repx/Hello;->main([Ljava/lang/String;)V"),
        "Code",
    );
    assert_eq!(main.value, "3 registers (1 in, 2 out), 26 code units");
    let code = main.get("Bytecode").unwrap().text.clone().unwrap();
    for line in [
        "0000: sget-object v0, Ljava/lang/System;->out:Ljava/io/PrintStream;",
        "0002: const-string v1, \"Hello from repX\"",
        "0004: invoke-virtual {v0, v1}, Ljava/io/PrintStream;->println(Ljava/lang/String;)V",
        "0007: const/4 v0, #2",
        "0009: invoke-static {v0, v1}, Lcom/repx/Hello;->add(II)I",
        "000f: packed-switch v0, 0014",
        "0014: .packed-switch { 0: +3 }",
    ] {
        assert!(code.contains(line), "{line}\n{code}");
    }
    let add = child(child(direct, "Lcom/repx/Hello;->add(II)I"), "Code")
        .get("Bytecode")
        .unwrap();
    assert_eq!(
        add.text.as_deref(),
        Some("0000: add-int v0, v1, v2\n0002: return v0")
    );
}

#[test]
fn android_binary_xml_manifest() {
    let t = tree(AXML);
    assert_eq!(t.value, "com.repx.hello 1.2");
    let m = t.get("Elements/manifest").unwrap();
    assert_eq!(m.value_of("android:versionCode"), "7");
    assert_eq!(m.value_of("uses-sdk/android:minSdkVersion"), "21");
    assert_eq!(m.value_of("application/android:debuggable"), "true");
    assert_eq!(
        m.value_of("application/activity/android:name"),
        ".MainActivity"
    );
    let xml = t.get("XML").unwrap().text.clone().unwrap();
    assert!(xml.starts_with("<manifest xmlns:android=\"http://schemas.android.com/apk/res/android\" package=\"com.repx.hello\""));
    assert!(xml.contains("        <action android:name=\"android.intent.action.MAIN\">"));
    // Inside an APK, read through the ZIP.
    let a = tree(APK);
    assert_eq!(a.value_of("Android binary XML"), "AndroidManifest.xml");
    assert_eq!(
        a.get("Android binary XML/Elements/manifest")
            .unwrap()
            .value_of("package"),
        "com.repx.hello"
    );
    child(a.get("Android DEX/Classes").unwrap(), "Lcom/repx/Hello;");
}

#[test]
fn android_boot_images() {
    let t = tree(BOOT2);
    assert_eq!(t.value, "header version 2");
    assert_eq!(t.value_of("Header/Page size"), "2048");
    assert_eq!(
        t.value_of("Header/OS version"),
        "14.0.0, patch level 2024-05"
    );
    assert_eq!(
        t.value_of("Header/Command line"),
        "console=ttyS0 androidboot.hardware=repx"
    );
    assert_eq!(t.value_of("Kernel/Holds"), "gzip stream");
    assert_eq!(t.get("Ramdisk").unwrap().off, Some(0x1000));
    assert_eq!(t.value_of("DTB/Holds"), "device tree blob");
    let v4 = tree(BOOT4);
    assert_eq!(v4.value, "header version 4");
    assert_eq!(v4.get("Kernel").unwrap().off, Some(0x1000));
    assert_eq!(v4.value_of("Ramdisk/Holds"), "gzip stream");
}

#[test]
fn intel_hex_records_and_regions() {
    let t = tree(HEX);
    assert_eq!(t.value, "108 bytes, every checksum right");
    assert_eq!(t.value_of("Records/extended linear address"), "3");
    assert_eq!(t.value_of("Memory/0x08000000"), "58 bytes, to 0x0800003a");
    assert_eq!(t.value_of("Start address"), "0x8000015");
    // The same memory as the S-records of the same program.
    let m = repx_core::container::members(HEX).unwrap();
    let s = repx_core::container::members(SREC).unwrap();
    assert_eq!(m.len(), 4);
    for (a, b) in m.iter().zip(&s) {
        assert_eq!(a.name, b.name);
        assert_eq!(
            repx_core::container::extract(HEX, a).unwrap(),
            repx_core::container::extract(SREC, b).unwrap()
        );
    }
    let mut bad = HEX.to_vec();
    bad[20] = if bad[20] == b'0' { b'1' } else { b'0' };
    assert!(tree(&bad).any_warn());
}

#[test]
fn motorola_srecords() {
    let t = tree(SREC);
    assert_eq!(t.value, "108 bytes, every checksum right");
    assert_eq!(t.value_of("Header"), "firmware.srec");
    assert_eq!(t.value_of("Records/S3"), "9");
    assert_eq!(t.value_of("Start address"), "0x8000015");
}

#[test]
fn uboot_images_crcs_and_parts() {
    let t = tree(UIMG);
    assert_eq!(t.value, "repX test kernel");
    assert_eq!(t.value_of("Header/Header CRC"), "0x8045d347 (matches)");
    assert_eq!(t.value_of("Header/OS"), "5 (Linux)");
    assert_eq!(t.value_of("Header/Architecture"), "2 (ARM)");
    assert!(t.value_of("Data CRC").ends_with("(matches)"));
    let m = tree(MULTI);
    assert_eq!(m.value_of("Header/Type"), "4 (multi-file)");
    assert_eq!(m.value_of("Parts"), "2");
    let parts = repx_core::container::members(MULTI).unwrap();
    let p1 = repx_core::container::extract(MULTI, &parts[1]).unwrap();
    assert!(p1.starts_with(b"part two: a ramdisk"));
    let mut bad = UIMG.to_vec();
    bad[100] ^= 1;
    assert!(tree(&bad).get("Data CRC").unwrap().warn);
}

#[test]
fn uefi_volume_files_and_sections() {
    let t = tree(FV);
    assert_eq!(
        t.value,
        "8C8CE578-8A3D-4F1C-9935-896185C32DD3 (firmware file system 2)"
    );
    assert_eq!(t.value_of("Checksum"), "the header sums to zero");
    let files = t.get("Files").unwrap();
    assert_eq!(files.value, "5");
    let peim = files.get("1B45CC0A-156A-428A-AF62-49864DA0E6E6").unwrap();
    assert_eq!(peim.value, "RepxPeim: PEIM, 1602 bytes");
    assert_eq!(peim.value_of("Header checksum"), "right");
    assert_eq!(
        peim.value_of("Sections/PE32"),
        "1540 bytes, PE32 i386 executable"
    );
    assert_eq!(peim.value_of("Sections/version"), "1.0 (build 1)");
    assert_eq!(
        files
            .value_of("4E7C5F33-3B7D-46E7-AD83-AE5A8B2C9E33/Sections/raw/Contents")
            .len(),
        59
    );
    assert!(files
        .value_of("FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF")
        .starts_with("pad"));
}

#[test]
fn uefi_lzma_section_decompressed() {
    let t = tree(FV);
    let d = t.get("Files/3D8B6E42-2A8C-45D6-9C72-9D4F7A1B8D22").unwrap();
    assert_eq!(d.value, "RepxDriver: DXE driver, 674 bytes");
    let g = d.get("Sections/GUID defined").unwrap();
    assert_eq!(
        g.value,
        "EE4E5898-3914-4259-9D6E-DC7BD79403CF (LZMA compressed)"
    );
    let inner = g.get("Decompressed").unwrap();
    assert_eq!(inner.value_of("PE32"), "1540 bytes, PE32 i386 executable");
    assert_eq!(inner.value_of("user interface"), "RepxDriver");
    // Read out of unpacked bytes: no file offsets claimed.
    assert_eq!(inner.get("PE32").unwrap().off, None);
}

#[test]
fn te_image_header_relocations_and_debug() {
    let t = tree(TE);
    assert_eq!(t.value, "x86-64, 8 sections");
    assert_eq!(t.value_of("Header/StrippedSize"), "0x1d0");
    assert_eq!(t.value_of("Sections/.text"), "RVA 0x1000, 521 bytes");
    assert_eq!(t.value_of("Base relocations"), "16 entries");
    assert_eq!(t.value_of("Debug directory/CodeView/PDB"), "pe_full.pdb");
    assert_eq!(
        t.value_of("Debug directory/CodeView/GUID"),
        "A9071068-9ABB-3618-4C4C-44205044422E"
    );
    // The same TE inside the firmware volume.
    let fv = tree(FV);
    assert!(fv.find("TE image").is_some());
}

#[test]
fn minidump_threads_modules_and_exception() {
    let t = tree(DMP);
    assert_eq!(
        t.value,
        "0xc0000005 (access violation) at 0x7ff6a0011234 in thread 6700"
    );
    let s = t.get("Streams").unwrap();
    assert_eq!(
        s.value_of("SystemInfo"),
        "x64, Windows 10.0 build 19045, 8 processors"
    );
    let th = s.get("ThreadList/Thread 6700").unwrap();
    assert_eq!(th.value_of("rip"), "0x7ff6a0011234");
    assert_eq!(th.value_of("rsp"), "0x14fe00");
    let m = s
        .get("ModuleList/C:\\Windows\\System32\\notepad.exe")
        .unwrap();
    assert_eq!(m.value, "0x7ff6a0000000, 229376 bytes");
    assert_eq!(m.value_of("File version"), "10.0.19041.1");
    assert_eq!(m.value_of("CodeView/PDB"), "notepad.pdb");
    assert_eq!(s.value_of("Exception/Access"), "writing 0x10");
    assert_eq!(s.get("MemoryList/0x14fe00").unwrap().size, Some(512));
}

#[test]
fn java_dex_and_android_hostile_input_never_panics() {
    for b in [CLASS, DEX, APK, AXML, BOOT2, BOOT4] {
        hostile_with(b, 1500, |m| {
            let _ = structure::of(m).to_json().to_string();
        });
    }
}

#[test]
fn firmware_and_dump_hostile_input_never_panics() {
    for b in [HEX, SREC, UIMG, MULTI, FV, TE, DMP] {
        hostile_with(b, 1500, |m| {
            let _ = structure::of(m).to_json().to_string();
        });
    }
}
