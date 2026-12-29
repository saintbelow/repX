//! ELF structure, against libraries and objects clang and ld.lld build for
//! seven CPUs, a kernel module, and core dumps written by
//! tools/fixture_gen.py (see tools/make_fixtures_formats.sh).

mod common;

use common::{hostile_with, walk};
use repx_core::structure::{self, Node};
use std::collections::BTreeMap;

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("fixtures/formats/", $name)).as_slice()
    };
}

const SO_X64: &[u8] = fixture!("elf_lib_x86_64.so");
const SO_A64: &[u8] = fixture!("elf_lib_aarch64.so");
const CORE_X64: &[u8] = fixture!("core_x86_64");
const CORE_A64: &[u8] = fixture!("core_aarch64");
const KMOD: &[u8] = fixture!("kmod_x86_64.ko");

const ARCHES: [(&str, &[u8], &[u8]); 7] = [
    (
        "x86_64",
        fixture!("elf_lib_x86_64.o"),
        fixture!("elf_lib_x86_64.so"),
    ),
    (
        "aarch64",
        fixture!("elf_lib_aarch64.o"),
        fixture!("elf_lib_aarch64.so"),
    ),
    (
        "i386",
        fixture!("elf_lib_i386.o"),
        fixture!("elf_lib_i386.so"),
    ),
    ("arm", fixture!("elf_lib_arm.o"), fixture!("elf_lib_arm.so")),
    (
        "mips",
        fixture!("elf_lib_mips.o"),
        fixture!("elf_lib_mips.so"),
    ),
    (
        "mips64el",
        fixture!("elf_lib_mips64el.o"),
        fixture!("elf_lib_mips64el.so"),
    ),
    (
        "riscv64",
        fixture!("elf_lib_riscv64.o"),
        fixture!("elf_lib_riscv64.so"),
    ),
];

fn tree(b: &[u8]) -> Node {
    structure::of(b)
}

/// Relocation types and how many of each, over every table, as
/// `llvm-readelf -r` counts them.
fn reloc_counts(b: &[u8]) -> BTreeMap<String, usize> {
    let t = tree(b);
    let mut out = BTreeMap::new();
    for table in &t.get("Relocations").unwrap().children {
        for r in &table.children {
            *out.entry(r.value.split(' ').next().unwrap().to_string())
                .or_default() += 1;
        }
    }
    out
}

fn counts(list: &[(&str, usize)]) -> BTreeMap<String, usize> {
    list.iter().map(|&(k, v)| (k.to_string(), v)).collect()
}

#[test]
fn elf_dynamic_section() {
    let t = tree(SO_X64);
    let d = t.get("Dynamic section").unwrap();
    assert_eq!(d.value, "29 entries");
    assert_eq!(d.value_of("NEEDED"), "needs libdep.so");
    assert_eq!(d.value_of("SONAME"), "librepx.so.1");
    assert_eq!(d.value_of("RUNPATH"), "$ORIGIN");
    assert_eq!(d.value_of("FLAGS"), "0x8 (BIND_NOW)");
    assert_eq!(d.value_of("FLAGS_1"), "0x1 (NOW)");
    assert_eq!(d.value_of("RELACOUNT"), "3");
    assert_eq!(d.value_of("GNU_HASH"), "0x518");
    // AArch64's own tags, from branch protection.
    let a = tree(SO_A64);
    assert!(a
        .get("Dynamic section")
        .unwrap()
        .children
        .iter()
        .any(|c| c.name.starts_with("AARCH64_")));
}

#[test]
fn elf_symbol_versions() {
    let t = tree(SO_X64);
    let v = t.get("Symbol versions").unwrap();
    assert_eq!(
        v.value_of("Definitions/librepx.so.1"),
        "index 1, the file itself (BASE)"
    );
    assert_eq!(v.value_of("Definitions/LIBREPX_2.0"), "index 3");
    assert_eq!(
        v.get("Needs/libdep.so/DEP_1.0").unwrap().value,
        "index 4, hash 0x08a62450"
    );
    let syms = t.get("Dynamic symbols").unwrap();
    assert!(syms.get("repx_mul@LIBREPX_2.0").is_some());
    assert!(syms.get("dep_func@DEP_1.0").is_some());
    // Unversioned imports stay plain: index 1 is "global", not the BASE name.
    assert!(syms.get("__tls_get_addr").is_some());
}

#[test]
fn elf_gnu_hash_table() {
    let t = tree(SO_X64);
    let h = t.get("GNU hash table").unwrap();
    assert_eq!(h.value, "7 symbols, every one found by lookup");
    assert_eq!(h.value_of("First hashed symbol"), "4");
    // Damage a chain word: the lookups that pass through it now fail.
    let mut b = SO_X64.to_vec();
    let chains = 0x518 + 16 + 2 * 8 + 4;
    b[chains] ^= 0x10;
    let damaged = tree(&b);
    let h = damaged.get("GNU hash table").unwrap();
    assert!(h.value.contains("not found by lookup"), "{}", h.value);
}

#[test]
fn elf_sysv_hash_table() {
    for (arch, _, so) in ARCHES {
        let t = tree(so);
        let h = t
            .get("Hash table")
            .unwrap_or_else(|| panic!("{arch} has .hash"));
        assert!(
            h.value.ends_with("every one found by lookup"),
            "{arch}: {}",
            h.value
        );
    }
}

#[test]
fn elf_notes_build_id_abi_tag_properties() {
    let t = tree(SO_X64);
    let n = t.get("Notes").unwrap();
    assert_eq!(n.value_of("ABI tag"), "Linux 3.2.0");
    assert_eq!(
        n.value_of("Build ID"),
        "7cfc5d4251efa9941e32f58ef878f516e6dca6e2"
    );
    assert_eq!(
        n.value_of("GNU properties"),
        "x86 features: 0x3 (IBT | SHSTK)"
    );
    let a = tree(SO_A64);
    // As llvm-readelf -n says: BTI, PAC and GCS.
    assert_eq!(
        a.value_of("Notes/GNU properties"),
        "AArch64 features: 0x7 (BTI | PAC | GCS)"
    );
}

#[test]
fn elf_relocations_x86_64() {
    let (_, o, so) = ARCHES[0];
    assert_eq!(
        reloc_counts(o),
        counts(&[
            ("R_X86_64_64", 6),
            ("R_X86_64_PC32", 15),
            ("R_X86_64_PLT32", 5),
            ("R_X86_64_REX_GOTPCRELX", 5),
            ("R_X86_64_TLSGD", 2)
        ])
    );
    assert_eq!(
        reloc_counts(so),
        counts(&[
            ("R_X86_64_64", 3),
            ("R_X86_64_DTPMOD64", 1),
            ("R_X86_64_GLOB_DAT", 4),
            ("R_X86_64_JUMP_SLOT", 4),
            ("R_X86_64_RELATIVE", 3)
        ])
    );
    let t = tree(so);
    assert_eq!(
        t.value_of("Relocations/.rela.plt (for .got.plt)/0x2cb8"),
        "R_X86_64_JUMP_SLOT dep_func@DEP_1.0"
    );
    assert_eq!(
        t.value_of("Relocations/.rela.dyn/0x2a80"),
        "R_X86_64_RELATIVE + 0x1900"
    );
}

#[test]
fn elf_relocations_aarch64() {
    let (_, o, so) = ARCHES[1];
    assert_eq!(
        reloc_counts(o),
        counts(&[
            ("R_AARCH64_ABS64", 6),
            ("R_AARCH64_ADR_GOT_PAGE", 5),
            ("R_AARCH64_ADR_PREL_PG_HI21", 3),
            ("R_AARCH64_CALL26", 1),
            ("R_AARCH64_JUMP26", 2),
            ("R_AARCH64_LD64_GOT_LO12_NC", 5),
            ("R_AARCH64_LDST32_ABS_LO12_NC", 3),
            ("R_AARCH64_PREL32", 5),
            ("R_AARCH64_TLSDESC_ADD_LO12", 2),
            ("R_AARCH64_TLSDESC_ADR_PAGE21", 2),
            ("R_AARCH64_TLSDESC_CALL", 2),
            ("R_AARCH64_TLSDESC_LD64_LO12", 2)
        ])
    );
    assert_eq!(
        reloc_counts(so),
        counts(&[
            ("R_AARCH64_ABS64", 3),
            ("R_AARCH64_GLOB_DAT", 4),
            ("R_AARCH64_JUMP_SLOT", 3),
            ("R_AARCH64_RELATIVE", 3),
            ("R_AARCH64_TLSDESC", 1)
        ])
    );
}

#[test]
fn elf_relocations_i386() {
    let (_, o, so) = ARCHES[2];
    assert_eq!(
        reloc_counts(o),
        counts(&[
            ("R_386_32", 6),
            ("R_386_GOT32X", 5),
            ("R_386_GOTOFF", 10),
            ("R_386_GOTPC", 5),
            ("R_386_PC32", 5),
            ("R_386_PLT32", 5),
            ("R_386_TLS_GD", 2)
        ])
    );
    assert_eq!(
        reloc_counts(so),
        counts(&[
            ("R_386_32", 3),
            ("R_386_GLOB_DAT", 4),
            ("R_386_JUMP_SLOT", 4),
            ("R_386_RELATIVE", 3),
            ("R_386_TLS_DTPMOD32", 1)
        ])
    );
}

#[test]
fn elf_relocations_arm() {
    let (_, o, so) = ARCHES[3];
    assert_eq!(
        reloc_counts(o),
        counts(&[
            ("R_ARM_ABS32", 4),
            ("R_ARM_CALL", 3),
            ("R_ARM_GOT_PREL", 5),
            ("R_ARM_JUMP24", 2),
            ("R_ARM_NONE", 5),
            ("R_ARM_PREL31", 5),
            ("R_ARM_REL32", 3),
            ("R_ARM_TARGET1", 2),
            ("R_ARM_TLS_GD32", 2)
        ])
    );
    assert_eq!(
        reloc_counts(so),
        counts(&[
            ("R_ARM_ABS32", 3),
            ("R_ARM_GLOB_DAT", 4),
            ("R_ARM_JUMP_SLOT", 4),
            ("R_ARM_RELATIVE", 3),
            ("R_ARM_TLS_DTPMOD32", 1)
        ])
    );
}

#[test]
fn elf_relocations_mips() {
    let (_, o, so) = ARCHES[4];
    assert_eq!(
        reloc_counts(o),
        counts(&[
            ("R_MIPS_32", 11),
            ("R_MIPS_CALL16", 5),
            ("R_MIPS_GOT16", 9),
            ("R_MIPS_GPREL32", 6),
            ("R_MIPS_HI16", 5),
            ("R_MIPS_JALR", 5),
            ("R_MIPS_LO16", 9),
            ("R_MIPS_PC32", 5),
            ("R_MIPS_TLS_GD", 2)
        ])
    );
    assert_eq!(
        reloc_counts(so),
        counts(&[("R_MIPS_REL32", 6), ("R_MIPS_TLS_DTPMOD32", 1)])
    );
    // MIPS64 packs three types into one entry, in its own byte order.
    let (_, o, so) = ARCHES[5];
    let c = reloc_counts(o);
    assert_eq!(c["R_MIPS_GPREL16/R_MIPS_SUB/R_MIPS_HI16"], 5);
    assert_eq!(c["R_MIPS_GPREL32/R_MIPS_64/R_MIPS_NONE"], 6);
    assert_eq!(c["R_MIPS_TLS_GD/R_MIPS_NONE/R_MIPS_NONE"], 2);
    assert_eq!(c.values().sum::<usize>(), 57);
    assert_eq!(
        reloc_counts(so),
        counts(&[
            ("R_MIPS_REL32/R_MIPS_64/R_MIPS_NONE", 6),
            ("R_MIPS_TLS_DTPMOD64/R_MIPS_NONE/R_MIPS_NONE", 1)
        ])
    );
}

#[test]
fn elf_relocations_riscv() {
    let (_, o, so) = ARCHES[6];
    assert_eq!(
        reloc_counts(o),
        counts(&[
            ("R_RISCV_32_PCREL", 5),
            ("R_RISCV_64", 6),
            ("R_RISCV_ADD32", 11),
            ("R_RISCV_BRANCH", 1),
            ("R_RISCV_CALL_PLT", 5),
            ("R_RISCV_GOT_HI20", 5),
            ("R_RISCV_PCREL_HI20", 4),
            ("R_RISCV_PCREL_LO12_I", 9),
            ("R_RISCV_PCREL_LO12_S", 2),
            ("R_RISCV_RELAX", 25),
            ("R_RISCV_SET6", 3),
            ("R_RISCV_SET8", 1),
            ("R_RISCV_SUB32", 11),
            ("R_RISCV_SUB6", 3),
            ("R_RISCV_SUB8", 1),
            ("R_RISCV_TLS_GD_HI20", 2)
        ])
    );
    assert_eq!(
        reloc_counts(so),
        counts(&[
            ("R_RISCV_64", 7),
            ("R_RISCV_JUMP_SLOT", 4),
            ("R_RISCV_RELATIVE", 3),
            ("R_RISCV_TLS_DTPMOD64", 1)
        ])
    );
}

#[test]
fn elf_init_and_fini_arrays() {
    // In a shared object the slots are filled by RELATIVE relocations; in an
    // object file by relocations against the functions.
    for (arch, o, so) in ARCHES {
        for b in [o, so] {
            let t = tree(b);
            let a = t
                .get("Init and fini arrays")
                .unwrap_or_else(|| panic!("{arch}"));
            assert!(
                a.value_of(".init_array/[0]").starts_with("start"),
                "{arch}: {}",
                a.to_text()
            );
            assert!(
                a.value_of(".fini_array/[0]").starts_with("stop"),
                "{arch}: {}",
                a.to_text()
            );
        }
    }
    assert_eq!(
        tree(SO_X64).value_of("Init and fini arrays/.init_array/[0]"),
        "start (0x1900)"
    );
}

#[test]
fn elf_eh_frame_cfa_rules() {
    // The rows llvm-dwarfdump --eh-frame prints for these functions.
    let t = tree(SO_X64);
    let f = t.get(".eh_frame").unwrap();
    assert_eq!(f.value, "1 CIEs, 5 FDEs");
    assert_eq!(f.value_of("CIE 0/Return address"), "rip");
    let mul = f.get("FDE 0x18e0").unwrap();
    assert_eq!(mul.value, "0x18e0..0x18f3 repx_mul");
    assert_eq!(
        mul.get("Rules").unwrap().text.as_deref(),
        Some("0x18e0: CFA=rsp+8 rip=[CFA-8]\n0x18e5: CFA=rsp+16 rbx=[CFA-16] rip=[CFA-8]\n0x18f2: CFA=rsp+8 rbx=[CFA-16] rip=[CFA-8]")
    );
    let a = tree(SO_A64);
    let rules = a
        .get(".eh_frame/FDE 0x18a0/Rules")
        .unwrap()
        .text
        .clone()
        .unwrap();
    assert!(
        rules.contains(
            "0x18b0: CFA=fp+32 x19=[CFA-8] x20=[CFA-16] fp=[CFA-32] lr=[CFA-24] ra_signed=1"
        ),
        "{rules}"
    );
    assert!(rules.ends_with("0x18cc: CFA=sp+0 ra_signed=0"));
}

#[test]
fn elf_eh_frame_hdr_table() {
    // ARM unwinds through .ARM.exidx instead.
    for (arch, _, so) in ARCHES.into_iter().filter(|a| a.0 != "arm") {
        let t = tree(so);
        let h = t
            .get(".eh_frame/.eh_frame_hdr")
            .unwrap_or_else(|| panic!("{arch}"));
        assert!(
            h.value.ends_with("sorted, each naming its FDE"),
            "{arch}: {}",
            h.value
        );
    }
}

#[test]
fn elf_arm_exception_index() {
    let t = tree(ARCHES[3].2);
    let x = t.get(".ARM.exidx").unwrap();
    assert_eq!(x.value, "6 functions");
    // As llvm-readelf -u reads them.
    assert_eq!(
        x.value_of("0x153c"),
        "repx_add: compact (inline), personality 0"
    );
    assert_eq!(x.value_of("0x153c/Unwind"), "finish; finish; finish");
    assert_eq!(x.value_of("0x1558/Unwind"), "pop {r4, r5, fp, lr}; finish");
    assert_eq!(
        repx_core::structure::elf::arm_unwind_ops(&[
            0x02, 0x41, 0xa9, 0xb1, 0x03, 0xc9, 0x21, 0x80, 0x00
        ]),
        [
            "vsp = vsp + 12",
            "vsp = vsp - 8",
            "pop {r4, r5, lr}",
            "pop {r0, r1}",
            "pop {d2-d3}",
            "refuse to unwind"
        ]
    );
}

#[test]
fn elf_core_dump_registers_and_files() {
    let t = tree(CORE_X64);
    let c = t.get("Core dump").unwrap();
    let th = c.get("Threads/Thread 4242").unwrap();
    assert_eq!(th.value, "signal 11 (SIGSEGV)");
    assert_eq!(th.value_of("rip"), "0x401136");
    assert_eq!(th.value_of("rsp"), "0x7ffd0010");
    assert_eq!(th.value_of("rax"), "0xdeadbeef");
    assert_eq!(c.value_of("Process"), "crashme");
    assert_eq!(c.value_of("Process/Command line"), "./crashme --now");
    assert_eq!(c.value_of("Auxiliary vector/AT_ENTRY"), "0x401020");
    let files: Vec<&str> = c
        .get("Mapped files")
        .unwrap()
        .children
        .iter()
        .map(|f| f.name.as_str())
        .collect();
    assert_eq!(files, ["/usr/bin/crashme", "/usr/lib/libc.so.6"]);
    assert_eq!(c.get("Memory/0x7ffd0000").unwrap().size, Some(256));
    assert!(c
        .value_of("Memory/0x400000")
        .ends_with("not saved, /usr/bin/crashme"));
    let a = tree(CORE_A64);
    let th = a.get("Core dump/Threads/Thread 4242").unwrap();
    assert_eq!(th.value_of("pc"), "0x401136");
    assert_eq!(th.value_of("x30"), "0x401100");
    assert_eq!(th.value_of("pstate"), "0x60000000");
}

#[test]
fn elf_kernel_module_info() {
    let t = tree(KMOD);
    let k = t.get("Kernel module").unwrap();
    assert_eq!(k.value, "repx_fixture");
    assert_eq!(k.value_of(".modinfo/license"), "GPL");
    assert_eq!(k.value_of(".modinfo/srcversion"), "0123456789ABCDEF0123456");
    assert_eq!(k.value_of("__versions/printk"), "CRC 0x9abcdef0");
    assert_eq!(k.get("__versions").unwrap().children.len(), 3);
    assert_eq!(k.value_of("struct module name"), "repx_fixture");
}

#[test]
fn elf_headers_of_every_target() {
    for (arch, o, so) in ARCHES {
        let t = tree(so);
        assert!(t.value.contains("shared object"), "{arch}");
        let o = tree(o);
        assert!(o.value.contains("relocatable"), "{arch}");
        let mut all = Vec::new();
        walk(&o, &mut all);
        assert!(!all.iter().any(|n| n.warn), "{arch}: {}", o.to_text());
    }
    let mips = tree(ARCHES[4].2);
    assert!(mips.value_of("ELF header/Flags").contains("o32"));
    let rv = tree(ARCHES[6].2);
    assert!(rv
        .value_of("ELF header/Flags")
        .contains("double float ABI, compressed"));
}

#[test]
fn elf_hostile_shared_objects() {
    for (_, _, so) in ARCHES {
        hostile_with(so, 1500, |m| {
            let _ = structure::of(m).to_json().to_string();
        });
    }
}

#[test]
fn elf_hostile_objects_cores_and_modules() {
    for b in ARCHES.iter().map(|a| a.1).chain([CORE_X64, CORE_A64, KMOD]) {
        hostile_with(b, 1500, |m| {
            let _ = structure::of(m).to_json().to_string();
        });
    }
}

/// A library reaches what it exports through its global offset table, as
/// another library may replace it. Those slots lead back into the library:
/// they aren't imports, and calls through them reach its own functions.
#[test]
fn slots_for_a_librarys_own_symbols_lead_back_into_it() {
    use repx_core::analysis::{Analysis, RefKind};
    use repx_core::image::Image;
    for (arch, bytes) in [("x86_64", SO_X64), ("aarch64", SO_A64)] {
        let im = Image::load(bytes).unwrap();
        let at = |name: &str| {
            let of = im.program.symbols.iter().find(|s| s.name == name);
            of.unwrap_or_else(|| panic!("{arch}: no {name}")).value
        };
        let mut outside: Vec<&str> = im.imports.values().map(String::as_str).collect();
        outside.sort_unstable();
        outside.dedup();
        let inside = ["repx_add", "repx_mul", "counter", "greeting", "imported"];
        assert!(
            inside.iter().all(|n| !outside.contains(n)) && outside.contains(&"dep_func"),
            "{arch}: {outside:?}"
        );
        for name in inside {
            let to = at(name);
            assert!(im.bound.values().any(|t| *t == to), "{arch}: {name}");
        }
        // The slot holds the address, and a loader's word is never text.
        for (&slot, &to) in &im.bound {
            assert_eq!(im.ptr(slot), Some(to), "{arch}: 0x{slot:x}");
            assert!(
                im.pointers.binary_search(&slot).is_ok(),
                "{arch}: 0x{slot:x}"
            );
            assert_eq!(im.string(slot), None);
        }
        let (add, pick) = (at("repx_add"), at("repx_pick"));
        let a = Analysis::run(im);
        let refs = a.xrefs_to(add).iter();
        let calls = refs.filter(|x| matches!(x.kind, RefKind::Call | RefKind::TailCall));
        let from: Vec<u64> = calls.map(|x| x.func).collect();
        assert_eq!(from, [pick], "{arch}: who calls repx_add");
    }
}
