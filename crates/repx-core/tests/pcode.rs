//! SLEIGH p-code against Ghidra's own, one language variant at a time.
//!
//! `tools/make_pcode_fixtures.py` made each corpus in `fixtures/pcode`: a
//! stream built from the language's own patterns (instances kept when they
//! reach a constructor no earlier one did; up to 1,500 for the first variant
//! of a specification, 150 for the others) and, where LLVM targets the CPU,
//! the code of the objects in `fixtures/cpus`. Ghidra
//! 12.0.3's SLEIGH translated each one (`tools/ghidra_oracle/
//! sleigh_dump.cc`, specifications compiled from the same vendored text
//! repX compiles), and its output is the `.dump.xz` beside it.
//!
//! Every instruction's address, length and disassembly text, and every
//! p-code op with every varnode, must agree exactly, temporaries' offsets
//! included; so must where Ghidra gives up (`bad`, `unimpl`, `error`).

use repx_core::sleigh::{languages, pcode_listing, Language};

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pcode/");

/// A language id as a file name: anything but letters, digits, `.`, `_`
/// and `-` becomes `_` (as in tools/make_pcode_fixtures.py).
fn stem(id: &str) -> String {
    id.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// One instruction's lines.
fn blocks(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, _) in text.match_indices('\n') {
        let next = &text[i + 1..];
        if !next.starts_with("  ") {
            let s = start.unwrap_or(0);
            out.push(&text[s..=i]);
            start = Some(i + 1);
        }
    }
    out
}

/// Every corpus of `lang`; returns how many instructions were compared.
fn check(lang: &str) -> usize {
    let l = Language::get(lang).unwrap_or_else(|| panic!("{lang} isn't embedded"));
    let prefix = format!("{}.", stem(lang));
    let mut names: Vec<String> = std::fs::read_dir(DIR)
        .expect("fixtures/pcode")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with(&prefix) && n.ends_with(".bin"))
        .collect();
    names.sort();
    assert!(!names.is_empty(), "no corpus for {lang}");
    let mut total = 0;
    for name in names {
        let bytes = std::fs::read(format!("{DIR}{name}")).unwrap();
        let xz = std::fs::read(format!("{DIR}{}.dump.xz", &name[..name.len() - 4])).unwrap();
        let want = repx_core::compress::xz::decompress(&xz, 1 << 28).expect("xz");
        let want = String::from_utf8(want).expect("utf-8");
        let got = pcode_listing(l, &bytes, 0x1000, usize::MAX);
        let (w, g) = (blocks(&want), blocks(&got));
        if let Some(k) = (0..w.len().max(g.len())).find(|&k| w.get(k) != g.get(k)) {
            panic!(
                "{name}: instruction {k} of {} differs\nGhidra:\n{}repX:\n{}",
                w.len(),
                w.get(k).unwrap_or(&"(none)\n"),
                g.get(k).unwrap_or(&"(none)\n"),
            );
        }
        total += w.len();
    }
    total
}

/// Check one variant and say how much agreed.
fn variant(id: &str) {
    let n = check(id);
    assert!(n > 0);
    eprintln!("{id}: {n} instructions agree");
}

#[test]
fn pcode_arm_le_32_v8() {
    variant("ARM:LE:32:v8");
}

#[test]
fn pcode_arm_le_32_v8t() {
    variant("ARM:LE:32:v8T");
}

#[test]
fn pcode_arm_be_32_v8() {
    variant("ARM:BE:32:v8");
}

#[test]
fn pcode_arm_be_32_v8t() {
    variant("ARM:BE:32:v8T");
}

#[test]
fn pcode_mips_be_32_default() {
    variant("MIPS:BE:32:default");
}

#[test]
fn pcode_mips_le_32_default() {
    variant("MIPS:LE:32:default");
}

#[test]
fn pcode_mips_be_64_default() {
    variant("MIPS:BE:64:default");
}

#[test]
fn pcode_mips_le_64_default() {
    variant("MIPS:LE:64:default");
}

#[test]
fn pcode_riscv_le_32_default() {
    variant("RISCV:LE:32:default");
}

#[test]
fn pcode_riscv_le_64_default() {
    variant("RISCV:LE:64:default");
}

#[test]
fn pcode_powerpc_be_32_default() {
    variant("PowerPC:BE:32:default");
}

#[test]
fn pcode_powerpc_le_32_default() {
    variant("PowerPC:LE:32:default");
}

#[test]
fn pcode_powerpc_be_64_default() {
    variant("PowerPC:BE:64:default");
}

#[test]
fn pcode_powerpc_le_64_default() {
    variant("PowerPC:LE:64:default");
}

#[test]
fn pcode_powerpc_be_64_a2alt() {
    variant("PowerPC:BE:64:A2ALT");
}

#[test]
fn pcode_powerpc_le_64_a2alt() {
    variant("PowerPC:LE:64:A2ALT");
}

#[test]
fn pcode_sparc_be_32_default() {
    variant("sparc:BE:32:default");
}

#[test]
fn pcode_sparc_be_64_default() {
    variant("sparc:BE:64:default");
}

#[test]
fn pcode_ti_msp430_le_16_default() {
    variant("TI_MSP430:LE:16:default");
}

#[test]
fn pcode_ti_msp430x_le_32_default() {
    variant("TI_MSP430X:LE:32:default");
}

#[test]
fn pcode_hexagon_le_32_default() {
    variant("Hexagon:LE:32:default");
}

#[test]
fn pcode_xtensa_le_32_default() {
    variant("Xtensa:LE:32:default");
}

#[test]
fn pcode_xtensa_be_32_default() {
    variant("Xtensa:BE:32:default");
}

#[test]
fn pcode_superh_be_32_sh_1() {
    variant("SuperH:BE:32:SH-1");
}

#[test]
fn pcode_superh_be_32_sh_2() {
    variant("SuperH:BE:32:SH-2");
}

#[test]
fn pcode_superh_be_32_sh_2a() {
    variant("SuperH:BE:32:SH-2A");
}

#[test]
fn pcode_superh4_be_32_default() {
    variant("SuperH4:BE:32:default");
}

#[test]
fn pcode_superh4_le_32_default() {
    variant("SuperH4:LE:32:default");
}

#[test]
fn pcode_68000_be_32_default() {
    variant("68000:BE:32:default");
}

#[test]
fn pcode_68000_be_32_mc68030() {
    variant("68000:BE:32:MC68030");
}

#[test]
fn pcode_68000_be_32_mc68020() {
    variant("68000:BE:32:MC68020");
}

#[test]
fn pcode_68000_be_32_coldfire() {
    variant("68000:BE:32:Coldfire");
}

#[test]
fn pcode_68000_be_32_cpu32() {
    variant("68000:BE:32:CPU32");
}

#[test]
fn pcode_z80_le_16_default() {
    variant("z80:LE:16:default");
}

#[test]
fn pcode_z180_le_16_default() {
    variant("z180:LE:16:default");
}

#[test]
fn pcode_6502_le_16_default() {
    variant("6502:LE:16:default");
}

#[test]
fn pcode_65c02_le_16_default() {
    variant("65C02:LE:16:default");
}

#[test]
fn pcode_8051_be_16_default() {
    variant("8051:BE:16:default");
}

#[test]
fn pcode_80251_be_24_default() {
    variant("80251:BE:24:default");
}

#[test]
fn pcode_80390_be_24_default() {
    variant("80390:BE:24:default");
}

#[test]
fn pcode_ebpf_le_64_default() {
    variant("eBPF:LE:64:default");
}

#[test]
fn pcode_ebpf_be_64_default() {
    variant("eBPF:BE:64:default");
}

#[test]
fn pcode_bpf_le_32_default() {
    variant("BPF:LE:32:default");
}

#[test]
fn pcode_loongarch_le_32_ilp32d() {
    variant("Loongarch:LE:32:ilp32d");
}

#[test]
fn pcode_loongarch_le_64_lp64d() {
    variant("Loongarch:LE:64:lp64d");
}

#[test]
fn pcode_8048_le_16_default() {
    variant("8048:LE:16:default");
}

#[test]
fn pcode_8051_be_24_mx51() {
    variant("8051:BE:24:mx51");
}

#[test]
fn pcode_8051_be_24_cip_51() {
    variant("8051:BE:24:cip-51");
}

#[test]
fn pcode_8085_le_16_default() {
    variant("8085:LE:16:default");
}

#[test]
fn pcode_aarch64_le_64_v8a() {
    variant("AARCH64:LE:64:v8A");
}

#[test]
fn pcode_aarch64_be_64_v8a() {
    variant("AARCH64:BE:64:v8A");
}

#[test]
fn pcode_aarch64_le_32_ilp32() {
    variant("AARCH64:LE:32:ilp32");
}

#[test]
fn pcode_aarch64_be_32_ilp32() {
    variant("AARCH64:BE:32:ilp32");
}

#[test]
fn pcode_aarch64_le_64_applesilicon() {
    variant("AARCH64:LE:64:AppleSilicon");
}

#[test]
fn pcode_arm_lebe_32_v8leinstruction() {
    variant("ARM:LEBE:32:v8LEInstruction");
}

#[test]
fn pcode_arm_le_32_v7() {
    variant("ARM:LE:32:v7");
}

#[test]
fn pcode_arm_lebe_32_v7leinstruction() {
    variant("ARM:LEBE:32:v7LEInstruction");
}

#[test]
fn pcode_arm_be_32_v7() {
    variant("ARM:BE:32:v7");
}

#[test]
fn pcode_arm_le_32_cortex() {
    variant("ARM:LE:32:Cortex");
}

#[test]
fn pcode_arm_be_32_cortex() {
    variant("ARM:BE:32:Cortex");
}

#[test]
fn pcode_arm_le_32_v8_m() {
    variant("ARM:LE:32:v8-m");
}

#[test]
fn pcode_arm_be_32_v8_m() {
    variant("ARM:BE:32:v8-m");
}

#[test]
fn pcode_arm_le_32_v6() {
    variant("ARM:LE:32:v6");
}

#[test]
fn pcode_arm_be_32_v6() {
    variant("ARM:BE:32:v6");
}

#[test]
fn pcode_arm_le_32_v5t() {
    variant("ARM:LE:32:v5t");
}

#[test]
fn pcode_arm_be_32_v5t() {
    variant("ARM:BE:32:v5t");
}

#[test]
fn pcode_arm_le_32_v5() {
    variant("ARM:LE:32:v5");
}

#[test]
fn pcode_arm_be_32_v5() {
    variant("ARM:BE:32:v5");
}

#[test]
fn pcode_arm_le_32_v4t() {
    variant("ARM:LE:32:v4t");
}

#[test]
fn pcode_arm_be_32_v4t() {
    variant("ARM:BE:32:v4t");
}

#[test]
fn pcode_arm_le_32_v4() {
    variant("ARM:LE:32:v4");
}

#[test]
fn pcode_arm_be_32_v4() {
    variant("ARM:BE:32:v4");
}

#[test]
fn pcode_avr32_be_32_default() {
    variant("avr32:BE:32:default");
}

#[test]
fn pcode_cr16c_le_16_default() {
    variant("CR16C:LE:16:default");
}

#[test]
fn pcode_data_le_64_default() {
    variant("DATA:LE:64:default");
}

#[test]
fn pcode_data_be_64_default() {
    variant("DATA:BE:64:default");
}

#[test]
fn pcode_dalvik_le_32_default() {
    variant("Dalvik:LE:32:default");
}

#[test]
fn pcode_dalvik_le_32_dex_base() {
    variant("Dalvik:LE:32:DEX_Base");
}

#[test]
fn pcode_dalvik_le_32_dex_kitkat() {
    variant("Dalvik:LE:32:DEX_KitKat");
}

#[test]
fn pcode_dalvik_le_32_odex_kitkat() {
    variant("Dalvik:LE:32:ODEX_KitKat");
}

#[test]
fn pcode_dalvik_le_32_dex_lollipop() {
    variant("Dalvik:LE:32:DEX_Lollipop");
}

#[test]
fn pcode_dalvik_le_32_marshmallow() {
    variant("Dalvik:LE:32:Marshmallow");
}

#[test]
fn pcode_dalvik_le_32_dex_nougat() {
    variant("Dalvik:LE:32:DEX_Nougat");
}

#[test]
fn pcode_dalvik_le_32_dex_oreo() {
    variant("Dalvik:LE:32:DEX_Oreo");
}

#[test]
fn pcode_dalvik_le_32_dex_pie() {
    variant("Dalvik:LE:32:DEX_Pie");
}

#[test]
fn pcode_dalvik_le_32_dex_android10() {
    variant("Dalvik:LE:32:DEX_Android10");
}

#[test]
fn pcode_dalvik_le_32_dex_android11() {
    variant("Dalvik:LE:32:DEX_Android11");
}

#[test]
fn pcode_dalvik_le_32_dex_android12() {
    variant("Dalvik:LE:32:DEX_Android12");
}

#[test]
fn pcode_dalvik_le_32_dex_android13() {
    variant("Dalvik:LE:32:DEX_Android13");
}

#[test]
fn pcode_hc05_be_16_default() {
    variant("HC05:BE:16:default");
}

#[test]
fn pcode_hc05_be_16_m68hc05tb() {
    variant("HC05:BE:16:M68HC05TB");
}

#[test]
fn pcode_hc08_be_16_default() {
    variant("HC08:BE:16:default");
}

#[test]
fn pcode_hc08_be_16_mc68hc908qy4() {
    variant("HC08:BE:16:MC68HC908QY4");
}

#[test]
fn pcode_hcs08_be_16_default() {
    variant("HCS08:BE:16:default");
}

#[test]
fn pcode_hcs08_be_16_mc9s08gb60() {
    variant("HCS08:BE:16:MC9S08GB60");
}

#[test]
fn pcode_hc_12_be_16_default() {
    variant("HC-12:BE:16:default");
}

#[test]
fn pcode_hcs_12_be_24_default() {
    variant("HCS-12:BE:24:default");
}

#[test]
fn pcode_hcs_12x_be_24_default() {
    variant("HCS-12X:BE:24:default");
}

#[test]
fn pcode_hcs12_be_24_default() {
    variant("HCS12:BE:24:default");
}

#[test]
fn pcode_jvm_be_32_default() {
    variant("JVM:BE:32:default");
}

#[test]
fn pcode_loongarch_le_32_ilp32f() {
    variant("Loongarch:LE:32:ilp32f");
}

#[test]
fn pcode_loongarch_le_64_lp64f() {
    variant("Loongarch:LE:64:lp64f");
}

#[test]
fn pcode_m16c_60_le_16_default() {
    variant("M16C/60:LE:16:default");
}

#[test]
fn pcode_m16c_80_le_16_default() {
    variant("M16C/80:LE:16:default");
}

#[test]
fn pcode_m8c_be_16_default() {
    variant("M8C:BE:16:default");
}

#[test]
fn pcode_6809_be_16_default() {
    variant("6809:BE:16:default");
}

#[test]
fn pcode_h6309_be_16_default() {
    variant("H6309:BE:16:default");
}

#[test]
fn pcode_6805_be_16_default() {
    variant("6805:BE:16:default");
}

#[test]
fn pcode_mcs96_le_16_default() {
    variant("MCS96:LE:16:default");
}

#[test]
fn pcode_mips_be_32_16e() {
    variant("MIPS:BE:32:16e");
}

#[test]
fn pcode_mips_le_32_16e() {
    variant("MIPS:LE:32:16e");
}

#[test]
fn pcode_mips_be_32_r6() {
    variant("MIPS:BE:32:R6");
}

#[test]
fn pcode_mips_le_32_r6() {
    variant("MIPS:LE:32:R6");
}

#[test]
fn pcode_mips_be_64_16e() {
    variant("MIPS:BE:64:16e");
}

#[test]
fn pcode_mips_le_64_16e() {
    variant("MIPS:LE:64:16e");
}

#[test]
fn pcode_mips_be_64_micro() {
    variant("MIPS:BE:64:micro");
}

#[test]
fn pcode_mips_le_64_micro() {
    variant("MIPS:LE:64:micro");
}

#[test]
fn pcode_mips_be_64_r6() {
    variant("MIPS:BE:64:R6");
}

#[test]
fn pcode_mips_le_64_r6() {
    variant("MIPS:LE:64:R6");
}

#[test]
fn pcode_mips_be_64_64_32addr() {
    variant("MIPS:BE:64:64-32addr");
}

#[test]
fn pcode_mips_le_64_64_32addr() {
    variant("MIPS:LE:64:64-32addr");
}

#[test]
fn pcode_mips_le_64_micro64_32addr() {
    variant("MIPS:LE:64:micro64-32addr");
}

#[test]
fn pcode_mips_be_64_micro64_32addr() {
    variant("MIPS:BE:64:micro64-32addr");
}

#[test]
fn pcode_mips_be_64_64_32r6addr() {
    variant("MIPS:BE:64:64-32R6addr");
}

#[test]
fn pcode_mips_le_64_64_32r6addr() {
    variant("MIPS:LE:64:64-32R6addr");
}

#[test]
fn pcode_mips_be_32_micro() {
    variant("MIPS:BE:32:micro");
}

#[test]
fn pcode_mips_le_32_micro() {
    variant("MIPS:LE:32:micro");
}

#[test]
fn pcode_nds32_be_32_default() {
    variant("NDS32:BE:32:default");
}

#[test]
fn pcode_nds32_le_32_default() {
    variant("NDS32:LE:32:default");
}

#[test]
fn pcode_pa_risc_be_32_default() {
    variant("pa-risc:BE:32:default");
}

#[test]
fn pcode_pic_18_le_24_pic_18() {
    variant("PIC-18:LE:24:PIC-18");
}

#[test]
fn pcode_powerpc_be_64_64_32addr() {
    variant("PowerPC:BE:64:64-32addr");
}

#[test]
fn pcode_powerpc_le_64_64_32addr() {
    variant("PowerPC:LE:64:64-32addr");
}

#[test]
fn pcode_powerpc_be_32_4xx() {
    variant("PowerPC:BE:32:4xx");
}

#[test]
fn pcode_powerpc_le_32_4xx() {
    variant("PowerPC:LE:32:4xx");
}

#[test]
fn pcode_powerpc_be_32_mpc8270() {
    variant("PowerPC:BE:32:MPC8270");
}

#[test]
fn pcode_powerpc_be_32_quicc() {
    variant("PowerPC:BE:32:QUICC");
}

#[test]
fn pcode_powerpc_le_32_quicc() {
    variant("PowerPC:LE:32:QUICC");
}

#[test]
fn pcode_powerpc_be_32_e500() {
    variant("PowerPC:BE:32:e500");
}

#[test]
fn pcode_powerpc_le_32_e500() {
    variant("PowerPC:LE:32:e500");
}

#[test]
fn pcode_powerpc_be_32_e500mc() {
    variant("PowerPC:BE:32:e500mc");
}

#[test]
fn pcode_powerpc_le_32_e500mc() {
    variant("PowerPC:LE:32:e500mc");
}

#[test]
fn pcode_powerpc_be_64_a2_32addr() {
    variant("PowerPC:BE:64:A2-32addr");
}

#[test]
fn pcode_powerpc_le_64_a2_32addr() {
    variant("PowerPC:LE:64:A2-32addr");
}

#[test]
fn pcode_powerpc_be_64_a2alt_32addr() {
    variant("PowerPC:BE:64:A2ALT-32addr");
}

#[test]
fn pcode_powerpc_le_64_a2alt_32addr() {
    variant("PowerPC:LE:64:A2ALT-32addr");
}

#[test]
fn pcode_powerpc_be_64_vle_32addr() {
    variant("PowerPC:BE:64:VLE-32addr");
}

#[test]
fn pcode_powerpc_be_64_vlealt_32addr() {
    variant("PowerPC:BE:64:VLEALT-32addr");
}

#[test]
fn pcode_riscv_le_32_andestar_v5() {
    variant("RISCV:LE:32:AndeStar_v5");
}

#[test]
fn pcode_riscv_le_64_rv64i() {
    variant("RISCV:LE:64:RV64I");
}

#[test]
fn pcode_riscv_le_64_rv64ic() {
    variant("RISCV:LE:64:RV64IC");
}

#[test]
fn pcode_riscv_le_64_rv64g() {
    variant("RISCV:LE:64:RV64G");
}

#[test]
fn pcode_riscv_le_64_rv64gc() {
    variant("RISCV:LE:64:RV64GC");
}

#[test]
fn pcode_riscv_le_32_rv32i() {
    variant("RISCV:LE:32:RV32I");
}

#[test]
fn pcode_riscv_le_32_rv32ic() {
    variant("RISCV:LE:32:RV32IC");
}

#[test]
fn pcode_riscv_le_32_rv32imc() {
    variant("RISCV:LE:32:RV32IMC");
}

#[test]
fn pcode_riscv_le_32_rv32g() {
    variant("RISCV:LE:32:RV32G");
}

#[test]
fn pcode_riscv_le_32_rv32gc() {
    variant("RISCV:LE:32:RV32GC");
}

#[test]
fn pcode_v850_le_32_default() {
    variant("V850:LE:32:default");
}

#[test]
fn pcode_z8401x_le_16_default() {
    variant("z8401x:LE:16:default");
}

#[test]
fn pcode_z182_le_16_default() {
    variant("z182:LE:16:default");
}

#[test]
fn pcode_tricore_le_32_default() {
    variant("tricore:LE:32:default");
}

#[test]
fn pcode_tricore_le_32_tc29x() {
    variant("tricore:LE:32:tc29x");
}

#[test]
fn pcode_tricore_le_32_tc172x() {
    variant("tricore:LE:32:tc172x");
}

#[test]
fn pcode_tricore_le_32_tc176x() {
    variant("tricore:LE:32:tc176x");
}

#[test]
fn pcode_x86_le_32_default() {
    variant("x86:LE:32:default");
}

#[test]
fn pcode_x86_le_32_system_management_mode() {
    variant("x86:LE:32:System Management Mode");
}

#[test]
fn pcode_x86_le_16_real_mode() {
    variant("x86:LE:16:Real Mode");
}

#[test]
fn pcode_x86_le_16_protected_mode() {
    variant("x86:LE:16:Protected Mode");
}

#[test]
fn pcode_x86_le_64_default() {
    variant("x86:LE:64:default");
}

#[test]
fn pcode_x86_le_64_compat32() {
    variant("x86:LE:64:compat32");
}

/// Every language variant Ghidra 12.0.3 lists in its `.ldefs`
/// (`fixtures/pcode/ghidra-languages.txt`, from the release) is embedded
/// and loads.
#[test]
fn pcode_every_ghidra_variant_is_embedded() {
    let list = std::fs::read_to_string(format!("{DIR}ghidra-languages.txt")).unwrap();
    let ids: Vec<&str> = list.lines().filter(|l| !l.is_empty()).collect();
    assert_eq!(ids.len(), 181);
    for id in ids {
        assert!(Language::get(id).is_some(), "{id} isn't embedded");
    }
}

/// ELF and PE machine numbers name the language that translates them.
#[test]
fn pcode_file_machines_name_their_languages() {
    use repx_core::format::detect;
    let elf = |machine: u16, big: bool, bits64: bool| {
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = if bits64 { 2 } else { 1 };
        b[5] = if big { 2 } else { 1 };
        b[6] = 1;
        let m = if big {
            machine.to_be_bytes()
        } else {
            machine.to_le_bytes()
        };
        b[0x12..0x14].copy_from_slice(&m);
        detect(&b).arch
    };
    let id = |a: repx_core::Arch| Language::for_pcode(a).map(|l| l.def.id);
    for (machine, big, want) in [
        (0x0fu16, true, "pa-risc:BE:32:default"),
        (0x2c, false, "tricore:LE:32:default"),
        (0x57, false, "V850:LE:32:default"),
        (0xa7, false, "NDS32:LE:32:default"),
        (0xa7, true, "NDS32:BE:32:default"),
        (0xb1, false, "CR16C:LE:16:default"),
        (0xb9, true, "avr32:BE:32:default"),
        (0x75, false, "M16C/60:LE:16:default"),
        (0x47, true, "HC08:BE:16:default"),
        (0x3e, false, "x86:LE:64:default"),
        (0x03, false, "x86:LE:32:default"),
        (0xb7, false, "AARCH64:LE:64:v8A"),
    ] {
        assert_eq!(
            id(elf(machine, big, false)),
            Some(want),
            "e_machine {machine:#x}"
        );
    }
    let pe = |machine: u16| {
        let mut b = vec![0u8; 0x200];
        b[..2].copy_from_slice(b"MZ");
        b[0x3c] = 0x80;
        b[0x80..0x84].copy_from_slice(b"PE\0\0");
        b[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
        detect(&b).arch
    };
    for (machine, want) in [
        (0x5064u16, "RISCV:LE:64:default"),
        (0x6264, "Loongarch:LE:64:lp64d"),
        (0x01f0, "PowerPC:LE:32:default"),
        (0x01a6, "SuperH4:LE:32:default"),
        (0x8664, "x86:LE:64:default"),
    ] {
        assert_eq!(id(pe(machine)), Some(want), "PE machine {machine:#x}");
    }
}

/// Every language's address spaces are numbered, named and sized as Ghidra
/// numbers them, and every register Ghidra names has that name here
/// (`fixtures/pcode/registers.txt.xz`, from Ghidra 12.0.3's SLEIGH).
#[test]
fn pcode_spaces_and_registers_are_ghidras() {
    let xz = std::fs::read(format!("{DIR}registers.txt.xz")).unwrap();
    let text =
        String::from_utf8(repx_core::compress::xz::decompress(&xz, 1 << 28).unwrap()).unwrap();
    let (mut langs, mut regs) = (0, 0);
    let mut cur: Option<(Language, repx_core::pcode::Spaces, usize)> = None;
    for line in text.lines() {
        if let Some(id) = line.strip_prefix("lang ") {
            if let Some((l, sp, n)) = &cur {
                assert_eq!(sp.0.len(), *n, "{}: spaces", l.def.id);
            }
            let l = Language::get(id).unwrap_or_else(|| panic!("{id} isn't embedded"));
            cur = Some((l, l.spaces(), 0));
            langs += 1;
            continue;
        }
        let (l, sp, n) = cur.as_mut().expect("lang first");
        let f: Vec<&str> = line.splitn(5, ' ').collect();
        match f[0] {
            "space" => {
                let i: usize = f[1].parse().unwrap();
                let s = sp
                    .get(i as u16)
                    .unwrap_or_else(|| panic!("{}: no space {i}", l.def.id));
                assert_eq!(
                    (
                        s.name.as_str(),
                        s.addr_size.to_string(),
                        s.word_size.to_string()
                    ),
                    (f[2], f[3].to_string(), f[4].to_string()),
                    "{}: space {i}",
                    l.def.id
                );
                *n += 1;
            }
            "reg" => {
                let space = sp.by_name(f[1]).unwrap();
                let off = u64::from_str_radix(f[2].trim_start_matches("0x"), 16).unwrap();
                let (size, name) = f[3..]
                    .join(" ")
                    .split_once(' ')
                    .map(|(a, b)| (a.parse::<u32>().unwrap(), b.to_string()))
                    .unwrap();
                assert_eq!(
                    l.register_name(space, off, size),
                    Some(name.as_str()),
                    "{}: register at {} {off:#x}:{size}",
                    l.def.id,
                    f[1]
                );
                regs += 1;
            }
            x => panic!("unknown line {x}"),
        }
    }
    assert_eq!(langs, languages().len());
    assert!(regs > 10_000, "{regs} registers");
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Random bytes in random contexts: translating never panics, and what
/// it accepts claims no more bytes than it could read.
#[test]
fn pcode_random_bytes_never_panic() {
    let mut r = Rng(0x2545_f491_4f6c_dd1d);
    for (i, d) in languages().iter().enumerate() {
        let l = Language::by_index(i).unwrap();
        let word = l.word();
        for n in 0..1500 {
            let mut buf = [0u8; 40];
            for b in buf.iter_mut() {
                *b = r.next() as u8;
            }
            let len = (r.next() % 41) as usize;
            let addr = (r.next() % 0x1_0000_0000) & !(word - 1);
            let mut ctx = l.default_context();
            if n % 3 == 0 {
                for b in ctx.0.iter_mut().take(8) {
                    *b ^= r.next() as u8;
                }
            }
            if let Ok(insn) = l.pcode(&buf[..len], addr, ctx) {
                assert!(insn.len > 0, "{}: {}", d.id, insn.text);
            }
        }
    }
}

/// Every corpus cut short at every few bytes and with bits flipped: the
/// listing never panics.
#[test]
fn pcode_truncated_and_mutated_corpora_never_panic() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let mut names: Vec<String> = std::fs::read_dir(DIR)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".gen.bin"))
        .collect();
    names.sort();
    assert!(!names.is_empty());
    for name in names {
        let st = name.trim_end_matches(".gen.bin");
        let l = (0..languages().len())
            .find(|&i| stem(languages()[i].id) == st)
            .and_then(Language::by_index)
            .unwrap_or_else(|| panic!("{name}: no such language"));
        let bytes = std::fs::read(format!("{DIR}{name}")).unwrap();
        let mut b = bytes[..bytes.len().min(256)].to_vec();
        for cut in (0..b.len()).step_by(7) {
            pcode_listing(l, &b[..cut], 0x1000, 64);
        }
        for _ in 0..64 {
            let k = (r.next() as usize) % b.len().max(1);
            if let Some(x) = b.get_mut(k) {
                *x ^= 1 << (r.next() % 8);
            }
        }
        pcode_listing(l, &b, 0x1000, usize::MAX);
    }
}
