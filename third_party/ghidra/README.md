# Ghidra processor specifications

These files are the SLEIGH processor specifications of
[Ghidra](https://github.com/NationalSecurityAgency/ghidra), taken unchanged
from the release tag **`Ghidra_12.2_build`** (commit
`8ca9077040cc43cd790babcfccf19475622a3e9a`). They are licensed under the
Apache License, Version 2.0: see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE),
both copied from the same tag.

repX's own SLEIGH compiler (`crates/repx-core/src/sleigh/`) reads them at build
time and embeds compact decoding tables in the binary; the text itself is not
shipped. No Ghidra code is included, only these data files.

Every language variant the `.ldefs` list is embedded (`crates/repx-core/
build.rs`); of each processor only the `data/languages/` files of these kinds
were taken:
`*.slaspec`, `*.sinc` (the instruction specifications), `*.ldefs` (the list of
language variants), `*.pspec` (processor defaults such as the initial ARM/Thumb
mode) and `*.cspec` (calling conventions, kept for future use).

To refresh them, check out the tag with a sparse checkout of
`Ghidra/Processors/*/data/languages/` and copy the same file kinds.

Atmel's AVR32 files (`avr32a*`) were left out; the AVR8 ones are kept.

## Files

Paths are relative to `Ghidra/Processors/` in the Ghidra tree and to
`Processors/` here.

| Processor | Files in `data/languages/` |
|---|---|
| `6502` | `6502.cspec`, `6502.ldefs`, `6502.pspec`, `6502.slaspec`, `65c02.slaspec` |
| `68000` | `68000.cspec`, `68000.ldefs`, `68000.pspec`, `68000.sinc`, `68000_register.cspec`, `68020.slaspec`, `68030.slaspec`, `68040.slaspec`, `CPU32.slaspec`, `coldfire.slaspec` |
| `8051` | `80251.cspec`, `80251.pspec`, `80251.sinc`, `80251.slaspec`, `80390.cspec`, `80390.slaspec`, `8051.cspec`, `8051.ldefs`, `8051.pspec`, `8051.slaspec`, `8051_archimedes.cspec`, `8051_main.sinc`, `cip-51.pspec`, `cip-51.slaspec`, `keil-cx51.cspec`, `mx51.cspec`, `mx51.pspec`, `mx51.sinc`, `mx51.slaspec` |
| `ARM` | `ARM.cspec`, `ARM.ldefs`, `ARM.sinc`, `ARM4_be.slaspec`, `ARM4_le.slaspec`, `ARM4t_be.slaspec`, `ARM4t_le.slaspec`, `ARM5_be.slaspec`, `ARM5_le.slaspec`, `ARM5t_be.slaspec`, `ARM5t_le.slaspec`, `ARM6_be.slaspec`, `ARM6_le.slaspec`, `ARM7_be.slaspec`, `ARM7_le.slaspec`, `ARM8_be.slaspec`, `ARM8_le.slaspec`, `ARM8m_be.slaspec`, `ARM8m_le.slaspec`, `ARMCortex.pspec`, `ARMTHUMBinstructions.sinc`, `ARM_CDE.sinc`, `ARM_apcs.cspec`, `ARM_v45.cspec`, `ARM_v45.pspec`, `ARM_win.cspec`, `ARMinstructions.sinc`, `ARMneon.sinc`, `ARMt.pspec`, `ARMtTHUMB.pspec`, `ARMt_v45.pspec`, `ARMt_v6.pspec`, `ARMv8.sinc` |
| `Atmel` | `atmega256.pspec`, `avr8.ldefs`, `avr8.pspec`, `avr8.sinc`, `avr8.slaspec`, `avr8e.slaspec`, `avr8egcc.cspec`, `avr8eind.slaspec`, `avr8gcc.cspec`, `avr8iarV1.cspec`, `avr8imgCraftV8.cspec`, `avr8xmega.pspec`, `avr8xmega.slaspec` |
| `BPF` | `BPF.cspec`, `BPF.ldefs`, `BPF.pspec`, `BPF.sinc`, `BPF_le.slaspec` |
| `Hexagon` | `hexagon.cspec`, `hexagon.ldefs`, `hexagon.pspec`, `hexagon.sinc`, `hexagon.slaspec`, `hexagon_float.sinc`, `hexagon_hvx.sinc`, `hexagon_hvx2.sinc`, `hexagon_left.sinc`, `hexagon_right.sinc` |
| `Loongarch` | `ilp32d.cspec`, `ilp32f.cspec`, `lasx.sinc`, `lbt.sinc`, `loongarch.ldefs`, `loongarch32.pspec`, `loongarch32_f32.slaspec`, `loongarch32_f64.slaspec`, `loongarch32_instructions.sinc`, `loongarch64.pspec`, `loongarch64_f32.slaspec`, `loongarch64_f64.slaspec`, `loongarch64_instructions.sinc`, `loongarch_double.sinc`, `loongarch_float.sinc`, `loongarch_main.sinc`, `lp64d.cspec`, `lp64f.cspec`, `lsx.sinc`, `lvz.sinc` |
| `MIPS` | `mips.ldefs`, `mips.sinc`, `mips16.sinc`, `mips32.pspec`, `mips32Instructions.sinc`, `mips32R6.pspec`, `mips32R6be.slaspec`, `mips32R6le.slaspec`, `mips32_16e.pspec`, `mips32_eabi.cspec`, `mips32_fp64.cspec`, `mips32be.cspec`, `mips32be.slaspec`, `mips32le.cspec`, `mips32le.slaspec`, `mips32micro.pspec`, `mips64.pspec`, `mips64Instructions.sinc`, `mips64R6.pspec`, `mips64_16e.pspec`, `mips64_32_n32.cspec`, `mips64_32_o32.cspec`, `mips64_32_o64.cspec`, `mips64be.cspec`, `mips64be.slaspec`, `mips64le.cspec`, `mips64le.slaspec`, `mips64micro.pspec`, `mips_dsp.sinc`, `mips_mt.sinc`, `mipsfloat.sinc`, `mipsmicro.sinc` |
| `PowerPC` | `4xx.sinc`, `FPRC.sinc`, `SPEF_SCR.sinc`, `SPE_APU.sinc`, `SPE_EFSD.sinc`, `SPE_EFV.sinc`, `SPE_FloatMulAdd.sinc`, `Scalar_SPFP.sinc`, `altivec.sinc`, `evx.sinc`, `g2.sinc`, `lmwInstructions.sinc`, `lswInstructions.sinc`, `mulhwInstructions.sinc`, `ppc.ldefs`, `ppc_32.cspec`, `ppc_32.pspec`, `ppc_32_4xx_be.slaspec`, `ppc_32_4xx_le.slaspec`, `ppc_32_be.slaspec`, `ppc_32_be_Mac.cspec`, `ppc_32_e500_be.cspec`, `ppc_32_e500_be.slaspec`, `ppc_32_e500_le.cspec`, `ppc_32_e500_le.slaspec`, `ppc_32_e500mc_be.cspec`, `ppc_32_e500mc_be.slaspec`, `ppc_32_e500mc_le.cspec`, `ppc_32_e500mc_le.slaspec`, `ppc_32_le.slaspec`, `ppc_32_mpc8270.pspec`, `ppc_32_quicciii_be.slaspec`, `ppc_32_quicciii_le.slaspec`, `ppc_64.pspec`, `ppc_64_32.cspec`, `ppc_64_be.cspec`, `ppc_64_be.slaspec`, `ppc_64_be_Mac.cspec`, `ppc_64_isa_altivec_be.slaspec`, `ppc_64_isa_altivec_le.slaspec`, `ppc_64_isa_altivec_vle_be.slaspec`, `ppc_64_isa_be.slaspec`, `ppc_64_isa_le.slaspec`, `ppc_64_isa_vle_be.slaspec`, `ppc_64_le.cspec`, `ppc_64_le.slaspec`, `ppc_a2.sinc`, `ppc_common.sinc`, `ppc_embedded.sinc`, `ppc_instructions.sinc`, `ppc_isa.sinc`, `ppc_vle.sinc`, `quicciii.sinc`, `stmwInstructions.sinc`, `stswiInstructions.sinc`, `vsx.sinc` |
| `RISCV` | `RV32.pspec`, `RV64.pspec`, `andestar_v5.instr.sinc`, `andestar_v5.ldefs`, `andestar_v5.slaspec`, `riscv.csr.sinc`, `riscv.custom.sinc`, `riscv.ilp32d.slaspec`, `riscv.instr.sinc`, `riscv.ldefs`, `riscv.lp64d.slaspec`, `riscv.priv.sinc`, `riscv.reg.sinc`, `riscv.rv32a.sinc`, `riscv.rv32b.sinc`, `riscv.rv32d.sinc`, `riscv.rv32f.sinc`, `riscv.rv32i.sinc`, `riscv.rv32k.sinc`, `riscv.rv32m.sinc`, `riscv.rv32p.sinc`, `riscv.rv32q.sinc`, `riscv.rv64a.sinc`, `riscv.rv64b.sinc`, `riscv.rv64d.sinc`, `riscv.rv64f.sinc`, `riscv.rv64i.sinc`, `riscv.rv64k.sinc`, `riscv.rv64m.sinc`, `riscv.rv64p.sinc`, `riscv.rv64q.sinc`, `riscv.rvc.sinc`, `riscv.rvv.sinc`, `riscv.table.sinc`, `riscv.zi.sinc`, `riscv32-fp.cspec`, `riscv32.cspec`, `riscv64-fp.cspec`, `riscv64.cspec` |
| `Sparc` | `SparcV9.ldefs`, `SparcV9.pspec`, `SparcV9.sinc`, `SparcV9_32.cspec`, `SparcV9_32.slaspec`, `SparcV9_64.cspec`, `SparcV9_64.slaspec`, `SparcVIS.sinc` |
| `SuperH` | `sh-1.slaspec`, `sh-2.slaspec`, `sh-2a.slaspec`, `superh.cspec`, `superh.ldefs`, `superh.pspec`, `superh.sinc`, `superh2a.cspec` |
| `SuperH4` | `SuperH4.ldefs`, `SuperH4.pspec`, `SuperH4.sinc`, `SuperH4_be.cspec`, `SuperH4_be.slaspec`, `SuperH4_le.cspec`, `SuperH4_le.slaspec` |
| `TI_MSP430` | `TI430Common.sinc`, `TI430X.sinc`, `TI_MSP430.cspec`, `TI_MSP430.ldefs`, `TI_MSP430.pspec`, `TI_MSP430.slaspec`, `TI_MSP430X.cspec`, `TI_MSP430X.slaspec` |
| `Xtensa` | `cust.sinc`, `flix.sinc`, `xtensa.cspec`, `xtensa.ldefs`, `xtensa.pspec`, `xtensaArch.sinc`, `xtensaInstructions.sinc`, `xtensaMain.sinc`, `xtensa_be.slaspec`, `xtensa_depbits.sinc`, `xtensa_le.slaspec` |
| `Z80` | `z180.pspec`, `z180.slaspec`, `z182.pspec`, `z80.cspec`, `z80.ldefs`, `z80.pspec`, `z80.slaspec`, `z8401x.pspec` |
| `eBPF` | `eBPF.cspec`, `eBPF.ldefs`, `eBPF.pspec`, `eBPF.sinc`, `eBPF_be.slaspec`, `eBPF_le.slaspec` |


## Language descriptions from Ghidra 12.0.3

`repx_core::spec` reads Ghidra's language descriptions, and its analysis
applies Ghidra's function-start patterns and lists of functions that never
return. The files it needed that weren't here were copied unchanged from the
**Ghidra 12.0.3** release (`ghidra_12.0.3_PUBLIC`, build of 2026-02-10,
revision `09f14c92d3da6e5d5f6b7dea115409719db3cce1`) by
`tools/vendor_ghidra_specs.sh`, which only adds files: those above, from the
later tag, are left as they are. `build.rs` bundles them, compressed, into the
binary (`build_spec.rs`).

They are: every `.ldefs`, `.pspec`, `.cspec` and `.opinion` of the processors
above that wasn't already here (including AVR32's, left out before) and of
every other processor; each processor's `data/patterns/` files; the
`.opinion` files of `Features/FileFormats`; and from `Features/Base/data`,
`noReturnFunctionConstraints.xml` and the `*FunctionsThatDoNotReturn` lists.
Paths are relative to `Ghidra/` in the release and to this folder.

| Folder | Files |
|---|---|
| `Features/Base/data` | `ElfFunctionsThatDoNotReturn`, `GolangFunctionsThatDoNotReturn`, `MachOFunctionsThatDoNotReturn`, `PEFunctionsThatDoNotReturn`, `RustFunctionsThatDoNotReturn`, `noReturnFunctionConstraints.xml` |
| `Features/FileFormats/data/languages` | `apport.opinion`, `minidump.opinion`, `pagedump.opinion` |
| `Processors/68000` | `data/languages/68000.opinion`, `data/patterns/68000_patterns.xml`, `data/patterns/patternconstraints.xml` |
| `Processors/8048` | `data/languages/8048.cspec`, `data/languages/8048.ldefs`, `data/languages/8048.pspec` |
| `Processors/8051` | `data/languages/8051.opinion` |
| `Processors/8085` | `data/languages/8085.cspec`, `data/languages/8085.ldefs`, `data/languages/8085.pspec` |
| `Processors/AARCH64` | `data/languages/AARCH64.cspec`, `data/languages/AARCH64.ldefs`, `data/languages/AARCH64.opinion`, `data/languages/AARCH64.pspec`, `data/languages/AARCH64_apple.cspec`, `data/languages/AARCH64_golang.cspec`, `data/languages/AARCH64_ilp32.cspec`, `data/languages/AARCH64_swift.cspec`, `data/languages/AARCH64_win.cspec`, `data/languages/AppleSilicon.ldefs`, `data/patterns/AARCH64_LE_patterns.xml`, `data/patterns/AARCH64_win_patterns.xml`, `data/patterns/patternconstraints.xml`, `data/patterns/prepatternconstraints.xml` |
| `Processors/ARM` | `data/languages/ARM.opinion`, `data/patterns/ARM_BE_patterns.xml`, `data/patterns/ARM_LE_patterns.xml`, `data/patterns/ARM_switch_patterns.xml`, `data/patterns/patternconstraints.xml`, `data/patterns/prepatternconstraints.xml` |
| `Processors/Atmel` | `data/languages/avr32.opinion`, `data/languages/avr32a.cspec`, `data/languages/avr32a.ldefs`, `data/languages/avr32a.pspec`, `data/languages/avr8.opinion`, `data/patterns/AVR8_patterns.xml`, `data/patterns/patternconstraints.xml` |
| `Processors/CP1600` | `data/languages/CP1600.cspec`, `data/languages/CP1600.ldefs`, `data/languages/CP1600.opinion`, `data/languages/CP1600.pspec` |
| `Processors/CR16` | `data/languages/CR16.cspec`, `data/languages/CR16.ldefs`, `data/languages/CR16.opinion`, `data/languages/CR16.pspec` |
| `Processors/DATA` | `data/languages/data-ptr16.cspec`, `data/languages/data-ptr32.cspec`, `data/languages/data-ptr64.cspec`, `data/languages/data.ldefs`, `data/languages/data.pspec` |
| `Processors/Dalvik` | `data/languages/Dalvik.ldefs`, `data/languages/Dalvik.opinion`, `data/languages/Dalvik_Base.cspec`, `data/languages/Dalvik_Base.pspec` |
| `Processors/HCS08` | `data/languages/HC05-M68HC05TB.pspec`, `data/languages/HC05.cspec`, `data/languages/HC05.ldefs`, `data/languages/HC05.pspec`, `data/languages/HC08-MC68HC908QY4.pspec`, `data/languages/HC08.ldefs`, `data/languages/HC08.pspec`, `data/languages/HCS08-MC9S08GB60.pspec`, `data/languages/HCS08.cspec`, `data/languages/HCS08.ldefs`, `data/languages/HCS08.opinion`, `data/languages/HCS08.pspec` |
| `Processors/HCS12` | `data/languages/HC12.cspec`, `data/languages/HC12.pspec`, `data/languages/HCS12.cspec`, `data/languages/HCS12.ldefs`, `data/languages/HCS12.opinion`, `data/languages/HCS12.pspec`, `data/languages/HCS12X.cspec`, `data/languages/HCS12X.pspec` |
| `Processors/JVM` | `data/languages/JVM.cspec`, `data/languages/JVM.ldefs`, `data/languages/JVM.opinion`, `data/languages/JVM.pspec` |
| `Processors/Loongarch` | `data/languages/loongarch.opinion`, `data/patterns/loongarch_patterns.xml`, `data/patterns/patternconstraints.xml` |
| `Processors/M16C` | `data/languages/M16C_60.cspec`, `data/languages/M16C_60.ldefs`, `data/languages/M16C_60.pspec`, `data/languages/M16C_80.cspec`, `data/languages/M16C_80.ldefs`, `data/languages/M16C_80.pspec` |
| `Processors/M8C` | `data/languages/m8c.cspec`, `data/languages/m8c.ldefs`, `data/languages/m8c.opinion`, `data/languages/m8c.pspec` |
| `Processors/MC6800` | `data/languages/6800.ldefs`, `data/languages/6805.cspec`, `data/languages/6805.ldefs`, `data/languages/6805.pspec`, `data/languages/6809.cspec`, `data/languages/6809.pspec` |
| `Processors/MCS96` | `data/languages/MCS96.cspec`, `data/languages/MCS96.ldefs`, `data/languages/MCS96.pspec` |
| `Processors/MIPS` | `data/languages/MIPS.opinion`, `data/patterns/MIPS_BE_patterns.xml`, `data/patterns/MIPS_LE_patterns.xml`, `data/patterns/patternconstraints.xml` |
| `Processors/NDS32` | `data/languages/nds32.cspec`, `data/languages/nds32.ldefs`, `data/languages/nds32.opinion`, `data/languages/nds32.pspec`, `data/patterns/nds32_patterns.xml`, `data/patterns/patternconstraints.xml` |
| `Processors/PA-RISC` | `data/languages/pa-risc.ldefs`, `data/languages/pa-risc.opinion`, `data/languages/pa-risc32.cspec`, `data/languages/pa-risc32.pspec`, `data/patterns/pa-risc_patterns.xml`, `data/patterns/patternconstraints.xml` |
| `Processors/PIC` | `data/languages/PIC24.cspec`, `data/languages/PIC24.ldefs`, `data/languages/PIC24.opinion`, `data/languages/PIC24.pspec`, `data/languages/pic12c5xx.cspec`, `data/languages/pic12c5xx.ldefs`, `data/languages/pic12c5xx.pspec`, `data/languages/pic16.cspec`, `data/languages/pic16.ldefs`, `data/languages/pic16.pspec`, `data/languages/pic16c5x.cspec`, `data/languages/pic16c5x.ldefs`, `data/languages/pic16c5x.pspec`, `data/languages/pic16f.cspec`, `data/languages/pic16f.pspec`, `data/languages/pic17c7xx.cspec`, `data/languages/pic17c7xx.ldefs`, `data/languages/pic17c7xx.pspec`, `data/languages/pic18.cspec`, `data/languages/pic18.ldefs`, `data/languages/pic18.pspec` |
| `Processors/PowerPC` | `data/languages/PowerPC.opinion`, `data/patterns/PPC_BE_patterns.xml`, `data/patterns/PPC_BE_prepatterns.xml`, `data/patterns/PPC_LE_patterns.xml`, `data/patterns/PPC_LE_prepatterns.xml`, `data/patterns/patternconstraints.xml`, `data/patterns/prepatternconstraints.xml` |
| `Processors/RISCV` | `data/languages/old/riscv_deprecated.ldefs`, `data/languages/riscv.opinion`, `data/patterns/patternconstraints.xml`, `data/patterns/riscv_gc_patterns.xml` |
| `Processors/Sparc` | `data/languages/Sparc.opinion`, `data/patterns/SPARC_patterns.xml`, `data/patterns/patternconstraints.xml` |
| `Processors/SuperH4` | `data/languages/SuperH4.opinion`, `data/patterns/SuperH4_patterns.xml`, `data/patterns/patternconstraints.xml` |
| `Processors/TI_MSP430` | `data/languages/ti_msp430.opinion` |
| `Processors/V850` | `data/languages/V850.cspec`, `data/languages/V850.ldefs`, `data/languages/V850.opinion`, `data/languages/V850.pspec`, `data/patterns/V850_patterns.xml`, `data/patterns/patternconstraints.xml` |
| `Processors/Xtensa` | `data/languages/xtensa.opinion`, `data/patterns/patternconstraints.xml`, `data/patterns/xtensa_patterns.xml` |
| `Processors/eBPF` | `data/languages/eBPF.opinion` |
| `Processors/tricore` | `data/languages/tc172x.pspec`, `data/languages/tc176x.pspec`, `data/languages/tc29x.pspec`, `data/languages/tricore.cspec`, `data/languages/tricore.ldefs`, `data/languages/tricore.opinion`, `data/languages/tricore.pspec`, `data/patterns/patternconstraints.xml`, `data/patterns/tricore_patterns.xml` |
| `Processors/x86` | `data/languages/x86-16-real.pspec`, `data/languages/x86-16.cspec`, `data/languages/x86-16.pspec`, `data/languages/x86-32-golang.cspec`, `data/languages/x86-64-compat32.pspec`, `data/languages/x86-64-gcc.cspec`, `data/languages/x86-64-golang.cspec`, `data/languages/x86-64-swift.cspec`, `data/languages/x86-64-win.cspec`, `data/languages/x86-64.pspec`, `data/languages/x86.ldefs`, `data/languages/x86.opinion`, `data/languages/x86.pspec`, `data/languages/x86borland.cspec`, `data/languages/x86delphi.cspec`, `data/languages/x86gcc.cspec`, `data/languages/x86win.cspec`, `data/patterns/patternconstraints.xml`, `data/patterns/prepatternconstraints.xml`, `data/patterns/x86-16_default_patterns.xml`, `data/patterns/x86-64gcc_patterns.xml`, `data/patterns/x86-64win_patterns.xml`, `data/patterns/x86delphi_patterns.xml`, `data/patterns/x86gcc_patterns.xml`, `data/patterns/x86gcc_prepatterns.xml`, `data/patterns/x86win_patterns.xml`, `data/patterns/x86win_prepatterns.xml` |
## Decompiler tests and language files (Ghidra 12.0.3)

`decompiler/` holds files taken unchanged from the **Ghidra 12.0.3** release
(`ghidra_12.0.3_PUBLIC`), for repX's port of Ghidra's decompiler
(`crates/repx-decomp`), copied by `tools/decomp_fixtures.py`:

- `decompiler/datatests/*.xml`: the decompiler's regression tests, from
  `Ghidra/Features/Decompiler/src/decompile/datatests/`.
- `decompiler/languages/<Processor>/`: the `.ldefs`, `.pspec` and `.cspec`
  files of the languages those tests use, from
  `Ghidra/Processors/<Processor>/data/languages/`.

They are under the same Apache License, Version 2.0 (`LICENSE`, `NOTICE`).
## Language descriptions for the p-code emulator

`pemu/*.lang.xz` are not Ghidra files but descriptions printed by Ghidra
**12.0.3**'s own C++ (`tools/ghidra_oracle/lang_dump.cc`, run by
`tools/make_pemu_fixtures.sh`): the address spaces, every register with its
offset and size, the user-defined p-code operations by number, and the
program counter of `x86:LE:64:default`, `x86:LE:32:default` and
`AARCH64:LE:64:v8A`, the languages repX has no SLEIGH tables for. The p-code
emulator (`crates/repx-core/src/pemu/lang.rs`) builds them in, xz-compressed.
Note that the specifications above are from 12.2 while these, and the
emulator's reference fixtures, are from 12.0.3.
## Families from Ghidra 12.0.3

These were added for phase 6 (p-code for every language variant), taken
unchanged from the **Ghidra 12.0.3** release (`ghidra_12.0.3_PUBLIC`), the same
file kinds as above, keeping each family's folder layout (V850 has
`Helpers/` and `Instructions/`):
`8048`, `8085`, `AARCH64`, `CP1600`, `CR16`, `DATA`, `Dalvik`, `HCS08`, `HCS12`,
`JVM`, `M16C`, `M8C`, `MC6800`, `MCS96`, `NDS32`, `PA-RISC`, `PIC`, `V850`,
`tricore`, `x86`.

Also from 12.0.3, into families otherwise from 12.2: Atmel's AVR32 files
(`avr32a.*`, `avr32a_*.sinc`), and RISC-V's `old/riscv_deprecated.ldefs`, the
nine deprecated RISC-V variants Ghidra still lists.

The `.ldefs`, `.pspec` and `.cspec` files are byte for byte as released, the
same copies the language-data workstream vendors.

| Processor | Files in `data/languages/` |
|---|---|
| `8048` | `8048.cspec`, `8048.ldefs`, `8048.pspec`, `8048.slaspec` |
| `8085` | `8085.cspec`, `8085.ldefs`, `8085.pspec`, `8085.slaspec` |
| `AARCH64` | `AARCH64.cspec`, `AARCH64.ldefs`, `AARCH64.pspec`, `AARCH64.slaspec`, `AARCH64BE.slaspec`, `AARCH64_AMXext.sinc`, `AARCH64_AppleSilicon.slaspec`, `AARCH64_apple.cspec`, `AARCH64_base_PACoptions.sinc`, `AARCH64_golang.cspec`, `AARCH64_ilp32.cspec`, `AARCH64_swift.cspec`, `AARCH64_win.cspec`, `AARCH64base.sinc`, `AARCH64instructions.sinc`, `AARCH64ldst.sinc`, `AARCH64neon.sinc`, `AARCH64sve.sinc`, `AppleSilicon.ldefs` |
| `CP1600` | `CP1600.cspec`, `CP1600.ldefs`, `CP1600.pspec`, `CP1600.slaspec` |
| `CR16` | `CR16.cspec`, `CR16.ldefs`, `CR16.pspec`, `CR16B.sinc`, `CR16B.slaspec`, `CR16C.sinc`, `CR16C.slaspec` |
| `DATA` | `data-be-64.slaspec`, `data-le-64.slaspec`, `data-ptr16.cspec`, `data-ptr32.cspec`, `data-ptr64.cspec`, `data.ldefs`, `data.pspec`, `data.sinc` |
| `Dalvik` | `Dalvik.ldefs`, `Dalvik_Base.cspec`, `Dalvik_Base.pspec`, `Dalvik_Base.sinc`, `Dalvik_Base.slaspec`, `Dalvik_DEX_Android10.slaspec`, `Dalvik_DEX_Android11.slaspec`, `Dalvik_DEX_Android12.slaspec`, `Dalvik_DEX_KitKat.slaspec`, `Dalvik_DEX_Lollipop.slaspec`, `Dalvik_DEX_Marshmallow.slaspec`, `Dalvik_DEX_Nougat.slaspec`, `Dalvik_DEX_Oreo.slaspec`, `Dalvik_DEX_Pie.slaspec`, `Dalvik_ODEX_KitKat.slaspec`, `Dalvik_OpCode_3E_43_unused.sinc`, `Dalvik_OpCode_73_return_void_barrier.sinc`, `Dalvik_OpCode_73_return_void_no_barrier.sinc`, `Dalvik_OpCode_73_unused.sinc`, `Dalvik_OpCode_79_unused.sinc`, `Dalvik_OpCode_7A_unused.sinc`, `Dalvik_OpCode_E3_EA_dex.sinc`, `Dalvik_OpCode_E3_EA_unused.sinc`, `Dalvik_OpCode_EB_F2_iput_iget.sinc`, `Dalvik_OpCode_EB_F2_unused.sinc`, `Dalvik_OpCode_F3_unused.sinc`, `Dalvik_OpCode_F4_unused.sinc`, `Dalvik_OpCode_F5_unused.sinc`, `Dalvik_OpCode_F6_unused.sinc`, `Dalvik_OpCode_F7_unused.sinc`, `Dalvik_OpCode_F8_unused.sinc`, `Dalvik_OpCode_F9_unused.sinc`, `Dalvik_OpCode_FA_FD_dex.sinc`, `Dalvik_OpCode_FA_unused.sinc`, `Dalvik_OpCode_FB_unused.sinc`, `Dalvik_OpCode_FC_unused.sinc`, `Dalvik_OpCode_FD_unused.sinc`, `Dalvik_OpCode_FE_FF_dex.sinc`, `Dalvik_OpCode_FE_unused.sinc`, `Dalvik_OpCode_FF_unused.sinc` |
| `HCS08` | `HC05-M68HC05TB.pspec`, `HC05.cspec`, `HC05.ldefs`, `HC05.pspec`, `HC05.slaspec`, `HC08-MC68HC908QY4.pspec`, `HC08.ldefs`, `HC08.pspec`, `HC08.slaspec`, `HCS08-MC9S08GB60.pspec`, `HCS08.cspec`, `HCS08.ldefs`, `HCS08.pspec`, `HCS08.slaspec`, `HCS_HC.sinc` |
| `HCS12` | `HC12.cspec`, `HC12.pspec`, `HC12.slaspec`, `HCS12.cspec`, `HCS12.ldefs`, `HCS12.pspec`, `HCS12.slaspec`, `HCS12X.cspec`, `HCS12X.pspec`, `HCS12X.slaspec`, `HCS_HC12.sinc`, `XGATE.sinc` |
| `JVM` | `JVM.cspec`, `JVM.ldefs`, `JVM.pspec`, `JVM.slaspec` |
| `M16C` | `M16C_60.cspec`, `M16C_60.ldefs`, `M16C_60.pspec`, `M16C_60.slaspec`, `M16C_80.cspec`, `M16C_80.ldefs`, `M16C_80.pspec`, `M16C_80.slaspec` |
| `M8C` | `m8c.cspec`, `m8c.ldefs`, `m8c.pspec`, `m8c.slaspec` |
| `MC6800` | `6800.ldefs`, `6805.cspec`, `6805.ldefs`, `6805.pspec`, `6805.slaspec`, `6809.cspec`, `6809.pspec`, `6809.slaspec`, `6x09.sinc`, `6x09_exg_tfr.sinc`, `6x09_pull.sinc`, `6x09_push.sinc`, `H6309.slaspec` |
| `MCS96` | `MCS96.cspec`, `MCS96.ldefs`, `MCS96.pspec`, `MCS96.sinc`, `MCS96.slaspec` |
| `NDS32` | `lsmw.sinc`, `nds32.cspec`, `nds32.ldefs`, `nds32.pspec`, `nds32.sinc`, `nds32be.slaspec`, `nds32le.slaspec` |
| `PA-RISC` | `pa-risc.ldefs`, `pa-risc.sinc`, `pa-risc32.cspec`, `pa-risc32.pspec`, `pa-risc32be.slaspec`, `pa-riscInstructions.sinc` |
| `PIC` | `PIC24.cspec`, `PIC24.ldefs`, `PIC24.pspec`, `PIC24.sinc`, `PIC24E.slaspec`, `PIC24F.slaspec`, `PIC24H.slaspec`, `dsPIC30F.slaspec`, `dsPIC33C.slaspec`, `dsPIC33E.slaspec`, `dsPIC33F.slaspec`, `pic12.sinc`, `pic12_instructions.sinc`, `pic12c5xx.cspec`, `pic12c5xx.ldefs`, `pic12c5xx.pspec`, `pic12c5xx.slaspec`, `pic16.cspec`, `pic16.ldefs`, `pic16.pspec`, `pic16.sinc`, `pic16.slaspec`, `pic16_instructions.sinc`, `pic16c5x.cspec`, `pic16c5x.ldefs`, `pic16c5x.pspec`, `pic16c5x.slaspec`, `pic16f.cspec`, `pic16f.pspec`, `pic16f.slaspec`, `pic17c7xx.cspec`, `pic17c7xx.ldefs`, `pic17c7xx.pspec`, `pic17c7xx.sinc`, `pic17c7xx.slaspec`, `pic17c7xx_instructions.sinc`, `pic18.cspec`, `pic18.ldefs`, `pic18.pspec`, `pic18.sinc`, `pic18.slaspec`, `pic18_instructions.sinc` |
| `V850` | `Helpers/Conditions.sinc`, `Helpers/Extras.sinc`, `Helpers/Macros.sinc`, `Helpers/Register.sinc`, `Helpers/Tokens.sinc`, `Helpers/Variables.sinc`, `Instructions/Arithmetic.sinc`, `Instructions/Float.sinc`, `Instructions/Load_Store.sinc`, `Instructions/Logic.sinc`, `Instructions/Special.sinc`, `V850.cspec`, `V850.ldefs`, `V850.pspec`, `V850.slaspec` |
| `tricore` | `tc172x.pspec`, `tc176x.pspec`, `tc29x.pspec`, `tricore.cspec`, `tricore.ldefs`, `tricore.pcp.sinc`, `tricore.pspec`, `tricore.sinc`, `tricore.slaspec` |
| `x86` | `adx.sinc`, `avx.sinc`, `avx2.sinc`, `avx2_manual.sinc`, `avx512.sinc`, `avx512_manual.sinc`, `avx_manual.sinc`, `bmi1.sinc`, `bmi2.sinc`, `cet.sinc`, `clwb.sinc`, `fma.sinc`, `ia.sinc`, `lockable.sinc`, `lzcnt.sinc`, `macros.sinc`, `mpx.sinc`, `pclmulqdq.sinc`, `rdrand.sinc`, `sgx.sinc`, `sha.sinc`, `smx.sinc`, `x86-16-real.pspec`, `x86-16.cspec`, `x86-16.pspec`, `x86-32-golang.cspec`, `x86-64-compat32.pspec`, `x86-64-gcc.cspec`, `x86-64-golang.cspec`, `x86-64-swift.cspec`, `x86-64-win.cspec`, `x86-64.pspec`, `x86-64.slaspec`, `x86.ldefs`, `x86.pspec`, `x86.slaspec`, `x86borland.cspec`, `x86delphi.cspec`, `x86gcc.cspec`, `x86win.cspec` |
