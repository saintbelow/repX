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

Only the processors repX embeds were taken (see `LANGUAGES` in
`crates/repx-core/build.rs`), and of each only the `data/languages/` files of
these kinds:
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
