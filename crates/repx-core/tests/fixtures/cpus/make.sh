#!/bin/sh
# Rebuild the CPU fixtures: corpus.c compiled with clang for each target at
# -O2 and -O0, and llvm-objdump's listing of each object. tests/cpus.rs
# decodes every listed instruction with repX's SLEIGH decoders and compares.
#
#   LLVM=/opt/homebrew/opt/llvm/bin sh make.sh
set -eu
LLVM=${LLVM:-/opt/homebrew/opt/llvm/bin}
cd "$(dirname "$0")"
build() { # name, clang flags...
    name=$1; shift
    for o in O2 O0; do
        "$LLVM/clang" "$@" -$o -ffreestanding -fno-asynchronous-unwind-tables \
            -fno-ident -w -c corpus.c -o "$name-$o.o"
        "$LLVM/llvm-objdump" -d --no-leading-addr "$name-$o.o" >/dev/null
        "$LLVM/llvm-objdump" -d "$name-$o.o" | sed '1,2d' > "$name-$o.dis"
    done
}
build mips      --target=mips-linux-gnu
build mipsel    --target=mipsel-linux-gnu
build mips64    --target=mips64-linux-gnuabi64
build mips64el  --target=mips64el-linux-gnuabi64
build arm       --target=armv7a-linux-gnueabihf -marm
build armeb     --target=armebv7a-linux-gnueabihf -marm
build thumb     --target=thumbv7a-linux-gnueabihf -mthumb
build thumbeb   --target=thumbebv7a-linux-gnueabihf -mthumb
build rv32      --target=riscv32-unknown-elf -march=rv32gc
build rv64      --target=riscv64-unknown-linux-gnu -march=rv64gc
build ppc       --target=powerpc-linux-gnu
build ppcle     --target=powerpcle-linux-gnu
build ppc64     --target=powerpc64-linux-gnu
build ppc64le   --target=powerpc64le-linux-gnu
build sparc     --target=sparc-linux-gnu
build sparcv9   --target=sparcv9-linux-gnu
build avr       --target=avr -mmcu=atmega328p
build avr6      --target=avr -mmcu=atmega2560
build avrxmega  --target=avr -mmcu=atxmega128a1
build msp430    --target=msp430
build hexagon   --target=hexagon
build bpfel     --target=bpfel
build bpfeb     --target=bpfeb
build la32      --target=loongarch32-unknown-elf
build la64      --target=loongarch64-linux-gnu
