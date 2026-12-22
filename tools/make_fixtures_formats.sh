#!/bin/sh
# Rebuild the file-format fixtures in crates/repx-core/tests/fixtures/formats.
#
#     tools/make_fixtures_formats.sh [FAMILY...]    pe dotnet elf macho other packed
#
# Needs LLVM's clang and tools (LLVM in /opt/homebrew/opt/llvm, or set LLVM),
# rustup's rust-lld (for lld-link and ld.lld), python3, openssl, javac, xz,
# bzip2, zstd and 7z. The Mach-O fixtures need a Mac (clang, codesign, swiftc).
# Sources are in fixtures/formats/src; tools/fixture_gen.py makes what no
# installed tool makes. The tests pin the committed output, so a rebuild that
# changes a fixture (fresh signing keys do) may need its expectations updated.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT="$ROOT/crates/repx-core/tests/fixtures/formats"
SRC="$OUT/src"
LLVM=${LLVM:-/opt/homebrew/opt/llvm/bin}
GEN="python3 $ROOT/tools/fixture_gen.py"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
# rust-lld answers to the name it is called by.
RUST_LLD=$(dirname "$(rustup which rustc)")/../lib/rustlib/$(rustc -vV | sed -n 's/^host: //p')/bin/rust-lld
ln -s "$RUST_LLD" "$TMP/lld-link"
ln -s "$RUST_LLD" "$TMP/ld.lld"
CLANG="$LLVM/clang"

pe() {
  cd "$TMP"
  cp "$SRC"/pe_full.* "$SRC"/manifest.xml "$SRC"/*.def .
  $GEN ico app.ico
  $GEN bmp tiny.bmp
  $GEN rich-stub stub.bin
  "$LLVM/llvm-rc" -no-preprocess -fo pe_full.res pe_full.rc
  for arch in x64 x86; do
    if [ $arch = x64 ]; then target=x86_64-pc-windows-msvc m=i386:x86-64; else target=i686-pc-windows-msvc m=i386; fi
    for d in kernel32 user32 ordlib; do "$LLVM/llvm-dlltool" -m $m -d $d.def -l $d-$arch.lib; done
    "$LLVM/clang-cl" --target=$target /c /O1 /GS- /guard:cf /Zi /Fo"pe_full-$arch.obj" pe_full.c
    ./lld-link /dll /nodefaultlib /noentry /guard:cf /debug /pdbaltpath:pe_full.pdb /Brepro /stub:stub.bin \
      /def:pe_full.def /delayload:USER32.dll /out:pe_full-$arch.dll pe_full-$arch.obj pe_full.res \
      kernel32-$arch.lib user32-$arch.lib ordlib-$arch.lib /safeseh:no
  done
  $GEN pe-post pe_full-x64.dll "$OUT/pe_full_x64.dll" --sign
  $GEN pe-post pe_full-x86.dll "$OUT/pe_full_x86.dll"
}

elf() {
  cd "$TMP"
  cp "$SRC"/elf_* "$SRC"/kmod.c .
  for t in x86_64 aarch64 i386 arm mips mips64el riscv64; do
    flags= hash=both
    case $t in
      x86_64) triple=x86_64-linux-gnu flags=-fcf-protection=full ;;
      aarch64) triple=aarch64-linux-gnu flags=-mbranch-protection=standard ;;
      i386) triple=i386-linux-gnu ;;
      arm) triple=armv7a-linux-gnueabihf ;;
      mips) triple=mips-linux-gnu hash=sysv ;;
      mips64el) triple=mips64el-linux-gnuabi64 hash=sysv ;;
      riscv64) triple=riscv64-linux-gnu ;;
    esac
    mkdir -p $t
    "$CLANG" --target=$triple $flags -O1 -fPIC -funwind-tables -c elf_lib.c -o $t/elf_lib.o
    "$CLANG" --target=$triple $flags -O1 -fPIC -c elf_dep.c -o $t/dep.o
    ./ld.lld -shared -soname libdep.so --version-script elf_dep.map $t/dep.o -o $t/libdep.so
    ./ld.lld -shared -soname librepx.so.1 --version-script elf_lib.map --hash-style=$hash --build-id=sha1 \
      --eh-frame-hdr -z now -z max-page-size=4096 -rpath '$ORIGIN' $t/elf_lib.o $t/libdep.so -o "$OUT/elf_lib_$t.so"
    cp $t/elf_lib.o "$OUT/elf_lib_$t.o"
  done
  "$CLANG" --target=x86_64-linux-gnu -O1 -c kmod.c -o "$OUT/kmod_x86_64.ko"
  $GEN elf-core x86_64 "$OUT/core_x86_64"
  $GEN elf-core aarch64 "$OUT/core_aarch64"
}

macho() {
  cd "$TMP"
  cp "$SRC"/macho_* "$SRC"/entitlements.plist .
  # Apple's clang and linker: chained fixups on arm64, dyld info on old x86-64.
  xcrun clang -arch arm64 -mmacosx-version-min=13.0 -fobjc-arc -O1 -framework Foundation \
    macho_objc.m macho_dic_arm64.s -o objc_arm64
  codesign -s - -f --entitlements entitlements.plist objc_arm64
  cp objc_arm64 "$OUT/macho_objc_arm64"
  # What Apple's own tool says, for the tests to compare with.
  xcrun dyld_info -fixups objc_arm64 > "$OUT/macho_objc_arm64.fixups.txt"
  xcrun clang++ -arch x86_64 -mmacosx-version-min=10.14 -O1 macho_dyld.cpp macho_dic_x64.s -o dyld_x64
  cp dyld_x64 "$OUT/macho_dyld_x86_64"
  xcrun dyld_info -fixups dyld_x64 > "$OUT/macho_dyld_x86_64.fixups.txt"
  xcrun swiftc -O -target arm64-apple-macosx13.0 -module-name RXShapes macho_swift.swift -o swift_arm64
  cp swift_arm64 "$OUT/macho_swift_arm64"
  cp "$SRC"/cache_*.c .
  xcrun clang -arch x86_64 -mmacosx-version-min=10.14 -O1 -dynamiclib -install_name /usr/lib/libRXOne.dylib \
    cache_one.c -o libRXOne.dylib
  xcrun clang -arch x86_64 -mmacosx-version-min=10.14 -O1 -dynamiclib -install_name /usr/lib/libRXTwo.dylib \
    cache_two.c libRXOne.dylib -o libRXTwo.dylib
  cp libRXOne.dylib "$OUT/cache_libRXOne.dylib"
  $GEN dyld-cache "$OUT/dyld_cache_x86_64" libRXOne.dylib libRXTwo.dylib
}

dotnet() {
  python3 "$ROOT/tools/make_dotnet.py" "$OUT/hello_dotnet.exe"
}

for family in ${@:-pe dotnet elf macho}; do
  echo "== $family"
  $family
done
