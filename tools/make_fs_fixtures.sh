#!/bin/sh
# Rebuild the file-system fixtures in crates/repx-core/tests/fixtures/fs.
#
#     tools/make_fs_fixtures.sh [FAMILY...]    tree cpio iso sparse boot squashfs lz lzfse ext cramfs
#                                              mac dt cart
#
# Each image is made by the tool that makes it in the wild, from the files in
# fixtures/fs/tree (made here first), and each tool's own listing is kept
# beside its image as NAME.list: those files and listings are what the tests
# compare repX with. Needs: bsdcpio (macOS's cpio) and GNU cpio (Homebrew
# cpio), xorriso and 7z, mksquashfs and unsquashfs (Homebrew squashfs), lz4,
# lzop, img2simg and simg2img (Homebrew simg2img), mke2fs and e2fsck
# (Homebrew e2fsprogs), dtc, xar, plutil and compression_tool (macOS), python3, and AOSP's
# mkbootimg.py and unpack_bootimg.py (from platform/system/tools/mkbootimg)
# and mkdtboimg.py (from platform/system/libufdt): set MKBOOTIMG to the
# folder holding them; and the cart tool (pip install cart; set CART).
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT="$ROOT/crates/repx-core/tests/fixtures/fs"
TREE="$OUT/tree"
GCPIO=${GCPIO:-/opt/homebrew/opt/cpio/bin/cpio}
E2FS=${E2FS:-/opt/homebrew/opt/e2fsprogs/sbin}
MKBOOTIMG=${MKBOOTIMG:-}
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$OUT"

# Every listing as "SIZE PATH" lines, sorted by path, files only.
list_7z() {
  7z l -ba -slt "$1" | awk -F' = ' '
    function out() { if (p != "" && d != "+" && m !~ /^l/) print s, p; p = ""; d = ""; m = "" }
    /^Path = /{p = substr($0, 8)} /^Folder = /{d = $2} /^Size = /{s = $2} /^Mode = /{m = $2}
    /^$/{out()} END{out()}' | sort -k2
}

tree() {
  rm -rf "$TREE"
  mkdir -p "$TREE/docs/deep/er/still" "$TREE/bin"
  printf 'hello from repX\n' > "$TREE/hello.txt"
  printf '# Notes\n\nA file a few directories down.\n' > "$TREE/docs/deep/er/still/notes.md"
  printf 'Spaces and a long name, which ISO 9660 alone cannot spell.\n' \
    > "$TREE/docs/A long file name with spaces.txt"
  python3 -c '
import sys
lines = "".join("line %05d: the quick brown fox jumps over the lazy dog\n" % i for i in range(300))
open(sys.argv[1], "w").write(lines)' "$TREE/lines.txt"
  : > "$TREE/empty"
  cp "$ROOT/crates/repx-core/tests/fixtures/formats/elf_lib_x86_64.so" "$TREE/bin/libtest.so"
}

# A copy of the tree with what git can't keep: a symbolic and a hard link.
staged() {
  rm -rf "$TMP/tree"
  cp -R "$TREE" "$TMP/tree"
  ln -s hello.txt "$TMP/tree/link"
  ln "$TMP/tree/hello.txt" "$TMP/tree/docs/hard.txt"
}

cpio() {
  staged
  cd "$TMP"
  find tree | LC_ALL=C sort > names
  /usr/bin/cpio -o -H newc < names > "$OUT/tree_newc.cpio" 2>/dev/null
  /usr/bin/cpio -o -H odc < names > "$OUT/tree_odc.cpio" 2>/dev/null
  /usr/bin/cpio -o -H bin < names > "$OUT/tree_bin.cpio" 2>/dev/null
  "$GCPIO" -o -H crc --quiet < names > "$OUT/tree_crc.cpio"
  for f in newc odc bin crc; do
    # GNU cpio's verbose listing: mode, links, owner, group, size, date, name.
    "$GCPIO" -itv --quiet < "$OUT/tree_$f.cpio" \
      | awk '$1 ~ /^-/ {s = $5; for (i = 1; i <= 8; i++) $i = ""; sub(/^ +/, ""); print s, $0}' | sort -k2 \
      > "$OUT/tree_$f.cpio.list"
  done
}

iso() {
  staged
  cd "$TMP"
  # Rock Ridge and Joliet, with an El Torito entry for a small boot file.
  mkdir -p boot && printf 'repX boot sector\n' > boot/boot.img
  cp -R tree isotree && cp -R boot isotree/boot
  rm -f "$OUT/tree_rr.iso"
  xorriso -as mkisofs -quiet -R -J -V REPX_RR -no-pad -b boot/boot.img -c boot/boot.cat \
    -no-emul-boot -boot-load-size 4 -o "$OUT/tree_rr.iso" isotree
  # Joliet without Rock Ridge, as Windows tools write them.
  rm -f "$OUT/tree_joliet.iso" "$OUT/tree_plain.iso"
  xorriso -report_about SORRY -outdev "$OUT/tree_joliet.iso" -rockridge off -joliet on \
    -volid REPX_JOLIET -map tree / > /dev/null 2>&1
  # Plain ISO 9660: upper-case names, no Rock Ridge or Joliet.
  xorriso -report_about SORRY -outdev "$OUT/tree_plain.iso" -rockridge off -joliet off \
    -volid REPX_PLAIN -map tree / > /dev/null 2>&1
  for f in rr joliet plain; do
    list_7z "$OUT/tree_$f.iso" > "$OUT/tree_$f.iso.list"
  done
  for f in rr joliet plain; do
    gzip -9 -n -f "$OUT/tree_$f.iso"
  done
}

sparse() {
  cd "$TMP"
  # An ext4 image with some files on it, and gaps: img2simg writes the
  # zeros as "don't care" chunks and uniform blocks as fill chunks.
  dd if=/dev/zero of=raw.img bs=4096 count=256 2>/dev/null
  "$E2FS/mke2fs" -q -F -t ext4 -b 4096 -L repx-sparse -U 6a1f3d4e-0b7c-4f2e-9a51-3c2b1d0e4f60 \
    -E root_owner=0:0,lazy_itable_init=0 -d "$TREE" raw.img
  python3 -c '
import sys
f = open(sys.argv[1], "r+b")
f.seek(200 * 4096); f.write(b"\xa5\x5a\x01\x02" * 1024 * 8)
' raw.img
  img2simg raw.img "$OUT/ext4.simg" > /dev/null
  simg2img "$OUT/ext4.simg" "$OUT/ext4.simg.raw" > /dev/null
  cmp raw.img "$OUT/ext4.simg.raw"
  gzip -9 -n -f "$OUT/ext4.simg.raw" "$OUT/ext4.simg"
}

boot() {
  [ -n "$MKBOOTIMG" ] || { echo "set MKBOOTIMG to the folder with mkbootimg.py" >&2; exit 1; }
  B="$OUT/boot"
  mkdir -p "$B"
  cd "$TMP"
  printf 'repX test kernel\n' > kernel
  for i in 1 2 3 4 5 6; do cat kernel kernel > k2 && mv k2 kernel; done
  gzip -9 -n -c kernel > "$B/kernel.gz"
  mkdir -p rd && printf '#!/bin/sh\necho repX\n' > rd/init && printf 'ro.repx=1\n' > rd/default.prop
  (cd rd && printf 'init\ndefault.prop\n' | /usr/bin/cpio -o -H newc 2>/dev/null) | gzip -9 -n > "$B/ramdisk.cpio.gz"
  mkdir -p vrd && printf 'vendor.repx=1\n' > vrd/vendor.prop
  (cd vrd && printf 'vendor.prop\n' | /usr/bin/cpio -o -H newc 2>/dev/null) | gzip -9 -n > "$B/vendor_ramdisk.cpio.gz"
  printf 'dlkm ramdisk\n' > "$B/dlkm.bin"
  printf 'second stage loader\n' > "$B/second.bin"
  printf '/dts-v1/;\n/ { model = "repX test board"; compatible = "repx,test"; #address-cells = <1>; #size-cells = <1>;\n  memory@80000000 { device_type = "memory"; reg = <0x80000000 0x20000000>; }; };\n' > board.dts
  dtc -q -I dts -O dtb -o "$B/board.dtb" board.dts
  printf 'androidboot.repx=1\n' > "$B/bootconfig.txt"
  M="python3 $MKBOOTIMG/mkbootimg.py"
  $M --header_version 0 --kernel "$B/kernel.gz" --ramdisk "$B/ramdisk.cpio.gz" --second "$B/second.bin" \
    --cmdline "console=ttyS0" --board repx_v0 --pagesize 2048 -o "$B/boot_v0.img"
  $M --header_version 2 --kernel "$B/kernel.gz" --ramdisk "$B/ramdisk.cpio.gz" --dtb "$B/board.dtb" \
    --recovery_dtbo "$B/board.dtb" --cmdline "console=ttyS0 androidboot.hardware=repx" \
    --os_version 14.0.0 --os_patch_level 2024-05 --pagesize 4096 -o "$B/boot_v2.img"
  $M --header_version 4 --kernel "$B/kernel.gz" --ramdisk "$B/ramdisk.cpio.gz" \
    --os_version 15.0.0 --os_patch_level 2025-01 -o "$B/boot_v4.img"
  $M --header_version 3 --vendor_boot "$B/vendor_boot_v3.img" --vendor_ramdisk "$B/vendor_ramdisk.cpio.gz" \
    --dtb "$B/board.dtb" --vendor_cmdline "androidboot.repx=v3" --board repx_vb3 --pagesize 2048
  $M --header_version 4 --vendor_boot "$B/vendor_boot_v4.img" \
    --ramdisk_type platform --ramdisk_name platform --vendor_ramdisk_fragment "$B/vendor_ramdisk.cpio.gz" \
    --ramdisk_type dlkm --ramdisk_name dlkm --vendor_ramdisk_fragment "$B/dlkm.bin" \
    --dtb "$B/board.dtb" --vendor_bootconfig "$B/bootconfig.txt" --board repx_vb4 --pagesize 4096
  # What AOSP's own unpacker finds, as the tests' word on where parts are.
  for f in boot_v0 boot_v2 boot_v4 vendor_boot_v3 vendor_boot_v4; do
    rm -rf u && python3 "$MKBOOTIMG/unpack_bootimg.py" --boot_img "$B/$f.img" --out u > "$B/$f.unpack.txt"
    (cd u && for p in $(ls | LC_ALL=C sort); do [ -f "$p" ] && echo "$(wc -c < "$p" | tr -d ' ') $p"; done) > "$B/$f.parts"
  done
}

squashfs() {
  staged
  cd "$TMP"
  # A file with a block of zeros, which mksquashfs stores as a sparse block.
  python3 -c '
import sys
open(sys.argv[1], "wb").write(b"\0" * 4096 + b"x" * 4096 + b"\0" * 4096 + b"end\n")' "$OUT/sparse.bin"
  cp "$OUT/sparse.bin" tree/sparse.bin
  for c in gzip lzma lzo xz lz4 zstd; do
    extra=
    [ $c = xz ] && extra="-Xbcj x86"
    mksquashfs tree "$OUT/tree_$c.sqfs" -comp $c $extra -b 4096 -noappend -no-progress -quiet \
      -no-xattrs -all-root -mkfs-time 0 -all-time 0
  done
  # Nothing compressed: metadata, data and fragments stored as they are.
  mksquashfs tree "$OUT/tree_stored.sqfs" -noI -noD -noF -b 4096 -noappend -no-progress -quiet \
    -no-xattrs -all-root -mkfs-time 0 -all-time 0
  # unsquashfs's listing: mode, owner, size, date, time, path.
  unsquashfs -lls -d '' "$OUT/tree_gzip.sqfs" \
    | awk '$1 ~ /^-/ {s = $3; for (i = 1; i <= 5; i++) $i = ""; sub(/^ +\//, ""); print s, $0}' \
    | sort -k2 > "$OUT/tree.sqfs.list"
}

ext() {
  staged
  cd "$TMP"
  # A directory big enough to be hashed (e2fsck -D indexes it).
  mkdir -p tree/many
  i=0
  while [ $i -lt 120 ]; do : > "tree/many/an-entry-with-a-longer-name-$i"; i=$((i + 1)); done
  export E2FSPROGS_FAKE_TIME=1700000000
  for t in ext2 ext3 ext4 ext4_inline ext4_64; do
    size=2 block=1024 fs=$t opts=
    case $t in
      ext4_inline) fs=ext4 opts="-O inline_data,^has_journal" ;;
      ext4_64) fs=ext4 opts="-O 64bit,metadata_csum" size=8 block=4096 ;;
    esac
    rm -f $t.img
    python3 -c "import sys; open(sys.argv[1], 'wb').truncate($size << 20)" $t.img
    "$E2FS/mke2fs" -q -F -t $fs $opts -b $block -L repx-$t -U 6a1f3d4e-0b7c-4f2e-9a51-3c2b1d0e4f60 \
      -E root_owner=0:0,hash_seed=0b5e5e5e-1111-4222-8333-444455556666 -d tree $t.img
    "$E2FS/e2fsck" -fyD $t.img > /dev/null 2>&1 || true
    "$E2FS/e2fsck" -fn $t.img > /dev/null
    # debugfs's listing, directory by directory: every regular file and the
    # size its inode gives (its rdump pads inline files to a block).
    python3 -c '
import subprocess, sys
debugfs, img = sys.argv[1:3]
def walk(path):
    req = "ls -l -p \"%s\"" % (path or "/")
    text = subprocess.run([debugfs, "-R", req, img], capture_output=True, text=True).stdout
    for line in text.splitlines():
        p = line.split("/")
        if len(p) != 8 or p[5] in (".", ".."):
            continue
        mode, name, size = int(p[2], 8), p[5], p[6]
        full = path + "/" + name if path else name
        if mode & 0o170000 == 0o040000:
            walk(full)
        elif mode & 0o170000 == 0o100000:
            print(size, full)
walk("")' "$E2FS/debugfs" $t.img | LC_ALL=C sort -k2 > "$OUT/$t.img.list"
    gzip -9 -n -c $t.img > "$OUT/$t.img.gz"
  done
  unset E2FSPROGS_FAKE_TIME
}

mac() {
  staged
  cd "$TMP"
  # xar, as pkgutil and Safari make them: gzip (zlib), bzip2, or stored.
  for c in gzip bzip2 none; do
    rm -f "$OUT/tree_$c.xar"
    xar -cf "$OUT/tree_$c.xar" --compression=$c tree 2>/dev/null
  done
  xar -tvf "$OUT/tree_gzip.xar" 2>/dev/null \
    | awk '$1 ~ /^-/ {s = $3; for (i = 1; i <= 5; i++) $i = ""; sub(/^ +/, ""); print s, $0}' \
    | sort -k2 > "$OUT/tree.xar.list"
  # A binary property list, by plutil, from src/sample.plist.
  plutil -convert binary1 -o "$OUT/sample.bplist" "$OUT/src/sample.plist"
}

dt() {
  cd "$TMP"
  # A device tree blob, and what dtc reads back from it.
  dtc -q -I dts -O dtb -o "$OUT/board.dtb" "$OUT/src/board.dts"
  dtc -q -I dtb -O dts -o "$OUT/board.dtb.dts" "$OUT/board.dtb"
  # Android's DTBO table of two blobs, by AOSP's mkdtboimg.py.
  cp "$OUT/boot/board.dtb" small.dtb
  python3 "$MKBOOTIMG/mkdtboimg.py" create "$OUT/dtbo.img" --id=0x10 --rev=0x2 "$OUT/board.dtb" \
    --id=0x20 small.dtb > /dev/null
  python3 "$MKBOOTIMG/mkdtboimg.py" dump "$OUT/dtbo.img" > "$OUT/dtbo.img.dump"
}

cart() {
  [ -n "$CART" ] || { echo "set CART to the cart tool (pip install cart)" >&2; exit 1; }
  cd "$TMP"
  cp "$TREE/bin/libtest.so" sample.so
  "$CART" -f -i -n libtest.so -j '{"origin": "repX fixture"}' -o "$OUT/libtest.so.cart" sample.so
  # A private key: the header's key is zeros, and the file can't be opened.
  # (cart's -i, which ignores a configured key, ignores -k too.)
  "$CART" -f -k AAECAwQFBgcICQoLDA0ODw== -o "$OUT/private.cart" sample.so
  "$CART" -f -i -s "$OUT/libtest.so.cart" > "$OUT/libtest.so.cart.meta"
}

lzfse() {
  cd "$TMP"
  # compression_tool writes LZFSE blocks, LZVN for small inputs, and stores
  # what is too small to pack.
  head -c 3000 "$TREE/lines.txt" > small.txt
  for f in "$TREE/lines.txt" "$TREE/bin/libtest.so" small.txt "$TREE/hello.txt"; do
    compression_tool -encode -a lzfse -i "$f" -o "$OUT/$(basename "$f").lzfse"
    compression_tool -decode -a lzfse -i "$OUT/$(basename "$f").lzfse" | cmp - "$f"
  done
}

cramfs() {
  staged
  cd "$TMP"
  # No Mac tool makes cramfs: tools/make_cramfs.py lays it out, and 7-Zip's
  # own cramfs reader must list and unpack each image to the tree first.
  for e in le be; do
    python3 "$ROOT/tools/make_cramfs.py" tree "$OUT/tree_$e.cramfs" $([ $e = be ] && echo big)
    rm -rf x && 7z x -ox "$OUT/tree_$e.cramfs" > /dev/null
    (cd tree && find . -type f) | while IFS= read -r f; do cmp "tree/$f" "x/$f"; done
  done
  list_7z "$OUT/tree_le.cramfs" > "$OUT/tree.cramfs.list"
  list_7z "$OUT/tree_be.cramfs" | cmp - "$OUT/tree.cramfs.list"
}

lz() {
  cd "$TMP"
  for i in 1 2 3 4 5 6; do cat "$TREE/lines.txt"; done > packed.bin
  cat "$TREE/bin/libtest.so" >> packed.bin
  # Frames: the default, then small linked blocks with every checksum and
  # the content size, then the legacy format kernels are packed in.
  lz4 -q -9 -f packed.bin "$OUT/packed.lz4"
  lz4 -q -f -B4 -BD -BX --content-size packed.bin "$OUT/packed_linked.lz4"
  lz4 -q -f -l packed.bin "$OUT/packed_legacy.lz4"
  lzop -q -9 -f -o "$OUT/packed_999.lzo" packed.bin
  lzop -q -1 --crc32 -f -o "$OUT/packed_1.lzo" packed.bin
  for f in packed.lz4 packed_linked.lz4 packed_legacy.lz4; do
    lz4 -q -d -c "$OUT/$f" | cmp - packed.bin
  done
  for f in packed_999.lzo packed_1.lzo; do
    lzop -q -d -c "$OUT/$f" | cmp - packed.bin
  done
}

for family in ${@:-tree cpio iso sparse boot squashfs lz lzfse ext cramfs mac dt cart}; do
  echo "== $family"
  $family
done
