#!/usr/bin/env python3
"""Make a cramfs image of a directory, as mkcramfs does.

    python3 tools/make_cramfs.py DIR OUT [big]

No tool on a Mac makes cramfs (Homebrew has no mkcramfs), so this lays one
out from the format's public description (Linux's cramfs_fs.h and its
Documentation/filesystems/cramfs.rst): a 76-byte superblock with the
CRC-32 of the image, 12-byte inodes with names padded to four bytes,
directories sorted by name, and each file as block pointers then 4 KiB
zlib blocks. The image is little-endian, or big-endian with "big".
tools/make_fs_fixtures.sh checks every image with 7-Zip's own cramfs
reader before keeping it, so the format is not only this script's word.
"""
import os, stat, struct, sys, zlib

src, out = sys.argv[1], sys.argv[2]
end = ">" if len(sys.argv) > 3 and sys.argv[3] == "big" else "<"
BLOCK = 4096


def inode(mode, uid, size, gid, namelen, offset):
    """Three words of bit-fields, laid out as the CPU of that byte order does."""
    if end == "<":
        w = [mode | uid << 16, size | gid << 24, namelen | offset << 6]
    else:
        w = [mode << 16 | uid, size << 8 | gid, namelen << 26 | offset]
    return struct.pack(end + "III", *w)


entries = []  # (path, name, stat) in the order data is written


def tree(path):
    names = sorted(os.listdir(path))
    return [(n, os.lstat(os.path.join(path, n))) for n in names]


# Layout: superblock and root inode, then each directory's entries
# (breadth first), then file data.
image = bytearray(76)
dirs = [(src, None)]  # (path, where its parent's inode for it is)
pending = []  # (inode offset, path, st) for files and links
while dirs:
    path, slot = dirs.pop(0)
    kids = tree(path)
    start = len(image)
    for name, st in kids:
        n = name.encode()
        n += b"\0" * (-len(n) % 4)
        at = len(image)
        image += inode(0, 0, 0, 0, 0, 0) + n
        full = os.path.join(path, name)
        if stat.S_ISDIR(st.st_mode):
            dirs.append((full, (at, st, len(n) // 4)))
        else:
            pending.append((at, full, st, len(n) // 4))
    size = len(image) - start
    if slot is None:
        root = (0o40755, size, start)
    else:
        at, st, nl = slot
        image[at:at + 12] = inode(st.st_mode & 0xffff, 0, size, 0, nl, start // 4 if kids else 0)

for at, full, st, nl in pending:
    data = os.readlink(full).encode() if stat.S_ISLNK(st.st_mode) else open(full, "rb").read()
    if not data:
        image[at:at + 12] = inode(st.st_mode & 0xffff, 0, 0, 0, nl, 0)
        continue
    while len(image) % 4:
        image += b"\0"
    start = len(image)
    blocks = [zlib.compress(data[i:i + BLOCK], 9) for i in range(0, len(data), BLOCK)]
    ptrs = start + 4 * len(blocks)
    table = b""
    for c in blocks:
        ptrs += len(c)
        table += struct.pack(end + "I", ptrs)
    image += table + b"".join(blocks)
    image[at:at + 12] = inode(st.st_mode & 0xffff, 0, len(data), 0, nl, start // 4)

while len(image) % BLOCK:
    image += b"\0"
files = len(pending) + 1
mode, size, offset = root
head = struct.pack(end + "IIII", 0x28CD3D45, len(image), 0x3, 0) + b"Compressed ROMFS"
info = struct.pack(end + "IIII", 0, 1, len(image) // BLOCK, files)
head += info + b"repX cramfs".ljust(16, b"\0") + inode(mode, 0, size, 0, 0, offset // 4)
image[:76] = head
crc = zlib.crc32(bytes(image))
image[32:36] = struct.pack(end + "I", crc)
open(out, "wb").write(image)
