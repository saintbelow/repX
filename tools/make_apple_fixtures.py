#!/usr/bin/env python3
"""Apple firmware fixtures for crates/repx-core/tests/fixtures/fs/apple.

    python3 tools/make_apple_fixtures.py PYIMG4_VENV

PYIMG4_VENV is a virtual environment with pyimg4 (which brings pylzss and
pycryptodome): `python3 -m venv V && V/bin/pip install pyimg4`.

What is made, and by what:
  - IM4P payloads, plain and LZSS-packed: pyimg4's own `im4p create`.
  - complzss: pylzss, the LZSS that pyimg4 uses, with Apple's header.
  - img3, 8900 and iBootIm files: no tool on a Mac makes these, so they are
    laid out here from their public descriptions (the iPhone Wiki's IMG3,
    S5L8900 and iBoot image pages, as Ghidra's readers follow them). The
    8900 file's data is encrypted by pycryptodome's AES with the 0x837 key,
    and the iBoot image's pixels packed by pylzss.
The payload is fixtures/fs/tree/bin/libtest.so, and the iBoot image's pixels
are kept as logo.bgra: they are what the tests expect out.
"""
import os, struct, subprocess, sys, zlib

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
OUT = os.path.join(ROOT, "crates/repx-core/tests/fixtures/fs/apple")
VENV = sys.argv[1]
sys.path[:0] = [p for p in __import__("glob").glob(os.path.join(VENV, "lib/python*/site-packages"))]
import lzss  # noqa: E402  pylzss
from Crypto.Cipher import AES  # noqa: E402  pycryptodome

os.makedirs(OUT, exist_ok=True)
put = lambda name, data: open(os.path.join(OUT, name), "wb").write(data)
# The payload is the tree's libtest.so, an ELF library.
src = os.path.join(ROOT, "crates/repx-core/tests/fixtures/fs/tree/bin/libtest.so")
payload = open(src, "rb").read()

# IM4P, by pyimg4.
pyimg4 = os.path.join(VENV, "bin/pyimg4")
for name, extra in [("kernel.im4p", ["--lzss"]), ("plain.im4p", [])]:
    subprocess.run([pyimg4, "im4p", "create", "-i", src, "-o", os.path.join(OUT, name), "-f", "krnl",
                    "-d", "repX test kernel", *extra], check=True, capture_output=True)

# complzss: Apple's kernelcache header, then pylzss's LZSS.
packed = lzss.compress(payload)
head = b"complzss" + struct.pack(">III", zlib.adler32(payload), len(payload), len(packed))
put("kernel.complzss", head + b"\0" * (0x180 - len(head)) + packed)

# img3: a header, then tags of magic, total size, data size and data, each
# four-character code stored little-endian.
def tag(code, data, pad=0):
    total = 12 + len(data) + pad
    return struct.pack("<4sII", code[::-1], total, len(data)) + data + b"\0" * pad

def fourcc(code):
    return struct.pack("<4s", code[::-1])

tags = (tag(b"TYPE", fourcc(b"ibot")) + tag(b"DATA", payload, (-len(payload)) % 4)
        + tag(b"VERS", struct.pack("<I", 12) + b"iBoot-repX.1") + tag(b"SEPO", struct.pack("<I", 3))
        + tag(b"BORD", struct.pack("<I", 2)) + tag(b"SHSH", bytes(range(128))) + tag(b"CERT", b"\x30\x03\x02\x01\x01"))
size = 20 + len(tags)
put("iboot.img3", fourcc(b"Img3") + struct.pack("<III", size, size - 20, 0) + fourcc(b"ibot") + tags)

# 8900: a 0x800-byte header, the data, padded to whole AES blocks.
def s8900(data, encrypted):
    body = data + b"\0" * ((-len(data)) % 16)
    if encrypted:
        body = AES.new(bytes.fromhex("188458A6D15034DFE386F23B61D43774"), AES.MODE_CBC, iv=bytes(16)).encrypt(body)
    head = b"8900" + b"1.0" + bytes([3 if encrypted else 4]) + b"\0" * 4
    head += struct.pack("<IIII", len(data), 0x800 + len(body), 0x800 + len(body) + 0x80, 0)
    return head + b"\0" * (0x800 - len(head)) + body

put("plain.8900", s8900(payload, False))
put("encrypted.8900", s8900(payload, True))

# iBootIm: 'iBootIm\0', a word, 'lzss' and 'argb' as little-endian codes,
# width and height, padding to 0x40, then the pixels (blue, green, red,
# alpha) packed with LZSS.
w, h = 16, 8
pixels = b"".join(bytes([x * 16, y * 32, 255 - x * 16, 255 if (x + y) % 3 else 128]) for y in range(h) for x in range(w))
put("logo.bgra", pixels)
head = b"iBootIm\0" + struct.pack("<I", 0) + fourcc(b"lzss") + fourcc(b"argb") + struct.pack("<HH", w, h)
put("logo.ibootim", head + b"\0" * (0x40 - len(head)) + lzss.compress(pixels))
print("apple fixtures in", OUT)
