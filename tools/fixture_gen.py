#!/usr/bin/env python3
"""Make the format fixtures that no installed tool makes, or finish those it does.

    python3 tools/fixture_gen.py COMMAND ARGS...

tools/make_fixtures_formats.sh runs every command here; each writes one file
under crates/repx-core/tests/fixtures/formats. Everything is deterministic
except the signing keys, which openssl draws fresh: the committed fixtures are
what the tests pin. Standard library only.
"""
import hashlib, os, struct, subprocess, sys, tempfile, zlib

# ---- small encoders ----

def png(width, height, rgba):
    """A PNG from RGBA rows, for icons that hold one."""
    raw = b"".join(b"\0" + bytes(rgba[y * width * 4:(y + 1) * width * 4]) for y in range(height))
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))

def der(tag, body):
    n = len(body)
    if n < 0x80:
        length = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + length + body

def oid(dotted):
    parts = [int(x) for x in dotted.split(".")]
    out = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7f]
        p >>= 7
        while p:
            enc.append(0x80 | (p & 0x7f))
            p >>= 7
        out += bytes(reversed(enc))
    return der(0x06, out)

# ---- icons and bitmaps ----

def dib(width, height, bits, pixels, mask, palette=b""):
    """An icon's DIB: header, palette, colour rows and AND mask, bottom-up."""
    head = struct.pack("<IiiHHIIiiII", 40, width, height * 2, 1, bits, 0, 0, 0, 0, len(palette) // 4, 0)
    stride = (width * bits + 31) // 32 * 4
    rows = []
    for y in reversed(range(height)):
        row = bytearray(stride)
        for x in range(width):
            v = pixels[y * width + x]
            if bits == 32:
                row[x * 4:x * 4 + 4] = bytes(v)
            elif bits == 4:
                row[x // 2] |= v << (4 if x % 2 == 0 else 0)
        rows.append(bytes(row))
    mstride = (width + 31) // 32 * 4
    masks = []
    for y in reversed(range(height)):
        row = bytearray(mstride)
        for x in range(width):
            if mask[y * width + x]:
                row[x // 8] |= 0x80 >> (x % 8)
        masks.append(bytes(row))
    return head + palette + b"".join(rows) + b"".join(masks)

def make_ico(path):
    images = []
    # 16x16, 32 bits: a gradient, its top-left corner see-through.
    px = [(x * 16, y * 16, 200, 0 if x + y < 4 else 255) for y in range(16) for x in range(16)]
    images.append((16, 16, 0, 32, dib(16, 16, 32, px, [x + y < 4 for y in range(16) for x in range(16)])))
    # 32x32, 4 bits: a checkerboard from a 16-colour palette, a see-through border.
    pal = b"".join(struct.pack("<BBBB", (i * 17) & 255, (255 - i * 17) & 255, (i * 50) & 255, 0) for i in range(16))
    px = [((x // 4 + y // 4) % 2) * 9 + 3 for y in range(32) for x in range(32)]
    mask = [x in (0, 31) or y in (0, 31) for y in range(32) for x in range(32)]
    images.append((32, 32, 16, 4, dib(32, 32, 4, px, mask, pal)))
    # 48x48 held as PNG: a disc.
    rgba = []
    for y in range(48):
        for x in range(48):
            inside = (x - 24) ** 2 + (y - 24) ** 2 < 20 ** 2
            rgba += [255, 120, 0, 255] if inside else [0, 0, 0, 0]
    images.append((48, 48, 0, 32, png(48, 48, rgba)))
    out = struct.pack("<HHH", 0, 1, len(images))
    at = 6 + 16 * len(images)
    body = b""
    for w, h, colors, bits, data in images:
        out += struct.pack("<BBBBHHII", w & 255, h & 255, colors, 0, 1, bits, len(data), at + len(body))
        body += data
    open(path, "wb").write(out + body)

def make_bmp(path):
    """8x8, 24 bits: red, green, blue and white quarters."""
    w = h = 8
    rows = b""
    for y in reversed(range(h)):
        row = b""
        for x in range(w):
            r, g, b = [(255, 0, 0), (0, 255, 0), (0, 0, 255), (255, 255, 255)][(y >= 4) * 2 + (x >= 4)]
            row += bytes([b, g, r])
        rows += row + b"\0" * ((4 - len(row) % 4) % 4)
    info = struct.pack("<IiiHHIIiiII", 40, w, h, 1, 24, 0, len(rows), 2835, 2835, 0, 0)
    head = struct.pack("<2sIHHI", b"BM", 14 + len(info) + len(rows), 0, 0, 14 + len(info))
    open(path, "wb").write(head + info + rows)

# ---- PE ----

def rol(v, n):
    n &= 31
    return ((v << n) | (v >> (32 - n))) & 0xffffffff if n else v

def make_rich_stub(path):
    """A DOS stub carrying a Rich header, for lld-link /stub."""
    dos = bytearray(64)
    struct.pack_into("<2sHHHHHHHHHHHHH", dos, 0, b"MZ", 0x90, 3, 0, 4, 0, 0xffff, 0, 0xb8, 0, 0, 0, 0x40, 0)
    code = bytes.fromhex("0e1fba0e00b409cd21b8014ccd21") + b"This program cannot be run in DOS mode.\r\r\n$"
    stub = bytes(dos) + code
    stub += b"\0" * (0x80 - len(stub))
    entries = [(0x0001, 0, 9), (0x0104, 30148, 20), (0x0105, 30148, 12), (0x0103, 30148, 2), (0x00ff, 30148, 1), (0x0102, 30148, 1)]
    csum = 0x80
    for i in range(0x80):
        if 0x3c <= i < 0x40:
            continue
        csum = (csum + rol(stub[i], i)) & 0xffffffff
    for prod, build, count in entries:
        csum = (csum + rol(prod << 16 | build, count)) & 0xffffffff
    key = csum
    rich = struct.pack("<IIII", 0x536e6144 ^ key, key, key, key)
    for prod, build, count in entries:
        rich += struct.pack("<II", (prod << 16 | build) ^ key, count ^ key)
    rich += b"Rich" + struct.pack("<I", key)
    out = stub + rich
    out += b"\0" * ((8 - len(out) % 8) % 8)
    open(path, "wb").write(out)

class Pe:
    def __init__(self, data):
        self.b = bytearray(data)
        self.lfanew = struct.unpack_from("<I", self.b, 0x3c)[0]
        coff = self.lfanew + 4
        self.nsect, = struct.unpack_from("<H", self.b, coff + 2)
        optsize, = struct.unpack_from("<H", self.b, coff + 16)
        self.opt = coff + 20
        magic, = struct.unpack_from("<H", self.b, self.opt)
        self.plus = magic == 0x20b
        self.csum_off = self.opt + 64
        self.dirs = self.opt + (112 if self.plus else 96)
        self.sects = self.opt + optsize
        self.headers_size, = struct.unpack_from("<I", self.b, self.opt + 60)

    def set_dir(self, i, rva, size):
        struct.pack_into("<II", self.b, self.dirs + 8 * i, rva, size)

    def checksum(self):
        b = bytes(self.b) + (b"\0" if len(self.b) % 2 else b"")
        s = 0
        for i in range(0, len(b), 2):
            if self.csum_off <= i < self.csum_off + 4:
                continue
            s += b[i] | b[i + 1] << 8
            s = (s & 0xffff) + (s >> 16)
        s = (s & 0xffff) + (s >> 16)
        struct.pack_into("<I", self.b, self.csum_off, (s + len(self.b)) & 0xffffffff)

def bound_imports(pe, modules):
    """IMAGE_BOUND_IMPORT_DESCRIPTORs in the slack after the section table."""
    at = pe.sects + 40 * pe.nsect
    at = (at + 15) & ~15
    names = b""
    offsets = {}
    for name, _, refs in modules:
        for n in [name] + [r[0] for r in refs]:
            if n not in offsets:
                offsets[n] = len(names)
                names += n.encode() + b"\0"
    count = sum(1 + len(r) for _, _, r in modules) + 1
    table = b""
    for name, stamp, refs in modules:
        table += struct.pack("<IHH", stamp, 8 * count + offsets[name], len(refs))
        for rname, rstamp in refs:
            table += struct.pack("<IHH", rstamp, 8 * count + offsets[rname], 0)
    table += b"\0" * 8 + names
    assert at + len(table) <= pe.headers_size, "no room for bound imports"
    pe.b[at:at + len(table)] = table
    pe.set_dir(11, at, len(table))

def spc_indirect_data(digest):
    """SpcIndirectDataContent: an SpcPeImageData link and the image's SHA-256."""
    obsolete = der(0xa2, der(0x80, "<<<Obsolete>>>".encode("utf-16-be")))
    pe_image = der(0x30, der(0x03, b"\0") + der(0xa0, obsolete))
    data = der(0x30, oid("1.3.6.1.4.1.311.2.1.15") + pe_image)
    alg = der(0x30, oid("2.16.840.1.101.3.4.2.1") + der(0x05, b""))
    return der(0x30, data + der(0x30, alg + der(0x04, digest)))

def sign(pe, tmp):
    """Append an Authenticode signature made by a throwaway two-level chain."""
    pe.b += b"\0" * ((8 - len(pe.b) % 8) % 8)
    certdir = pe.dirs + 8 * 4
    d = bytes(pe.b)
    digest = hashlib.sha256(d[:pe.csum_off] + d[pe.csum_off + 4:certdir] + d[certdir + 8:]).digest()
    p = lambda n: os.path.join(tmp, n)
    open(p("content.der"), "wb").write(spc_indirect_data(digest))
    open(p("leaf.ext"), "w").write("extendedKeyUsage=codeSigning\nkeyUsage=digitalSignature\n")
    run = lambda *a: subprocess.run(["openssl", *a], check=True, capture_output=True)
    run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", p("ca.key"))
    run("req", "-x509", "-new", "-key", p("ca.key"), "-out", p("ca.pem"), "-days", "36500", "-subj", "/CN=repX Fixture Root CA/O=repX fixtures")
    run("req", "-newkey", "rsa:2048", "-nodes", "-keyout", p("leaf.key"), "-out", p("leaf.csr"), "-subj", "/C=US/O=repX fixtures/CN=repX Fixture Code Signing")
    run("x509", "-req", "-in", p("leaf.csr"), "-CA", p("ca.pem"), "-CAkey", p("ca.key"), "-set_serial", "0x1234abcd", "-days", "36500", "-sha256", "-extfile", p("leaf.ext"), "-out", p("leaf.pem"))
    run("cms", "-sign", "-binary", "-nodetach", "-econtent_type", "1.3.6.1.4.1.311.2.1.4", "-md", "sha256", "-nosmimecap",
        "-signer", p("leaf.pem"), "-inkey", p("leaf.key"), "-certfile", p("ca.pem"), "-in", p("content.der"), "-outform", "DER", "-out", p("sig.p7"))
    blob = open(p("sig.p7"), "rb").read()
    cert = struct.pack("<IHH", 8 + len(blob), 0x0200, 0x0002) + blob
    cert += b"\0" * ((8 - len(cert) % 8) % 8)
    at = len(pe.b)
    pe.b += cert
    pe.set_dir(4, at, len(cert))

def pe_post(src, dst, signed):
    pe = Pe(open(src, "rb").read())
    bound_imports(pe, [("KERNEL32.dll", 0x5f3e2b1c, [("NTDLL.DLL", 0x5f3e2b1d)]), ("ORDLIB.dll", 0x12345678, [])])
    pe.b += b"repX overlay: bytes after the last section\0" + bytes(range(64))
    if signed:
        with tempfile.TemporaryDirectory() as tmp:
            sign(pe, tmp)
    pe.checksum()
    open(dst, "wb").write(pe.b)

# ---- ELF core dumps ----

def note(name, kind, desc):
    n = name.encode() + b"\0"
    pad = lambda b: b + b"\0" * ((4 - len(b) % 4) % 4)
    return struct.pack("<III", len(n), len(desc), kind) + pad(n) + pad(desc)

def make_core(arch, path):
    """A Linux core dump of a process that crashed: registers, the program's
    name, its auxiliary vector, the files it had mapped, and some stack."""
    machine = {"x86_64": 62, "aarch64": 183}[arch]
    pid = 4242
    head = struct.pack("<iiihxxQQIIII", 11, 0, 0, 11, 0, 0, pid, 1, pid, pid) + b"\0" * 64
    if arch == "x86_64":
        names = "r15 r14 r13 r12 rbp rbx r11 r10 r9 r8 rax rcx rdx rsi rdi orig_rax rip cs eflags rsp ss fs_base gs_base ds es fs gs".split()
        vals = {"rip": 0x401136, "rsp": 0x7ffd0010, "rbp": 0x7ffd0030, "rax": 0xdeadbeef, "rdi": 0x1, "cs": 0x33, "ss": 0x2b, "eflags": 0x10246}
    else:
        names = [f"x{i}" for i in range(31)] + ["sp", "pc", "pstate"]
        vals = {"pc": 0x401136, "sp": 0x7ffd0010, "x29": 0x7ffd0030, "x30": 0x401100, "x0": 0xdeadbeef, "pstate": 0x60000000}
    regs = b"".join(struct.pack("<Q", vals.get(n, 0x1000 + i)) for i, n in enumerate(names))
    prstatus = head + regs + struct.pack("<I", 1) + b"\0" * 4
    prpsinfo = struct.pack("<bcbbxxxxQIIiiii16s80s", 0, b"R", 0, 0, 0x400600, 1000, 1000, pid, 1, pid, pid, b"crashme", b"./crashme --now")
    auxv = b"".join(struct.pack("<QQ", k, v) for k, v in [(3, 0x400040), (6, 4096), (9, 0x401020), (31, 0x7ffd0f00), (0, 0)])
    files = [(0x400000, 0x401000, 0, "/usr/bin/crashme"), (0x7f0000000000, 0x7f0000002000, 1, "/usr/lib/libc.so.6")]
    nt_file = struct.pack("<QQ", len(files), 4096) + b"".join(struct.pack("<QQQ", a, b, c) for a, b, c, _ in files)
    nt_file += b"".join(n.encode() + b"\0" for *_, n in files)
    notes = note("CORE", 1, prstatus) + note("CORE", 3, prpsinfo) + note("CORE", 6, auxv) + note("CORE", 0x46494c45, nt_file)
    stack = bytes(range(256))
    phnum = 3
    notes_off = 64 + 56 * phnum
    stack_off = notes_off + len(notes)
    stack_off += (-stack_off) % 16
    ph = struct.pack("<IIQQQQQQ", 4, 0, notes_off, 0, 0, len(notes), 0, 4)
    ph += struct.pack("<IIQQQQQQ", 1, 5, stack_off, 0x400000, 0, 0, 0x1000, 0x1000)
    ph += struct.pack("<IIQQQQQQ", 1, 6, stack_off, 0x7ffd0000, 0, len(stack), 0x1000, 0x1000)
    ehdr = b"\x7fELF" + bytes([2, 1, 1, 0]) + b"\0" * 8
    ehdr += struct.pack("<HHIQQQIHHHHHH", 4, machine, 1, 0, 64, 0, 0, 64, 56, phnum, 0, 0, 0)
    out = ehdr + ph + notes
    out += b"\0" * (stack_off - len(out)) + stack
    open(path, "wb").write(out)

# ---- dyld shared cache ----

def macho_segments(b):
    """(load commands, segments) of a thin 64-bit little-endian Mach-O."""
    ncmds, = struct.unpack_from("<I", b, 16)
    at, cmds, segs = 32, [], []
    for _ in range(ncmds):
        cmd, size = struct.unpack_from("<II", b, at)
        cmds.append((cmd, at, size))
        if cmd == 0x19:
            name = b[at + 8:at + 24].rstrip(b"\0").decode()
            vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<QQQQ", b, at + 24)
            segs.append(dict(name=name, at=at, vmaddr=vmaddr, vmsize=vmsize, fileoff=fileoff, filesize=filesize))
        at += size
    return cmds, segs

LINKEDIT_CMDS = {0x1d, 0x1e, 0x26, 0x29, 0x2b, 0x2e, 0x80000033, 0x80000034}

def relocate(b, cmds, segs, seg_vm, seg_off, flag):
    """Rewrite load commands for new segment addresses and file offsets."""
    b = bytearray(b)
    old = {s["name"]: s for s in segs}
    le_old = old["__LINKEDIT"]["fileoff"]
    le_new = seg_off["__LINKEDIT"]
    shift = lambda o: o - le_old + le_new if o else 0
    for cmd, at, size in cmds:
        if cmd == 0x19:
            name = b[at + 8:at + 24].rstrip(b"\0").decode()
            s = old[name]
            struct.pack_into("<QQQQ", b, at + 24, seg_vm[name], s["vmsize"], seg_off[name], s["filesize"])
            nsects, = struct.unpack_from("<I", b, at + 64)
            for k in range(nsects):
                o = at + 72 + 80 * k
                addr, = struct.unpack_from("<Q", b, o + 32)
                struct.pack_into("<Q", b, o + 32, addr - s["vmaddr"] + seg_vm[name])
                off, = struct.unpack_from("<I", b, o + 48)
                if off:
                    struct.pack_into("<I", b, o + 48, off - s["fileoff"] + seg_off[name])
        elif cmd == 2:
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", b, at + 8)
            struct.pack_into("<II", b, at + 8, shift(symoff), nsyms)
            struct.pack_into("<I", b, at + 16, shift(stroff))
        elif cmd == 0xb:
            for k in (32, 40, 48, 56, 64, 72):
                o, = struct.unpack_from("<I", b, at + k)
                struct.pack_into("<I", b, at + k, shift(o))
        elif cmd in (0x22, 0x80000022):
            for k in (8, 16, 24, 32, 40):
                o, = struct.unpack_from("<I", b, at + k)
                struct.pack_into("<I", b, at + k, shift(o))
        elif cmd in LINKEDIT_CMDS:
            o, = struct.unpack_from("<I", b, at + 8)
            struct.pack_into("<I", b, at + 8, shift(o))
    flags, = struct.unpack_from("<I", b, 24)
    struct.pack_into("<I", b, 24, flags ^ flag)
    return bytes(b)

def make_dyld_cache(out, images):
    """A small dyld shared cache: a header, three mappings (text, data and
    link-edit, as real caches group them) and the images' paths. Segments are
    moved, not relinked: the code is as the linker left it."""
    base, page = 0x7ff800000000, 0x1000
    imgs = []
    for path in images:
        b = open(path, "rb").read()
        cmds, segs = macho_segments(b)
        name = None
        for cmd, at, size in cmds:
            if cmd == 0xd:
                o, = struct.unpack_from("<I", b, at + 8)
                name = b[at + o:at + size].split(b"\0")[0].decode()
        imgs.append(dict(b=b, cmds=cmds, segs=segs, path=name or path))
    head = 0x200
    mappings_at, images_at = head, head + 3 * 32
    paths_at = images_at + 32 * len(imgs)
    paths = b""
    for im in imgs:
        im["path_off"] = paths_at + len(paths)
        paths += im["path"].encode() + b"\0"
    file_at = (paths_at + len(paths) + page - 1) // page * page
    groups = [("__TEXT", 5), ("__DATA", 3), ("__LINKEDIT", 1)]
    body, mappings = bytearray(), []
    vm = base
    for kind, prot in groups:
        start_vm, start_off = vm, file_at + len(body)
        for im in imgs:
            for s in im["segs"]:
                group = s["name"] if s["name"] in ("__TEXT", "__LINKEDIT") else "__DATA"
                if group != kind:
                    continue
                s["new_vm"], s["new_off"] = vm, file_at + len(body)
                body += im["b"][s["fileoff"]:s["fileoff"] + s["filesize"]]
                body += b"\0" * (-len(body) % page)
                vm += (max(s["vmsize"], s["filesize"]) + page - 1) // page * page
        mappings.append((start_vm, vm - start_vm, start_off, prot, prot))
    out_b = bytearray(file_at) + body
    for im in imgs:
        seg_vm = {s["name"]: s["new_vm"] for s in im["segs"] if "new_vm" in s}
        seg_off = {s["name"]: s["new_off"] for s in im["segs"] if "new_off" in s}
        text = next(s for s in im["segs"] if s["name"] == "__TEXT")
        hdr = relocate(im["b"][:text["filesize"]], im["cmds"], im["segs"], seg_vm, seg_off, 0x80000000)
        out_b[text["new_off"]:text["new_off"] + len(hdr)] = hdr
        # Symbols defined in a section move with their segment.
        le = next(s for s in im["segs"] if s["name"] == "__LINKEDIT")
        for cmd, at, size in im["cmds"]:
            if cmd != 2:
                continue
            symoff, nsyms = struct.unpack_from("<II", im["b"], at + 8)
            for k in range(nsyms):
                o = symoff - le["fileoff"] + le["new_off"] + 16 * k
                n_type = out_b[o + 4]
                value, = struct.unpack_from("<Q", out_b, o + 8)
                if n_type & 0x0e == 0x0e:
                    seg = next(s for s in im["segs"] if s["vmaddr"] <= value < s["vmaddr"] + max(s["vmsize"], 1))
                    struct.pack_into("<Q", out_b, o + 8, value - seg["vmaddr"] + seg["new_vm"])
    struct.pack_into("<16sIIII", out_b, 0, b"dyld_v1  x86_64", mappings_at, 3, images_at, len(imgs))
    struct.pack_into("<16s", out_b, 0x58, bytes(range(0xa0, 0xb0)))
    struct.pack_into("<II", out_b, 0xd8, 1, 0)
    struct.pack_into("<QQ", out_b, 0xe0, base, vm - base)
    struct.pack_into("<II", out_b, 0x1c0, images_at, len(imgs))
    for k, m in enumerate(mappings):
        struct.pack_into("<QQQII", out_b, mappings_at + 32 * k, *m)
    for k, im in enumerate(imgs):
        text = next(s for s in im["segs"] if s["name"] == "__TEXT")
        struct.pack_into("<QQQII", out_b, images_at + 32 * k, text["new_vm"], 0x5f000000 + k, 1000 + k, im["path_off"], 0)
    out_b[paths_at:paths_at + len(paths)] = paths
    open(out, "wb").write(out_b)

# ---- Android: DEX, binary XML, APK, boot images ----

def uleb(n):
    out = b""
    while True:
        b = n & 0x7f
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out

def make_dex(path):
    """One class, com.repx.Hello, with a field and three methods, laid out
    and checksummed as dx and d8 write them."""
    strings = sorted({"<init>", "Hello from repX", "Hello.java", "I", "III", "Lcom/repx/Hello;",
                      "Ljava/io/PrintStream;", "Ljava/lang/Object;", "Ljava/lang/String;", "Ljava/lang/System;",
                      "V", "VL", "[Ljava/lang/String;", "add", "counter", "main", "out", "println"})
    S = {x: i for i, x in enumerate(strings)}
    types = sorted(["I", "Lcom/repx/Hello;", "Ljava/io/PrintStream;", "Ljava/lang/Object;", "Ljava/lang/String;",
                    "Ljava/lang/System;", "V", "[Ljava/lang/String;"], key=lambda t: S[t])
    T = {x: i for i, x in enumerate(types)}
    protos = sorted([("V", "V", ()), ("III", "I", ("I", "I")), ("VL", "V", ("[Ljava/lang/String;",)),
                     ("VL", "V", ("Ljava/lang/String;",))], key=lambda p: (T[p[1]], [T[x] for x in p[2]]))
    P = {p: i for i, p in enumerate(protos)}
    fields = sorted([("Lcom/repx/Hello;", "counter", "I"), ("Ljava/lang/System;", "out", "Ljava/io/PrintStream;")],
                    key=lambda f: (T[f[0]], S[f[1]], T[f[2]]))
    F = {f: i for i, f in enumerate(fields)}
    proto = lambda r, *a: next(p for p in protos if p[1] == r and p[2] == a)
    methods = sorted([("Lcom/repx/Hello;", "<init>", proto("V")), ("Lcom/repx/Hello;", "add", proto("I", "I", "I")),
                      ("Lcom/repx/Hello;", "main", proto("V", "[Ljava/lang/String;")),
                      ("Ljava/io/PrintStream;", "println", proto("V", "Ljava/lang/String;")),
                      ("Ljava/lang/Object;", "<init>", proto("V"))], key=lambda m: (T[m[0]], S[m[1]], P[m[2]]))
    M = {m: i for i, m in enumerate(methods)}
    h = lambda *v: struct.pack("<" + "H" * len(v), *v)
    init = h(0x1070, M[("Ljava/lang/Object;", "<init>", proto("V"))], 0x0000, 0x000e)   # invoke-direct {p0}; return-void
    add = h(0x0090, 0x0201, 0x000f)                                                        # add-int v0, p0, p1; return v0
    main = (h(0x0062, F[("Ljava/lang/System;", "out", "Ljava/io/PrintStream;")])         # sget-object v0, System.out
            + h(0x011a, S["Hello from repX"])                                              # const-string v1, "..."
            + h(0x206e, M[("Ljava/io/PrintStream;", "println", proto("V", "Ljava/lang/String;"))], 0x0010)
            + h(0x2012, 0x3112)                                                            # const/4 v0, 2; const/4 v1, 3
            + h(0x2071, M[("Lcom/repx/Hello;", "add", proto("I", "I", "I"))], 0x0010)
            + h(0x000a, 0x0067, F[("Lcom/repx/Hello;", "counter", "I")])                  # move-result v0; sput v0
            + h(0x002b) + struct.pack("<i", 5)                                             # packed-switch v0, +5
            + h(0x000e, 0x0000)                                                             # return-void; nop to align
            + h(0x0100, 1) + struct.pack("<ii", 0, 3))                                     # payload: key 0 -> the return
    out = bytearray(0x70)
    sections = []
    def place(kind, data, align=4):
        while len(out) % align:
            out.append(0)
        at = len(out)
        out.extend(data)
        sections.append((kind, at))
        return at
    string_ids_at = place(0x0001, b"\0" * 4 * len(strings))
    type_ids_at = place(0x0002, b"".join(struct.pack("<I", S[t]) for t in types))
    proto_ids_at = place(0x0003, b"\0" * 12 * len(protos))
    field_ids_at = place(0x0004, b"".join(struct.pack("<HHI", T[c], T[t], S[n]) for c, n, t in fields))
    method_ids_at = place(0x0005, b"".join(struct.pack("<HHI", T[c], P[p], S[n]) for c, n, p in methods))
    class_def_at = place(0x0006, b"\0" * 32)
    data_at = len(out)
    lists = {}
    for p in protos:
        if p[2] and p[2] not in lists:
            body = struct.pack("<I", len(p[2])) + b"".join(struct.pack("<H", T[x]) for x in p[2])
            lists[p[2]] = place(0x1001, body)
    for i, p in enumerate(protos):
        struct.pack_into("<III", out, proto_ids_at + 12 * i, S[p[0]], T[p[1]], lists.get(p[2], 0))
    codes = {}
    for name, regs, ins, outs, insns in (("<init>", 1, 1, 1, init), ("add", 3, 2, 0, add), ("main", 3, 1, 2, main)):
        codes[name] = place(0x2001, struct.pack("<HHHHII", regs, ins, outs, 0, 0, len(insns) // 2) + insns)
    for i, x in enumerate(strings):
        at = place(0x2002, uleb(len(x)) + x.encode() + b"\0", 1)
        struct.pack_into("<I", out, string_ids_at + 4 * i, at)
    m = lambda n: M[("Lcom/repx/Hello;", n, {"<init>": proto("V"), "add": proto("I", "I", "I"), "main": proto("V", "[Ljava/lang/String;")}[n])]
    direct = sorted(["<init>", "add", "main"], key=m)
    cd = uleb(1) + uleb(0) + uleb(len(direct)) + uleb(0)
    cd += uleb(F[("Lcom/repx/Hello;", "counter", "I")]) + uleb(0x000a)                     # private static
    last = 0
    for n in direct:
        flags = {"<init>": 0x10001, "add": 0x0009, "main": 0x0009}[n]
        cd += uleb(m(n) - last) + uleb(flags) + uleb(codes[n])
        last = m(n)
    class_data_at = place(0x2000, cd, 1)
    struct.pack_into("<IIIIIIII", out, class_def_at, T["Lcom/repx/Hello;"], 0x0001, T["Ljava/lang/Object;"], 0,
                     S["Hello.java"], 0, class_data_at, 0)
    kinds = [(0x0000, 1, 0), (0x0001, len(strings), string_ids_at), (0x0002, len(types), type_ids_at),
             (0x0003, len(protos), proto_ids_at), (0x0004, len(fields), field_ids_at), (0x0005, len(methods), method_ids_at),
             (0x0006, 1, class_def_at), (0x1001, len(lists), min(lists.values())), (0x2001, 3, min(codes.values())),
             (0x2002, len(strings), min(o for k, o in sections if k == 0x2002)), (0x2000, 1, class_data_at)]
    while len(out) % 4:
        out.append(0)
    map_at = len(out)
    kinds.append((0x1000, 1, map_at))
    kinds.sort(key=lambda k: k[2])
    out += struct.pack("<I", len(kinds)) + b"".join(struct.pack("<HHII", k, 0, n, o) for k, n, o in kinds)
    struct.pack_into("<8s", out, 0, b"dex\n035\0")
    struct.pack_into("<IIIII", out, 32, len(out), 0x70, 0x12345678, 0, 0)
    struct.pack_into("<I", out, 52, map_at)
    for i, (n, at) in enumerate([(len(strings), string_ids_at), (len(types), type_ids_at), (len(protos), proto_ids_at),
                                 (len(fields), field_ids_at), (len(methods), method_ids_at), (1, class_def_at)]):
        struct.pack_into("<II", out, 56 + 8 * i, n, at)
    struct.pack_into("<II", out, 104, len(out) - data_at, data_at)
    out[12:32] = hashlib.sha1(out[32:]).digest()
    struct.pack_into("<I", out, 8, zlib.adler32(bytes(out[12:])))
    open(path, "wb").write(out)

ANDROID_ATTRS = {"label": 0x01010001, "name": 0x01010003, "debuggable": 0x0101000f, "exported": 0x01010010,
                 "minSdkVersion": 0x0101020c, "versionCode": 0x0101021b, "versionName": 0x0101021c,
                 "targetSdkVersion": 0x01010270}

def make_axml():
    """AndroidManifest.xml as aapt2 compiles it: a string pool, the resource
    ids of the attribute names, and the element tree."""
    ns = "http://schemas.android.com/apk/res/android"
    tree = ("manifest", [(None, "package", "com.repx.hello"), (ns, "versionCode", 7), (ns, "versionName", "1.2")], [
        ("uses-sdk", [(ns, "minSdkVersion", 21), (ns, "targetSdkVersion", 34)], []),
        ("uses-permission", [(ns, "name", "android.permission.INTERNET")], []),
        ("application", [(ns, "label", "repX"), (ns, "debuggable", True)], [
            ("activity", [(ns, "name", ".MainActivity"), (ns, "exported", True)], [
                ("intent-filter", [], [("action", [(ns, "name", "android.intent.action.MAIN")], [])])])])])
    used = []
    def walk(t):
        name, attrs, kids = t
        for a in attrs:
            if a[0] and a[1] not in used:
                used.append(a[1])
        for k in kids:
            walk(k)
    walk(tree)
    pool = list(used)
    def s(x):
        if x not in pool:
            pool.append(x)
        return pool.index(x)
    s("android"); s(ns)
    def collect(t):
        name, attrs, kids = t
        s(name)
        for a in attrs:
            s(a[1])
            if isinstance(a[2], str):
                s(a[2])
        for k in kids:
            collect(k)
    collect(tree)
    chunk = lambda kind, hsize, body: struct.pack("<HHI", kind, hsize, 8 + len(body)) + body
    data = b""
    offsets = []
    for x in pool:
        offsets.append(len(data))
        u = x.encode("utf-16-le")
        data += struct.pack("<H", len(x)) + u + b"\0\0"
    data += b"\0" * (-len(data) % 4)
    head = struct.pack("<IIIII", len(pool), 0, 0, 28 + 4 * len(pool), 0)
    strpool = chunk(0x0001, 28, head + b"".join(struct.pack("<I", o) for o in offsets) + data)
    resmap = chunk(0x0180, 8, b"".join(struct.pack("<I", ANDROID_ATTRS[n]) for n in used))
    nodes = b""
    line = [1]
    def node(kind, body):
        line[0] += 1
        return struct.pack("<HHI", kind, 16, 16 + len(body)) + struct.pack("<II", line[0], 0xffffffff) + body
    nodes += node(0x0100, struct.pack("<II", s("android"), s(ns)))
    def emit(t):
        nonlocal nodes
        name, attrs, kids = t
        ab = b""
        for a in sorted(attrs, key=lambda a: ANDROID_ATTRS.get(a[1], 0)):
            nsi = s(a[0]) if a[0] else 0xffffffff
            v = a[2]
            if isinstance(v, bool):
                raw, typ, d = 0xffffffff, 0x12, 0xffffffff if v else 0
            elif isinstance(v, int):
                raw, typ, d = 0xffffffff, 0x10, v
            else:
                raw, typ, d = s(v), 0x03, s(v)
            ab += struct.pack("<IIIHBBI", nsi, s(a[1]), raw, 8, 0, typ, d)
        nodes += node(0x0102, struct.pack("<IIHHHHHH", 0xffffffff, s(name), 20, 20, len(attrs), 0, 0, 0) + ab)
        for k in kids:
            emit(k)
        nodes += node(0x0103, struct.pack("<II", 0xffffffff, s(name)))
    emit(tree)
    nodes += node(0x0101, struct.pack("<II", s("android"), s(ns)))
    return chunk(0x0003, 8, strpool + resmap + nodes)

def make_apk(path, dex):
    import zipfile
    info = lambda n: zipfile.ZipInfo(n, date_time=(2024, 1, 1, 0, 0, 0))
    with zipfile.ZipFile(path, "w") as z:
        z.writestr(info("AndroidManifest.xml"), make_axml(), zipfile.ZIP_DEFLATED)
        z.writestr(info("classes.dex"), open(dex, "rb").read(), zipfile.ZIP_STORED)
        z.writestr(info("res/raw/hello.txt"), b"hello from repX\n", zipfile.ZIP_DEFLATED)

def gz(data):
    import gzip, io
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=0) as g:
        g.write(data)
    return buf.getvalue()

def cpio(files):
    out = b""
    for i, (name, data) in enumerate(files + [("TRAILER!!!", b"")]):
        n = name.encode() + b"\0"
        mode = 0o100644 if data or name != "TRAILER!!!" else 0
        head = b"070701" + b"".join(b"%08X" % v for v in (i + 1, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(n), 0))
        out += head + n
        out += b"\0" * (-len(out) % 4) + data
        out += b"\0" * (-len(out) % 4)
    return out

def make_boot(version, path):
    """An Android boot image: v2 with a 2 KiB page, or v4 with 4 KiB."""
    kernel = gz(b"repX test kernel\n" * 64)
    ramdisk = gz(cpio([("init", b"#!/bin/sh\necho repX\n"), ("default.prop", b"ro.repx=1\n")]))
    osv = (14 << 25) | (0 << 18) | (0 << 11) | ((2024 - 2000) << 4) | 5
    cmdline = b"console=ttyS0 androidboot.hardware=repx"
    pad = lambda b, p: b + b"\0" * (-len(b) % p)
    if version == 2:
        page = 2048
        dtb = bytes.fromhex("d00dfeed") + struct.pack(">I", 56) + b"\0" * 48
        head = struct.pack("<8sIIIIIIIIII16s512s32s1024sIQIIQ", b"ANDROID!", len(kernel), 0x10008000, len(ramdisk), 0x11000000,
                           0, 0x10f00000, 0x10000100, page, 2, osv, b"repx_board", cmdline, hashlib.sha1(kernel).digest() + b"\0" * 12,
                           b"", 0, 0, 1660, len(dtb), 0x11f00000)
        img = pad(head, page) + pad(kernel, page) + pad(ramdisk, page) + pad(dtb, page)
    else:
        page = 4096
        # header_version sits at offset 40 in v3 and v4, after four reserved words.
        head = struct.pack("<8sIIII4II1536sI", b"ANDROID!", len(kernel), len(ramdisk), osv, 1584, 0, 0, 0, 0, 4, cmdline, 0)
        img = pad(head, page) + pad(kernel, page) + pad(ramdisk, page)
    open(path, "wb").write(img)

# ---- firmware: U-Boot, UEFI, TE ----

def make_uimage(path, multi):
    """U-Boot legacy images: one kernel, or a multi-file image of two parts."""
    if multi:
        parts = [b"part one: a kernel\n" * 8, b"part two: a ramdisk\n" * 5]
        data = b"".join(struct.pack(">I", len(p)) for p in parts) + b"\0\0\0\0"
        for p in parts:
            data += p + b"\0" * (-len(p) % 4)
        kind, name = 4, b"repX multi image"
    else:
        data = bytes(range(256)) * 2
        kind, name = 2, b"repX test kernel"
    head = struct.pack(">IIIIIIIBBBB32s", 0x27051956, 0, 0x5f3e2b1c, len(data), 0x80008000, 0x80008000,
                       zlib.crc32(data), 5, 2, kind, 0, name)
    head = head[:4] + struct.pack(">I", zlib.crc32(head)) + head[8:]
    open(path, "wb").write(head + data)

def guid(text):
    a, b, c, d, e = text.split("-")
    return struct.pack("<IHH", int(a, 16), int(b, 16), int(c, 16)) + bytes.fromhex(d + e)

def te_from_pe(pe_bytes):
    """A TE image, as EDK2's GenFw makes one: the PE headers replaced by a
    40-byte TE header, everything from the section table on kept."""
    pe = Pe(pe_bytes)
    machine, = struct.unpack_from("<H", pe.b, pe.lfanew + 4)
    entry, boc = struct.unpack_from("<II", pe.b, pe.opt + 16)
    base, = struct.unpack_from("<Q" if pe.plus else "<I", pe.b, pe.opt + 24 if pe.plus else pe.opt + 28)
    subsystem, = struct.unpack_from("<H", pe.b, pe.opt + 68)
    reloc = struct.unpack_from("<II", pe.b, pe.dirs + 8 * 5)
    debug = struct.unpack_from("<II", pe.b, pe.dirs + 8 * 6)
    head = struct.pack("<HHBBHIIQIIII", 0x5a56, machine, pe.nsect, subsystem, pe.sects, entry, boc, base, *reloc, *debug)
    return head + bytes(pe.b[pe.sects:])

def section(kind, body):
    return struct.pack("<I", (len(body) + 4) | kind << 24) + body

def ffs_file(name, kind, sections):
    body = b""
    for s_ in sections:
        body += b"\0" * (-len(body) % 4) + s_
    size = 24 + len(body)
    head = bytearray(guid(name) + struct.pack("<BBBB", 0, 0, kind, 0) + (size).to_bytes(3, "little") + b"\0")
    head[16] = (-sum(head)) & 0xff     # header checksum, with the file checksum and state zero
    head[17] = 0xaa                    # no file checksum
    head[23] = 0xf8                    # valid, with the erase polarity set
    return bytes(head) + body

def make_uefi(path, te_out, pe32, pe64):
    """A firmware volume of FFS files: a PEIM holding a PE32, a TE image, a
    driver inside an LZMA-compressed GUID-defined section, a raw file and pad."""
    import lzma
    te = te_from_pe(open(pe64, "rb").read())
    open(te_out, "wb").write(te)
    ui = lambda n: section(0x15, n.encode("utf-16-le") + b"\0\0")
    ver = section(0x14, struct.pack("<H", 1) + "1.0".encode("utf-16-le") + b"\0\0")
    pe = open(pe32, "rb").read()
    inner = section(0x10, pe) + b"\0" * (-(len(pe) + 4) % 4) + ui("RepxDriver")
    packed = lzma.compress(inner, format=lzma.FORMAT_ALONE, filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 16}])
    lzma_guid = guid("EE4E5898-3914-4259-9D6E-DC7BD79403CF")
    guided = section(0x02, lzma_guid + struct.pack("<HH", 24, 1) + packed)
    files = [ffs_file("1B45CC0A-156A-428A-AF62-49864DA0E6E6", 0x06, [section(0x10, pe), ui("RepxPeim"), ver]),
             ffs_file("2C9A7C51-1F9B-44C5-8B61-8C3E6F0A9C11", 0x06, [section(0x12, te), ui("RepxTePeim")]),
             ffs_file("3D8B6E42-2A8C-45D6-9C72-9D4F7A1B8D22", 0x07, [guided]),
             ffs_file("4E7C5F33-3B7D-46E7-AD83-AE5A8B2C9E33", 0x02, [section(0x19, b"raw bytes in a file\n")])]
    body = b""
    for f in files:
        body += b"\xff" * (-len(body) % 8) + f
    block = 0x1000
    total = (0x48 + len(body) + 24 + block - 1) // block * block
    pad_size = total - 0x48 - len(body) - (-len(body) % 8)
    body += b"\xff" * (-len(body) % 8)
    pad = bytearray(b"\xff" * 16 + struct.pack("<BBBB", 0, 0, 0xf0, 0) + pad_size.to_bytes(3, "little") + b"\0")
    pad[16] = (-sum(pad[:23])) & 0xff
    pad[17], pad[23] = 0xaa, 0xf8
    body += bytes(pad) + b"\xff" * (pad_size - 24)
    head = bytearray(b"\0" * 16 + guid("8C8CE578-8A3D-4F1C-9935-896185C32DD3") + struct.pack("<Q4sIHHHBB", total, b"_FVH", 0x0004feff, 0x48, 0, 0, 0, 2))
    head += struct.pack("<IIII", total // block, block, 0, 0)
    csum = (-sum(struct.unpack("<36H", head))) & 0xffff
    struct.pack_into("<H", head, 0x32, csum)
    open(path, "wb").write(bytes(head) + body)

# ---- Windows minidumps ----

def make_minidump(path):
    """A minidump of a crash: system information, one thread with its x64
    context, two modules with CodeView records, a stack range and the
    exception."""
    out = bytearray(32)
    def put(data, align=4):
        while len(out) % align:
            out.append(0)
        at = len(out)
        out.extend(data)
        return at
    def mstr(text):
        u = text.encode("utf-16-le")
        return put(struct.pack("<I", len(u)) + u + b"\0\0")
    ctx = bytearray(1232)
    struct.pack_into("<I", ctx, 48, 0x10001f)
    struct.pack_into("<HHHHHHI", ctx, 56, 0x33, 0x2b, 0x2b, 0x53, 0x2b, 0x2b, 0x10246)
    regs = dict(rax=0xc0ffee, rcx=1, rdx=2, rbx=3, rsp=0x14fe00, rbp=0x14fe40, rsi=4, rdi=5)
    for k, r in enumerate(["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"]):
        struct.pack_into("<Q", ctx, 120 + 8 * k, regs[r])
    for k in range(8):
        struct.pack_into("<Q", ctx, 184 + 8 * k, 0x800 + k)
    struct.pack_into("<Q", ctx, 248, 0x7ff6a0011234)
    ctx_at = put(bytes(ctx), 16)
    stack = bytes(range(256)) * 2
    stack_at = put(stack, 16)
    sysinfo = struct.pack("<HHHBBIIIIIHH", 9, 6, 0x9e0a, 8, 1, 10, 0, 19045, 2, mstr("Service Pack 0"), 0x100, 0) + b"\0" * 24
    sys_at = put(sysinfo)
    names = [mstr(r"C:\Windows\System32\notepad.exe"), mstr(r"C:\Windows\System32\ntdll.dll")]
    cvs = [put(b"RSDS" + bytes(range(16)) + struct.pack("<I", 1) + b"notepad.pdb\0"),
           put(b"RSDS" + bytes(range(16, 32)) + struct.pack("<I", 2) + b"ntdll.pdb\0")]
    vs = lambda ms, ls: struct.pack("<13I", 0xfeef04bd, 0x10000, ms, ls, ms, ls, 0x3f, 0, 0x40004, 1, 0, 0, 0)
    mods = struct.pack("<I", 2)
    for k, (base, size, stamp, ver) in enumerate([(0x7ff6a0000000, 0x38000, 0x5f3e2b1c, (10 << 16, 19041 << 16 | 1)),
                                                  (0x7ffd10000000, 0x1f5000, 0x12345678, (10 << 16, 19041 << 16 | 2))]):
        mods += struct.pack("<QIIII", base, size, 0, stamp, names[k]) + vs(*ver)
        mods += struct.pack("<IIIIQQ", len(b"RSDS") + 16 + 4 + (12 if k == 0 else 10), cvs[k], 0, 0, 0, 0)
    mods_at = put(mods)
    threads = struct.pack("<I", 1) + struct.pack("<IIIIQQIIII", 0x1a2c, 0, 0x20, 0, 0x7ff6a0300000,
                                                0x14fe00, len(stack), stack_at, len(ctx), ctx_at)
    threads_at = put(threads)
    memory = struct.pack("<I", 1) + struct.pack("<QII", 0x14fe00, len(stack), stack_at)
    mem_at = put(memory)
    exc = struct.pack("<II", 0x1a2c, 0) + struct.pack("<IIQQII", 0xc0000005, 0, 0, 0x7ff6a0011234, 2, 0)
    exc += struct.pack("<15Q", 1, 0x10, *([0] * 13)) + struct.pack("<II", len(ctx), ctx_at)
    exc_at = put(exc)
    streams = [(7, len(sysinfo), sys_at), (3, len(threads), threads_at), (4, len(mods), mods_at),
               (5, len(memory), mem_at), (6, len(exc), exc_at)]
    dir_at = put(b"".join(struct.pack("<III", *s_) for s_ in streams))
    struct.pack_into("<IIIIIIQ", out, 0, 0x504d444d, 0xa793, len(streams), dir_at, 0, 0x5f3e2b1c, 0x0)
    open(path, "wb").write(out)

# ---- text to compress ----

def make_text(path, size):
    """Deterministic pseudo-prose: compresses like text does."""
    words = ("the binary loader reads every header and table of a file then checks its sums "
             "before the analyst sees structure offsets sizes and names repX keeps untrusted "
             "input as data never panics on hostile bytes caps counts and recursion").split()
    s, out = 0x2545f491, []
    while sum(len(w) + 1 for w in out) < size:
        s ^= (s << 13) & 0xffffffff
        s ^= s >> 17
        s ^= (s << 5) & 0xffffffff
        out.append(words[s % len(words)] + ("\n" if s % 11 == 0 else ""))
    open(path, "w").write(" ".join(out)[:size])

COMMANDS = {
    "text": lambda a: make_text(a[0], int(a[1])),
    "dex": lambda a: make_dex(a[0]),
    "apk": lambda a: make_apk(a[0], a[1]),
    "axml": lambda a: open(a[0], "wb").write(make_axml()),
    "boot": lambda a: make_boot(int(a[0]), a[1]),
    "uimage": lambda a: make_uimage(a[1], a[0] == "multi"),
    "uefi": lambda a: make_uefi(a[0], a[1], a[2], a[3]),
    "minidump": lambda a: make_minidump(a[0]),
    "dyld-cache": lambda a: make_dyld_cache(a[0], a[1:]),
    "elf-core": lambda a: make_core(a[0], a[1]),
    "ico": lambda a: make_ico(a[0]),
    "bmp": lambda a: make_bmp(a[0]),
    "rich-stub": lambda a: make_rich_stub(a[0]),
    "pe-post": lambda a: pe_post(a[0], a[1], "--sign" in a),
}

if __name__ == "__main__":
    if len(sys.argv) < 2 or sys.argv[1] not in COMMANDS:
        sys.exit("usage: fixture_gen.py " + "|".join(COMMANDS) + " ARGS...")
    COMMANDS[sys.argv[1]](sys.argv[2:])
