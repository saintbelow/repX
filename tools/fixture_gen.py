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

COMMANDS = {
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
