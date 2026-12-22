#!/usr/bin/env python3
"""Write a minimal, valid .NET assembly by hand, per ECMA-335.

    python3 tools/make_dotnet.py OUT.exe

No .NET SDK is needed. The assembly is what this C# compiles to, give or take
attributes:

    public class Program {
        static int counter;
        public static void Main(string[] args) {
            System.Console.WriteLine("Hello from repX");
            counter = Add(2, 3);
        }
        static int Add(int a, int b) {
            int r;
            try { r = a + b; } finally { counter++; }
            return r;
        }
        static int Pick(int n) {
            switch (n) { case 0: return 10; case 1: return 1000; default: return -1; }
        }
        public Program() { }
    }

It is a PE32 console executable for any CPU: one .text section holding the
import of mscoree.dll!_CorExeMain, the CLR header, four IL method bodies (tiny
and fat, one with a try/finally) and the metadata: #~, #Strings, #US, #GUID
and #Blob.
"""
import struct, sys

FILE_ALIGN, SECT_ALIGN, BASE = 0x200, 0x2000, 0x400000
TEXT_RVA, TEXT_OFF = 0x2000, 0x200

class Heap:
    """A #Strings or #Blob heap: offset 0 is the empty entry."""
    def __init__(self, blob):
        self.data, self.blob, self.at = bytearray(b"\0"), blob, {}
    def add(self, v):
        key = bytes(v) if self.blob else v
        if key not in self.at:
            self.at[key] = len(self.data)
            self.data += (compressed(len(key)) + key) if self.blob else v.encode() + b"\0"
        return self.at[key]

def compressed(n):
    if n < 0x80:
        return bytes([n])
    if n < 0x4000:
        return struct.pack(">H", 0x8000 | n)
    return struct.pack(">I", 0xc0000000 | n)

def user_string(s):
    data = s.encode("utf-16-le")
    special = any(ord(c) > 0x7e or ord(c) < 0x20 or c in "'-" for c in s)
    body = data + bytes([1 if special else 0])
    return compressed(len(body)) + body

def tiny(code):
    assert len(code) < 64
    return bytes([len(code) << 2 | 2]) + code

def main(out):
    strings, blobs = Heap(False), Heap(True)
    us = bytearray(b"\0")
    hello = len(us)
    us += user_string("Hello from repX")
    guid = bytes(range(0x10, 0x20))

    # Tokens: tables by number, rows from 1.
    MAIN, ADD, PICK, CTOR = 0x06000001, 0x06000002, 0x06000003, 0x06000004
    WRITELINE, OBJCTOR = 0x0a000001, 0x0a000002
    COUNTER, LOCALS = 0x04000001, 0x11000001
    t = lambda v: struct.pack("<I", v)

    main_il = tiny(b"\x72" + t(0x70000000 | hello) + b"\x28" + t(WRITELINE) + b"\x18\x19\x28" + t(ADD)
                   + b"\x80" + t(COUNTER) + b"\x2a")
    add_code = (b"\x02\x03\x58\x0a\xde\x0d"                                  # try: r = a + b; leave END
                + b"\x7e" + t(COUNTER) + b"\x17\x58\x80" + t(COUNTER) + b"\xdc"  # finally: counter++
                + b"\x06\x2a")                                              # END: return r
    assert len(add_code) == 21
    fat = struct.pack("<HHII", 0x3000 | 0x10 | 0x08 | 0x3, 2, len(add_code), LOCALS) + add_code
    fat += b"\0" * ((4 - len(fat) % 4) % 4)
    fat += struct.pack("<BBH", 0x01, 4 + 12, 0) + struct.pack("<HHBHBI", 2, 0, 6, 6, 13, 0)
    pick_il = tiny(b"\x02\x45" + t(2) + t(2) + t(5) + b"\x15\x2a\x1f\x0a\x2a\x20" + t(1000) + b"\x2a")
    ctor_il = tiny(b"\x02\x28" + t(OBJCTOR) + b"\x2a")

    # .text: IAT, CLR header, method bodies, metadata, imports, entry stub.
    text = bytearray(8)                       # IAT, filled below
    clr_at = len(text)
    text += b"\0" * 72
    bodies = {}
    for name, body in (("Main", main_il), ("Add", fat), ("Pick", pick_il), (".ctor", ctor_il)):
        text += b"\0" * ((4 - len(text) % 4) % 4)
        bodies[name] = TEXT_RVA + len(text)
        text += body

    s = strings.add
    b_ = blobs.add
    # Signatures.
    sig_main = b_(b"\x00\x01\x01\x1d\x0e")
    sig_add = b_(b"\x00\x02\x08\x08\x08")
    sig_pick = b_(b"\x00\x01\x08\x08")
    sig_ctor = b_(b"\x20\x00\x01")
    sig_writeline = b_(b"\x00\x01\x01\x0e")
    sig_field = b_(b"\x06\x08")
    sig_locals = b_(b"\x07\x01\x08")
    token = b_(bytes.fromhex("b77a5c561934e089"))

    h = lambda v: struct.pack("<H", v)
    w = lambda v: struct.pack("<I", v)
    tables = {}
    tables[0x00] = [h(0) + h(s("Hello.exe")) + h(1) + h(0) + h(0)]
    # ResolutionScope: AssemblyRef 1 = (1 << 2) | 2.
    tables[0x01] = [h(6) + h(s("Object")) + h(s("System")), h(6) + h(s("Console")) + h(s("System"))]
    # TypeDefOrRef: TypeRef 1 = (1 << 2) | 1.
    tables[0x02] = [w(0) + h(s("<Module>")) + h(0) + h(0) + h(1) + h(1),
                    w(0x00100001) + h(s("Program")) + h(0) + h(5) + h(1) + h(1)]
    tables[0x04] = [h(0x0011) + h(s("counter")) + h(sig_field)]
    tables[0x06] = [w(bodies["Main"]) + h(0) + h(0x0096) + h(s("Main")) + h(sig_main) + h(1),
                    w(bodies["Add"]) + h(0) + h(0x0091) + h(s("Add")) + h(sig_add) + h(2),
                    w(bodies["Pick"]) + h(0) + h(0x0091) + h(s("Pick")) + h(sig_pick) + h(4),
                    w(bodies[".ctor"]) + h(0) + h(0x1886) + h(s(".ctor")) + h(sig_ctor) + h(5)]
    tables[0x08] = [h(0) + h(1) + h(s("args")), h(0) + h(1) + h(s("a")), h(0) + h(2) + h(s("b")),
                    h(0) + h(1) + h(s("n"))]
    # MemberRefParent: TypeRef n = (n << 3) | 1.
    tables[0x0a] = [h(2 << 3 | 1) + h(s("WriteLine")) + h(sig_writeline),
                    h(1 << 3 | 1) + h(s(".ctor")) + h(sig_ctor)]
    tables[0x11] = [h(sig_locals)]
    tables[0x20] = [w(0x8004) + h(1) + h(0) + h(0) + h(0) + w(0) + h(0) + h(s("Hello")) + h(0)]
    tables[0x23] = [h(4) + h(0) + h(0) + h(0) + w(0) + h(token) + h(s("mscorlib")) + h(0) + h(0)]

    valid = sum(1 << k for k in tables)
    tilde = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, valid, 0x000016003301fa00)
    tilde += b"".join(struct.pack("<I", len(tables[k])) for k in sorted(tables))
    tilde += b"".join(row for k in sorted(tables) for row in tables[k])
    pad4 = lambda d: bytes(d) + b"\0" * ((4 - len(d) % 4) % 4)
    streams = [("#~", pad4(tilde)), ("#Strings", pad4(strings.data)), ("#US", pad4(us)), ("#GUID", guid), ("#Blob", pad4(blobs.data))]
    version = pad4(b"v4.0.30319\0")
    head = struct.pack("<IHHII", 0x424a5342, 1, 1, 0, len(version)) + version + struct.pack("<HH", 0, len(streams))
    head_len = len(head) + sum(8 + len(pad4(n.encode() + b"\0")) for n, _ in streams)
    meta, off = b"", head_len
    for name, data in streams:
        head += struct.pack("<II", off, len(data)) + pad4(name.encode() + b"\0")
        off += len(data)
        meta += data
    meta = head + meta
    text += b"\0" * ((4 - len(text) % 4) % 4)
    meta_rva = TEXT_RVA + len(text)
    text += meta

    # Imports: mscoree.dll!_CorExeMain.
    text += b"\0" * ((4 - len(text) % 4) % 4)
    imp_rva = TEXT_RVA + len(text)
    text += b"\0" * 40                         # one descriptor and the terminator
    ilt_rva = TEXT_RVA + len(text)
    text += b"\0" * 8
    hint_rva = TEXT_RVA + len(text)
    text += b"\0\0_CorExeMain\0"
    dll_rva = TEXT_RVA + len(text)
    text += b"mscoree.dll\0"
    struct.pack_into("<IIIII", text, imp_rva - TEXT_RVA, ilt_rva, 0, 0, dll_rva, TEXT_RVA)
    struct.pack_into("<I", text, ilt_rva - TEXT_RVA, hint_rva)
    struct.pack_into("<I", text, 0, hint_rva)
    text += b"\0" * ((2 - len(text) % 2) % 2)
    entry_rva = TEXT_RVA + len(text)
    text += b"\xff\x25" + struct.pack("<I", BASE + TEXT_RVA)   # jmp [_CorExeMain]

    struct.pack_into("<IHHIIIIIIIIIIIIIIII", text, clr_at, 72, 2, 5, meta_rva, len(meta), 1, MAIN,
                     0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)

    raw = len(text) + (-len(text) % FILE_ALIGN)
    # Headers: DOS, PE, COFF, optional (PE32), one section.
    dos = bytearray(0x80)
    dos[:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3c, 0x80)
    coff = struct.pack("<HHIIIHH", 0x14c, 1, 0, 0, 0, 224, 0x0103)
    dirs = [(0, 0)] * 16
    dirs[1] = (imp_rva, 40)
    dirs[12] = (TEXT_RVA, 8)
    dirs[14] = (TEXT_RVA + clr_at, 72)
    opt = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10b, 11, 0, raw, 0, 0, entry_rva, TEXT_RVA, 0x4000, BASE,
                      SECT_ALIGN, FILE_ALIGN, 4, 0, 0, 0, 4, 0, 0, TEXT_RVA + SECT_ALIGN, 0x200, 0, 3, 0x8500,
                      0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    opt += b"".join(struct.pack("<II", *d) for d in dirs)
    sect = struct.pack("<8sIIIIIIHHI", b".text", len(text), TEXT_RVA, raw, TEXT_OFF, 0, 0, 0, 0, 0x60000020)
    headers = bytes(dos) + b"PE\0\0" + coff + opt + sect
    headers += b"\0" * (TEXT_OFF - len(headers))
    open(out, "wb").write(headers + bytes(text) + b"\0" * (raw - len(text)))

if __name__ == "__main__":
    main(sys.argv[1])
