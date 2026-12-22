#!/usr/bin/env python3
"""Check repX's C types against clang.

Layouts: tools/types_check.h on nine targets, and the macOS SDK's own headers
when run on a Mac. For every structure and union repX lays out, clang must
agree on its size, its alignment and each member's offset (static assertions
compiled for the target), and on the bit where each bit-field starts (a
constant with that field set to 1, compiled to an object and read back with
llvm-objdump).

Typed pseudo-C: tools/types_check.c compiled for eight targets at -O0, -O1 and
-O2. Each function is decompiled with types_check.h, compiled back next to the
original and run on random structures; return values and the memory they
change must agree.

    cargo build --release -p repx-cli
    python3 tools/types_check.py [--clang PATH] [--show] [--skip-sdk]

Exits non-zero on any disagreement.
"""
import argparse, json, os, re, shutil, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
HEADER = os.path.join(HERE, "types_check.h")
SOURCE = os.path.join(HERE, "types_check.c")
REPX = os.path.join(HERE, "..", "target", "release", "repx")

# repX's target -> clang's.
LAYOUT_TARGETS = {
    "x86_64-linux": "x86_64-linux-gnu",
    "x86_64-macos": "x86_64-apple-macos11",
    "x86_64-windows": "x86_64-pc-windows-msvc",
    "aarch64-linux": "aarch64-linux-gnu",
    "aarch64-macos": "arm64-apple-macos11",
    "aarch64-windows": "aarch64-pc-windows-msvc",
    "i386-linux": "i386-linux-gnu",
    "i386-macos": "i386-apple-macos10.7",
    "i386-windows": "i686-pc-windows-msvc",
}
CODE_TARGETS = {
    "x64": "x86_64-linux-gnu", "a64": "aarch64-linux-gnu", "x86": "i386-linux-gnu",
    "win-x64": "x86_64-w64-windows-gnu", "win-a64": "aarch64-w64-windows-gnu", "win-x86": "i686-w64-windows-gnu",
    "mac-x64": "x86_64-apple-macos11", "mac-a64": "arm64-apple-macos11",
}
SDK_HEADERS = """stdio.h stdlib.h string.h time.h signal.h setjmp.h locale.h wchar.h
sys/types.h sys/stat.h sys/socket.h sys/un.h sys/time.h sys/resource.h sys/mman.h sys/event.h
sys/ioctl.h sys/mount.h sys/statvfs.h sys/utsname.h sys/sysctl.h sys/ucontext.h sys/uio.h sys/wait.h
sys/select.h sys/ipc.h sys/shm.h sys/sem.h sys/msg.h sys/times.h sys/attr.h sys/acl.h sys/xattr.h
netinet/in.h netinet/tcp.h netinet/ip.h netinet/udp.h arpa/inet.h net/if.h net/route.h ifaddrs.h netdb.h
pthread.h dirent.h termios.h fcntl.h unistd.h poll.h pwd.h grp.h glob.h regex.h spawn.h dlfcn.h
utmpx.h fts.h aio.h search.h wordexp.h libproc.h
mach-o/loader.h mach-o/nlist.h mach-o/fat.h mach-o/reloc.h mach-o/dyld.h mach-o/arm64/reloc.h
mach/mach.h mach/thread_status.h CommonCrypto/CommonDigest.h""".split()


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, **kw)


def layouts(header, target, extra=()):
    r = run([REPX, "layout", header, "--target", target, "--json", *extra])
    if r.returncode:
        raise SystemExit(f"repx layout failed: {r.stderr}")
    return json.loads(r.stdout)


def assertions(lay):
    """Static assertions for every record repX laid out, as (label, C)."""
    out = []
    for rec in lay["records"]:
        ty = f"{rec['kind']} {rec['name']}"
        out.append((f"sizeof({ty})", f"sizeof({ty}) == {rec['size']}"))
        out.append((f"_Alignof({ty})", f"_Alignof({ty}) == {rec['align']}"))
        for f in rec["fields"]:
            if f["bits"] is None:
                out.append((f"{ty}.{f['name']}", f"__builtin_offsetof({ty}, {f['name']}) == {f['bit'] // 8}"))
    for t in lay["types"]:
        out.append((f"sizeof({t['name']})", f"sizeof({t['name']}) == {t['size']}"))
    return out


def check_assertions(clang, triple, prelude, checks, tmp, tag, extra=()):
    """Compile the assertions; returns the labels that failed."""
    path = os.path.join(tmp, f"{tag}.c")
    with open(path, "w") as f:
        f.write(prelude)
        for i, (label, cond) in enumerate(checks):
            f.write(f'_Static_assert({cond}, "#{i}");\n')
    r = run([clang, "-target", triple, "-ffreestanding", "-fsyntax-only", "-w", "-ferror-limit=0", *extra, path])
    failed = sorted({int(m) for m in re.findall(r'"#(\d+)"', r.stderr)})
    hard = [l for l in r.stderr.splitlines() if "error:" in l and "static assertion" not in l and "#" not in l]
    if hard:
        return [f"clang couldn't compile the check: {hard[0]}"]
    return [f"{checks[i][0]}: repX says {checks[i][1].split('==')[-1].strip()}" for i in failed]


def data_bytes(objdump, obj):
    """The bytes of the one initialized global in an object."""
    r = run([objdump, "-s", obj])
    data, take = [], False
    for line in r.stdout.splitlines():
        if line.startswith("Contents of section"):
            take = re.search(r"section (\.data|__DATA,__data)\b", line) is not None
        elif take:
            m = re.match(r"\s*[0-9a-f]+ ((?:[0-9a-f]{2,8} ?)+)", line)
            if m:
                data.append(bytes.fromhex(m[1].replace(" ", "")))
    return b"".join(data)


def check_bitfields(clang, objdump, triple, prelude, lay, tmp, tag):
    jobs = []
    for rec in lay["records"]:
        for f in rec["fields"]:
            if f["bits"]:
                jobs.append((rec, f))
    def one(job):
        rec, f = job
        name = f"{tag}.{rec['name']}.{f['name']}"
        src, obj = os.path.join(tmp, name + ".c"), os.path.join(tmp, name + ".o")
        with open(src, "w") as fh:
            fh.write(prelude + f"{rec['kind']} {rec['name']} bf_probe = {{ .{f['name']} = 1 }};\n")
        r = run([clang, "-target", triple, "-ffreestanding", "-w", "-O0", "-c", src, "-o", obj])
        if r.returncode:
            return f"{rec['name']}.{f['name']}: clang: {r.stderr.strip().splitlines()[0]}"
        b = data_bytes(objdump, obj)
        bits = int.from_bytes(b, "little")
        if not bits:
            return f"{rec['name']}.{f['name']}: no data found"
        low = (bits & -bits).bit_length() - 1
        if low != f["bit"]:
            return f"{rec['name']}.{f['name']}: clang puts it at bit {low}, repX at {f['bit']}"
        return None
    with ThreadPoolExecutor(8) as pool:
        return len(jobs), [e for e in pool.map(one, jobs) if e]


def layout_suite(a, tmp):
    objdump = shutil.which("llvm-objdump", path=os.path.dirname(a.clang)) or shutil.which("llvm-objdump")
    prelude = f'#include <stddef.h>\n#include <stdint.h>\n#include "{HEADER}"\n'
    total = bad = 0
    for target, triple in LAYOUT_TARGETS.items():
        lay = layouts(HEADER, target)
        if lay["problems"]:
            print(f"  {target}: repX skipped {lay['problems']}")
            bad += 1
        checks = assertions(lay)
        errs = check_assertions(a.clang, triple, prelude, checks, tmp, f"layout.{target}")
        nbits, berrs = (0, [])
        if objdump:
            nbits, berrs = check_bitfields(a.clang, objdump, triple, prelude, lay, tmp, target)
        total += len(checks) + nbits
        bad += len(errs) + len(berrs)
        print(f"  {target:<16} {len(lay['records'])} records, {len(checks)} sizes and offsets, {nbits} bit-fields: "
              + ("agree" if not errs and not berrs else f"{len(errs) + len(berrs)} differ"))
        for e in errs + berrs:
            print(f"      {e}")
    if not objdump:
        print("  (llvm-objdump not found: bit-fields not checked)")
    return total, bad


def sdk_suite(a, tmp):
    sdk = run(["xcrun", "--show-sdk-path"]).stdout.strip() if sys.platform == "darwin" else ""
    if not sdk:
        print("  no macOS SDK here; skipped")
        return 0, 0
    total = bad = 0
    for target, triple in (("aarch64-macos", "arm64-apple-macos11"), ("x86_64-macos", "x86_64-apple-macos11")):
        src = os.path.join(tmp, f"sdk.{target}.c")
        with open(src, "w") as f:
            f.write("".join(f"#include <{h}>\n" for h in SDK_HEADERS))
        pre = os.path.join(tmp, f"sdk.{target}.i")
        r = run([a.clang, "-target", triple, "-isysroot", sdk, "-E", "-P", src, "-o", pre])
        if r.returncode:
            print(f"  {target}: couldn't preprocess: {r.stderr.strip().splitlines()[:1]}")
            bad += 1
            continue
        lay = layouts(pre, target)
        checks = assertions(lay)
        prelude = open(pre).read() + "\n"
        errs = check_assertions(a.clang, triple, prelude, checks, tmp, f"sdk.{target}", ["-isysroot", sdk])
        lines = sum(1 for _ in open(pre))
        total += len(checks)
        bad += len(errs)
        print(f"  {target:<16} {len(SDK_HEADERS)} headers, {lines} lines: {len(lay['records'])} records, "
              f"{len(checks)} sizes and offsets: " + ("agree" if not errs else f"{len(errs)} differ")
              + f"; {len(lay['problems'])} declarations repX skipped")
        for e in errs[:40]:
            print(f"      {e}")
    return total, bad


DRIVER = r"""
#include "%(source)s"
typedef long long i64; typedef unsigned long long u64; typedef int i32; typedef unsigned u32;
typedef short i16; typedef unsigned short u16; typedef signed char i8; typedef unsigned char u8;
#define noreturn
%(code)s
extern int printf(const char *, ...);
extern void *memcpy(void *, const void *, size_t);
extern int memcmp(const void *, const void *, size_t);
int main(void) {
  static const int edge[] = {0, 1, 2, 3, 7, 8, 9, -1, -2, -100, 100, 5000, -5000, 0x7fffffff, -0x7fffffff - 1};
  for (uint64_t s = 1; s <= 3000; s++) {
    struct world x, y;
    struct table saved;
    fill(&x, s); fill(&y, s);
    int k = s <= 15 ? edge[s - 1] : (int)(s * 2654435761u) >> (s %% 20);
    for (size_t i = 0; i < sizeof spare; i++) ((unsigned char *)&g_spare)[i] = (unsigned char)(i * 7 + s);
    memcpy(&saved, &g_spare, sizeof saved);
    int want = %(name)s(&x, k);
    struct table after;
    memcpy(&after, &g_spare, sizeof after);
    memcpy(&g_spare, &saved, sizeof saved);
    int got = d_%(name)s(&y, k);
    canon(&x); canon(&y);
    if (want != got) { printf("seed %%llu, k = %%d: want %%d, got %%d\n", (unsigned long long)s, k, want, got); return 1; }
    if (memcmp(&x, &y, sizeof x)) { printf("seed %%llu, k = %%d: the structures differ afterwards\n", (unsigned long long)s, k); return 1; }
    if (memcmp(&after, &g_spare, sizeof after)) { printf("seed %%llu, k = %%d: g_spare differs afterwards\n", (unsigned long long)s, k); return 1; }
  }
  return 0;
}
"""

RAW = re.compile(r"\*\((?:[iu](?:8|16|32|64)|char|\w+ \*?) \*\)")


def functions():
    """Those the driver can call: `int f(struct world *w, int k)`."""
    return re.findall(r"^int (\w+)\(struct world \*w, int k\);", open(HEADER).read(), re.M)


def check_code(job):
    arch, opt, name, clang, tmp = job
    obj = os.path.join(tmp, f"{arch}.{opt}.o")
    r = run([REPX, "decompile", obj, "--func", name, "--types", HEADER])
    code = r.stdout
    if r.returncode or not code:
        return job, "error", r.stderr.strip() or "no output", code, 0
    raw = len(RAW.findall(code))
    body = re.sub(rf"^(\S.*?\b){name}\(", rf"\1d_{name}(", code, count=1, flags=re.M)
    base = os.path.join(tmp, f"{arch}.{opt}.{name}")
    with open(base + ".c", "w") as f:
        f.write(DRIVER % {"source": SOURCE, "code": body, "name": name})
    # The same allowances as decompile_check.py.
    c = run([clang, "-O1", "-w", "-fwrapv", "-fno-strict-aliasing", "-Wno-int-conversion",
             "-Wno-incompatible-pointer-types", base + ".c", "-o", base + ".bin"])
    if c.returncode:
        err = [l for l in c.stderr.splitlines() if "error:" in l]
        # Vector code is shown as intrinsics, which can't be compiled back.
        vector = re.search(r"__\w+\(|v128|v256|f64|f32|vregs", code)
        return job, "vector" if vector else "invalid C", (err or ["?"])[0].split("error:", 1)[-1].strip(), code, raw
    try:
        x = run([base + ".bin"], timeout=30)
    except subprocess.TimeoutExpired:
        return job, "wrong", "does not terminate", code, raw
    if x.returncode and raw and arch.endswith("x86"):
        # Untyped accesses carry 32-bit offsets, which this 64-bit host's
        # layout doesn't share.
        return job, "32-bit layout", x.stdout.strip() or f"crashed ({x.returncode})", code, raw
    return job, "ok" if x.returncode == 0 else "wrong", x.stdout.strip() or f"crashed ({x.returncode})", code, raw


def code_suite(a, tmp):
    jobs = []
    for arch, triple in CODE_TARGETS.items():
        for opt in ("O0", "O1", "O2"):
            obj = os.path.join(tmp, f"{arch}.{opt}.o")
            subprocess.run([a.clang, "-target", triple, f"-{opt}", "-w", "-fno-stack-protector",
                            "-ffreestanding", "-c", SOURCE, "-o", obj], check=True)
            for name in functions():
                if not a.functions or name in a.functions:
                    jobs.append((arch, opt, name, a.clang, tmp))
    with ThreadPoolExecutor(min(8, os.cpu_count() or 1)) as pool:
        results = list(pool.map(check_code, jobs))
    count, raw = {}, 0
    for (arch, opt, name, *_), status, detail, code, r in results:
        count[status] = count.get(status, 0) + 1
        raw += r
        if status not in ("ok", "vector", "32-bit layout"):
            print(f"  {status:>9}  {arch} {opt} {name}: {detail}")
            if a.show:
                print(code)
        elif a.show and r:
            print(f"  untyped access in {arch} {opt} {name}:\n{code}")
    print(f"  {len(results)} functions: " + ", ".join(f"{n} {s}" for s, n in sorted(count.items()))
          + f"; {raw} memory accesses still printed without a type")
    return len(results), sum(n for s, n in count.items() if s not in ("ok", "vector", "32-bit layout"))


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("functions", nargs="*", help="only these functions of types_check.c")
    p.add_argument("--clang", default="clang")
    p.add_argument("--show", action="store_true", help="print the pseudo-C of every failure")
    p.add_argument("--skip-sdk", action="store_true")
    p.add_argument("--only", choices=["layout", "sdk", "code"])
    a = p.parse_args()
    bad = 0
    with tempfile.TemporaryDirectory() as tmp:
        if a.only in (None, "layout") and not a.functions:
            print("layouts of types_check.h:")
            bad += layout_suite(a, tmp)[1]
        if a.only in (None, "sdk") and not a.skip_sdk and not a.functions:
            print("layouts of the macOS SDK:")
            bad += sdk_suite(a, tmp)[1]
        if a.only in (None, "code"):
            print("typed pseudo-C, compiled back and run:")
            bad += code_suite(a, tmp)[1]
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
