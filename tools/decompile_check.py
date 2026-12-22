#!/usr/bin/env python3
"""Check that decompiled code still computes the same thing.

Compiles tools/decompile_check.c for x86-64, x86 and AArch64 as ELF, COFF and
Mach-O objects at -O0, -O1 and -O2, decompiles every function with repX, compiles that pseudo-C next to the
original source, and compares results on edge cases and random inputs.

    cargo build --release -p repx-cli
    python3 tools/decompile_check.py [--clang PATH] [--show] [FUNCTION...]

Functions whose output uses vector intrinsics can't be compiled back; they are
counted separately, never as passes. Exits non-zero on any wrong result.
"""
import argparse, os, re, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "decompile_check.c")
REPX = os.path.join(HERE, "..", "target", "release", "repx")
TARGETS = {
    "x64": "x86_64-linux-gnu", "a64": "aarch64-linux-gnu", "x86": "i386-linux-gnu",
    "win-x64": "x86_64-w64-windows-gnu", "win-a64": "aarch64-w64-windows-gnu", "win-x86": "i686-w64-windows-gnu",
    "mac-x64": "x86_64-apple-macos11", "mac-a64": "arm64-apple-macos11",
}
FLAGS = ["-w", "-fwrapv", "-fno-strict-aliasing", "-Wno-int-conversion", "-Wno-incompatible-pointer-types"]
DRIVER = """
typedef signed char i8; typedef short i16; typedef unsigned short u16;
static u64 mulhi_u64(u64 a, u64 b) { return (unsigned __int128)a * b >> 64; }
static u64 mulhi_i64(i64 a, i64 b) { return (__int128)a * b >> 64; }
static u32 mulhi_u32(u32 a, u32 b) { return (u64)a * b >> 32; }
static u32 mulhi_i32(i32 a, i32 b) { return (i64)a * b >> 32; }
%(code)s
extern int printf(const char *, ...);
static u64 seed = 88172645463325252ull;
static u64 rnd(void) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return seed; }
static const u64 edge[] = {0, 1, 2, 3, 5, 7, 9, 10, 11, 19, 20, 50, 63, 0x78, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0x7fffffff,
  0x80000000, 0xffffffff, 0x100000000, 0x7fffffffffffffff, 0x8000000000000000, -1, -2, -5, -50, -51, -128};
#define N (sizeof edge / sizeof *edge)
int main(void) {
  for (u64 i = 0; i < N * N * 4 + 20000; i++) {
    u64 v[3] = {edge[i %% N], edge[i / N %% N], edge[i / 7 %% N]};
    if (i >= N * N * 4) for (int k = 0; k < 3; k++) v[k] = rnd() >> (rnd() & 63);
    %(ret)s want = %(name)s(%(args)s), got = d_%(name)s(%(args)s);
    if (want != got) { printf("(%%lld, %%lld, %%lld) want %%lld got %%lld\\n", v[0], v[1], v[2], (i64)want, (i64)got); return 1; }
  }
  return 0;
}
"""

def functions():
    out = {}
    for m in re.finditer(r"^F (\w+) (t_\w+)\(([^)]*)\)", open(SRC).read(), re.M):
        out[m[2]] = (m[1], [p.split()[0] for p in m[3].split(",")])
    return out

def check(job):
    arch, opt, name, (ret, params), clang, tmp = job
    obj = os.path.join(tmp, f"{arch}.{opt}.o")
    r = subprocess.run([REPX, "decompile", obj, "--func", name], capture_output=True, text=True)
    code = r.stdout
    if r.returncode or not code:
        return job, "error", r.stderr.strip() or "no output", code
    body = re.sub(rf"^(\w+ ){name}\(", rf"\1d_{name}(", code, count=1, flags=re.M)
    args = ", ".join(f"({t})v[{i}]" for i, t in enumerate(params))
    base = os.path.join(tmp, f"{arch}.{opt}.{name}")
    with open(base + ".c", "w") as f:
        f.write(f'#include "{SRC}"\n' + DRIVER % {"code": body, "ret": ret, "name": name, "args": args})
    c = subprocess.run([clang, "-O1", *FLAGS, base + ".c", "-o", base + ".bin"], capture_output=True, text=True)
    if c.returncode:
        vector = re.search(r"__\w+|v128|f64|f32|vregs", body)
        return job, "vector" if vector else "invalid C", c.stderr.split("error:", 1)[-1].splitlines()[0], code
    try:
        x = subprocess.run([base + ".bin"], capture_output=True, text=True, timeout=20)
    except subprocess.TimeoutExpired:
        return job, "wrong", "does not terminate", code
    return job, "ok" if x.returncode == 0 else "wrong", x.stdout.strip() or f"crashed ({x.returncode})", code

def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("functions", nargs="*")
    p.add_argument("--clang", default="clang")
    p.add_argument("--show", action="store_true", help="print the pseudo-C of every failure")
    a = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        jobs = []
        for arch, target in TARGETS.items():
            for opt in ("O0", "O1", "O2"):
                subprocess.run([a.clang, "-target", target, f"-{opt}", "-w", "-fno-stack-protector", "-c", SRC, "-o", os.path.join(tmp, f"{arch}.{opt}.o")], check=True)
                for name, sig in functions().items():
                    wide = any("64" in t for t in [sig[0], *sig[1]])
                    # On x86, 64-bit values travel in register pairs and
                    # addresses are too short for the host running the check.
                    if (arch.endswith("x86") and (wide or name == "t_table")) or (a.functions and name not in a.functions):
                        continue
                    jobs.append((arch, opt, name, sig, a.clang, tmp))
        with ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
            results = list(pool.map(check, jobs))
    count = {}
    for (arch, opt, name, *_), status, detail, code in results:
        count[status] = count.get(status, 0) + 1
        if status not in ("ok", "vector"):
            print(f"{status:>9}  {arch} {opt} {name}: {detail}")
            if a.show:
                print(code)
    print(f"{len(results)} functions:", ", ".join(f"{n} {s}" for s, n in sorted(count.items())))
    sys.exit(any(s not in ("ok", "vector") for s in count))

if __name__ == "__main__":
    main()
