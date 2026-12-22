#!/usr/bin/env python3
"""Check the emulator against real execution.

Runs the functions of tools/decompile_check.c natively on edge cases and random
inputs, then emulates the same calls from x86-64, x86 and AArch64 objects in
ELF, COFF and Mach-O form, and compares every result.

    cargo build --release -p repx-core --example emulate_check
    python3 tools/emulate_check.py [--clang PATH]
"""
import argparse, os, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

import decompile_check as d

CHECK = os.path.join(d.HERE, "..", "target", "release", "examples", "emulate_check")
GEN = """
extern int printf(const char *, ...);
static u64 seed = 88172645463325252ull;
static u64 rnd(void) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return seed; }
static const u64 edge[] = {0, 1, 2, 5, 9, 10, 11, 20, 50, 63, 0x78, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0x7fffffff,
  0x80000000, 0xffffffff, 0x100000000, 0x7fffffffffffffff, 0x8000000000000000, -1, -2, -51, -128};
#define N (sizeof edge / sizeof *edge)
int main(void) {
  for (int i = 0; i < 260; i++) {
    u64 v[3] = {edge[i %% N], edge[(i / N * 7 + i) %% N], edge[(i * 5) %% N]};
    if (i >= 130) for (int k = 0; k < 3; k++) v[k] = rnd() >> (rnd() & 63);
%s  }
}
"""

def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--clang", default="clang")
    a = p.parse_args()
    fs = d.functions()
    with tempfile.TemporaryDirectory() as tmp:
        calls = ""
        for n, (ret, params) in fs.items():
            args = ", ".join(f"({t})v[{i}]" for i, t in enumerate(params))
            shown = ", ".join(f"(i64)({t})v[{i}]" for i, t in enumerate(params))
            calls += f'    printf("{n}{" %lld" * len(params)} = %lld : {64 if "64" in ret else 32}\\n", {shown}, (i64){n}({args}));\n'
        src, exe = os.path.join(tmp, "gen.c"), os.path.join(tmp, "gen")
        open(src, "w").write(f'#include "{d.SRC}"\n' + GEN % calls)
        subprocess.run([a.clang, "-O1", *d.FLAGS, src, "-o", exe], check=True)
        cases = subprocess.run([exe], capture_output=True, text=True, check=True).stdout
        # 64-bit values take two stack slots on x86; leave those out there.
        narrow = {n for n, (r, ps) in fs.items() if not any("64" in t for t in [r, *ps])}
        small = "".join(l + "\n" for l in cases.splitlines() if l.split(" ")[0] in narrow)

        def job(j):
            arch, target, opt = j
            obj = os.path.join(tmp, f"{arch}.{opt}.o")
            subprocess.run([a.clang, "-target", target, f"-{opt}", "-w", "-fno-stack-protector", "-c", d.SRC, "-o", obj], check=True)
            r = subprocess.run([CHECK, obj], input=small if arch.endswith("x86") else cases, capture_output=True, text=True)
            return r.returncode, r.stdout.replace(tmp + os.sep, "") + r.stderr[-400:]

        jobs = [(x, t, o) for x, t in d.TARGETS.items() for o in ("O0", "O1", "O2")]
        with ThreadPoolExecutor(min(4, os.cpu_count() or 1)) as pool:
            results = list(pool.map(job, jobs))
    for _, text in results:
        print(text, end="")
    sys.exit(any(rc for rc, _ in results))

if __name__ == "__main__":
    main()
