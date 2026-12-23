#!/usr/bin/env python3
"""Programs for the p-code emulator's checks, with Ghidra's p-code for them.

Compiles the pure functions of tools/decompile_check.c for each CPU below,
links each set into a small static ELF program, and has Ghidra's own SLEIGH
translate its code (target/ghidra-oracle/pcode_dump). The expected results
come from the same C compiled for and run on this computer, on the edge
cases and seeded random inputs tools/emulate_check.py uses: the functions
are pure, so every CPU must give the same answers.

Writes crates/repx-core/tests/fixtures/pemu/:
  cases.txt.xz               "sig name ret params..." for each function, then
                             "name arg... = result : bits", from the real CPU
  <cpu>.elf                  the linked program (its code and data)
  <cpu>.pcode.xz             Ghidra's p-code for each of its functions
  <cpu>.ghidra.xz            each call's result in Ghidra's own C++ emulator
                             (tools/ghidra_oracle/emulate_dump.cc), set up as
                             repX sets it up (examples/pemu_calls.rs)
  lang/<language>.txt.xz     the language as Ghidra loads it (lang_dump)
and third_party/ghidra/pemu/<language>.lang.xz for languages repX has no
SLEIGH tables for.

    GHIDRA=/path/to/ghidra_12.0.3_PUBLIC python3 tools/make_pemu_programs.py

Needs LLVM's clang and llvm-objcopy (LLVM=/opt/homebrew/opt/llvm/bin), and
rustup's rust-lld. Called by tools/make_pemu_fixtures.sh.
"""
import lzma, os, re, subprocess, sys, tempfile

import decompile_check as d

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.join(HERE, "..")
FIX = os.path.join(ROOT, "crates", "repx-core", "tests", "fixtures", "pemu")
THIRD = os.path.join(ROOT, "third_party", "ghidra", "pemu")
LLVM = os.environ.get("LLVM", "/opt/homebrew/opt/llvm/bin")
ORACLE = os.environ.get("ORACLE", os.path.join(ROOT, "target", "ghidra-oracle"))
OUT = os.path.join(ROOT, "target", "pemu-oracle")

# name: (clang target and flags, Ghidra language, only 32-bit types)
CPUS = {
    "x64-O2": (["--target=x86_64-linux-gnu", "-O2"], "x86:LE:64:default", False),
    "x64-O0": (["--target=x86_64-linux-gnu", "-O0"], "x86:LE:64:default", False),
    "a64-O2": (["--target=aarch64-linux-gnu", "-O2"], "AARCH64:LE:64:v8A", False),
    "a64-O0": (["--target=aarch64-linux-gnu", "-O0"], "AARCH64:LE:64:v8A", False),
    "x86-O2": (["--target=i386-linux-gnu", "-O2"], "x86:LE:32:default", True),
    "arm-O2": (["--target=armv7a-linux-gnueabihf", "-marm", "-mcpu=cortex-a15", "-O2"], "ARM:LE:32:v8", True),
    "thumb-O2": (["--target=thumbv7a-linux-gnueabihf", "-mthumb", "-mcpu=cortex-a15", "-O2"], "ARM:LE:32:v8T", True),
    "mips-O2": (["--target=mips-linux-gnu", "-mno-abicalls", "-O2"], "MIPS:BE:32:default", True),
    "mips64el-O2": (["--target=mips64el-linux-gnuabi64", "-mno-abicalls", "-O2"], "MIPS:LE:64:default", False),
    "rv64-O2": (["--target=riscv64-linux-gnu", "-march=rv64gc", "-mno-relax", "-O2"], "RISCV:LE:64:default", False),
    "ppc-O2": (["--target=powerpc-linux-gnu", "-O2"], "PowerPC:BE:32:default", True),
    "ppc64le-O2": (["--target=powerpc64le-linux-gnu", "-O2"], "PowerPC:LE:64:A2ALT", False),
}
# Languages repX has no SLEIGH tables for: their descriptions are built in.
BUILTIN = {"x86:LE:64:default", "x86:LE:32:default", "AARCH64:LE:64:v8A"}
FLAGS = ["-w", "-fwrapv", "-fno-strict-aliasing", "-fno-pic", "-ffreestanding",
         "-fno-stack-protector", "-fno-asynchronous-unwind-tables", "-fno-ident"]
GEN = """
extern int printf(const char *, ...);
static u64 seed = 88172645463325252ull;
static u64 rnd(void) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return seed; }
static const u64 edge[] = {0, 1, 2, 5, 9, 10, 11, 20, 50, 63, 0x78, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0x7fffffff,
  0x80000000, 0xffffffff, 0x100000000, 0x7fffffffffffffff, 0x8000000000000000, -1, -2, -51, -128};
#define N (sizeof edge / sizeof *edge)
int main(void) {
  for (int i = 0; i < 200; i++) {
    u64 v[3] = {edge[i %% N], edge[(i / N * 7 + i) %% N], edge[(i * 5) %% N]};
    if (i >= 100) for (int k = 0; k < 3; k++) v[k] = rnd() >> (rnd() & 63);
%s  }
}
"""

def run(*a, **k):
    return subprocess.run(list(a), check=True, capture_output=True, text=True, **k).stdout

def xz(path, data):
    with open(path, "wb") as f:
        f.write(lzma.compress(data.encode(), preset=9 | lzma.PRESET_EXTREME))

def lld():
    rustc = run("rustup", "which", "rustc").strip()
    host = re.search(r"host: (\S+)", run(rustc, "-vV"))[1]
    return os.path.join(os.path.dirname(rustc), "..", "lib", "rustlib", host, "bin", "rust-lld")

def cases(tmp):
    """Every function on every input, computed by this computer."""
    calls = ""
    for n, (ret, params) in d.functions().items():
        args = ", ".join(f"({t})v[{i}]" for i, t in enumerate(params))
        shown = ", ".join(f"(i64)({t})v[{i}]" for i, t in enumerate(params))
        calls += f'    printf("{n}{" %lld" * len(params)} = %lld : {64 if "64" in ret else 32}\\n", {shown}, (i64){n}({args}));\n'
    src, exe = os.path.join(tmp, "gen.c"), os.path.join(tmp, "gen")
    open(src, "w").write(f'#include "{d.SRC}"\n' + GEN % calls)
    subprocess.run([os.path.join(LLVM, "clang"), "-O1", *d.FLAGS, src, "-o", exe], check=True)
    sigs = "".join(f"sig {n} {ret} {' '.join(ps)}\n" for n, (ret, ps) in d.functions().items())
    return sigs + run(exe)

def main():
    ghidra = os.environ.get("GHIDRA") or sys.exit("set GHIDRA to a Ghidra release folder")
    os.makedirs(os.path.join(FIX, "lang"), exist_ok=True)
    os.makedirs(THIRD, exist_ok=True)
    os.makedirs(OUT, exist_ok=True)
    ld = lld()
    with tempfile.TemporaryDirectory() as tmp:
        xz(os.path.join(FIX, "cases.txt.xz"), cases(tmp))
        langs = set()
        for name, (target, lang, _) in CPUS.items():
            obj, elf, text = (os.path.join(tmp, name + x) for x in (".o", ".elf", ".text"))
            subprocess.run([os.path.join(LLVM, "clang"), *target, *FLAGS, "-c", d.SRC, "-o", obj], check=True)
            # 32-bit targets call runtime helpers for 64-bit division; those
            # functions aren't checked there, so the calls may stay unresolved.
            subprocess.run([ld, "-flavor", "gnu", "-static", "-e", "t_arith", "--build-id=none",
                            "--unresolved-symbols=ignore-all", "-o", elf, obj], check=True)
            heads = run(os.path.join(LLVM, "llvm-objdump"), "-h", elf)
            m = re.search(r"\.text\s+([0-9a-f]+)\s+([0-9a-f]+)", heads)
            base = int(m[2], 16)
            subprocess.run([os.path.join(LLVM, "llvm-objcopy"), "-O", "binary", "--only-section=.text", elf, text], check=True)
            code = open(text, "rb").read()
            # Each function from its own start, so padding between functions
            # can't throw the reference's decoding out of step; and only its
            # code, where the ARM mapping symbols ($a, $t, $d) mark data.
            nm = os.path.join(LLVM, "llvm-nm")
            data = sorted(int(l.split()[0], 16) for l in run(nm, "--special-syms", "-n", elf).splitlines()
                          if l.split()[-1].startswith("$d"))
            marks = sorted(int(l.split()[0], 16) for l in run(nm, "--special-syms", "-n", elf).splitlines()
                           if re.match(r"\$[atx]", l.split()[-1]))
            dump = ""
            for line in run(nm, "--print-size", "--defined-only", elf).splitlines():
                w = line.split()
                if len(w) != 4 or w[2] not in "tT" or int(w[1], 16) == 0:
                    continue
                at = int(w[0], 16) & ~(1 if lang.startswith("ARM") else 0)
                end = at + int(w[1], 16)
                pieces, start = [], at
                for dstart in [x for x in data if at <= x < end]:
                    pieces.append((start, dstart))
                    nxt = [m for m in marks if dstart < m < end]
                    start = nxt[0] if nxt else end
                pieces.append((start, end))
                for lo, hi in pieces:
                    if hi <= lo:
                        continue
                    piece = os.path.join(tmp, "piece")
                    open(piece, "wb").write(code[lo - base:hi - base])
                    dump += run(os.path.join(ORACLE, "pcode_dump"), ghidra, lang, piece, hex(lo))
            xz(os.path.join(FIX, f"{name}.pcode.xz"), dump)
            with open(elf, "rb") as f, open(os.path.join(FIX, f"{name}.elf"), "wb") as g:
                g.write(f.read())
            langs.add(lang)
            print(f"{name}: {dump.count(chr(10) + '0x') + 1} instructions at 0x{base:x}")
        run("cargo", "build", "-q", "-p", "repx-core", "--example", "pemu_calls", cwd=ROOT)
        calls_exe = os.path.join(ROOT, "target", "debug", "examples", "pemu_calls")
        cases_text = lzma.decompress(open(os.path.join(FIX, "cases.txt.xz"), "rb").read()).decode()
        for name, (target, lang, _) in CPUS.items():
            elf = os.path.join(FIX, f"{name}.elf")
            desc = os.path.join(tmp, "lang.txt")
            open(desc, "w").write(run(os.path.join(OUT, "lang_dump"), ghidra, lang, d.SRC))
            calls = run(calls_exe, elf, lang, desc, input=cases_text)
            flat = os.path.join(tmp, name + ".flat")
            subprocess.run([os.path.join(LLVM, "llvm-objcopy"), "-O", "binary", elf, flat], check=True)
            heads = run(os.path.join(LLVM, "llvm-objdump"), "-h", elf)
            low = min(int(m[1], 16) for m in re.finditer(r"^\s*\d+ \.\S+\s+[0-9a-f]+\s+([0-9a-f]+)", heads, re.M)
                      if int(m[1], 16))
            # Start the image on a page: Ghidra's MemoryImage reads whole
            # words, and one straddling the image's start would read as zero.
            page = low & ~0xfff
            data = open(flat, "rb").read()
            open(flat, "wb").write(bytes(low - page) + data)
            out = run(os.path.join(OUT, "emulate_dump"), ghidra, lang, flat, hex(page), input=calls)
            xz(os.path.join(FIX, f"{name}.ghidra.xz"), out)
            errors = sum(1 for l in out.splitlines() if " = error" in l or l.endswith(" = limit"))
            print(f"{name}: Ghidra's emulator ran {out.count(chr(10))} calls, {errors} failed")
        for lang in sorted(langs):
            desc = run(os.path.join(OUT, "lang_dump"), ghidra, lang, d.SRC)
            safe = lang.replace(":", "_")
            xz(os.path.join(FIX, "lang", f"{safe}.txt.xz"), desc)
            if lang in BUILTIN:
                xz(os.path.join(THIRD, f"{safe}.lang.xz"), desc)

if __name__ == "__main__":
    main()
