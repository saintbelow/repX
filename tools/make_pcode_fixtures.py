#!/usr/bin/env python3
"""Make the p-code corpora tests/pcode.rs checks repX against Ghidra with.

    GHIDRA=/path/to/ghidra_12.0.3_PUBLIC python3 tools/make_pcode_fixtures.py [language id ...]

For each SLEIGH language variant repX embeds (or those named):

  * a stream of instructions made from the language's own patterns
    (examples/sleigh_corpus.rs), and, where LLVM targets the CPU, the code
    of the objects in tests/fixtures/cpus;
  * each translated by Ghidra's own SLEIGH (target/sleigh-ref/sleigh_dump,
    built by tools/sleigh_reference.sh from the vendored specifications),
    and the output kept, compressed with xz.

Instances Ghidra itself crashes on are left out of the stream and the
stream is made again. Writes crates/repx-core/tests/fixtures/pcode/
<id>.<corpus>.bin and .dump.xz. Development only: the tests run offline.
"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(HERE, "crates/repx-core/tests/fixtures/pcode")
REF = os.path.join(HERE, "target/sleigh-ref")
DUMP = os.path.join(REF, "sleigh_dump")
EX = os.path.join(HERE, "target/debug/examples")
CPUS = os.path.join(HERE, "crates/repx-core/tests/fixtures/cpus")
LLVM = os.environ.get("LLVM", "/opt/homebrew/opt/llvm/bin")
BASE = 0x1000

# The LLVM-built objects of tests/fixtures/cpus, by language.
LLVM_OBJECTS = {
    "MIPS:BE:32:default": "mips",
    "MIPS:LE:32:default": "mipsel",
    "MIPS:BE:64:default": "mips64",
    "MIPS:LE:64:default": "mips64el",
    "ARM:LE:32:v8": "arm",
    "ARM:BE:32:v8": "armeb",
    "ARM:LE:32:v8T": "thumb",
    "ARM:BE:32:v8T": "thumbeb",
    "RISCV:LE:32:default": "rv32",
    "RISCV:LE:64:default": "rv64",
    "PowerPC:BE:32:default": "ppc",
    "PowerPC:LE:32:default": "ppcle",
    "PowerPC:BE:64:default": "ppc64",
    "PowerPC:LE:64:default": "ppc64le",
    "sparc:BE:32:default": "sparc",
    "sparc:BE:64:default": "sparcv9",
    "TI_MSP430:LE:16:default": "msp430",
    "Hexagon:LE:32:default": "hexagon",
    "eBPF:LE:64:default": "bpfel",
    "eBPF:BE:64:default": "bpfeb",
    "Loongarch:LE:32:ilp32d": "la32",
    "Loongarch:LE:64:lp64d": "la64",
}

# Instances per generated stream: each reaches a constructor no earlier one
# did, as many as there are for the first variant of a specification (at
# most COUNT), fewer for the variants that share it, so the fixtures stay
# small.
COUNT = int(os.environ.get("COUNT", "1500"))
SHARED_COUNT = int(os.environ.get("SHARED_COUNT", "150"))


def stem(lang):
    return re.sub(r"[^A-Za-z0-9._-]", "_", lang)


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, **kw)


def reference(lang, path):
    """Ghidra's dump of a raw file, and whether it finished."""
    p = run([DUMP, REF, lang, path, hex(BASE)], text=True)
    return p.stdout, p.returncode == 0


def crash_offset(out, ws):
    """The byte offset of the instruction Ghidra crashed on: the one
    after the last it printed."""
    last = None
    for line in out.splitlines():
        m = re.match(r"^0x([0-9a-f]+) (\d+) ", line)
        if m:
            last = (int(m.group(1), 16), int(m.group(2)))
    if last is None:
        return 0
    unit = last[0] + (last[1] + ws - 1) // ws
    return (unit - BASE) * ws


def generated(lang, count, ws):
    path = os.path.join(OUT, f"{stem(lang)}.gen.bin")
    skip = []
    for _ in range(200):
        args = [os.path.join(EX, "sleigh_corpus"), lang, path, str(count)]
        if skip:
            args.append(",".join(map(str, skip)))
        p = run(args)
        if p.returncode != 0:
            raise SystemExit(f"{lang}: {p.stderr.decode()}")
        out, ok = reference(lang, path)
        if ok:
            os.remove(path + ".map")
            return path, out, skip
        off = crash_offset(out, ws)
        chunks = []
        with open(path + ".map") as f:
            for line in f:
                o, k = line.split()
                chunks.append((int(o), int(k)))
        bad = chunks[0][1]
        for o, k in chunks:
            if o <= off:
                bad = k
        if bad in skip:
            raise SystemExit(f"{lang}: Ghidra crashes at offset {off:#x} again")
        skip.append(bad)
    raise SystemExit(f"{lang}: too many crashes")


def objects(lang):
    name = LLVM_OBJECTS.get(lang)
    if not name:
        return []
    res = []
    for opt in ("O2", "O0"):
        obj = os.path.join(CPUS, f"{name}-{opt}.o")
        path = os.path.join(OUT, f"{stem(lang)}.llvm-{opt}.bin")
        p = run([os.path.join(LLVM, "llvm-objcopy"), "-O", "binary",
                 "--only-section=.text", obj, path])
        if p.returncode != 0:
            raise SystemExit(p.stderr.decode())
        out, ok = reference(lang, path)
        if not ok:
            raise SystemExit(f"{lang}: Ghidra crashes on {obj}")
        res.append((path, out))
    return res


def save(path, out):
    dump = path[: -len(".bin")] + ".dump"
    with open(dump, "w") as f:
        f.write(out)
    subprocess.run(["xz", "-9e", "-f", dump], check=True)
    n = sum(1 for line in out.splitlines() if line.startswith("0x"))
    return n


def ghidra_languages():
    """Every language variant the Ghidra release lists (comments left out),
    for tests/pcode.rs to check repX embeds them all."""
    g = os.environ.get("GHIDRA")
    if not g:
        return
    ids = set()
    procs = os.path.join(g, "Ghidra", "Processors")
    for d, _, files in os.walk(procs):
        for f in files:
            if f.endswith(".ldefs"):
                t = re.sub(r"<!--.*?-->", "", open(os.path.join(d, f)).read(), flags=re.S)
                for m in re.finditer(r"<language\b([^>]*)>", t):
                    i = re.search(r'\bid="([^"]*)"', m.group(1))
                    if i:
                        ids.add(i.group(1))
    with open(os.path.join(OUT, "ghidra-languages.txt"), "w") as f:
        f.write("".join(i + "\n" for i in sorted(ids)))
    print(f"{len(ids)} language variants in {os.path.basename(g)}")


def registers(table):
    """Every language's spaces and registers as Ghidra numbers and names
    them, in one file: "lang <id>" then sleigh_dump --registers' lines."""
    out = []
    for lang, _spec, _ws, _desc in table:
        p = run([DUMP, "--registers", REF, lang], text=True)
        if p.returncode != 0:
            print(f"{lang}: no registers ({p.stderr.strip()})")
            continue
        out.append(f"lang {lang}\n" + p.stdout)
    path = os.path.join(OUT, "registers.txt")
    with open(path, "w") as f:
        f.write("".join(out))
    subprocess.run(["xz", "-9e", "-f", path], check=True)
    print(f"registers of {len(out)} languages")


def main():
    if not os.path.exists(DUMP):
        raise SystemExit("run tools/sleigh_reference.sh first")
    subprocess.run(["cargo", "build", "-q", "-p", "repx-core", "--example",
                    "sleigh_corpus"], cwd=HERE, check=True)
    table = [line.split("\t") for line in run(
        [os.path.join(EX, "sleigh_corpus"), "--list"], text=True).stdout.splitlines()]
    wanted = set(sys.argv[1:])
    os.makedirs(OUT, exist_ok=True)
    ghidra_languages()
    if not wanted:
        registers(table)
    seen = set()
    for lang, spec, ws, _desc in table:
        # Variants of one specification share their patterns.
        count = SHARED_COUNT if spec in seen else COUNT
        seen.add(spec)
        if wanted and lang not in wanted:
            continue
        if int(ws) != 1:
            # Ghidra's C++ SLEIGH checks alignment in words and adds byte
            # lengths to word addresses: no reference for these yet.
            print(f"{lang}: skipped, word-addressed")
            continue
        path, out, skip = generated(lang, count, int(ws))
        n = save(path, out)
        note = f", {len(skip)} left out (Ghidra crashes)" if skip else ""
        print(f"{lang}: {n} generated{note}")
        for path, out in objects(lang):
            print(f"  {os.path.basename(path)}: {save(path, out)}")


if __name__ == "__main__":
    main()
