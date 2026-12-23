#!/usr/bin/env python3
"""Make repX's demangling corpora: real symbols, each with LLVM's reading.

    python3 tools/make_demangle_corpus.py [--llvm /opt/homebrew/opt/llvm/bin]

Compiles tools/corpus/*.cpp and *.rs, takes symbols from them and from LLVM's
own C++ libraries, and writes crates/repx-core/tests/fixtures/demangle/*.txt:
one "mangled<TAB>demangled" line per symbol, as llvm-cxxfilt (Itanium, Rust)
or llvm-undname (Microsoft) read it. repX's demanglers must agree exactly.
"""
import os, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LLVM = sys.argv[sys.argv.index("--llvm") + 1] if "--llvm" in sys.argv else "/opt/homebrew/opt/llvm/bin"
SRC = os.path.join(ROOT, "tools", "corpus")
OUT = os.path.join(ROOT, "crates", "repx-core", "tests", "fixtures", "demangle")
tool = lambda n: os.path.join(LLVM, n)

def run(*args, data=None):
    return subprocess.run(args, input=data, capture_output=True, text=True, check=True).stdout

def names(path):
    """Every defined or used symbol, without the extra underscore Mach-O adds."""
    out = set()
    for line in run(tool("llvm-nm"), "-j", "--no-sort", path).splitlines():
        n = line.strip()
        if path.endswith((".o", "")) and n.startswith("__") and not n.startswith("___"):
            n = n[1:]
        out.add(n)
    return out

def read(cmd, symbols):
    """The tool's reading of each symbol, one per line, in order."""
    got = run(*cmd, data="\n".join(symbols) + "\n").splitlines()
    assert len(got) == len(symbols), (cmd, len(got), len(symbols))
    return got

def keep(name, rows):
    os.makedirs(OUT, exist_ok=True)
    rows = sorted(set(r for r in rows if r[0] != r[1] and "\t" not in r[0] + r[1]))
    with open(os.path.join(OUT, name), "w") as f:
        f.write("".join(f"{a}\t{b}\n" for a, b in rows))
    print(f"{name}: {len(rows)} symbols")

def main():
    tmp = tempfile.mkdtemp()
    # Itanium: our corpus at -O0 and -O2, libc++, and every 150th of LLVM's own.
    syms = set()
    for opt in ("-O0", "-O2"):
        o = os.path.join(tmp, f"it{opt}.o")
        run(tool("clang++"), "-std=c++20", opt, "-c", os.path.join(SRC, "itanium.cpp"), "-o", o)
        syms |= names(o)
    lib = os.path.join(os.path.dirname(LLVM), "lib")
    for f in ("c++/libc++.1.dylib", "libLLVM.dylib", "libclang-cpp.dylib"):
        p = os.path.join(lib, f)
        if os.path.exists(p):
            all_ = sorted(n for n in names(p) if n.startswith("_Z") and len(n) <= 360)
            syms |= set(all_ if "c++" in f else all_[::150])
    it = sorted(n for n in syms if n.startswith("_Z"))
    keep("itanium.txt", zip(it, read([tool("llvm-cxxfilt")], it)))
    # Microsoft: 64-bit and 32-bit objects.
    ms = set()
    for target in ("x86_64-pc-windows-msvc", "i686-pc-windows-msvc"):
        o = os.path.join(tmp, f"{target}.obj")
        run(tool("clang++"), f"--target={target}", "-std=c++20", "-O1", "-c", os.path.join(SRC, "msvc.cpp"), "-o", o)
        ms |= {n for n in names(o) if n.startswith("?")}
    ms = sorted(ms)
    keep("msvc.txt", zip(ms, undname(ms)))
    # Rust: v0 symbols, read by llvm-cxxfilt.
    rs = set()
    exe = os.path.join(tmp, "rv0")
    run("rustc", "-O", "-C", "symbol-mangling-version=v0", "--edition", "2021", os.path.join(SRC, "rust_v0.rs"), "-o", exe)
    rs |= {n for n in names(exe) if n.startswith("_R")}
    rs = sorted(rs)
    keep("rust_v0.txt", zip(rs, read([tool("llvm-cxxfilt")], rs)))

def undname(symbols):
    """llvm-undname prints each name, then its reading, then a blank line."""
    out = []
    for s in symbols:
        lines = [l for l in run(tool("llvm-undname"), s).splitlines() if l.strip()]
        out.append(lines[-1] if len(lines) >= 2 and not lines[-1].startswith("error") else s)
    return out

if __name__ == "__main__":
    main()
