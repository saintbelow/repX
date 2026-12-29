#!/usr/bin/env python3
"""Make the fixtures repX's port of Ghidra's decompiler is tested against,
from a Ghidra release and the reference tools built by tools/ghidra_oracle.sh
(development only; tests read the committed fixtures, offline).

    GHIDRA=/path/to/ghidra_12.0.3_PUBLIC python3 tools/decomp_fixtures.py

It writes, all from Ghidra itself:
  third_party/ghidra/decompiler/datatests/*.xml   Ghidra's decompiler
      regression tests, unchanged.
  third_party/ghidra/decompiler/languages/...      the .ldefs, .pspec and
      .cspec files of the languages those tests use, unchanged.
  crates/repx-decomp/tests/ghidra/<test>.out      what Ghidra prints for the
      test's script (what the test's patterns are matched against).
  crates/repx-decomp/tests/ghidra/ref.xz          in one xz file, sections
      "== pcode <test>": the raw p-code of every instruction the test's
      functions reach, as Ghidra's SLEIGH gives it; and "== lang <arch>": the
      spaces, registers and user operations of each language, as the
      decompiler sees them; and "== firstpass <test>": the test's script run
      with only Ghidra's "firstpass" action group (flow and heritage) and
      each "print C" replaced by "print raw", the p-code at that stage; and
      "== stage <action>@<n> <test>": the same with Ghidra's whole
      "decompile" action tree broken off the n-th time it gets past the
      named action (tools/ghidra_oracle/decomp_stage.cc), for each of
      STAGES.
      (Flag computations make x86 p-code long, and it compresses about 90
      times.)
  crates/repx-decomp/tests/ghidra/opbehavior.xz  what Ghidra's integer
      p-code operations give for many sizes and inputs
      (tools/ghidra_oracle/opbehave_ref.cc).
Tests whose language Ghidra itself can't load (Toy) are listed in
crates/repx-decomp/tests/ghidra/skipped.txt, as Ghidra's runner skips them.
"""
import lzma
import os
import re
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GHIDRA = os.environ.get("GHIDRA")
if not GHIDRA:
    sys.exit("set GHIDRA to a Ghidra release folder")
ORACLE = os.environ.get("ORACLE", os.path.join(HERE, "target", "ghidra-oracle"))
CPP = os.path.join(ORACLE, "cpp")
TESTS = os.path.join(GHIDRA, "Ghidra/Features/Decompiler/src/decompile/datatests")
VENDOR = os.path.join(HERE, "third_party/ghidra/decompiler")
OUT = os.path.join(HERE, "crates/repx-decomp/tests/ghidra")
BUILD = os.path.join(HERE, "target", "decomp-ref")


def build():
    os.makedirs(BUILD, exist_ok=True)
    exe = os.path.join(BUILD, "decomp_ref")
    subprocess.check_call([
        "clang++", "-arch", "x86_64", "-O2", "-std=c++11", "-w", "-I" + CPP,
        "-o", exe, os.path.join(HERE, "tools/ghidra_oracle/decomp_ref.cc"),
        "-Wl,-force_load," + os.path.join(CPP, "libdecomp.a"), "-lz"])
    return exe


# Points inside the main loop the port is compared with Ghidra at.
STAGES = ["activeparam@1", "oppool1@1"]


def build_stage():
    exe = os.path.join(BUILD, "decomp_stage")
    subprocess.check_call([
        "clang++", "-arch", "x86_64", "-O2", "-std=c++11", "-w", "-I" + CPP,
        "-o", exe, os.path.join(HERE, "tools/ghidra_oracle/decomp_stage.cc"),
        "-Wl,-force_load," + os.path.join(CPP, "libdecomp.a"), "-lz"])
    return exe


def stage(exe, test, action):
    r = subprocess.run([exe, GHIDRA, test, action], capture_output=True, timeout=600)
    if r.returncode != 0:
        sys.exit("decomp_stage %s %s failed" % (test, action))
    out = r.stdout.decode("utf-8", errors="replace")
    out = out.split("\n", 1)[1] if "\n" in out else ""   # drop "# members:"
    if out and not out.endswith("\n"):
        out += "\n"
    return out


def build_behave():
    exe = os.path.join(BUILD, "opbehave_ref")
    subprocess.check_call([
        "clang++", "-arch", "x86_64", "-O2", "-std=c++11", "-w", "-I" + CPP,
        "-o", exe, os.path.join(HERE, "tools/ghidra_oracle/opbehave_ref.cc"),
        "-Wl,-force_load," + os.path.join(CPP, "libdecomp.a"), "-lz"])
    return subprocess.check_output([exe])


def ref(exe, mode, test, *extra):
    r = subprocess.run([exe, mode, GHIDRA, test] + list(extra), capture_output=True, timeout=600)
    if r.returncode != 0:
        err = r.stderr.decode(errors="replace").strip()
        if err.startswith("init:"):
            return None
        sys.exit("decomp_ref %s %s failed: %s" % (mode, test, err))
    out = r.stdout.decode("utf-8", errors="replace")
    # Sections are packed one after another: end each with a newline (only
    # a failed script's console messages lack one).
    if out and not out.endswith("\n"):
        out += "\n"
    return out


def language_files(arch):
    """The ldefs, pspec and cspec behind an arch string like
    x86:LE:64:default:gcc."""
    parts = arch.split(":")
    lang, compiler = ":".join(parts[:4]), parts[4]
    procs = os.path.join(GHIDRA, "Ghidra/Processors")
    for proc in sorted(os.listdir(procs)):
        d = os.path.join(procs, proc, "data/languages")
        if not os.path.isdir(d):
            continue
        for f in sorted(os.listdir(d)):
            if not f.endswith(".ldefs"):
                continue
            text = open(os.path.join(d, f), encoding="utf-8").read()
            for m in re.finditer(r"<language\b(.*?)</language>", text, re.S):
                body = m.group(1)
                if 'id="%s"' % lang not in body:
                    continue
                pspec = re.search(r'processorspec="([^"]+)"', body).group(1)
                # As LanguageDescription::getCompiler: the id asked for,
                # else "default", else the first.
                tags = re.findall(r"<compiler\b[^>]*>", body)
                ids = [re.search(r'\bid="([^"]+)"', t).group(1) for t in tags]
                pick = ids.index(compiler) if compiler in ids else (
                    ids.index("default") if "default" in ids else 0)
                cspec = re.search(r'spec="([^"]+)"', tags[pick]).group(1)
                return proc, d, [f, pspec, cspec]
    sys.exit("no language " + lang)


def main():
    exe = build()
    stage_exe = build_stage()
    for d in (os.path.join(VENDOR, "datatests"), OUT):
        os.makedirs(d, exist_ok=True)
    langs = {}
    packed = []
    skipped = []
    names = sorted(f for f in os.listdir(TESTS) if f.endswith(".xml"))
    for f in names:
        src = os.path.join(TESTS, f)
        shutil.copyfile(src, os.path.join(VENDOR, "datatests", f))
        base = f[:-4]
        out = ref(exe, "run", src)
        if out is None:
            skipped.append(base)
            continue
        with open(os.path.join(OUT, base + ".out"), "w") as o:
            o.write(out)
        packed.append("== pcode %s\n%s" % (base, ref(exe, "pcode", src)))
        packed.append("== firstpass %s\n%s" % (base, ref(exe, "raw", src, "firstpass")))
        for st in STAGES:
            packed.append("== stage %s %s\n%s" % (st, base, stage(stage_exe, src, st)))
        arch = re.search(r'<binaryimage\s+arch="([^"]+)"', open(src).read()).group(1)
        lang = ref(exe, "lang", src)
        if arch in langs and langs[arch] != lang:
            print("note: %s describes %s differently; keeping the first" % (f, arch))
        langs.setdefault(arch, lang)
    for arch, lang in sorted(langs.items()):
        packed.append("== lang %s\n%s" % (arch, lang))
    data = "".join(packed).encode()
    with open(os.path.join(OUT, "ref.xz"), "wb") as o:
        o.write(lzma.compress(data, format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64,
                              preset=9 | lzma.PRESET_EXTREME))
    # Integer p-code semantics (opbehavior.cc), evaluated by Ghidra.
    with open(os.path.join(OUT, "opbehavior.xz"), "wb") as o:
        o.write(lzma.compress(build_behave(), format=lzma.FORMAT_XZ, check=lzma.CHECK_CRC64,
                              preset=9 | lzma.PRESET_EXTREME))
    with open(os.path.join(OUT, "skipped.txt"), "w") as o:
        o.write("".join(x + "\n" for x in skipped))
    for arch in sorted(langs):
        proc, d, files = language_files(arch)
        dest = os.path.join(VENDOR, "languages", proc)
        os.makedirs(dest, exist_ok=True)
        for x in files:
            shutil.copyfile(os.path.join(d, x), os.path.join(dest, x))
    print("%d datatests, %d languages" % (len(names), len(langs)))


if __name__ == "__main__":
    main()
