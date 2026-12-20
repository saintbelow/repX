#!/usr/bin/env python3
"""Time repX's debugger against LLDB on the same program, on macOS.

Both drive Apple's debugserver, so the difference is the debugger itself. Runs
alternate, and the median of each operation is reported in microseconds.

    cargo build --release -p repx-debug --example bench
    python3 tools/debug_bench.py [ROUNDS]
"""
import os, statistics, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.join(HERE, "..", "target", "release", "examples", "bench")
PROGRAM = """
volatile int sink;
__attribute__((noinline)) void tick(int n) { for (int i = 0; i < 8; i++) sink += n * i; }
int main(void) { for (int i = 0; i < 100000; i++) tick(i); return 0; }
"""
LLDB = '''
import lldb, time
def run(dbg, path):
    dbg.SetAsync(False)
    us = lambda t, n: (time.perf_counter() - t) * 1e6 / n
    target = dbg.CreateTarget(path)
    main = target.BreakpointCreateByName("main")
    t = time.perf_counter()
    p = target.LaunchSimple(None, None, None)
    print("R launch", us(t, 1))
    target.BreakpointDelete(main.GetID())
    tick = target.BreakpointCreateByName("tick")
    regs = lambda: [r.GetValueAsUnsigned() for r in p.GetSelectedThread().GetFrameAtIndex(0).GetRegisters().GetValueAtIndex(0)]
    p.Continue()
    t = time.perf_counter()
    for _ in range(500): p.Continue()
    print("R breakpoint", us(t, 500))
    assert p.GetSelectedThread().GetFrameAtIndex(0).GetFunctionName() == "tick"
    target.BreakpointDelete(tick.GetID())
    t = time.perf_counter()
    for _ in range(1000):
        p.GetSelectedThread().StepInstruction(False); regs()
    print("R step", us(t, 1000))
    p.Kill()
'''

def numbers(text, prefix=""):
    out = {}
    for l in text.splitlines():
        if l.startswith(prefix):
            w = l[len(prefix):].split()
            if len(w) == 2:
                out[w[0]] = float(w[1])
    return out

def main():
    rounds = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    results = {"repX": [], "LLDB": []}
    with tempfile.TemporaryDirectory() as tmp:
        src, exe, script = (os.path.join(tmp, n) for n in ("b.c", "b", "bench_lldb.py"))
        open(src, "w").write(PROGRAM)
        open(script, "w").write(LLDB)
        subprocess.run(["cc", "-O1", src, "-o", exe], check=True)
        for _ in range(rounds):
            r = subprocess.run([BENCH, exe], capture_output=True, text=True, timeout=120)
            results["repX"].append(numbers(r.stdout) or sys.exit(r.stderr))
            r = subprocess.run(["lldb", "-b", "-o", f"command script import {script}", "-o", f"script bench_lldb.run(lldb.debugger, {exe!r})"], capture_output=True, text=True, timeout=300)
            results["LLDB"].append(numbers(r.stdout, "R ") or sys.exit(r.stdout + r.stderr))
    print(f"median of {rounds} alternating rounds, microseconds")
    for op in results["repX"][0]:
        row = [f"{op:14}"]
        for who, runs in results.items():
            v = [x[op] for x in runs if op in x]
            row.append(f"{who} {statistics.median(v):>10,.1f} ({min(v):,.1f} to {max(v):,.1f})" if v else f"{who} not available")
        print("  ".join(row))

if __name__ == "__main__":
    main()
