// Prints what Ghidra's own C++ OpBehavior objects compute for every p-code
// operation the C++ emulator evaluates, at each size it handles (1 to 8
// bytes; floats of 4 and 8), on edge cases and seeded random inputs. repX's
// Rust port (crates/repx-core/src/pemu/behavior.rs) must agree on every row.
// Built by tools/make_pemu_fixtures.sh against libdecomp.a from a Ghidra
// release (Apache-2.0); a development tool, not part of repX.
//
//     opbehavior_dump > opbehavior.txt
//
// Output: a header per operation and sizes, then one row per evaluation,
// in hex: inputs, then the result exactly as evaluateUnary/evaluateBinary
// returns it, or "e" when Ghidra throws (or the processor traps).
//     @ INT_ADD 4 4
//     ffffffff 1 0
#include "opbehavior.hh"
#include "translate.hh"
#include <csetjmp>
#include <csignal>
#include <cstdio>

using namespace ghidra;
using namespace std;

// A translator that only carries Ghidra's default float formats.
class FloatsOnly : public Translate {
public:
  FloatsOnly(void) { setDefaultFloatFormats(); }
  virtual void initialize(DocumentStorage &store) {}
  virtual const VarnodeData &getRegister(const string &nm) const { throw LowlevelError("none"); }
  virtual string getRegisterName(AddrSpace *base, uintb off, int4 size) const { return ""; }
  virtual string getExactRegisterName(AddrSpace *base, uintb off, int4 size) const { return ""; }
  virtual void getAllRegisters(map<VarnodeData, string> &reglist) const {}
  virtual void getUserOpNames(vector<string> &res) const {}
  virtual int4 instructionLength(const Address &baseaddr) const { return 0; }
  virtual int4 oneInstruction(PcodeEmit &emit, const Address &baseaddr) const { return 0; }
  virtual int4 printAssembly(AssemblyEmit &emit, const Address &baseaddr) const { return 0; }
};

static uint64_t seed = 0x9e3779b97f4a7c15ull;
static uint64_t rnd(void) {
  seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17;
  return seed * 0x2545f4914f6cdd1dull;
}

static sigjmp_buf trap;
static void on_fpe(int) { siglongjmp(trap, 1); }

static vector<OpBehavior *> inst;

static uint64_t mask(int size) { return size >= 8 ? ~0ull : (1ull << (8 * size)) - 1; }

// One evaluation, printed. Integer division can trap (INT64_MIN / -1).
static void row(OpCode op, int out, int in, uint64_t a, uint64_t b, bool unary) {
  if (unary) printf("%llx ", (unsigned long long)a);
  else printf("%llx %llx ", (unsigned long long)a, (unsigned long long)b);
  volatile bool trapped = false;
  uint64_t r = 0;
  bool err = false;
  if (sigsetjmp(trap, 1)) trapped = true;
  else {
    try {
      r = unary ? inst[op]->evaluateUnary(out, in, a) : inst[op]->evaluateBinary(out, in, a, b);
    } catch (LowlevelError &e) {
      err = true;
    }
  }
  if (trapped || err) printf("e\n");
  else printf("%llx\n", (unsigned long long)r);
}

static const uint64_t INTS[] = {
  0, 1, 2, 3, 7, 0x1f, 0x20, 0x3f, 0x40, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff,
  0x7fffffff, 0x80000000, 0xffffffff, 0x100000000ull, 0x7fffffffffffffffull,
  0x8000000000000000ull, 0xfffffffffffffffeull, 0xffffffffffffffffull, 0x123456789abcdef0ull};

static vector<uint64_t> ints(int size, int randoms) {
  vector<uint64_t> v;
  for (uint64_t x : INTS) {
    uint64_t m = x & mask(size);
    if (find(v.begin(), v.end(), m) == v.end()) v.push_back(m);
  }
  for (int i = 0; i < randoms; ++i) v.push_back((rnd() >> (rnd() & 63)) & mask(size));
  return v;
}

static const uint32_t FLOATS[] = {
  0x00000000, 0x80000000, 0x3f800000, 0xbf800000, 0x3f000000, 0xbf000000, 0x3fc00000, 0x40200000,
  0xc0200000, 0x40400000, 0x3eaaaaab, 0x00000001, 0x807fffff, 0x00800000, 0x7f7fffff, 0xff7fffff,
  0x7f800000, 0xff800000, 0x7fc00000, 0xffc00000, 0x7f800001, 0x7fc12345, 0x4f000000, 0xcf000000,
  0x5f000000, 0xdf000000, 0x5f800000, 0x3effffff, 0x4b800000, 0x501502f9};
static const uint64_t DOUBLES[] = {
  0x0000000000000000ull, 0x8000000000000000ull, 0x3ff0000000000000ull, 0xbff0000000000000ull,
  0x3fe0000000000000ull, 0xbfe0000000000000ull, 0x3ff8000000000000ull, 0x4004000000000000ull,
  0xc004000000000000ull, 0x4008000000000000ull, 0x3fd5555555555555ull, 0x0000000000000001ull,
  0x800fffffffffffffull, 0x0010000000000000ull, 0x7fefffffffffffffull, 0xffefffffffffffffull,
  0x7ff0000000000000ull, 0xfff0000000000000ull, 0x7ff8000000000000ull, 0xfff8000000000000ull,
  0x7ff0000000000001ull, 0x7ff8000012345678ull, 0x41e0000000000000ull, 0xc1e0000000000000ull,
  0x43e0000000000000ull, 0xc3e0000000000000ull, 0x43f0000000000000ull, 0x3fdfffffffffffffull,
  0x4340000000000000ull, 0x36a0000000000000ull, 0x380fffffe0000000ull, 0x47efffffe0000000ull,
  0x3810000010000000ull, 0x4202a05f20000000ull};

// A float of `size` bytes: a random encoding, or a random number near 1.
static uint64_t rndfloat(int size) {
  uint64_t r = rnd();
  if (rnd() & 1) return r & mask(size);
  if (size == 4) return (r & 0x807fffff) | ((uint64_t)(127 - 40 + (rnd() % 80)) << 23);
  return (r & 0x800fffffffffffffull) | ((uint64_t)(1023 - 80 + (rnd() % 160)) << 52);
}

static vector<uint64_t> floats(int size, int randoms) {
  vector<uint64_t> v;
  if (size == 4) for (uint32_t x : FLOATS) v.push_back(x);
  else for (uint64_t x : DOUBLES) v.push_back(x);
  for (int i = 0; i < randoms; ++i) v.push_back(rndfloat(size));
  return v;
}

static void header(OpCode op, int out, int in) {
  printf("@ %s %d %d\n", get_opname(op), out, in);
}

static void unary(OpCode op, int out, int in, const vector<uint64_t> &v) {
  header(op, out, in);
  for (uint64_t a : v) row(op, out, in, a, 0, true);
}

static void binary(OpCode op, int out, int in, const vector<uint64_t> &v, int randoms) {
  header(op, out, in);
  for (uint64_t a : v)
    for (uint64_t b : v) row(op, out, in, a, b, false);
  for (int i = 0; i < randoms; ++i) row(op, out, in, v[rnd() % v.size()], v[rnd() % v.size()], false);
}

int main(void) {
  signal(SIGFPE, on_fpe);
  FloatsOnly trans;
  OpBehavior::registerInstructions(inst, &trans);
  printf("# Ghidra 12.0.3 OpBehavior (C++, libdecomp.a, x86-64): tools/ghidra_oracle/opbehavior_dump.cc\n");
  const int SIZES[] = {1, 2, 4, 8};
  const OpCode CMP[] = {CPUI_INT_EQUAL, CPUI_INT_NOTEQUAL, CPUI_INT_SLESS, CPUI_INT_SLESSEQUAL,
                        CPUI_INT_LESS, CPUI_INT_LESSEQUAL, CPUI_INT_CARRY, CPUI_INT_SCARRY,
                        CPUI_INT_SBORROW};
  const OpCode ARITH[] = {CPUI_INT_ADD, CPUI_INT_SUB, CPUI_INT_XOR, CPUI_INT_AND, CPUI_INT_OR,
                          CPUI_INT_MULT, CPUI_INT_DIV, CPUI_INT_SDIV, CPUI_INT_REM, CPUI_INT_SREM};
  for (int s : SIZES) {
    vector<uint64_t> v = ints(s, 6);
    for (OpCode op : CMP) binary(op, 1, s, v, 48);
    for (OpCode op : ARITH) binary(op, s, s, v, 48);
    const OpCode UN[] = {CPUI_COPY, CPUI_INT_2COMP, CPUI_INT_NEGATE, CPUI_POPCOUNT};
    vector<uint64_t> u = ints(s, 40);
    for (OpCode op : UN) unary(op, s, s, u);
    unary(CPUI_LZCOUNT, 1, s, u);
    // Shifts: every amount around the width, and some far past it.
    const OpCode SH[] = {CPUI_INT_LEFT, CPUI_INT_RIGHT, CPUI_INT_SRIGHT};
    for (OpCode op : SH) {
      header(op, s, s);
      for (uint64_t a : v)
        for (uint64_t n : {0, 1, 3, 7, 8, 15, 16, 31, 32, 33, 63, 64, 65, 127, 128, 255, 256})
          row(op, s, s, a, n, false);
      for (int i = 0; i < 24; ++i) row(op, s, s, v[rnd() % v.size()], rnd() & 0x7f, false);
      row(op, s, s, 0x80, 0xffffffffull, false);
      row(op, s, s, 0x80, 0xffffffffffffffffull, false);
    }
    for (int t : SIZES)
      if (t > s) {
        unary(CPUI_INT_ZEXT, t, s, u);
        unary(CPUI_INT_SEXT, t, s, u);
      }
  }
  // Booleans: 0 and 1, and what other values do.
  {
    vector<uint64_t> b = {0, 1, 2, 0xff};
    const OpCode BO[] = {CPUI_BOOL_XOR, CPUI_BOOL_AND, CPUI_BOOL_OR};
    for (OpCode op : BO) binary(op, 1, 1, b, 0);
    unary(CPUI_BOOL_NEGATE, 1, 1, b);
  }
  // PIECE (out, first input) and SUBPIECE (out, in).
  const int PIECES[][2] = {{2, 1}, {3, 1}, {3, 2}, {4, 1}, {4, 2}, {4, 3}, {6, 2}, {8, 1}, {8, 4}, {8, 6}, {8, 7}};
  for (auto &p : PIECES) {
    vector<uint64_t> hi = ints(p[1], 8), lo = ints(p[0] - p[1], 8);
    header(CPUI_PIECE, p[0], p[1]);
    for (uint64_t a : hi)
      for (uint64_t b : lo) row(CPUI_PIECE, p[0], p[1], a, b, false);
  }
  const int SUBS[][2] = {{1, 2}, {1, 4}, {2, 4}, {3, 4}, {1, 8}, {2, 8}, {4, 8}, {7, 8}};
  for (auto &p : SUBS) {
    header(CPUI_SUBPIECE, p[0], p[1]);
    for (uint64_t a : ints(p[1], 8))
      for (uint64_t k = 0; k <= 9; ++k) row(CPUI_SUBPIECE, p[0], p[1], a, k, false);
  }
  // Floats, single and double.
  for (int s : {4, 8}) {
    vector<uint64_t> f = floats(s, 10);
    const OpCode FB[] = {CPUI_FLOAT_EQUAL, CPUI_FLOAT_NOTEQUAL, CPUI_FLOAT_LESS, CPUI_FLOAT_LESSEQUAL};
    for (OpCode op : FB) binary(op, 1, s, f, 64);
    const OpCode FA[] = {CPUI_FLOAT_ADD, CPUI_FLOAT_SUB, CPUI_FLOAT_MULT, CPUI_FLOAT_DIV};
    for (OpCode op : FA) binary(op, s, s, f, 256);
    vector<uint64_t> g = floats(s, 200);
    unary(CPUI_FLOAT_NAN, 1, s, g);
    const OpCode FU[] = {CPUI_FLOAT_NEG, CPUI_FLOAT_ABS, CPUI_FLOAT_SQRT, CPUI_FLOAT_CEIL,
                         CPUI_FLOAT_FLOOR, CPUI_FLOAT_ROUND};
    for (OpCode op : FU) unary(op, s, s, g);
    for (int t : SIZES) unary(CPUI_FLOAT_TRUNC, t, s, g);
    for (int t : SIZES) unary(CPUI_FLOAT_INT2FLOAT, s, t, ints(t, 60));
    unary(CPUI_FLOAT_FLOAT2FLOAT, s == 4 ? 8 : 4, s, g);
  }
  // What the C++ doesn't evaluate.
  unary(CPUI_FLOAT_NEG, 2, 2, {0x3c00});
  unary(CPUI_FLOAT_NEG, 10, 10, {0});
  binary(CPUI_PTRADD, 8, 8, {1}, 0);
  binary(CPUI_INSERT, 8, 8, {1}, 0);
  return 0;
}
