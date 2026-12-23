// What Ghidra's p-code operation behaviors (opbehavior.cc) compute for
// integer operations, for checking repX's port (crates/repx-decomp). Built
// and run by tools/decomp_fixtures.py with Ghidra's C++ (Apache-2.0); a
// development tool, not part of repX.
//
// Output, one line per evaluation:
//     <opcode name> <sizeout> <sizein> <in1> [<in2>] <result | err>
#include "libdecomp.hh"
#include "opbehavior.hh"

using namespace ghidra;
using namespace std;

int main(void) {
  vector<OpBehavior *> inst;
  OpBehavior::registerInstructions(inst, (const Translate *)0);
  // The decompiler's TypeOps carry their own behaviors for these two.
  inst[CPUI_PTRADD] = new OpBehaviorPtradd();
  inst[CPUI_PTRSUB] = new OpBehaviorPtrsub();
  const uintb vals[] = {0, 1, 2, 7, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff,
                        0x7fffffff, 0x80000000, 0xffffffffULL, 0x123456789abcdef0ULL,
                        0x7fffffffffffffffULL, 0x8000000000000000ULL, 0xffffffffffffffffULL, 63, 64};
  const int sizes[] = {1, 2, 4, 8};
  const int nv = sizeof(vals) / sizeof(vals[0]);
  for (int opc = 1; opc < CPUI_MAX; ++opc) {
    OpBehavior *b = inst[opc];
    if (b == (OpBehavior *)0 || b->isSpecial()) continue;
    // Floating-point behaviors need a float format; they are checked apart.
    if (opc >= CPUI_FLOAT_EQUAL && opc <= CPUI_FLOAT_ROUND) continue;
    for (int si = 0; si < 4; ++si) {
      int sizein = sizes[si];
      uintb mask = calc_mask(sizein);
      int outs[2];
      int nouts = 0;
      if (opc == CPUI_INT_ZEXT || opc == CPUI_INT_SEXT) {
        if (sizein < 8) outs[nouts++] = 8;
        if (sizein < 4) outs[nouts++] = 4;
      } else if (opc == CPUI_PIECE) {
        if (sizein <= 4) outs[nouts++] = 2 * sizein;
      } else if (opc == CPUI_SUBPIECE) {
        if (sizein > 1) outs[nouts++] = sizein / 2;
      } else if (b->isUnary() && (opc == CPUI_POPCOUNT || opc == CPUI_LZCOUNT)) {
        outs[nouts++] = 1;
      } else if (opc == CPUI_INT_EQUAL || opc == CPUI_INT_NOTEQUAL || opc == CPUI_INT_SLESS ||
                 opc == CPUI_INT_SLESSEQUAL || opc == CPUI_INT_LESS || opc == CPUI_INT_LESSEQUAL ||
                 opc == CPUI_INT_CARRY || opc == CPUI_INT_SCARRY || opc == CPUI_INT_SBORROW ||
                 opc == CPUI_BOOL_NEGATE || opc == CPUI_BOOL_XOR || opc == CPUI_BOOL_AND || opc == CPUI_BOOL_OR) {
        outs[nouts++] = 1;
      } else
        outs[nouts++] = sizein;
      for (int oi = 0; oi < nouts; ++oi) {
        int sizeout = outs[oi];
        for (int i = 0; i < nv; ++i) {
          uintb a = vals[i] & mask;
          if (b->isUnary()) {
            cout << get_opname((OpCode)opc) << ' ' << sizeout << ' ' << sizein << " 0x" << hex << a << ' ';
            try { uintb r = b->evaluateUnary(sizeout, sizein, a); cout << "0x" << r; } catch (...) { cout << "err"; }
            cout << dec << '\n';
            continue;
          }
          for (int j = 0; j < nv; ++j) {
            uintb c = vals[j];
            if (opc != CPUI_SUBPIECE && opc != CPUI_INT_LEFT && opc != CPUI_INT_RIGHT && opc != CPUI_INT_SRIGHT)
              c &= mask;
            else if (opc == CPUI_SUBPIECE && c >= (uintb)sizein) continue;
            // The most negative 8-byte value divided by -1 traps in C++.
            if ((opc == CPUI_INT_SDIV || opc == CPUI_INT_SREM) && sizein == 8 &&
                a == 0x8000000000000000ULL && c == 0xffffffffffffffffULL) continue;
            cout << get_opname((OpCode)opc) << ' ' << sizeout << ' ' << sizein << " 0x" << hex << a << " 0x" << c << ' ';
            try { uintb r = b->evaluateBinary(sizeout, sizein, a, c); cout << "0x" << r; } catch (...) { cout << "err"; }
            cout << dec << '\n';
          }
        }
      }
    }
  }
  return 0;
}
