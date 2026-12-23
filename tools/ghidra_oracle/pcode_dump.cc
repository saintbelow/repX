// Prints each instruction's disassembly and raw p-code as Ghidra's own
// SLEIGH translates it, so repX's Rust port can be checked against it
// exactly. Built by tools/ghidra_oracle.sh against the C++ in a Ghidra
// release (Apache-2.0); it is a development tool, not part of repX.
//
//     pcode_dump <ghidra root> <language id> <raw file> <base> [bytes]
//
// Output, one block per instruction from <base> on:
//     0x1000 5 MOV EAX,0x1
//       (register,0x0,8) = COPY (const,0x1,8)
//     0x1007 1 RET
//       (register,0x288,8) = LOAD [ram], (register,0x20,8)
// "bad" or "unimpl" lines stand for bytes Ghidra can't translate.
#include "libdecomp.hh"
#include "raw_arch.hh"
#include <cstdlib>

using namespace ghidra;
using namespace std;

class AsmOut : public AssemblyEmit {
public:
  string text;
  virtual void dump(const Address &addr, const string &mnem, const string &body) {
    text = body.empty() ? mnem : mnem + " " + body;
  }
};

static void vardata(ostream &s, const VarnodeData &v) {
  s << '(' << v.space->getName() << ",0x" << hex << v.offset << ',' << dec << v.size << ')';
}

class PcodeOut : public PcodeEmit {
public:
  ostringstream s;
  virtual void dump(const Address &addr, OpCode opc, VarnodeData *out, VarnodeData *vars, int4 n) {
    s << "  ";
    if (out != (VarnodeData *)0) { vardata(s, *out); s << " = "; }
    s << get_opname(opc);
    for (int4 i = 0; i < n; ++i) {
      s << (i ? ", " : " ");
      // LOAD and STORE name their space with a constant holding a pointer
      // to it, which changes run to run: print the space's name instead.
      if (i == 0 && (opc == CPUI_LOAD || opc == CPUI_STORE))
        s << '[' << vars[0].getSpaceFromConst()->getName() << ']';
      else
        vardata(s, vars[i]);
    }
    s << '\n';
  }
};

int main(int argc, char **argv) {
  if (argc < 5) {
    cerr << "usage: pcode_dump <ghidra root> <language id> <raw file> <base> [bytes]" << endl;
    return 2;
  }
  startDecompilerLibrary(argv[1]);
  RawBinaryArchitecture *g = new RawBinaryArchitecture(argv[3], argv[2], &cerr);
  DocumentStorage store;
  try {
    g->init(store);
  } catch (LowlevelError &e) {
    cerr << "init: " << e.explain << endl;
    return 1;
  }
  uintb base = strtoull(argv[4], 0, 0);
  g->loader->adjustVma((long)base);
  ifstream f(argv[3], ios::binary | ios::ate);
  uintb size = (uintb)f.tellg();
  if (argc > 5) size = strtoull(argv[5], 0, 0);
  AddrSpace *code = g->getDefaultCodeSpace();
  int4 align = g->translate->getAlignment();
  uintb at = base;
  while (at < base + size) {
    Address a(code, at);
    AsmOut asmout;
    PcodeOut pc;
    int4 len = 0;
    try {
      g->translate->printAssembly(asmout, a);
      len = g->translate->oneInstruction(pc, a);
      cout << "0x" << hex << at << ' ' << dec << len << ' ' << asmout.text << '\n' << pc.s.str();
    } catch (UnimplError &e) {
      len = e.instruction_length > 0 ? e.instruction_length : align;
      cout << "0x" << hex << at << ' ' << dec << len << " unimpl " << asmout.text << '\n';
    } catch (BadDataError &e) {
      len = align;
      cout << "0x" << hex << at << ' ' << dec << len << " bad\n";
    }
    at += len;
  }
  return 0;
}
