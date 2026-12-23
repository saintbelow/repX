// Prints each instruction's disassembly and raw p-code as Ghidra's own
// SLEIGH translates it, for checking repX's SLEIGH port line for line.
// A variant of pcode_dump.cc (same output) for whole corpora: Ghidra's own
// "give up" errors become an "error" line instead of ending the run, and
// code spaces addressed in words (AVR, PIC) are read a word per address.
// Built by tools/sleigh_reference.sh against the C++ in a Ghidra release
// (Apache-2.0); a development tool, not part of repX.
//
//     sleigh_dump <sleigh home> <language id> <raw file> <base>
//     sleigh_dump --registers <sleigh home> <language id>
//
// The second form prints the language's address spaces as Ghidra numbers
// them ("space <index> <name> <address bytes> <word bytes>") and every
// register ("reg <space> 0x<offset> <size> <name>").
//
// Output, one block per instruction from <base> on (addresses in the code
// space's units):
//     0x1000 5 MOV EAX,0x1
//       (register,0x0,8) = COPY (const,0x1,8)
// "bad", "unimpl" and "error" lines stand for bytes Ghidra can't translate.
// Output is flushed after every instruction.
#include "libdecomp.hh"
#include "sleigh_arch.hh"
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
      if (i == 0 && (opc == CPUI_LOAD || opc == CPUI_STORE))
        s << '[' << vars[0].getSpaceFromConst()->getName() << ']';
      else
        vardata(s, vars[i]);
    }
    s << '\n';
  }
};

// The file's bytes at <base>, one address unit (wordsize bytes) per
// address; zeros past the end, as Ghidra's raw loader pads.
class UnitImage : public LoadImage {
public:
  vector<uint1> bytes;
  uintb base;
  int4 wordsize;
  UnitImage(const string &f) : LoadImage(f) { base = 0; wordsize = 1; }
  virtual void loadFill(uint1 *ptr, int4 size, const Address &addr) {
    uintb start = (addr.getOffset() - base) * wordsize;
    for (int4 i = 0; i < size; ++i) {
      uintb at = start + i;
      ptr[i] = at < bytes.size() ? bytes[at] : 0;
    }
  }
  virtual string getArchType(void) const { return "unit"; }
  virtual void adjustVma(long adjust) {}
};

class DumpArchitecture : public SleighArchitecture {
  UnitImage *img;
  virtual void buildLoader(DocumentStorage &store) {
    collectSpecFiles(*errorstream);
    loader = img;
  }
  virtual void resolveArchitecture(void) {
    archid = getTarget();
    SleighArchitecture::resolveArchitecture();
  }
public:
  DumpArchitecture(UnitImage *i, const string &targ, ostream *estream)
    : SleighArchitecture(i->getFileName(), targ, estream) { img = i; }
};

static int registers(const char *home, const char *lang) {
  startDecompilerLibrary(home);
  UnitImage *img = new UnitImage("none");
  DumpArchitecture *g = new DumpArchitecture(img, lang, &cerr);
  DocumentStorage store;
  try {
    g->init(store);
  } catch (LowlevelError &e) {
    cerr << "init: " << e.explain << endl;
    return 1;
  }
  const Translate *t = g->translate;
  for (int4 i = 0; i < t->numSpaces(); ++i) {
    AddrSpace *s = t->getSpace(i);
    if (s == (AddrSpace *)0) continue;
    cout << "space " << s->getIndex() << ' ' << s->getName() << ' ' << s->getAddrSize() << ' ' << s->getWordSize() << '\n';
  }
  map<VarnodeData, string> regs;
  t->getAllRegisters(regs);
  for (map<VarnodeData, string>::const_iterator it = regs.begin(); it != regs.end(); ++it)
    cout << "reg " << it->first.space->getName() << " 0x" << hex << it->first.offset << dec << ' ' << it->first.size << ' ' << it->second << '\n';
  return 0;
}

int main(int argc, char **argv) {
  if (argc == 4 && string(argv[1]) == "--registers")
    return registers(argv[2], argv[3]);
  if (argc < 5) {
    cerr << "usage: sleigh_dump <sleigh home> <language id> <raw file> <base>" << endl;
    return 2;
  }
  startDecompilerLibrary(argv[1]);
  UnitImage *img = new UnitImage(argv[3]);
  {
    ifstream f(argv[3], ios::binary);
    img->bytes.assign(istreambuf_iterator<char>(f), istreambuf_iterator<char>());
  }
  img->base = strtoull(argv[4], 0, 0);
  DumpArchitecture *g = new DumpArchitecture(img, argv[2], &cerr);
  DocumentStorage store;
  try {
    g->init(store);
  } catch (LowlevelError &e) {
    cerr << "init: " << e.explain << endl;
    return 1;
  }
  AddrSpace *code = g->getDefaultCodeSpace();
  int4 ws = code->getWordSize();
  img->wordsize = ws;
  int4 align = g->translate->getAlignment();
  uintb at = img->base;
  uintb end = img->base + (img->bytes.size() + ws - 1) / ws;
  while (at < end) {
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
    } catch (LowlevelError &e) {
      len = align;
      cout << "0x" << hex << at << ' ' << dec << len << " error\n";
    }
    // Each instruction out at once: if Ghidra crashes on the next one,
    // what came before is kept (tools/make_pcode_fixtures.py drops the
    // bytes that crash it and runs again).
    cout.flush();
    at += (len + ws - 1) / ws;
  }
  return 0;
}
