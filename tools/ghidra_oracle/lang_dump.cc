// Prints a language as Ghidra's own C++ loads it: its address spaces, every
// register, the user-defined p-code operations by number, and the program
// counter its processor specification names. repX's p-code emulator reads
// this for languages repX has no SLEIGH tables of its own for, and checks
// its own tables against it for the rest. Built by
// tools/make_pemu_programs.sh against libdecomp.a from a Ghidra release
// (Apache-2.0); a development tool, not part of repX.
//
//     lang_dump <ghidra root> <language id> <any file>
//
// Output:
//     lang x86:LE:64:default
//     endian little
//     space ram 8 1          name, bytes in an address, bytes per unit
//     pc RIP
//     reg RAX register 0x0 8
//     userop 0 segment
#include "libdecomp.hh"
#include "raw_arch.hh"

using namespace ghidra;
using namespace std;

int main(int argc, char **argv) {
  if (argc < 4) {
    cerr << "usage: lang_dump <ghidra root> <language id> <any file>" << endl;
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
  cout << "lang " << argv[2] << '\n';
  cout << "endian " << (g->translate->isBigEndian() ? "big" : "little") << '\n';
  for (int4 i = 0; i < g->numSpaces(); ++i) {
    AddrSpace *s = g->getSpace(i);
    if (s == (AddrSpace *)0) continue;
    cout << "space " << s->getName() << ' ' << s->getAddrSize() << ' ' << s->getWordSize() << '\n';
  }
  cout << "code " << g->getDefaultCodeSpace()->getName() << '\n';
  const Element *spec = store.getTag("processor_spec");
  if (spec != (const Element *)0) {
    const List &kids = spec->getChildren();
    for (List::const_iterator it = kids.begin(); it != kids.end(); ++it)
      if ((*it)->getName() == "programcounter") cout << "pc " << (*it)->getAttributeValue("register") << '\n';
  }
  map<VarnodeData, string> regs;
  g->translate->getAllRegisters(regs);
  for (map<VarnodeData, string>::iterator it = regs.begin(); it != regs.end(); ++it) {
    const VarnodeData &v = it->first;
    cout << "reg " << it->second << ' ' << v.space->getName() << " 0x" << hex << v.offset << dec << ' ' << v.size << '\n';
  }
  vector<string> ops;
  g->translate->getUserOpNames(ops);
  for (size_t i = 0; i < ops.size(); ++i)
    if (!ops[i].empty()) cout << "userop " << i << ' ' << ops[i] << '\n';
  return 0;
}
