// Reference output for repX's port of Ghidra's decompiler (crates/repx-decomp),
// made with Ghidra's own C++ from a release (Apache-2.0). Built and run by
// tools/decomp_fixtures.sh; it is a development tool, not part of repX.
//
//     decomp_ref run   <ghidra root> <datatest.xml>
//         The bulk output of the test's script: exactly the text Ghidra's
//         test runner (testfunction.cc) matches the test's patterns against.
//     decomp_ref pcode <ghidra root> <datatest.xml>
//         After the script has run, the raw p-code of every instruction
//         reachable from a function of the program (following branches,
//         calls and the jump tables the decompiler recovered), in
//         pcode_dump's format.
//     decomp_ref raw   <ghidra root> <datatest.xml> <action group>
//         The script with the decompiler's root action set to one of
//         Ghidra's groups ("firstpass" is flow and heritage only) and each
//         "print C" replaced by "print raw": the p-code at that stage.
//     decomp_ref lang  <ghidra root> <datatest.xml>
//         The language as the decompiler sees it: address spaces, registers
//         and user-defined p-code operations.
#include "libdecomp.hh"
#include "testfunction.hh"
#include "ifacedecomp.hh"
#include <cstdlib>
#include <set>

using namespace ghidra;
using namespace std;

static string stripNewlines(const string &ref) {
  string res;
  for (size_t i = 0; i < ref.size(); ++i) {
    char c = ref[i];
    if (c == '\r') continue;
    if (c == '\n') c = ' ';
    res.push_back(c);
  }
  return res;
}

static void vardata(ostream &s, const VarnodeData &v) {
  s << '(' << v.space->getName() << ",0x" << hex << v.offset << ',' << dec << v.size << ')';
}

struct Rec {
  OpCode opc;
  bool hasout;
  VarnodeData out;
  vector<VarnodeData> ins;
};

class PcodeOut : public PcodeEmit {
public:
  vector<Rec> ops;
  virtual void dump(const Address &addr, OpCode opc, VarnodeData *out, VarnodeData *vars, int4 n) {
    Rec r;
    r.opc = opc;
    r.hasout = out != (VarnodeData *)0;
    if (r.hasout) r.out = *out;
    for (int4 i = 0; i < n; ++i) r.ins.push_back(vars[i]);
    ops.push_back(r);
  }
};

class AsmOut : public AssemblyEmit {
public:
  string text;
  virtual void dump(const Address &addr, const string &mnem, const string &body) {
    text = body.empty() ? mnem : mnem + " " + body;
  }
};

static void collect(Scope *scope, vector<Address> &starts) {
  for (MapIterator it = scope->begin(); it != scope->end(); ++it) {
    const SymbolEntry *e = *it;
    FunctionSymbol *fs = dynamic_cast<FunctionSymbol *>(e->getSymbol());
    if (fs == (FunctionSymbol *)0) continue;
    Funcdata *fd = fs->getFunction();
    starts.push_back(fd->getAddress());
    for (int4 i = 0; i < fd->numJumpTables(); ++i) {
      JumpTable *jt = fd->getJumpTable(i);
      for (int4 j = 0; j < jt->numEntries(); ++j) starts.push_back(jt->getAddressByIndex(j));
    }
  }
  for (ScopeMap::const_iterator c = scope->childrenBegin(); c != scope->childrenEnd(); ++c)
    collect((*c).second, starts);
}

static void dumpPcode(Architecture *glb) {
  vector<Address> work;
  collect(glb->symboltab->getGlobalScope(), work);
  set<Address> seen;
  map<Address, string> out;
  while (!work.empty()) {
    Address a = work.back();
    work.pop_back();
    if (a.isInvalid() || seen.count(a)) continue;
    seen.insert(a);
    ostringstream s;
    AsmOut asmout;
    PcodeOut pc;
    int4 len;
    try {
      glb->translate->printAssembly(asmout, a);
      len = glb->translate->oneInstruction(pc, a);
    } catch (UnimplError &e) {
      len = e.instruction_length;
      s << "0x" << hex << a.getOffset() << ' ' << dec << len << " unimpl " << asmout.text << '\n';
      out[a] = s.str();
      continue;
    } catch (LowlevelError &e) {
      continue;  // bytes not loaded, or not an instruction
    }
    s << "0x" << hex << a.getOffset() << ' ' << dec << len << ' ' << asmout.text << '\n';
    bool falls = true;
    for (size_t k = 0; k < pc.ops.size(); ++k) {
      const Rec &r = pc.ops[k];
      s << "  ";
      if (r.hasout) { vardata(s, r.out); s << " = "; }
      s << get_opname(r.opc);
      for (size_t i = 0; i < r.ins.size(); ++i) {
        s << (i ? ", " : " ");
        if (i == 0 && (r.opc == CPUI_LOAD || r.opc == CPUI_STORE))
          s << '[' << r.ins[0].getSpaceFromConst()->getName() << ']';
        else
          vardata(s, r.ins[i]);
      }
      s << '\n';
      if ((r.opc == CPUI_BRANCH || r.opc == CPUI_CBRANCH || r.opc == CPUI_CALL) &&
          r.ins[0].space->getType() != IPTR_CONSTANT)
        work.push_back(Address(r.ins[0].space, r.ins[0].offset));
      if (k + 1 == pc.ops.size() &&
          (r.opc == CPUI_BRANCH || r.opc == CPUI_BRANCHIND || r.opc == CPUI_RETURN))
        falls = false;
    }
    out[a] = s.str();
    if (falls && len > 0) work.push_back(a + len);
  }
  for (map<Address, string>::iterator it = out.begin(); it != out.end(); ++it) cout << (*it).second;
}

static const char *typeName(spacetype t) {
  switch (t) {
  case IPTR_CONSTANT: return "constant";
  case IPTR_PROCESSOR: return "processor";
  case IPTR_SPACEBASE: return "spacebase";
  case IPTR_INTERNAL: return "internal";
  case IPTR_FSPEC: return "fspec";
  case IPTR_IOP: return "iop";
  case IPTR_JOIN: return "join";
  }
  return "?";
}

static void dumpLang(Architecture *glb) {
  const Translate *t = glb->translate;
  cout << "bigendian " << (t->isBigEndian() ? 1 : 0) << '\n';
  cout << "alignment " << t->getAlignment() << '\n';
  cout << "uniquebase 0x" << hex << t->getUniqueBase() << dec << '\n';
  cout << "defaultcode " << glb->getDefaultCodeSpace()->getName() << '\n';
  cout << "defaultdata " << glb->getDefaultDataSpace()->getName() << '\n';
  for (int4 i = 0; i < glb->numSpaces(); ++i) {
    AddrSpace *s = glb->getSpace(i);
    if (s == (AddrSpace *)0) continue;
    cout << "space " << s->getIndex() << ' ' << s->getName() << ' ' << typeName(s->getType())
         << " size=" << s->getAddrSize() << " wordsize=" << s->getWordSize()
         << " bigendian=" << (s->isBigEndian() ? 1 : 0) << " delay=" << s->getDelay()
         << " deadcodedelay=" << s->getDeadcodeDelay() << " shortcut=" << s->getShortcut()
         << " heritaged=" << (s->isHeritaged() ? 1 : 0) << " deadcode=" << (s->doesDeadcode() ? 1 : 0)
         << " reversejustified=" << (s->isReverseJustified() ? 1 : 0)
         << " overlay=" << (s->isOverlay() ? 1 : 0) << " truncated=" << (s->isTruncated() ? 1 : 0)
         << " highest=0x" << hex << s->getHighest() << " ptrlow=0x" << s->getPointerLowerBound()
         << " ptrhigh=0x" << s->getPointerUpperBound() << dec;
    if (s->getContain() != (AddrSpace *)0) cout << " contain=" << s->getContain()->getName();
    cout << '\n';
  }
  map<VarnodeData, string> regs;
  t->getAllRegisters(regs);
  for (map<VarnodeData, string>::iterator it = regs.begin(); it != regs.end(); ++it) {
    const VarnodeData &v((*it).first);
    cout << "reg " << (*it).second << ' ' << v.space->getName() << " 0x" << hex << v.offset << dec << ' ' << v.size << '\n';
  }
  vector<string> ops;
  t->getUserOpNames(ops);
  for (size_t i = 0; i < ops.size(); ++i) cout << "userop " << i << ' ' << ops[i] << '\n';
}

int main(int argc, char **argv) {
  if (argc < 4) {
    cerr << "usage: decomp_ref run|pcode|lang <ghidra root> <datatest.xml>" << endl;
    return 2;
  }
  string mode(argv[1]);
  startDecompilerLibrary(argv[2]);
  DocumentStorage store;
  Document *doc = store.openDocument(argv[3]);
  vector<string> commands;
  ostringstream console;
  ConsoleCommands *con = new ConsoleCommands(console, commands);
  con->setErrorIsDone(true);
  IfaceDecompData *dcp = (IfaceDecompData *)con->getData("decompile");
  const List &list(doc->getRoot()->getChildren());
  for (List::const_iterator it = list.begin(); it != list.end(); ++it) {
    const Element *el = *it;
    if (el->getName() == "script") {
      const List &coms(el->getChildren());
      for (List::const_iterator c = coms.begin(); c != coms.end(); ++c) {
        string com = stripNewlines((*c)->getContent());
        if (mode == "raw" && com.find("print C") != string::npos) com = "print raw";
        commands.push_back(com);
      }
    } else if (el->getName() == "binaryimage") {
      store.registerTag(el);
      ArchitectureCapability *capa = ArchitectureCapability::getCapability("xml");
      dcp->conf = capa->buildArchitecture("test", "", con->optr);
      try {
        dcp->conf->init(store);
        dcp->conf->readLoaderSymbols("::");
      } catch (LowlevelError &e) {
        cerr << "init: " << e.explain << endl;
        return 1;
      }
    }
  }
  if (mode == "raw") {
    if (argc < 5) {
      cerr << "raw needs an action group" << endl;
      return 2;
    }
    dcp->conf->allacts.setCurrent(argv[4]);
  }
  ostringstream bulk;
  con->fileoptr = &bulk;
  mainloop(con);
  if (mode == "run" || mode == "raw") {
    cout << bulk.str();
    if (con->isInError()) cout << "\n[execution failed]\n" << console.str();
  } else if (mode == "pcode")
    dumpPcode(dcp->conf);
  else if (mode == "lang")
    dumpLang(dcp->conf);
  return 0;
}
