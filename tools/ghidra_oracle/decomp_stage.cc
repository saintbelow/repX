// Development aid for repX's port of Ghidra's decompiler (crates/repx-decomp):
// Ghidra's own C++ (Apache-2.0) run part of the way, so the port's state can
// be compared with Ghidra's at the same point. Not part of repX.
//
//     decomp_stage <ghidra root> <datatest.xml> <action> [<action>...]
//         Run the test's script with the "decompile" root action cut off
//         after its top-level member named <action> (the first of the names
//         that matches; "all" keeps every member), each "print C" replaced
//         by "print raw". Prints the members kept, then the bulk output.
//
// Build: clang++ -arch x86_64 -O2 -std=c++11 -w -I<cpp> decomp_stage.cc \
//          -Wl,-force_load,<cpp>/libdecomp.a -lz
#define protected public
#define private public
#include "libdecomp.hh"
#include "testfunction.hh"
#include "ifacedecomp.hh"
#undef protected
#undef private
#include <cstdlib>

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

int main(int argc, char **argv) {
  if (argc < 4) {
    cerr << "usage: decomp_stage <ghidra root> <datatest.xml> <action>..." << endl;
    return 2;
  }
  startDecompilerLibrary(argv[1]);
  DocumentStorage store;
  Document *doc = store.openDocument(argv[2]);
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
        if (com.find("print C") != string::npos) com = "print raw";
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
  dcp->conf->allacts.setCurrent("decompile");
  ActionGroup *root = (ActionGroup *)dcp->conf->allacts.getCurrent();
  size_t keep = root->list.size();
  for (size_t k = 0; k < root->list.size(); ++k) {
    bool hit = false;
    for (int a = 3; a < argc; ++a)
      if (root->list[k]->getName() == argv[a]) hit = true;
    if (hit) { keep = k + 1; break; }
  }
  root->list.resize(keep);
  cout << "# members:";
  for (size_t k = 0; k < root->list.size(); ++k) cout << ' ' << root->list[k]->getName();
  cout << '\n';
  ostringstream bulk;
  con->fileoptr = &bulk;
  mainloop(con);
  cout << bulk.str();
  if (con->isInError()) cout << "\n[execution failed]\n" << console.str();
  return 0;
}
