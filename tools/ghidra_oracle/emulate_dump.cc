// Runs functions in Ghidra's own C++ emulator (EmulatePcodeCache over a
// MemoryState, as Ghidra's sleighexample.cc sets it up), so repX's port of
// it can be held to the same result on every call. Built by
// tools/make_pemu_fixtures.sh against libdecomp.a from a Ghidra release
// (Apache-2.0); a development tool, not part of repX.
//
//     emulate_dump <ghidra root> <language id> <image file> <base> < calls
//
// Each line of input is one call, set up as repX's pemu::call sets it up:
//     <name and arguments, echoed> | <entry> <exit> <return register>
//         [<register>=<value>]... [@<address>=<hex bytes, in memory order>]...
// Each line of output echoes the name and arguments, then "= <result>" in
// hex, "= error <why>" when Ghidra's emulator throws, or "= limit".
#include "libdecomp.hh"
#include "raw_arch.hh"
#include "emulate.hh"
#include "memstate.hh"

using namespace ghidra;
using namespace std;

// Finds p-code with values wider than 8 bytes, which Ghidra's C++ emulator
// can't hold (its values are 64-bit): such calls are reported, not run.
class WideCheck : public PcodeEmit {
public:
  bool wide = false;
  virtual void dump(const Address &addr, OpCode opc, VarnodeData *out, VarnodeData *vars, int4 n) {
    if (out != (VarnodeData *)0 && out->size > 8) wide = true;
    for (int4 i = 0; i < n; ++i)
      if (vars[i].size > 8) wide = true;
  }
};

// A user-defined operation that changes nothing the emulator can see: ARM's
// setISAMode only switches the decoder, and these programs stay in one mode.
class Nop : public BreakCallBack {
public:
  virtual bool pcodeCallback(PcodeOpRaw *op) { return true; }
};

int main(int argc, char **argv) {
  if (argc < 5) {
    cerr << "usage: emulate_dump <ghidra root> <language id> <image> <base> < calls" << endl;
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
  g->loader->adjustVma((long)strtoull(argv[4], 0, 0));
  AddrSpace *ram = g->getDefaultCodeSpace();
  AddrSpace *reg = g->getSpaceByName("register");
  AddrSpace *uniq = g->getUniqueSpace();
  Translate *trans = const_cast<Translate *>(g->translate);
  vector<string> userops;
  g->translate->getUserOpNames(userops);
  string line;
  while (getline(cin, line)) {
    size_t bar = line.find(" | ");
    if (bar == string::npos) continue;
    string echo = line.substr(0, bar);
    istringstream in(line.substr(bar + 3));
    uintb entry, exit;
    string ret;
    in >> hex >> entry >> exit >> ret;
    MemoryImage image(ram, 8, 4096, g->loader);
    MemoryPageOverlay ramstate(ram, 8, 4096, &image);
    MemoryPageOverlay regstate(reg, 8, 4096, (MemoryBank *)0);
    MemoryPageOverlay tmpstate(uniq, 8, 4096, (MemoryBank *)0);
    MemoryState mem(trans);
    mem.setMemoryBank(&ramstate);
    mem.setMemoryBank(&regstate);
    mem.setMemoryBank(&tmpstate);
    BreakTableCallBack breaks(trans);
    Nop nop;
    for (size_t i = 0; i < userops.size(); ++i)
      if (userops[i] == "setISAMode") breaks.registerPcodeCallback("setISAMode", &nop);
    string w;
    try {
      while (in >> w) {
        size_t eq = w.find('=');
        if (w[0] == '@') {
          uintb at = strtoull(w.substr(1, eq - 1).c_str(), 0, 16);
          string bytes = w.substr(eq + 1);
          for (size_t k = 0; k + 1 < bytes.size(); k += 2)
            mem.setValue(ram, at + k / 2, 1, strtoull(bytes.substr(k, 2).c_str(), 0, 16));
        } else {
          // Masked to the register's size, as the emulator's own writes are:
          // MemoryBank::setValue expects it.
          const VarnodeData &vd(trans->getRegister(w.substr(0, eq)));
          mem.setValue(vd.space, vd.offset, vd.size, strtoull(w.substr(eq + 1).c_str(), 0, 16) & calc_mask(vd.size));
        }
      }
      EmulatePcodeCache emu(trans, &mem, &breaks);
      emu.setExecuteAddress(Address(ram, entry));
      long n = 0;
      while (emu.getExecuteAddress().getOffset() != exit && n < 200000) {
        WideCheck check;
        trans->oneInstruction(check, emu.getExecuteAddress());
        if (check.wide) throw LowlevelError("a value wider than 8 bytes");
        try {
          emu.executeInstruction();
        } catch (LowlevelError &e) {
          // Branching to the sentinel sets the address, then fails to
          // translate what isn't there: that is the return.
          if (emu.getExecuteAddress().getOffset() != exit) throw;
        }
        ++n;
      }
      if (n >= 200000) cout << echo << " = limit\n";
      else cout << echo << " = " << hex << mem.getValue(ret) << dec << '\n';
    } catch (LowlevelError &e) {
      cout << echo << " = error " << e.explain << '\n';
    }
  }
  return 0;
}
