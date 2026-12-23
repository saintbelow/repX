// Prints how Ghidra's own C++ reads every language's .ldefs, .pspec and
// .cspec, so repX's reader (repx_core::spec) can be checked against it. Built
// by tools/make_spec_fixtures.sh against the C++ in a Ghidra release
// (Apache-2.0); it is a development tool, not part of repX.
//
//     spec_dump <ghidra root> <any file>
//
// For each language: what the .ldefs says. For each of its compilers: the
// architecture Ghidra builds from the .pspec and .cspec (stack pointer,
// return address, data organization, prototype models with their parameter
// entries and effects, call fixups, prefer-split registers, context and
// tracked defaults). Registers are printed by name, everything else as
// space:offset:size, and lists in a fixed order, so the text doesn't depend
// on register numbering repX doesn't have.
#include <algorithm>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <list>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <vector>
// The dump reads a few fields Ghidra keeps protected or private.
#define private public
#define protected public
#include "libdecomp.hh"
#include "raw_arch.hh"
#include "inject_sleigh.hh"
#undef private
#undef protected

using namespace ghidra;
using namespace std;

// Members Ghidra keeps private (a class's members before its first access
// specifier), reached through explicit instantiation, which may name them.
template <typename Tag, typename Tag::type M> struct Rob {
  friend typename Tag::type get(Tag) { return M; }
};
#define ROB(Name, Type, Member)                                                \
  struct Name {                                                                \
    typedef Type type;                                                         \
    friend type get(Name);                                                     \
  };                                                                           \
  template struct Rob<Name, &Member>;
ROB(InputOf, ParamList *ProtoModel::*, ProtoModel::input)
ROB(OutputOf, ParamList *ProtoModel::*, ProtoModel::output)
ROB(AlignMapOf, vector<int4> TypeFactory::*, TypeFactory::alignMap)
ROB(TargetsOf, vector<string> InjectPayloadCallfixup::*, InjectPayloadCallfixup::targetSymbolNames)
typedef map<string, ContextBitRange> VarMap;
ROB(VariablesOf, VarMap ContextInternal::*, ContextInternal::variables)

static Architecture *G;

static string hexs(uintb v) {
  ostringstream s;
  s << "0x" << hex << v;
  return s.str();
}

/// A register's name when the varnode is exactly one, else space:offset:size.
static string loc(AddrSpace *spc, uintb off, int4 size) {
  if (spc == (AddrSpace *)0) return "none";
  if (spc->getType() == IPTR_JOIN) {
    JoinRecord *j = G->findJoin(off);
    string r = "join:";
    for (int4 i = 0; i < j->numPieces(); ++i) {
      const VarnodeData &p(j->getPiece(i));
      if (i) r += "+";
      r += loc(p.space, p.offset, p.size);
    }
    return r;
  }
  if (spc->getType() == IPTR_PROCESSOR) {
    string nm = G->translate->getRegisterName(spc, off, size);
    if (!nm.empty()) {
      VarnodeData v = G->translate->getRegister(nm);
      if (v.space == spc && v.offset == off && v.size == (uint4)size) return nm;
    }
  }
  ostringstream s;
  s << spc->getName() << ':' << hexs(off) << ':' << dec << size;
  return s.str();
}

static string loc(const VarnodeData &v) { return loc(v.space, v.offset, v.size); }

/// A parameter entry's location. A <pentry> may name a register wider than
/// its maxsize, and Ghidra keeps only the address: print every register
/// holding the entry's bytes, `~` first, unless exactly one does.
static string entryloc(AddrSpace *spc, uintb off, int4 size) {
  if (spc->getType() != IPTR_PROCESSOR) return loc(spc, off, size);
  map<VarnodeData, string> regs;
  G->translate->getAllRegisters(regs);
  vector<string> names;
  for (map<VarnodeData, string>::const_iterator i = regs.begin(); i != regs.end(); ++i)
    if (i->first.space == spc && i->first.offset <= off && off + size <= i->first.offset + i->first.size)
      names.push_back(i->second);
  if (names.size() == 1) return names[0];
  if (names.empty()) return loc(spc, off, size);
  sort(names.begin(), names.end());
  string r = "~";
  for (size_t i = 0; i < names.size(); ++i) r += (i ? "|" : "") + names[i];
  return r;
}

static const char *klass(type_class t) {
  switch (t) {
  case TYPECLASS_GENERAL: return "general";
  case TYPECLASS_FLOAT: return "float";
  case TYPECLASS_PTR: return "ptr";
  case TYPECLASS_HIDDENRET: return "hiddenret";
  case TYPECLASS_VECTOR: return "vector";
  case TYPECLASS_CLASS1: return "class1";
  case TYPECLASS_CLASS2: return "class2";
  case TYPECLASS_CLASS3: return "class3";
  case TYPECLASS_CLASS4: return "class4";
  }
  return "?";
}

static const char *extension(uint4 flags) {
  if (flags & ParamEntry::smallsize_zext) return "zero";
  if (flags & ParamEntry::smallsize_sext) return "sign";
  if (flags & ParamEntry::smallsize_inttype) return "inttype";
  if (flags & ParamEntry::smallsize_floatext) return "float";
  return "none";
}

static void entries(const char *dir, ParamList *pl) {
  ParamListStandard *ps = dynamic_cast<ParamListStandard *>(pl);
  if (ps == (ParamListStandard *)0) return;
  for (list<ParamEntry>::const_iterator i = ps->entry.begin(); i != ps->entry.end(); ++i) {
    const ParamEntry &e(*i);
    string l;
    if (e.spaceid->getType() == IPTR_SPACEBASE || e.spaceid->getType() == IPTR_JOIN)
      l = e.spaceid->getType() == IPTR_JOIN ? loc(e.spaceid, e.addressbase, e.size)
                                             : e.spaceid->getName() + ":" + hexs(e.addressbase);
    else
      l = entryloc(e.spaceid, e.addressbase, e.size);
    cout << "  " << dir << ' ' << klass(e.type) << ' ' << l << " min=" << e.minsize
         << " max=" << e.size << " align=" << e.alignment << " ext=" << extension(e.flags) << '\n';
  }
  cout << "  " << dir << "rules " << ps->modelRules.size() << '\n';
}

static void model(ProtoModel *m) {
  if (dynamic_cast<ProtoModelMerged *>(m) != (ProtoModelMerged *)0) {
    // A <resolveprototype>: the models it chooses among.
    ProtoModelMerged *mm = dynamic_cast<ProtoModelMerged *>(m);
    cout << " model " << m->getName() << " merged=";
    for (int4 i = 0; i < mm->numModels(); ++i) cout << (i ? "," : "") << mm->getModel(i)->getName();
    cout << '\n';
    return;
  }
  cout << " model " << m->getName() << " extrapop=";
  if (m->getExtraPop() == ProtoModel::extrapop_unknown)
    cout << "unknown";
  else
    cout << m->getExtraPop();
  cout << " this=" << m->hasThisPointer() << " constructor=" << m->isConstructor();
  if (m->getAliasParent() != (const ProtoModel *)0) {
    cout << " alias=" << m->getAliasParent()->getName() << '\n';
    return;
  }
  cout << '\n';
  entries("in", m->*get(InputOf()));
  entries("out", m->*get(OutputOf()));
  vector<string> lines;
  for (vector<EffectRecord>::const_iterator i = m->effectBegin(); i != m->effectEnd(); ++i) {
    const char *t = i->getType() == EffectRecord::unaffected       ? "unaffected"
                    : i->getType() == EffectRecord::killedbycall   ? "killedbycall"
                    : i->getType() == EffectRecord::return_address ? "returnaddress"
                                                                   : "unknown";
    Address a(i->getAddress());
    lines.push_back(string("  effect ") + t + " " + loc(a.getSpace(), a.getOffset(), i->getSize()));
  }
  for (vector<VarnodeData>::const_iterator i = m->trashBegin(); i != m->trashEnd(); ++i)
    lines.push_back("  likelytrash " + loc(*i));
  for (vector<VarnodeData>::const_iterator i = m->internalBegin(); i != m->internalEnd(); ++i)
    lines.push_back("  internal " + loc(*i));
  sort(lines.begin(), lines.end());
  lines.erase(unique(lines.begin(), lines.end()), lines.end());
  for (size_t i = 0; i < lines.size(); ++i) cout << lines[i] << '\n';
}

static void spec(const string &file, const LanguageDescription &d, const CompilerTag &c) {
  cout << "spec " << d.getId() << ' ' << c.getId() << '\n';
  RawBinaryArchitecture *g = new RawBinaryArchitecture(file, d.getId() + ":" + c.getId(), &cerr);
  DocumentStorage store;
  try {
    g->init(store);
  } catch (LowlevelError &e) {
    string m = e.explain;
    replace(m.begin(), m.end(), '\n', ' ');
    cout << " error " << m << '\n';
    return;
  } catch (DecoderError &e) {
    string m = e.explain;
    replace(m.begin(), m.end(), '\n', ' ');
    cout << " error " << m << '\n';
    return;
  }
  G = g;
  AddrSpace *stack = g->getStackSpace();
  if (stack != (AddrSpace *)0) {
    // The register the .cspec names, before any truncation of its space.
    const VarnodeData &sp(stack->getSpacebaseFull(0));
    cout << " stackpointer " << loc(sp) << " growth=" << (stack->stackGrowsNegative() ? "negative" : "positive")
         << '\n';
  }
  if (g->defaultReturnAddr.space != (AddrSpace *)0)
    cout << " returnaddress " << loc(g->defaultReturnAddr) << '\n';
  TypeFactory *t = g->types;
  cout << " sizes int=" << t->getSizeOfInt() << " long=" << t->getSizeOfLong() << " char=" << t->getSizeOfChar()
       << " wchar=" << t->getSizeOfWChar() << " pointer=" << t->getSizeOfPointer() << '\n';
  cout << " alignmap";
  const vector<int4> &am(t->*get(AlignMapOf()));
  for (size_t i = 1; i < am.size(); ++i) cout << ' ' << am[i];
  cout << '\n';
  if (g->defaultfp != (ProtoModel *)0) cout << " default " << g->defaultfp->getName() << '\n';
  for (map<string, ProtoModel *>::const_iterator i = g->protoModels.begin(); i != g->protoModels.end(); ++i)
    model(i->second);
  PcodeInjectLibrary *lib = g->pcodeinjectlib;
  for (map<string, int4>::const_iterator i = lib->callFixupMap.begin(); i != lib->callFixupMap.end(); ++i) {
    InjectPayloadCallfixup *p = dynamic_cast<InjectPayloadCallfixup *>(lib->getPayload(i->second));
    cout << " callfixup " << i->first << " targets=";
    vector<string> names(p->*get(TargetsOf()));
    sort(names.begin(), names.end());
    for (size_t k = 0; k < names.size(); ++k) cout << (k ? "," : "") << names[k];
    cout << '\n';
  }
  for (map<string, int4>::const_iterator i = lib->callOtherFixupMap.begin(); i != lib->callOtherFixupMap.end(); ++i)
    cout << " callotherfixup " << i->first << '\n';
  vector<string> lines;
  for (size_t i = 0; i < g->splitrecords.size(); ++i)
    lines.push_back(" prefersplit " + loc(g->splitrecords[i].storage));
  // Context and tracked registers as they stand at offset 0 of the default
  // code space: what a .pspec's <context_set> and <tracked_set> establish
  // there (most cover the whole space). Context variables left at 0 aren't
  // printed.
  AddrSpace *code = g->getDefaultCodeSpace();
  Address at(code, 0);
  cout << " contextat " << code->getName() << '\n';
  ContextInternal *ctx = dynamic_cast<ContextInternal *>(g->context);
  if (ctx != (ContextInternal *)0) {
    const map<string, ContextBitRange> &vars(ctx->*get(VariablesOf()));
    for (map<string, ContextBitRange>::const_iterator i = vars.begin(); i != vars.end(); ++i) {
      uintm v = g->context->getVariable(i->first, at);
      if (v != 0) lines.push_back(" context " + i->first + " " + hexs(v));
      // Where SLEIGH keeps the variable (a fact of the .sla): word, shift
      // and mask, so a reader of the .pspec can tell which overlap.
      ostringstream b;
      b << " contextbits " << i->first << ' ' << i->second.getWord() << ' ' << i->second.getShift() << ' '
        << hexs(i->second.getMask());
      lines.push_back(b.str());
    }
  }
  const TrackedSet &tr(g->context->getTrackedSet(at));
  for (size_t i = 0; i < tr.size(); ++i) lines.push_back(" tracked " + loc(tr[i].loc) + " " + hexs(tr[i].val));
  sort(lines.begin(), lines.end());
  for (size_t i = 0; i < lines.size(); ++i) cout << lines[i] << '\n';
}

int main(int argc, char **argv) {
  if (argc < 3) {
    cerr << "usage: spec_dump <ghidra root> <any file>" << endl;
    return 2;
  }
  startDecompilerLibrary(argv[1]);
  const vector<LanguageDescription> &all(SleighArchitecture::getDescriptions());
  vector<const LanguageDescription *> langs;
  for (size_t i = 0; i < all.size(); ++i) langs.push_back(&all[i]);
  struct ById {
    bool operator()(const LanguageDescription *a, const LanguageDescription *b) const {
      return a->getId() < b->getId();
    }
  };
  sort(langs.begin(), langs.end(), ById());
  for (size_t i = 0; i < langs.size(); ++i) {
    const LanguageDescription &d(*langs[i]);
    cout << "language " << d.getId() << '\n';
    cout << " processor " << d.getProcessor() << '\n';
    cout << " endian " << (d.isBigEndian() ? "big" : "little") << '\n';
    cout << " size " << d.getSize() << '\n';
    cout << " variant " << d.getVariant() << '\n';
    cout << " version " << d.getVersion() << '\n';
    cout << " slafile " << d.getSlaFile() << '\n';
    cout << " processorspec " << d.getProcessorSpec() << '\n';
    cout << " deprecated " << (d.isDeprecated() ? "true" : "false") << '\n';
    cout << " description " << d.getDescription() << '\n';
    for (int4 k = 0; k < d.numCompilers(); ++k)
      cout << " compiler " << d.getCompiler(k).getId() << ' ' << d.getCompiler(k).getSpec() << ' '
           << d.getCompiler(k).getName() << '\n';
    for (int4 k = 0; k < d.numTruncations(); ++k)
      cout << " truncate " << d.getTruncation(k).getName() << ' ' << d.getTruncation(k).getSize() << '\n';
  }
  for (size_t i = 0; i < langs.size(); ++i)
    for (int4 k = 0; k < langs[i]->numCompilers(); ++k) spec(argv[2], *langs[i], langs[i]->getCompiler(k));
  return 0;
}
