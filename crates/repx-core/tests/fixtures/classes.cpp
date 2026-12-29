// C++ for repX's analyzer tests: classes with single, multiple and virtual
// inheritance (RTTI and vtables), exceptions thrown and caught, a template.
// No headers, so it builds for any target:
//   clang++ --target=x86_64-linux-gnu -O1 -fPIC -c classes.cpp -o cxx_x64.o
#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif
namespace zoo {
struct Animal {
  virtual ~Animal() {}
  virtual int legs() const = 0;
  virtual const char* sound() const { return "..."; }
  int age = 0;
};
struct Dog : Animal {
  int legs() const override { return 4; }
  const char* sound() const override { return "woof"; }
};
struct Bird : Animal {
  int legs() const override { return 2; }
};
struct Swimmer {
  virtual ~Swimmer() {}
  virtual int depth() const { return 1; }
};
struct Duck : Bird, Swimmer {
  const char* sound() const override { return "quack"; }
  int depth() const override { return 2; }
};
struct Living {
  virtual ~Living() {}
  long cells = 1;
};
struct Plant : virtual Living {
  virtual int leaves() const { return 3; }
};
struct Fungus : virtual Living {
  virtual int spores() const { return 9; }
};
struct Lichen : Plant, Fungus {
  int leaves() const override { return 0; }
};
struct Error {
  int code;
  explicit Error(int c) : code(c) {}
  virtual ~Error() {}
};
struct NotFound : Error {
  NotFound() : Error(404) {}
};
template <typename T, int N> struct Cage {
  T* animals[N];
  int count = 0;
  void add(T* a) {
    if (count == N) throw Error(N);
    animals[count++] = a;
  }
};
int total_legs(Cage<Animal, 4>& c) {
  int n = 0;
  for (int i = 0; i < c.count; i++) n += c.animals[i]->legs();
  return n;
}
int find(int key) {
  if (key < 0) throw NotFound();
  return key * 2;
}
// Defined elsewhere, so it may throw anything: the handlers below stay.
int lookup(int key);
EXPORT int safe_find(int key) {
  try {
    return lookup(key) + find(key);
  } catch (const NotFound& e) {
    return -1;
  } catch (const Error& e) {
    return e.code;
  } catch (...) {
    return -2;
  }
}
int run() {
  static Dog d;
  static Duck k;
  static Lichen l;
  Cage<Animal, 4> c;
  try {
    c.add(&d);
    c.add(&k);
    lookup(c.count);
  } catch (Error& e) {
    return e.code;
  }
  return total_legs(c) + safe_find(3) + l.leaves() + k.depth();
}
}  // namespace zoo
extern "C" EXPORT int entry() { return zoo::run(); }
// Kept whole: a class with virtual bases, reached through a base pointer.
extern "C" EXPORT zoo::Plant* lichen() {
  static zoo::Lichen l;
  return &l;
}
extern "C" EXPORT int leaves(zoo::Plant* p) { return p->leaves(); }
