// An x86-64 program for macOS 10.14, which links with dyld info opcodes
// (rebase, bind, lazy and weak binding) instead of chained fixups.
#include <cstdio>
#include <cstdlib>

template <typename T> struct Box {
  T value;
  __attribute__((noinline)) T get() const { return value; }
};

// Weak definitions that other images may coalesce with.
void *operator new(size_t n) { return malloc(n ? n : 1); }
void operator delete(void *p) noexcept { free(p); }
inline int shared_inline(int x) { return x * 7; }

int (*fp)(int) = shared_inline;
const char *names[] = {"zero", "one", "two"};
extern "C" int rx_exported_function(int x) { return x + 1; }

int main(int argc, char **) {
  Box<int> *b = new Box<int>{argc};
  int r = b->get() + fp(argc);
  printf("%s %d\n", names[argc % 3], r);
  delete b;
  return rx_exported_function(r) & 0xff;
}
