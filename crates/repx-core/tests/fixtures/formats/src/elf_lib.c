/* An ELF shared library with one of each dynamic structure repX reads.
   Built for several CPUs by tools/make_fixtures_formats.sh. */
extern int dep_func(int);
extern int dep_value;

/* The ABI tag note, as glibc's crt1.o carries it: Linux 3.2.0. */
__attribute__((section(".note.ABI-tag"), aligned(4), used)) static const struct {
  unsigned namesz, descsz, type;
  char name[4];
  unsigned desc[4];
} abi_tag = {4, 16, 1, "GNU", {0, 3, 2, 0}};

__thread int per_thread = 3;
int counter = 1;
static int started;

__attribute__((noinline)) int repx_add(int a, int b) { return a + b + dep_value; }
__attribute__((noinline)) int repx_mul(int a, int b) { return a * b + dep_func(a); }
int (*const table[])(int, int) = {repx_add, repx_mul};
int (*imported)(int) = dep_func;
const char *greeting = "hello from repX";

__attribute__((constructor)) static void start(void) { started = counter + per_thread; }
__attribute__((destructor)) static void stop(void) { started = 0; }

int repx_pick(int n) {
  switch (n & 7) {
  case 0: return table[0](n, 1);
  case 1: return table[1](n, 2);
  case 2: return imported(n);
  case 3: return per_thread + started;
  case 4: return greeting[n & 3];
  case 5: return counter++;
  default: return -1;
  }
}
