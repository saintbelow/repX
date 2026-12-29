/* Control flow for repX's analyzer tests (tools/make_flow_fixtures.sh builds
 * it for several CPUs and compilers): a switch dense enough for a jump
 * table, functions that never return and their callers, tail calls, and a
 * table of function pointers that nothing calls directly. */
#ifdef _WIN32
#define EXPORT __declspec(dllexport)
#else
#define EXPORT __attribute__((visibility("default")))
#endif
extern void abort(void);
extern int report(const char *what, int code);

/* A dense switch: 16 cases, one jump table on every CPU. */
EXPORT int dispatch(int op, int a, int b) {
  switch (op) {
  case 0: return report("add", a + b);
  case 1: return report("sub", a - b);
  case 2: return report("mul", a * b);
  case 3: return report("div", b ? a / b : 0);
  case 4: return report("and", a & b);
  case 5: return report("or", a | b);
  case 6: return report("xor", a ^ b);
  case 7: return report("shl", a << (b & 31));
  case 8: return report("shr", a >> (b & 31));
  case 9: return report("min", a < b ? a : b);
  case 10: return report("max", a > b ? a : b);
  case 11: return report("neg", -a);
  case 12: return report("not", ~a);
  case 13: return report("abs", a < 0 ? -a : a);
  case 14: return report("eq", a == b);
  case 15: return report("ne", a != b);
  default: return -1;
  }
}

/* Never returns: calls abort. */
__attribute__((noinline)) static void fail(const char *why) {
  report(why, 1);
  abort();
}
/* Never returns either, only because what it calls never does. */
__attribute__((noinline)) static void die(int code) {
  report("die", code);
  fail("dying");
}
EXPORT int check(int v) {
  if (v < 0) die(v);
  return v * 3;
}

/* Tail calls: the last thing each does is call another. */
__attribute__((noinline)) static int work(int x) { return report("work", x) * 2; }
EXPORT int forward(int x) { return work(x + 1); }
EXPORT int twice(int x) { return forward(x) + forward(x + 1); }

/* Reached only through this table, never called directly. */
__attribute__((noinline)) static int on_open(int x) { return report("open", x); }
__attribute__((noinline)) static int on_read(int x) { return report("read", x) + 1; }
__attribute__((noinline)) static int on_write(int x) { return report("write", x) + 2; }
__attribute__((noinline)) static int on_close(int x) { return report("close", x) + 3; }
static int (*const handlers[])(int) = {on_open, on_read, on_write, on_close};
EXPORT int handle(unsigned which, int x) { return which < 4 ? handlers[which](x) : -1; }
EXPORT int (*handler_table(void))(int) { return handlers[0]; }

/* Reached only through this table, which leaves the file: nothing in the
 * code calls or jumps to them. */
__attribute__((noinline)) static int on_flush(int x) { return report("flush", x) + 4; }
__attribute__((noinline)) static int on_seek(int x) { return report("seek", x) + 5; }
__attribute__((noinline)) static int on_sync(int x) { return report("sync", x) + 6; }
static int (*const more_handlers[])(int) = {on_flush, on_seek, on_sync};
EXPORT int (*const *more(void))(int) { return more_handlers; }
