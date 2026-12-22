/* A varied workload for crates/repx-debug/examples/audit.rs: each stage() call
   starts a different kind of code, much of it in the system's own library.
   On Windows (clang, MSVC's runtime) stage() is exported, because a PE keeps
   no symbols, and 128-bit division, which that runtime lacks, is left out.
   Elsewhere, `audit features` instead exercises the debugger's features
   (breakpoints with conditions, watchpoints, signals, threads, libraries, the
   environment), and `audit wait` runs until killed, to be attached to. */
/* glibc declares pthread_setname_np only for GNU programs. */
#ifdef __linux__
#define _GNU_SOURCE
#endif
#include <ctype.h>
#ifndef _WIN32
#include <dlfcn.h>
#include <fcntl.h>
#include <pthread.h>
#include <signal.h>
#include <unistd.h>
#endif
#ifdef __linux__
#include <sys/prctl.h>
#endif
#include <setjmp.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#define FOUND __declspec(dllexport)
#else
#define FOUND
#endif

FOUND __attribute__((noinline)) void stage(int n) { __asm__ volatile("" ::"r"(n)); }
static volatile unsigned long long sink;
static int by_value(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }
static int kind(int c) {
  switch (c) {
    case 'a': return 1; case 'e': return 2; case 'i': return 3; case 'o': return 4; case 'u': return 5;
    case ' ': return 6; case '.': return 7; case '0': return 8; default: return isdigit(c) ? 9 : 0;
  }
}
static unsigned crc(const unsigned char *p, size_t n) {
  unsigned c = ~0u;
  while (n--) { c ^= *p++; for (int k = 0; k < 8; k++) c = c >> 1 ^ (0xedb88320u & -(c & 1)); }
  return ~c;
}
struct packed { unsigned a : 3, b : 11, c : 18; signed char d; short e; } ;

/* ---- for the debugger's features (macOS and Linux) ---- */
#ifndef _WIN32
volatile int counter;
const char *volatile env_seen;
static volatile int got_signal, release;
__attribute__((noinline)) int tick(int n) { counter += n; return counter; }
__attribute__((noinline)) void in_thread(void) { __asm__ volatile(""); }
__attribute__((noinline)) void done(int n) { __asm__ volatile("" ::"r"(n)); }
static void on_usr1(int s) { got_signal = s; }
static void *worker(void *p) {
#ifdef __APPLE__
  pthread_setname_np("repx-worker");
#else
  pthread_setname_np(pthread_self(), "repx-worker");
#endif
  in_thread();
  while (!release) usleep(1000);
  return p;
}
static int features(void) {
  const char *v = getenv("REPX_CHECK");
  env_seen = v ? v : "unset";
  printf("env %s\n", env_seen);
  fflush(stdout);
  int fd = open("/dev/null", O_RDONLY);
  for (int i = 1; i <= 5; i++) tick(i);
  signal(SIGUSR1, on_usr1);
  raise(SIGUSR1);
  pthread_t t;
  pthread_create(&t, 0, worker, 0);
  usleep(20000);
  release = 1;
  pthread_join(t, 0);
#ifdef __APPLE__
  void *h = dlopen("/usr/lib/libz.1.dylib", RTLD_NOW);
#else
  void *h = dlopen("libz.so.1", RTLD_NOW);
#endif
  done(counter + got_signal + (h != 0) + (fd >= 0));
  printf("counter %d signal %d library %d\n", counter, got_signal, h != 0);
  return 0;
}
#endif

int main(int argc, char **argv) {
#ifndef _WIN32
  if (argc > 1 && !strcmp(argv[1], "features")) return features();
  if (argc > 1 && !strcmp(argv[1], "wait")) {
#ifdef __linux__
    prctl(PR_SET_PTRACER, (unsigned long)-1, 0, 0, 0); /* any debugger may attach */
#endif
    for (;;) { tick(1); usleep(2000); }
  }
#endif
  char text[512];
  int v[64];
  stage(1);
  for (int i = 0; i < 64; i++) v[i] = i * 7919 % 101 - 50;
  qsort(v, 64, sizeof *v, by_value);
  stage(2);
  snprintf(text, sizeof text, "%d %s %#llx %-8.3f|%5c %e", v[3], "text", 0x1234567890abcdefull, 3.14159, 'x', 1e-9);
  stage(3);
  sink += strtoull("18446744073709551557", NULL, 10) + strtol("-0x7fff", NULL, 16) + (unsigned long long)strtod("6.02e23", NULL);
  stage(4);
  char *p[16];
  for (int i = 0; i < 16; i++) { p[i] = calloc(1, 24 << (i % 6)); memset(p[i], i, 20); }
  for (int i = 0; i < 16; i += 2) free(p[i]);
  for (int i = 1; i < 16; i += 2) p[i] = realloc(p[i], 5000), free(p[i]);
  stage(5);
  sink += crc((unsigned char *)text, 200);
  for (const char *s = "now is the time. 0 for 9 good"; *s; s++) sink += kind(*s);
  stage(6);
#if defined(__SIZEOF_INT128__) && !defined(_WIN32)
  unsigned __int128 w = 1;
  for (unsigned long long i = 1; i < 40; i++) w = w * (i | 0x100000001ull) + (w >> 64) % i;
  sink += (unsigned long long)(w >> 64) / 977 + (long long)w % 12345;
#else
  unsigned long long w = 1, h = 0;
  for (unsigned long long i = 1; i < 40; i++) {
    unsigned long long m = i | 0x100000001ull, lo = (w & 0xffffffffu) * (m & 0xffffffffu);
    h = h * m + (w >> 32) * (m >> 32) + (lo >> 63) + h % i;
    w = w * m + h % i;
  }
  sink += h / 977 + (long long)w % 12345;
#endif
  stage(7);
  struct packed k = {5, 1000, 99999, -3, -300};
  for (int i = 0; i < 50; i++) { k.a++; k.b -= k.a; k.c ^= k.b << 3; k.d += k.c; k.e = (short)(k.e * k.d); }
  sink += k.c + k.d + k.e;
  stage(8);
  atomic_int n = 0;
  atomic_llong m = 1;
  for (int i = 0; i < 30; i++) { atomic_fetch_add(&n, i); atomic_fetch_xor(&m, n); int want = n; atomic_compare_exchange_strong(&n, &want, i); }
  sink += n + m;
  stage(9);
  jmp_buf j;
  volatile int again = 0;
  if (setjmp(j) < 3) longjmp(j, ++again);
  stage(10);
  time_t t = 1700000000;
  struct tm *g = gmtime(&t);
  strftime(text, sizeof text, "%Y-%m-%d %H:%M:%S", g);
  puts(text);
  return 0;
}
