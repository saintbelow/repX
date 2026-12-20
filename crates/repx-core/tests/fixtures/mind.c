// Known behaviours for the reasoning engine's tests (crates/repx-assist/tests/mind.rs).
// Build: clang -target {x86_64,aarch64}-linux-gnu -O1 -fno-stack-protector -fno-vectorize -fno-unroll-loops -c mind.c
typedef unsigned char u8; typedef unsigned u32; typedef unsigned long long u64; typedef unsigned long size_t;
extern int socket(int, int, int), connect(int, const void *, int), bind(int, const void *, int), listen(int, int), accept(int, void *, void *);
extern long send(int, const void *, size_t, int), ptrace(int, ...); extern int system(const char *), mprotect(void *, size_t, int), getopt(int, char *const *, const char *);
extern void *malloc(size_t), *fopen(const char *, const char *), exit(int); extern int printf(const char *, ...), puts(const char *);
// --- positives ---
u64 hash_name(const u8 *s) { u64 h = 0xcbf29ce484222325ull; while (*s) { h ^= *s++; h *= 0x100000001b3ull; } return h; }
u32 checksum(const u8 *p, size_t n) { u32 c = ~0u; while (n--) { c ^= *p++; for (int k = 0; k < 8; k++) c = c & 1 ? c >> 1 ^ 0xedb88320u : c >> 1; } return ~c; }
void unmask_bytes(u8 *p, size_t n, u8 key) { for (size_t i = 0; i < n; i++) p[i] ^= key + (u8)i; }
int call_home(const void *addr) { int s = socket(2, 1, 0); if (connect(s, addr, 16)) return -1; return (int)send(s, "hello", 5, 0); }
int serve(const void *addr) { int s = socket(2, 1, 0); bind(s, addr, 16); listen(s, 5); return accept(s, 0, 0); }
int run_it(void) { return system("id > /dev/null") + 1; }
int make_code(void *p) { return mprotect(p, 4096, 7); }
int watch_for_debugger(void) { return ptrace(0, 0, 0, 0) == -1 ? 1 : 0; }
void show_help(const char *me) { puts("usage: demo [-v] file"); printf("%s\n", me); }
int read_options(int c, char **v) { int o, n = 0; while ((o = getopt(c, v, "vh")) != -1) n += o == 'v'; return n; }
void die(const char *why) { printf("fatal: %s\n", why); exit(1); }
void *new_buffer(size_t n) { return malloc(n + 16); }
struct tree { struct tree *l, *r; int v; };
int tree_sum(struct tree *t) { return t ? tree_sum(t->l) + tree_sum(t->r) + t->v : 0; }
// --- look-alikes that should stay quiet ---
void sort_ints(int *a, int n) { for (int i = 0; i < n; i++) for (int j = i + 1; j < n; j++) if (a[j] < a[i]) { int t = a[i]; a[i] = a[j]; a[j] = t; } }
void matmul(const int *a, const int *b, int *c, int n) { for (int i = 0; i < n; i++) for (int j = 0; j < n; j++) { int s = 0; for (int k = 0; k < n; k++) s += a[i * n + k] * b[k * n + j]; c[i * n + j] = s; } }
size_t text_length(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
void copy_bytes(u8 *d, const u8 *s, size_t n) { while (n--) *d++ = *s++; }
int make_data(void *p) { return mprotect(p, 4096, 3); }
int start(int c, char **v) { if (read_options(c, v)) show_help(v[0]); if (watch_for_debugger()) die("traced"); return call_home(new_buffer(16)) + run_it(); }
