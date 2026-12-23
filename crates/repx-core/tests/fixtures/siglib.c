/* A small library for repX's signature tests (tools/make_sig_fixtures.sh):
 * built into libsig.a, then linked into a stripped program, whose copies of
 * these functions the library's signatures must name. */
unsigned sig_strlen(const char *s) { unsigned n = 0; while (s[n]) n++; return n; }
int sig_strcmp(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return (unsigned char)*a - (unsigned char)*b; }
void *sig_memset(void *d, int c, unsigned long n) { unsigned char *p = d; while (n--) *p++ = (unsigned char)c; return d; }
void *sig_memcpy(void *d, const void *s, unsigned long n) { unsigned char *p = d; const unsigned char *q = s; while (n--) *p++ = *q++; return d; }
unsigned sig_crc32(const unsigned char *p, unsigned long n) {
  unsigned c = ~0u;
  while (n--) { c ^= *p++; for (int k = 0; k < 8; k++) c = c & 1 ? 0xedb88320u ^ (c >> 1) : c >> 1; }
  return ~c;
}
unsigned sig_fnv1a(const char *s) { unsigned h = 2166136261u; while (*s) { h ^= (unsigned char)*s++; h *= 16777619u; } return h; }
int sig_atoi(const char *s) { int v = 0, neg = 0; if (*s == '-') { neg = 1; s++; } while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0'); return neg ? -v : v; }
void sig_sort(int *a, int n) { for (int i = 1; i < n; i++) { int v = a[i], j = i - 1; while (j >= 0 && a[j] > v) { a[j + 1] = a[j]; j--; } a[j + 1] = v; } }
int sig_find(const int *a, int n, int v) { int lo = 0, hi = n - 1; while (lo <= hi) { int m = (lo + hi) / 2; if (a[m] == v) return m; if (a[m] < v) lo = m + 1; else hi = m - 1; } return -1; }
extern int sig_log(const char *what, int code);
int sig_check(const char *what, int code) { if (!code) return 0; int r = sig_log(what, code * 3 + 1); return r ^ (code << 2); }
