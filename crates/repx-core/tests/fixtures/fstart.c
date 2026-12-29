/* Functions nothing calls: in a stripped program without unwind tables,
 * only Ghidra's function-start patterns find them. Built by
 * tools/make_fstart_fixtures.sh for several CPUs, each with and without its
 * symbol table (the truth). Needs no C library. */
#define KEEP __attribute__((used, noinline))

typedef unsigned long word;

KEEP word mix(word a, word b) { return (a * 31u) ^ (b + 7u); }

KEEP word sum(const word *p, int n) {
  word s = 0;
  for (int i = 0; i < n; i++)
    s += p[i];
  return s;
}

KEEP word fold(word a, word b, word c, word d, word e, word f) {
  word x = mix(a, b) + mix(c, d) * mix(e, f);
  return x ^ (x >> 7);
}

KEEP int classify(int c) {
  if (c >= '0' && c <= '9')
    return 1;
  if ((c | 32) >= 'a' && (c | 32) <= 'z')
    return 2;
  return c == ' ' ? 3 : 0;
}

KEEP word walk(word *buf, int n) {
  word local[16];
  for (int i = 0; i < 16; i++)
    local[i] = (word)i * 3u;
  for (int i = 0; i < n; i++)
    buf[i] = mix(buf[i], local[i & 15]);
  return sum(buf, n);
}

KEEP int count_bits(word v) {
  int n = 0;
  while (v) {
    v &= v - 1;
    n++;
  }
  return n;
}

KEEP word reverse(word *p, int n) {
  for (int i = 0, j = n - 1; i < j; i++, j--) {
    word t = p[i];
    p[i] = p[j];
    p[j] = t;
  }
  return n ? p[0] : 0;
}

KEEP word deep(word a, word b, word c) {
  word t[8];
  for (int i = 0; i < 8; i++)
    t[i] = fold(a, b, c, (word)i, a ^ b, b ^ c);
  return reverse(t, 8) + walk(t, 8) + (word)count_bits(a);
}

KEEP int parse(const char *s) {
  int v = 0;
  while (classify(*s) == 1)
    v = v * 10 + (*s++ - '0');
  return v;
}

KEEP word table_lookup(int k) {
  static const word t[8] = {2, 3, 5, 7, 11, 13, 17, 19};
  return t[k & 7] * (word)k;
}

KEEP word chain(word x) { return table_lookup((int)x) + mix(x, x) + deep(x, 1, 2); }

int main(void) { return 0; }
