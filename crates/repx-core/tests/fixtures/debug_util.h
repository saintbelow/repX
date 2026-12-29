/* A second file for debug.c: its inline functions are inlined into it, so
 * the line table names two files and DWARF records the inlined calls. */
static inline __attribute__((always_inline)) int clamp(int v, int lo, int hi) {
  return v < lo ? lo : v > hi ? hi : v;
}
static inline __attribute__((always_inline)) unsigned checksum8(const unsigned char *p, unsigned n) {
  unsigned s = 0;
  for (unsigned i = 0; i < n; i++)
    s = (s + p[i]) & 0xff;
  return s;
}
