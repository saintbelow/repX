// What a real CPU makes of NaNs, infinities and zeros, as the table
// crates/repx-core/tests/fixtures/nans.txt.xz that the emulator is checked
// against (tests/nans.rs). Which NaN an operation gives differs between x86
// and AArch64, so the table has both. On an Apple silicon Mac:
//
//   cc -O1 -arch arm64  -o a64 tools/nan_table.c
//   cc -O1 -arch x86_64 -o x64 tools/nan_table.c     (runs under Rosetta)
//   (./a64; ./x64) | xz -9e > crates/repx-core/tests/fixtures/nans.txt.xz
//
// Each line: CPU, instruction, operands and result, as the bits of doubles
// or (in names ending in `s`) floats.
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const uint64_t D[] = {
    0xbff0000000000000, 0x3ff0000000000000, 0x7ff0000000000000, 0xfff0000000000000,
    0,                  0x8000000000000000, 0x7ff8000000000001, 0xfff8000000000002,
    0x7ff0000000000003, 0xfff0000000000004};
static const uint32_t F[] = {0xbf800000, 0x3f800000, 0x7f800000, 0xff800000, 0,
                             0x80000000, 0x7fc00001, 0xffc00002, 0x7f800003, 0xff800004};
#define N 10

#if defined(__x86_64__)
#define CPU "x64"
#define OP2(T, R, name, ins)                                                   \
  static T name(T a, T b) {                                                    \
    R x, y;                                                                    \
    memcpy(&x, &a, sizeof a), memcpy(&y, &b, sizeof b);                        \
    __asm__ volatile(ins " %1, %0" : "+x"(x) : "x"(y));                        \
    memcpy(&a, &x, sizeof a);                                                  \
    return a;                                                                  \
  }
#define PAIR(op)                                                               \
  OP2(uint64_t, double, op##d, #op "sd") OP2(uint32_t, float, op##s, #op "ss")
PAIR(add) PAIR(sub) PAIR(mul) PAIR(div) PAIR(min) PAIR(max) PAIR(sqrt)
#define ALL(f) f(add) f(sub) f(mul) f(div) f(min) f(max) f(sqrt)
#else
#define CPU "a64"
#define OP(T, R, m, name, ins, args)                                           \
  static T name(T a, T b, T c) {                                               \
    R x, y, z, r;                                                              \
    memcpy(&x, &a, sizeof a), memcpy(&y, &b, sizeof b), memcpy(&z, &c, sizeof c); \
    __asm__ volatile(ins " %" m "0" args : "=w"(r) : "w"(x), "w"(y), "w"(z));  \
    memcpy(&a, &r, sizeof a);                                                  \
    return a;                                                                  \
  }
#define ONE(op)                                                                \
  OP(uint64_t, double, "d", op##d, "f" #op, ", %d1")                           \
  OP(uint32_t, float, "s", op##s, "f" #op, ", %s1")
#define TWO(op)                                                                \
  OP(uint64_t, double, "d", op##d, "f" #op, ", %d1, %d2")                      \
  OP(uint32_t, float, "s", op##s, "f" #op, ", %s1, %s2")
#define THREE(op)                                                              \
  OP(uint64_t, double, "d", op##d, "f" #op, ", %d1, %d2, %d3")                 \
  OP(uint32_t, float, "s", op##s, "f" #op, ", %s1, %s2, %s3")
ONE(sqrt) ONE(neg) ONE(abs) ONE(rintz) ONE(rintm) ONE(rintp)
TWO(add) TWO(sub) TWO(mul) TWO(div)
THREE(madd) THREE(msub) THREE(nmadd) THREE(nmsub)
#define ALL1(f) f(sqrt) f(neg) f(abs) f(rintz) f(rintm) f(rintp)
#define ALL2(f) f(add) f(sub) f(mul) f(div)
#define ALL3(f) f(madd) f(msub) f(nmadd) f(nmsub)
#endif

#define EACH(i) for (int i = 0; i < N; i++)
int main(void) {
#if defined(__x86_64__)
#define ROW(op)                                                                \
  EACH(i) EACH(j) {                                                            \
    printf(CPU " " #op "d %" PRIx64 " %" PRIx64 " = %" PRIx64 "\n", D[i], D[j], op##d(D[i], D[j])); \
    printf(CPU " " #op "s %x %x = %x\n", F[i], F[j], op##s(F[i], F[j]));       \
  }
  ALL(ROW)
#else
#define ROW1(op)                                                               \
  EACH(i) {                                                                    \
    printf(CPU " " #op "d %" PRIx64 " = %" PRIx64 "\n", D[i], op##d(D[i], 0, 0)); \
    printf(CPU " " #op "s %x = %x\n", F[i], op##s(F[i], 0, 0));                \
  }
#define ROW2(op)                                                               \
  EACH(i) EACH(j) {                                                            \
    printf(CPU " " #op "d %" PRIx64 " %" PRIx64 " = %" PRIx64 "\n", D[i], D[j], op##d(D[i], D[j], 0)); \
    printf(CPU " " #op "s %x %x = %x\n", F[i], F[j], op##s(F[i], F[j], 0));    \
  }
#define ROW3(op)                                                               \
  EACH(i) EACH(j) EACH(k) {                                                    \
    printf(CPU " " #op "d %" PRIx64 " %" PRIx64 " %" PRIx64 " = %" PRIx64 "\n", D[i], D[j], D[k], op##d(D[i], D[j], D[k])); \
    printf(CPU " " #op "s %x %x %x = %x\n", F[i], F[j], F[k], op##s(F[i], F[j], F[k])); \
  }
  ALL1(ROW1) ALL2(ROW2) ALL3(ROW3)
#endif
}
