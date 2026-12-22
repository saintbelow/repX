/* A freestanding corpus for checking decoders against LLVM: loops, a
   switch (jump table), direct and indirect calls, integer and floating
   point arithmetic, bit operations, loads and stores of every width. */

typedef __UINT64_TYPE__ u64;
typedef __UINT32_TYPE__ u32;
typedef __UINT16_TYPE__ u16;
typedef __UINT8_TYPE__ u8;

extern void sink(long);
extern double fsink(double);
int counter;
static long table[16];
volatile u8 bytes[64];

__attribute__((noinline)) long add3(long a, long b, long c) { return a + b * c; }

long loop_sum(const int *p, int n) {
    long s = 0;
    for (int i = 0; i < n; i++)
        s += p[i] * (i ^ 3);
    return s;
}

int classify(int x) {
    switch (x) {
    case 0: return 11;
    case 1: return 23;
    case 2: return 37;
    case 3: return 41;
    case 4: return 59;
    case 5: return 61;
    case 6: return 79;
    case 7: return 83;
    default: return -1;
    }
}

u32 bits(u32 x, u32 y) {
    u32 r = (x << 3) | (y >> 5);
    r ^= ~x & 0x00ff00ffu;
    r = (r >> 7) | (r << 25);
    r += __builtin_popcountl(x) + __builtin_clzl(y | 1) + __builtin_ctzl(x | 0x100);
    return r & ~(y - 1);
}

u64 wide(u64 a, u64 b) {
    u64 m = a * b + (a >> 13) - (b << 7);
    return m / (b | 1) + m % 1000003;
}

#ifndef __bpf__ /* BPF has no signed division or floating point */
int sdiv(int a, int b) { return b ? a / b + a % b : 0; }

double fmath(double a, float b, int n) {
    double r = a * b + (double)n / 3.0;
    if (r > 100.0)
        r = r - a / (b + 1.0f);
    return fsink(r) * 0.5;
}

float fconv(int i, unsigned u) { return (float)i * 1.5f - (float)u; }
#endif

void mem(volatile u8 *p, u16 h, u32 w) {
    p[0] = (u8)h;
    *(volatile u16 *)(p + 2) = h;
    *(volatile u32 *)(p + 4) = w;
    p[8] = p[1] + p[3];
    table[w & 15] = (long)p[9] << 2;
}

typedef long (*fn)(long, long, long);
long indirect(fn f, long x) { return f(x, x + 1, x + 2) + add3(x, 2, 3); }

long recurse(long n) { return n <= 1 ? 1 : n * recurse(n - 1); }

void calls(void) {
    for (int i = 0; i < 8; i++) {
        sink(classify(i));
        counter += (int)loop_sum((const int *)table, i);
    }
    sink(indirect(add3, counter));
    sink((long)wide(counter, 77));
    sink(recurse(counter & 7));
    mem(bytes, (u16)counter, bits(counter, 9));
}
