// Functions for tools/decompile_check.py. Each must be pure: same inputs,
// same result, no pointers in or out.
typedef long long i64; typedef unsigned long long u64; typedef int i32; typedef unsigned u32; typedef unsigned char u8;
#define F __attribute__((noinline))
F i64 t_arith(i64 a, i64 b) { return (a + b) * 3 - (a ^ b) + (b >> 2); }
F i32 t_max3(i32 a, i32 b, i32 c) { i32 m = a; if (b > m) m = b; if (c > m) m = c; return m; }
F u32 t_umax(u32 a, u32 b) { return a > b ? a : b; }
F i64 t_sum(i64 n, i64 k) { i64 s = 0; for (i64 i = 0; i < (n & 63); i++) { if (i == k) continue; s += i * i ^ k; } return s; }
F i32 t_collatz(u32 n) { i32 c = 0; n = (n & 1023) + 1; while (n != 1) { n = n & 1 ? 3 * n + 1 : n / 2; c++; } return c; }
F i32 t_switch(i32 x, i32 y) { switch (x & 15) { case 0: return y + 1; case 1: return y * 7; case 2: return y - 100; case 3: return y ^ 0x55; case 4: return y << 3; case 5: return -y; case 7: return y | 0xf0; case 9: return ~y; default: return 42; } }
F i32 t_jump(i32 x, i32 y) { i32 r = y; switch (x & 15) { case 0: r += t_umax(y, 3); break; case 1: r *= 7; break; case 2: r -= t_umax(9, y); break; case 3: r ^= 0x55; case 4: r <<= 3; break; case 5: r = -r; break; case 6: r /= 3; break; case 7: r |= 0xf0; break; case 8: r = t_umax(r, 77) + 1; break; default: r = 42; } return r + 1; }
F i32 t_and(i32 a, i32 b, i32 c) { if (a > 10 && b < 20 && c != 5) return a + b; if (a < 0 || c == 7) return b - c; return 1; }
F u64 t_hash(u64 a, u64 b) { u64 h = 0xcbf29ce484222325ull; for (int i = 0; i < 8; i++) { h ^= (a >> (i * 8)) & 0xff; h *= 0x100000001b3ull; } return h ^ b; }
F i64 t_div(i64 a, i64 b) { b = (b & 1023) + 1; return a / b + a % b; }
F u32 t_udiv(u32 a, u32 b) { b = (b & 1023) + 1; return a / b * 5 + a % b; }
F i32 t_const_div(i32 a) { return a / 7 + a % 10; }
F u32 t_bits(u32 x) { u32 n = 0; while (x) { x &= x - 1; n++; } return n; }
F u32 t_rev(u32 x) { x = (x >> 1 & 0x55555555) | (x & 0x55555555) << 1; x = (x >> 2 & 0x33333333) | (x & 0x33333333) << 2; return (x >> 4 & 0x0f0f0f0f) | (x & 0x0f0f0f0f) << 4; }
F i64 t_fib(i64 n) { n &= 15; return n < 2 ? n : t_fib(n - 1) + t_fib(n - 2); }
F i64 t_nested(i64 a, i64 b) { i64 s = 0; for (int i = 0; i < (a & 7); i++) for (int j = i; j < (b & 7); j++) { if (((i * j) & 3) == 2) break; s += i * 10 + j; } return s; }
F i64 t_gcd(i64 a, i64 b) { a &= 0xffff; b &= 0xffff; while (b) { i64 t = a % b; a = b; b = t; } return a; }
F i32 t_sx(i32 a, i32 b) { return (signed char)a * (short)b + (u8)a; }
F i64 t_widen(i32 a, u32 b) { return (i64)a * 3 + (u64)b * 5 + ((i64)a << 7); }
F i32 t_narrow(i64 a, i64 b) { return (i32)(a >> 5) ^ (short)(b >> 3) ^ (u8)(a + b); }
F i64 t_clamp(i64 x, i64 y) { y &= 255; if (x < -50) x = -50; else if (x > 50) x = 50; do { x += 3; y--; } while (y > 0 && x < 100); return x * 2 + y; }
static const i32 tab[8] = {3, 1, 4, 1, 5, 9, 2, 6};
F i32 t_table(i32 i, i32 k) { i32 s = 0; for (int j = 0; j <= (i & 7); j++) s += tab[j] * k; return s; }
F i64 t_cmps(i64 a, i64 b) { return (a < b) + 2 * ((u64)a < (u64)b) + 4 * (a == b) + 8 * (a > 5); }
F i32 t_bytes(u32 x) { i32 n = 0; for (int i = 0; i < 4; i++) { signed char c = x >> (i * 8); if (c < 0) n -= c; else if (c == 'x') n += 100; else n += c; } return n; }
F i32 t_calls(i32 a, i32 b) { i32 x = t_max3(a, b, 7); i32 y = t_umax(a, x); return t_and(x, y, b) + t_sx(y, a); }
F i32 t_early(i32 a, i32 b) { for (i32 i = 0; i < 50; i++) { if (a == i * 3) return i; if (b == i) return -i; a ^= b + i; } return a; }
