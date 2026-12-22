/* Types for tools/types_check.py.
 *
 * The first part is laid out by repX and by clang on nine targets and every
 * offset compared. The second part is what tools/types_check.c's functions
 * use; their pseudo-C is compiled back and run against the originals.
 */
#ifndef TYPES_CHECK_H
#define TYPES_CHECK_H

#include <stddef.h>
#include <stdint.h>

/* ---- layouts ---- */

struct l_mixed { char a; int b; char c; };
struct l_double { char a; double d; };
struct l_llong { char a; long long ll; short s; };
struct l_ldouble { short s; long double ld; char c; };
struct l_long { char c; long l; };
struct l_array { int a[3]; char b; short c[3]; };
struct l_nest { char c; struct l_double inner; char d; };
union l_union { char c[5]; int i; double d; };
struct l_anon {
    int kind;
    union { int i; float f; char tag[6]; };
    struct { short x, y; };
    char tail;
};
struct l_bits1 { char a; int x : 4; int y : 30; short z : 3; };
struct l_bits2 { unsigned a : 3, b : 5; int : 0; signed char c : 2; };
struct l_bits3 { char a; unsigned long long b : 40; char c; };
struct l_bits4 { unsigned char a : 4; unsigned short b : 12; unsigned int c : 20; };
struct l_bits5 { int a : 7; int : 3; int b : 9; char c; };
struct l_bits6 { char c; int : 0; char d; };
struct l_bits7 { long long a : 1; char b; };
struct l_bits8 { char a; short b : 9; short c : 9; char d : 3; };
struct l_bits9 { unsigned int a : 31; unsigned char b : 2; unsigned int c : 2; };
struct l_bits10 { char a; long long b : 3; int c : 30; };
struct __attribute__((packed)) l_packed { char a; int b; short c; long long d; };
struct l_member_packed { char a; int b __attribute__((packed)); char c; };
#pragma pack(push, 2)
struct l_pack2 { char a; int b; double c; char d; };
#pragma pack(pop)
#pragma pack(push, 1)
struct l_pack1 { char a; int b; short c : 5; short d : 11; long long e; };
#pragma pack(pop)
#pragma pack(4)
struct l_pack4 { char a; double b; long long c; };
#pragma pack()
struct l_aligned { char a; int b __attribute__((aligned(16))); };
struct __attribute__((aligned(32))) l_aligned_struct { char a; };
struct l_alignas { char a; _Alignas(8) char b; char c; };
struct l_flex { int n; short data[]; };
struct l_ptrs { void *p; char *(*fn)(int); struct l_ptrs *next; char c; };
enum l_small { LS_A, LS_B };
enum __attribute__((packed)) l_tiny { LT_0, LT_1 = 200 };
enum __attribute__((packed)) l_tiny_neg { LTN_0 = -3, LTN_1 = 100 };
enum l_neg { LN_N = -1, LN_P = 1 };
struct l_enums { char c; enum l_tiny t; enum l_neg n; enum l_tiny_neg m; };
typedef struct { int x; char y; } l_typedef;
struct l_uses_typedef { char c; l_typedef t; l_typedef *p; };
struct l_inner_named { struct l_inner_tag { int a; char b; } in; char c; };
struct l_matrix { char c; int m[2][3]; short s; };
struct l_wchar { char c; wchar_t w; char d; };
struct l_fixed { char c; int64_t a; uint8_t b; uint16_t d; size_t e; };
#if __SIZEOF_POINTER__ == 8
struct l_wide { char c; __int128 big; char d; };
#endif
#define L_COUNT (2 * 3 + 1)
struct l_macro { char name[L_COUNT]; int n[sizeof(struct l_mixed) / 4]; };
struct l_offset { char pad[__builtin_offsetof(struct l_llong, s)]; char x; };

/* ---- what types_check.c uses ---- */

typedef long long i64;
typedef unsigned long long u64;

enum kind { K_NONE, K_INT = 2, K_TEXT, K_LIST = 7 };

struct point { int x, y; };

struct item {
    enum kind kind;
    short flags;
    unsigned char tag;
    union { int num; char text[12]; struct point pt; } u;
    struct item *next;
    i64 weight;
};

struct table {
    int count;
    struct item items[8];
    int index[8];
};

struct world {
    struct table tab;
    struct item *head;
    struct point path[6];
    char name[20];
    unsigned short ports[5];
    i64 total;
};

extern struct table g_spare;

int sum_weights(struct world *w, int k);
int count_kind(struct world *w, int k);
int path_len(struct world *w, int k);
int set_flags(struct world *w, int k);
int name_hash(struct world *w, int k);
int max_port(struct world *w, int k);
int nth_num(struct world *w, int k);
int reverse(struct world *w, int k);
int add_total(struct world *w, int k);
int tag_sum(struct world *w, int k);
int point_at(struct world *w, int k);
int copy_text(struct world *w, int k);
int find_heavy(struct world *w, int k);
int walk_items(struct world *w, int k);
int spare(struct world *w, int k);
int item_score(struct item *it);
int chain(struct world *w, int k);
int set_kinds(struct world *w, int k);

#endif
