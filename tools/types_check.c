// Functions for tools/types_check.py: each reads or changes a `struct world`
// and returns an int. Their pseudo-C, read through types_check.h, is compiled
// back and run next to them.
#include <stddef.h>
#include <stdint.h>
#include "types_check.h"

#define F __attribute__((noinline))

struct table g_spare;

F int sum_weights(struct world *w, int k) {
    i64 s = k;
    for (struct item *it = w->head; it; it = it->next)
        s += it->weight;
    return (int)(s ^ s >> 32);
}

F int count_kind(struct world *w, int k) {
    int n = 0;
    for (int i = 0; i < w->tab.count; i++)
        if (w->tab.items[i].kind == K_TEXT || (k & 1 && w->tab.items[i].kind == K_LIST))
            n++;
    return n;
}

F int path_len(struct world *w, int k) {
    int d = 0;
    for (int i = 1; i < 6; i++) {
        int dx = w->path[i].x - w->path[i - 1].x, dy = w->path[i].y - w->path[i - 1].y;
        d += (dx < 0 ? -dx : dx) + (dy < 0 ? -dy : dy);
    }
    return d + k;
}

F int set_flags(struct world *w, int k) {
    for (int i = 0; i < w->tab.count; i++)
        w->tab.items[i].flags |= 1 << (k & 7);
    return w->tab.items[k & 7].flags;
}

F int name_hash(struct world *w, int k) {
    unsigned h = 2166136261u + k;
    for (int i = 0; i < 20 && w->name[i]; i++)
        h = (h ^ (unsigned char)w->name[i]) * 16777619u;
    return (int)h;
}

F int max_port(struct world *w, int k) {
    int m = k & 0xff;
    for (int i = 0; i < 5; i++)
        if (w->ports[i] > m)
            m = w->ports[i];
    return m;
}

F int nth_num(struct world *w, int k) {
    int s = 0;
    for (int i = 0; i < (k & 7); i++)
        s += w->tab.items[w->tab.index[i] & 7].u.num;
    return s;
}

F int reverse(struct world *w, int k) {
    struct item *prev = 0, *it = w->head;
    int n = k & 1;
    while (it) {
        struct item *next = it->next;
        it->next = prev;
        prev = it;
        it = next;
        n++;
    }
    w->head = prev;
    return n;
}

F int add_total(struct world *w, int k) {
    w->total += k;
    w->tab.count = k & 7;
    return (int)w->total;
}

F int tag_sum(struct world *w, int k) {
    int s = 0;
    for (int i = 0; i < 8; i++)
        s += w->tab.items[i].tag;
    return s - k;
}

F int point_at(struct world *w, int k) {
    struct point *p = &w->path[k & 3];
    return p->x * 3 + p->y;
}

F int copy_text(struct world *w, int k) {
    struct item *src = &w->tab.items[k & 7];
    int i = 0;
    for (; i < 11 && src->u.text[i]; i++)
        w->name[i] = src->u.text[i];
    w->name[i] = 0;
    return i;
}

F int find_heavy(struct world *w, int k) {
    for (struct item *it = w->tab.items; it < w->tab.items + 8; it++)
        if (it->weight > k)
            return (int)(it - w->tab.items);
    return -1;
}

F int walk_items(struct world *w, int k) {
    int s = 0;
    struct item *end = w->tab.items + (w->tab.count & 7);
    for (struct item *it = w->tab.items; it != end; it++)
        s += it->u.pt.x - it->u.pt.y + it->tag;
    return s + k;
}

F int spare(struct world *w, int k) {
    g_spare.count += k;
    g_spare.items[k & 7].weight += w->total;
    return (int)g_spare.items[k & 7].weight + g_spare.count;
}

F int item_score(struct item *it) {
    return it->flags * 2 + it->tag + (it->kind == K_INT ? it->u.num : 0);
}

F int chain(struct world *w, int k) {
    int s = 0;
    for (struct item *it = w->head; it && k-- > 0; it = it->next)
        s += item_score(it);
    return s;
}

F int set_kinds(struct world *w, int k) {
    int n = 0;
    for (struct item *it = w->head; it; it = it->next) {
        if (it->weight < k) {
            it->kind = K_NONE;
            n++;
        } else if (it->kind == K_NONE) {
            it->kind = K_LIST;
        }
    }
    return n;
}

// ---- for the driver; not checked ----

static uint64_t seed_state;
static uint64_t rnd(void) {
    seed_state ^= seed_state << 13;
    seed_state ^= seed_state >> 7;
    seed_state ^= seed_state << 17;
    return seed_state;
}

/// A random world; the same seed always gives the same one.
static void fill(struct world *w, uint64_t seed) {
    seed_state = seed * 0x9e3779b97f4a7c15ull + 1;
    unsigned char *b = (unsigned char *)w;
    for (size_t i = 0; i < sizeof *w; i++)
        b[i] = 0;
    w->tab.count = rnd() % 9;
    static const enum kind kinds[] = {K_NONE, K_INT, K_TEXT, K_LIST};
    for (int i = 0; i < 8; i++) {
        struct item *it = &w->tab.items[i];
        it->kind = kinds[rnd() % 4];
        it->flags = (short)rnd();
        it->tag = (unsigned char)rnd();
        if (it->kind == K_TEXT) {
            int n = rnd() % 12;
            for (int j = 0; j < n; j++)
                it->u.text[j] = 'a' + rnd() % 26;
        } else {
            it->u.pt.x = (int)(rnd() % 2001) - 1000;
            it->u.pt.y = (int)(rnd() % 2001) - 1000;
        }
        it->weight = (int64_t)(rnd() % 20001) - 10000;
        w->tab.index[i] = (int)(rnd() % 64);
    }
    int n = rnd() % 9, used[8] = {0};
    struct item *prev = 0;
    for (int i = 0; i < n; i++) {
        int j = rnd() % 8;
        if (used[j])
            continue;
        used[j] = 1;
        w->tab.items[j].next = prev;
        prev = &w->tab.items[j];
    }
    w->head = prev;
    for (int i = 0; i < 6; i++) {
        w->path[i].x = (int)(rnd() % 201) - 100;
        w->path[i].y = (int)(rnd() % 201) - 100;
    }
    int len = rnd() % 20;
    for (int i = 0; i < len; i++)
        w->name[i] = 'A' + rnd() % 26;
    for (int i = 0; i < 5; i++)
        w->ports[i] = (unsigned short)rnd();
    w->total = (int64_t)(rnd() % 100000);
}

/// Pointers as item numbers, so two worlds compare by content.
static void canon(struct world *w) {
    for (int i = 0; i < 8; i++) {
        struct item *n = w->tab.items[i].next;
        w->tab.items[i].next = n ? (struct item *)(intptr_t)(n - w->tab.items + 1) : 0;
    }
    w->head = w->head ? (struct item *)(intptr_t)(w->head - w->tab.items + 1) : 0;
}
