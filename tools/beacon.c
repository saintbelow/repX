/* beacon: a small program for repX's tour (tools/tour.mjs). It has the
   shapes analysts meet every day: a key check over a table, a string hash,
   a linked list of structures, a switch, string commands and library calls.

       cc -O2 -o beacon beacon.c
       ./beacon RFXDOSXJWBYHPEPU list scan list                             */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum mode { MODE_IDLE, MODE_SCAN = 3, MODE_SEND, MODE_STOP };

struct peer {
    uint32_t id;
    char name[16];
    uint16_t port;
    uint8_t flags;
    enum mode mode;
    struct peer *next;
};

static const char banner[] = "beacon 1.4: peer relay";
static const uint8_t mask[16] = {0x13, 0x07, 0x1c, 0x05, 0x0e, 0x12, 0x19, 0x0b,
                                 0x16, 0x03, 0x1d, 0x09, 0x11, 0x04, 0x1a, 0x0f};

uint32_t fnv1a(const char *s) {
    uint32_t h = 2166136261u;
    while (*s) {
        h ^= (uint8_t)*s++;
        h *= 16777619u;
    }
    return h;
}

int check_key(const char *key) {
    if (strlen(key) != 16)
        return 0;
    unsigned sum = 0;
    for (int i = 0; i < 16; i++) {
        uint8_t c = (uint8_t)key[i] ^ mask[i];
        if (c < 'A' || c > 'Z')
            return 0;
        sum += c;
    }
    return sum % 251 == 0x4c;
}

struct peer *add_peer(struct peer *list, const char *name, uint16_t port) {
    struct peer *p = calloc(1, sizeof *p);
    if (!p)
        return list;
    p->id = fnv1a(name);
    strncpy(p->name, name, sizeof p->name - 1);
    p->port = port;
    p->mode = MODE_IDLE;
    p->next = list;
    return p;
}

int count_busy(const struct peer *p) {
    int n = 0;
    for (; p; p = p->next)
        n += p->mode == MODE_SCAN || p->mode == MODE_SEND;
    return n;
}

const char *describe(enum mode m) {
    switch (m) {
    case MODE_IDLE:
        return "idle";
    case MODE_SCAN:
        return "scanning";
    case MODE_SEND:
        return "sending";
    case MODE_STOP:
        return "stopped";
    }
    return "unknown";
}

int dispatch(struct peer *list, const char *cmd) {
    if (!strcmp(cmd, "scan")) {
        for (struct peer *p = list; p; p = p->next)
            p->mode = MODE_SCAN;
        return 1;
    }
    if (!strcmp(cmd, "send")) {
        for (struct peer *p = list; p; p = p->next)
            if (p->flags & 1)
                p->mode = MODE_SEND;
        return 1;
    }
    if (!strcmp(cmd, "list")) {
        for (struct peer *p = list; p; p = p->next)
            printf("%08x %-15s %5u %s\n", p->id, p->name, p->port, describe(p->mode));
        return 1;
    }
    return 0;
}

int main(int argc, char **argv) {
    puts(banner);
    if (argc < 2 || !check_key(argv[1])) {
        fputs("invalid key\n", stderr);
        return 1;
    }
    struct peer *list = NULL;
    list = add_peer(list, "alpha", 4000);
    list = add_peer(list, "bravo", 4001);
    list = add_peer(list, "charlie", 4002);
    for (int i = 2; i < argc; i++)
        if (!dispatch(list, argv[i]))
            fprintf(stderr, "unknown command %s\n", argv[i]);
    printf("%d busy\n", count_busy(list));
    while (list) {
        struct peer *n = list->next;
        free(list);
        list = n;
    }
    return 0;
}
