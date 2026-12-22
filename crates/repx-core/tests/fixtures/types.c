/* Structures for the decompiler's type tests:
 *   clang --target=x86_64-linux-gnu -O1 -c types.c -o types_x64.o
 *   clang --target=aarch64-linux-gnu -O1 -c types.c -o types_a64.o
 */
enum state { IDLE, BUSY = 3, DONE };

struct hdr {
    unsigned short kind;
    unsigned int len;
};

struct conn {
    int fd;
    enum state state;
    struct hdr hdr;
    long sent[4];
    struct conn *next;
    char name[16];
};

struct config {
    int port;
    int retries;
    struct conn *first;
} g_config;

int conn_fd(struct conn *c) { return c->fd; }

long total_sent(struct conn *c, int n) {
    long t = 0;
    for (int i = 0; i < n; i++)
        t += c->sent[i];
    return t;
}

int count_busy(struct conn *c) {
    int n = 0;
    for (; c; c = c->next)
        if (c->state == BUSY)
            n++;
    return n;
}

void finish(struct conn *c) {
    c->state = DONE;
    c->hdr.len = 0;
    c->name[0] = 0;
}

int first_port(void) { return g_config.port + g_config.first->fd; }

extern void send_hdr(struct hdr *h);
void announce(struct conn *c) { send_hdr(&c->hdr); }
