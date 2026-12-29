/* Debug information for repX's DWARF tests (tools/make_debug_fixtures.sh):
 * every kind of type, functions with parameters and locals, globals, a
 * static local, and functions inlined from debug_util.h. */
#include "debug_util.h"

typedef unsigned char u8;
typedef int (*handler_fn)(int code, void *ctx);

enum mode { MODE_OFF, MODE_READ = 2, MODE_WRITE = 4, MODE_ALL = 6 };

struct flags {
  unsigned ready : 1;
  unsigned mode : 3;
  unsigned spare : 4;
};

union value {
  int i;
  float f;
  u8 bytes[4];
};

struct packet {
  u8 tag[4];
  unsigned short len;
  struct flags flags;
  union value v;
  const char *label;
  struct packet *next;
  handler_fn on_done;
  long history[3];
};

struct packet g_head;
const char g_name[] = "repx-debug";
volatile int g_count = 7;

__attribute__((visibility("default"))) int packet_ok(const struct packet *p, int limit) {
  int len = clamp(p->len, 0, limit);
  unsigned sum = checksum8(p->tag, 4);
  return p->flags.ready && len > 0 && sum != 0;
}

__attribute__((visibility("default"))) int run_handler(struct packet *p, void *ctx) {
  static int calls;
  calls++;
  if (!p->on_done)
    return -1;
  return p->on_done(p->v.i + calls, ctx);
}

__attribute__((visibility("default"))) long sum_history(const struct packet *p, enum mode m) {
  long total = 0;
  for (int i = 0; i < 3; i++)
    total += p->history[i];
  return m == MODE_ALL ? total : total / 2;
}

__attribute__((visibility("default"))) struct packet *chain(struct packet *a, struct packet *b) {
  a->next = b;
  g_count++;
  return g_head.next ? &g_head : a;
}
