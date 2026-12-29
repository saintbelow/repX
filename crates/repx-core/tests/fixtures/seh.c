// Windows structured exception handling for repX's tests
// (tools/make_seh_fixtures.sh): __try with __except filters, constant and
// computed, and __try with __finally.
extern __declspec(dllimport) void RaiseException(unsigned long, unsigned long, unsigned long, const void *);
extern __declspec(dllimport) unsigned long GetLastError(void);
extern __declspec(dllimport) void OutputDebugStringA(const char *);
volatile int counter;

static __declspec(noinline) int risky(int *p) { return *p + counter; }

static int only_access(unsigned long code) { return code == 0xc0000005 ? 1 : 0; }

__declspec(dllexport) int guarded_read(int *p) {
  int r = -1;
  __try {
    r = risky(p);
  } __except (only_access(GetLastError())) {
    r = -2;
  }
  return r;
}

__declspec(dllexport) int catch_all(int *p) {
  int r = 0;
  __try {
    r = risky(p) * 3;
  } __except (1) {
    r = -3;
  }
  return r;
}

__declspec(dllexport) void always_cleans(int *p) {
  __try {
    counter += risky(p);
  } __finally {
    OutputDebugStringA("cleanup");
    counter = 0;
  }
}

__declspec(dllexport) int nested(int *p, int *q) {
  int r = 0;
  __try {
    __try {
      r = risky(p);
    } __finally {
      counter++;
    }
    r += risky(q);
  } __except (counter > 2 ? 1 : 0) {
    r = -4;
  }
  return r;
}
