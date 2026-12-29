// Calling conventions for repX's tests (tools/make_conv_fixtures.sh): each
// 32-bit x86 convention, whose decorated names say which is which.
extern "C" {
__declspec(noinline) int __cdecl c_add(int a, int b) { return a + b * 3; }
__declspec(noinline) int __stdcall s_add(int a, int b) { return a + b * 5; }
__declspec(noinline) int __fastcall f_add(int a, int b) { return a + b * 7; }
__declspec(noinline) int __stdcall s_three(int a, int b, int c) { return a * b + c; }
__declspec(noinline) int __fastcall f_four(int a, int b, int c, int d) { return a * b + c * d; }
__declspec(noinline) int __cdecl c_many(int a, int b, int c, int d, int e) { return a + b + c + d + e; }
}
struct Counter {
  int n;
  __declspec(noinline) int bump(int by);
  __declspec(noinline) int both(int a, int b);
};
int Counter::bump(int by) { n += by; return n; }
int Counter::both(int a, int b) { n = a * b + n; return n; }
extern "C" __declspec(dllexport) int entry(int x) {
  Counter c{x};
  return c_add(x, 1) + s_add(x, 2) + f_add(x, 3) + s_three(x, 1, 2) + f_four(x, 1, 2, 3) + c_many(1, 2, 3, 4, x) + c.bump(4) + c.both(x, 2);
}
