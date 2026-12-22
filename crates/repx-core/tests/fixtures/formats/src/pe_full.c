/* A Windows DLL that holds one of every PE structure repX reads.
   Built by tools/make_fixtures_formats.sh; nothing here runs. */
typedef unsigned long long u64;
typedef unsigned int u32;
typedef unsigned short u16;
#ifdef _WIN64
typedef u64 uptr;
#else
typedef u32 uptr;
#endif

/* Imports: KERNEL32 by name, ORDLIB by ordinal only, USER32 delay-loaded. */
__declspec(dllimport) void Sleep(u32);
__declspec(dllimport) u32 GetTickCount(void);
__declspec(dllimport) int byord(void);
__declspec(dllimport) int MessageBeep(u32);

/* The CRT normally supplies these; this DLL has no CRT. */
void *__stdcall __delayLoadHelper2(const void *desc, void **slot) { (void)desc; return *slot; }
#ifndef _WIN64
/* Where the TEB keeps the TLS array, as the x86 CRT says. */
__asm__(".globl __tls_array\n.set __tls_array, 44\n");
#endif
uptr __security_cookie = (uptr)0x2B992DDFA232ull;
static void guard_check(void *target) { (void)target; }
void (*__guard_check_icall_fptr)(void *) = guard_check;
void (*__guard_dispatch_icall_fptr)(void *) = guard_check;

/* Thread-local storage and a TLS callback, laid out as tlssup.c does. */
#pragma section(".CRT$XLA", read)
#pragma section(".CRT$XLB", read)
#pragma section(".CRT$XLZ", read)
#pragma section(".rdata$T", read)
typedef void (*tls_callback)(void *, u32, void *);
static void on_thread(void *dll, u32 reason, void *reserved) { (void)dll; (void)reason; (void)reserved; }
__declspec(allocate(".CRT$XLA")) tls_callback __xl_a = 0;
__declspec(allocate(".CRT$XLB")) tls_callback tls_first = on_thread;
__declspec(allocate(".CRT$XLZ")) tls_callback __xl_z = 0;
__declspec(allocate(".tls")) char _tls_start = 0;
__declspec(allocate(".tls$ZZZ")) char _tls_end = 0;
u32 _tls_index;
__declspec(thread) int per_thread = 7;
typedef struct { uptr start, end, index, callbacks; u32 zero_fill, characteristics; } tls_directory;
__declspec(allocate(".rdata$T")) const tls_directory _tls_used = {
    (uptr)&_tls_start, (uptr)&_tls_end, (uptr)&_tls_index, (uptr)(&__xl_a + 1), 0, 0};

/* The load configuration, with Control Flow Guard's tables filled in by the
   linker. In assembly: GuardFlags is the 32-bit value of an absolute symbol. */
#ifdef _WIN64
#define P ".quad "
#define U ""
#define LC_HEAD P "0, 0, 0, 0, 0, 0\n.long 0\n.short 0, 0\n"
#define SEH P "0, 0\n"
#define LC_SIZE "192"
#else
#define P ".long "
#define U "_"
#define LC_HEAD P "0, 0, 0, 0, 0\n.long 0, 0\n.short 0, 0\n"
#define SEH P U "__safe_se_handler_table, " U "__safe_se_handler_count\n"
#define LC_SIZE "120"
#endif
__asm__(".section .rdata$LC,\"dr\"\n.globl " U "_load_config_used\n.p2align 3\n" U "_load_config_used:\n"
        ".long " LC_SIZE ", 0\n.short 0, 0\n.long 0, 0, 0\n" LC_HEAD
        P "0, " U "__security_cookie\n" SEH
        P U "__guard_check_icall_fptr, " U "__guard_dispatch_icall_fptr, " U "__guard_fids_table, " U "__guard_fids_count\n"
        ".long " U "__guard_flags\n.short 0, 0\n.long 0, 0\n"
        P U "__guard_iat_table, " U "__guard_iat_count, " U "__guard_longjmp_table, " U "__guard_longjmp_count\n"
        ".text\n");

/* The stack probe for big frames; the CRT's normally. Nothing here runs. */
__asm__(".text\n.globl __chkstk\n__chkstk:\nret\n");

/* Exports, and code with prologs worth unwinding. */
int shared_value = 42;
__declspec(noinline) int add_numbers(int a, int b) { return a + b; }
__declspec(noinline) int mul_numbers(int a, int b) {
  volatile char big[4096];
  big[a & 4095] = (char)b;
  return a * b + big[b & 4095] + add_numbers(a, b);
}
__declspec(noinline) int hidden_by_ordinal(int n) {
  volatile int *p = (volatile int *)__builtin_alloca((unsigned)n * 4 + 16);
  p[0] = n;
  return p[0] + mul_numbers(n, 3);
}
int (*const table[])(int, int) = {add_numbers, mul_numbers};
__declspec(noinline) int use_imports(int n) {
  Sleep(1);
  int t = (int)GetTickCount() + byord() + per_thread;
  MessageBeep(0);
  return t + table[n & 1](n, 2) + hidden_by_ordinal(n);
}
int _DllMainCRTStartup(void *dll, u32 reason, void *reserved) {
  (void)dll; (void)reserved;
  return reason ? use_imports((int)reason) : 1;
}
