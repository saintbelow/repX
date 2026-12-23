/* Calls to functions that never return, by the names Ghidra's lists give
 * them (Features/Base/data/*FunctionsThatDoNotReturn), and one that does.
 * Built by tools/make_noreturn_fixtures.sh. */
#ifdef _WIN32
#define EXPORT __declspec(dllexport)
__declspec(dllimport) void __stdcall ExitProcess(unsigned);
__declspec(dllimport) void __stdcall FreeLibraryAndExitThread(void *, unsigned);
__declspec(dllimport) void __stdcall RpcRaiseException(long);
__declspec(dllimport) void __stdcall Sleep(unsigned);
EXPORT int via_exit_process(int x) { ExitProcess(x); return x + 1; }
EXPORT int via_free_library(int x) { FreeLibraryAndExitThread(0, x); return x + 2; }
EXPORT int via_rpc_raise(int x) { RpcRaiseException(x); return x + 3; }
EXPORT int via_sleep(int x) { Sleep(x); return x + 4; }
#else
#define EXPORT
void panic(const char *);
void reboot(int);
void __cxa_terminate(void);
void _ZSt9terminatev(void);
void __longjmp_chk(void *, int);
int puts(const char *);
EXPORT int via_panic(int x) { panic("x"); return x + 1; }
EXPORT int via_reboot(int x) { reboot(x); return x + 2; }
EXPORT int via_cxa_terminate(int x) { __cxa_terminate(); return x + 3; }
EXPORT int via_std_terminate(int x) { _ZSt9terminatev(); return x + 4; }
EXPORT int via_longjmp_chk(int x) { __longjmp_chk(0, x); return x + 5; }
EXPORT int via_puts(int x) { puts("x"); return x + 6; }
#endif
