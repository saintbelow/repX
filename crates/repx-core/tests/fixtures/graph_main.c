/* Graph fixture: main.o imports helper_add/helper_scale from liba.o and printf from libc. */
int printf(const char *, ...);
int helper_add(int a, int b);
int helper_scale(int x);
int main(void) { printf("%d\n", helper_scale(helper_add(2, 3))); return 0; }
