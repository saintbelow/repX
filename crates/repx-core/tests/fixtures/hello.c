int printf(const char *, ...);
static int helper(int x) { return x * 3; }
int global_counter = 7;
int main(void) { printf("repX elf probe %d\n", helper(global_counter)); return 0; }
