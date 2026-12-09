/* Graph fixture: defines what graph_main.c imports, plus symbols nobody uses. */
int helper_add(int a, int b) { return a + b; }
int helper_scale(int x) { return x * 4; }
static int internal(int x) { return x - 1; }
int helper_unused(int x) { return internal(x); }
