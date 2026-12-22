// Two small libraries to put in a synthetic dyld shared cache.
int rx_one_value = 1;
int rx_one(int x) { return x + rx_one_value; }
const char *rx_one_name(void) { return "libRXOne"; }
