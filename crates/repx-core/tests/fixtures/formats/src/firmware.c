/* A tiny Cortex-M program, linked at flash and RAM addresses, for the
   Intel HEX and S-record fixtures. */
int counter = 5;
const char banner[] = "repX firmware";
__attribute__((noinline)) int step(int x) { return x * 3 + counter; }
void reset_handler(void) {
  for (;;) counter = step(counter) + banner[counter & 7];
}
__attribute__((section(".isr_vector"), used)) void (*const vectors[])(void) = {
    (void (*)(void))0x20001000, reset_handler};
