// A jump table kept in code, marked as data so disassemblers skip it.
  .text
  .globl _rx_switch
  .p2align 2
_rx_switch:
  adr x9, Ltable
  ldr w10, [x9, w0, uxtw #2]
  add x9, x9, w10, sxtw
  br x9
  .data_region jt32
Ltable:
  .long Lcase0 - Ltable
  .long Lcase1 - Ltable
  .end_data_region
Lcase0:
  mov w0, #10
  ret
Lcase1:
  mov w0, #20
  ret
