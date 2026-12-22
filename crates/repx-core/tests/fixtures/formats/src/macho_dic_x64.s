  .text
  .globl _rx_switch
_rx_switch:
  leaq Ltable(%rip), %rcx
  movslq (%rcx,%rdi,4), %rax
  addq %rcx, %rax
  jmpq *%rax
  .data_region jt32
Ltable:
  .long Lcase0 - Ltable
  .long Lcase1 - Ltable
  .end_data_region
Lcase0:
  movl $10, %eax
  retq
Lcase1:
  movl $20, %eax
  retq
