# x86_64 çekirdekte x32 ABI çağrısı: getpid (39) | __X32_SYSCALL_BIT (0x40000000).
# Yeni filtre x32 bitini reddeder: süreç SIGSYS ile sonlanmalı.
    .section .text
    .globl _start
_start:
    movq $0x40000027, %rax   # x32 getpid
    syscall
    movq $60, %rax           # __NR_exit
    xorq %rdi, %rdi
    syscall
