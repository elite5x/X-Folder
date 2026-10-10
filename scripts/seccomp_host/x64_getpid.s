# Pozitif kontrol: 64-bit getpid (39) allowlist'te olduğu için izinli olmalı.
# Çıkış 0 = izinli (beklenen), çıkış 1 = reddedildi.
    .section .text
    .globl _start
_start:
    movq $39, %rax           # __NR_getpid (x86_64)
    syscall
    testq %rax, %rax
    js 1f
    xorq %rdi, %rdi
    jmp 2f
1:  movq $1, %rdi
2:  movq $60, %rax           # __NR_exit
    syscall
