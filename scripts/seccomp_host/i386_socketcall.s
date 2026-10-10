# 32-bit (i386) ikili: int 0x80 ile socketcall(SYS_SOCKET, {AF_INET, SOCK_STREAM, 0}).
# Eski filtrede (arch denetimi yok) socketcall=102 == x86_64 getuid=102 izinliydi
# ve soket açılıyordu (çıkış 0). Yeni filtrede arch denetimi süreci SIGSYS ile öldürür.
#   çıkış 0 = soket açıldı (AŞIM), çıkış 1 = negatif errno (engel), SIGSYS = doğru davranış.
    .section .text
    .globl _start
_start:
    movl $102, %eax          # __NR_socketcall (i386)
    movl $1, %ebx            # SYS_SOCKET
    leal args, %ecx
    int $0x80
    testl %eax, %eax
    js 1f
    movl $0, %ebx            # soket oluştu
    jmp 2f
1:  movl $1, %ebx            # engellendi (negatif errno)
2:  movl $1, %eax            # __NR_exit (i386)
    int $0x80
    .section .data
args:
    .long 2                  # AF_INET
    .long 1                  # SOCK_STREAM
    .long 0
