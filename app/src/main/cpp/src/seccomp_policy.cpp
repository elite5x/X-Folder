// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault — seccomp-BPF allowlist uygulaması (bkz. seccomp_policy.h)
//
//  TASARIM:
//   • Allowlist __NR_* makrolarıyla kurulur → ABI (arm64/armv7/x86_64)
//     syscall numaraları DERLEYİCİ tarafından doğru çözülür (sabit sayı
//     YOK, portable).
//   • PORTABİLİTE KURALI: legacy makrolar (readlink, unlink, dup2, poll,
//     select, mmap/mmap2, fstat/fstat64…) HER ABI'de bulunmaz (arm64
//     generic tabloda readlink/dup2/poll YOK; armv7'de mmap/fstat YOK) →
//     tümü `#ifdef __NR_x` ile korunur. Korunmayan her makro, tüm
//     hedef-ABI'lerin ortak tablosunda kesin olarak VARDIR.
//   • BPF programı: nr yükle → her izinli syscall için "eşitse ALLOW'a düş,
//     değilse ALLOW'u atla" → sonunda RET_ERRNO(EPERM).
//   • Arch denetimi BİLİNÇLİ atlandı: filtre YALNIZCA kendi çocuklarımızda
//     (execve öncesi) kurulur; yabancı-ABI syscall enjeksiyonu kapsam dışı.
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/seccomp_policy.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>  // syscall()
#include <sys/types.h>

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif

namespace xvault {
namespace {

// ── TEMEL KÜME: POSIX kabuk + coreutils + proot için gerekli/en az ──
constexpr int kBaseAllow[] = {
    // G/Ç ve dosya sistemi (tüm ABI'lerde kesin olanlar)
    __NR_read, __NR_write, __NR_readv, __NR_writev,
    __NR_openat, __NR_close, __NR_lseek, __NR_ftruncate,
    __NR_fsync, __NR_fdatasync, __NR_sync,
    __NR_readlinkat, __NR_getcwd, __NR_faccessat,
#ifdef __NR_faccessat2
    __NR_faccessat2,
#endif
    __NR_unlinkat, __NR_mkdirat, __NR_renameat,
#ifdef __NR_renameat2
    __NR_renameat2,
#endif
    __NR_fchmod, __NR_fchmodat,
#ifdef __NR_symlinkat
    __NR_symlinkat,
#endif
#ifdef __NR_linkat
    __NR_linkat,
#endif
    __NR_utimensat, __NR_chdir, __NR_fchdir, __NR_umask,
#ifdef __NR_getdents64
    __NR_getdents64,
#endif
#ifdef __NR_getdents
    __NR_getdents,
#endif
#ifdef __NR_sendfile
    __NR_sendfile,
#endif
#ifdef __NR_copy_file_range
    __NR_copy_file_range,
#endif
#ifdef __NR_fallocate
    __NR_fallocate,
#endif
#ifdef __NR_flock
    __NR_flock,
#endif
    __NR_dup, __NR_fcntl, __NR_ioctl, __NR_pipe2, __NR_ppoll,
#ifdef __NR_dup2
    __NR_dup2,
#endif
#ifdef __NR_poll
    __NR_poll,
#endif
#ifdef __NR_select
    __NR_select,
#endif
#ifdef __NR_pselect6
    __NR_pselect6,
#endif
#ifdef __NR_epoll_create1
    __NR_epoll_create1,
#endif
#ifdef __NR_epoll_ctl
    __NR_epoll_ctl,
#endif
#ifdef __NR_epoll_wait
    __NR_epoll_wait,
#endif
#ifdef __NR_memfd_create
    __NR_memfd_create,
#endif

    // Stat ailesi — ABI'ye göre farklılaşır
#ifdef __NR_fstat
    __NR_fstat,
#endif
#ifdef __NR_fstat64
    __NR_fstat64,
#endif
#ifdef __NR_newfstatat
    __NR_newfstatat,
#endif
#ifdef __NR_fstatat64
    __NR_fstatat64,
#endif
#ifdef __NR_statx
    __NR_statx,
#endif

    // Legacy isimler (32-bit'te var, arm64'te YOK)
#ifdef __NR_readlink
    __NR_readlink,
#endif
#ifdef __NR_unlink
    __NR_unlink,
#endif
#ifdef __NR_mkdir
    __NR_mkdir,
#endif
#ifdef __NR_rmdir
    __NR_rmdir,
#endif
#ifdef __NR_rename
    __NR_rename,
#endif
#ifdef __NR_chmod
    __NR_chmod,
#endif
#ifdef __NR_symlink
    __NR_symlink,
#endif
#ifdef __NR_link
    __NR_link,
#endif

    // Bellek
#ifdef __NR_mmap
    __NR_mmap,
#endif
#ifdef __NR_mmap2
    __NR_mmap2,
#endif
#ifdef __NR_llseek
    __NR_llseek,
#endif
    __NR_munmap, __NR_mremap, __NR_mprotect, __NR_madvise,
    __NR_msync, __NR_brk, __NR_futex,

    // Süreç / iş / sinyal
    __NR_exit, __NR_exit_group, __NR_set_tid_address,
    __NR_set_robust_list, __NR_get_robust_list,
    __NR_getpid, __NR_getppid, __NR_gettid,
    __NR_getuid, __NR_geteuid, __NR_getgid, __NR_getegid,
    __NR_getgroups, __NR_setpgid, __NR_getpgid, __NR_setsid, __NR_getsid,
    __NR_wait4, __NR_waitid, __NR_kill, __NR_tkill, __NR_tgkill,
    __NR_rt_sigaction, __NR_rt_sigprocmask, __NR_rt_sigpending,
    __NR_rt_sigtimedwait, __NR_rt_sigreturn, __NR_sigaltstack,
    __NR_clone,
#ifdef __NR_clone3
    __NR_clone3,
#endif
    __NR_execve,
#ifdef __NR_execveat
    __NR_execveat,
#endif
    __NR_prctl,
#ifdef __NR_arch_prctl
    __NR_arch_prctl,
#endif
    __NR_sched_yield,
#ifdef __NR_sched_getaffinity
    __NR_sched_getaffinity,
#endif

    // Zaman / sistem bilgisi / kaynaklar
    __NR_clock_gettime, __NR_clock_getres, __NR_clock_nanosleep,
    __NR_nanosleep, __NR_gettimeofday,
    __NR_uname, __NR_getrandom, __NR_sysinfo, __NR_getrusage,
    __NR_times,
#ifdef __NR_getrlimit
    __NR_getrlimit,
#endif
    __NR_setrlimit, __NR_prlimit64,
#ifdef __NR_getitimer
    __NR_getitimer,
#endif
#ifdef __NR_setitimer
    __NR_setitimer,
#endif
#ifdef __NR_restart_syscall
    __NR_restart_syscall,
#endif
#ifdef __NR_getcpu
    __NR_getcpu,
#endif
};

// ── AĞ GRUBU (yalnızca allowNetwork=true iken) ──
constexpr int kNetAllow[] = {
    __NR_socket, __NR_socketpair, __NR_connect, __NR_bind, __NR_listen,
#ifdef __NR_accept
    __NR_accept,
#endif
#ifdef __NR_accept4
    __NR_accept4,
#endif
    __NR_recvfrom, __NR_recvmsg, __NR_sendto, __NR_sendmsg,
    __NR_shutdown, __NR_getsockname, __NR_getpeername,
    __NR_setsockopt, __NR_getsockopt,
#ifdef __NR_sendmmsg
    __NR_sendmmsg,
#endif
#ifdef __NR_recvmmsg
    __NR_recvmmsg,
#endif
};

constexpr unsigned kMaxProgInstrs = 512;

}  // namespace

int SeccompApply(bool allowNetwork, bool allowPtrace) noexcept {
  // Statik tampon: çocuk dalı malloc kullanamaz (bkz. pty_bridge kuralları).
  static struct sock_filter prog[kMaxProgInstrs];
  unsigned n = 0;

  // MİMARİ DENETİMİ (rapor #7): compat (32-bit) çağrılar aynı nr değerini
  // farklı anlamda kullanır (i386 socketcall=102 == x86_64 getuid=102;
  // ARM socket=281 == arm64 execveat=281). Yerel olmayan mimari → süreci öldür.
  prog[n++] = (struct sock_filter)BPF_STMT(
      BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
#if defined(__aarch64__)
  prog[n++] = (struct sock_filter)BPF_JUMP(
      BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_AARCH64, 1, 0);
#elif defined(__arm__)
  prog[n++] = (struct sock_filter)BPF_JUMP(
      BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_ARM, 1, 0);
#elif defined(__x86_64__)
  prog[n++] = (struct sock_filter)BPF_JUMP(
      BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0);
#elif defined(__i386__)
  prog[n++] = (struct sock_filter)BPF_JUMP(
      BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_I386, 1, 0);
#else
#error "seccomp: bu mimari için AUDIT_ARCH tanımlı değil"
#endif
  prog[n++] = (struct sock_filter)BPF_STMT(
      BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);
  // x32 ABI (x86_64'te nr'nin 0x40000000 biti): reddet.
  prog[n++] = (struct sock_filter)BPF_STMT(
      BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));
  prog[n++] = (struct sock_filter)BPF_JUMP(
      BPF_JMP | BPF_JSET | BPF_K, 0x40000000u, 0, 1);
  prog[n++] = (struct sock_filter)BPF_STMT(
      BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS);

  prog[n++] = (struct sock_filter)BPF_STMT(
      BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));

  auto allowEntry = [&](int nr) {
    if (n + 2u >= kMaxProgInstrs) return;  // taşma güvenliği
    // Eşitse sonraki ALLOW'a düş; değilse ALLOW'u atla.
    prog[n++] = (struct sock_filter)BPF_JUMP(
        BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)nr, 0, 1);
    prog[n++] =
        (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
  };

  for (int nr : kBaseAllow) allowEntry(nr);
  if (allowNetwork) {
    for (int nr : kNetAllow) allowEntry(nr);
  }
  if (allowPtrace) {
    // PRoot izleyici istisnası: PRoot, konuk süreçlerini ptrace ile
    // yönetir (TRACEME/PEEKUSER/…); bu istisna olmadan izole-alan
    // motoru hiç başlamaz. Kalan reddedilenler GEÇERLİ kalır:
    // process_vm_readv/writev, mount, bpf, userfaultfd, keyctl…
    // Konuk rootfs'i sha256-pinned resmi Alpine'dır ve
    // XV_SECCOMP_NET=0 ile ağ erişimi yine kapalıdır.
#ifdef __NR_ptrace
    allowEntry(__NR_ptrace);
#endif
  }

  // Reddedilen her çağrı: EPERM (kabukta net "Permission denied" görünür).
  prog[n++] = (struct sock_filter)BPF_STMT(
      BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));

  // Yeni-ayrıcalık zincirlerini kapat (setuid-baslı ikililer etkisiz).
  if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -errno;

  struct sock_fprog fprog;
  memset(&fprog, 0, sizeof(fprog));
  fprog.len = (unsigned short)n;
  fprog.filter = prog;

  if (syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, 0, &fprog) != 0) {
    return -errno;
  }
  return 0;
}

}  // namespace xvault
