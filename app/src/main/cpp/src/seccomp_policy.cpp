// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault — seccomp-BPF allowlist uygulaması (bkz. seccomp_policy.h)
//
//  TASARIM:
//   • Allowlist __NR_* makrolarıyla kurulur → ABI (arm64/armv7/x86_64)
//     syscall numaraları derleyici tarafından doğru çözülür.
//   • PORTABİLİTE KURALI: her ABI'de bulunmayan makrolar (dup2 arm64'te
//     YOK → dup3; epoll_wait arm64'te YOK → epoll_pwait; *32 varyantları
//     yalnız 32-bit ABI'lerde) `#ifdef __NR_x` ile korunur.
//   • BPF programı: arch denetimi → x32 reddi → nr yükle → kurallar →
//     varsayılan RET_ERRNO(EPERM). Kurallar:
//       - düz izin (nr eşleşirse ALLOW),
//       - AF_UNIX-yalnız soket kuralı (socket/socketpair, arg0 == AF_UNIX),
//       - clone ad-alanı reddi (arg0 & CLONE_NEW* == 0 ise ALLOW),
//       - ENOSYS kuralları (clone3, rseq: glibc/musl geri çekilir).
//   • FAIL-CLOSED: kapasite aşımı sessiz düşürme DEĞİL → -ENOSPC.
//   • Arch denetimi bilinçli: filtre yalnızca kendi çocuklarımızda
//     (execve öncesi) kurulur; yabancı-ABI syscall enjeksiyonu reddedilir.
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/seccomp_policy.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sched.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>  // syscall()

#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>

#ifndef SECCOMP_RET_KILL_PROCESS
#define SECCOMP_RET_KILL_PROCESS 0x80000000U
#endif
// Ad-alanı bayrakları: Linux UAPI değerleri (NDK/glibc başlıkları bazen
// yalnız _GNU_SOURCE altında sunar; tanımsızsa değerler burada sabitlenir).
#ifndef CLONE_NEWNS
#define CLONE_NEWNS 0x00020000
#endif
#ifndef CLONE_NEWCGROUP
#define CLONE_NEWCGROUP 0x02000000
#endif
#ifndef CLONE_NEWUTS
#define CLONE_NEWUTS 0x04000000
#endif
#ifndef CLONE_NEWIPC
#define CLONE_NEWIPC 0x08000000
#endif
#ifndef CLONE_NEWUSER
#define CLONE_NEWUSER 0x10000000
#endif
#ifndef CLONE_NEWPID
#define CLONE_NEWPID 0x20000000
#endif
#ifndef CLONE_NEWNET
#define CLONE_NEWNET 0x40000000
#endif
#ifndef CLONE_NEWTIME
#define CLONE_NEWTIME 0x00000080
#endif

namespace xvault {
namespace {

// Ad-alanı oluşturan clone bayrakları: bunlardan biri varsa çağrı EPERM.
constexpr uint32_t kCloneNamespaceMask =
    (uint32_t)CLONE_NEWNS | (uint32_t)CLONE_NEWCGROUP | (uint32_t)CLONE_NEWUTS |
    (uint32_t)CLONE_NEWIPC | (uint32_t)CLONE_NEWUSER | (uint32_t)CLONE_NEWPID |
    (uint32_t)CLONE_NEWNET | (uint32_t)CLONE_NEWTIME;

// ── TEMEL KÜME: POSIX kabuk + coreutils + apk + PRoot konuk işleri ──
// Not: chroot / kimlik / sahiplik çağrıları burada; PRoot (-0) bunları
// konuk tarafında öykünür. Çekirdeğe ulaşan çağrı yalnızca PRoot'un
// TRACE kararıyla durdurulur (en kısıtlayıcı sonuç kazanır).
constexpr int kBaseAllow[] = {
    // Okuma/yazma/dosya
    __NR_read, __NR_write, __NR_readv, __NR_writev,
    __NR_openat, __NR_close, __NR_lseek, __NR_ftruncate,
    __NR_fsync, __NR_fdatasync, __NR_sync,
    __NR_readlinkat, __NR_getcwd, __NR_faccessat,
#ifdef __NR_pread64
    __NR_pread64,
#endif
#ifdef __NR_pwrite64
    __NR_pwrite64,
#endif
#ifdef __NR_preadv
    __NR_preadv,
#endif
#ifdef __NR_pwritev
    __NR_pwritev,
#endif
#ifdef __NR_truncate
    __NR_truncate,
#endif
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
#ifdef __NR_fadvise64
    __NR_fadvise64,
#endif
#ifdef __NR_flock
    __NR_flock,
#endif
    __NR_dup, __NR_fcntl, __NR_ioctl, __NR_pipe2, __NR_ppoll,
#ifdef __NR_dup3
    __NR_dup3,
#endif
#ifdef __NR_dup2
    __NR_dup2,
#endif
#ifdef __NR_pipe
    __NR_pipe,
#endif
#ifdef __NR_poll
    __NR_poll,
#endif
#ifdef __NR_select
    __NR_select,
#endif
    __NR_pselect6,
    __NR_epoll_create1, __NR_epoll_ctl,
#ifdef __NR_epoll_wait
    __NR_epoll_wait,
#endif
#ifdef __NR_epoll_pwait
    __NR_epoll_pwait,
#endif
#ifdef __NR_memfd_create
    __NR_memfd_create,
#endif

    // Stat ailesi (ABI'ye göre farklılaşır)
#ifdef __NR_fstat
    __NR_fstat,
#endif
#ifdef __NR_fstat64
    __NR_fstat64,
#endif
#ifdef __NR_stat
    __NR_stat,
#endif
#ifdef __NR_lstat
    __NR_lstat,
#endif
#ifdef __NR_stat64
    __NR_stat64,
#endif
#ifdef __NR_lstat64
    __NR_lstat64,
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
#ifdef __NR_statfs
    __NR_statfs,
#endif
#ifdef __NR_fstatfs
    __NR_fstatfs,
#endif
#ifdef __NR_statfs64
    __NR_statfs64,
#endif
#ifdef __NR_fstatfs64
    __NR_fstatfs64,
#endif

    // Sahiplik / düğüm / kök (PRoot -0 öykünür; apk tar çıkarımı kullanır)
    __NR_chroot,
#ifdef __NR_chown
    __NR_chown,
#endif
#ifdef __NR_chown32
    __NR_chown32,
#endif
#ifdef __NR_fchown
    __NR_fchown,
#endif
#ifdef __NR_fchown32
    __NR_fchown32,
#endif
#ifdef __NR_lchown
    __NR_lchown,
#endif
#ifdef __NR_lchown32
    __NR_lchown32,
#endif
#ifdef __NR_fchownat
    __NR_fchownat,
#endif
#ifdef __NR_mknod
    __NR_mknod,
#endif
#ifdef __NR_mknodat
    __NR_mknodat,
#endif
#ifdef __NR_getuid
    __NR_getuid,
#endif
#ifdef __NR_getuid32
    __NR_getuid32,
#endif
#ifdef __NR_geteuid
    __NR_geteuid,
#endif
#ifdef __NR_geteuid32
    __NR_geteuid32,
#endif
#ifdef __NR_getgid
    __NR_getgid,
#endif
#ifdef __NR_getgid32
    __NR_getgid32,
#endif
#ifdef __NR_getegid
    __NR_getegid,
#endif
#ifdef __NR_getegid32
    __NR_getegid32,
#endif
#ifdef __NR_setuid
    __NR_setuid,
#endif
#ifdef __NR_setuid32
    __NR_setuid32,
#endif
#ifdef __NR_setgid
    __NR_setgid,
#endif
#ifdef __NR_setgid32
    __NR_setgid32,
#endif
#ifdef __NR_setreuid
    __NR_setreuid,
#endif
#ifdef __NR_setreuid32
    __NR_setreuid32,
#endif
#ifdef __NR_setregid
    __NR_setregid,
#endif
#ifdef __NR_setregid32
    __NR_setregid32,
#endif
#ifdef __NR_setresuid
    __NR_setresuid,
#endif
#ifdef __NR_setresuid32
    __NR_setresuid32,
#endif
#ifdef __NR_setresgid
    __NR_setresgid,
#endif
#ifdef __NR_setresgid32
    __NR_setresgid32,
#endif
#ifdef __NR_getresuid
    __NR_getresuid,
#endif
#ifdef __NR_getresuid32
    __NR_getresuid32,
#endif
#ifdef __NR_getresgid
    __NR_getresgid,
#endif
#ifdef __NR_getresgid32
    __NR_getresgid32,
#endif
#ifdef __NR_setgroups
    __NR_setgroups,
#endif
#ifdef __NR_setgroups32
    __NR_setgroups32,
#endif
#ifdef __NR_getgroups
    __NR_getgroups,
#endif
#ifdef __NR_getgroups32
    __NR_getgroups32,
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
    __NR_getpgid, __NR_setpgid, __NR_setsid, __NR_getsid,
    __NR_wait4, __NR_waitid, __NR_kill, __NR_tkill, __NR_tgkill,
    __NR_rt_sigaction, __NR_rt_sigprocmask, __NR_rt_sigpending,
    __NR_rt_sigtimedwait, __NR_rt_sigreturn, __NR_rt_sigsuspend,
    __NR_sigaltstack,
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
    __NR_restart_syscall,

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
#ifdef __NR_getcpu
    __NR_getcpu,
#endif
};

// ── MASAÜSTÜ/VNC KÜMESİ (yalnız allowUnixSockets): X sunucusu yerel IPC ──
constexpr int kDesktopAllow[] = {
#ifdef __NR_shmget
    __NR_shmget,
#endif
#ifdef __NR_shmat
    __NR_shmat,
#endif
#ifdef __NR_shmctl
    __NR_shmctl,
#endif
#ifdef __NR_shmdt
    __NR_shmdt,
#endif
#ifdef __NR_eventfd2
    __NR_eventfd2,
#endif
#ifdef __NR_timerfd_create
    __NR_timerfd_create,
#endif
#ifdef __NR_timerfd_settime
    __NR_timerfd_settime,
#endif
#ifdef __NR_timerfd_gettime
    __NR_timerfd_gettime,
#endif
#ifdef __NR_signalfd4
    __NR_signalfd4,
#endif
};

// ── SOKET İŞLEMLERİ (soket OLUŞTURMAZ; yalnız mevcut fd üzerinde) ──
// Oluşturma (socket/socketpair) ayrı kurallarla yönetilir.
constexpr int kSocketOps[] = {
    __NR_connect, __NR_bind, __NR_listen,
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

// ── BPF yazıcı (yalnız bellek-içi; sistem çağrısı YOK) ──
struct Prog {
  struct sock_filter* ins;
  unsigned cap;
  unsigned n;
  int err;  // 0 veya -ENOSPC
};

void Emit(Prog& p, struct sock_filter f) {
  if (p.err != 0) return;
  if (p.n >= p.cap) {
    p.err = -ENOSPC;
    return;
  }
  p.ins[p.n++] = f;
}

void Ret(Prog& p, uint32_t action) {
  Emit(p, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, action));
}

void RetErrnoEperm(Prog& p) {
  Ret(p, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
}

// nr eşleşirse ALLOW; değilse sonraki kurala geç (2 komut).
void AllowNr(Prog& p, int nr) {
  Emit(p, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                       (uint32_t)nr, 0, 1));
  Ret(p, SECCOMP_RET_ALLOW);
}

// nr eşleşirse (7 komut blok): arg0 üst 32 bit == 0 VE alt 32 bit == AF_UNIX
// ise ALLOW, değilse EPERM. Eşleşmeyen nr bloğu atlar.
void AllowUnixSocketOnly(Prog& p, int nr) {
  Emit(p, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                       (uint32_t)nr, 0, 6));
  Emit(p, (struct sock_filter)BPF_STMT(
              BPF_LD | BPF_W | BPF_ABS,
              (uint32_t)(offsetof(struct seccomp_data, args[0]) + 4)));
  Emit(p, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 3));
  Emit(p, (struct sock_filter)BPF_STMT(
              BPF_LD | BPF_W | BPF_ABS,
              (uint32_t)offsetof(struct seccomp_data, args[0])));
  Emit(p, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                       (uint32_t)AF_UNIX, 0, 1));
  Ret(p, SECCOMP_RET_ALLOW);
  RetErrnoEperm(p);
}

// nr eşleşirse (6 komut blok): arg0 & mask == 0 ise ALLOW, değilse EPERM.
void AllowIfNoCloneNamespace(Prog& p, int nr, uint32_t mask) {
  Emit(p, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                       (uint32_t)nr, 0, 5));
  Emit(p, (struct sock_filter)BPF_STMT(
              BPF_LD | BPF_W | BPF_ABS,
              (uint32_t)offsetof(struct seccomp_data, args[0])));
  Emit(p, (struct sock_filter)BPF_STMT(BPF_ALU | BPF_AND | BPF_K, mask));
  Emit(p, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1));
  Ret(p, SECCOMP_RET_ALLOW);
  RetErrnoEperm(p);
}

// nr eşleşirse ENOSYS (glibc/musl özellik-tespitinde geri çekilir).
void EnosysFor(Prog& p, int nr) {
  Emit(p, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                       (uint32_t)nr, 0, 1));
  Ret(p, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA));
}

void AllowList(Prog& p, const int* list, unsigned count) {
  for (unsigned i = 0; i < count; ++i) AllowNr(p, list[i]);
}

}  // namespace

int SeccompBuildProgram(bool allowNetwork, bool allowPtrace,
                        bool allowUnixSockets, struct sock_filter* out,
                        unsigned cap) noexcept {
  if (out == nullptr || cap == 0) return -EINVAL;
  Prog p{out, cap, 0, 0};

  // MİMARİ DENETİMİ (rapor #7): compat (32-bit) çağrılar aynı nr değerini
  // farklı anlamda kullanır. Yerel olmayan mimari → süreci öldür.
  Emit(p, (struct sock_filter)BPF_STMT(
              BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)));
#if defined(__aarch64__)
  Emit(p, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                       AUDIT_ARCH_AARCH64, 1, 0));
#elif defined(__arm__)
  Emit(p, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                       AUDIT_ARCH_ARM, 1, 0));
#elif defined(__x86_64__)
  Emit(p, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                       AUDIT_ARCH_X86_64, 1, 0));
#elif defined(__i386__)
  Emit(p, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K,
                                       AUDIT_ARCH_I386, 1, 0));
#else
#error "seccomp: bu mimari için AUDIT_ARCH tanımlı değil"
#endif
  Emit(p, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
                                       SECCOMP_RET_KILL_PROCESS));
  // x32 ABI (x86_64'te nr'nin 0x40000000 biti): reddet.
  //
  // KÖK NEDEN DÜZELTMESİ — "vpid 1: terminated with signal 31" (SIGSYS):
  // Konuk (bash), TRACER'ın fork'u olduğu için BU filtreyi miras alır
  // (pty_bridge.cpp:502, execve öncesi kurulur). PRoot bir syscall'u
  // "void" ettiğinde — örneğin loader'ın "yükleme bitti" bildirimi için
  // açtığı SAHTE execve (execve/enter.c:608) — syscall registerına
  // SYSCALL_AVOIDER yazar: ARM64'te -1 (arch.h:150), diğerlerinde -2
  // (arch.h:34). Bunların düşük 32 biti 0xffffffff / 0xfffffffe olduğundan
  // ESKİ JSET(0x40000000) denetimi bu biti SET görüp konuğu
  // KILL_PROCESS ile öldürüyordu ⇒ kabuk hiç açılmıyordu.
  //
  // x32 ABI YALNIZCA x86_64'te vardır ve nr = 0x40000000 + küçük nr
  // aralığındadır (bkz. scripts/seccomp_host/x32_getpid.s: 0x40000027).
  // Bu yüzden denetim (a) yalnızca x86_64'te yapılır, (b) avoider
  // değerlerini öldürmeyen bir ARALIK denetimine dönüştürülmüştür.
  // Böylece mevcut x32 regresyon testi (0x40000000 / 0x40000027 → KILL)
  // korunurken avoider (0xffffffff / 0xfffffffe) geçer.
#if defined(__x86_64__)
  Emit(p, (struct sock_filter)BPF_STMT(
              BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));
  Emit(p, (struct sock_filter)BPF_STMT(BPF_ALU | BPF_AND | BPF_K,
                                       0x40000000u));
  Emit(p, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 4, 0));
  Emit(p, (struct sock_filter)BPF_STMT(
              BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));
  Emit(p, (struct sock_filter)BPF_STMT(BPF_ALU | BPF_AND | BPF_K,
                                       0xBFFFFC00u));
  Emit(p, (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 1));
  Emit(p, (struct sock_filter)BPF_STMT(BPF_RET | BPF_K,
                                       SECCOMP_RET_KILL_PROCESS));
#endif
  Emit(p, (struct sock_filter)BPF_STMT(
              BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)));

  // PRoot'un "void" işareti (SYSCALL_AVOIDER) konukta GEÇERLİ olmalı.
  // Termux'ta (uygulama filtresi yok) bu değer proot'un kendi filtresinden
  // ALLOW alıp gerçekten çalışır ve çekirdek geçersiz nr'ya ENOSYS döner.
  // Konuk BU filtreyi de miras aldığı için (pty_bridge.cpp:502) aynı
  // davranışı sağlamalıyız; aksi halde kabuk SIGSYS ile susuyordu.
  AllowNr(p, (int)0xffffffff);  // ARM64 SYSCALL_AVOIDER = -1 (arch.h:150)
  AllowNr(p, (int)0xfffffffe);  // x86_64/i386 SYSCALL_AVOIDER = -2 (arch.h:34)

  AllowList(p, kBaseAllow, sizeof(kBaseAllow) / sizeof(kBaseAllow[0]));

  // clone: ad-alanı bayrağı içeren çağrı reddedilir (konteyner kaçışı).
  AllowIfNoCloneNamespace(p, __NR_clone, kCloneNamespaceMask);
  // clone3 bayrakları bellekte: denetlenemez → ENOSYS (glibc clone'a döner).
#ifdef __NR_clone3
  EnosysFor(p, __NR_clone3);
#endif
#ifdef __NR_rseq
  EnosysFor(p, __NR_rseq);  // glibc rseq başarısızlığını yok sayar.
#endif

  if (allowNetwork) {
    // Tam ağ: tüm soket aileleri (yalnız geliştirici kabuğu, kullanıcı opt-in).
    AllowNr(p, __NR_socket);
#ifdef __NR_socketpair
    AllowNr(p, __NR_socketpair);
#endif
    AllowList(p, kSocketOps, sizeof(kSocketOps) / sizeof(kSocketOps[0]));
  } else if (allowUnixSockets) {
    // Yalnız AF_UNIX: INET/INET6/NETLINK çekirdekte EPERM.
    AllowUnixSocketOnly(p, __NR_socket);
#ifdef __NR_socketpair
    AllowUnixSocketOnly(p, __NR_socketpair);
#endif
    AllowList(p, kSocketOps, sizeof(kSocketOps) / sizeof(kSocketOps[0]));
  }
  if (allowNetwork || allowUnixSockets) {
    AllowList(p, kDesktopAllow, sizeof(kDesktopAllow) / sizeof(kDesktopAllow[0]));
  }
  if (allowPtrace) {
    // PRoot izleyici istisnası: konuk süreçlerini ptrace ile yönetir.
    // process_vm_*, mount, bpf… hâlâ engelli.
#ifdef __NR_ptrace
    AllowNr(p, __NR_ptrace);
#endif
    // process_vm_readv/writev DE AYNI PTRACE_MODE_ATTACH denetimini kullanır
    // (çekirdek: process_vm_readv → ptrace_may_access). Yani ptrace izinliyken
    // bunlar da izinli olmalı; ek saldırı yüzeyi EKLEMEZ. PRoot'un BİRİNCİL
    // bellek okuma/yazma yolu budur (tracee/mem.c read_string önce
    // process_vm_readv dener). Engellendiğinde yavaş ptrace kelime-kelime
    // yoluna düşer ve PEEKDATA'ya özgü çekirdek tuhaflıklarına açık kalır.
#ifdef __NR_process_vm_readv
    AllowNr(p, __NR_process_vm_readv);
#endif
#ifdef __NR_process_vm_writev
    AllowNr(p, __NR_process_vm_writev);
#endif
  }

  // Varsayılan: reddedilen her çağrı EPERM (kabukta net "Permission denied").
  RetErrnoEperm(p);

  if (p.err != 0) return p.err;
  return (int)p.n;
}

int SeccompApply(bool allowNetwork, bool allowPtrace,
                 bool allowUnixSockets) noexcept {
  // Statik tampon: çocuk dalı malloc kullanamaz (bkz. pty_bridge kuralları).
  static struct sock_filter prog[kSeccompMaxInstrs];
  const int n = SeccompBuildProgram(allowNetwork, allowPtrace,
                                    allowUnixSockets, prog, kSeccompMaxInstrs);
  if (n <= 0) return n < 0 ? n : -EINVAL;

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
