// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault — seccomp-BPF politikası (çekirdek saldırı-yüzeyi daraltma)
//
//  AMAÇ: PRoot/PTY çocuğu (izole alan kabuğu ve konuk süreçleri) çekirdeğe
//  yalnızca allowlist'teki sistem çağrılarıyla ulaşabilir. Kernel açığı
//  ancak ulaşılabilen syscall üzerinden istismar edilebilir.
//
//  KATMANLAR (her çağrı için en kısıtlayıcı sonuç geçerlidir):
//    1. Temel küme (her zaman): POSIX kabuk + coreutils + Alpine/apk + PRoot
//       tracee işleri. `chroot`, kimlik ve sahiplik çağrıları da burada;
//       PRoot bunları KONUK tarafında öykünür (fake-root, -0). Çekirdek
//       çağrısını ALLOW etmek PRoot'un TRACE kararını ezmez.
//    2. Ağ (allowNetwork): tüm soket aileleri.
//    3. Yerel soket (allowUnixSockets): YALNIZCA AF_UNIX soketleri (VNC /
//       masaüstü sunucusu ve GUI istemcileri); AF_INET/AF_INET6/AF_NETLINK
//       çekirdekte EPERM. Bu kip ağ kipiyle birlikte kullanılmaz.
//    4. PRoot izleyici (allowPtrace): yalnızca ptrace.
//
//  KASITLI ENGELLENENLER: process_vm_readv/writev (PRoot ptrace bellek
//  erişimine düşer; tracer PEEKDATA öncesi errno'yu temizleyen yama içerir),
//  mount/umount2, bpf, userfaultfd, kexec*, init_module, swapon/off,
//  keyctl, perf_event_open, unshare/setns, seccomp (filtre kurma),
//  io_uring_*, pidfd_getfd. clone yalnızca ad-alanı bayrağı OLMADAN izinlidir
//  (CLONE_NEW*); clone3 ENOSYS döner (glibc geri çekilir).
//
//  KULLANIM: pty_bridge çocuk dalında execve ÖNCESİ çağrılır (XV_SECCOMP=1).
//  Kurulamazsa çocuk çalıştırılmaz (FAIL-CLOSED: sessiz devam YOK).
//
//  ASYNC NOTU: çocuk dalı execve'e kadar malloc/kilit kullanamaz → program
//  çağıranın verdiği STATİK tampona yazılır; yalnızca syscall/prctl çağrılır.
// ═══════════════════════════════════════════════════════════════════════════
#ifndef XVAULT_SECCOMP_POLICY_H_
#define XVAULT_SECCOMP_POLICY_H_

struct sock_filter;

namespace xvault {

/** Derlenen BPF programının en fazla komut sayısı (çekirdek sınırı 4096). */
constexpr unsigned kSeccompMaxInstrs = 1024;

/**
 * BPF programını `out` (kapasite `cap` komut) içine derler. Saf: sistem
 * çağrısı yapmaz (host testleri bu fonksiyonu yorumlayıcıyla denetler).
 * @return komut sayısı (>0) veya -errno (kapasite aşımı → -ENOSPC).
 */
int SeccompBuildProgram(bool allowNetwork, bool allowPtrace,
                        bool allowUnixSockets, struct sock_filter* out,
                        unsigned cap) noexcept;

/**
 * Çocuk süreç için seccomp-BPF allowlist kurar (çağıran tarafından
 * execve ÖNCESİ, tek iş parçacıklı çocukta).
 * @param allowNetwork     true → tüm soket aileleri (varsayılan: AĞSIZ).
 * @param allowPtrace      true → ptrace (yalnızca PRoot izleyici kipi).
 * @param allowUnixSockets true → yalnızca AF_UNIX soketleri (VNC/GUI).
 * @return 0 başarı; <0 → -errno. Çağıran hata durumunda süreci BAŞLATMAZ.
 */
int SeccompApply(bool allowNetwork, bool allowPtrace = false,
                 bool allowUnixSockets = false) noexcept;

}  // namespace xvault

#endif  // XVAULT_SECCOMP_POLICY_H_
