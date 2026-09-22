// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault — seccomp-BPF politikası (çekirdek saldırı-yüzeyi daraltma)
//
//  AMAÇ: PRoot/PTY çocuğu (izole alan kabuğu) çekirdeğe ULAŞABİLECEĞİ
//  sistem çağrısı kümesini allowlist ile sınırlar. Kernel açığı ancak
//  ulaşılabilen syscall üzerinden istismar edilebilir → küme küçüldükçe
//  "ana kernel açıklarından etkilenme" azalır (defence-in-depth).
//
//  KASITLI ENGELLENENLER (izole alanda gerek yok / yüksek risk):
//    ptrace, process_vm_readv/writev, mount/umount2, bpf, userfaultfd,
//    kexec*, init_module, swapon/off, keyctl, perf_event_open, lookup_dcookie
//
//  MİMARİ KARAR (bkz. docs/MODULE_ISOLATION_STRATEGY.md):
//    AVF/pKVM erişilebilirliğine BAĞIMLI OLMADAN, herhangi bir Android 8+
//    cihazda uygulama-bazlı çekirdek-saldırı-yüzeyi küçültme.
//
//  KULLANIM: pty_bridge çocuk dalında execve ÖNCESİ çağrılır
//  (XV_SECCOMP=1 env ile). Kurulamazsa çağıran DEVAM EDER
//  (savunma-derinliği; tek-başına güvenlik-sınırı DEĞİL).
//
//  ASYNC NOTU: çocuk dalı execve'e kadar malloc/kilit kullanamaz →
//  tüm program STATİK tamponlara kurulur; yalnızca syscall/prctl çağrılır.
// ═══════════════════════════════════════════════════════════════════════════
#ifndef XVAULT_SECCOMP_POLICY_H_
#define XVAULT_SECCOMP_POLICY_H_

namespace xvault {

/**
 * Çocuk süreç için seccomp-BPF allowlist kurar.
 * @param allowNetwork true → soket ailesi de izinli (varsayılan: AĞSIZ).
 * @param allowPtrace  true → ptrace de izinli (yalnızca PRoot izleyici
 *                     modu; konuk süreçlerini izlemek için GEREKLİ).
 * @return 0 başarı; <0 → -errno (kurulum başarısız; çağıran devam eder).
 */
int SeccompApply(bool allowNetwork, bool allowPtrace = false) noexcept;

}  // namespace xvault

#endif  // XVAULT_SECCOMP_POLICY_H_
