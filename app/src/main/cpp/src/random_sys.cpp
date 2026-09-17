// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 1 — random_sys.cpp
//  Çekirdek CSPRNG'inden (getrandom) kriptografik rastgele bayt üretimi.
//  Her iki kripto arka ucunda da ortak kullanılır.
//  minSdk 26 uyumu için libc sarmalayıcısı yerine syscall() kullanılır
//  (getrandom wrapper API 28+ gerektirir).
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/aes_gcm.h"

#include <errno.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef SYS_getrandom
#if defined(__aarch64__)
#define SYS_getrandom 278
#elif defined(__arm__)
#define SYS_getrandom 384
#elif defined(__x86_64__)
#define SYS_getrandom 318
#elif defined(__i386__)
#define SYS_getrandom 355
#elif defined(__riscv)
#define SYS_getrandom 278
#endif
#endif

namespace xvault {

XvStatus GenerateRandomBytes(uint8_t* out, size_t len) noexcept {
  if (len > 0 && out == nullptr) return XvStatus::kBadArg;
#ifdef SYS_getrandom
  size_t done = 0;
  while (done < len) {
    // flags=0: entropi havuzu hazır değilse bloklanır (erken önyükleme
    // güvenliği için doğru davranış; uygulama bağlamında anlıktır).
    long rc = syscall(SYS_getrandom, out + done, len - done, 0);
    if (rc < 0) {
      if (errno == EINTR) continue;
      return XvStatus::kCrypto;
    }
    if (rc == 0) return XvStatus::kCrypto;  // Olmamalı.
    done += static_cast<size_t>(rc);
  }
  return XvStatus::kOk;
#else
  (void)out;
  (void)len;
  return XvStatus::kNotSupported;
#endif
}

}  // namespace xvault
