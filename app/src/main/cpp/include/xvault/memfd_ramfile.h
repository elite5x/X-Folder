// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 1
//  Dosya: app/src/main/cpp/include/xvault/memfd_ramfile.h
//
//  RAM-disk ilkelleri: çözülmüş plaintext ASLA fiziksel depolamaya
//  yazılmaz; anonim bellek destekli (memfd) bir dosyada taşınır ve
//  FD (file descriptor) üzerinden tüketiciye sunulur.
//
//  Uyumluluk notu: memfd_create() libc sarmalayıcısı API 30+ gerektirir.
//  minSdk 26 hedefi için doğrudan syscall(SYS_memfd_create) kullanılır
//  (kernel 3.17+, tüm Android 8+ cihazlarda mevcut).
// ═══════════════════════════════════════════════════════════════════════════
#pragma once

#include <cstddef>
#include <cstdint>

#include "xvault/secure_mem.h"  // UniqueFd
#include "xvault/status.h"

namespace xvault {

// Tek bir RAM dosyasının üst sınırı (DoS/RAM şişmesine karşı koruma).
// aes_gcm.h içindeki kMaxPlainBytes ile aynı olmalıdır.
inline constexpr uint64_t kMaxRamFileBytes = 256ULL * 1024ULL * 1024ULL;

struct RamFileOptions {
  const char* name = "xvault-ram";
  // true ise yazım bitince F_SEAL_SHRINK|GROW|WRITE|SEAL uygulanır:
  // dosya değişmez (immutable) hale gelir.
  bool seal_read_only = false;
};

// Anonim, CLOEXEC + ALLOW_SEALING bayraklı bir memfd oluşturur.
XvStatus RamFileCreate(const RamFileOptions& opt, UniqueFd* out) noexcept;

// Tüm baytları yazar (kısa yazımları döngüyle tamamlar), bitince
// offset'i başa sarar (tüketici okumaya hazır hale gelir).
// Boyut üst sınırı aşılırsa kTooLarge döndürür, kısmi yazım bırakmaz.
XvStatus RamFileWriteAll(int fd, const uint8_t* data, size_t len) noexcept;

// Dosyayı değişmezleştirir: SHRINK|GROW|WRITE|SEAL.
XvStatus RamFileSealReadOnly(int fd) noexcept;

// Mevcut boyutu döndürür (doğrulama amaçlı).
XvStatus RamFileGetSize(int fd, uint64_t* out_size) noexcept;

}  // namespace xvault
