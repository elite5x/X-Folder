// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA Modülü
//  Dosya: app/src/main/cpp/include/xvault/ota_stage.h
//
//  Doğrulanmış-RAM aşamalandırma orkestratörü:
//
//   zarf parse → anahtar bul → Ed25519 doğrula → politika (anti-rollback)
//     → payload'u TEK GEÇİŞTE özetle+kopyala → SHA-256 karşılaştır
//     → memfd'ye mühürle (seal) → FD döndür
//
//  Değişmezler:
//   - İmza geçmeden HIÇBİR bayt güvenilir sayılmaz; politika ve kopyalama
//     yalnızca imza sonrası çalışır.
//   - Özetleme ve RAM'e kopyalama AYNI okuma geçişinde yapılır (TOCTOU yok:
//     özetlenen baytlar, mühürlenen baytların ta kendisidir).
//   - Dönen FD seal'lidir (değişmez); sahipliği çağıranındır.
// ═══════════════════════════════════════════════════════════════════════════
#pragma once

#include <cstddef>
#include <cstdint>

#include "xvault/ota_format.h"
#include "xvault/ota_status.h"
#include "xvault/secure_mem.h"  // UniqueFd

namespace xvault {

// Doğrulanmış, seal'li paketin özeti (FD + zarf alanlarının kopyası).
struct OtaStagedPackage {
  UniqueFd fd;
  uint16_t flags = 0;
  uint32_t package_version = 0;
  uint32_t min_app_version = 0;
  uint64_t payload_size = 0;
  uint8_t payload_sha256[kOtmHashLen] = {0};
  char target[kOtmMaxNameLen + 1] = {0};
  char key_id[kOtmMaxNameLen + 1] = {0};
  uint64_t issued_at = 0;
};

// Tam doğrulama + RAM aşamalandırma.
// payload_fd ÖDÜNÇTÜR (kapatılmaz); pread ile konumsuz okunur.
OtaStatus OtaVerifyAndStage(const uint8_t* manifest, size_t manifest_len,
                            int payload_fd, const OtaInstallPolicy& policy,
                            OtaStagedPackage* out) noexcept;

// FD içeriğinin SHA-256'sı + gerçek uzunluk (uygulama-sonrası
// yeniden-doğrulama için). Konumsuz okur (pread), FD'yi kapatmaz.
OtaStatus OtaHashFd(int fd, uint8_t out32[kOtmHashLen],
                    uint64_t* out_len) noexcept;

}  // namespace xvault
