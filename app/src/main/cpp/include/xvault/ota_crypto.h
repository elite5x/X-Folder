// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA Modülü
//  Dosya: app/src/main/cpp/include/xvault/ota_crypto.h
//
//  OTA kripto arka-uç arayüzü (Modül 1 ile aynı ikili-derleme deseni):
//   1) BoringSSL (XV_USE_BORINGSSL=1, önerilen): ED25519_verify + SHA-256,
//      tamamen native, sabit-zamanlı.
//   2) JNI yedeği (XV_USE_BORINGSSL=0): java.security.Signature("Ed25519") +
//      MessageDigest("SHA-256"). Ed25519 JCA'de API 33+; yoksa işlem
//      FAIL-CLOSED reddedilir (kNotSupported) — güvensiz güncelleme YOKTUR.
// ═══════════════════════════════════════════════════════════════════════════
#pragma once

#include <cstddef>
#include <cstdint>

#include "xvault/ota_status.h"

namespace xvault {

inline constexpr size_t kEd25519SigLen = 64;
inline constexpr size_t kSha256Len = 32;

// Arka ucu başlatır (yedek yolda JavaVM önbelleği; BoringSSL'de no-op).
OtaStatus OtaCryptoInit(void* java_vm) noexcept;

// Ed25519 doğrulama: geçerli → kOk, geçersiz → kSigInvalid.
OtaStatus OtaEd25519Verify(const uint8_t public_key[32], const uint8_t* msg,
                           size_t msg_len,
                           const uint8_t signature[64]) noexcept;

// Akışlı SHA-256: büyük payload'lar 64 KiB parçalarla özetlenir
// (tüm yük RAM'e alınmadan — memfd'ye yazımla EŞZAMANLI tek geçiş).
struct OtaSha256Ctx {
  alignas(void*) uint8_t opaque[256];
};

OtaStatus OtaSha256Init(OtaSha256Ctx* ctx) noexcept;
OtaStatus OtaSha256Update(OtaSha256Ctx* ctx, const uint8_t* data,
                          size_t len) noexcept;
// out32[32] dolar; bağlam kaynaklarını serbest bırakır (JNI global ref).
OtaStatus OtaSha256Final(OtaSha256Ctx* ctx, uint8_t out32[32]) noexcept;

}  // namespace xvault
