// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 1
//  Dosya: app/src/main/cpp/include/xvault/aes_gcm.h
//
//  AES-256-GCM ilkelleri. İki derleme arka ucu vardır (aynı imza):
//   1) BoringSSL (XV_USE_BORINGSSL=1, önerilen): EVP one-shot, plaintext
//      hiçbir koşulda JNI sınırını geçmez, tamamen native bellekte işlenir.
//   2) JNI fallback (XV_USE_BORINGSSL=0): javax.crypto.Cipher, kopyasız
//      DirectByteBuffer G/Ç ile kullanılır; plaintext Java byte[] olmaz.
//
//  DEK (Data Encryption Key) dosya başına C++ tarafında üretilir ve yalnızca
//  RAM'de yaşar. DEK'in kendisi, donanım destekli KeyStore KEK'i ile
//  wrap/unwrap edilir (bkz. keystore_bridge.h — envelope encryption).
// ═══════════════════════════════════════════════════════════════════════════
#pragma once

#include <cstddef>
#include <cstdint>

#include "xvault/status.h"

namespace xvault {

inline constexpr size_t kAes256KeyLen = 32;
inline constexpr size_t kGcmIvLen = 12;
inline constexpr size_t kGcmTagLen = 16;

// Tek çağrıda işlenebilecek en büyük plaintext (RAM guard).
inline constexpr size_t kMaxPlainBytes = 256U * 1024U * 1024U;

// Arka ucu başlatır (fallback yolunda JavaVM cache'lenir; BoringSSL
// yolunda no-op'tur). JNI_OnLoad / nativeInit içinden çağrılır.
XvStatus CryptoBackendInit(void* java_vm) noexcept;

// One-shot AES-256-GCM şifreleme.
// ct en az pt_len bayt, tag16 tam 16 bayt olmalıdır.
XvStatus Aes256GcmEncrypt(const uint8_t* key, const uint8_t* iv,
                          const uint8_t* pt, size_t pt_len, uint8_t* ct,
                          uint8_t* tag16) noexcept;

// One-shot AES-256-GCM şifre çözme + etiket doğrulama.
// Etiket uyuşmazsa kAuthTag döner ve pt içeriği tanımsızdır
// (çağıran tamponu imha etmelidir — SecureBuffer bunu otomatik yapar).
XvStatus Aes256GcmDecrypt(const uint8_t* key, const uint8_t* iv,
                          const uint8_t* ct, size_t ct_len,
                          const uint8_t* tag16, uint8_t* pt) noexcept;

// Kriptografik rastgele baytlar (getrandom — çekirdek CSPRNG).
XvStatus GenerateRandomBytes(uint8_t* out, size_t len) noexcept;

}  // namespace xvault
