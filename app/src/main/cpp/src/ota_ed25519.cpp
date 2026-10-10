// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA Modülü — ota_ed25519.cpp
//  RFC 8032 Ed25519 doğrulama: Monocypher 4.0.3 (third_party/monocypher).
//
//  Önemli (Faz 3 test bulgusu): Monocypher'ın çekirdek `crypto_eddsa_*`
//  fonksiyonları BLAKE2b tabanlı Monocypher'a özgü bir EdDSA varyantıdır ve
//  RFC 8032 imzalarını DOĞRULAMAZ. RFC uyumlu olan `crypto_ed25519_*`
//  (SHA-512) isteğe bağlı modüldedir: monocypher-ed25519.c. Bu dosya onu
//  kullanır; host testi RFC 8032 TEST 1-3 ve SHA(abc) vektörleriyle doğrular.
//
//  Doğrulama, S < L (imza değiştirilebilirliği yok) ve A, R noktalarının
//  eğri üzerinde olmasını zorunlu kılar (crypto_eddsa_check_equation).
//  Tüm derlemelerde (BoringSSL ve JNI-yedek) bu TEK uygulama kullanılır.
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/ota_crypto.h"

#include "monocypher-ed25519.h"
#include "monocypher.h"

namespace xvault {

namespace {
// Monocypher, mesaj uzunluğu 0 iken de geçerli bir işaretçi bekler; NULL
// yerine geçerli bir tampon verilir (tanımsız davranışı önler).
constexpr uint8_t kEmptyMsg[1] = {0};
}  // namespace

OtaStatus OtaEd25519Verify(const uint8_t public_key[32], const uint8_t* msg,
                           size_t msg_len,
                           const uint8_t signature[64]) noexcept {
  if (public_key == nullptr || signature == nullptr) {
    return OtaStatus::kBadArg;
  }
  if (msg_len > 0 && msg == nullptr) {
    return OtaStatus::kBadArg;
  }
  const uint8_t* m = (msg_len == 0) ? kEmptyMsg : msg;
  // 0 = geçerli; -1 = geçersiz (S >= L, nokta eğri dışı, uyuşmazlık).
  const int rc = crypto_ed25519_check(signature, public_key, m, msg_len);
  return (rc == 0) ? OtaStatus::kOk : OtaStatus::kSigInvalid;
}

}  // namespace xvault
