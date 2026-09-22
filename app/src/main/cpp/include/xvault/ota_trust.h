// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA Modülü
//  Dosya: app/src/main/cpp/include/xvault/ota_trust.h
//
//  Güven deposu (trust anchors): Ed25519 doğrulama anahtarları.
//
//  Güvenlik modeli:
//   - Public key'ler GİZLİ DEĞİLDİR; bütünlükleri APK imzasıyla + Modül 4
//     anti-tamper ile korunur. KeyStore'a koymak ek güvence vermez (herkes
//     public key'i okuyabilir) — bu yüzden NDK'ya gömülüdür.
//   - key_id → anahtar eşleşmesi; bilinmeyen key_id = kKeyUnknown (red).
//   - Rotasyon: yeni anchor eklenir (uygulama güncellemesi) → paketler yeni
//     anahtarla imzalanır → eski anchor sonraki sürümde kaldırılır. Quorum
//     1-of-N'dir (çoklu-imza Modül 4+ yol haritasındadır).
//   - ÜRETİM: EXAMPLE anchor'ı gerçek kök anahtarla DEĞİŞTİRİN
//     (scripts/ota_tool.py keygen — ÇEVRİMDIŞI tören).
// ═══════════════════════════════════════════════════════════════════════════
#pragma once

#include <cstddef>
#include <cstdint>

namespace xvault {

inline constexpr size_t kOtaKeyIdMax = 128;
inline constexpr size_t kEd25519PubLen = 32;

struct OtaTrustAnchor {
  const char* key_id;      // NUL-sonlu, görünür ASCII.
  uint8_t public_key[kEd25519PubLen];
};

// Derlenmiş anchor sayısı (test anahtarı debug'da +1).
size_t OtaTrustAnchorCount() noexcept;

// key_id ile anchor bulur; yoksa nullptr (kKeyUnknown).
const OtaTrustAnchor* OtaFindAnchor(const uint8_t* key_id,
                                    size_t key_id_len) noexcept;

}  // namespace xvault
