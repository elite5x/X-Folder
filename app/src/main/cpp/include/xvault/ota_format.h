// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA Modülü
//  Dosya: app/src/main/cpp/include/xvault/ota_format.h
//
//  OTM1 imzalı güncelleme zarfı. Bilinçli tasarım: JSON DEĞİL, sabit
//  ikili yerleşim — TCB'de JSON ayrıştırıcı yok, kanonik baytlar belirsizliği
//  ortadan kaldırır (yinelenen anahtar / escape / unicode saldırıları yok).
//  Python imzalayıcı (scripts/ota_tool.py) ile BİREBİR aynı yerleşimdir.
//
//  Tüm çok baytlı tamsayılar big-endian; toplam boyut TAM doğrulanır.
//  İmza, kendinden önceki TÜM baytları kapsar (son 64 bayt imzadır).
//
//   offset  boyut  alan
//   ──────────────────────────────────────────────────────────
//   0       4      magic: 'O' 'T' 'M' '1'
//   4       2      format_version: u16 (0x0001)
//   6       2      flags: u16 (bit0=kritik/güvenlik güncellemesi)
//   8       4      package_version: u32 (anti-rollback sayacı)
//   12      4      min_app_version: u32
//   16      8      payload_size: u64
//   24      32     payload_sha256
//   56      2      target_len: u16 (1..128, görünür ASCII)
//   58      T      target (örn. "alpine-rootfs")
//   58+T    2      key_id_len: u16 (1..128, görünür ASCII)
//   ..      K      key_id (güven deposu seçici)
//   ..      8      issued_at: u64 (unix epoch sn, >0 zorunlu)
//   ..      64     signature: Ed25519(önceki tüm baytlar)
// ═══════════════════════════════════════════════════════════════════════════
#pragma once

#include <cstddef>
#include <cstdint>

#include "xvault/ota_status.h"

namespace xvault {

inline constexpr uint8_t kOtmMagic[4] = {'O', 'T', 'M', '1'};
inline constexpr uint16_t kOtmVersion1 = 0x0001;
inline constexpr uint16_t kOtmFlagCritical = 0x0001;

inline constexpr size_t kOtmMaxNameLen = 128;
inline constexpr size_t kOtmSigLen = 64;
inline constexpr size_t kOtmHashLen = 32;

// Doğrulanmış-RAM aşamasının üst sınırı (Modül 1 guard ile hizalı).
inline constexpr uint64_t kOtaMaxPayloadBytes = 256ULL * 1024ULL * 1024ULL;
// Zarf üst sınırı (sabit başlık + adlar + imza; cömert tavan).
inline constexpr size_t kOtaMaxEnvelopeBytes = 64U * 1024U;

// Parse sonucu: zarf içine bakan (kopyasız) görünümler.
struct OtaManifestView {
  uint16_t version = 0;
  uint16_t flags = 0;
  uint32_t package_version = 0;
  uint32_t min_app_version = 0;
  uint64_t payload_size = 0;
  const uint8_t* payload_sha256 = nullptr;  // 32 bayt
  const uint8_t* target = nullptr;
  size_t target_len = 0;
  const uint8_t* key_id = nullptr;
  size_t key_id_len = 0;
  uint64_t issued_at = 0;
  const uint8_t* signature = nullptr;  // 64 bayt
  size_t signed_len = 0;               // imzalanan önek uzunluğu
  size_t total_size = 0;
};

// Sınır kontrollü parse. Başarısızlıkta kMalformed döner.
OtaStatus OtaParse(const uint8_t* envelope, size_t envelope_len,
                   OtaManifestView* out) noexcept;

// Serileştirilmiş toplam boyut (taşma kontrollü).
OtaStatus OtaSerializedSize(size_t target_len, size_t key_id_len,
                            size_t* out_size) noexcept;

// Tam serileştirme (araçlar/test birlikte-çalışabilirliği için).
OtaStatus OtaSerialize(uint16_t flags, uint32_t package_version,
                       uint32_t min_app_version, uint64_t payload_size,
                       const uint8_t payload_sha256[32], const uint8_t* target,
                       size_t target_len, const uint8_t* key_id,
                       size_t key_id_len, uint64_t issued_at,
                       const uint8_t signature[64], uint8_t* out,
                       size_t out_len) noexcept;

// ─────────────────────────────────────────────────────────────────
// Anti-rollback + freshness politikası (imza GEÇTİKTEN SONRA uygulanır).
// ─────────────────────────────────────────────────────────────────
struct OtaInstallPolicy {
  uint32_t current_version = 0;    // Cihazda kayıtlı sürüm (güvenli depo).
  uint32_t app_version = 0;        // Çalışan uygulama versionCode.
  uint64_t now_epoch_sec = 0;      // Referans zaman (0 = freshness kapalı).
  uint64_t future_skew_sec = 86400;  // 24 sa ileriye tolerans.
  uint64_t max_age_sec = 0;          // 0 = bayatlık kontrolü kapalı.
  const char* expected_target = nullptr;  // null = hedef kontrolü yok.
  size_t expected_target_len = 0;
};

// Kurulum yetkilendirme: hedef → rollback → min-app → freshness sırasıyla.
// DÖNÜŞ: kOk ise kuruluma aday; aksi hâlde red gerekçesi.
OtaStatus OtaAuthorizeInstall(const OtaManifestView& manifest,
                              const OtaInstallPolicy& policy) noexcept;

// Sabit-zamanlı bayt karşılaştırma (hash/imza karşılaştırmaları için).
bool OtaConstantTimeEqual(const uint8_t* a, const uint8_t* b,
                          size_t len) noexcept;

}  // namespace xvault
