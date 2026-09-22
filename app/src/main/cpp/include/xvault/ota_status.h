// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA Modülü — Güvenli Güncelleme ve İmza Doğrulama
//  Dosya: app/src/main/cpp/include/xvault/ota_status.h
//
//  OTA'ya özgü açık hata durum kodları. JNI sınırında int32 taşınır;
//  Kotlin tarafındaki OtaStatus sabitleriyle birebir eşleşmelidir
//  (değerler ASLA değiştirilemez). VaultStatus'tan ayrı tablodur.
// ═══════════════════════════════════════════════════════════════════════════
#pragma once

#include <cstdint>

namespace xvault {

// NOTE: Değerler sabit API sözleşmesidir. Yeni kod eklenebilir, mevcut
// değerler yeniden numaralandırılamaz (Kotlin mirror + geriye uyumluluk).
enum class OtaStatus : int32_t {
  kOk = 0,            // Başarılı.
  kGeneric = 1,       // Sınıflandırılmamış genel hata.
  kBadArg = 2,        // Geçersiz argüman (hedef uyuşmazlığı dahil).
  kMalformed = 3,     // Bozuk OTM1 zarf (magic/boyut/sınır ihlali).
  kSigInvalid = 4,    // Ed25519 imza doğrulanamadı — PAKET REDDEDİLİR.
  kKeyUnknown = 5,    // key_id güven deposunda yok — PAKET REDDEDİLİR.
  kRollback = 6,      // Anti-rollback: paket sürümü mevcuttan küçük.
  kMinApp = 7,        // Paket, daha yeni bir uygulama sürümü istiyor.
  kManifestFuture = 8,  // issued_at gelecekte (saat oyunu/freshness).
  kManifestStale = 9,   // issued_at azami yaşı aştı (politika açıksa).
  kHashMismatch = 10,   // Payload SHA-256 uyuşmazlığı — BÜTÜNLÜK İHLALİ.
  kTooLarge = 11,       // Yük/zarf RAM-güvenlik limitini aşıyor.
  kIo = 12,             // FD/dosya okuma-yazma hatası (kesik veri dahil).
  kMemfd = 13,          // Doğrulanmış-RAM (memfd) oluşturma hatası.
  kSeal = 14,           // memfd seal uygulanamadı.
  kNetwork = 15,        // İndirme hatası (Kotlin tarafı; native üretmez).
  kNotSupported = 16,   // Bu derlemede desteklenmiyor (fail-closed).
  kJni = 17,            // JNI çağrı/argüman hatası.
  kApply = 18,          // Atomik uygulama (yaz/publish) hatası (Kotlin).
  kState = 19,          // Sürüm kayıt deposu hatası (Kotlin).
};

constexpr int32_t OtaToInt(OtaStatus s) noexcept {
  return static_cast<int32_t>(s);
}

inline const char* OtaStatusMessage(OtaStatus s) noexcept {
  switch (s) {
    case OtaStatus::kOk: return "ok";
    case OtaStatus::kGeneric: return "generic failure";
    case OtaStatus::kBadArg: return "invalid argument";
    case OtaStatus::kMalformed: return "malformed ota envelope";
    case OtaStatus::kSigInvalid: return "ed25519 signature invalid";
    case OtaStatus::kKeyUnknown: return "unknown ota signing key";
    case OtaStatus::kRollback: return "rollback detected";
    case OtaStatus::kMinApp: return "package requires newer app version";
    case OtaStatus::kManifestFuture: return "manifest issued in the future";
    case OtaStatus::kManifestStale: return "manifest too old";
    case OtaStatus::kHashMismatch: return "payload sha-256 mismatch";
    case OtaStatus::kTooLarge: return "payload exceeds ram safety limit";
    case OtaStatus::kIo: return "file descriptor i/o failure";
    case OtaStatus::kMemfd: return "verified-ram staging failed";
    case OtaStatus::kSeal: return "memfd sealing failed";
    case OtaStatus::kNetwork: return "download failure";
    case OtaStatus::kNotSupported: return "not supported on this build";
    case OtaStatus::kJni: return "jni invocation failure";
    case OtaStatus::kApply: return "atomic apply failure";
    case OtaStatus::kState: return "version-store failure";
    default: return "unknown ota status";
  }
}

}  // namespace xvault
