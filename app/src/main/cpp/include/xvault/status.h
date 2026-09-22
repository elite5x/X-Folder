// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 1 — Güvenli Çekirdek (Core Crypto)
//  Dosya: app/src/main/cpp/include/xvault/status.h
//
//  Tüm NDK çağrılarında kullanılan açık hata durum kodları.
//  JNI sınırında int32 olarak taşınır; Kotlin tarafındaki VaultStatus
//  sabitleriyle birebir eşleşmelidir (değerler ASLA değiştirilmez).
// ═══════════════════════════════════════════════════════════════════════════
#pragma once

#include <cstdint>

namespace xvault {

// NOTE: Değerler sabit API sözleşmesidir. Yeni kod eklenebilir, mevcut
// değerler yeniden numaralandırılamaz (Kotlin mirror + geriye uyumluluk).
enum class XvStatus : int32_t {
  kOk = 0,           // Başarılı.
  kGeneric = 1,      // Sınıflandırılmamış genel hata.
  kJni = 2,          // JNI çağrı/argüman hatası (yanlış tip, null, istisna).
  kKeystore = 3,     // Android KeyStore işlemi başarısız (wrap/unwrap/key).
  kCrypto = 4,       // Kriptografik işlem hatası (EVP/Cipher arızası).
  kAuthTag = 5,      // GCM kimlik doğrulama etiketi doğrulanamadı (bütünlük!).
  kMemfd = 6,        // memfd_create / RAM dosyası oluşturma hatası.
  kIo = 7,           // FD okuma/yazma/seek/truncate hatası.
  kNoMemory = 8,     // Bellek tahsisi başarısız (malloc/mmap).
  kBadArg = 9,       // Geçersiz argüman (null, aralık dışı, non-direct buffer).
  kMalformed = 10,   // Bozuk XVF1 blob (magic/version/boyut uyuşmazlığı).
  kNotSupported = 11,// Platform/derleme bu özelliği desteklemiyor.
  kSeal = 12,        // F_SEAL_* (memfd seal) uygulanamadı.
  kLock = 13,        // mlock() ile bellek kilitleme zorunlu iken başarısız.
  kTamper = 14,      // Anti-tamper tetiklendi (Modül 4'te aktif kullanılacak).
  kTooLarge = 15,    // Girdi/çıktı RAM güvenlik limitini aşıyor.
};

constexpr int32_t ToInt(XvStatus s) noexcept {
  return static_cast<int32_t>(s);
}

constexpr XvStatus FromInt(int32_t v) noexcept {
  switch (v) {
    case 0: return XvStatus::kOk;
    case 1: return XvStatus::kGeneric;
    case 2: return XvStatus::kJni;
    case 3: return XvStatus::kKeystore;
    case 4: return XvStatus::kCrypto;
    case 5: return XvStatus::kAuthTag;
    case 6: return XvStatus::kMemfd;
    case 7: return XvStatus::kIo;
    case 8: return XvStatus::kNoMemory;
    case 9: return XvStatus::kBadArg;
    case 10: return XvStatus::kMalformed;
    case 11: return XvStatus::kNotSupported;
    case 12: return XvStatus::kSeal;
    case 13: return XvStatus::kLock;
    case 14: return XvStatus::kTamper;
    case 15: return XvStatus::kTooLarge;
    default: return XvStatus::kGeneric;
  }
}

// İnsan tarafından okunabilir kısa mesaj (log + JNI exception detayı).
inline const char* StatusMessage(XvStatus s) noexcept {
  switch (s) {
    case XvStatus::kOk: return "ok";
    case XvStatus::kGeneric: return "generic failure";
    case XvStatus::kJni: return "jni invocation failure";
    case XvStatus::kKeystore: return "android keystore operation failed";
    case XvStatus::kCrypto: return "cryptographic operation failed";
    case XvStatus::kAuthTag: return "gcm authentication tag mismatch";
    case XvStatus::kMemfd: return "ram-backed file creation failed";
    case XvStatus::kIo: return "file descriptor i/o failure";
    case XvStatus::kNoMemory: return "out of memory";
    case XvStatus::kBadArg: return "invalid argument";
    case XvStatus::kMalformed: return "malformed encrypted blob";
    case XvStatus::kNotSupported: return "not supported on this build/platform";
    case XvStatus::kSeal: return "memfd sealing failed";
    case XvStatus::kLock: return "mlock of sensitive buffer failed";
    case XvStatus::kTamper: return "tamper detected";
    case XvStatus::kTooLarge: return "payload exceeds ram safety limit";
    default: return "unknown status";
  }
}

}  // namespace xvault
