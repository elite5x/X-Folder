// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA Modülü — ota_format.cpp
//  OTM1 zarf codec'i + kurulum yetkilendirme. Saf C++ (JNI/BoringSSL yok).
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/ota_format.h"
#include "xvault/ct_compare.h"

#include <string.h>

namespace xvault {
namespace {

class Cursor {
 public:
  Cursor(const uint8_t* p, size_t n) noexcept : p_(p), n_(n), off_(0) {}

  bool ReadU16(uint16_t* out) noexcept {
    if (out == nullptr || Remaining() < 2) return false;
    *out = static_cast<uint16_t>((static_cast<uint16_t>(p_[off_]) << 8) |
                                 static_cast<uint16_t>(p_[off_ + 1]));
    off_ += 2;
    return true;
  }

  bool ReadU32(uint32_t* out) noexcept {
    if (out == nullptr || Remaining() < 4) return false;
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v = (v << 8) | p_[off_ + static_cast<size_t>(i)];
    *out = v;
    off_ += 4;
    return true;
  }

  bool ReadU64(uint64_t* out) noexcept {
    if (out == nullptr || Remaining() < 8) return false;
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
      v = (v << 8) | p_[off_ + static_cast<size_t>(i)];
    }
    *out = v;
    off_ += 8;
    return true;
  }

  bool ReadBytes(size_t n, const uint8_t** out) noexcept {
    if (out == nullptr || Remaining() < n) return false;
    *out = p_ + off_;
    off_ += n;
    return true;
  }

  size_t Remaining() const noexcept { return n_ - off_; }
  size_t Consumed() const noexcept { return off_; }

 private:
  const uint8_t* p_;
  size_t n_;
  size_t off_;
};

class Writer {
 public:
  Writer(uint8_t* p, size_t n) noexcept : p_(p), n_(n), off_(0) {}

  bool WriteRaw(const void* src, size_t len) noexcept {
    if (Remaining() < len) return false;
    if (len > 0) memcpy(p_ + off_, src, len);
    off_ += len;
    return true;
  }

  bool WriteU16(uint16_t v) noexcept {
    uint8_t b[2] = {static_cast<uint8_t>(v >> 8),
                    static_cast<uint8_t>(v & 0xFF)};
    return WriteRaw(b, sizeof(b));
  }

  bool WriteU32(uint32_t v) noexcept {
    uint8_t b[4];
    for (int i = 3; i >= 0; --i) {
      b[i] = static_cast<uint8_t>(v & 0xFF);
      v >>= 8;
    }
    return WriteRaw(b, sizeof(b));
  }

  bool WriteU64(uint64_t v) noexcept {
    uint8_t b[8];
    for (int i = 7; i >= 0; --i) {
      b[i] = static_cast<uint8_t>(v & 0xFF);
      v >>= 8;
    }
    return WriteRaw(b, sizeof(b));
  }

  size_t Remaining() const noexcept { return n_ - off_; }

 private:
  uint8_t* p_;
  size_t n_;
  size_t off_;
};

bool AddSize(size_t a, size_t b, size_t* out) noexcept {
  if (out == nullptr) return false;
  if (a > SIZE_MAX - b) return false;
  *out = a + b;
  return true;
}

// Görünür ASCII (0x21..0x7E): dosya yollarında/JNI UTF'te güvenli,
// NUL/boşluk/kontrol karakteri içermez.
bool IsVisibleAscii(const uint8_t* s, size_t n) noexcept {
  if (s == nullptr && n > 0) return false;
  for (size_t i = 0; i < n; ++i) {
    if (s[i] < 0x21 || s[i] > 0x7E) return false;
  }
  return true;
}

}  // namespace

OtaStatus OtaParse(const uint8_t* envelope, size_t envelope_len,
                   OtaManifestView* out) noexcept {
  if (envelope == nullptr || out == nullptr) return OtaStatus::kBadArg;
  *out = OtaManifestView();
  if (envelope_len == 0 || envelope_len > kOtaMaxEnvelopeBytes) {
    return OtaStatus::kMalformed;
  }
  Cursor c(envelope, envelope_len);

  const uint8_t* magic = nullptr;
  if (!c.ReadBytes(4, &magic) || memcmp(magic, kOtmMagic, 4) != 0) {
    return OtaStatus::kMalformed;
  }
  uint16_t version = 0;
  if (!c.ReadU16(&version) || version != kOtmVersion1) {
    return OtaStatus::kMalformed;
  }
  uint16_t flags = 0;
  if (!c.ReadU16(&flags)) return OtaStatus::kMalformed;
  if ((flags & ~kOtmFlagCritical) != 0) return OtaStatus::kMalformed;

  uint32_t pkg = 0, min_app = 0;
  uint64_t plen = 0;
  if (!c.ReadU32(&pkg) || !c.ReadU32(&min_app) || !c.ReadU64(&plen)) {
    return OtaStatus::kMalformed;
  }
  const uint8_t* hash = nullptr;
  if (!c.ReadBytes(kOtmHashLen, &hash)) return OtaStatus::kMalformed;

  uint16_t tlen = 0;
  if (!c.ReadU16(&tlen) || tlen == 0 || tlen > kOtmMaxNameLen) {
    return OtaStatus::kMalformed;
  }
  const uint8_t* target = nullptr;
  if (!c.ReadBytes(tlen, &target) || !IsVisibleAscii(target, tlen)) {
    return OtaStatus::kMalformed;
  }

  uint16_t klen = 0;
  if (!c.ReadU16(&klen) || klen == 0 || klen > kOtmMaxNameLen) {
    return OtaStatus::kMalformed;
  }
  const uint8_t* key_id = nullptr;
  if (!c.ReadBytes(klen, &key_id) || !IsVisibleAscii(key_id, klen)) {
    return OtaStatus::kMalformed;
  }

  uint64_t issued = 0;
  if (!c.ReadU64(&issued) || issued == 0) return OtaStatus::kMalformed;

  const size_t signed_len = c.Consumed();
  const uint8_t* sig = nullptr;
  if (!c.ReadBytes(kOtmSigLen, &sig)) return OtaStatus::kMalformed;
  if (c.Remaining() != 0) return OtaStatus::kMalformed;  // Trailing yasak.

  out->version = version;
  out->flags = flags;
  out->package_version = pkg;
  out->min_app_version = min_app;
  out->payload_size = plen;
  out->payload_sha256 = hash;
  out->target = target;
  out->target_len = tlen;
  out->key_id = key_id;
  out->key_id_len = klen;
  out->issued_at = issued;
  out->signature = sig;
  out->signed_len = signed_len;
  out->total_size = signed_len + kOtmSigLen;
  return OtaStatus::kOk;
}

OtaStatus OtaSerializedSize(size_t target_len, size_t key_id_len,
                            size_t* out_size) noexcept {
  if (out_size == nullptr) return OtaStatus::kBadArg;
  if (target_len == 0 || target_len > kOtmMaxNameLen || key_id_len == 0 ||
      key_id_len > kOtmMaxNameLen) {
    return OtaStatus::kBadArg;
  }
  // 4+2+2+4+4+8+32 +2+T +2+K +8 +64
  constexpr size_t kFixed = 4 + 2 + 2 + 4 + 4 + 8 + 32 + 2 + 2 + 8 + 64;
  size_t total = 0;
  if (!AddSize(kFixed, target_len, &total)) return OtaStatus::kTooLarge;
  if (!AddSize(total, key_id_len, &total)) return OtaStatus::kTooLarge;
  *out_size = total;
  return OtaStatus::kOk;
}

OtaStatus OtaSerialize(uint16_t flags, uint32_t package_version,
                       uint32_t min_app_version, uint64_t payload_size,
                       const uint8_t payload_sha256[32], const uint8_t* target,
                       size_t target_len, const uint8_t* key_id,
                       size_t key_id_len, uint64_t issued_at,
                       const uint8_t signature[64], uint8_t* out,
                       size_t out_len) noexcept {
  if (payload_sha256 == nullptr || target == nullptr || key_id == nullptr ||
      signature == nullptr || out == nullptr) {
    return OtaStatus::kBadArg;
  }
  if (!IsVisibleAscii(target, target_len) ||
      !IsVisibleAscii(key_id, key_id_len) || issued_at == 0) {
    return OtaStatus::kBadArg;
  }
  size_t expected = 0;
  OtaStatus st = OtaSerializedSize(target_len, key_id_len, &expected);
  if (st != OtaStatus::kOk) return st;
  if (out_len != expected) return OtaStatus::kBadArg;

  Writer w(out, out_len);
  bool ok = w.WriteRaw(kOtmMagic, 4) && w.WriteU16(kOtmVersion1) &&
            w.WriteU16(flags) && w.WriteU32(package_version) &&
            w.WriteU32(min_app_version) && w.WriteU64(payload_size) &&
            w.WriteRaw(payload_sha256, 32) &&
            w.WriteU16(static_cast<uint16_t>(target_len)) &&
            w.WriteRaw(target, target_len) &&
            w.WriteU16(static_cast<uint16_t>(key_id_len)) &&
            w.WriteRaw(key_id, key_id_len) && w.WriteU64(issued_at) &&
            w.WriteRaw(signature, 64);
  if (!ok || w.Remaining() != 0) return OtaStatus::kGeneric;
  return OtaStatus::kOk;
}

OtaStatus OtaAuthorizeInstall(const OtaManifestView& m,
                              const OtaInstallPolicy& p) noexcept {
  // 1) Hedef karışıklığı: beklenen hedef zorunluysa birebir eşleşmeli.
  if (p.expected_target != nullptr) {
    if (p.expected_target_len != m.target_len ||
        !xvault::CtEqual(p.expected_target, m.target, m.target_len)) {
      return OtaStatus::kBadArg;
    }
  }
  // 2) ANTI-ROLLBACK: paket sürümü mevcuttan küçük olamaz.
  //    Eşitlik = idempotent yeniden-kurulum (onarım) → izinli.
  if (m.package_version < p.current_version) {
    return OtaStatus::kRollback;
  }
  // 3) Uygulama uyumluluğu.
  if (m.min_app_version > p.app_version) {
    return OtaStatus::kMinApp;
  }
  // 4) Freshness (referans zaman verilmişse).
  if (p.now_epoch_sec != 0) {
    if (m.issued_at > p.now_epoch_sec + p.future_skew_sec) {
      return OtaStatus::kManifestFuture;
    }
    if (p.max_age_sec != 0) {
      // Taşmasız yaş hesabı: issued > now ise yaş 0 sayılır (gelecek
      // durumu yukarıda zaten elendi; skew içi geleceğe toleranslı).
      uint64_t age = (p.now_epoch_sec >= m.issued_at)
                         ? (p.now_epoch_sec - m.issued_at)
                         : 0;
      if (age > p.max_age_sec) {
        return OtaStatus::kManifestStale;
      }
    }
  }
  return OtaStatus::kOk;
}

bool OtaConstantTimeEqual(const uint8_t* a, const uint8_t* b,
                          size_t len) noexcept {
  if (len == 0) return true;
  if (a == nullptr || b == nullptr) return false;
  // Dal-bölmesiz toplayıcı: erken çıkış YOK (zamanlama sızıntısı yok).
  uint8_t diff = 0;
  for (size_t i = 0; i < len; ++i) {
    diff |= static_cast<uint8_t>(a[i] ^ b[i]);
  }
  // Derleyici bariyeri: döngünün "optimize" edilmesini engeller.
#if defined(__GNUC__) || defined(__clang__)
  __asm__ volatile("" : "+r"(diff) : : "memory");
#endif
  return diff == 0;
}

}  // namespace xvault
