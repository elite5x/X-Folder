// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 1 — xvf_format.cpp
//  XVF1 blob serileştirme / sınır-kontrollü parse.
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/xvf_format.h"

#include <string.h>

namespace xvault {
namespace {

// Sınır kontrollü okuyucu imleç.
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

// Sınır kontrollü yazıcı imleç.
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

  bool WriteU64(uint64_t v) noexcept {
    uint8_t b[8];
    for (int i = 7; i >= 0; --i) {
      b[i] = static_cast<uint8_t>(v & 0xFF);
      v >>= 8;
    }
    return WriteRaw(b, sizeof(b));
  }

  size_t Remaining() const noexcept { return n_ - off_; }
  size_t Consumed() const noexcept { return off_; }

 private:
  uint8_t* p_;
  size_t n_;
  size_t off_;
};

// Taşma korumalı toplama: a + b -> out, taşmada false.
bool AddSize(size_t a, size_t b, size_t* out) noexcept {
  if (out == nullptr) return false;
  if (a > SIZE_MAX - b) return false;
  *out = a + b;
  return true;
}

}  // namespace

XvStatus XvfParse(const uint8_t* blob, size_t blob_len,
                  XvfLayout* out) noexcept {
  if (blob == nullptr || out == nullptr) return XvStatus::kBadArg;
  *out = XvfLayout();
  Cursor c(blob, blob_len);

  const uint8_t* magic = nullptr;
  if (!c.ReadBytes(4, &magic) || memcmp(magic, kXvfMagic, 4) != 0) {
    return XvStatus::kMalformed;
  }
  uint16_t version = 0;
  if (!c.ReadU16(&version) || version != kXvfVersion1) {
    return XvStatus::kMalformed;
  }
  uint16_t flags = 0;
  if (!c.ReadU16(&flags)) return XvStatus::kMalformed;
  // Bilinmeyen flag bitleri: ileriye uyumluluk için YOK SAYILMAZ —
  // güvenlik açısından katı davranılır (tanınmayan bayrak = reddet).
  constexpr uint16_t kKnownFlags =
      static_cast<uint16_t>(kXvfFlagStrongBox | kXvfFlagSealRo);
  if ((flags & ~kKnownFlags) != 0) return XvStatus::kMalformed;

  uint16_t alias_len = 0;
  if (!c.ReadU16(&alias_len) || alias_len == 0 ||
      alias_len > kXvfMaxAliasLen) {
    return XvStatus::kMalformed;
  }
  const uint8_t* alias = nullptr;
  if (!c.ReadBytes(alias_len, &alias)) return XvStatus::kMalformed;

  uint16_t wrapped_len = 0;
  if (!c.ReadU16(&wrapped_len)) return XvStatus::kMalformed;
  // Sarmalanmış DEK en az IV+TAG içermeli, makul üst sınırı aşmamalı.
  if (wrapped_len < (12 + 16) || wrapped_len > 4096) {
    return XvStatus::kMalformed;
  }
  const uint8_t* wrapped = nullptr;
  if (!c.ReadBytes(wrapped_len, &wrapped)) return XvStatus::kMalformed;

  const uint8_t* iv = nullptr;
  if (!c.ReadBytes(12, &iv)) return XvStatus::kMalformed;

  uint64_t plain_len = 0;
  if (!c.ReadU64(&plain_len)) return XvStatus::kMalformed;

  const uint8_t* ct = nullptr;
  if (plain_len > SIZE_MAX || !c.ReadBytes(static_cast<size_t>(plain_len), &ct)) {
    return XvStatus::kMalformed;
  }
  const uint8_t* tag = nullptr;
  if (!c.ReadBytes(16, &tag)) return XvStatus::kMalformed;

  // Trailing byte kesinlikle yasak: boyut TAM eşleşmeli.
  if (c.Remaining() != 0) return XvStatus::kMalformed;

  out->version = version;
  out->flags = flags;
  out->alias = alias;
  out->alias_len = alias_len;
  out->wrapped_dek = wrapped;
  out->wrapped_dek_len = wrapped_len;
  out->payload_iv = iv;
  out->plain_len = plain_len;
  out->payload_ct = ct;
  out->payload_tag = tag;
  out->total_size = c.Consumed();
  return XvStatus::kOk;
}

XvStatus XvfSerializedSize(size_t alias_len, uint64_t plain_len,
                           size_t* out_size) noexcept {
  if (out_size == nullptr) return XvStatus::kBadArg;
  if (alias_len == 0 || alias_len > kXvfMaxAliasLen) return XvStatus::kBadArg;
  if (plain_len > SIZE_MAX) return XvStatus::kTooLarge;
  // 4 + 2 + 2 + 2 + alias + 2 + wrapped(60) + 12 + 8 + plain + 16
  constexpr size_t kFixed = 4 + 2 + 2 + 2 + 2 + kXvfWrappedDekLen + 12 + 8 + 16;
  size_t total = 0;
  if (!AddSize(kFixed, alias_len, &total)) return XvStatus::kTooLarge;
  if (!AddSize(total, static_cast<size_t>(plain_len), &total)) {
    return XvStatus::kTooLarge;
  }
  *out_size = total;
  return XvStatus::kOk;
}

XvStatus XvfSerialize(uint16_t flags, const uint8_t* alias, size_t alias_len,
                      const uint8_t* wrapped_dek, size_t wrapped_dek_len,
                      const uint8_t* payload_iv, uint64_t plain_len,
                      const uint8_t* payload_ct, const uint8_t* payload_tag,
                      uint8_t* out, size_t out_len) noexcept {
  if (alias == nullptr || wrapped_dek == nullptr || payload_iv == nullptr ||
      payload_tag == nullptr || out == nullptr) {
    return XvStatus::kBadArg;
  }
  if (plain_len > 0 && payload_ct == nullptr) return XvStatus::kBadArg;
  if (wrapped_dek_len != kXvfWrappedDekLen) return XvStatus::kBadArg;

  size_t expected = 0;
  XvStatus st = XvfSerializedSize(alias_len, plain_len, &expected);
  if (st != XvStatus::kOk) return st;
  if (out_len != expected) return XvStatus::kBadArg;

  Writer w(out, out_len);
  bool ok = w.WriteRaw(kXvfMagic, 4) && w.WriteU16(kXvfVersion1) &&
            w.WriteU16(flags) && w.WriteU16(static_cast<uint16_t>(alias_len)) &&
            w.WriteRaw(alias, alias_len) &&
            w.WriteU16(static_cast<uint16_t>(wrapped_dek_len)) &&
            w.WriteRaw(wrapped_dek, wrapped_dek_len) &&
            w.WriteRaw(payload_iv, 12) && w.WriteU64(plain_len) &&
            w.WriteRaw(payload_ct, static_cast<size_t>(plain_len)) &&
            w.WriteRaw(payload_tag, 16);
  if (!ok || w.Remaining() != 0) return XvStatus::kGeneric;
  return XvStatus::kOk;
}

}  // namespace xvault
