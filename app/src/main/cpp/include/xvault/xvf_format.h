// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 1
//  Dosya: app/src/main/cpp/include/xvault/xvf_format.h
//
//  XVF1 şifreli blob formatı (şifreli paket kabı). Tüm çok baytlı tamsayılar
//  big-endian'dır. Toplam boyut parse sırasında TAM olarak doğrulanır
//  (trailing-byte / truncation saldırılarına karşı).
//
//   offset  boyut  alan
//   ──────────────────────────────────────────────────────────
//   0       4      magic: 'X' 'V' 'F' '1'
//   4       2      version: u16 (0x0001)
//   6       2      flags: u16 (bit0=strongbox, bit1=seal-ro önerisi)
//   8       2      alias_len: u16 (keyAlias UTF-8 bayt uzunluğu)
//   10      N      key_alias (N = alias_len)
//   10+N    2      wrapped_len: u16 (sarmalanmış DEK uzunluğu, tipik 60)
//   ..      M      wrapped_dek: IV(12) || CT(32) || TAG(16)
//   ..      12     payload_iv (DEK ile şifreli yükün IV'si)
//   ..      8      plain_len: u64 (açık veri uzunluğu)
//   ..      P      payload_ct (P = plain_len)
//   ..      16     payload_tag (GCM etiketi)
// ═══════════════════════════════════════════════════════════════════════════
#pragma once

#include <cstddef>
#include <cstdint>

#include "xvault/status.h"

namespace xvault {

inline constexpr uint8_t kXvfMagic[4] = {'X', 'V', 'F', '1'};
inline constexpr uint16_t kXvfVersion1 = 0x0001;

inline constexpr uint16_t kXvfFlagStrongBox = 0x0001;  // KEK StrongBox destekli
inline constexpr uint16_t kXvfFlagSealRo = 0x0002;     // memfd'yi seal'le

inline constexpr size_t kXvfWrappedDekLen = 12 + 32 + 16;  // 60 bayt
inline constexpr size_t kXvfMaxAliasLen = 256;

// Parse sonucu: blob içine bakan (kopyasız) görünümler.
struct XvfLayout {
  uint16_t version = 0;
  uint16_t flags = 0;
  const uint8_t* alias = nullptr;
  size_t alias_len = 0;
  const uint8_t* wrapped_dek = nullptr;
  size_t wrapped_dek_len = 0;
  const uint8_t* payload_iv = nullptr;  // 12 bayt
  uint64_t plain_len = 0;
  const uint8_t* payload_ct = nullptr;
  const uint8_t* payload_tag = nullptr;  // 16 bayt
  size_t total_size = 0;
};

// Sınır kontrollü parse. Başarısızlıkta kMalformed döner.
XvStatus XvfParse(const uint8_t* blob, size_t blob_len,
                  XvfLayout* out) noexcept;

// Serileştirilmiş toplam boyut (taşma kontrollü).
XvStatus XvfSerializedSize(size_t alias_len, uint64_t plain_len,
                           size_t* out_size) noexcept;

// Tam serileştirme. out_len, XvfSerializedSize çıktısına eşit olmalıdır.
XvStatus XvfSerialize(uint16_t flags, const uint8_t* alias, size_t alias_len,
                      const uint8_t* wrapped_dek, size_t wrapped_dek_len,
                      const uint8_t* payload_iv, uint64_t plain_len,
                      const uint8_t* payload_ct, const uint8_t* payload_tag,
                      uint8_t* out, size_t out_len) noexcept;

}  // namespace xvault
