// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA Modülü — ota_index.cpp (bkz. xvault/ota_index.h)
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/ota_index.h"

#include <string.h>

#include "xvault/ota_crypto.h"
#include "xvault/ota_trust.h"
#include "xvault/ct_compare.h"

namespace xvault {

namespace {

// sig dosyasını KATI biçimde ayrıştırır: uzunluk tam eşleşmeli (kesik veya
// fazlalık bayt yok), key_id görünür ASCII olmalıdır.
OtaStatus ParseSigFile(const uint8_t* sig_file, size_t sig_len,
                       const uint8_t** key_id, size_t* key_id_len,
                       const uint8_t** signature) noexcept {
  if (sig_file == nullptr) return OtaStatus::kBadArg;
  if (sig_len < 1U + 1U + kEd25519SigLen) return OtaStatus::kMalformed;
  const size_t klen = sig_file[0];
  if (klen < 1U || klen > kOtaKeyIdMax) return OtaStatus::kMalformed;
  if (sig_len != 1U + klen + kEd25519SigLen) return OtaStatus::kMalformed;
  const uint8_t* kid = sig_file + 1;
  for (size_t i = 0; i < klen; ++i) {
    if (kid[i] < 0x21U || kid[i] > 0x7EU) return OtaStatus::kMalformed;
  }
  *key_id = kid;
  *key_id_len = klen;
  *signature = sig_file + 1U + klen;
  return OtaStatus::kOk;
}

bool IndexSizeOk(const uint8_t* index, size_t index_len) noexcept {
  return index != nullptr && index_len > 0 && index_len <= kOtaMaxIndexBytes;
}

}  // namespace

OtaStatus OtaVerifyIndexSig(const uint8_t* index, size_t index_len,
                            const uint8_t* sig_file, size_t sig_len) noexcept {
  if (index_len > kOtaMaxIndexBytes) return OtaStatus::kTooLarge;
  if (!IndexSizeOk(index, index_len)) return OtaStatus::kMalformed;
  const uint8_t* kid = nullptr;
  const uint8_t* sig = nullptr;
  size_t klen = 0;
  OtaStatus st = ParseSigFile(sig_file, sig_len, &kid, &klen, &sig);
  if (st != OtaStatus::kOk) return st;
  const OtaTrustAnchor* anchor = OtaFindAnchor(kid, klen);
  if (anchor == nullptr) return OtaStatus::kKeyUnknown;
  return OtaEd25519Verify(anchor->public_key, index, index_len, sig);
}

OtaStatus OtaVerifyIndexSigWithKey(const uint8_t* index, size_t index_len,
                                   const uint8_t* sig_file, size_t sig_len,
                                   const char* expected_key_id,
                                   const uint8_t public_key[32]) noexcept {
  if (expected_key_id == nullptr || public_key == nullptr) {
    return OtaStatus::kBadArg;
  }
  if (index_len > kOtaMaxIndexBytes) return OtaStatus::kTooLarge;
  if (!IndexSizeOk(index, index_len)) return OtaStatus::kMalformed;
  const uint8_t* kid = nullptr;
  const uint8_t* sig = nullptr;
  size_t klen = 0;
  OtaStatus st = ParseSigFile(sig_file, sig_len, &kid, &klen, &sig);
  if (st != OtaStatus::kOk) return st;
  const size_t n = strlen(expected_key_id);
  if (n != klen || !xvault::CtEqual(expected_key_id, kid, n)) {
    return OtaStatus::kKeyUnknown;
  }
  return OtaEd25519Verify(public_key, index, index_len, sig);
}

}  // namespace xvault
