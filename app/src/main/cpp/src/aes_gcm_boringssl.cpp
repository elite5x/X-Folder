// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 1 — aes_gcm_boringssl.cpp
//  ÖNERİLEN arka uç: BoringSSL EVP one-shot AES-256-GCM.
//  Plaintext tamamen native bellekte işlenir; JNI sınırını geçmez.
//  Bu dosya yalnızca XV_USE_BORINGSSL=1 derlemelerine dahildir.
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/aes_gcm.h"

#include <openssl/base.h>  // bssl::UniquePtr
#include <openssl/evp.h>

namespace xvault {

XvStatus CryptoBackendInit(void* java_vm) noexcept {
  (void)java_vm;
  // BoringSSL explicit init gerektirmez (kendi kendine başlar).
  return XvStatus::kOk;
}

XvStatus Aes256GcmEncrypt(const uint8_t* key, const uint8_t* iv,
                          const uint8_t* pt, size_t pt_len, uint8_t* ct,
                          uint8_t* tag16) noexcept {
  if (key == nullptr || iv == nullptr || tag16 == nullptr) {
    return XvStatus::kBadArg;
  }
  if (pt_len > 0 && (pt == nullptr || ct == nullptr)) {
    return XvStatus::kBadArg;
  }
  if (pt_len > kMaxPlainBytes) return XvStatus::kTooLarge;
  // EVP int uzunluk kullanır; 256 MiB int aralığındadır (2 GiB).
  const int len = static_cast<int>(pt_len);

  bssl::UniquePtr<EVP_CIPHER_CTX> ctx(EVP_CIPHER_CTX_new());
  if (!ctx) return XvStatus::kNoMemory;

  int out_len = 0;
  int tmp_len = 0;
  if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr,
                         nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                          static_cast<int>(kGcmIvLen), nullptr) != 1 ||
      EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key, iv) != 1) {
    return XvStatus::kCrypto;
  }
  if (len > 0 && EVP_EncryptUpdate(ctx.get(), ct, &out_len, pt, len) != 1) {
    return XvStatus::kCrypto;
  }
  if (out_len != len) return XvStatus::kCrypto;
  // Boş yükte ct null olabilir → EVP'ye asla null çıktı adresi verilmez.
  // (GCM final'i bayt yazmaz; adres yalnızca geçerlilik içindir.)
  uint8_t dummy = 0;
  uint8_t* final_out = (len > 0) ? ct + out_len : &dummy;
  if (EVP_EncryptFinal_ex(ctx.get(), final_out, &tmp_len) != 1) {
    return XvStatus::kCrypto;
  }
  // GCM'de final ek bayt üretmez.
  if (tmp_len != 0) return XvStatus::kCrypto;
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG,
                          static_cast<int>(kGcmTagLen), tag16) != 1) {
    return XvStatus::kCrypto;
  }
  return XvStatus::kOk;
}

XvStatus Aes256GcmDecrypt(const uint8_t* key, const uint8_t* iv,
                          const uint8_t* ct, size_t ct_len,
                          const uint8_t* tag16, uint8_t* pt) noexcept {
  if (key == nullptr || iv == nullptr || tag16 == nullptr) {
    return XvStatus::kBadArg;
  }
  if (ct_len > 0 && (ct == nullptr || pt == nullptr)) {
    return XvStatus::kBadArg;
  }
  if (ct_len > kMaxPlainBytes) return XvStatus::kTooLarge;
  const int len = static_cast<int>(ct_len);

  bssl::UniquePtr<EVP_CIPHER_CTX> ctx(EVP_CIPHER_CTX_new());
  if (!ctx) return XvStatus::kNoMemory;

  int out_len = 0;
  int tmp_len = 0;
  if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr,
                         nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN,
                          static_cast<int>(kGcmIvLen), nullptr) != 1 ||
      EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key, iv) != 1) {
    return XvStatus::kCrypto;
  }
  if (len > 0 && EVP_DecryptUpdate(ctx.get(), pt, &out_len, ct, len) != 1) {
    return XvStatus::kCrypto;
  }
  if (out_len != len) return XvStatus::kCrypto;
  // Beklenen etiket kurulur; Final_ex doğrulamayı yapar.
  // (const_cast: EVP imza gereği; BoringSSL etiketi okur, yazmaz.)
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG,
                          static_cast<int>(kGcmTagLen),
                          const_cast<uint8_t*>(tag16)) != 1) {
    return XvStatus::kCrypto;
  }
  uint8_t dummy = 0;
  uint8_t* final_out = (len > 0) ? pt + out_len : &dummy;
  if (EVP_DecryptFinal_ex(ctx.get(), final_out, &tmp_len) != 1) {
    // BÜTÜNLÜK İHLALİ: yanlış anahtar, bozulmuş veri ya da saldırı.
    // pt içeriğine güvenilemez — çağıran tamponu imha eder (RAII).
    return XvStatus::kAuthTag;
  }
  return XvStatus::kOk;
}

}  // namespace xvault
