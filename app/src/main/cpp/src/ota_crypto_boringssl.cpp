// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA Modülü — ota_crypto_boringssl.cpp
//  ÖNERİLEN arka uç: BoringSSL ED25519_verify + SHA-256.
//  Tamamen native, sabit-zamanlı. Yalnızca XV_USE_BORINGSSL=1 derlemelerinde.
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/ota_crypto.h"

#include <openssl/curve25519.h>
#include <openssl/sha.h>
#include <string.h>

namespace xvault {

static_assert(sizeof(SHA256_CTX) <= sizeof(OtaSha256Ctx::opaque),
              "OtaSha256Ctx too small for SHA256_CTX");
static_assert(alignof(SHA256_CTX) <= alignof(void*),
              "unexpected SHA256_CTX alignment");

namespace {

SHA256_CTX* AsCtx(OtaSha256Ctx* ctx) noexcept {
  return reinterpret_cast<SHA256_CTX*>(ctx->opaque);
}

}  // namespace

OtaStatus OtaCryptoInit(void* java_vm) noexcept {
  (void)java_vm;
  return OtaStatus::kOk;
}

OtaStatus OtaEd25519Verify(const uint8_t public_key[32], const uint8_t* msg,
                           size_t msg_len,
                           const uint8_t signature[64]) noexcept {
  if (public_key == nullptr || signature == nullptr) {
    return OtaStatus::kBadArg;
  }
  if (msg_len > 0 && msg == nullptr) {
    return OtaStatus::kBadArg;
  }
  // BoringSSL: 1 = geçerli, 0 = geçersiz (sabit-zamanlı).
  int ok = ED25519_verify(msg, msg_len, signature, public_key);
  return (ok == 1) ? OtaStatus::kOk : OtaStatus::kSigInvalid;
}

OtaStatus OtaSha256Init(OtaSha256Ctx* ctx) noexcept {
  if (ctx == nullptr) return OtaStatus::kBadArg;
  memset(ctx->opaque, 0, sizeof(ctx->opaque));
  if (SHA256_Init(AsCtx(ctx)) != 1) return OtaStatus::kGeneric;
  return OtaStatus::kOk;
}

OtaStatus OtaSha256Update(OtaSha256Ctx* ctx, const uint8_t* data,
                          size_t len) noexcept {
  if (ctx == nullptr) return OtaStatus::kBadArg;
  if (len == 0) return OtaStatus::kOk;
  if (data == nullptr) return OtaStatus::kBadArg;
  if (SHA256_Update(AsCtx(ctx), data, len) != 1) return OtaStatus::kGeneric;
  return OtaStatus::kOk;
}

OtaStatus OtaSha256Final(OtaSha256Ctx* ctx, uint8_t out32[32]) noexcept {
  if (ctx == nullptr || out32 == nullptr) return OtaStatus::kBadArg;
  if (SHA256_Final(out32, AsCtx(ctx)) != 1) return OtaStatus::kGeneric;
  memset(ctx->opaque, 0, sizeof(ctx->opaque));
  return OtaStatus::kOk;
}

}  // namespace xvault
