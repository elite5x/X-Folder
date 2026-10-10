// ════════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA Modülü — ota_crypto_boringssl.cpp
//  BoringSSL arka ucu (XV_USE_BORINGSSL=1): YALNIZCA SHA-256.
//  Ed25519 Faz 3'te ota_ed25519.cpp'ye (Monocypher) taşındı; bu dosya onu
//  İÇERMEZ — doğrulayıcı tek ve tüm derlemelerde aynıdır.
// ════════════════════════════════════════════════════════════════════════════
#include "xvault/ota_crypto.h"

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
