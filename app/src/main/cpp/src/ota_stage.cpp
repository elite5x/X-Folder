// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA Modülü — ota_stage.cpp
//  Doğrulanmış-RAM aşamalandırma orkestratörünün gerçeklemesi.
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/ota_stage.h"

#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <utility>

#include "xvault/memfd_ramfile.h"
#include "xvault/ota_crypto.h"
#include "xvault/ota_trust.h"

namespace xvault {
namespace {

constexpr size_t kChunkBytes = 64U * 1024U;

// Tam yazım döngüsü (kısa yazımları tamamlar).
OtaStatus WriteAll(int fd, const uint8_t* data, size_t len) noexcept {
  size_t done = 0;
  while (done < len) {
    ssize_t w = write(fd, data + done, len - done);
    if (w < 0) {
      if (errno == EINTR) continue;
      return OtaStatus::kIo;
    }
    if (w == 0) return OtaStatus::kIo;
    done += static_cast<size_t>(w);
  }
  return OtaStatus::kOk;
}

// SHA bağlamı RAII koruması: erken-dönüş yollarında kaynak sızdırmaz.
// (JNI arka ucunda global ref serbest bırakılır; BoringSSL'de bağlam
// sıfırlanır.) Başarı yolunda dismiss() ile devre dışı bırakılır;
// Final iki kez çağrılsa da zararsızdır (ikincisi kBadArg döner).
class ShaGuard {
 public:
  explicit ShaGuard(OtaSha256Ctx* ctx) noexcept : ctx_(ctx), armed_(true) {}
  ~ShaGuard() noexcept {
    if (armed_ && ctx_ != nullptr) {
      uint8_t tmp[kOtmHashLen];
      OtaStatus st = OtaSha256Final(ctx_, tmp);
      (void)st;
      SecureZero(tmp, sizeof(tmp));
    }
  }
  ShaGuard(const ShaGuard&) = delete;
  ShaGuard& operator=(const ShaGuard&) = delete;
  void dismiss() noexcept { armed_ = false; }

 private:
  OtaSha256Ctx* ctx_;
  bool armed_;
};

}  // namespace

OtaStatus OtaVerifyAndStage(const uint8_t* manifest, size_t manifest_len,
                            int payload_fd, const OtaInstallPolicy& policy,
                            OtaStagedPackage* out) noexcept {
  if (manifest == nullptr || out == nullptr) return OtaStatus::kBadArg;
  if (payload_fd < 0) return OtaStatus::kBadArg;
  *out = OtaStagedPackage{};

  // 1) Zarf parse (katı).
  OtaManifestView view;
  OtaStatus st = OtaParse(manifest, manifest_len, &view);
  if (st != OtaStatus::kOk) return st;

  // 2) Güven deposu: key_id tanınmalı.
  const OtaTrustAnchor* anchor =
      OtaFindAnchor(view.key_id, view.key_id_len);
  if (anchor == nullptr) return OtaStatus::kKeyUnknown;

  // 3) Ed25519: imza geçmeden HİÇBİR ŞEY güvenilir değildir.
  st = OtaEd25519Verify(anchor->public_key, manifest, view.signed_len,
                        view.signature);
  if (st != OtaStatus::kOk) return st;

  // 4) Politika: hedef / anti-rollback / min-app / freshness.
  st = OtaAuthorizeInstall(view, policy);
  if (st != OtaStatus::kOk) return st;

  // 5) Boyut guard'ı (RAM aşaması sınırlıdır).
  if (view.payload_size > kOtaMaxPayloadBytes) return OtaStatus::kTooLarge;

  // 6) Doğrulanmış-RAM hedefi.
  RamFileOptions opt;
  opt.name = "ota-payload";
  UniqueFd memfd;
  // NOTE: RamFileCreate XvStatus döndürür → OTA tablosuna çevrilir.
  XvStatus xs = RamFileCreate(opt, &memfd);
  if (xs != XvStatus::kOk) {
    return (xs == XvStatus::kTooLarge) ? OtaStatus::kTooLarge
                                       : OtaStatus::kMemfd;
  }

  // 7) TEK GEÇİŞ: özetle + kopyala (TOCTOU yok).
  OtaSha256Ctx sha;
  st = OtaSha256Init(&sha);
  if (st != OtaStatus::kOk) return st;
  ShaGuard sha_guard(&sha);  // Aşağıdaki tüm erken-dönüşleri kapsar.
  SecureBuffer chunk;
  // Yük gizli değil (uygulama-içi veri); kilit best-effort.
  xs = SecureBuffer::Allocate(kChunkBytes, /*lock_required=*/false, &chunk);
  if (xs != XvStatus::kOk) return OtaStatus::kIo;

  uint64_t total = 0;
  bool eof = false;
  while (!eof) {
    ssize_t n = pread(payload_fd, chunk.data(), chunk.size(),
                      static_cast<off_t>(total));
    if (n < 0) {
      if (errno == EINTR) continue;
      return OtaStatus::kIo;
    }
    if (n == 0) {
      eof = true;
      break;
    }
    total += static_cast<uint64_t>(n);
    // Fazlalık bayt (zarfta beyan edilenden çok veri) = red.
    if (total > view.payload_size) return OtaStatus::kMalformed;
    st = OtaSha256Update(&sha, chunk.data(), static_cast<size_t>(n));
    if (st != OtaStatus::kOk) return st;
    OtaStatus ws = WriteAll(memfd.get(), chunk.data(), static_cast<size_t>(n));
    if (ws != OtaStatus::kOk) return ws;
  }
  // Eksik bayt (kesik staging dosyası) = red.
  if (!eof || total != view.payload_size) return OtaStatus::kIo;

  // 8) Özet karşılaştırma (sabit-zamanlı).
  uint8_t actual[kOtmHashLen];
  st = OtaSha256Final(&sha, actual);
  if (st != OtaStatus::kOk) return st;
  sha_guard.dismiss();
  if (!OtaConstantTimeEqual(actual, view.payload_sha256, kOtmHashLen)) {
    SecureZero(actual, sizeof(actual));
    return OtaStatus::kHashMismatch;
  }
  SecureZero(actual, sizeof(actual));

  // 9) Başa sar + mühürle + boyut doğrula.
  if (lseek(memfd.get(), 0, SEEK_SET) < 0) return OtaStatus::kIo;
  xs = RamFileSealReadOnly(memfd.get());
  if (xs != XvStatus::kOk) return OtaStatus::kSeal;
  uint64_t actual_size = 0;
  xs = RamFileGetSize(memfd.get(), &actual_size);
  if (xs != XvStatus::kOk || actual_size != view.payload_size) {
    return OtaStatus::kIo;
  }

  // 10) Özeti doldur (skaler + ad kopyaları; görünüm ödünçtü).
  out->fd = std::move(memfd);
  out->flags = view.flags;
  out->package_version = view.package_version;
  out->min_app_version = view.min_app_version;
  out->payload_size = view.payload_size;
  memcpy(out->payload_sha256, view.payload_sha256, kOtmHashLen);
  memcpy(out->target, view.target, view.target_len);
  out->target[view.target_len] = '\0';
  memcpy(out->key_id, view.key_id, view.key_id_len);
  out->key_id[view.key_id_len] = '\0';
  out->issued_at = view.issued_at;
  return OtaStatus::kOk;
}

OtaStatus OtaHashFd(int fd, uint8_t out32[kOtmHashLen],
                    uint64_t* out_len) noexcept {
  if (fd < 0 || out32 == nullptr || out_len == nullptr) {
    return OtaStatus::kBadArg;
  }
  *out_len = 0;
  OtaSha256Ctx sha;
  OtaStatus st = OtaSha256Init(&sha);
  if (st != OtaStatus::kOk) return st;
  ShaGuard sha_guard(&sha);
  SecureBuffer chunk;
  XvStatus xs =
      SecureBuffer::Allocate(kChunkBytes, /*lock_required=*/false, &chunk);
  if (xs != XvStatus::kOk) return OtaStatus::kIo;

  uint64_t total = 0;
  for (;;) {
    ssize_t n = pread(fd, chunk.data(), chunk.size(),
                      static_cast<off_t>(total));
    if (n < 0) {
      if (errno == EINTR) continue;
      return OtaStatus::kIo;
    }
    if (n == 0) break;
    total += static_cast<uint64_t>(n);
    st = OtaSha256Update(&sha, chunk.data(), static_cast<size_t>(n));
    if (st != OtaStatus::kOk) return st;
  }
  st = OtaSha256Final(&sha, out32);
  if (st != OtaStatus::kOk) return st;
  sha_guard.dismiss();
  *out_len = total;
  return OtaStatus::kOk;
}

}  // namespace xvault
