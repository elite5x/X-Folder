// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 1
//  Dosya: app/src/main/cpp/include/xvault/secure_mem.h
//
//  RAII bellek güvenliği ilkelleri:
//   - SecureBuffer: mlock'lu (best-effort ya da zorunlu), kapsam sonunda
//     derleyici-optimize-etmez şekilde sıfırlanan (OPENSSL_cleanse eşdeğeri)
//     bayt tamponu. Kopyalanamaz, taşınabilir.
//   - UniqueFd: kapsam sonunda close() eden dosya tanımlayıcı sarmalayıcı.
//
//  Tasarım notu (dürüst mühendislik):
//   RLIMIT_MEMLOCK tipik uygulamalarda ~64 KiB olduğundan büyük plaintext
//   tamponlarında mlock BEST-EFFORT'tur. Kriptografik anahtar materyali
//   (DEK, 32 B) için mlock ZORUNLUDUR. Her iki durumda da MADV_DONTDUMP
//   uygulanır ve kapsam çıkışında bellek deterministik sıfırlanır.
// ═══════════════════════════════════════════════════════════════════════════
#pragma once

#include <cstddef>
#include <cstdint>
#include <utility>

#include "xvault/status.h"

namespace xvault {

// Derleyicinin ölü-kod olarak eleyemeyeceği bellek sıfırlama.
// BoringSSLUsesiz derlemelerde de aynı garantiyi verir.
void SecureZero(void* ptr, size_t len) noexcept;

// ─────────────────────────────────────────────────────────────────
// Modül 4 — canlı-tampon kayıt-defteri (ölümcül-tehditte toplu silme).
//
// SecureBuffer::Allocate/Free otomatik izler/bırakır; WipeAndExit tüm
// kayıtlı tamponları (C++ DEK dâhil) SecureZero ile sıfırlar.
// Taşıma (move) gösterici kimliğini koruduğu için kayıtlar geçerli kalır.
// ─────────────────────────────────────────────────────────────────
void SecureTrackBuffer(void* ptr, size_t len) noexcept;
void SecureUntrackBuffer(void* ptr) noexcept;
void SecureWipeAllTracked() noexcept;
size_t SecureTrackedCount() noexcept;  // Teşhis sayacı.

// ─────────────────────────────────────────────────────────────────
// SecureBuffer — hassas baytlar için RAII tampon.
// ─────────────────────────────────────────────────────────────────
class SecureBuffer {
 public:
  SecureBuffer() noexcept : data_(nullptr), size_(0), locked_(false) {}
  ~SecureBuffer() noexcept { Free(); }

  SecureBuffer(const SecureBuffer&) = delete;
  SecureBuffer& operator=(const SecureBuffer&) = delete;

  SecureBuffer(SecureBuffer&& other) noexcept
      : data_(other.data_), size_(other.size_), locked_(other.locked_) {
    other.data_ = nullptr;
    other.size_ = 0;
    other.locked_ = false;
  }

  SecureBuffer& operator=(SecureBuffer&& other) noexcept {
    if (this != &other) {
      Free();
      data_ = other.data_;
      size_ = other.size_;
      locked_ = other.locked_;
      other.data_ = nullptr;
      other.size_ = 0;
      other.locked_ = false;
    }
    return *this;
  }

  // Tahsis eder. lock_required=true ise mlock başarısızlığı hata döndürür
  // (anahtar materyali için). false ise best-effort dener.
  // out her durumda geçerli (boş ya da dolu) bir nesneye sahip olur.
  static XvStatus Allocate(size_t size, bool lock_required,
                           SecureBuffer* out) noexcept;

  uint8_t* data() noexcept { return data_; }
  const uint8_t* data() const noexcept { return data_; }
  size_t size() const noexcept { return size_; }
  bool empty() const noexcept { return size_ == 0; }
  bool is_locked() const noexcept { return locked_; }

  // İçeriği sıfırlar, tahsisi korur.
  void clear() noexcept { SecureZero(data_, size_); }

 private:
  void Free() noexcept;

  uint8_t* data_;
  size_t size_;
  bool locked_;
};

// ─────────────────────────────────────────────────────────────────
// UniqueFd — close-on-scope dosya tanımlayıcı.
// ─────────────────────────────────────────────────────────────────
class UniqueFd {
 public:
  UniqueFd() noexcept : fd_(-1) {}
  explicit UniqueFd(int fd) noexcept : fd_(fd) {}
  ~UniqueFd() noexcept { Reset(-1); }

  UniqueFd(const UniqueFd&) = delete;
  UniqueFd& operator=(const UniqueFd&) = delete;

  UniqueFd(UniqueFd&& other) noexcept : fd_(other.fd_) { other.fd_ = -1; }
  UniqueFd& operator=(UniqueFd&& other) noexcept {
    if (this != &other) {
      Reset(-1);
      fd_ = other.fd_;
      other.fd_ = -1;
    }
    return *this;
  }

  int get() const noexcept { return fd_; }
  bool valid() const noexcept { return fd_ >= 0; }

  // Sahipliği bırakır (çağıran kapatmakla yükümlü olur).
  int Release() noexcept {
    int fd = fd_;
    fd_ = -1;
    return fd;
  }

  void Reset(int new_fd) noexcept;

 private:
  int fd_;
};

}  // namespace xvault
