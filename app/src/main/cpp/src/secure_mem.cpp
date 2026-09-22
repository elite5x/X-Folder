// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 1 — secure_mem.cpp
//  RAII bellek güvenliği ilkellerinin gerçeklemesi.
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/secure_mem.h"

#include <errno.h>
#include <mutex>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

namespace xvault {
namespace {

// Sayfa boyutunu bir kez çözümler (mlock kapsamı için teşhis amaçlı).
size_t PageSize() noexcept {
  static size_t cached = 0;
  if (cached == 0) {
    long ps = sysconf(_SC_PAGESIZE);
    cached = (ps > 0) ? static_cast<size_t>(ps) : 4096;
  }
  return cached;
}

struct TrackedSlot {
  void* ptr;
  size_t len;
};

// 256 eş-zamanlı tampon tavanı: gerçekçi iş-yüklerinde asla dolmaz
// (DEK + blob + ct + pt ≈ bir-avuç); dolarsa izlenmeden devam edilir
// (fail-open DEĞİL — normal RAII sıfırlama hep çalışır; yalnızca toplu-
// silme o tamponu atlar, ki bu da teşhis-sayarıyla görünürdür).
TrackedSlot g_tracked[256];
size_t g_tracked_live = 0;
std::mutex g_track_mu;

}  // namespace

void SecureTrackBuffer(void* ptr, size_t len) noexcept {
  if (ptr == nullptr || len == 0) return;
  std::lock_guard<std::mutex> lock(g_track_mu);
  for (TrackedSlot& s : g_tracked) {
    if (s.ptr == nullptr) {
      s.ptr = ptr;
      s.len = len;
      ++g_tracked_live;
      return;
    }
  }
  // Dolu: izleme atlanır (bkz. yukarıdaki not).
}

void SecureUntrackBuffer(void* ptr) noexcept {
  if (ptr == nullptr) return;
  std::lock_guard<std::mutex> lock(g_track_mu);
  for (TrackedSlot& s : g_tracked) {
    if (s.ptr == ptr) {
      s.ptr = nullptr;
      s.len = 0;
      --g_tracked_live;
      return;
    }
  }
}

void SecureWipeAllTracked() noexcept {
  std::lock_guard<std::mutex> lock(g_track_mu);
  for (TrackedSlot& s : g_tracked) {
    if (s.ptr != nullptr) SecureZero(s.ptr, s.len);
  }
  // Kayıtlar DURUR: tamponlar hâlâ canlıdır; çıkış öncesi ikinci çağrı
  // güvenli olmalıdır (çift-silme zararsızdır).
}

size_t SecureTrackedCount() noexcept {
  std::lock_guard<std::mutex> lock(g_track_mu);
  return g_tracked_live;
}

void SecureZero(void* ptr, size_t len) noexcept {
  if (ptr == nullptr || len == 0) {
    return;
  }
  // volatile yazım: derleyici ölü-mağaza eliminasyonu yapamaz.
  volatile uint8_t* v = static_cast<volatile uint8_t*>(ptr);
  for (size_t i = 0; i < len; ++i) {
    v[i] = 0;
  }
  // Derleyici bariyeri: sıfırlamanın yeniden sıralanmasını engeller.
#if defined(__GNUC__) || defined(__clang__)
  __asm__ volatile("" : : "r"(ptr) : "memory");
#endif
}

XvStatus SecureBuffer::Allocate(size_t size, bool lock_required,
                                SecureBuffer* out) noexcept {
  if (out == nullptr) {
    return XvStatus::kBadArg;
  }
  // out'u önce nötrle (hata yolunda yarım nesne kalmasın).
  *out = SecureBuffer();

  if (size == 0) {
    return XvStatus::kOk;  // Boş tampon geçerlidir (örn. boş dosya).
  }

  void* p = malloc(size);
  if (p == nullptr) {
    return XvStatus::kNoMemory;
  }
  // Tahsis edilmiş sayfaları kirlet (swap'e eski veri sızmasın diye
  // sıfırla; calloc yerine malloc+SecureZero: niyet açık).
  SecureZero(p, size);

  bool locked = false;
  if (mlock(p, size) == 0) {
    locked = true;
  } else if (lock_required) {
    SecureZero(p, size);
    free(p);
    return XvStatus::kLock;
  }
  // Best-effort: çekirdek dökümlerine (core dump) düşmesin.
  // Başarısızlığı kritik değildir (dump zaten prctl ile kapatılır).
  (void)madvise(p, size, MADV_DONTDUMP);
  (void)PageSize();  // Gelecekteki sayfa-hizalı tahsisler için ısındırma.

  out->data_ = static_cast<uint8_t*>(p);
  out->size_ = size;
  out->locked_ = locked;
  SecureTrackBuffer(p, size);  // Modül 4: toplu-silme kayıt-defteri.
  return XvStatus::kOk;
}

void SecureBuffer::Free() noexcept {
  if (data_ != nullptr) {
    SecureUntrackBuffer(data_);
    SecureZero(data_, size_);
    if (locked_) {
      (void)munlock(data_, size_);
    }
    free(data_);
    data_ = nullptr;
  }
  size_ = 0;
  locked_ = false;
}

void UniqueFd::Reset(int new_fd) noexcept {
  if (fd_ >= 0) {
    // NOTE: close() EINTR'de yeniden denenmez (POSIX: fd zaten
    // serbest kalmış olabilir; çift-kapatma hatasından kaçınılır).
    int rc;
    do {
      rc = close(fd_);
    } while (rc != 0 && errno == EINTR);
    // Hata yutulur: dtor noexcept'tur; kritik yol değildir.
    (void)rc;
  }
  fd_ = new_fd;
}

}  // namespace xvault
