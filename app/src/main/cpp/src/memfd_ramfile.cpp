// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 1 — memfd_ramfile.cpp
//  RAM-disk gerçeklemesi (memfd_create via syscall — minSdk 26 uyumlu).
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/memfd_ramfile.h"

#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

#if defined(__has_include)
#if __has_include(<linux/memfd.h>)
#include <linux/memfd.h>
#endif
#endif
// NOT: <linux/fcntl.h> bilinçli include EDİLMEZ (glibc <fcntl.h> ile struct
// çakışması yapar). F_SEAL_*/F_*_SEALS için aşağıdaki çekirdek-ABI yedek
// tanımları yeterlidir (değerler tüm mimarilerde sabittir).

// ── MFD_* bayrakları (uapi başlığı yoksa el ile) ──
#ifndef MFD_CLOEXEC
#define MFD_CLOEXEC 0x0001U
#endif
#ifndef MFD_ALLOW_SEALING
#define MFD_ALLOW_SEALING 0x0002U
#endif

// ── F_SEAL_* / F_ADD_SEALS (bazı NDK üstbilgilerinde eksik olabilir) ──
#ifndef F_SEAL_SEAL
#define F_SEAL_SEAL 0x0001
#define F_SEAL_SHRINK 0x0002
#define F_SEAL_GROW 0x0004
#define F_SEAL_WRITE 0x0008
#endif
#ifndef F_ADD_SEALS
#define F_ADD_SEALS 1033
#define F_GET_SEALS 1034
#endif

// ── SYS_memfd_create (NDK başlığında yoksa mimariye göre) ──
#ifndef SYS_memfd_create
#if defined(__aarch64__)
#define SYS_memfd_create 385
#elif defined(__arm__)
#define SYS_memfd_create 385
#elif defined(__x86_64__)
#define SYS_memfd_create 319
#elif defined(__i386__)
#define SYS_memfd_create 356
#elif defined(__riscv)
#define SYS_memfd_create 279
#endif
#endif

namespace xvault {
namespace {

int MemfdCreateSyscall(const char* name, unsigned int flags) noexcept {
#ifdef SYS_memfd_create
  // NDK libc sarmalayıcısı API 30+ olduğundan doğrudan syscall kullanılır.
  // Tüm Android 8+ çekirdeklerinde (≥3.17) mevcuttur.
  long rc = syscall(SYS_memfd_create, name, flags);
  if (rc < 0 || rc > 0x7FFFFFFF) {
    return -1;
  }
  return static_cast<int>(rc);
#else
  (void)name;
  (void)flags;
  errno = ENOSYS;
  return -1;
#endif
}

}  // namespace

XvStatus RamFileCreate(const RamFileOptions& opt, UniqueFd* out) noexcept {
  if (out == nullptr) return XvStatus::kBadArg;
  out->Reset(-1);

  const char* name = (opt.name != nullptr && opt.name[0] != '\0')
                         ? opt.name
                         : "xvault-ram";
  int fd = MemfdCreateSyscall(
      name, MFD_CLOEXEC | MFD_ALLOW_SEALING);
  if (fd < 0) {
    return (errno == ENOSYS) ? XvStatus::kNotSupported : XvStatus::kMemfd;
  }

  // Kemer + askı: CLOEXEC syscall bayrağına ek olarak FD_CLOEXEC doğrula.
  int fd_flags = fcntl(fd, F_GETFD);
  if (fd_flags >= 0) {
    (void)fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC);
  }

  out->Reset(fd);
  return XvStatus::kOk;
}

XvStatus RamFileWriteAll(int fd, const uint8_t* data,
                         size_t len) noexcept {
  if (fd < 0) return XvStatus::kBadArg;
  if (len > 0 && data == nullptr) return XvStatus::kBadArg;
  if (len > kMaxRamFileBytes) return XvStatus::kTooLarge;

  size_t written_total = 0;
  while (written_total < len) {
    ssize_t w = write(fd, data + written_total, len - written_total);
    if (w < 0) {
      if (errno == EINTR) continue;
      return XvStatus::kIo;
    }
    if (w == 0) return XvStatus::kIo;  // Olmamalı; disk/RAM doluluğu.
    written_total += static_cast<size_t>(w);
  }

  // Tüketici okumaya hazır olsun: offset başa sarılır.
  if (lseek(fd, 0, SEEK_SET) < 0) return XvStatus::kIo;
  return XvStatus::kOk;
}

XvStatus RamFileSealReadOnly(int fd) noexcept {
  if (fd < 0) return XvStatus::kBadArg;
  // SHRINK|GROW: boyut sabitlenir. WRITE: yazma kilitlenir (yazılabilir
  // shared mapping yoksa eklenebilir — biz mmap yapmıyoruz). SEAL: mühür.
  const int seals = F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_WRITE | F_SEAL_SEAL;
  if (fcntl(fd, F_ADD_SEALS, seals) != 0) {
    return XvStatus::kSeal;
  }
  // Doğrulama: seal'ler gerçekten uygulanmış mı?
  int got = fcntl(fd, F_GET_SEALS);
  if (got < 0 || (got & seals) != seals) {
    return XvStatus::kSeal;
  }
  return XvStatus::kOk;
}

XvStatus RamFileGetSize(int fd, uint64_t* out_size) noexcept {
  if (fd < 0 || out_size == nullptr) return XvStatus::kBadArg;
  struct stat st;
  if (fstat(fd, &st) != 0) return XvStatus::kIo;
  if (st.st_size < 0) return XvStatus::kIo;
  *out_size = static_cast<uint64_t>(st.st_size);
  return XvStatus::kOk;
}

}  // namespace xvault
