// Host-seviyesi seccomp regresyon yardımcısı (run.sh tarafından derlenir).
//
//   harness native      : 64-bit socket(AF_INET) çağrısı; engellenmeli.
//   harness exec <elf>  : <elf>'i seccomp filtresi altında çalıştırır.
//
// Çıkış kodu:
//   normal çıkış  -> çocuğun çıkış kodu
//   sinyalle ölüm -> 128 + sinyal numarası (SIGSYS = 159)
//   native için: 0 = engellendi (beklenen), 3 = soket açıldı (HATA)
//   120 = filtre kurulamadı, 121 = exec başarısız (ör. IA32 emülasyonu yok),
//   122 = hatalı argüman, 2 = harness iç hatası.
#include <cerrno>
#include <cstring>

#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "xvault/seccomp_policy.h"

int main(int argc, char** argv) {
  if (argc < 2) return 122;
  const bool native = std::strcmp(argv[1], "native") == 0;
  if (!native && argc < 3) return 122;

  const pid_t pid = fork();
  if (pid < 0) return 2;
  if (pid == 0) {
    if (xvault::SeccompApply(/*allowNetwork=*/false, /*allowPtrace=*/false) != 0) {
      _exit(120);
    }
    if (native) {
      const int fd = socket(AF_INET, SOCK_STREAM, 0);
      _exit(fd >= 0 ? 3 : 0);
    }
    execl(argv[2], argv[2], static_cast<char*>(nullptr));
    _exit(121);
  }

  int status = 0;
  if (waitpid(pid, &status, 0) < 0) return 2;
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
  return 2;
}
