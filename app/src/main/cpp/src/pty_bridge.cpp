// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Terminal — pty_bridge (NDK pseudo-terminal sürücüsü).
//
//  Tasarım: engelleyici (blocking) master FD + Kotlin tarafında IO
//  iş-parçacığında `poll` yoklamalı okuyucu-döngü. Kapatma, bayrak +
//  yoklama-zaman-aşımı ile temiz yapılır (sinyal/read-kesme YOK).
//
//  fork() çok-iş-parçacıklı uygulamada yalnızca çağıran iş-parçacığı
//  yaşatır; çocukta execve'e kadar malloc/kilit/JNI/getenv YASAKTIR. Tüm
//  diziler (argv/envp/cwd/köle-adı/pencere) ve seccomp bayrakları fork
//  ÖNCESİ hazırlanır; çocuk yalnızca async-signal-safe çağrılar yapar.
//
//  HATA RAPORU: chdir/seccomp/execve başarısızlığı artık sessizce _exit
//  değildir: nedeni ve errno'yu PTY'ye (stderr) yazar → kullanıcı
//  "neden açılmadı" bilgisini terminalde görür.
//
//  PID GÜVENLİĞİ: kill/waitpid çağrıları g_mu altında yapılır; böylece
//  bir iş parçacığı PID'yi toplayıp diğeri aynı PID'ye sinyal göndermez
//  (PID yeniden kullanım yarışı).
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/pty_bridge.h"

#include <android/log.h>
#include <errno.h>

#include "xvault/seccomp_policy.h"
#include <fcntl.h>
#include <jni.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include <sys/ioctl.h>
#include <sys/poll.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>

#include <map>
#include <mutex>
#include <string>
#include <vector>

#define LOG_TAG "XVault:PTY"

// ── PTrace ön-denetim aşama kodları ──────────────────────────────────────
// PtyNative.PTRACE_STAGE_* ile BİREBİR aynı olmalıdır (JNI sözleşmesi).
// Amaç: nativeProbePtrace'nin dönüşünü tek bir belirsiz "-EIO"ya
// YIĞMAK yerine, başarısızlığı HANGİ aşamada ve HANGİ ham errno ile
// ürettiğini açıkça raporlamak (kök neden gizlenmesin).
#define XV_PTRACE_STAGE_OK 0       // geçti
#define XV_PTRACE_STAGE_FORK 1     // fork() başarısız
#define XV_PTRACE_STAGE_SECCOMP 2  // çocukta seccomp filtresi kurulamadı
#define XV_PTRACE_STAGE_TRACEME 3  // çocukta PTRACE_TRACEME başarısız
#define XV_PTRACE_STAGE_STOP 4     // çocukta kendi-kendine SIGSTOP başarısız
#define XV_PTRACE_STAGE_WAIT 5     // ebeveyn waitpid / durdurulma gözlemi
#define XV_PTRACE_STAGE_PEEK 6     // ilk PTRACE_PEEKDATA
#define XV_PTRACE_STAGE_POKE 7     // PTRACE_POKEDATA
#define XV_PTRACE_STAGE_VERIFY 8   // doğrulama PTRACE_PEEKDATA

namespace {

std::mutex g_mu;
std::map<int, pid_t> g_children;  // masterFd -> çocuk pid (biçilmedikçe)

// JNI dize-dizisini C++ vektörüne çevirir (tavanlı, fail-closed).
bool GetStringArray(JNIEnv* env, jobjectArray arr,
                    std::vector<std::string>* out, size_t maxCount,
                    size_t maxLen) {
  if (arr == nullptr || out == nullptr) return false;
  jsize n = env->GetArrayLength(arr);
  if (n < 0 || (size_t)n > maxCount) return false;
  out->clear();
  out->reserve((size_t)n);
  for (jsize i = 0; i < n; ++i) {
    auto* s = static_cast<jstring>(env->GetObjectArrayElement(arr, i));
    if (s == nullptr) return false;
    const char* utf = env->GetStringUTFChars(s, nullptr);
    bool ok = false;
    if (utf != nullptr) {
      size_t len = strlen(utf);
      if (len <= maxLen) {
        out->emplace_back(utf, len);
        ok = true;
      }
      env->ReleaseStringUTFChars(s, utf);
    }
    env->DeleteLocalRef(s);
    if (!ok) return false;
  }
  return true;
}

// Ortam dizisinden seccomp bayrakları (fork ÖNCESİ çözülür; çocukta getenv yok).
struct SpawnFlags {
  bool seccomp = false;   // XV_SECCOMP=1
  bool net = false;       // XV_SECCOMP_NET=1
  bool ptrace = false;    // XV_SECCOMP_PTRACE=1
  bool unixSock = false;  // XV_SECCOMP_UNIX=1
};

bool EnvHas(const std::vector<std::string>& envp, const char* kv) {
  for (const auto& s : envp) {
    if (s == kv) return true;
  }
  return false;
}

void KillAndReapProbe(pid_t pid) {
  if (pid <= 0) return;
  int status = 0;
  (void)kill(pid, SIGKILL);
  while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
  }
}

SpawnFlags ParseFlags(const std::vector<std::string>& envp) {
  SpawnFlags f;
  f.seccomp = EnvHas(envp, "XV_SECCOMP=1");
  f.net = EnvHas(envp, "XV_SECCOMP_NET=1");
  f.ptrace = EnvHas(envp, "XV_SECCOMP_PTRACE=1");
  f.unixSock = EnvHas(envp, "XV_SECCOMP_UNIX=1");
  return f;
}

// ── Çocuk tarafı: yalnızca async-signal-safe yardımcılar ──

void ChildWriteRaw(const char* s, size_t n) {
  while (n > 0) {
    ssize_t w = write(STDERR_FILENO, s, n);
    if (w < 0) {
      if (errno == EINTR) continue;
      return;
    }
    if (w == 0) return;
    s += w;
    n -= (size_t)w;
  }
}

// "<prefix> (errno=<n>)\r\n" — bellek ayırmadan, sabit tamponla.
void ChildReportErrno(const char* prefix, int err) {
  char buf[192];
  size_t k = 0;
  const char* parts[] = {prefix, " (errno=", nullptr};
  for (int i = 0; parts[i] != nullptr; ++i) {
    for (const char* p = parts[i]; *p != '\0' && k < sizeof(buf) - 1; ++p) {
      buf[k++] = *p;
    }
  }
  unsigned v = err < 0 ? (unsigned)(-err) : (unsigned)err;
  char digits[12];
  int d = 0;
  do {
    digits[d++] = (char)('0' + (v % 10));
    v /= 10;
  } while (v != 0 && d < (int)sizeof(digits));
  while (d > 0 && k < sizeof(buf) - 1) buf[k++] = digits[--d];
  const char* tail = ")\r\n";
  for (const char* p = tail; *p != '\0' && k < sizeof(buf) - 1; ++p) {
    buf[k++] = *p;
  }
  ChildWriteRaw(buf, k);
}

pid_t FindPidLocked(int fd) {
  auto it = g_children.find(fd);
  return it == g_children.end() ? -1 : it->second;
}

void ErasePid(int fd) {
  std::lock_guard<std::mutex> lock(g_mu);
  g_children.erase(fd);
}

// ── PRoot ptrace ön-denetimi (paylaşılan çekirdek) ───────────────────────
// PRoot, konuk süreçlerini PTRACE_TRACEME + PEEKDATA/POKEDATA ile yönetir.
// Uygulama sürecinin KENDİSİ yerine, sahipli ve durdurulmuş kısa-ömürlü bir
// çocukta bu yeteneği ölçeriz. Çocuk, GERÇEK terminal çocuğuyla AYNI seccomp
// politikasını (XV_SECCOMP_PTRACE=1, ağ/yerel-soket kapalı) kurar; böylece
// ön-denetim terminalin gerçekten çalışıp çalışmayacağını yansıtır.
//
// Hata RAPORLAMA (düzeltme): eskiden çocuktaki seccomp kurulum hatası
// (_exit(255)) ve diğer birkaç ayrı neden HEPSİ "-EIO"ya çöküyor ve gerçek
// errno kayboluyordu; Ek olarak Kotlin tarafı her istisnayı -EIO sayıp
// "cihaz politikası engelliyor olabilir" diyordu. Artık:
//   • Çocuk, başarısızlığı (aşama, errno) ikiliğini bir BORU üzerinden
//     ebeveyne iletir (async-signal-safe: yalnız write + _exit).
//   • Dönüş, BAŞARISIZ aşamanın GERÇEK errno'sudur (ör. seccomp → -EPERM),
//     artık sahte -EIO'ya yığılmaz.
//   • detail[3] = {aşama, hamSonuç, errno} doldurulur (nativeProbePtraceDetail).
// @return 0 geçti; 1 geçti (PEEKDATA#1 errno'yu korudu — PRoot 5.3 yaması
//         bunu temizler); <0 = başarısız aşamanın -errno'su.
int ProbePtraceCore(int* detail) {
  volatile long probe_word = 0x5a13;
  const long changed_word = 0x5a13 ^ 0x1357;
  void* probe_address = const_cast<long*>(&probe_word);

  // Çocuk→ebeveyn hata kanalı (boru kurulumu ebeveynde; malloc yok).
  int chPipe[2] = {-1, -1};
  const bool havePipe = (pipe(chPipe) == 0);

  pid_t pid = fork();
  if (pid < 0) {
    const int e = errno;
    if (havePipe) { close(chPipe[0]); close(chPipe[1]); }
    if (detail) { detail[0] = XV_PTRACE_STAGE_FORK; detail[1] = pid; detail[2] = e; }
    return -e;
  }
  if (pid == 0) {
    // ── ÇOCUK: yalnızca async-signal-safe çağrılar ──
    if (havePipe) close(chPipe[0]);
    int failStage = 0;
    int failErrno = 0;
    const int sc = xvault::SeccompApply(false, true, false);
    if (sc != 0) {
      failStage = XV_PTRACE_STAGE_SECCOMP;
      failErrno = -sc;  // SeccompApply -errno döner.
    } else {
      errno = 0;
      if (ptrace(PTRACE_TRACEME, 0, nullptr, nullptr) != 0) {
        failStage = XV_PTRACE_STAGE_TRACEME;
        failErrno = errno;
      } else if (kill(getpid(), SIGSTOP) != 0) {
        failStage = XV_PTRACE_STAGE_STOP;
        failErrno = errno;
      }
    }
    if (failStage != 0) {
      // Gerçek aşama + errno'yu ebeveyne ilet (yalnız write + _exit).
      if (havePipe) {
        const char msg[2] = {(char)failStage, (char)(failErrno & 0xff)};
        ssize_t w = write(chPipe[1], msg, 2);
        (void)w;
        close(chPipe[1]);
      }
      const int code = (failErrno > 0 && failErrno < 256) ? failErrno : 255;
      _exit(code);
    }
    if (havePipe) close(chPipe[1]);
    // Başarı: SIGSTOP bizi durdurur; ebeveyn PEEK/POKE yapıp öldürür.
    // (SIGSTOP durdurmayı başarırmazsa — beklenmeyen — buradayız.)
    _exit(0);
  }

  // ── EBEVEYN ──
  if (havePipe) close(chPipe[1]);

  int status = 0;
  pid_t waited;
  do {
    waited = waitpid(pid, &status, WUNTRACED);
  } while (waited < 0 && errno == EINTR);
  if (waited < 0) {
    const int e = errno;
    if (havePipe) close(chPipe[0]);
    KillAndReapProbe(pid);
    if (detail) { detail[0] = XV_PTRACE_STAGE_WAIT; detail[1] = waited; detail[2] = e; }
    return -e;
  }
  if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGSTOP) {
    if (WIFEXITED(status)) {
      const int code = WEXITSTATUS(status);
      int childStage = 0;
      int childErrno = 0;
      if (havePipe) {
        char msg[2] = {0, 0};
        const ssize_t r = read(chPipe[0], msg, 2);
        if (r == 2) {
          childStage = (unsigned char)msg[0];
          childErrno = (unsigned char)msg[1];
        }
        close(chPipe[0]);
      }
      if (childStage != 0 && childErrno != 0) {
        // Kesin kök neden: çocuğun bildirdiği aşama + gerçek errno.
        if (detail) { detail[0] = childStage; detail[1] = code; detail[2] = childErrno; }
        return -childErrno;
      }
      // Rapor yok: çocuk durmadan çıktı (beklenmeyen) — burada EIO gerçek.
      if (detail) { detail[0] = XV_PTRACE_STAGE_WAIT; detail[1] = code; detail[2] = EIO; }
      return -EIO;
    }
    if (WIFSIGNALED(status)) {
      if (havePipe) close(chPipe[0]);
      if (detail) { detail[0] = XV_PTRACE_STAGE_WAIT; detail[1] = WTERMSIG(status); detail[2] = EACCES; }
      return -EACCES;
    }
    if (havePipe) close(chPipe[0]);
    KillAndReapProbe(pid);
    if (detail) { detail[0] = XV_PTRACE_STAGE_WAIT; detail[1] = status; detail[2] = EACCES; }
    return -EACCES;
  }

  // Çocuk SIGSTOP ile durduruldu ve izlenebilir. Artık PEEK/POKE ölçülür.
  if (havePipe) close(chPipe[0]);  // başarı yolunda çocuk hata raporu yok.

  // PTRACE_PEEKDATA meşru -1 kelime dönebilir. errno'yu bir SENTINEL ile
  // tohumla: başarılı peek'ten sonra errno'yu temizlemeyen libc sarmalaı
  // (PRoot 5.3 toplu-bellek geri-çekilmesi bunu açıkça temizler) tespit.
  errno = EPERM;
  const long initial = ptrace(PTRACE_PEEKDATA, pid, probe_address, nullptr);
  const int peekErrno = errno;
  if (initial == -1 && peekErrno != 0) {
    KillAndReapProbe(pid);
    errno = 0;
    if (detail) { detail[0] = XV_PTRACE_STAGE_PEEK; detail[1] = initial; detail[2] = peekErrno; }
    return -peekErrno;
  }
  if (initial != probe_word) {
    KillAndReapProbe(pid);
    errno = 0;
    if (detail) { detail[0] = XV_PTRACE_STAGE_PEEK; detail[1] = initial; detail[2] = EIO; }
    return -EIO;
  }
  const bool peekPreservedErrno = peekErrno != 0;

  errno = 0;
  const long pokeStatus = ptrace(
      PTRACE_POKEDATA, pid, probe_address,
      reinterpret_cast<void*>(static_cast<uintptr_t>(changed_word)));
  const int pokeErrno = errno;
  if (pokeStatus != 0) {
    const int e = pokeErrno > 0 ? pokeErrno : EIO;
    KillAndReapProbe(pid);
    errno = 0;
    if (detail) { detail[0] = XV_PTRACE_STAGE_POKE; detail[1] = pokeStatus; detail[2] = e; }
    return -e;
  }

  errno = 0;
  const long verified = ptrace(PTRACE_PEEKDATA, pid, probe_address, nullptr);
  const int verifyErrno = errno;
  if (verified == -1 && verifyErrno != 0) {
    KillAndReapProbe(pid);
    errno = 0;
    if (detail) { detail[0] = XV_PTRACE_STAGE_VERIFY; detail[1] = verified; detail[2] = verifyErrno; }
    return -verifyErrno;
  }
  if (verified != changed_word) {
    KillAndReapProbe(pid);
    errno = 0;
    if (detail) { detail[0] = XV_PTRACE_STAGE_VERIFY; detail[1] = verified; detail[2] = EIO; }
    return -EIO;
  }

  KillAndReapProbe(pid);
  errno = 0;
  if (detail) {
    detail[0] = XV_PTRACE_STAGE_OK;
    detail[1] = 0;
    detail[2] = peekPreservedErrno ? 1 : 0;
  }
  return peekPreservedErrno ? 1 : 0;
}

}  // namespace

extern "C" {

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_terminal_PtyNative_nativePing(JNIEnv*,
                                                             jobject) {
  return XV_PTY_PROTOCOL_VERSION;
}

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_terminal_PtyNative_nativeSystemPageSizeBytes(
    JNIEnv*, jobject) {
  // Kernel page size is a device/runtime property, not an Android API-level
  // property. Read it directly so callers never infer 4 KiB/16 KiB from SDK.
  const long page_size = sysconf(_SC_PAGESIZE);
  if (page_size <= 0 || page_size > 1024L * 1024L) return -EINVAL;
  return static_cast<jint>(page_size);
}

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_terminal_PtyNative_nativeProbePtrace(JNIEnv*,
                                                                   jobject) {
  // Geriye-dönük uyum sözleşmesi: 0 geçti, 1 geçti (errno korundu),
  // <0 = başarısız aşamanın GERÇEK -errno'su (artık sahte -EIO'ya yığılmaz).
  return ProbePtraceCore(nullptr);
}

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_terminal_PtyNative_nativeProbePtraceDetail(
    JNIEnv* env, jobject, jintArray outArr) {
  // Ayrıntılı kök neden: out[0]=aşama, out[1]=hamSonuç, out[2]=errno.
  int detail[3] = {0, 0, 0};
  const jint rc = ProbePtraceCore(detail);
  if (env != nullptr && outArr != nullptr && env->GetArrayLength(outArr) >= 3) {
    const jint tmp[3] = {detail[0], detail[1], detail[2]};
    env->SetIntArrayRegion(outArr, 0, 3, tmp);
  }
  return rc;
}

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_terminal_PtyNative_nativeSpawn(
    JNIEnv* env, jobject, jobjectArray argvArr, jobjectArray envArr,
    jstring cwdStr, jint rows, jint cols) {
  // ── 1) Argüman hazırlığı (fork ÖNCESİ — malloc serbest) ──
  std::vector<std::string> argv, envp;
  if (!GetStringArray(env, argvArr, &argv, XV_PTY_ARGV_MAX,
                      XV_PTY_ARG_LEN_MAX) ||
      argv.empty()) {
    return -EINVAL;
  }
  if (!GetStringArray(env, envArr, &envp, XV_PTY_ENV_MAX,
                      XV_PTY_ARG_LEN_MAX)) {
    return -EINVAL;
  }
  const char* cwdUtf =
      (cwdStr != nullptr) ? env->GetStringUTFChars(cwdStr, nullptr) : nullptr;
  if (cwdUtf == nullptr) return -EINVAL;
  std::string cwd(cwdUtf);
  env->ReleaseStringUTFChars(cwdStr, cwdUtf);
  if (cwd.empty() || cwd[0] != '/' || cwd.size() > XV_PTY_CWD_LEN_MAX) {
    return -EINVAL;
  }
  if (rows < 1 || rows > XV_PTY_DIM_MAX || cols < 1 ||
      cols > XV_PTY_DIM_MAX) {
    return -EINVAL;
  }
  const SpawnFlags flags = ParseFlags(envp);

  // execve için NUL-sonlu gösterici dizileri (çocuk salt-okunur kullanır).
  std::vector<char*> argvp, envpp;
  argvp.reserve(argv.size() + 1);
  for (auto& s : argv) argvp.push_back(const_cast<char*>(s.c_str()));
  argvp.push_back(nullptr);
  envpp.reserve(envp.size() + 1);
  for (auto& s : envp) envpp.push_back(const_cast<char*>(s.c_str()));
  envpp.push_back(nullptr);

  // ── 2) PTY çifti ──
  int master = posix_openpt(O_RDWR | O_NOCTTY);
  if (master < 0) return -errno;
  if (grantpt(master) != 0 || unlockpt(master) != 0) {
    int e = errno;
    close(master);
    return -e;
  }
  char slaveName[64];
  {
    char* p = ptsname(master);  // Statik arabellek — fork öncesi kopyala.
    if (p == nullptr) {
      close(master);
      return -ENOTTY;
    }
    size_t n = strlen(p);
    if (n >= sizeof(slaveName)) {
      close(master);
      return -ENAMETOOLONG;
    }
    memcpy(slaveName, p, n + 1);
  }
  struct winsize ws;
  memset(&ws, 0, sizeof(ws));
  ws.ws_row = (unsigned short)rows;
  ws.ws_col = (unsigned short)cols;

  // ── 3) fork + çocuk kurulumu ──
  pid_t pid = fork();
  if (pid < 0) {
    int e = errno;
    close(master);
    return -e;
  }
  if (pid == 0) {
    // ══ ÇOCUK: yalnızca async-signal-safe çağrılar! ══
    setsid();
    int slave = open(slaveName, O_RDWR);
    if (slave < 0) _exit(127);
    ioctl(slave, TIOCSCTTY, 0);
    ioctl(slave, TIOCSWINSZ, &ws);
    // FD temizliği: yalnızca köle kalsın.
    long maxFd = 4096;
    struct rlimit rl;
    if (getrlimit(RLIMIT_NOFILE, &rl) == 0 &&
        rl.rlim_cur < (rlim_t)maxFd) {
      maxFd = (long)rl.rlim_cur;
    }
    for (long i = 3; i < maxFd; ++i) {
      if (i != slave) close((int)i);
    }
    if (dup2(slave, STDIN_FILENO) < 0) _exit(127);
    if (dup2(slave, STDOUT_FILENO) < 0) _exit(127);
    if (dup2(slave, STDERR_FILENO) < 0) _exit(127);
    if (slave > STDERR_FILENO) close(slave);
    // JVM SIGPIPE'i yoksayar — boru hatları için varsayılana döndür.
    signal(SIGPIPE, SIG_DFL);
    signal(SIGWINCH, SIG_DFL);

    // ══ PRoot İZLEYİCİSİ İÇİN KRİTİK: dumpable bayrağını geri al ══
    // KÖK NEDEN (cihazda kanıtlandı): uygulama init'inde
    // anti_tamper.cpp:174 → HardenProcess() → prctl(PR_SET_DUMPABLE, 0)
    // uygulanır ve BU BAYRAK fork() VE execve() ÜZERİNDEN MİRAS ALINIR.
    // Çekirdek, dumpable=0 bir süreç üzerinde ptrace(PTRACE_PEEKDATA) ve
    // process_vm_readv'i CAP_SYS_PTRACE olmadan REDDEDER (yerel testle
    // doğrulandı: PEEKDATA errno=5 ile başarısız). PRoot konuk yolunu
    // okumak için bu yolu kullandığından (tracee/mem.c read_string) ilk
    // execve -EFAULT alıyordu ⇒ "execve(/usr/bin/bash): Bad address",
    // kabuk hiç açılmıyordu, çıkış kodu 1.
    //
    // Sadece BU izleyici dalında bayrak geri alınır; uygulamanın KENDİ
    // süreci dumpable=0 kaldığı için anti-tamper etkilenmez. prctl(2)
    // async-signal-safe'tir (çocuk dalı kuralı).
    prctl(PR_SET_DUMPABLE, 1, 0, 0, 0);

    // ── ÇEKİRDEK SALDIRI-YÜZEYİ DARALTMA (seccomp-BPF allowlist) ──
    // FAIL-CLOSED: izolasyon istendi ama filtre kurulamadıysa program
    // ÇALIŞTIRILMAZ; neden PTY'ye yazılır.
    if (flags.seccomp) {
      const int scRc = xvault::SeccompApply(flags.net, flags.ptrace,
                                            flags.unixSock);
      if (scRc != 0) {
        ChildReportErrno("xvault: güvenlik filtresi kurulamadı", scRc);
        _exit(126);
      }
    }

    if (chdir(cwd.c_str()) != 0) {
      ChildReportErrno("xvault: çalışma dizini açılamadı", errno);
      _exit(126);
    }
    execve(argvp[0], argvp.data(), envpp.data());
    ChildReportErrno("xvault: program başlatılamadı", errno);
    _exit(127);
  }

  // ── 4) Ebeveyn ──
  {
    std::lock_guard<std::mutex> lock(g_mu);
    g_children[master] = pid;
  }
  __android_log_print(ANDROID_LOG_INFO, LOG_TAG, "pty spawn: master=%d pid=%d",
                      master, (int)pid);
  return master;
}

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_terminal_PtyNative_nativeRead(
    JNIEnv* env, jobject, jint fd, jbyteArray buf, jint offset, jint len) {
  if (fd < 0 || buf == nullptr || offset < 0 || len <= 0 ||
      len > XV_PTY_IO_MAX) {
    return -EINVAL;
  }
  jsize cap = env->GetArrayLength(buf);
  if ((long)offset + (long)len > (long)cap) return -EINVAL;
  std::vector<uint8_t> tmp((size_t)len);
  ssize_t r;
  do {
    r = read(fd, tmp.data(), tmp.size());
  } while (r < 0 && errno == EINTR);
  if (r < 0) return -errno;
  if (r > 0) {
    env->SetByteArrayRegion(buf, offset, (jsize)r,
                            reinterpret_cast<const jbyte*>(tmp.data()));
  }
  return (jint)r;  // 0 = EOF.
}

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_terminal_PtyNative_nativeWrite(
    JNIEnv* env, jobject, jint fd, jbyteArray buf, jint offset, jint len) {
  if (fd < 0 || buf == nullptr || offset < 0 || len <= 0 ||
      len > XV_PTY_IO_MAX) {
    return -EINVAL;
  }
  jsize cap = env->GetArrayLength(buf);
  if ((long)offset + (long)len > (long)cap) return -EINVAL;
  std::vector<uint8_t> tmp((size_t)len);
  env->GetByteArrayRegion(buf, offset, len,
                          reinterpret_cast<jbyte*>(tmp.data()));
  size_t done = 0;
  while (done < tmp.size()) {
    ssize_t w = write(fd, tmp.data() + done, tmp.size() - done);
    if (w < 0) {
      if (errno == EINTR) continue;
      return done == 0 ? -errno : (jint)done;
    }
    if (w == 0) break;  // Olası değil (engelleyici FD) — sıkışmaya karşı çık.
    done += (size_t)w;
  }
  return (jint)done;
}

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_terminal_PtyNative_nativePoll(JNIEnv*, jobject,
                                                             jint fd,
                                                             jint timeoutMs) {
  if (fd < 0 || timeoutMs < 0 || timeoutMs > 60000) return -EINVAL;
  struct pollfd pfd;
  pfd.fd = fd;
  pfd.events = POLLIN | POLLERR | POLLHUP;
  pfd.revents = 0;
  int r;
  do {
    r = poll(&pfd, 1, timeoutMs);
  } while (r < 0 && errno == EINTR);
  if (r < 0) return -errno;
  if (r == 0) return 0;  // Zaman-aşımı.
  return 1;  // Veri ya da kapanış — read() ile ayırt edilir.
}

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_terminal_PtyNative_nativeResize(
    JNIEnv*, jobject, jint fd, jint rows, jint cols) {
  if (fd < 0 || rows < 1 || rows > XV_PTY_DIM_MAX || cols < 1 ||
      cols > XV_PTY_DIM_MAX) {
    return -EINVAL;
  }
  struct winsize ws;
  memset(&ws, 0, sizeof(ws));
  ws.ws_row = (unsigned short)rows;
  ws.ws_col = (unsigned short)cols;
  if (ioctl(fd, TIOCSWINSZ, &ws) != 0) return -errno;
  // Çocuk oturum-lideridir (pgid == pid) → grubuna SIGWINCH (kilit altında).
  std::lock_guard<std::mutex> lock(g_mu);
  pid_t pid = FindPidLocked(fd);
  if (pid > 0) kill(-pid, SIGWINCH);
  return 0;
}

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_terminal_PtyNative_nativeKill(JNIEnv*, jobject,
                                                             jint fd,
                                                             jint signo) {
  if (fd < 0 || signo < 1 || signo > 31) return -EINVAL;
  // Kilit altında: waitpid ile yarışıp reaped PID'e sinyal GÖNDERİLMEZ.
  std::lock_guard<std::mutex> lock(g_mu);
  pid_t pid = FindPidLocked(fd);
  if (pid < 0) return -ESRCH;
  return kill(pid, signo) == 0 ? 0 : -errno;
}

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_terminal_PtyNative_nativeWait(JNIEnv*, jobject,
                                                             jint fd) {
  if (fd < 0) return -EINVAL;
  std::lock_guard<std::mutex> lock(g_mu);
  pid_t pid = FindPidLocked(fd);
  if (pid < 0) return -ECHILD;
  int status = 0;
  pid_t r = waitpid(pid, &status, WNOHANG);
  if (r == 0) return XV_PTY_RUNNING;
  if (r < 0) {
    if (errno == ECHILD) g_children.erase(fd);
    return -errno;
  }
  g_children.erase(fd);
  if (WIFEXITED(status)) return WEXITSTATUS(status);
  if (WIFSIGNALED(status)) return XV_PTY_EXIT_SIGNAL_BASE + WTERMSIG(status);
  return -ECHILD;
}

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_terminal_PtyNative_nativeClose(JNIEnv*, jobject,
                                                              jint fd) {
  if (fd < 0) return -EINVAL;
  ErasePid(fd);
  return close(fd) == 0 ? 0 : -errno;
}

}  // extern "C"
