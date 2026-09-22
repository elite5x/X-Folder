// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault — NATİVE ÇÖKME YAKALAYICI (signal → disk kaydı)
//
//  AMAÇ: Java istisnaları BootDiagnostics (UncaughtExceptionHandler) ile
//  `files/diag/last_crash.txt`'e yazılır; ANCAK native katmandaki
//  SIGABRT/SIGBUS/SIGILL/SIGFPE ölümleri Java handler'a ULAŞMAZ — süreç
//  sessizce ölür ve "neden çöküyor" sorusu cevapsız kalır. Bu dosya o
//  kör noktayı kapatır: sinyal geldikçe async-signal-safe biçimde
//  `last_native_crash.txt`'e (sinyal, adres, pid) yazar.
//
//  KAPSAM BİLİNLİÇLİĞİ (güvenlik gereği):
//   • SIGSEGV KASITLI OLARAK YAKALANMAZ: ART, yönetilen-kod implicit-null
//     kontrolleri için SIGSEGV'i kendi zincirinde kullanır; üzerine yazmak
//     çalışma-zamanı riski taşır. SIGABRT/SIGBUS/SIGILL/SIGFPE güvenli
//     kümedir ve pratikteki native ölümlerin çoğunu kapsar (abort/CheckJNI,
//     bus hataları, yasadışı komut, FPU istisnası).
//   • Handler YALNIZCA async-signal-safe çağrılar yapar: open/write/close,
//     sprintf YOK, malloc YOK, android/log YOK. El-yazımı hex dönüşümü.
//   • Kayıt sonrası önceki handler (varsa ART'ınki) RESTORE edilip sinyal
//     TEKRAR yükseltilir → sistem tombstone/raporlama davranışı BOZULMAZ.
// ═══════════════════════════════════════════════════════════════════════════
#include <jni.h>

#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <unistd.h>

namespace {

// Handler içinde kullanılacağı için statik + sabit-uzunluk (malloc YOK).
char g_dump_path[256] = {0};
volatile sig_atomic_t g_installed = 0;
volatile sig_atomic_t g_in_handler = 0;

// ── async-signal-safe mini yazıcılar ────────────────────────────────────────
void WriteAll(int fd, const char* s, size_t n) {
  while (n > 0) {
    const ssize_t w = write(fd, s, n);
    if (w <= 0) return;  // best-effort; handler içinde daha fazlası yapılamaz
    s += w;
    n -= static_cast<size_t>(w);
  }
}

void WriteStr(int fd, const char* s) { WriteAll(fd, s, strlen(s)); }

void WriteHex(int fd, unsigned long v) {
  static const char kDigits[] = "0123456789abcdef";
  char buf[20];  // "0x" + 16 hex + pay
  int i = static_cast<int>(sizeof(buf));
  if (v == 0) buf[--i] = '0';
  while (v != 0) {
    buf[--i] = kDigits[v & 0xF];
    v >>= 4;
  }
  buf[--i] = 'x';
  buf[--i] = '0';
  WriteAll(fd, buf + i, static_cast<size_t>(sizeof(buf) - i));
}

const char* SignalName(int sig) {
  switch (sig) {
    case SIGABRT: return "SIGABRT";
    case SIGBUS:  return "SIGBUS";
    case SIGILL:  return "SIGILL";
    case SIGFPE:  return "SIGFPE";
    default:      return "SIGNAL";
  }
}

void Handler(int sig, siginfo_t* info, void* /*uctx*/) {
  if (g_in_handler != 0) {
    // İç içe sinyal: döngüye girme, varsayılana devret.
    signal(sig, SIG_DFL);
    raise(sig);
    return;
  }
  g_in_handler = 1;

  if (g_dump_path[0] != '\0') {
    const int fd = open(g_dump_path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd >= 0) {
      WriteStr(fd, "# X-Vault native cokme\nsignal=");
      WriteStr(fd, SignalName(sig));
      WriteStr(fd, "\nno=");
      WriteHex(fd, static_cast<unsigned long>(sig));
      WriteStr(fd, "\naddr=0x");
      WriteHex(fd, reinterpret_cast<unsigned long>(info != nullptr ? info->si_addr : nullptr));
      WriteStr(fd, "\npid=");
      WriteHex(fd, static_cast<unsigned long>(getpid()));
      WriteStr(fd, "\n");
      close(fd);
    }
  }

  // Önceki (ART/sistem) davranışa devret ve sinyali yeniden yükselt:
  // tombstone + normal ölü-m süreci akışı korunur.
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = SIG_DFL;
  sigaction(sig, &sa, nullptr);
  raise(sig);
}

}  // namespace

extern "C" JNIEXPORT void JNICALL
    Java_com_xfolder_secure_boot_NativeCrashCapture_nativeInstall(
        JNIEnv* env, jobject /*thiz*/, jstring dumpPath) {
  if (g_installed != 0) return;
  if (dumpPath != nullptr) {
    const char* p = env->GetStringUTFChars(dumpPath, nullptr);
    if (p != nullptr) {
      strncpy(g_dump_path, p, sizeof(g_dump_path) - 1);
      g_dump_path[sizeof(g_dump_path) - 1] = '\0';
      env->ReleaseStringUTFChars(dumpPath, p);
    }
  }

  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_flags = SA_SIGINFO;
  sigemptyset(&sa.sa_mask);
  sa.sa_sigaction = Handler;

  // SIGSEGV/SIGQUIT KASITLI DEĞİL (ART sahipliği) — bkz. dosya başlığı.
  sigaction(SIGABRT, &sa, nullptr);
  sigaction(SIGBUS, &sa, nullptr);
  sigaction(SIGILL, &sa, nullptr);
  sigaction(SIGFPE, &sa, nullptr);

  g_installed = 1;
}
