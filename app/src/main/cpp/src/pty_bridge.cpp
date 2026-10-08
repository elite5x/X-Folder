// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Terminal — pty_bridge (NDK pseudo-terminal sürücüsü).
//
//  Tasarım: engelleyici (blocking) master FD + Kotlin tarafında IO
//  iş-parçacığında `poll` yoklamalı okuyucu-döngü. Kapatma, bayrak +
//  yoklama-zaman-aşımı ile temiz yapılır (sinyal/read-kesme YOK).
//
//  fork() çok-iş-parçacıklı uygulamada yalnızca çağıran iş-parçacığı
//  yaşatır; çocukta execve'e kadar malloc/kilit/JNI YASAKTIR. Tüm
//  diziler (argv/envp/cwd/köle-adı/pencere) fork ÖNCESİ hazırlanır ve
//  çocuk bunları salt-okunur kullanır.
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/pty_bridge.h"

#include <android/log.h>
#include <errno.h>

#include "xvault/seccomp_policy.h"
#include <fcntl.h>
#include <jni.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <termios.h>
#include <unistd.h>

#include <sys/ioctl.h>
#include <sys/poll.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/wait.h>

#include <map>
#include <mutex>
#include <string>
#include <vector>

#define LOG_TAG "XVault:PTY"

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

pid_t FindPid(int fd) {
  std::lock_guard<std::mutex> lock(g_mu);
  auto it = g_children.find(fd);
  return it == g_children.end() ? -1 : it->second;
}

void ErasePid(int fd) {
  std::lock_guard<std::mutex> lock(g_mu);
  g_children.erase(fd);
}

}  // namespace

extern "C" {

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_terminal_PtyNative_nativePing(JNIEnv*,
                                                             jobject) {
  return XV_PTY_PROTOCOL_VERSION;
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

    // ── ÇEKİRDEK SALDIRI-YÜZEYİ DARALTMA (seccomp-BPF allowlist) ──
    // XV_SECCOMP=1 → izole-alan kabuğu YALNIZCA allowlist'teki syscall'lara
    // erişir (ptrace/mount/bpf/process_vm… ENGELLİ). XV_SECCOMP_NET=0 →
    // soket çağrıları da engelli (ağsız izole alan; varsayılan).
    // FAIL-CLOSED: izolasyon istendi (XV_SECCOMP=1) ama filtre kurulamadıysa
    // kabuk ÇALIŞTIRILMAZ. Sessiz devam, "ağsız" sözleşmesini boşa çıkarırdı.
    {
      const char* sc = getenv("XV_SECCOMP");
      if (sc != nullptr && sc[0] == '1') {
        const char* net = getenv("XV_SECCOMP_NET");
        // XV_SECCOMP_PTRACE=1 → PRoot izleyici istisnası: PRoot konuk
        // süreçlerini ptrace ile yönetir; bu TEK ekstra izindir
        // (process_vm_*/mount/bpf… hâlâ engelli; ağ yine kapalı).
        const char* ptr = getenv("XV_SECCOMP_PTRACE");
        const int scRc = xvault::SeccompApply(net != nullptr && net[0] == '1',
                                              ptr != nullptr && ptr[0] == '1');
        if (scRc != 0) _exit(126);
      }
    }

    if (chdir(cwd.c_str()) != 0) _exit(126);
    execve(argvp[0], argvp.data(), envpp.data());
    _exit(127);  // execve başarısız.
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
  // Çocuk oturum-lideridir (pgid == pid) → grubuna SIGWINCH.
  // ESRCH yoksayılır (ölmüş çocuk); SIGWINCH öntanımlı-yoksay olduğundan
  // yanlış-hedef riski pratikte zararsızdır.
  pid_t pid = FindPid(fd);
  if (pid > 0) kill(-pid, SIGWINCH);
  return 0;
}

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_terminal_PtyNative_nativeKill(JNIEnv*, jobject,
                                                             jint fd,
                                                             jint signo) {
  if (fd < 0 || signo < 1 || signo > 31) return -EINVAL;
  pid_t pid = FindPid(fd);
  if (pid < 0) return -ESRCH;
  return kill(pid, signo) == 0 ? 0 : -errno;
}

JNIEXPORT jint JNICALL
Java_com_xfolder_secure_vault_terminal_PtyNative_nativeWait(JNIEnv*, jobject,
                                                             jint fd) {
  if (fd < 0) return -EINVAL;
  pid_t pid = FindPid(fd);
  if (pid < 0) return -ECHILD;
  int status = 0;
  pid_t r = waitpid(pid, &status, WNOHANG);
  if (r == 0) return XV_PTY_RUNNING;
  if (r < 0) {
    if (errno == ECHILD) ErasePid(fd);
    return -errno;
  }
  ErasePid(fd);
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
