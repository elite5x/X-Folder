// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 4 — JNI köprüsü + bekçi-iş-parçacığı + müdahale.
//
//  JNI giriş noktası: com.xfolder.secure.vault.tamper.NativeTamper
//  (örnek-metotlar; Modül 1/OTA ile AYNI self-bootstrap deseni:
//  mangled nativeInit + call_once RegisterNatives; JNI_OnLoad'da
//  FindClass YOK.)
//
//  Yaşam-döngüsü:
//   - nativeInit(apkPath, strictMode): Harden + TRACEME sahiplenme +
//     FullCheck. strictMode=1 (release): FATAL bulguda SİL+ÇIK;
//     0 (debug): yalnızca RAPORLA (log-only).
//   - nativeStartWatchdog(intervalSec): DynamicCheck periyodik; FATAL'da
//     strict'te SİL+ÇIK, log-only'de mandalı günceller.
//   - nativeCheckNow(): anlık DynamicCheck (mandalla birleşir).
//   - nativeGetFindings/nativeGetLevel: mandallı durum okuma.
//
//  Dış-ptrace YOK: TRACEME sahiplenmesi init'te TEK KEZ yapılır; bekçi
//  TRACEME'i TEKRAR denemez (sahiplik bizdeyken EPERM yanlış-alarm olurdu).
// ═══════════════════════════════════════════════════════════════════════════
#include <jni.h>

#include <android/log.h>
#include <errno.h>
#include <mutex>
#include <pthread.h>
#include <string.h>
#include <unistd.h>

#include <atomic>
#include <string>

#include "xvault/anti_tamper.h"
#include "xvault/secure_mem.h"

namespace xvault {
namespace {

[[maybe_unused]] constexpr const char* kLogTag = "XV:Tamper";

#ifdef NDEBUG
#define TAMPER_LOGW(...) ((void)0)
#define TAMPER_LOGE(...) ((void)0)
#else
#define TAMPER_LOGW(...) \
  __android_log_print(ANDROID_LOG_WARN, kLogTag, __VA_ARGS__)
#define TAMPER_LOGE(...) \
  __android_log_print(ANDROID_LOG_ERROR, kLogTag, __VA_ARGS__)
#endif

// Mandallı durum: bitler SADECE eklenir (asla temizlenmez).
std::atomic<uint32_t> g_findings{0};
std::atomic<int32_t> g_level{kTamperClean};
std::atomic<bool> g_inited{false};
// Varsayılan FAIL-SAFE: nativeInit(strict) AÇIKÇA çağrılmadan hiçbir yol
// süreç-sonlandıramaz ( mandate: "_exit yerine hata-kodu" ). nativeInit
// çağrılmadan önce bekçi/CheckNow tetiklenirse bulgular YALNIZCA mandallanır.
std::atomic<bool> g_strict{false};
std::atomic<bool> g_watchdog_run{false};
pthread_t g_watchdog_thread;
std::atomic<int> g_watchdog_sec{5};
std::once_flag g_register_once;

void LatchFindings(uint32_t add) noexcept {
  if (add == 0) return;
  const uint32_t merged = g_findings.fetch_or(add) | add;
  const int32_t lvl = TamperLevelFor(merged);
  int32_t cur = g_level.load();
  while (lvl > cur && !g_level.compare_exchange_weak(cur, lvl)) {
  }
  if (!g_strict.load()) {
    TAMPER_LOGW("tamper bulgu(mandal): findings=0x%08x level=%d", merged,
                static_cast<int>(g_level.load()));
  }
}

// Ölümcül-müdahale kapısı: strict + FATAL → DÖNMEZ.
void MaybeKill(uint32_t fresh) noexcept {
  if (!g_strict.load()) return;
  if ((fresh & kTfFatalMask) == 0u) return;
  WipeAndExit(fresh);
}

void* WatchdogMain(void* arg) noexcept {
  (void)arg;
  int interval = g_watchdog_sec.load();
  if (interval <= 0) interval = 5;
  for (;;) {
    sleep(static_cast<unsigned int>(interval));
    if (!g_watchdog_run.load()) break;
    const uint32_t fresh = DynamicCheck();
    LatchFindings(fresh);
    MaybeKill(fresh);
  }
  return nullptr;
}

bool StartWatchdog(int intervalSec) noexcept {
  if (g_watchdog_run.load()) return true;
  if (intervalSec < 1) intervalSec = 1;
  if (intervalSec > 3600) intervalSec = 3600;
  g_watchdog_sec.store(intervalSec);
  g_watchdog_run.store(true);
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  const int rc =
      pthread_create(&g_watchdog_thread, &attr, WatchdogMain, nullptr);
  pthread_attr_destroy(&attr);
  if (rc != 0) {
    g_watchdog_run.store(false);
    return false;
  }
  return true;
}

// ───────────────────────── nativeInit ─────────────────────────
jint TamperInit(JNIEnv* env, jobject thiz, jstring apkPath,
                jboolean strictMode);

jint TamperCheckNow(JNIEnv*, jobject) {
  const uint32_t fresh = DynamicCheck();
  LatchFindings(fresh);
  MaybeKill(fresh);
  return static_cast<jint>(g_findings.load());
}

jint TamperGetFindings(JNIEnv*, jobject) {
  return static_cast<jint>(g_findings.load());
}

jint TamperGetLevel(JNIEnv*, jobject) {
  return static_cast<jint>(g_level.load());
}

jboolean TamperStartWatchdog(JNIEnv*, jobject, jint intervalSec) {
  return StartWatchdog(intervalSec) ? JNI_TRUE : JNI_FALSE;
}

const JNINativeMethod kTamperMethods[] = {
    {"nativeInit", "(Ljava/lang/String;Z)I",
     reinterpret_cast<void*>(TamperInit)},
    {"nativeCheckNow", "()I", reinterpret_cast<void*>(TamperCheckNow)},
    {"nativeGetFindings", "()I", reinterpret_cast<void*>(TamperGetFindings)},
    {"nativeGetLevel", "()I", reinterpret_cast<void*>(TamperGetLevel)},
    {"nativeStartWatchdog", "(I)Z",
     reinterpret_cast<void*>(TamperStartWatchdog)},
};

void EnsureTamperRegistered(JNIEnv* env, jobject thiz) {
  std::call_once(g_register_once, [env, thiz]() {
    if (env == nullptr || thiz == nullptr) return;
    jclass cls = env->GetObjectClass(thiz);
    if (cls == nullptr || env->ExceptionCheck()) {
      env->ExceptionClear();
      return;
    }
    const int n = static_cast<int>(sizeof(kTamperMethods) /
                                   sizeof(kTamperMethods[0]));
    if (env->RegisterNatives(cls, kTamperMethods, n) != 0) {
      env->ExceptionClear();
    }
    env->DeleteLocalRef(cls);
  });
}

jint TamperInit(JNIEnv* env, jobject thiz, jstring apkPath,
                jboolean strictMode) {
  // 0) Self-bootstrap: ilk çağrıda RegisterNatives.
  EnsureTamperRegistered(env, thiz);
  if (g_inited.exchange(true))
    return static_cast<jint>(g_findings.load());
  g_strict.store(strictMode == JNI_TRUE);
  HardenProcess();
  std::string apk;
  if (apkPath != nullptr) {
    const char* c = env->GetStringUTFChars(apkPath, nullptr);
    if (c != nullptr) {
      if (strlen(c) < 4096) apk.assign(c);
      env->ReleaseStringUTFChars(apkPath, c);
    }
  }
  const uint32_t found = FullCheck(apk.empty() ? nullptr : apk.c_str());
  LatchFindings(found);
  MaybeKill(found);
  return static_cast<jint>(g_findings.load());
}

}  // namespace

// Kayıtlı TÜM hassas tamponları sıfırlar ve _exit(1) ile çıkar. DÖNMEZ.
[[noreturn]] void WipeAndExit(uint32_t findings) noexcept {
  // NDEBUG'da LOGE boş-genişler → -Wunused-parameter temizliği.
  (void)findings;
  TAMPER_LOGE("OLUMCUL-tehdit: hassas-tamponlar siliniyor (0x%08x)", findings);
  SecureWipeAllTracked();
  // Derhal-çıkış: bellek-dökümü penceresi en-aza (atexit YOK, _exit).
  _exit(1);
}

}  // namespace xvault

// ═══════════════════════════════════════════════════════════════
// Bootstrap: JNI isim-kuralıyla çözümlenir (kayıt gerektirmez).
// ═══════════════════════════════════════════════════════════════
extern "C" JNIEXPORT jint JNICALL
    Java_com_xfolder_secure_vault_tamper_NativeTamper_nativeInit(
        JNIEnv* env, jobject thiz, jstring apkPath, jboolean strictMode) {
  return xvault::TamperInit(env, thiz, apkPath, strictMode);
}
