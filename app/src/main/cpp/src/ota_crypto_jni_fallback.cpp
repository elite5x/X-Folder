// ════════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA Modülü — ota_crypto_jni_fallback.cpp
//  YEDEK arka uç (XV_USE_BORINGSSL=0): SHA-256 = java.security.MessageDigest.
//  Ed25519 BU DOSYADA DEĞİLDİR (Faz 3): ota_ed25519.cpp (Monocypher) kullanılır.
//  Eski JCA Signature("Ed25519") yolu kaldırıldı: API 33+ gerektiriyordu ve
//  minSdk 26'da güncellemeyi sessizce kapatıyordu (rapor #10).
//
//  FAIL-CLOSED: JNI/JCA arızası → kJni; SHA-256 yoksa güncelleme uygulanamaz.
//  SHA-256 tüm API'lerde mevcuttur.
// ════════════════════════════════════════════════════════════════════════════
#include "xvault/ota_crypto.h"

#include <jni.h>
#include <string.h>

#include <mutex>

namespace xvault {

namespace {

struct OtaShaRefs {
  jclass md_cls = nullptr;        // java/security/MessageDigest (global ref)
  jmethodID md_get = nullptr;     // static getInstance(String)
  jmethodID md_update = nullptr;  // update([B)V
  jmethodID md_digest = nullptr;  // digest()[B
};

JavaVM* g_ota_jvm = nullptr;
std::once_flag g_ota_crypto_once;
OtaShaRefs g_refs;
bool g_sha_ok = false;

void InitRefsOnce() {
  JNIEnv* env = nullptr;
  if (g_ota_jvm == nullptr ||
      g_ota_jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) !=
          JNI_OK) {
    return;
  }
  jclass local = env->FindClass("java/security/MessageDigest");
  if (local == nullptr || env->ExceptionCheck()) {
    env->ExceptionClear();
    return;
  }
  OtaShaRefs r;
  r.md_cls = static_cast<jclass>(env->NewGlobalRef(local));
  env->DeleteLocalRef(local);
  if (r.md_cls != nullptr) {
    r.md_get = env->GetStaticMethodID(
        r.md_cls, "getInstance",
        "(Ljava/lang/String;)Ljava/security/MessageDigest;");
    r.md_update = env->GetMethodID(r.md_cls, "update", "([B)V");
    r.md_digest = env->GetMethodID(r.md_cls, "digest", "()[B");
  }
  // Bekleyen istisna (NoSuchMethodError vb.) varsa temizle: arıza = kJni.
  if (env->ExceptionCheck()) env->ExceptionClear();
  if (r.md_cls == nullptr || r.md_get == nullptr || r.md_update == nullptr ||
      r.md_digest == nullptr) {
    if (r.md_cls != nullptr) env->DeleteGlobalRef(r.md_cls);
    return;
  }
  g_refs = r;
  g_sha_ok = true;
}

JNIEnv* EnvForCaller() {
  if (g_ota_jvm == nullptr) return nullptr;
  JNIEnv* env = nullptr;
  if (g_ota_jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) ==
      JNI_OK) {
    return env;
  }
  return nullptr;
}

// Opaque bağlamda global MessageDigest ref'i saklanır.
jobject* CtxSlot(OtaSha256Ctx* ctx) {
  return reinterpret_cast<jobject*>(ctx->opaque);
}

}  // namespace

OtaStatus OtaCryptoInit(void* java_vm) noexcept {
  if (java_vm == nullptr) return OtaStatus::kBadArg;
  g_ota_jvm = static_cast<JavaVM*>(java_vm);
  std::call_once(g_ota_crypto_once, InitRefsOnce);
  return g_sha_ok ? OtaStatus::kOk : OtaStatus::kJni;
}

OtaStatus OtaSha256Init(OtaSha256Ctx* ctx) noexcept {
  if (!g_sha_ok) return OtaStatus::kNotSupported;
  if (ctx == nullptr) return OtaStatus::kBadArg;
  memset(ctx->opaque, 0, sizeof(ctx->opaque));
  JNIEnv* env = EnvForCaller();
  if (env == nullptr) return OtaStatus::kJni;
  if (env->PushLocalFrame(8) != 0) return OtaStatus::kJni;
  jstring name = env->NewStringUTF("SHA-256");
  jobject md = (name != nullptr)
                   ? env->CallStaticObjectMethod(g_refs.md_cls, g_refs.md_get,
                                                 name)
                   : nullptr;
  if (md == nullptr || env->ExceptionCheck()) {
    env->ExceptionClear();
    env->PopLocalFrame(nullptr);
    return OtaStatus::kJni;
  }
  jobject g = env->NewGlobalRef(md);
  env->PopLocalFrame(nullptr);
  if (g == nullptr) {
    if (env->ExceptionCheck()) env->ExceptionClear();
    return OtaStatus::kJni;
  }
  *CtxSlot(ctx) = g;
  return OtaStatus::kOk;
}

OtaStatus OtaSha256Update(OtaSha256Ctx* ctx, const uint8_t* data,
                          size_t len) noexcept {
  if (ctx == nullptr) return OtaStatus::kBadArg;
  if (len == 0) return OtaStatus::kOk;
  if (data == nullptr || *CtxSlot(ctx) == nullptr) return OtaStatus::kBadArg;
  JNIEnv* env = EnvForCaller();
  if (env == nullptr) return OtaStatus::kJni;
  if (env->PushLocalFrame(8) != 0) return OtaStatus::kJni;
  jbyteArray arr = env->NewByteArray(static_cast<jsize>(len));
  if (arr == nullptr) {
    env->ExceptionClear();
    env->PopLocalFrame(nullptr);
    return OtaStatus::kJni;
  }
  env->SetByteArrayRegion(arr, 0, static_cast<jsize>(len),
                          reinterpret_cast<const jbyte*>(data));
  env->CallVoidMethod(*CtxSlot(ctx), g_refs.md_update, arr);
  const bool bad = env->ExceptionCheck() != JNI_FALSE;
  if (bad) env->ExceptionClear();
  env->PopLocalFrame(nullptr);
  return bad ? OtaStatus::kJni : OtaStatus::kOk;
}

OtaStatus OtaSha256Final(OtaSha256Ctx* ctx, uint8_t out32[32]) noexcept {
  if (ctx == nullptr || out32 == nullptr) return OtaStatus::kBadArg;
  jobject g = *CtxSlot(ctx);
  *CtxSlot(ctx) = nullptr;
  if (g == nullptr) return OtaStatus::kBadArg;
  JNIEnv* env = EnvForCaller();
  OtaStatus st = OtaStatus::kJni;
  if (env != nullptr && env->PushLocalFrame(8) == 0) {
    auto* digest =
        static_cast<jbyteArray>(env->CallObjectMethod(g, g_refs.md_digest));
    if (digest != nullptr && !env->ExceptionCheck() &&
        env->GetArrayLength(digest) == 32) {
      env->GetByteArrayRegion(digest, 0, 32,
                              reinterpret_cast<jbyte*>(out32));
      st = env->ExceptionCheck() ? OtaStatus::kJni : OtaStatus::kOk;
      if (st != OtaStatus::kOk) env->ExceptionClear();
    } else {
      env->ExceptionClear();
    }
    env->PopLocalFrame(nullptr);
  }
  if (env != nullptr) env->DeleteGlobalRef(g);
  memset(ctx->opaque, 0, sizeof(ctx->opaque));
  return st;
}

}  // namespace xvault
