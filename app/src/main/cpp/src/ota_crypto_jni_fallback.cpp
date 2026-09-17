// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA Modülü — ota_crypto_jni_fallback.cpp
//  YEDEK arka uç (XV_USE_BORINGSSL=0): JCA Signature("Ed25519") +
//  MessageDigest("SHA-256").
//
//  FAIL-CLOSED anlambilim:
//   - Ed25519 JCA'de API 33+ mevcuttur. getInstance/KeyFactory arızası →
//     kNotSupported: güncelleme UYGULANAMAZ (güvensiz güncelleme yoktur).
//   - verify()==false ya da JCA istisnası → kSigInvalid (red).
//   - SHA-256 tüm API'lerde mevcuttur; arıza → kJni.
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/ota_crypto.h"

#include <jni.h>

#include <mutex>
#include <string.h>

namespace xvault {
namespace {

struct OtaJcaRefs {
  jclass md_cls = nullptr;   // java/security/MessageDigest (global)
  jclass sig_cls = nullptr;  // java/security/Signature (global)
  jclass kf_cls = nullptr;   // java/security/KeyFactory (global)
  jclass x509_cls = nullptr;  // java/security/spec/X509EncodedKeySpec
  jmethodID md_get = nullptr;      // static getInstance(String)
  jmethodID md_update = nullptr;   // update([B)V
  jmethodID md_digest = nullptr;   // digest()[B
  jmethodID sig_get = nullptr;     // static getInstance(String)
  jmethodID sig_init = nullptr;    // initVerify(PublicKey)V
  jmethodID sig_update = nullptr;  // update([B)V
  jmethodID sig_verify = nullptr;  // verify([B)Z
  jmethodID kf_get = nullptr;      // static getInstance(String)
  jmethodID kf_gen = nullptr;      // generatePublic(KeySpec)PublicKey
  jmethodID x509_ctor = nullptr;   // <init>([B)V
};

// Ham Ed25519 public key'i SPKI sarmalayıcı (DER):
// SEQUENCE { SEQUENCE { OID 1.3.101.112 } , BIT STRING {00 || key} }
constexpr uint8_t kEd25519SpkiPrefix[12] = {
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
    0x70, 0x03, 0x21, 0x00};

JavaVM* g_ota_jvm = nullptr;
std::once_flag g_ota_crypto_once;
OtaJcaRefs g_refs;
bool g_sha_ok = false;
bool g_ed_ok = false;

bool CacheClass(JNIEnv* env, const char* name, jclass* out) {
  jclass local = env->FindClass(name);
  if (local == nullptr || env->ExceptionCheck()) {
    env->ExceptionClear();
    return false;
  }
  *out = static_cast<jclass>(env->NewGlobalRef(local));
  env->DeleteLocalRef(local);
  return *out != nullptr;
}

void InitRefsOnce() {
  JNIEnv* env = nullptr;
  if (g_ota_jvm == nullptr ||
      g_ota_jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) !=
          JNI_OK) {
    return;
  }
  OtaJcaRefs r;
  // SHA-256 yolu (tüm API'ler).
  bool sha = CacheClass(env, "java/security/MessageDigest", &r.md_cls);
  if (sha) {
    r.md_get = env->GetStaticMethodID(
        r.md_cls, "getInstance",
        "(Ljava/lang/String;)Ljava/security/MessageDigest;");
    r.md_update = env->GetMethodID(r.md_cls, "update", "([B)V");
    r.md_digest = env->GetMethodID(r.md_cls, "digest", "()[B");
    sha = r.md_get != nullptr && r.md_update != nullptr &&
          r.md_digest != nullptr;
  }
  // Ed25519 yolu (API 33+; yoksa fail-closed).
  bool ed = sha && CacheClass(env, "java/security/Signature", &r.sig_cls) &&
            CacheClass(env, "java/security/KeyFactory", &r.kf_cls) &&
            CacheClass(env, "java/security/spec/X509EncodedKeySpec",
                       &r.x509_cls);
  if (ed) {
    r.sig_get = env->GetStaticMethodID(
        r.sig_cls, "getInstance",
        "(Ljava/lang/String;)Ljava/security/Signature;");
    r.sig_init = env->GetMethodID(r.sig_cls, "initVerify",
                                  "(Ljava/security/PublicKey;)V");
    r.sig_update = env->GetMethodID(r.sig_cls, "update", "([B)V");
    r.sig_verify = env->GetMethodID(r.sig_cls, "verify", "([B)Z");
    r.kf_get = env->GetStaticMethodID(
        r.kf_cls, "getInstance",
        "(Ljava/lang/String;)Ljava/security/KeyFactory;");
    r.kf_gen = env->GetMethodID(r.kf_cls, "generatePublic",
                                "(Ljava/security/spec/KeySpec;)Ljava/security/PublicKey;");
    r.x509_ctor = env->GetMethodID(r.x509_cls, "<init>", "([B)V");
    ed = r.sig_get != nullptr && r.sig_init != nullptr &&
         r.sig_update != nullptr && r.sig_verify != nullptr &&
         r.kf_get != nullptr && r.kf_gen != nullptr &&
         r.x509_ctor != nullptr;
  }
  if (env->ExceptionCheck()) env->ExceptionClear();
  if (!sha) {
    if (r.md_cls) env->DeleteGlobalRef(r.md_cls);
    if (env->ExceptionCheck()) env->ExceptionClear();
    return;
  }
  if (!ed) {
    // SHA çalışır, Ed25519 yok → Ed op'ları kNotSupported.
    if (r.sig_cls) env->DeleteGlobalRef(r.sig_cls);
    if (r.kf_cls) env->DeleteGlobalRef(r.kf_cls);
    if (r.x509_cls) env->DeleteGlobalRef(r.x509_cls);
    r.sig_cls = r.kf_cls = r.x509_cls = nullptr;
    if (env->ExceptionCheck()) env->ExceptionClear();
  }
  g_refs = r;
  g_sha_ok = true;
  g_ed_ok = ed;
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

OtaStatus OtaEd25519Verify(const uint8_t public_key[32], const uint8_t* msg,
                           size_t msg_len,
                           const uint8_t signature[64]) noexcept {
  if (!g_ed_ok) return OtaStatus::kNotSupported;  // Fail-closed.
  if (public_key == nullptr || signature == nullptr) {
    return OtaStatus::kBadArg;
  }
  if (msg_len > 0 && msg == nullptr) return OtaStatus::kBadArg;
  JNIEnv* env = EnvForCaller();
  if (env == nullptr) return OtaStatus::kJni;
  if (env->PushLocalFrame(16) != 0) return OtaStatus::kJni;

  OtaStatus st = OtaStatus::kSigInvalid;
  auto fail = [&]() -> OtaStatus {
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->PopLocalFrame(nullptr);
    return st;
  };

  // SPKI = önek(12) || ham anahtar(32).
  uint8_t spki[44];
  memcpy(spki, kEd25519SpkiPrefix, sizeof(kEd25519SpkiPrefix));
  memcpy(spki + sizeof(kEd25519SpkiPrefix), public_key, 32);
  jbyteArray spki_arr = env->NewByteArray(sizeof(spki));
  jbyteArray msg_arr = env->NewByteArray(static_cast<jsize>(msg_len));
  jbyteArray sig_arr = env->NewByteArray(64);
  if (spki_arr == nullptr || msg_arr == nullptr || sig_arr == nullptr) {
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->PopLocalFrame(nullptr);
    return OtaStatus::kJni;
  }
  env->SetByteArrayRegion(spki_arr, 0, sizeof(spki),
                          reinterpret_cast<const jbyte*>(spki));
  if (msg_len > 0) {
    env->SetByteArrayRegion(msg_arr, 0, static_cast<jsize>(msg_len),
                            reinterpret_cast<const jbyte*>(msg));
  }
  env->SetByteArrayRegion(sig_arr, 0, 64,
                          reinterpret_cast<const jbyte*>(signature));
  if (env->ExceptionCheck()) return fail();

  jstring ed_str = env->NewStringUTF("Ed25519");
  if (ed_str == nullptr) {
    // Dizi tahsis arızası (OOM) — algoritma yokluğu değil.
    st = OtaStatus::kJni;
    return fail();
  }
  jobject kf = env->CallStaticObjectMethod(g_refs.kf_cls, g_refs.kf_get,
                                           ed_str);
  jobject sig = env->CallStaticObjectMethod(g_refs.sig_cls, g_refs.sig_get,
                                            ed_str);
  jobject spec = (kf != nullptr)
                     ? env->NewObject(g_refs.x509_cls, g_refs.x509_ctor,
                                      spki_arr)
                     : nullptr;
  if (kf == nullptr || sig == nullptr || spec == nullptr ||
      env->ExceptionCheck()) {
    // NoSuchAlgorithmException (API <33) dahil → fail-closed.
    st = OtaStatus::kNotSupported;
    return fail();
  }
  jobject pub = env->CallObjectMethod(kf, g_refs.kf_gen, spec);
  if (pub == nullptr || env->ExceptionCheck()) {
    st = OtaStatus::kNotSupported;
    return fail();
  }
  env->CallVoidMethod(sig, g_refs.sig_init, pub);
  if (env->ExceptionCheck()) return fail();
  env->CallVoidMethod(sig, g_refs.sig_update, msg_arr);
  if (env->ExceptionCheck()) return fail();
  jboolean ok = env->CallBooleanMethod(sig, g_refs.sig_verify, sig_arr);
  if (env->ExceptionCheck()) return fail();
  st = (ok == JNI_TRUE) ? OtaStatus::kOk : OtaStatus::kSigInvalid;
  env->PopLocalFrame(nullptr);
  return st;
}

OtaStatus OtaSha256Init(OtaSha256Ctx* ctx) noexcept {
  if (!g_sha_ok) return OtaStatus::kNotSupported;
  if (ctx == nullptr) return OtaStatus::kBadArg;
  memset(ctx->opaque, 0, sizeof(ctx->opaque));
  JNIEnv* env = EnvForCaller();
  if (env == nullptr) return OtaStatus::kJni;
  if (env->PushLocalFrame(8) != 0) return OtaStatus::kJni;
  jstring name = env->NewStringUTF("SHA-256");
  jobject md = (name != nullptr) ? env->CallStaticObjectMethod(
                                       g_refs.md_cls, g_refs.md_get, name)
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
  if (data == nullptr || *CtxSlot(ctx) == nullptr) {
    return OtaStatus::kBadArg;
  }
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
  bool bad = env->ExceptionCheck() != JNI_FALSE;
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
    auto* digest = static_cast<jbyteArray>(
        env->CallObjectMethod(g, g_refs.md_digest));
    if (digest != nullptr && !env->ExceptionCheck() &&
        env->GetByteArrayLength(digest) == 32) {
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
