// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · OTA Modülü — jni_ota.cpp
//  JNI giriş noktası: com.xfolder.secure.vault.ota.NativeOta
//
//  Sözleşme:
//   - nativeOtaInit()I                              → OtaStatus int
//   - nativeVerifyManifest([B)OtaManifestInfo       → bilgi / null+exception
//   - nativeVerifyAndStage([BIIIJString)I           → seal'li FD / negatif
//   - nativeHashFd(IJ)[B                            → sha256 / null+exception
//   - nativeVerifyIndex([B[B)V                       → imzalı index (throws)
//   - nativeOtaVersion()String                      → sürüm metni
//
//  Kayıt: Modül 1 ile aynı self-bootstrap deseni (mangled nativeOtaInit +
//  call_once RegisterNatives; JNI_OnLoad'da FindClass YOK).
// ═══════════════════════════════════════════════════════════════════════════
#include <jni.h>

#include <android/log.h>
#include <mutex>
#include <stdio.h>
#include <string.h>

#include "xvault/jni_utils.h"
#include "xvault/ota_crypto.h"
#include "xvault/ota_format.h"
#include "xvault/ota_index.h"
#include "xvault/ota_stage.h"
#include "xvault/ota_status.h"
#include "xvault/ota_trust.h"
#include "xvault/secure_mem.h"

#ifndef XV_USE_BORINGSSL
#define XV_USE_BORINGSSL 0
#endif

namespace xvault {
namespace {

constexpr const char* kLogTag = "XVault:OTA";
constexpr const char* kOtaExceptionClass =
    "com/xfolder/secure/vault/ota/OtaException";
constexpr const char* kOtaInfoClass =
    "com/xfolder/secure/vault/ota/OtaManifestInfo";
// OtaManifestInfo ctor: (String keyId, String target, int pkg, int minApp,
// long size, byte[] sha, long issued, int flags)V
constexpr const char* kOtaInfoCtorSig =
    "(Ljava/lang/String;Ljava/lang/String;IIJ[BJI)V";

std::once_flag g_ota_register_once;
int32_t g_ota_register_status = 2;  // kBadArg varsayılan (OtaStatus::kBadArg).
jclass g_info_cls = nullptr;        // global ref
jmethodID g_info_ctor = nullptr;

OtaStatus ThrowOta(JNIEnv* env, OtaStatus st, const char* detail) noexcept {
  jni::ThrowCodedException(env, kOtaExceptionClass, OtaToInt(st),
                           OtaStatusMessage(st), detail);
  return st;
}

OtaStatus EnsureOtaRegistered(JNIEnv* env, jobject thiz);  // ileri bildirim.

// ───────────────────────── nativeOtaInit ─────────────────────────
jint OtaInit(JNIEnv* env, jobject thiz) {
  OtaStatus st = EnsureOtaRegistered(env, thiz);
  if (st != OtaStatus::kOk) {
    ThrowOta(env, st, "ota registration");
    return OtaToInt(st);
  }
  JavaVM* vm = nullptr;
  if (env->GetJavaVM(&vm) != 0 || vm == nullptr) {
    ThrowOta(env, OtaStatus::kJni, "get-java-vm");
    return OtaToInt(OtaStatus::kJni);
  }
  st = OtaCryptoInit(vm);
  if (st != OtaStatus::kOk) {
    ThrowOta(env, st, "ota crypto init");
  }
  return OtaToInt(st);
}

// ─────────────────── nativeVerifyManifest ───────────────────
// İmza + yapısal doğrulama; politika UYGULAMAZ (sürüm karşılaştırması
// çağıranın işidir — örn. indirmeden önce erken eleme).
// NOT: LocalFrame YOK — döndürülen nesne varsayılan çerçevede yaşar.
jobject OtaVerifyManifest(JNIEnv* env, jobject /*thiz*/, jbyteArray j_env) {
  auto fail = [&](OtaStatus s, const char* detail) -> jobject {
    ThrowOta(env, s, detail);
    return nullptr;
  };
  if (j_env == nullptr) return fail(OtaStatus::kBadArg, "null envelope");
  jsize len = env->GetArrayLength(j_env);
  if (len <= 0 || static_cast<size_t>(len) > kOtaMaxEnvelopeBytes) {
    return fail(OtaStatus::kMalformed, "envelope length");
  }
  SecureBuffer buf;
  // Zarf gizli değil; kilit best-effort.
  if (SecureBuffer::Allocate(static_cast<size_t>(len), false, &buf) !=
      XvStatus::kOk) {
    return fail(OtaStatus::kIo, "envelope alloc");
  }
  env->GetByteArrayRegion(j_env, 0, len,
                          reinterpret_cast<jbyte*>(buf.data()));
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
    return fail(OtaStatus::kJni, "envelope copy");
  }

  OtaManifestView view;
  OtaStatus st = OtaParse(buf.data(), buf.size(), &view);
  if (st != OtaStatus::kOk) return fail(st, "parse");

  const OtaTrustAnchor* anchor =
      OtaFindAnchor(view.key_id, view.key_id_len);
  if (anchor == nullptr) return fail(OtaStatus::kKeyUnknown, "key lookup");

  st = OtaEd25519Verify(anchor->public_key, buf.data(), view.signed_len,
                        view.signature);
  if (st != OtaStatus::kOk) return fail(st, "ed25519");

  // OtaManifestInfo kur (hedef/key_id NUL-sonlu kopyalarla).
  char target[kOtmMaxNameLen + 1];
  char key_id[kOtmMaxNameLen + 1];
  memcpy(target, view.target, view.target_len);
  target[view.target_len] = '\0';
  memcpy(key_id, view.key_id, view.key_id_len);
  key_id[view.key_id_len] = '\0';
  jstring j_key = env->NewStringUTF(key_id);
  jstring j_target = env->NewStringUTF(target);
  jbyteArray j_sha = env->NewByteArray(static_cast<jsize>(kOtmHashLen));
  if (j_key == nullptr || j_target == nullptr || j_sha == nullptr) {
    if (env->ExceptionCheck()) env->ExceptionClear();
    return fail(OtaStatus::kJni, "info alloc");
  }
  env->SetByteArrayRegion(j_sha, 0, static_cast<jsize>(kOtmHashLen),
                          reinterpret_cast<const jbyte*>(view.payload_sha256));
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
    return fail(OtaStatus::kJni, "info sha");
  }
  jobject info = env->NewObject(
      g_info_cls, g_info_ctor, j_key, j_target,
      static_cast<jint>(view.package_version),
      static_cast<jint>(view.min_app_version),
      static_cast<jlong>(view.payload_size), j_sha,
      static_cast<jlong>(view.issued_at), static_cast<jint>(view.flags));
  if (info == nullptr || env->ExceptionCheck()) {
    env->ExceptionClear();
    return fail(OtaStatus::kJni, "info ctor");
  }
  return info;
}

// ─────────────────── nativeVerifyAndStage ───────────────────
jint OtaVerifyAndStage(JNIEnv* env, jobject /*thiz*/, jbyteArray j_env,
                       jint payload_fd, jint current_version, jint app_version,
                       jlong now_epoch_sec, jstring j_expected_target) {
  auto fail = [&](OtaStatus s, const char* detail) -> jint {
    ThrowOta(env, s, detail);
    return static_cast<jint>(-OtaToInt(s));
  };
  if (j_env == nullptr) return fail(OtaStatus::kBadArg, "null envelope");
  if (payload_fd < 0) return fail(OtaStatus::kBadArg, "negative payload fd");
  if (current_version < 0 || app_version < 0 || now_epoch_sec < 0) {
    return fail(OtaStatus::kBadArg, "negative version/time");
  }
  jsize len = env->GetArrayLength(j_env);
  if (len <= 0 || static_cast<size_t>(len) > kOtaMaxEnvelopeBytes) {
    return fail(OtaStatus::kMalformed, "envelope length");
  }
  SecureBuffer buf;
  if (SecureBuffer::Allocate(static_cast<size_t>(len), false, &buf) !=
      XvStatus::kOk) {
    return fail(OtaStatus::kIo, "envelope alloc");
  }
  env->GetByteArrayRegion(j_env, 0, len,
                          reinterpret_cast<jbyte*>(buf.data()));
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
    return fail(OtaStatus::kJni, "envelope copy");
  }

  OtaInstallPolicy policy;
  policy.current_version = static_cast<uint32_t>(current_version);
  policy.app_version = static_cast<uint32_t>(app_version);
  policy.now_epoch_sec = static_cast<uint64_t>(now_epoch_sec);
  jni::UtfChars expected(env, j_expected_target);  // nullable
  if (j_expected_target != nullptr) {
    if (!expected.ok()) return fail(OtaStatus::kJni, "target utf");
    policy.expected_target = expected.get();
    policy.expected_target_len = strlen(expected.get());
  }

  OtaStagedPackage staged;
  OtaStatus st = ::xvault::OtaVerifyAndStage(buf.data(), buf.size(), payload_fd, policy,
                                   &staged);
  if (st != OtaStatus::kOk) return fail(st, "verify-and-stage");

  // Seal'li FD sahipliği Kotlin'e geçer (ParcelFileDescriptor.adoptFd).
  __android_log_print(ANDROID_LOG_INFO, kLogTag,
                      "staged target=%s pkg=%u size=%llu", staged.target,
                      staged.package_version,
                      static_cast<unsigned long long>(staged.payload_size));
  return static_cast<jint>(staged.fd.Release());
}

// ─────────────────────── nativeHashFd ───────────────────────
jbyteArray OtaHashFd(JNIEnv* env, jobject /*thiz*/, jint fd,
                     jlong expected_len) {
  auto fail = [&](OtaStatus s, const char* detail) -> jbyteArray {
    ThrowOta(env, s, detail);
    return nullptr;
  };
  if (fd < 0 || expected_len < 0) {
    return fail(OtaStatus::kBadArg, "fd/len");
  }
  uint8_t digest[kOtmHashLen];
  uint64_t actual_len = 0;
  OtaStatus st = ::xvault::OtaHashFd(fd, digest, &actual_len);
  if (st != OtaStatus::kOk) return fail(st, "hash");
  if (actual_len != static_cast<uint64_t>(expected_len)) {
    SecureZero(digest, sizeof(digest));
    return fail(OtaStatus::kIo, "length mismatch");
  }
  jbyteArray out = env->NewByteArray(static_cast<jsize>(kOtmHashLen));
  if (out == nullptr) {
    if (env->ExceptionCheck()) env->ExceptionClear();
    SecureZero(digest, sizeof(digest));
    return fail(OtaStatus::kJni, "alloc");
  }
  env->SetByteArrayRegion(out, 0, static_cast<jsize>(kOtmHashLen),
                          reinterpret_cast<const jbyte*>(digest));
  SecureZero(digest, sizeof(digest));
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
    return fail(OtaStatus::kJni, "copy");
  }
  return out;
}

jstring OtaVersion(JNIEnv* env, jobject /*thiz*/) {
#if XV_USE_BORINGSSL
  const char* backend = "boringssl";
#else
  const char* backend = "jni-fallback";
#endif
  char buf[96];
  snprintf(buf, sizeof(buf), "xvault-ota/1.0.0 (ed25519:monocypher, sha256:%s)",
           backend);
  return env->NewStringUTF(buf);
}

// ─────────────────── nativeVerifyIndex ───────────────────
// index.json + index.sig: üretim anchor'larıyla imza (ota_index.cpp).
// Başarı → normal dönüş; hata → OtaException(status). Kotlin, ayrıştırmayı
// YALNIZCA bu doğrulanan diziyle yapar (kopya/TOCTOU penceresi yok).
void OtaVerifyIndex(JNIEnv* env, jobject /*thiz*/, jbyteArray j_index,
                    jbyteArray j_sig) {
  auto fail = [&](OtaStatus s, const char* detail) {
    ThrowOta(env, s, detail);
  };
  if (j_index == nullptr || j_sig == nullptr) {
    fail(OtaStatus::kBadArg, "null index/sig");
    return;
  }
  const jsize idx_len = env->GetArrayLength(j_index);
  const jsize sig_len = env->GetArrayLength(j_sig);
  if (idx_len <= 0 || static_cast<size_t>(idx_len) > kOtaMaxIndexBytes) {
    fail(OtaStatus::kMalformed, "index length");
    return;
  }
  if (sig_len <= 0 || static_cast<size_t>(sig_len) > kOtaIndexSigMaxBytes) {
    fail(OtaStatus::kMalformed, "sig length");
    return;
  }
  SecureBuffer idx;
  SecureBuffer sig;
  if (SecureBuffer::Allocate(static_cast<size_t>(idx_len), false, &idx) !=
      XvStatus::kOk) {
    fail(OtaStatus::kIo, "index alloc");
    return;
  }
  if (SecureBuffer::Allocate(static_cast<size_t>(sig_len), false, &sig) !=
      XvStatus::kOk) {
    fail(OtaStatus::kIo, "sig alloc");
    return;
  }
  env->GetByteArrayRegion(j_index, 0, idx_len,
                          reinterpret_cast<jbyte*>(idx.data()));
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
    fail(OtaStatus::kJni, "index copy");
    return;
  }
  env->GetByteArrayRegion(j_sig, 0, sig_len,
                          reinterpret_cast<jbyte*>(sig.data()));
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
    fail(OtaStatus::kJni, "sig copy");
    return;
  }
  const OtaStatus st = ::xvault::OtaVerifyIndexSig(
      idx.data(), idx.size(), sig.data(), sig.size());
  if (st != OtaStatus::kOk) fail(st, "index signature");
}

const JNINativeMethod kOtaMethods[] = {
    {"nativeOtaInit", "()I", reinterpret_cast<void*>(OtaInit)},
    {"nativeVerifyManifest",
     "([B)Lcom/xfolder/secure/vault/ota/OtaManifestInfo;",
     reinterpret_cast<void*>(OtaVerifyManifest)},
    {"nativeVerifyAndStage", "([BIIIJLjava/lang/String;)I",
     reinterpret_cast<void*>(OtaVerifyAndStage)},
    {"nativeHashFd", "(IJ)[B", reinterpret_cast<void*>(OtaHashFd)},
    {"nativeVerifyIndex", "([B[B)V", reinterpret_cast<void*>(OtaVerifyIndex)},
    {"nativeOtaVersion", "()Ljava/lang/String;",
     reinterpret_cast<void*>(OtaVersion)},
};

OtaStatus EnsureOtaRegistered(JNIEnv* env, jobject thiz) {
  std::call_once(g_ota_register_once, [env, thiz]() {
    int32_t code = 2;  // kBadArg
    if (env != nullptr && thiz != nullptr) {
      jclass cls = env->GetObjectClass(thiz);
      if (cls != nullptr && !env->ExceptionCheck()) {
        const int n = static_cast<int>(sizeof(kOtaMethods) /
                                       sizeof(kOtaMethods[0]));
        if (env->RegisterNatives(cls, kOtaMethods, n) == 0) {
          jclass info = env->FindClass(kOtaInfoClass);
          jmethodID ctor = (info != nullptr && !env->ExceptionCheck())
                               ? env->GetMethodID(info, "<init>",
                                                  kOtaInfoCtorSig)
                               : nullptr;
          if (info != nullptr && ctor != nullptr &&
              !env->ExceptionCheck()) {
            g_info_cls = static_cast<jclass>(env->NewGlobalRef(info));
            g_info_ctor = (g_info_cls != nullptr) ? ctor : nullptr;
            code = (g_info_cls != nullptr) ? 0 : 2;
          }
          if (info != nullptr) env->DeleteLocalRef(info);
        }
        env->DeleteLocalRef(cls);
      }
      env->ExceptionClear();
    }
    g_ota_register_status = code;
  });
  switch (g_ota_register_status) {
    case 0:
      return OtaStatus::kOk;
    default:
      return OtaStatus::kJni;
  }
}

}  // namespace
}  // namespace xvault

// Bootstrap: JNI isim-kuralıyla çözümlenir (kayıt gerektirmez).
extern "C" JNIEXPORT jint JNICALL
    Java_com_xfolder_secure_vault_ota_NativeOta_nativeOtaInit(JNIEnv* env,
                                                             jobject thiz) {
  return xvault::OtaInit(env, thiz);
}
