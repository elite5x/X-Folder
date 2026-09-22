// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 1 — jni_utils.cpp
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/jni_utils.h"

#include <android/log.h>
#include <stdio.h>
#include <string.h>

namespace xvault::jni {
namespace {
constexpr const char* kLogTag = "XVault";
// VaultException ctor imzası: (ILjava/lang/String;)V
constexpr const char* kCtorSig = "(ILjava/lang/String;)V";
}  // namespace

XvStatus ClearPendingException(JNIEnv* env) noexcept {
  if (env == nullptr) return XvStatus::kBadArg;
  if (env->ExceptionCheck() != JNI_TRUE) return XvStatus::kOk;
  // Teşhis: istisna sınıf adını logcat'e bas (mesaj basılmaz — sır sızmaz).
  jthrowable t = env->ExceptionOccurred();
  env->ExceptionClear();
  if (t != nullptr) {
    jni::LocalFrame frame(env, 8);
    if (frame.ok()) {
      jclass throwable_cls = env->FindClass("java/lang/Throwable");
      jclass class_cls = env->FindClass("java/lang/Class");
      if (throwable_cls != nullptr && class_cls != nullptr) {
        jmethodID get_class =
            env->GetMethodID(throwable_cls, "getClass", "()Ljava/lang/Class;");
        jmethodID get_name = env->GetMethodID(class_cls, "getName",
                                              "()Ljava/lang/String;");
        if (get_class != nullptr && get_name != nullptr) {
          auto* cls =
              static_cast<jclass>(env->CallObjectMethod(t, get_class));
          auto* name =
              static_cast<jstring>(env->CallObjectMethod(cls, get_name));
          const char* utf =
              (name != nullptr) ? env->GetStringUTFChars(name, nullptr)
                                : nullptr;
          __android_log_print(ANDROID_LOG_WARN, kLogTag,
                              "cleared pending java exception: %s",
                              utf ? utf : "<unknown>");
          if (utf != nullptr) env->ReleaseStringUTFChars(name, utf);
        }
      }
    }
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->DeleteLocalRef(t);
  }
  return XvStatus::kJni;
}

XvStatus ThrowCodedException(JNIEnv* env, const char* class_path,
                             int32_t code, const char* code_message,
                             const char* detail) noexcept {
  if (env == nullptr || class_path == nullptr) return XvStatus::kBadArg;
  if (env->ExceptionCheck() == JNI_TRUE) {
    // Bekleyen istisna varken yenisi fırlatılamaz; eskisini temizle.
    env->ExceptionClear();
  }
  LocalFrame frame(env, 8);
  if (!frame.ok()) return XvStatus::kJni;

  const char* msg_text = (code_message != nullptr) ? code_message : "error";
  jclass ex_cls = env->FindClass(class_path);
  if (ex_cls == nullptr || env->ExceptionCheck()) {
    env->ExceptionClear();
    // Son çare: RuntimeException (sınıf bulunamazsa bile sinyal ver).
    jclass rt = env->FindClass("java/lang/RuntimeException");
    if (rt == nullptr) {
      env->ExceptionClear();
      return XvStatus::kJni;
    }
    char msg[256];
    snprintf(msg, sizeof(msg), "xvault/%d: %s", code, msg_text);
    env->ThrowNew(rt, msg);
    return XvStatus::kOk;
  }
  jmethodID ctor = env->GetMethodID(ex_cls, "<init>", kCtorSig);
  if (ctor == nullptr || env->ExceptionCheck()) {
    env->ExceptionClear();
    char msg[256];
    snprintf(msg, sizeof(msg), "xvault/%d: %s", code, msg_text);
    env->ThrowNew(ex_cls, msg);
    return XvStatus::kOk;
  }

  char full[512];
  if (detail != nullptr && detail[0] != '\0') {
    snprintf(full, sizeof(full), "%s: %s", msg_text, detail);
  } else {
    snprintf(full, sizeof(full), "%s", msg_text);
  }
  jstring j_msg = env->NewStringUTF(full);
  if (j_msg == nullptr) {
    env->ExceptionClear();
    return XvStatus::kJni;
  }
  jobject ex = env->NewObject(ex_cls, ctor, static_cast<jint>(code), j_msg);
  if (ex == nullptr || env->ExceptionCheck()) {
    env->ExceptionClear();
    return XvStatus::kJni;
  }
  if (env->Throw(static_cast<jthrowable>(ex)) != 0) {
    env->ExceptionClear();
    return XvStatus::kJni;
  }
  return XvStatus::kOk;
}

XvStatus ThrowVaultException(JNIEnv* env, XvStatus status,
                             const char* detail) noexcept {
  if (env == nullptr) return XvStatus::kBadArg;
  ThrowCodedException(env, kVaultExceptionClass, ToInt(status),
                      StatusMessage(status), detail);
  return status;
}

XvStatus GetDirectBuffer(JNIEnv* env, jobject byte_buffer,
                         size_t min_capacity, uint8_t** out_addr,
                         size_t* out_capacity) noexcept {
  if (env == nullptr || out_addr == nullptr || out_capacity == nullptr) {
    return XvStatus::kBadArg;
  }
  *out_addr = nullptr;
  *out_capacity = 0;
  if (byte_buffer == nullptr) return XvStatus::kBadArg;
  void* addr = env->GetDirectBufferAddress(byte_buffer);
  jlong cap = env->GetDirectBufferCapacity(byte_buffer);
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
    return XvStatus::kJni;
  }
  // Boş (0 kapasiteli) direct buffer'da adres null olabilir — geçerlidir.
  if (cap < 0) return XvStatus::kJni;
  if (cap == 0) {
    if (min_capacity > 0) return XvStatus::kBadArg;
    return XvStatus::kOk;
  }
  if (addr == nullptr) return XvStatus::kBadArg;  // non-direct buffer
  if (static_cast<size_t>(cap) < min_capacity) return XvStatus::kBadArg;
  *out_addr = static_cast<uint8_t*>(addr);
  *out_capacity = static_cast<size_t>(cap);
  return XvStatus::kOk;
}

}  // namespace xvault::jni
