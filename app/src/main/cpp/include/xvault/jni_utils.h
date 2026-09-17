// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 1
//  Dosya: app/src/main/cpp/include/xvault/jni_utils.h
//
//  JNI yardımcıları: RAII local-frame / string / istisna yönetimi ve
//  VaultException fırlatma. Amaç: local-ref sızıntısı yok, kontrolsüz
//  bekleyen istisna ile JNI'ya dönüş yok.
// ═══════════════════════════════════════════════════════════════════════════
#pragma once

#include <cstddef>
#include <cstdint>
#include <jni.h>

#include "xvault/status.h"

namespace xvault::jni {

// VaultException KD sınıf adı.
inline constexpr const char* kVaultExceptionClass =
    "com/xfolder/secure/vault/crypto/VaultException";

// Kapsamlı local-frame guard (Push/PopLocalFrame RAII).
class LocalFrame {
 public:
  LocalFrame(JNIEnv* env, jint capacity) noexcept
      : env_(env), ok_(env->PushLocalFrame(capacity) == 0) {}
  ~LocalFrame() noexcept {
    if (ok_) env_->PopLocalFrame(nullptr);
  }
  LocalFrame(const LocalFrame&) = delete;
  LocalFrame& operator=(const LocalFrame&) = delete;
  bool ok() const noexcept { return ok_; }

 private:
  JNIEnv* env_;
  bool ok_;
};

// Kapsamlı GetStringUTFChars guard.
class UtfChars {
 public:
  UtfChars(JNIEnv* env, jstring s) noexcept
      : env_(env), str_(s), chars_(s ? env->GetStringUTFChars(s, nullptr) : nullptr) {}
  ~UtfChars() noexcept {
    if (chars_) env_->ReleaseStringUTFChars(str_, chars_);
  }
  UtfChars(const UtfChars&) = delete;
  UtfChars& operator=(const UtfChars&) = delete;
  const char* get() const noexcept { return chars_; }
  bool ok() const noexcept { return chars_ != nullptr; }

 private:
  JNIEnv* env_;
  jstring str_;
  const char* chars_;
};

// Bekleyen bir Java istisnası varsa true döner.
inline bool HasPendingException(JNIEnv* env) noexcept {
  return env->ExceptionCheck() == JNI_TRUE;
}

// Bekleyen istisnayı temizler ve logcat'e teşhis basar.
// (Üretimde PII/sır içermeyen kısa teşhis; hassas veri basılmaz.)
XvStatus ClearPendingException(JNIEnv* env) noexcept;

// VaultException(status, "status-message: detail") fırlatır.
// detail==nullptr olabilir. Döndürülen XvStatus, fırlatılan kodun aynısıdır
// (çağıran HEM exception HEM negatif kodla dönebilir).
XvStatus ThrowVaultException(JNIEnv* env, XvStatus status,
                             const char* detail) noexcept;

// Genel kodlu istisna fırlatıcı (OTA gibi ayrı durum tabloları için).
// class_path JNI dahili formundadır, ctor (ILjava/lang/String;)V olmalıdır.
// Dönüş: kOk (fırlatıldı) ya da fırlatma arızası.
XvStatus ThrowCodedException(JNIEnv* env, const char* class_path, int32_t code,
                             const char* code_message,
                             const char* detail) noexcept;

// Direct ByteBuffer doğrulama + adres/boyut çözümleme.
// min_capacity: beklenen en az kapasite (0 = boş olabilir).
XvStatus GetDirectBuffer(JNIEnv* env, jobject byte_buffer,
                         size_t min_capacity, uint8_t** out_addr,
                         size_t* out_capacity) noexcept;

}  // namespace xvault::jni
