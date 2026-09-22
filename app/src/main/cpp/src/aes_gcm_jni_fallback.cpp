// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 1 — aes_gcm_jni_fallback.cpp
//  YEDEK arka uç (XV_USE_BORINGSSL=0): javax.crypto.Cipher üzerinden
//  AES-256-GCM. BoringSSL'in derlenemediği / ağ kısıtlı ortamlar için.
//
//  Güvenlik özellikleri:
//   - G/Ç kopyasız DirectByteBuffer ile taşınır (NewDirectByteBuffer).
//   - Plaintext Java byte[] olarak ASLA taşınmaz.
//   - Geçici key/IV dizileri işlem bitiminde sıfırlanır.
//   - Her çağrıda yeni Cipher örneği (Cipher thread-safe değildir).
//
//  Sınırlama: JCA sağlayıcısı dahili kopyalar oluşturabilir; bu,
//  BoringSSL yoluna göre daha geniş bir maruziyet penceresi demektir.
//  Üretimde BoringSSL yolu önerilir.
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/aes_gcm.h"

#include <jni.h>

#include <mutex>
#include <string.h>

#include "xvault/secure_mem.h"

namespace xvault {
namespace {

// Önbelleğe alınmış JCA referansları (lazy, thread-safe init).
struct JcaRefs {
  jclass cipher_cls = nullptr;   // javax/crypto/Cipher (global ref)
  jclass key_spec_cls = nullptr;  // javax/crypto/spec/SecretKeySpec
  jclass gcm_spec_cls = nullptr;  // javax/crypto/spec/GCMParameterSpec
  jmethodID get_instance = nullptr;  // static getInstance(String): Cipher
  jmethodID cipher_init = nullptr;   // init(int, Key, AlgorithmParameterSpec)
  jmethodID do_final_bb = nullptr;   // doFinal(ByteBuffer, ByteBuffer): int
  jmethodID key_spec_ctor = nullptr;  // SecretKeySpec(byte[], String)
  jmethodID gcm_spec_ctor = nullptr;  // GCMParameterSpec(int, byte[])
  jmethodID string_ctor_utf = nullptr;  // kullanılmaz (NewStringUTF var)
};

JavaVM* g_jvm = nullptr;
std::once_flag g_init_once;
JcaRefs g_refs;
bool g_refs_ok = false;

bool CacheClass(JNIEnv* env, const char* name, jclass* out_global) {
  jclass local = env->FindClass(name);
  if (local == nullptr || env->ExceptionCheck()) {
    env->ExceptionClear();
    return false;
  }
  *out_global = static_cast<jclass>(env->NewGlobalRef(local));
  env->DeleteLocalRef(local);
  return *out_global != nullptr;
}

void InitRefsOnce() {
  // NOTE: JNI_OnLoad iş parçacığında çağrılır; Attach gerekmez.
  JNIEnv* env = nullptr;
  if (g_jvm == nullptr ||
      g_jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) !=
          JNI_OK) {
    return;
  }
  JcaRefs r;
  bool ok = CacheClass(env, "javax/crypto/Cipher", &r.cipher_cls) &&
            CacheClass(env, "javax/crypto/spec/SecretKeySpec",
                       &r.key_spec_cls) &&
            CacheClass(env, "javax/crypto/spec/GCMParameterSpec",
                       &r.gcm_spec_cls);
  if (ok) {
    r.get_instance = env->GetStaticMethodID(
        r.cipher_cls, "getInstance", "(Ljava/lang/String;)Ljavax/crypto/Cipher;");
    r.cipher_init = env->GetMethodID(r.cipher_cls, "init",
                                     "(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V");
    r.do_final_bb = env->GetMethodID(r.cipher_cls, "doFinal",
                                     "(Ljava/nio/ByteBuffer;Ljava/nio/ByteBuffer;)I");
    r.key_spec_ctor =
        env->GetMethodID(r.key_spec_cls, "<init>", "([BLjava/lang/String;)V");
    r.gcm_spec_ctor =
        env->GetMethodID(r.gcm_spec_cls, "<init>", "(I[B)V");
    ok = r.get_instance != nullptr && r.cipher_init != nullptr &&
         r.do_final_bb != nullptr && r.key_spec_ctor != nullptr &&
         r.gcm_spec_ctor != nullptr;
  }
  if (!ok) {
    if (r.cipher_cls) env->DeleteGlobalRef(r.cipher_cls);
    if (r.key_spec_cls) env->DeleteGlobalRef(r.key_spec_cls);
    if (r.gcm_spec_cls) env->DeleteGlobalRef(r.gcm_spec_cls);
    if (env->ExceptionCheck()) env->ExceptionClear();
    return;
  }
  g_refs = r;
  g_refs_ok = true;
}

JNIEnv* EnvForCurrentThread() {
  if (g_jvm == nullptr) return nullptr;
  JNIEnv* env = nullptr;
  if (g_jvm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) ==
      JNI_OK) {
    return env;
  }
  // Bu iş parçacığı JVM'e bağlı değil (olmamalı — JNI çağrısı içinden
  // geliyoruz; yine de güvenli tarafta kal).
  return nullptr;
}

// mode: Cipher.ENCRYPT_MODE(1) / DECRYPT_MODE(2).
// in/in_len: girdi; out/out_cap: çıktı tamponu.
// GCM'de doFinal çıktısı CT||TAG(16) ya da PT'dir; out_len döner.
XvStatus DoCipher(int mode, const uint8_t* key, const uint8_t* iv,
                  const uint8_t* in, size_t in_len, uint8_t* out,
                  size_t out_cap, size_t* out_len) {
  if (!g_refs_ok) return XvStatus::kNotSupported;
  if (out_len == nullptr) return XvStatus::kBadArg;
  // Null adres yalnızca 0 uzunlukla geçerlidir (boş yük).
  if ((in == nullptr && in_len > 0) || (out == nullptr && out_cap > 0)) {
    return XvStatus::kBadArg;
  }
  uint8_t dummy = 0;
  const uint8_t* in_ptr = (in != nullptr) ? in : &dummy;
  uint8_t* out_ptr = (out != nullptr) ? out : &dummy;
  JNIEnv* env = EnvForCurrentThread();
  if (env == nullptr) return XvStatus::kJni;
  if (env->PushLocalFrame(16) != 0) return XvStatus::kJni;

  XvStatus st = XvStatus::kCrypto;
  jbyteArray key_arr = nullptr;
  jbyteArray iv_arr = nullptr;
  jobject key_spec = nullptr;
  jobject gcm_spec = nullptr;
  jobject cipher = nullptr;
  jobject in_buf = nullptr;
  jobject out_buf = nullptr;

  // Yardımcı: hata yolunda istisna temizliği.
  auto fail = [&]() -> XvStatus {
    if (env->ExceptionCheck()) env->ExceptionClear();
    env->PopLocalFrame(nullptr);
    return st;
  };

  key_arr = env->NewByteArray(static_cast<jsize>(kAes256KeyLen));
  iv_arr = env->NewByteArray(static_cast<jsize>(kGcmIvLen));
  if (key_arr == nullptr || iv_arr == nullptr) {
    st = XvStatus::kNoMemory;
    return fail();
  }
  env->SetByteArrayRegion(key_arr, 0, static_cast<jsize>(kAes256KeyLen),
                          reinterpret_cast<const jbyte*>(key));
  env->SetByteArrayRegion(iv_arr, 0, static_cast<jsize>(kGcmIvLen),
                          reinterpret_cast<const jbyte*>(iv));
  if (env->ExceptionCheck()) return fail();

  jstring aes_str = env->NewStringUTF("AES");
  jstring trans_str = env->NewStringUTF("AES/GCM/NoPadding");
  if (aes_str == nullptr || trans_str == nullptr) {
    st = XvStatus::kNoMemory;
    return fail();
  }
  key_spec = env->NewObject(g_refs.key_spec_cls, g_refs.key_spec_ctor,
                            key_arr, aes_str);
  gcm_spec = env->NewObject(g_refs.gcm_spec_cls, g_refs.gcm_spec_ctor, 128,
                            iv_arr);
  cipher = env->CallStaticObjectMethod(g_refs.cipher_cls,
                                       g_refs.get_instance, trans_str);
  if (key_spec == nullptr || gcm_spec == nullptr || cipher == nullptr ||
      env->ExceptionCheck()) {
    return fail();
  }
  env->CallVoidMethod(cipher, g_refs.cipher_init, mode, key_spec, gcm_spec);
  if (env->ExceptionCheck()) {
    st = XvStatus::kKeystore;  // init arızası (provider/key sorunu)
    return fail();
  }

  // G/Ç: native belleği saran direct buffer'lar (kopyasız taşıma).
  // Boş yükte in/out dummy adrese çevrilmiştir (null verilmez).
  in_buf = env->NewDirectByteBuffer(const_cast<uint8_t*>(in_ptr),
                                    static_cast<jlong>(in_len));
  out_buf = env->NewDirectByteBuffer(out_ptr, static_cast<jlong>(out_cap));
  if (in_buf == nullptr || out_buf == nullptr) {
    st = XvStatus::kNoMemory;
    return fail();
  }
  jint produced =
      env->CallIntMethod(cipher, g_refs.do_final_bb, in_buf, out_buf);
  if (env->ExceptionCheck()) {
    // AEADBadTagException dahil tüm Cipher arızaları: bütünlük şüphesi
    // decrypt yönünde kAuthTag'a, encrypt yönünde kCrypto'ya çevrilir.
    env->ExceptionClear();
    st = (mode == 2) ? XvStatus::kAuthTag : XvStatus::kCrypto;
    // Şüpheli çıktı tamponunu kirlet (üst katman da imha eder).
    SecureZero(out_ptr, out_cap);
    // Anahtar dizisini sıfırla ve çık.
    uint8_t zeros[32] = {0};
    env->SetByteArrayRegion(key_arr, 0, 32,
                            reinterpret_cast<const jbyte*>(zeros));
    env->ExceptionClear();
    SecureZero(zeros, sizeof(zeros));
    env->PopLocalFrame(nullptr);
    return st;
  }
  if (produced < 0 || static_cast<size_t>(produced) > out_cap) {
    SecureZero(out_ptr, out_cap);
    return fail();
  }

  *out_len = static_cast<size_t>(produced);
  st = XvStatus::kOk;

  // Geçici anahtar materyalini Java dizisinde sıfırla.
  {
    uint8_t zeros[32] = {0};
    env->SetByteArrayRegion(key_arr, 0, static_cast<jsize>(kAes256KeyLen),
                            reinterpret_cast<const jbyte*>(zeros));
    env->ExceptionClear();  // Sıfırlama istisnası sonucu değiştirmez.
    SecureZero(zeros, sizeof(zeros));
  }
  env->PopLocalFrame(nullptr);
  return st;
}

}  // namespace

XvStatus CryptoBackendInit(void* java_vm) noexcept {
  if (java_vm == nullptr) return XvStatus::kBadArg;
  g_jvm = static_cast<JavaVM*>(java_vm);
  std::call_once(g_init_once, InitRefsOnce);
  return g_refs_ok ? XvStatus::kOk : XvStatus::kJni;
}

XvStatus Aes256GcmEncrypt(const uint8_t* key, const uint8_t* iv,
                          const uint8_t* pt, size_t pt_len, uint8_t* ct,
                          uint8_t* tag16) noexcept {
  if (key == nullptr || iv == nullptr || tag16 == nullptr) {
    return XvStatus::kBadArg;
  }
  if (pt_len > 0 && (pt == nullptr || ct == nullptr)) {
    return XvStatus::kBadArg;
  }
  if (pt_len > kMaxPlainBytes) return XvStatus::kTooLarge;
  // JCA çıktısı CT||TAG olduğundan tek ara tampon kullanılır.
  SecureBuffer tmp;
  XvStatus st =
      SecureBuffer::Allocate(pt_len + kGcmTagLen, false, &tmp);
  if (st != XvStatus::kOk) return st;
  size_t produced = 0;
  st = DoCipher(/*ENCRYPT_MODE=*/1, key, iv, pt, pt_len, tmp.data(),
                tmp.size(), &produced);
  if (st != XvStatus::kOk) return st;
  if (produced != pt_len + kGcmTagLen) return XvStatus::kCrypto;
  if (pt_len > 0) memcpy(ct, tmp.data(), pt_len);
  memcpy(tag16, tmp.data() + pt_len, kGcmTagLen);
  return XvStatus::kOk;
}

XvStatus Aes256GcmDecrypt(const uint8_t* key, const uint8_t* iv,
                          const uint8_t* ct, size_t ct_len,
                          const uint8_t* tag16, uint8_t* pt) noexcept {
  if (key == nullptr || iv == nullptr || tag16 == nullptr) {
    return XvStatus::kBadArg;
  }
  if (ct_len > 0 && (ct == nullptr || pt == nullptr)) {
    return XvStatus::kBadArg;
  }
  if (ct_len > kMaxPlainBytes) return XvStatus::kTooLarge;
  // JCA girdisi CT||TAG bekler.
  SecureBuffer tmp;
  XvStatus st =
      SecureBuffer::Allocate(ct_len + kGcmTagLen, false, &tmp);
  if (st != XvStatus::kOk) return st;
  if (ct_len > 0) memcpy(tmp.data(), ct, ct_len);
  memcpy(tmp.data() + ct_len, tag16, kGcmTagLen);
  size_t produced = 0;
  st = DoCipher(/*DECRYPT_MODE=*/2, key, iv, tmp.data(), tmp.size(), pt,
                ct_len, &produced);
  if (st != XvStatus::kOk) return st;
  if (produced != ct_len) {
    SecureZero(pt, ct_len);
    return XvStatus::kCrypto;
  }
  return XvStatus::kOk;
}

}  // namespace xvault
