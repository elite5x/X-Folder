// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 1 — keystore_bridge.cpp
//  KeyStore JNI köprüsü: ensure-key, wrap-DEK, unwrap-DEK.
//
//  Güvenlik notları:
//   - Wrap girdisi (DEK) DirectByteBuffer ile kopyasız taşınır; Java tarafı
//     okuduktan sonra kendi kopyasını anında sıfırlar.
//   - Unwrap çıktısı (DEK) Java byte[] olarak döner; C++'ya kopyalanır
//     kopyalanmaz Java dizisi SIFIRLANIR (Release modu 0 = geri yaz).
//   - wrap/unwrap çıktıları (şifreli) da SecureBuffer'da taşınır.
// ═══════════════════════════════════════════════════════════════════════════
#include "xvault/keystore_bridge.h"

#include <string.h>

#include "xvault/aes_gcm.h"  // kAes256KeyLen
#include "xvault/jni_utils.h"

namespace xvault {

XvStatus CacheKeystoreRefs(JNIEnv* env, JvmKeystoreRefs* refs) noexcept {
  if (env == nullptr || refs == nullptr) return XvStatus::kBadArg;
  *refs = JvmKeystoreRefs{};

  jclass local = env->FindClass(kKeystoreManagerClass);
  if (local == nullptr || env->ExceptionCheck()) {
    env->ExceptionClear();
    return XvStatus::kJni;
  }
  refs->manager_class = static_cast<jclass>(env->NewGlobalRef(local));
  env->DeleteLocalRef(local);
  if (refs->manager_class == nullptr) return XvStatus::kJni;

  refs->ensure_mid = env->GetStaticMethodID(
      refs->manager_class, "ensureMasterKey", "(Ljava/lang/String;Z)V");
  refs->strongbox_mid = env->GetStaticMethodID(
      refs->manager_class, "isStrongBoxBacked", "(Ljava/lang/String;)Z");
  refs->wrap_mid = env->GetStaticMethodID(refs->manager_class, "wrapDek",
                                          "(Ljava/lang/String;Ljava/nio/ByteBuffer;)[B");
  refs->unwrap_mid = env->GetStaticMethodID(
      refs->manager_class, "unwrapDek", "(Ljava/lang/String;[B)[B");

  if (refs->ensure_mid == nullptr || refs->strongbox_mid == nullptr ||
      refs->wrap_mid == nullptr || refs->unwrap_mid == nullptr) {
    env->ExceptionClear();
    ReleaseKeystoreRefs(env, refs);
    return XvStatus::kJni;
  }
  return XvStatus::kOk;
}

void ReleaseKeystoreRefs(JNIEnv* env, JvmKeystoreRefs* refs) noexcept {
  if (env == nullptr || refs == nullptr) return;
  if (refs->manager_class != nullptr) {
    env->DeleteGlobalRef(refs->manager_class);
  }
  *refs = JvmKeystoreRefs{};
}

XvStatus KeystoreEnsureKey(JNIEnv* env, const JvmKeystoreRefs& refs,
                           const char* alias,
                           bool prefer_strongbox) noexcept {
  if (env == nullptr || alias == nullptr ||
      refs.manager_class == nullptr || refs.ensure_mid == nullptr) {
    return XvStatus::kBadArg;
  }
  jni::LocalFrame frame(env, 8);
  if (!frame.ok()) return XvStatus::kJni;

  jstring j_alias = env->NewStringUTF(alias);
  if (j_alias == nullptr) {
    if (env->ExceptionCheck()) env->ExceptionClear();
    return XvStatus::kNoMemory;
  }
  env->CallStaticVoidMethod(refs.manager_class, refs.ensure_mid, j_alias,
                            prefer_strongbox ? JNI_TRUE : JNI_FALSE);
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
    return XvStatus::kKeystore;
  }
  return XvStatus::kOk;
}

bool KeystoreIsStrongBoxBacked(JNIEnv* env, const JvmKeystoreRefs& refs,
                               const char* alias) noexcept {
  if (env == nullptr || alias == nullptr ||
      refs.manager_class == nullptr || refs.strongbox_mid == nullptr) {
    return false;
  }
  jni::LocalFrame frame(env, 8);
  if (!frame.ok()) return false;
  jstring j_alias = env->NewStringUTF(alias);
  if (j_alias == nullptr) {
    if (env->ExceptionCheck()) env->ExceptionClear();
    return false;
  }
  jboolean r = env->CallStaticBooleanMethod(refs.manager_class,
                                            refs.strongbox_mid, j_alias);
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
    return false;
  }
  return r == JNI_TRUE;
}

XvStatus KeystoreWrapDek(JNIEnv* env, const JvmKeystoreRefs& refs,
                         const char* alias, const SecureBuffer& dek,
                         SecureBuffer* out_wrapped) noexcept {
  if (env == nullptr || alias == nullptr || out_wrapped == nullptr ||
      refs.manager_class == nullptr || refs.wrap_mid == nullptr) {
    return XvStatus::kBadArg;
  }
  if (dek.size() != kAes256KeyLen || dek.data() == nullptr) {
    return XvStatus::kBadArg;
  }
  *out_wrapped = SecureBuffer{};
  jni::LocalFrame frame(env, 16);
  if (!frame.ok()) return XvStatus::kJni;

  jstring j_alias = env->NewStringUTF(alias);
  // DEK kopyasız taşınır: direct buffer native belleği sarar.
  jobject dek_buf = env->NewDirectByteBuffer(
      const_cast<uint8_t*>(dek.data()), static_cast<jlong>(dek.size()));
  if (j_alias == nullptr || dek_buf == nullptr) {
    if (env->ExceptionCheck()) env->ExceptionClear();
    return XvStatus::kNoMemory;
  }

  auto* wrapped_arr = static_cast<jbyteArray>(env->CallStaticObjectMethod(
      refs.manager_class, refs.wrap_mid, j_alias, dek_buf));
  if (wrapped_arr == nullptr || env->ExceptionCheck()) {
    env->ExceptionClear();
    return XvStatus::kKeystore;
  }
  jsize wlen = env->GetArrayLength(wrapped_arr);
  if (wlen <= 0 || wlen > 4096) {
    return XvStatus::kKeystore;
  }
  XvStatus st =
      SecureBuffer::Allocate(static_cast<size_t>(wlen), false, out_wrapped);
  if (st != XvStatus::kOk) return st;
  env->GetByteArrayRegion(wrapped_arr, 0, wlen,
                          reinterpret_cast<jbyte*>(out_wrapped->data()));
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
    *out_wrapped = SecureBuffer{};
    return XvStatus::kKeystore;
  }
  return XvStatus::kOk;
}

XvStatus KeystoreUnwrapDek(JNIEnv* env, const JvmKeystoreRefs& refs,
                           const char* alias, const uint8_t* wrapped,
                           size_t wrapped_len,
                           SecureBuffer* out_dek) noexcept {
  if (env == nullptr || alias == nullptr || out_dek == nullptr ||
      refs.manager_class == nullptr || refs.unwrap_mid == nullptr) {
    return XvStatus::kBadArg;
  }
  if (wrapped_len == 0 || wrapped_len > 4096 ||
      (wrapped_len > 0 && wrapped == nullptr)) {
    return XvStatus::kBadArg;
  }
  *out_dek = SecureBuffer{};
  jni::LocalFrame frame(env, 16);
  if (!frame.ok()) return XvStatus::kJni;

  jstring j_alias = env->NewStringUTF(alias);
  jbyteArray in_arr = env->NewByteArray(static_cast<jsize>(wrapped_len));
  if (j_alias == nullptr || in_arr == nullptr) {
    if (env->ExceptionCheck()) env->ExceptionClear();
    return XvStatus::kNoMemory;
  }
  env->SetByteArrayRegion(in_arr, 0, static_cast<jsize>(wrapped_len),
                          reinterpret_cast<const jbyte*>(wrapped));
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
    return XvStatus::kKeystore;
  }

  auto* dek_arr = static_cast<jbyteArray>(env->CallStaticObjectMethod(
      refs.manager_class, refs.unwrap_mid, j_alias, in_arr));
  if (dek_arr == nullptr || env->ExceptionCheck()) {
    env->ExceptionClear();
    return XvStatus::kKeystore;
  }
  jsize dlen = env->GetArrayLength(dek_arr);
  if (dlen != static_cast<jsize>(kAes256KeyLen)) {
    // Boyut uyuşmazlığı: Java dizisini yine de sıfırla (hijyen).
    // Tahsis başarısızsa sıfırlama atlanır (null SetByteArrayRegion = crash).
    if (dlen > 0) {
      SecureBuffer junk;
      if (SecureBuffer::Allocate(static_cast<size_t>(dlen), false, &junk) ==
          XvStatus::kOk) {
        env->SetByteArrayRegion(dek_arr, 0, dlen,
                                reinterpret_cast<const jbyte*>(junk.data()));
        env->ExceptionClear();
      }
    }
    return XvStatus::kKeystore;
  }

  // mlock ZORUNLU: 32 baytlık anahtar materyali swap'e düşmemelidir.
  XvStatus st =
      SecureBuffer::Allocate(kAes256KeyLen, /*lock_required=*/true, out_dek);
  if (st != XvStatus::kOk) return st;
  env->GetByteArrayRegion(dek_arr, 0, dlen,
                          reinterpret_cast<jbyte*>(out_dek->data()));
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
    *out_dek = SecureBuffer{};
    return XvStatus::kKeystore;
  }

  // Java tarafındaki DEK kopyasını SIFIRLA (maruziyet penceresini kapat).
  {
    uint8_t zeros[32] = {0};
    env->SetByteArrayRegion(dek_arr, 0, dlen,
                            reinterpret_cast<const jbyte*>(zeros));
    env->ExceptionClear();  // Sıfırlama arızası sonucu değiştirmez.
    SecureZero(zeros, sizeof(zeros));
  }
  return XvStatus::kOk;
}

}  // namespace xvault
