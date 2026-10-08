// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 1 — jni_vault.cpp
//  JNI giriş noktası: com.xfolder.secure.vault.crypto.NativeVault
//
//  Sözleşme:
//   - nativeInit(Z)I                       → XvStatus int
//   - nativeEncryptToBlob(ByteBuffer, String)[B  → XVF1 blob / null+exception
//   - nativeDecryptToMemfd(byte[], String, Z)I   → fd ≥ 0 / negatif -status
//   - nativeCloseFd(I)I                    → XvStatus int
//   - nativeSealFd(I)I                     → XvStatus int
//   - nativeVersion()String                → sürüm metni
//   - nativeMaxPlainBytes()J               → RAM limiti
//
//  Kayıt stratejisi (Android class-loader tuzağına karşı):
//   - JNI_OnLoad içinde FindClass YAPILMAZ (system loader app sınıfını
//     göremez → UnsatisfiedLinkError olurdu).
//   - nativeInit, JNI isim-kuralıyla (Java_..._nativeInit) çözümlenir ve ilk
//     çağrıda GetObjectClass(thiz) üzerinden RegisterNatives + ref önbelleği
//     yapar (thread-safe, call_once). Kotlin her zaman önce nativeInit
//     çağırır (VaultCrypto.ensureInitialized) → self-bootstrap.
//  Hata yolunda HEM VaultException fırlatılır HEM hata kodu döndürülür.
// ═══════════════════════════════════════════════════════════════════════════
#include <jni.h>

#include <android/log.h>
#include <mutex>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>

#include "xvault/aes_gcm.h"
#include "xvault/jni_utils.h"
#include "xvault/keystore_bridge.h"
#include "xvault/memfd_ramfile.h"
#include "xvault/secure_mem.h"
#include "xvault/ct_compare.h"
#include "xvault/status.h"
#include "xvault/xvf_format.h"

#ifndef XV_USE_BORINGSSL
#define XV_USE_BORINGSSL 0
#endif

namespace xvault {
namespace {

constexpr const char* kLogTag = "XVault";
// NOT: NativeVault sınıf adı yalnızca dosya sonundaki JNI isim-kuralı
// fonksiyonunda (Java_com_xfolder_...) geçer; FindClass kullanılmaz.

JavaVM* g_vm = nullptr;
JvmKeystoreRefs g_ks_refs;
bool g_ks_ready = false;
std::once_flag g_register_once;
XvStatus g_register_status = XvStatus::kJni;  // call_once ile atanır.

// İleri bildirim (tanım kMethods dizisinden sonradır).
XvStatus EnsureRegistered(JNIEnv* env, jobject thiz);

// ───────────────────────── nativeInit ─────────────────────────
// NOT: Bu fonksiyon JNI isim-kuralıyla da dışa açılır
// (Java_com_xfolder_secure_vault_crypto_NativeVault_nativeInit) —
// dosya sonundaki bootstrap sarmalayıcıya bakın.
jint NativeInit(JNIEnv* env, jobject thiz, jboolean disable_dump) {
  // 0) Self-bootstrap: ilk çağrıda RegisterNatives + ref önbelleği.
  XvStatus st = EnsureRegistered(env, thiz);
  if (st != XvStatus::kOk) {
    jni::ThrowVaultException(env, st, "jni registration");
    return ToInt(st);
  }
  // Anti-dump temeli (Modül 4'te genişleyecek): bellek dökümü + attach'i zorlaştır.
  if (disable_dump == JNI_TRUE) {
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0) {
      __android_log_print(ANDROID_LOG_WARN, kLogTag,
                          "PR_SET_DUMPABLE(0) failed; continuing");
    }
  }
  st = CryptoBackendInit(g_vm);
  if (st != XvStatus::kOk) {
    jni::ThrowVaultException(env, st, "crypto backend init");
    return ToInt(st);
  }
  return ToInt(XvStatus::kOk);
}

// ─────────────────── nativeEncryptToBlob ───────────────────
// Girdi: direct ByteBuffer (plaintext), keyAlias.
// Çıktı: XVF1 blob (jbyteArray). Hata: null + VaultException.
jbyteArray NativeEncryptToBlob(JNIEnv* env, jobject /*thiz*/,
                               jobject plain_buf, jstring j_alias) {
  if (plain_buf == nullptr || j_alias == nullptr) {
    jni::ThrowVaultException(env, XvStatus::kBadArg, "null arg");
    return nullptr;
  }
  uint8_t* pt = nullptr;
  size_t pt_len = 0;
  XvStatus st = jni::GetDirectBuffer(env, plain_buf, 0, &pt, &pt_len);
  if (st != XvStatus::kOk) {
    jni::ThrowVaultException(env, st, "plain must be a direct ByteBuffer");
    return nullptr;
  }
  if (pt_len > kMaxPlainBytes) {
    jni::ThrowVaultException(env, XvStatus::kTooLarge, "plain too large");
    return nullptr;
  }
  jni::UtfChars alias(env, j_alias);
  if (!alias.ok()) {
    jni::ThrowVaultException(env, XvStatus::kJni, "alias utf");
    return nullptr;
  }
  const size_t alias_len = strlen(alias.get());
  if (alias_len == 0 || alias_len > kXvfMaxAliasLen) {
    jni::ThrowVaultException(env, XvStatus::kBadArg, "alias length");
    return nullptr;
  }

  // 1) KEK hazırla (yoksa üret: StrongBox → TEE sırasıyla).
  st = KeystoreEnsureKey(env, g_ks_refs, alias.get(),
                         /*prefer_strongbox=*/true);
  if (st != XvStatus::kOk) {
    jni::ThrowVaultException(env, st, "ensure key");
    return nullptr;
  }
  const bool strongbox =
      KeystoreIsStrongBoxBacked(env, g_ks_refs, alias.get());

  // 2) DEK üret (mlock ZORUNLU) + payload IV üret.
  SecureBuffer dek;
  st = SecureBuffer::Allocate(kAes256KeyLen, /*lock_required=*/true, &dek);
  if (st != XvStatus::kOk) {
    jni::ThrowVaultException(env, st, "dek alloc");
    return nullptr;
  }
  st = GenerateRandomBytes(dek.data(), dek.size());
  if (st != XvStatus::kOk) {
    jni::ThrowVaultException(env, st, "dek random");
    return nullptr;
  }
  uint8_t payload_iv[kGcmIvLen];
  st = GenerateRandomBytes(payload_iv, sizeof(payload_iv));
  if (st != XvStatus::kOk) {
    SecureZero(payload_iv, sizeof(payload_iv));
    jni::ThrowVaultException(env, st, "iv random");
    return nullptr;
  }

  // 3) Yükü DEK ile şifrele (tamamen native bellek).
  SecureBuffer ct;
  st = SecureBuffer::Allocate(pt_len, /*lock_required=*/false, &ct);
  if (st != XvStatus::kOk) {
    SecureZero(payload_iv, sizeof(payload_iv));
    jni::ThrowVaultException(env, st, "ct alloc");
    return nullptr;
  }
  uint8_t tag[kGcmTagLen];
  st = Aes256GcmEncrypt(dek.data(), payload_iv, pt, pt_len, ct.data(), tag);
  if (st != XvStatus::kOk) {
    SecureZero(payload_iv, sizeof(payload_iv));
    SecureZero(tag, sizeof(tag));
    jni::ThrowVaultException(env, st, "payload encrypt");
    return nullptr;
  }

  // 4) DEK'i KEK ile wrap'le.
  SecureBuffer wrapped;
  st = KeystoreWrapDek(env, g_ks_refs, alias.get(), dek, &wrapped);
  if (st != XvStatus::kOk) {
    SecureZero(payload_iv, sizeof(payload_iv));
    SecureZero(tag, sizeof(tag));
    jni::ThrowVaultException(env, st, "wrap dek");
    return nullptr;
  }
  if (wrapped.size() != kXvfWrappedDekLen) {
    SecureZero(payload_iv, sizeof(payload_iv));
    SecureZero(tag, sizeof(tag));
    jni::ThrowVaultException(env, XvStatus::kKeystore,
                             "unexpected wrapped-dek length");
    return nullptr;
  }

  // 5) XVF1 serileştir — doğrudan Java dizisine (tek kopya).
  size_t total = 0;
  st = XvfSerializedSize(alias_len, static_cast<uint64_t>(pt_len), &total);
  if (st != XvStatus::kOk) {
    SecureZero(payload_iv, sizeof(payload_iv));
    SecureZero(tag, sizeof(tag));
    jni::ThrowVaultException(env, st, "size calc");
    return nullptr;
  }
  jbyteArray out = env->NewByteArray(static_cast<jsize>(total));
  if (out == nullptr) {
    if (env->ExceptionCheck()) env->ExceptionClear();
    SecureZero(payload_iv, sizeof(payload_iv));
    SecureZero(tag, sizeof(tag));
    jni::ThrowVaultException(env, XvStatus::kNoMemory, "blob alloc");
    return nullptr;
  }
  // PrimitiveArrayCritical: içinde JNI çağrısı YOK, saf memcpy.
  jboolean is_copy = JNI_FALSE;
  jbyte* dst = static_cast<jbyte*>(
      env->GetPrimitiveArrayCritical(out, &is_copy));
  if (dst == nullptr) {
    if (env->ExceptionCheck()) env->ExceptionClear();
    SecureZero(payload_iv, sizeof(payload_iv));
    SecureZero(tag, sizeof(tag));
    jni::ThrowVaultException(env, XvStatus::kJni, "critical");
    return nullptr;
  }
  const uint16_t flags = static_cast<uint16_t>(
      (strongbox ? kXvfFlagStrongBox : 0) | kXvfFlagSealRo);
  st = XvfSerialize(flags, reinterpret_cast<const uint8_t*>(alias.get()),
                    alias_len, wrapped.data(), wrapped.size(), payload_iv,
                    static_cast<uint64_t>(pt_len), ct.data(), tag,
                    reinterpret_cast<uint8_t*>(dst), total);
  env->ReleasePrimitiveArrayCritical(out, dst, 0);

  SecureZero(payload_iv, sizeof(payload_iv));
  SecureZero(tag, sizeof(tag));
  // dek / ct / wrapped: kapsam sonunda otomatik sıfırlanır (RAII).

  if (st != XvStatus::kOk) {
    jni::ThrowVaultException(env, st, "serialize");
    return nullptr;
  }
  return out;
}

// ─────────────────── nativeDecryptToMemfd ───────────────────
// Girdi: XVF1 blob, keyAlias, sealReadOnly.
// Çıktı: memfd FD (≥0). Hata: negatif -status + VaultException.
jint NativeDecryptToMemfd(JNIEnv* env, jobject /*thiz*/, jbyteArray j_blob,
                          jstring j_alias, jboolean seal_ro) {
  auto fail = [&](XvStatus s, const char* detail) -> jint {
    jni::ThrowVaultException(env, s, detail);
    return static_cast<jint>(-ToInt(s));
  };
  if (j_blob == nullptr || j_alias == nullptr) {
    return fail(XvStatus::kBadArg, "null arg");
  }
  jni::UtfChars alias(env, j_alias);
  if (!alias.ok()) return fail(XvStatus::kJni, "alias utf");

  jsize blob_len = env->GetArrayLength(j_blob);
  if (blob_len <= 0) return fail(XvStatus::kMalformed, "empty blob");

  SecureBuffer blob;
  XvStatus st = SecureBuffer::Allocate(static_cast<size_t>(blob_len),
                                       /*lock_required=*/false, &blob);
  if (st != XvStatus::kOk) return fail(st, "blob alloc");
  env->GetByteArrayRegion(j_blob, 0, blob_len,
                          reinterpret_cast<jbyte*>(blob.data()));
  if (env->ExceptionCheck()) {
    env->ExceptionClear();
    return fail(XvStatus::kJni, "blob copy");
  }

  // 1) Parse + katı doğrulama.
  XvfLayout layout;
  st = XvfParse(blob.data(), blob.size(), &layout);
  if (st != XvStatus::kOk) return fail(st, "parse");

  // 2) Alias confusion engelleme: istenen alias blob'dakiyle eşleşmeli.
  const size_t want_len = strlen(alias.get());
  if (want_len != layout.alias_len ||
      !xvault::CtEqual(alias.get(), layout.alias, want_len)) {
    return fail(XvStatus::kBadArg, "key alias mismatch");
  }
  if (layout.plain_len > kMaxPlainBytes) {
    return fail(XvStatus::kTooLarge, "plain too large");
  }

  // 3) KEK hazırla + DEK'i çöz (mlock'lu).
  st = KeystoreEnsureKey(env, g_ks_refs, alias.get(),
                         /*prefer_strongbox=*/true);
  if (st != XvStatus::kOk) return fail(st, "ensure key");
  SecureBuffer dek;
  st = KeystoreUnwrapDek(env, g_ks_refs, alias.get(), layout.wrapped_dek,
                         layout.wrapped_dek_len, &dek);
  if (st != XvStatus::kOk) return fail(st, "unwrap dek");

  // 4) Yükü çöz (etiket doğrulanır; arızada kAuthTag).
  const size_t pt_len = static_cast<size_t>(layout.plain_len);
  SecureBuffer pt;
  st = SecureBuffer::Allocate(pt_len, /*lock_required=*/false, &pt);
  if (st != XvStatus::kOk) return fail(st, "pt alloc");
  st = Aes256GcmDecrypt(dek.data(), layout.payload_iv, layout.payload_ct,
                        pt_len, layout.payload_tag, pt.data());
  if (st != XvStatus::kOk) return fail(st, "payload decrypt");

  // 5) RAM dosyasına yaz (diske ASLA değmez).
  RamFileOptions opt;
  opt.name = "xvault-doc";
  opt.seal_read_only = false;  // Seal aşağıda bilinçli uygulanır.
  UniqueFd fd;
  st = RamFileCreate(opt, &fd);
  if (st != XvStatus::kOk) return fail(st, "memfd create");
  st = RamFileWriteAll(fd.get(), pt.data(), pt.size());
  if (st != XvStatus::kOk) return fail(st, "memfd write");

  // 6) Seal: çağıran istediyse VEYA blob önerdiyse ZORUNLU uygula.
  const bool must_seal =
      (seal_ro == JNI_TRUE) || ((layout.flags & kXvfFlagSealRo) != 0);
  if (must_seal) {
    st = RamFileSealReadOnly(fd.get());
    if (st != XvStatus::kOk) return fail(st, "memfd seal");
  }

  // 7) Boyut doğrulaması (yazım bütünlüğü).
  uint64_t actual = 0;
  st = RamFileGetSize(fd.get(), &actual);
  if (st != XvStatus::kOk || actual != layout.plain_len) {
    return fail(XvStatus::kIo, "size verify");
  }

  // dek / pt / blob: kapsam sonunda otomatik sıfırlanır (RAII).
  // FD sahipliği Kotlin'e geçer (ParcelFileDescriptor.adoptFd).
  return static_cast<jint>(fd.Release());
}

jint NativeCloseFd(JNIEnv* env, jobject /*thiz*/, jint fd) {
  if (fd < 0) {
    jni::ThrowVaultException(env, XvStatus::kBadArg, "negative fd");
    return ToInt(XvStatus::kBadArg);
  }
  UniqueFd tmp(fd);  // Kapsam sonunda kapatır.
  (void)tmp;
  return ToInt(XvStatus::kOk);
}

jint NativeSealFd(JNIEnv* env, jobject /*thiz*/, jint fd) {
  XvStatus st = RamFileSealReadOnly(fd);
  if (st != XvStatus::kOk) {
    jni::ThrowVaultException(env, st, "seal");
  }
  return ToInt(st);
}

jstring NativeVersion(JNIEnv* env, jobject /*thiz*/) {
#if XV_USE_BORINGSSL
  const char* backend = "boringssl";
#else
  const char* backend = "jni-cipher-fallback";
#endif
  char buf[96];
  snprintf(buf, sizeof(buf), "xvault/1.0.0-mod1 (aes-gcm:%s; minsdk:26)",
           backend);
  return env->NewStringUTF(buf);
}

jlong NativeMaxPlainBytes(JNIEnv* /*env*/, jobject /*thiz*/) {
  return static_cast<jlong>(kMaxPlainBytes);
}

const JNINativeMethod kMethods[] = {
    {"nativeInit", "(Z)I", reinterpret_cast<void*>(NativeInit)},
    {"nativeEncryptToBlob", "(Ljava/nio/ByteBuffer;Ljava/lang/String;)[B",
     reinterpret_cast<void*>(NativeEncryptToBlob)},
    {"nativeDecryptToMemfd", "([BLjava/lang/String;Z)I",
     reinterpret_cast<void*>(NativeDecryptToMemfd)},
    {"nativeCloseFd", "(I)I", reinterpret_cast<void*>(NativeCloseFd)},
    {"nativeSealFd", "(I)I", reinterpret_cast<void*>(NativeSealFd)},
    {"nativeVersion", "()Ljava/lang/String;",
     reinterpret_cast<void*>(NativeVersion)},
    {"nativeMaxPlainBytes", "()J",
     reinterpret_cast<void*>(NativeMaxPlainBytes)},
};

// Thread-safe tek-seferlik kayıt. Çağıran iş parçacığı (thiz üzerinden
// doğru app ClassLoader) kullanılır — JNI_OnLoad'da FindClass YASAK.
XvStatus EnsureRegistered(JNIEnv* env, jobject thiz) {
  std::call_once(g_register_once, [env, thiz]() {
    if (env == nullptr || thiz == nullptr) {
      g_register_status = XvStatus::kBadArg;
      return;
    }
    jclass cls = env->GetObjectClass(thiz);
    if (cls == nullptr || env->ExceptionCheck()) {
      env->ExceptionClear();
      g_register_status = XvStatus::kJni;
      return;
    }
    const int n =
        static_cast<int>(sizeof(kMethods) / sizeof(kMethods[0]));
    if (env->RegisterNatives(cls, kMethods, n) != 0) {
      env->ExceptionClear();
      env->DeleteLocalRef(cls);
      g_register_status = XvStatus::kJni;
      return;
    }
    env->DeleteLocalRef(cls);
    g_register_status = CacheKeystoreRefs(env, &g_ks_refs);
    g_ks_ready = (g_register_status == XvStatus::kOk);
    // CacheKeystoreRefs hata yolunda istisnaları kendisi temizler.
  });
  return g_register_status;
}

}  // namespace
}  // namespace xvault

// ═══════════════════════════════════════════════════════════════
// JNI_OnLoad — SADECE JavaVM saklanır. FindClass/RegisterNatives
// BURADA YAPILMAZ (class-loader tuzağı); nativeInit self-bootstrap
// ile kaydı üstlenir.
// ═══════════════════════════════════════════════════════════════
JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM* vm, void* /*reserved*/) {
  if (vm == nullptr) return JNI_ERR;
  xvault::g_vm = vm;
  __android_log_print(ANDROID_LOG_INFO, "XVault",
                      "libxvault loaded (backend=%s)",
#if XV_USE_BORINGSSL
                      "boringssl"
#else
                      "jni-cipher-fallback"
#endif
  );
  return JNI_VERSION_1_6;
}

// ═══════════════════════════════════════════════════════════════
// Bootstrap: JNI isim-kuralıyla çözümlenir (kayıt gerektirmez).
// JNIEXPORT → -fvisibility=hidden derlemesinde de görünür kalır.
// ═══════════════════════════════════════════════════════════════
extern "C" JNIEXPORT jint JNICALL
    Java_com_xfolder_secure_vault_crypto_NativeVault_nativeInit(
        JNIEnv* env, jobject thiz, jboolean disable_dump) {
  return xvault::NativeInit(env, thiz, disable_dump);
}

JNIEXPORT void JNICALL JNI_OnUnload(JavaVM* vm, void* /*reserved*/) {
  if (vm == nullptr) return;
  JNIEnv* env = nullptr;
  if (vm->GetEnv(reinterpret_cast<void**>(&env), JNI_VERSION_1_6) != JNI_OK ||
      env == nullptr) {
    return;
  }
  xvault::ReleaseKeystoreRefs(env, &xvault::g_ks_refs);
  xvault::g_ks_ready = false;
  xvault::g_vm = nullptr;
}
