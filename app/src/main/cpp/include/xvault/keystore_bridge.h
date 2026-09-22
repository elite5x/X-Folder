// ═══════════════════════════════════════════════════════════════════════════
//  X-Vault · Modül 1
//  Dosya: app/src/main/cpp/include/xvault/keystore_bridge.h
//
//  JNI köprüsü — donanımsal anahtar yönetimi.
//
//  MİMARİ GERÇEK (bilinçli tasarım kararı):
//  StrongBox/TEE destekli KeyStore anahtarları "non-extractable"dır; ham
//  anahtar materyali C++'ya alınamaz — bu bir kısıt değil, GÜVENLİK
//  ÖZELLİĞİDİR. Bu yüzden envelope encryption uygulanır:
//
//    KEK (KeyStore, donanım): AES-256-GCM, cihazdan asla çıkmaz.
//    DEK (dosya başına): C++'da getrandom() ile üretilir, mlock'lu RAM'de
//         yaşar, iş bitince sıfırlanır. KEK ile wrap'lenerek blob'a gömülür.
//
//  JNI sınırından geçenler:
//    → wrap:   DEK yalnızca DirectByteBuffer olarak taşınır (kopyasız,
//              native bellek). Java tarafı okuyup anında sıfırlar.
//    → unwrap: Java'dan dönen byte[] C++'ya kopyalanır kopyalanmaz Java
//              dizisi sıfırlanır. Kısa ömürlü pencere, izole :xfolder_crypto
//              sürecinde gerçekleşir.
//  Dosya PLAINTEXT'i hiçbir koşulda JNI sınırını geçmez.
// ═══════════════════════════════════════════════════════════════════════════
#pragma once

#include <cstddef>
#include <cstdint>
#include <jni.h>

#include "xvault/secure_mem.h"
#include "xvault/status.h"

namespace xvault {

// KeystoreManager KD (Kotlin) sınıf adı (JNI dahili formu).
inline constexpr const char* kKeystoreManagerClass =
    "com/xfolder/secure/vault/crypto/KeystoreManager";

// JNI_OnLoad sırasında önbelleğe alınan sınıf/metot referansları.
struct JvmKeystoreRefs {
  jclass manager_class = nullptr;    // global ref
  jmethodID wrap_mid = nullptr;      // wrapDek(String, ByteBuffer): byte[]
  jmethodID unwrap_mid = nullptr;    // unwrapDek(String, byte[]): byte[]
  jmethodID ensure_mid = nullptr;    // ensureMasterKey(String, boolean): void
  jmethodID strongbox_mid = nullptr;  // isStrongBoxBacked(String): boolean
};

XvStatus CacheKeystoreRefs(JNIEnv* env, JvmKeystoreRefs* refs) noexcept;
void ReleaseKeystoreRefs(JNIEnv* env, JvmKeystoreRefs* refs) noexcept;

// KEK'in mevcut olduğundan emin olur (yoksa üretir). prefer_strongbox=true
// ise StrongBox dener, yoksa TEE'ye düşer.
XvStatus KeystoreEnsureKey(JNIEnv* env, const JvmKeystoreRefs& refs,
                           const char* alias, bool prefer_strongbox) noexcept;

bool KeystoreIsStrongBoxBacked(JNIEnv* env, const JvmKeystoreRefs& refs,
                               const char* alias) noexcept;

// DEK'i KEK ile wrap'ler. Çıktı: IV(12) || CT || TAG(16).
XvStatus KeystoreWrapDek(JNIEnv* env, const JvmKeystoreRefs& refs,
                         const char* alias, const SecureBuffer& dek,
                         SecureBuffer* out_wrapped) noexcept;

// Sarmalanmış DEK'i çözer. Çıktı mlock'lu 32 baytlık anahtardır.
XvStatus KeystoreUnwrapDek(JNIEnv* env, const JvmKeystoreRefs& refs,
                           const char* alias, const uint8_t* wrapped,
                           size_t wrapped_len, SecureBuffer* out_dek) noexcept;

}  // namespace xvault
