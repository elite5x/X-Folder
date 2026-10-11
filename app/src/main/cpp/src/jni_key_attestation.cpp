// X-Vault · Cihaz-bütünlüğü — Key Attestation JNI bağlantısı.
// Saf ayrıştırıcı (key_attestation.cpp) üzerinde ince JNI sarmalayıcı; ayrı
// tutulması ayrıştırıcının host'ta bağımsız test edilebilir kalmasını sağlar.
#include "xvault/key_attestation.h"

#include <jni.h>
#include <cstdint>
#include <vector>

namespace {
// Attestation uzantı değeri (KeyDescription) küçüktür; makul tavan.
constexpr jsize kMaxDerBytes = 128 * 1024;
}  // namespace

extern "C" {

// com.xfolder.secure.vault.tamper.KeyAttestation.nativeParseKeyAttestation
// @return int[6] = {parsed, rootOfTrustPresent, verifiedBootState,
//                   deviceLocked, attestationSecurityLevel, keymasterSecurityLevel}
JNIEXPORT jintArray JNICALL
Java_com_xfolder_secure_vault_tamper_KeyAttestation_nativeParseKeyAttestation(
    JNIEnv* env, jobject, jbyteArray derArr) {
  jint out[6] = {0, 0, static_cast<jint>(xvault::kBootUnknown), -1,
                 static_cast<jint>(xvault::kSecUnknown),
                 static_cast<jint>(xvault::kSecUnknown)};
  if (env != nullptr && derArr != nullptr) {
    const jsize len = env->GetArrayLength(derArr);
    if (len > 0 && len <= kMaxDerBytes) {
      // Çatallanan-çocuk yolu değil (olağan JNI çağrısı); sabit yığın tampon.
      std::vector<uint8_t> buf(static_cast<size_t>(len));
      env->GetByteArrayRegion(derArr, 0, len,
                              reinterpret_cast<jbyte*>(buf.data()));
      const xvault::KeyAttestationInfo info =
          xvault::ParseKeyAttestationExtension(buf.data(), buf.size());
      out[0] = info.parsed ? 1 : 0;
      out[1] = info.rootOfTrustPresent ? 1 : 0;
      out[2] = info.verifiedBootState;
      out[3] = info.deviceLocked;
      out[4] = info.attestationSecurityLevel;
      out[5] = info.keymasterSecurityLevel;
    }
  }
  jintArray result = env->NewIntArray(6);
  if (result != nullptr) {
    env->SetIntArrayRegion(result, 0, 6, out);
  }
  return result;
}

}  // extern "C"
