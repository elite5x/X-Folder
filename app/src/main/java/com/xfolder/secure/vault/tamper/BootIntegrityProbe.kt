package com.xfolder.secure.vault.tamper

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import javax.inject.Inject
import javax.inject.Singleton

/**
 * X-Vault cihaz-bütünlüğü — donanım-destekli boot kanıtı (AVB) ölçümü.
 *
 * Bir EC anahtarını Android Keystore'da attestation-meydanmazı (challenge) ile
 * üretir; TEE/StrongBox imzalı attestation zincirinin yaprağından GERÇEK AVB
 * (verified boot) durumunu ve bootloader kilidini okur. Yazılım taramalarının
 * aksine bu kanıt sahtelenemez.
 *
 * TAMAMEN güvenli (fail-safe): her adım runCatching ile sarılıdır; attestation
 * desteklenmiyorsa ya da kitaplık yoksa [BootIntegrity.unavailable] döner —
 * ASLA fırlatmaz, ASLA kasayı bu kanıt tek başına kilitler/bozmaz.
 *
 * ÖNEMLİ (doğrulama): Bu ölçüm yalnızca gerçek cihazda anlamlıdır; emülatörde
 * attestation yoktur (UNKNOWN döner). Play Integrity ve Knox eFuse kanıtları
 * ayrı entegrasyonlardır (aşağıdaki notlara bakınız).
 */
@Singleton
class BootIntegrityProbe @Inject constructor() {
    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "xfolder_boot_attestation_v1"
        private const val CHALLENGE_BYTES = 16
        /** Android Key Attestation uzantısı OID'si. */
        private const val ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17"
    }

    /** Önbelleğe alınmamış tek ölçüm (her çağrıda yeni meydan okuma). */
    fun probe(): BootIntegrity {
        if (!KeyAttestation.isAvailable) {
            return BootIntegrity.unavailable("yerel ayrıştırıcı yok (libxvault)")
        }
        return runCatching {
            val challenge = ByteArray(CHALLENGE_BYTES).also { SecureRandom().nextBytes(it) }
            val leaf = generateAttestedLeaf(challenge)
                ?: return@runCatching BootIntegrity.unavailable("attestation zinciri alınamadı")
            val ext = leaf.getExtensionValue(ATTESTATION_OID)
                ?: return@runCatching BootIntegrity.unavailable("attestation uzantısı yok")
            val parsed = KeyAttestation.parse(ext)
                ?: return@runCatching BootIntegrity.unavailable("attestation ayrıştırılamadı")
            interpret(parsed)
        }.getOrElse { t ->
            BootIntegrity.unavailable("attestation hatası: ${t.javaClass.simpleName}")
        }
    }

    private fun interpret(p: ParsedAttestation): BootIntegrity {
        val state = VerifiedBootState.fromCode(p.verifiedBootState)
        val locked = when (p.deviceLocked) {
            1 -> true
            0 -> false
            else -> null
        }
        val sec = AttestationSecurityLevel.fromCode(
            if (p.attestationSecurityLevel != -1) p.attestationSecurityLevel
            else p.keymasterSecurityLevel,
        )
        if (!p.rootOfTrustPresent) {
            return BootIntegrity(
                state = VerifiedBootState.UNKNOWN,
                deviceLocked = locked,
                securityLevel = sec,
                attested = false,
                detail = "attestation var ama RootOfTrust bulunamadı (yazılım-seviyesi olabilir)",
            )
        }
        val detail = buildString {
            append("AVB=").append(state.label)
            append("; bootloader=").append(locked?.let { if (it) "kilitli" else "AÇIK" } ?: "bilinmiyor")
            append("; anahtar=").append(sec.label)
        }
        return BootIntegrity(
            state = state,
            deviceLocked = locked,
            securityLevel = sec,
            attested = true,
            detail = detail,
        )
    }

    /** Attestation-meydanmazı ile imzalı EC anahtar üretir; yaprağı döner. */
    private fun generateAttestedLeaf(challenge: ByteArray): X509Certificate? = runCatching {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        runCatching { keyStore.deleteEntry(KEY_ALIAS) }  // taze meydan okuma

        val base = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN,
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setAttestationChallenge(challenge)

        // Önce StrongBox dene; yoksa TEE'ye düş (ikisi de attestation verir).
        val generator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE,
        )
        val strongBoxOk = runCatching {
            generator.initialize(base.setIsStrongBoxBacked(true).build())
            generator.generateKeyPair()
            true
        }.getOrDefault(false)
        if (!strongBoxOk) {
            generator.initialize(base.build())
            generator.generateKeyPair()
        }

        val chain = keyStore.getCertificateChain(KEY_ALIAS)
        chain?.firstOrNull() as? X509Certificate
    }.getOrNull()

    /** Ölçüm sonrası geçici anahtarı temizler (kasa anahtarı DEĞİL). */
    fun clearProbeKey() {
        runCatching {
            val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
            keyStore.deleteEntry(KEY_ALIAS)
        }
    }
}
