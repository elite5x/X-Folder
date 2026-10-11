package com.xfolder.secure.vault.tamper

/**
 * X-Vault cihaz-bütünlüğü — Android Anahtar Attestation (AVB) bağlayıcı.
 *
 * Donanım-destekli "sağlam kanıt": TEE/StrongBox tarafından imzalanan anahtar
 * attestation zincirinin yaprağında gömülü RootOfTrust, cihazın GERÇEK AVB
 * (verified boot) durumunu ve bootloader kilidini verir. Bu değerler uygulama
 * katmanında sahtelenemez — yazılım tabanlı su/Magisk/KernelSU taramalarının
 * aksine (o bulgular YUMŞAK/yanıltıcı olabilir).
 *
 * Yerel ayrıştırıcı: `key_attestation.cpp` (host-testli, saf DER).
 */
object KeyAttestation {

    private val loaded: Boolean by lazy {
        try {
            System.loadLibrary("xvault")
            true
        } catch (_: UnsatisfiedLinkError) {
            false
        } catch (_: Exception) {
            false
        }
    }

    val isAvailable: Boolean get() = loaded

    /**
     * Attestation uzantı değerini (X.509 `getExtensionValue` çıktısı) ayrıştırır.
     * @return int[6] = {parsed, rootOfTrustPresent, verifiedBootState,
     *   deviceLocked, attestationSecurityLevel, keymasterSecurityLevel};
     *   kitaplık yoksa null.
     */
    external fun nativeParseKeyAttestation(der: ByteArray): IntArray?

    /** Güvenli sarmalayıcı: hazırsa ayrıştır, değilse null. */
    fun parse(der: ByteArray?): ParsedAttestation? {
        if (der == null || der.isEmpty() || !isAvailable) return null
        val r = try {
            nativeParseKeyAttestation(der) ?: return null
        } catch (_: UnsatisfiedLinkError) {
            return null
        } catch (_: Exception) {
            return null
        }
        if (r.size < 6) return null
        return ParsedAttestation(
            parsed = r[0] != 0,
            rootOfTrustPresent = r[1] != 0,
            verifiedBootState = r[2],
            deviceLocked = r[3],
            attestationSecurityLevel = r[4],
            keymasterSecurityLevel = r[5],
        )
    }
}

/** Attestation ayrıştırma sonucu (ham kodlar). */
data class ParsedAttestation(
    val parsed: Boolean,
    val rootOfTrustPresent: Boolean,
    val verifiedBootState: Int,
    val deviceLocked: Int,
    val attestationSecurityLevel: Int,
    val keymasterSecurityLevel: Int,
)

/**
 * AVB verified boot durumu (native `kBoot*` aynası).
 * Değerler Android Key Attestation `VerifiedBootState` ENUMERATED ile birebir.
 */
enum class VerifiedBootState(val code: Int, val label: String) {
    VERIFIED(0, "Verified (YEŞİL: bootloader kilitli, imza geçerli)"),
    SELF_SIGNED(1, "SelfSigned (SARI: kilitli ama test/kendi-imzalı anahtar)"),
    UNVERIFIED(2, "Unverified (TURUNCU: bootloader AÇIK / doğrulanamadı)"),
    FAILED(3, "Failed (KIRMIZI: doğrulama başarısız)"),
    UNKNOWN(-1, "Bilinmiyor (attestation yok/ayrıştırılamadı)");

    companion object {
        fun fromCode(code: Int): VerifiedBootState =
            entries.firstOrNull { it.code == code } ?: UNKNOWN
    }
}

/** Anahtarın donanım konumu (attestation güvenlik seviyesi). */
enum class AttestationSecurityLevel(val code: Int, val label: String) {
    SOFTWARE(0, "Software"),
    TRUSTED_ENVIRONMENT(1, "TEE (TrustedExecutionEnvironment)"),
    STRONGBOX(2, "StrongBox (ayrı güvenli çip)"),
    UNKNOWN(-1, "Bilinmiyor");

    companion object {
        fun fromCode(code: Int): AttestationSecurityLevel =
            entries.firstOrNull { it.code == code } ?: UNKNOWN
    }
}

/**
 * Donanım-destekli boot bütünlüğü kanıtı (kullanıcıya/UI'a gösterilir).
 *
 * @param state AVB verified boot durumu.
 * @param deviceLocked bootloader kilitli mi (true/false/null=bilinmiyor).
 * @param securityLevel anahtarın donanım konumu.
 * @param attested true ise RootOfTrust gerçekten okundu (kanıt GEÇERLİ).
 * @param detail teşhis metni.
 */
data class BootIntegrity(
    val state: VerifiedBootState,
    val deviceLocked: Boolean?,
    val securityLevel: AttestationSecurityLevel,
    val attested: Boolean,
    val detail: String,
) {
    /**
     * Donanım kanıtı AÇIKÇA kurcalanmış boot'u gösteriyor mu?
     * Yalnızca attested=true iken anlamlıdır (aksi hâlde "kanıt yok").
     */
    val showsTamperedBoot: Boolean
        get() = attested &&
            (state == VerifiedBootState.UNVERIFIED || state == VerifiedBootState.FAILED)

    companion object {
        fun unavailable(reason: String) = BootIntegrity(
            state = VerifiedBootState.UNKNOWN,
            deviceLocked = null,
            securityLevel = AttestationSecurityLevel.UNKNOWN,
            attested = false,
            detail = reason,
        )
    }
}
