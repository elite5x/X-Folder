package com.xfolder.secure.vault.ota

/**
 * X-Vault OTA — doğrulanmış zarfın çözümlenmiş alanları.
 *
 * DİKKAT: Bu sınıfın birincil ctor'u JNI sözleşmesidir —
 * `jni_ota.cpp` buradaki SIRAYLA kurar:
 * `(String keyId, String target, Int pkg, Int minApp, Long size,
 *   ByteArray sha, Long issued, Int flags)V`.
 * Parametre SIRASINI/TİPLERİNİ değiştirmeyin (ProGuard keep'lidir).
 */
data class OtaManifestInfo(
    val keyId: String,
    val target: String,
    val packageVersion: Int,
    val minAppVersion: Int,
    val payloadSize: Long,
    val payloadSha256: ByteArray,
    val issuedAt: Long,
    val flags: Int,
) {
    companion object {
        const val FLAG_CRITICAL: Int = 0x01
    }

    val isCritical: Boolean get() = (flags and FLAG_CRITICAL) != 0

    fun sha256Hex(): String =
        payloadSha256.joinToString("") { "%02x".format(it) }

    // data class + ByteArray: içerik-tabanlı equals/hashCode şart.
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is OtaManifestInfo) return false
        return keyId == other.keyId &&
            target == other.target &&
            packageVersion == other.packageVersion &&
            minAppVersion == other.minAppVersion &&
            payloadSize == other.payloadSize &&
            com.xfolder.secure.vault.crypto.ConstantTime.equals(payloadSha256, other.payloadSha256) &&
            issuedAt == other.issuedAt &&
            flags == other.flags
    }

    override fun hashCode(): Int {
        var r = keyId.hashCode()
        r = 31 * r + target.hashCode()
        r = 31 * r + packageVersion
        r = 31 * r + minAppVersion
        r = 31 * r + payloadSize.hashCode()
        r = 31 * r + payloadSha256.contentHashCode()
        r = 31 * r + issuedAt.hashCode()
        r = 31 * r + flags
        return r
    }

    override fun toString(): String =
        "OtaManifestInfo(target=$target, pkg=$packageVersion, " +
            "minApp=$minAppVersion, size=$payloadSize, " +
            "sha=${sha256Hex().take(16)}…, key=$keyId, issued=$issuedAt, " +
            "critical=$isCritical)"
}
