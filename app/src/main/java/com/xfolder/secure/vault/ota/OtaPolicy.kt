package com.xfolder.secure.vault.ota

/**
 * X-Vault OTA — saf (Android'siz, JVM-test edilebilir) politika kararları.
 *
 * Dondurma/geri sarma (indeks monotonluğu), tazelik, mimari eşleme ve
 * "yalnız daha yeni" kuralları burada; OtaManager yalnızca G/Ç yapar.
 */
object OtaPolicy {

    /** İndeks zamanı cihaz saatinden en fazla bu kadar ileride olabilir. */
    const val MAX_FUTURE_SKEW_SEC: Long = 24L * 3600L

    /** Bundan eski indeks reddedilir (kayıt yokken dondurma penceresini daraltır). */
    const val MAX_INDEX_AGE_SEC: Long = 365L * 24L * 3600L

    /**
     * Dondurma / geri sarma / tazelik.
     *  - seq < kayıtlı seq → ROLLBACK (eski indeks tekrar oynatılıyor).
     *  - issuedAt > now + skew → MANIFEST_FUTURE.
     *  - now − issuedAt > yaş sınırı → MANIFEST_STALE.
     * seq == kayıtlı: kabul (aynı indeksin yeniden denetimi).
     */
    @Throws(OtaException::class)
    fun checkIndexFreshness(index: OtaIndex, storedSeq: Long, nowEpochSec: Long) {
        if (index.seq < storedSeq) {
            throw OtaException(
                OtaStatus.ROLLBACK,
                "indeks geri sarma: seq=${index.seq} < kayıtlı=$storedSeq",
            )
        }
        if (index.issuedAt > nowEpochSec + MAX_FUTURE_SKEW_SEC) {
            throw OtaException(OtaStatus.MANIFEST_FUTURE, "indeks gelecekte: ${index.issuedAt}")
        }
        if (nowEpochSec - index.issuedAt > MAX_INDEX_AGE_SEC) {
            throw OtaException(OtaStatus.MANIFEST_STALE, "indeks bayat: ${index.issuedAt}")
        }
    }

    /** Uygulama kararı: yalnız DAHA YENİ sürüm (düşürme ve yeniden kurulum yok). */
    fun appUpdate(index: OtaIndex, currentVersionCode: Int): OtaAppUpdate? {
        val a = index.app
        if (a.versionCode <= currentVersionCode) return null
        return OtaAppUpdate(
            versionName = a.versionName,
            versionCode = a.versionCode,
            apkUrl = a.apkUrl,
            apkSha256Hex = a.apkSha256Hex,
            apkSize = a.apkSize,
        )
    }

    /** ABI → hedef soneki. Alpine minirootfs hedefleri "-<arch>" ile biter. */
    fun archSuffix(abi: String?): String? = when (abi) {
        "arm64-v8a" -> "aarch64"
        "armeabi-v7a" -> "armv7"
        "x86_64" -> "x86_64"
        else -> null
    }

    /**
     * Payload kararı: cihaz mimarisine uyan, kurulu sürümden DAHA YENİ ve bu
     * uygulama sürümüyle uyumlu (min_app_version ≤ appVersionCode) hedefler.
     */
    fun payloadUpdates(
        index: OtaIndex,
        abi: String?,
        appVersionCode: Int,
        installedVersion: (String) -> Int,
    ): List<OtaPayloadUpdate> {
        val suffix = archSuffix(abi) ?: return emptyList()
        return index.payloads
            .filter { it.target.endsWith("-$suffix") }
            .mapNotNull { p ->
                when {
                    p.minAppVersion > appVersionCode -> null
                    p.packageVersion <= installedVersion(p.target) -> null
                    else -> OtaPayloadUpdate(
                        target = p.target,
                        packageVersion = p.packageVersion,
                        minAppVersion = p.minAppVersion,
                        critical = p.critical,
                        payloadSize = p.payloadSize,
                        payloadSha256Hex = p.payloadSha256Hex,
                        payloadUrl = p.payloadUrl,
                        envelopeUrl = p.envelopeUrl,
                    )
                }
            }
    }
}
