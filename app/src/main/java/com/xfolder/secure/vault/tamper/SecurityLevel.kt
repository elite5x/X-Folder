package com.xfolder.secure.vault.tamper

/**
 * X-Vault Modül 4 — güvenlik-seviyesi (native `kTamperClean/Degraded/Fatal`
 * aynası; int-değerler JNI sözleşmesidir).
 */
enum class SecurityLevel(val code: Int) {
    /** Bulgu yok — kasa normal çalışır. */
    CLEAN(0),

    /** Kilit-kapama: kasa işlemleri engellenir, süreç yaşar. */
    DEGRADED(1),

    /** Ölümcül: native strict-derlemede SİL+ÇIK yapar; Kotlin tarafı kasayı
     * kilitler ve [VaultStatus.TAMPER] ile hata verir. */
    FATAL(2);

    companion object {
        fun fromCode(code: Int): SecurityLevel =
            entries.firstOrNull { it.code == code } ?: FATAL
    }
}

/**
 * Anti-tamper durum-anlık-görüntüsü (değişmez).
 *
 * @param findingsMask native bulgu-maskesi (ham).
 * @param level şiddet-seviyesi.
 * @param decoded çözümlenmiş bulgu-kümesi.
 * @param linkFailed true ise native kitaplık YÜKLENEMEDİ (fail-closed:
 * kasa açılmaz; seviye FATAL'a yükseltilir).
 * @param enforced true (release/strict) ise bulgular ZORLANIR; false (debug)
 * ise yalnızca raporlanır (geliştirici-döngüsü kırılmaz).
 * @param signatureChecked imza-pin-denetimi BU süreçte yapıldı mı?
 * (hafif-bootstrap'ta APK-yolu yoktur → false.)
 * @param observedAtMs gözlem-zamanı (boottan-başlayan saat).
 */
data class TamperState(
    val findingsMask: Int = 0,
    val level: SecurityLevel = SecurityLevel.CLEAN,
    val decoded: Set<TamperFinding> = emptySet(),
    val linkFailed: Boolean = false,
    val enforced: Boolean = true,
    val signatureChecked: Boolean = false,
    // Varsayılan 0: saf-JVM testlerinde android.os.SystemClock TAKLİT
    // edilemez; üretim-yolları (yönetici/kapı) gerçek-saati açıkça geçer.
    val observedAtMs: Long = 0L,
) {
    /**
     * Kasa işlemleri engellensin mi?
     *  - native-yok → HER ZAMAN kilitli (fail-closed).
     *  - strict-derlemede yalnız FATAL kilitler. DEGRADED artık UYARI'dır
     *    (Sistem Durumu'nda görünür): CI derlemelerinde SIGNER_UNPINNED
     *    kaçınılmaz (A-1 pini öncesi) ve API 36+ OEM ortamlarında
     *    TRACEME/Root-belirtisi yanlış-pozitifleri "kasa hiç açılmaz"
     *    üretirdi (2026-09-22 cihaz-gerçeği; bkz. INSTALL.md §1.5).
     *  - debug-derlemede bulgular kilitlemez (log-only).
     */
    val isLockedDown: Boolean get() = linkFailed || (enforced && level == SecurityLevel.FATAL)

    /** Kullanıcı-mesajı için birincil açıklama (yoksa null). */
    fun primaryDescription(): String? =
        decoded.minByOrNull { if (it.fatal) 0 else 1 }?.description

    companion object {
        /**
         * Native-yok fail-closed durumu.
         * NOT: YALNIZCA Android-çalışma-zamanı yollarından çağrılır
         * (SystemClock içerir); saf-JVM testleri bu işlevi ÇAĞIRMAMALIDIR.
         */
        fun linkFailure(cause: String): TamperState = TamperState(
            findingsMask = 0,
            level = SecurityLevel.FATAL,
            decoded = emptySet(),
            linkFailed = true,
            observedAtMs = android.os.SystemClock.elapsedRealtime(),
        )
    }
}
