package com.xfolder.secure.power

/**
 * X-Vault — batarya kısıtı kararı (SAF KOTLIN, test edilebilir).
 *
 * [BatteryOptimizationHelper] cihazdan ham sinyalleri okur (PowerManager /
 * UsageStatsManager); KARAR bu sınıftadır → Android'siz tam test kapsamı.
 */
data class BatteryReport(
    val state: State,
    val detail: String,
) {

    /** Kullanıcıya izin istemeli miyiz? (UNRESTRICTED dışında evet) */
    val shouldPrompt: Boolean get() = state != State.UNRESTRICTED

    enum class State(val userLabel: String) {
        /** Kısıtlama yok — tam çalışma. */
        UNRESTRICTED("Kısıtlamasız"),

        /** Standart pil optimizasyonu — sistem arka planı kısıtlayabilir. */
        OPTIMIZED("Pil optimizasyonu açık"),

        /** Samsung/Android "Kısıtlı" demeti — arka plan neredeyse yasak. */
        RESTRICTED("Kısıtlı (derin uyku riski)"),

        /** Cihaz güç tasarrufu modunda — geçici kısıt. */
        POWER_SAVE("Güç tasarrufu modu"),
    }
}

/**
 * Saf politika: ham sinyaller → [BatteryReport].
 *
 * Sinyaller:
 *  - `ignoringOptimizations`: `PowerManager.isIgnoringBatteryOptimizations(pkg)`
 *  - `standbyBucket`: `UsageStatsManager.appStandbyBucket` (API 28+, null eski)
 *  - `powerSaveMode`: `PowerManager.isPowerSaveMode`
 */
object BatteryPolicy {

    // UsageStatsManager.STANDBY_BUCKET_* sabitleri (API 28+; saf test için kopya)
    const val BUCKET_EXEMPTED = 5
    const val BUCKET_ACTIVE = 10
    const val BUCKET_WORKING_SET = 20
    const val BUCKET_FREQUENT = 30
    const val BUCKET_RARE = 40
    const val BUCKET_RESTRICTED = 45

    fun evaluate(
        ignoringOptimizations: Boolean,
        standbyBucket: Int?,
        powerSaveMode: Boolean,
    ): BatteryReport = when {
        powerSaveMode -> BatteryReport(
            state = BatteryReport.State.POWER_SAVE,
            detail = "Cihaz güç tasarrufu modunda; arka plan geçici kısıtlı. " +
                "Kapattıysanız durum yeniden ölçülecek.",
        )

        ignoringOptimizations -> BatteryReport(
            state = BatteryReport.State.UNRESTRICTED,
            detail = "Pil optimizasyonu kısıtlamasız — sistem servisi serbest çalışır.",
        )

        standbyBucket == BUCKET_RESTRICTED -> BatteryReport(
            state = BatteryReport.State.RESTRICTED,
            detail = "Uygulama 'KISITLI' demetinde (derin uyku): sistem süreçleri " +
                "SONLANDIRABİLİR. 'Kısıtlamasız' izni istenmeli.",
        )

        else -> BatteryReport(
            state = BatteryReport.State.OPTIMIZED,
            detail = "Standart pil optimizasyonu etkin (demet=${standbyBucket ?: "?"}). " +
                "Samsung cihazlarda 'Pil → Arka plan kullanım kısıtlamaları' " +
                "menüsünden 'Kısıtlamayın' seçilmelidir.",
        )
    }
}
