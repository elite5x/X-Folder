package com.xfolder.secure.power

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.PowerManager
import android.app.usage.UsageStatsManager
import android.provider.Settings
import dagger.hilt.android.qualifiers.ApplicationContext
import javax.inject.Inject
import javax.inject.Singleton

/**
 * X-Vault — batarya optimizasyon yardımcısı (Samsung One UI dahil).
 *
 * Device Care "derin uyku" kısıtının kök yüzeyi: uygulama pil-optimizasyonu
 * kapsamındaysa Samsung süreçleri SIGKILL ile sonlandırır. Bu yardımcı:
 *  1. [report] ile mevcut kısıt durumunu ölçer (asla fırlatmaz),
 *  2. [unrestrictedIntent] ile kullanıcıdan "Kısıtlamasız" izni ister
 *     (Android'in standart diyaloğu; Samsung'ta pil ayarına da düşer),
 *  3. [batterySettingsIntent] ile cihaz-pil ayarlarını açar (yedek yol).
 *
 * Karar mantığı [BatteryPolicy]'dedir (saf, test edilebilir).
 */
@Singleton
class BatteryOptimizationHelper @Inject constructor(
    @ApplicationContext private val context: Context,
) {

    /** Mevcut kısıt raporu (hiçbir cihazda fırlatmaz). */
    fun report(): BatteryReport = runCatching {
        val pm = context.getSystemService(Context.POWER_SERVICE) as? PowerManager
        val ignoring = pm?.isIgnoringBatteryOptimizations(context.packageName) == true
        val powerSave = pm?.isPowerSaveMode == true
        val bucket = standbyBucket()
        BatteryPolicy.evaluate(
            ignoringOptimizations = ignoring,
            standbyBucket = bucket,
            powerSaveMode = powerSave,
        )
    }.getOrElse {
        BatteryReport(
            state = BatteryReport.State.OPTIMIZED,
            detail = "Batarya durumu ölçülemedi (${it.javaClass.simpleName}); " +
                "kısıtlamasız izni önerilir.",
        )
    }

    /**
     * "Kısıtlamasız batarya" izin diyaloğu.
     *
     * @return başlatılabilir Intent ya da null (izin manifest'te yok /
     *   sistem diyaloğu desteklenmiyor → [batterySettingsIntent] kullanın).
     */
    fun unrestrictedIntent(): Intent? {
        val direct = Intent(
            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
            Uri.parse("package:${context.packageName}"),
        ).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)

        if (runCatching {
                context.packageManager.resolveActivity(direct, 0) != null
            }.getOrDefault(false)
        ) {
            return direct
        }
        return batterySettingsIntent()
    }

    /** Yedek yol: pil-optimizasyon listesi ayarları. */
    fun batterySettingsIntent(): Intent? = runCatching {
        Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
            .takeIf { context.packageManager.resolveActivity(it, 0) != null }
    }.getOrNull() ?: runCatching {
        Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }.getOrNull()

    /** Standby demeti (API 28+, null: eski sürüm / ölçülemedi). */
    private fun standbyBucket(): Int? = runCatching {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.P) return@runCatching null
        val usm = context.getSystemService(Context.USAGE_STATS_SERVICE) as? UsageStatsManager
        usm?.appStandbyBucket
    }.getOrNull()
}
