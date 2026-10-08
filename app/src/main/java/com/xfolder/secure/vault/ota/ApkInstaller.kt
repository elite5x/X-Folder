package com.xfolder.secure.vault.ota

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import javax.inject.Inject
import javax.inject.Singleton

/**
 * X-Vault OTA — APK kurulumu (PackageInstaller oturumu).
 *
 * Sideload dağıtımında kurulum KULLANICI ONAYI gerektirir: sistem onay ekranını
 * [OtaInstallResultReceiver] üzerinden açar; sessiz kurulum yoktur. Sistem,
 * yalnızca AYNI release anahtarıyla imzalı ve sürümü daha yüksek APK'yı kabul eder.
 */
@Singleton
class ApkInstaller @Inject constructor(
    @ApplicationContext private val appContext: Context,
) {

    /**
     * APK'yı oturuma yazar ve kurulumu başlatır (onay ekranı sonra açılır).
     * @throws OtaException dosya yoksa ([OtaStatus.IO]) veya oturum açılamazsa ([OtaStatus.APPLY]).
     */
    @Throws(OtaException::class)
    fun install(apk: File) {
        if (!apk.isFile || apk.length() <= 0L) {
            throw OtaException(OtaStatus.IO, "APK dosyası yok")
        }
        val installer = appContext.packageManager.packageInstaller
        val params = PackageInstaller.SessionParams(PackageInstaller.SessionParams.MODE_FULL_INSTALL)
            .apply {
                setAppPackageName(appContext.packageName)
                setSize(apk.length())
            }
        val sessionId = installer.createSession(params)
        try {
            installer.openSession(sessionId).use { session ->
                session.openWrite("base.apk", 0L, apk.length()).use { out ->
                    apk.inputStream().use { input -> input.copyTo(out) }
                    session.fsync(out)
                }
                val result = Intent(appContext, OtaInstallResultReceiver::class.java)
                    .setAction(ACTION_INSTALL_RESULT)
                val flags = PendingIntent.FLAG_UPDATE_CURRENT or
                    (if (Build.VERSION.SDK_INT >= 31) PendingIntent.FLAG_MUTABLE else 0)
                val pending = PendingIntent.getBroadcast(appContext, sessionId, result, flags)
                session.commit(pending.intentSender)
            }
        } catch (e: OtaException) {
            throw e
        } catch (e: Exception) {
            runCatching { installer.abandonSession(sessionId) }
            throw OtaException(OtaStatus.APPLY, "APK oturumu başarısız: ${e.message}", e)
        }
    }

    companion object {
        const val ACTION_INSTALL_RESULT = "com.xfolder.secure.vault.ota.INSTALL_RESULT"
    }
}
