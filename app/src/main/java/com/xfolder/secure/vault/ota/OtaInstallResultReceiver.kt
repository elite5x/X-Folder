package com.xfolder.secure.vault.ota

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.pm.PackageInstaller
import android.os.Build
import android.util.Log

/**
 * PackageInstaller sonuçları. `exported="false"`: yalnızca bu uygulamanın
 * PendingIntent'i tetikler. Kullanıcı onay gerektiğinde sistem, onay ekranını
 * [PackageInstaller.EXTRA_INTENT] ile verir; burada yalnızca o ekran açılır.
 */
class OtaInstallResultReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val status = intent.getIntExtra(
            PackageInstaller.EXTRA_STATUS,
            PackageInstaller.STATUS_FAILURE,
        )
        when (status) {
            PackageInstaller.STATUS_PENDING_USER_ACTION -> {
                val confirm: Intent? = if (Build.VERSION.SDK_INT >= 33) {
                    intent.getParcelableExtra(Intent.EXTRA_INTENT, Intent::class.java)
                } else {
                    @Suppress("DEPRECATION")
                    intent.getParcelableExtra<Intent>(Intent.EXTRA_INTENT)
                }
                if (confirm == null) {
                    Log.w(TAG, "onay niyeti yok")
                } else {
                    confirm.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    runCatching { context.startActivity(confirm) }
                        .onFailure { Log.w(TAG, "onay ekranı açılamadı") }
                }
            }
            PackageInstaller.STATUS_SUCCESS -> Log.i(TAG, "APK güncellemesi tamamlandı")
            else -> {
                val message = intent.getStringExtra(PackageInstaller.EXTRA_STATUS_MESSAGE)
                Log.w(TAG, "APK kurulumu durdu: status=$status ($message)")
            }
        }
    }

    companion object {
        private const val TAG = "XVault:OTA-Apk"
    }
}
