package com.xfolder.secure.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log
import com.xfolder.secure.service.XFolderCoreService

/**
 * BootReceiver
 * 
 * directBootAware="true" yapılandırması sayesinde FDE (Full Disk Encryption) şifresi girilmeden önce de tetiklenir.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action
        Log.i(TAG, "Boot broadcast received: $action")
        if (action != Intent.ACTION_BOOT_COMPLETED &&
            action != Intent.ACTION_LOCKED_BOOT_COMPLETED
        ) {
            return
        }
        // ÇÖKME KORUMASI: startForegroundService, Android 12+ arka-plan
        // başlatma kısıtlarında veya izin eksikliğinde istisna fırlatabilir.
        // Alıcı içindeki yakalanmamış istisna sistem-UID sürecini
        // düşürebileceğinden burada yutulur ve loglanır.
        try {
            context.startForegroundService(Intent(context, XFolderCoreService::class.java))
        } catch (e: Exception) {
            Log.e(TAG, "Çekirdek servis başlatılamadı (önyükleme yayını)", e)
        }
    }

    private companion object {
        const val TAG = "XFolder:BootReceiver"
    }
}
