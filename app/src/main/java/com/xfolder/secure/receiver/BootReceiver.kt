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
        Log.i("XFolder:BootReceiver", "Boot broadcast received: ${intent.action}")
        if (intent.action == Intent.ACTION_BOOT_COMPLETED || intent.action == Intent.ACTION_LOCKED_BOOT_COMPLETED) {
            val serviceIntent = Intent(context, XFolderCoreService::class.java)
            context.startForegroundService(serviceIntent)
        }
    }
}
