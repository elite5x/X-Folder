package com.xfolder.secure

import android.app.Application
import android.content.Intent
import android.util.Log
import com.xfolder.secure.service.XFolderCoreService
import dagger.hilt.android.HiltAndroidApp

/**
 * XFolderApplication
 *
 * android:persistent="true" ile birlikte çalışır.
 * Sistem UID'si (android.uid.system / UID 1000) ile çalıştığından,
 * uygulama süreci sistem başladığında otomatik olarak ayağa kalkar.
 */
@HiltAndroidApp
class XFolderApplication : Application() {

    companion object {
        private const val TAG = "XFolder:App"
    }

    override fun onCreate() {
        super.onCreate()
        Log.i(TAG, "XFolderApplication started — UID=${android.os.Process.myUid()}")

        // Core servisi başlat (persistent olduğu için sistem öldürse de yeniden başlatır)
        startCoreService()
    }

    private fun startCoreService() {
        try {
            val intent = Intent(this, XFolderCoreService::class.java)
            startForegroundService(intent)
            Log.i(TAG, "XFolderCoreService start requested")
        } catch (e: Exception) {
            Log.e(TAG, "Failed to start XFolderCoreService", e)
        }
    }
}
