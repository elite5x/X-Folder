package com.xfolder.secure.crypto

import android.app.Service
import android.content.Intent
import android.os.IBinder
import android.util.Log

/**
 * CryptoManagerService
 * 
 * Şifreleme işlemlerini izole bir süreçte (:xfolder_crypto) yöneten servis.
 */
class CryptoManagerService : Service() {

    companion object {
        private const val TAG = "XFolder:CryptoService"
    }

    override fun onCreate() {
        super.onCreate()
        Log.i(TAG, "CryptoManagerService initialized in isolated process: " + android.os.Process.myPid())
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? {
        return null
    }
}
