package com.xfolder.secure.receiver

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.util.Log

/**
 * SecretAccessReceiver
 * 
 * Uygulamayı tetikleyip arayüzü başlatmak için kullanılabilir (örn. çevirici kodları vb.)
 */
class SecretAccessReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        Log.i("XFolder:SecretAccess", "Secret access trigger received: ${intent.action}")
    }
}
