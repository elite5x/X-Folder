package com.xfolder.secure

import android.app.Application
import android.content.Intent
import android.util.Log
import com.xfolder.secure.service.XFolderCoreService
import com.xfolder.secure.vault.tamper.AntiTamperManager
import dagger.hilt.EntryPoint
import dagger.hilt.InstallIn
import dagger.hilt.android.EntryPointAccessors
import dagger.hilt.android.HiltAndroidApp
import dagger.hilt.components.SingletonComponent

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

        // X-Vault Modül 4: anti-tamper'ı HER ŞEYDEN ÖNCE başlat.
        // Strict-derlemede FATAL bulgu varsa süreç burada SİLİNİP ÇIKAR
        // (servis başlamaz); debug'da log-only raporlanır.
        startAntiTamper()

        // Core servisi başlat (persistent olduğu için sistem öldürse de yeniden başlatır)
        startCoreService()
    }

    /** Hilt EntryPoint üzerinden yöneticiye erişim (Application Hilt-üyesi değildir). */
    @EntryPoint
    @InstallIn(SingletonComponent::class)
    interface TamperEntryPoint {
        fun antiTamperManager(): AntiTamperManager
    }

    private fun startAntiTamper() {
        try {
            val manager = EntryPointAccessors.fromApplication(
                this,
                TamperEntryPoint::class.java,
            ).antiTamperManager()
            manager.ensureStarted()
            val state = manager.currentState
            Log.i(TAG, "AntiTamper: level=${state.level} maske=0x${state.findingsMask.toString(16)}")
        } catch (e: Exception) {
            // Fail-closed: yönetici BAŞLAYAMADIYSA kasa-kapısı (TamperGate)
            // VaultCrypto çağrısında hafif-bootstrap yapar; burada yalnızca logla.
            Log.e(TAG, "AntiTamper başlatılamadı (kasa-kapısı devrede)", e)
        }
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
