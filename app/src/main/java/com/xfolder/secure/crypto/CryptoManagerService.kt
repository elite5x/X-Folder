package com.xfolder.secure.crypto

import android.app.Service
import android.content.Intent
import android.os.IBinder
import android.util.Log
import com.xfolder.secure.BuildConfig
import com.xfolder.secure.vault.crypto.VaultCrypto
import com.xfolder.secure.vault.crypto.KeystoreManager

/**
 * CryptoManagerService
 *
 * Şifreleme işlemlerini izole bir süreçte (:xfolder_crypto) yöneten servis.
 * X-Vault Modül 1 çekirdeği (libxvault + KeyStore KEK) burada başlatılır:
 * ana süreçten ayrı Linux UID/process izolasyonu, hassas bellek pencerelerini
 * daraltır (DEK unwrap yalnızca bu süreçte gerçekleşir).
 */
class CryptoManagerService : Service() {

    companion object {
        private const val TAG = "XFolder:CryptoService"
    }

    // Hilt kurulumu Modül 2'de servislere taşınacak; Modül 1'de manuel kurulum.
    private val keystoreManager: KeystoreManager by lazy {
        KeystoreManager(applicationContext)
    }
    val vaultCrypto: VaultCrypto by lazy {
        VaultCrypto(keystoreManager)
    }

    override fun onCreate() {
        super.onCreate()
        Log.i(TAG, "CryptoManagerService initialized in isolated process: " + android.os.Process.myPid())
        initVaultCore()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        return START_NOT_STICKY
    }

    override fun onBind(intent: Intent?): IBinder? {
        // Modül 2: AIDL ile izole-süreç kripto API'si (Binder + FD aktarımı).
        return null
    }

    private fun initVaultCore() {
        try {
            // Release'de PR_SET_DUMPABLE(0): bellek dökümü/ptrace zorlaştırma.
            vaultCrypto.ensureInitialized(disableCoreDumps = !BuildConfig.DEBUG)
            vaultCrypto.ensureMasterKey()
            val sb = vaultCrypto.isStrongBoxBacked()
            Log.i(TAG, "X-Vault core hazır (StrongBox=$sb)")
        } catch (t: Throwable) {
            // UnsatisfiedLinkError dahil: persistent sistem servisi
            // başlatılamazsa crash-loop yerine teşhis bırakır.
            Log.e(TAG, "X-Vault çekirdeği başlatılamadı", t)
        }
    }
}
