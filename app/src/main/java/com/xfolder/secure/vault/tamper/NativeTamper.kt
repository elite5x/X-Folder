package com.xfolder.secure.vault.tamper

import android.util.Log
import com.xfolder.secure.vault.crypto.VaultException
import com.xfolder.secure.vault.crypto.VaultStatus

/**
 * X-Vault Modül 4 — JNI bildirimleri (`libxvault.so`).
 *
 * Native karşılığı: `app/src/main/cpp/src/anti_tamper.cpp`
 * (self-bootstrap: mangled `nativeInit` + `call_once RegisterNatives`;
 * `JNI_OnLoad` içinde FindClass YOK).
 *
 * Metot adları/imzaları JNI sözleşmesidir — değiştirilemez.
 * ProGuard keep kuralı: `app/proguard-rules.pro`.
 */
internal object NativeTamper {

    private const val TAG = "XVault:Tamper"

    @Volatile
    private var loaded = false

    /** Kitaplığı idempotent yükler; arızada [VaultException] fırlatır. */
    @Synchronized
    fun ensureLoaded() {
        if (loaded) return
        try {
            System.loadLibrary("xvault")
            loaded = true
            Log.i(TAG, "libxvault loaded (tamper)")
        } catch (e: UnsatisfiedLinkError) {
            throw VaultException(
                VaultStatus.NOT_SUPPORTED,
                "libxvault.so yüklenemedi: ${e.message}",
                e,
            )
        }
    }

    /**
     * Anti-tamper çekirdeğini başlatır: JNI kaydı + `prctl(DUMPABLE,0)` +
     * PTRACE_TRACEME sahiplenmesi + tam-tarama (imza-pin dâhil).
     *
     * @param apkPath `Context.packageCodePath` (null → imza-denetlenmez).
     * @param strictMode true (release): FATAL bulguda süreç SİLİNİP ÇIKAR
     * (_exit); false (debug): yalnızca raporlanır (log-only).
     * @return mandallı bulgu-maskesi (bitler: [TamperFinding]).
     */
    @Throws(VaultException::class)
    external fun nativeInit(apkPath: String?, strictMode: Boolean): Int

    /** Anlık dinamik-tarama (imza HARİÇ); mandalla birleşmiş maskeyi döndürür. */
    external fun nativeCheckNow(): Int

    /** Mandallı bulgu-maskesi (salt-okuma; tarama yapmaz). */
    external fun nativeGetFindings(): Int

    /** Mandallı seviye: 0 temiz, 1 degraded, 2 fatal ([SecurityLevel]). */
    external fun nativeGetLevel(): Int

    /** Periyodik bekçiyi başlatır (önerilen: 5 sn). Idempotent. */
    external fun nativeStartWatchdog(intervalSec: Int): Boolean
}
