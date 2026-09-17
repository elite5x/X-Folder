package com.xfolder.secure.vault.tamper

import android.util.Log
import com.xfolder.secure.BuildConfig
import com.xfolder.secure.vault.crypto.VaultException

/**
 * X-Vault Modül 4 — kasa-kapısı (fail-closed payanda).
 *
 * Normal-akış: [AntiTamperManager.ensureStarted] native'i başlatır ve durumu
 * buraya yayınlar; [VaultCrypto][com.xfolder.secure.vault.crypto.VaultCrypto]
 * kapıyı okur. Yönetici HİÇ başlatılmadıysa (egzotik-giriş: Application-öncesi
 * provider vb.) kapı native'i KENDİSİ hafif-kipte başlatır (APK-yolu yok →
 * imza-denetlenmez, dinamik-taramalar çalışır) — fail-OPEN olmaz.
 *
 * Debug-derlemelerinde zorlama KAPALIdır (`enforced=false`): bulgular
 * raporlanır ama kasa kilitlenmez (geliştirici-döngüsü kırılmaz).
 * Fail-closed çekirdeği (`linkFailed`) derleme-türünden bağımsızdır.
 */
internal object TamperGate {

    private const val TAG = "XVault:TamperGate"
    private val lock = Any()

    @Volatile
    private var published: TamperState? = null

    /** Yöneticinin yayınladığı son-durum (yoksa null = yönetici çalışmadı). */
    fun currentOrNull(): TamperState? = published

    /** Yöneticiden gelen durumu yayınlar (yalnızca tamper paketi). */
    internal fun publish(state: TamperState) {
        published = state
    }

    /**
     * Kapı-durumunu döndürür; yönetici çalışmadıysa hafif-kip bootstrap yapar.
     * @param strict release-modu zorlaması (varsayılan: `!BuildConfig.DEBUG`).
     */
    fun currentOrBootstrap(strict: Boolean = !BuildConfig.DEBUG): TamperState {
        published?.let { return it }
        synchronized(lock) {
            published?.let { return it }
            val boot = bootstrapLight(strict)
            published = boot
            return boot
        }
    }

    private fun bootstrapLight(strict: Boolean): TamperState {
        Log.w(TAG, "yönetici çalışmadan kapı-kontrolü: hafif-bootstrap (imza YOK)")
        return try {
            NativeTamper.ensureLoaded()
            val mask = NativeTamper.nativeInit(null, strict)
            val level = TamperFinding.levelFor(mask)
            TamperState(
                findingsMask = mask,
                level = level,
                decoded = TamperFinding.decode(mask),
                enforced = strict,
                signatureChecked = false,
                observedAtMs = android.os.SystemClock.elapsedRealtime(),
            )
        } catch (e: VaultException) {
            Log.e(TAG, "bootstrap native-arızası — fail-closed", e)
            TamperState.linkFailure(e.message ?: "link")
        } catch (e: UnsatisfiedLinkError) {
            Log.e(TAG, "bootstrap JNI-arızası — fail-closed", e)
            TamperState.linkFailure(e.message ?: "jni")
        }
    }
}
