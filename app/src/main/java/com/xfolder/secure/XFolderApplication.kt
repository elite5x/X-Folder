package com.xfolder.secure

import android.app.Application
import android.content.Intent
import android.util.Log
import com.xfolder.secure.boot.BootDiagnostics
import com.xfolder.secure.service.XFolderCoreService
import com.xfolder.secure.vault.tamper.AntiTamperManager
import com.xfolder.secure.vault.virt.HybridVirtualizationEngine
import dagger.hilt.EntryPoint
import dagger.hilt.InstallIn
import dagger.hilt.android.EntryPointAccessors
import dagger.hilt.android.HiltAndroidApp
import dagger.hilt.components.SingletonComponent
import javax.inject.Inject
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * XFolderApplication — FAIL-SAFE önyükleme.
 *
 * TASARIM İLKESİ: Hiçbir alt sistem hatası uygulamanın AÇILMASINI
 * engelleyemez. Her adım [BootDiagnostics.step] ile ayrı ayrı çalışır;
 * hata yakalanır, kaydedilir ve akış devam eder. Sırların korunması
 * (fail-closed) kasa-kapısı ([AntiTamperManager] + `TamperGate`) ile
 * yapılır — süreç sonlandırma ile DEĞİL.
 *
 * Önyükleme sırası:
 *  1. Çökme yakalayıcı (son çökmeyi diske yazar).
 *  2. Anti-tamper (RAPOR modu; süreç-sonlandırma varsayılan kapalı).
 *  3. Sanallaştırma motoru dağıtımı (AVF/pKVM → PRoot fallback) — arka planda.
 *  4. Çekirdek ön plan servisi (FGS kısıtlarına dayanıklı).
 */
@HiltAndroidApp
class XFolderApplication : Application() {

    /**
     * Uygulama yaşam-döngüsü kapsamı: motor seçimi gibi arka plan işleri
     * UI'ı BLOKLAMAZ. SupervisorJob → bir iş düşse de diğerleri sürer.
     */
    private val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)

    @Inject
    lateinit var boot: BootDiagnostics

    @Inject
    lateinit var antiTamper: AntiTamperManager

    @Inject
    lateinit var virtEngine: HybridVirtualizationEngine

    override fun onCreate() {
        super.onCreate()
        Log.i(TAG, "XFolderApplication started — UID=${android.os.Process.myUid()}")

        // 1) Çökme yakalayıcı: her şeyden ÖNCE (sonraki adımlar düşerse kayıt olsun).
        boot.step("crash-handler") { boot.installCrashHandler() }

        // 2) Anti-tamper: RAPOR modu (bkz. AntiTamperManager.processExitOnFatal).
        boot.step("anti-tamper") { startAntiTamper() }

        // 3) Sanallaştırma motoru: AVF/pKVM varsa pVM, yoksa PRoot fallback.
        boot.step("virt-dispatch") { dispatchVirtualizationEngine() }

        // 4) Çekirdek servis (persistent; sistem öldürse de yeniden başlar).
        boot.step("core-service") { startCoreService() }
    }

    /**
     * Hilt alan-enjeksiyonunun Application için erişilebilir olduğu
     * durumlarda doğrudan yöneticiyi kullanır; eski EntryPoint yolu
     * yedek olarak korunur (ileri/geri uyumluluk).
     */
    @EntryPoint
    @InstallIn(SingletonComponent::class)
    interface TamperEntryPoint {
        fun antiTamperManager(): AntiTamperManager
    }

    private fun startAntiTamper() {
        val manager = if (::antiTamper.isInitialized) {
            antiTamper
        } else {
            EntryPointAccessors.fromApplication(this, TamperEntryPoint::class.java)
                .antiTamperManager()
        }
        manager.ensureStarted()
        val state = manager.currentState
        Log.i(
            TAG,
            "AntiTamper: level=${state.level} maske=0x${state.findingsMask.toString(16)} " +
                "kilitli=${state.isLockedDown}",
        )
    }

    /**
     * Sanallaştırma motorunu seçer ve başlatır (bloklamaz).
     * Başarısızlık uygulamayı DÜŞÜRMEZ: durum "Sistem Durumu" ekranında
     * görünür ve motor PRoot fallback'ine düşer.
     */
    private fun dispatchVirtualizationEngine() {
        appScope.launch {
            try {
                val state = virtEngine.ensureStarted()
                Log.i(TAG, "VirtEngine: kind=${state.activeKind} neden=${state.detail}")
            } catch (t: Throwable) {
                Log.e(TAG, "VirtEngine başlatılamadı (fallback korunuyor)", t)
            }
        }
    }

    private fun startCoreService() {
        try {
            startForegroundService(Intent(this, XFolderCoreService::class.java))
            Log.i(TAG, "XFolderCoreService start requested")
        } catch (e: Exception) {
            // Android 12+ FGS kısıtları / izin eksikliği: uygulama yine açılır.
            Log.e(TAG, "Failed to start XFolderCoreService", e)
        }
    }

    private companion object {
        const val TAG = "XFolder:App"
    }
}
