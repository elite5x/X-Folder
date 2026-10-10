package com.xfolder.secure

import android.app.Application
import android.content.Intent
import android.os.Build
import android.util.Log
import com.xfolder.secure.boot.BootDiagnostics
import com.xfolder.secure.boot.BootScope
import com.xfolder.secure.boot.LiveLogRepository
import com.xfolder.secure.service.XFolderCoreService
import com.xfolder.secure.vault.tamper.AntiTamperManager
import com.xfolder.secure.vault.virt.HybridVirtualizationEngine
import com.xfolder.secure.vault.virt.SandboxManager
import dagger.hilt.EntryPoint
import dagger.hilt.InstallIn
import dagger.hilt.android.EntryPointAccessors
import dagger.hilt.android.HiltAndroidApp
import dagger.hilt.components.SingletonComponent
import java.io.File
import javax.inject.Inject
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/**
 * XFolderApplication — FAIL-SAFE + SÜREÇ-FARKINDALIKLI önyükleme.
 *
 * İLKELER:
 *  1. **Ana iş parçacığında SIFIR riskli iş**: onCreate yalnızca çökme
 *     yakalayıcıyı kurar (ucuz); her ağır adım (native anti-tamper taraması,
 *     sanallaştırma ölçümü, servis başlatma) arka plan coroutine'ine
 *     taşınır → ANR/cold-start gecikmesi yok.
 *  2. **Çok-süreç bilinci**: `:xfolder_core` ve `:xfolder_crypto` süreçleri
 *     Application.onCreate'ı TEKRAR çalıştırır; ağır init yalnızca ana
 *     süreçte yapılır ([BootScope]) → pil tüketimi ve çökme yüzeyi
 *     üçe katlanmaz (Samsung Device Care sorununun bileşeni).
 *  3. **Hiçbir adım uygulamayı öldüremez**: hatalar kaydedilir (Sistem
 *     Durumu ekranı) ve akış sürer. Süreç-sonlandırma ancak
 *     `TAMPER_EXIT_ON_FATAL=true` ile AÇIKÇA istenirse devreye girer.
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
    lateinit var liveLogs: LiveLogRepository

    @Inject
    lateinit var antiTamper: AntiTamperManager

    @Inject
    lateinit var virtEngine: HybridVirtualizationEngine

    @Inject
    lateinit var sandboxManager: SandboxManager

    override fun onCreate() {
        super.onCreate()
        liveLogs.info(
            "app",
            "Uygulama süreci açıldı · sürüm ${BuildConfig.VERSION_NAME} " +
                "· API ${Build.VERSION.SDK_INT} · ABI ${Build.SUPPORTED_ABIS.firstOrNull() ?: "?"}",
        )
        Log.i(TAG, "XFolderApplication started — UID=${android.os.Process.myUid()}")

        // 1) Çökme yakalayıcı: TÜM süreçlerde, her şeyden ÖNCE (ucuz).
        boot.step("crash-handler") { boot.installCrashHandler() }

        // 2) Süreç kapsamı: ağır işler yalnızca ana süreçte.
        val scope = BootScope.of(processName(), packageName)
        boot.record("boot-scope", ok = true, detail = "süreç=${scope.name}")

        if (!scope.runsHeavyInit) {
            // İkincil süreç (:xfolder_core / :xfolder_crypto): Tembel-bootstrap
            // (TamperGate) ihtiyaç anında gerekli parçayı kaldırır. UYARI:
            // burada startForegroundService çağrilmaz (yeniden-başlatma döngüsü).
            Log.i(TAG, "ikincil süreç ($scope): ağır başlatma atlandı")
            return
        }

        // Önceki Java/native çökme raporu da sonraki açılışta uygulama içi
        // canlı kayıt akışına alınır (ADB gerektirmez).
        appScope.launch(Dispatchers.IO) {
            val report = runCatching { boot.lastCrash() }
                .getOrNull()
                ?.takeIf { it.isNotBlank() }
                ?: return@launch
            liveLogs.state.first { !it.loading }
            val message = "Önceki çalışma çökme raporu:\n${report.takeLast(3_500)}"
            if (!liveLogs.contains("previous-crash", message)) {
                liveLogs.error("previous-crash", message)
            }
        }

        // 3) Anti-tamper — ARKA PLANDA (native tarama main thread'i bloklamaz).
        appScope.launch { boot.step("anti-tamper") { startAntiTamper() } }

        // 4) Sanallaştırma motoru: AVF/pKVM varsa pVM, yoksa PRoot fallback.
        appScope.launch { boot.step("virt-dispatch") { dispatchVirtualizationEngine() } }

        // 5) Çekirdek servis — arka planda (binder çağrısı hızlıdır ama
        //    kısıtlı cihazlarda gecikebilir; UI önceliği korunur).
        appScope.launch(Dispatchers.IO) {
            boot.step("core-service") { startCoreService() }
        }

        // 6) İzole Alan sandbox'ı: İLK AÇILIŞTA otomatik kurulum. Rootfs
        //    (Alpine minirootfs, sha256-pinned) indirilip files/sandbox
        //    altına açılır; uçbirim 'sandbox kurulu değil' ile kapanmaz.
        //    Başarısızlık uygulamayı düşürmez — Terminal ekranı gösterir.
        appScope.launch(Dispatchers.IO) {
            boot.step("sandbox-setup") {
                if (::sandboxManager.isInitialized) sandboxManager.startInstall()
            }
        }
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
                liveLogs.error("startup", "VirtEngine başlatılamadı; fallback korunuyor", t)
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
            liveLogs.warning("startup", "XFolderCoreService başlatılamadı", e)
            Log.e(TAG, "Failed to start XFolderCoreService", e)
        }
    }

    /** Süreç adı (API 28+: API; altı: /proc/self/cmdline). */
    private fun processName(): String? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            Application.getProcessName()
        } else {
            File("/proc/self/cmdline").readText()
                .trim('\u0000', ' ', '\n')
                .ifEmpty { null }
        }
    }.getOrNull()

    private companion object {
        const val TAG = "XFolder:App"
    }
}
