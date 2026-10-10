package com.xfolder.secure.boot

import android.content.Context
import android.os.SystemClock
import android.util.Log
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * X-Vault — önyükleme teşhis servisi (FAIL-SAFE çekirdeği).
 *
 * NEDEN: Cihaza kurulduktan sonra uygulamanın "açılmaması" çoğunlukla
 * başlatma sırasındaki TEK bir alt sistem hatasının (anti-tamper
 * süreç-sonlandırması, JNI kütüphane yükleme hatası, servis kısıtı,
 * eksik sandbox dizini) tüm süreci düşürmesinden kaynaklanır.
 *
 * Bu sınıf:
 *  1. [step] ile her başlatma adımını ayrı ayrı çalıştırır; hata olsa bile
 *     uygulama AÇILIR (kasa-kapısı ayrıca fail-closed kalır).
 *  2. Yakalanmayan istisnaları (UncaughtExceptionHandler) diske ve canlı
 *     X-Folder günlüğüne yazar; önceki çalıştırmanın raporu sonraki açılışta
 *     Sistem Durumu akışına aktarılır.
 *  3. Durumu [StateFlow] ile yayınlar (Compose UI).
 *
 * Kaynak yönetimi: yalnızca `filesDir/diag/last_crash.txt` yazılır; dosya
 * boyutu [MAX_CRASH_BYTES] ile sınırlıdır (dosya-sistemi şişmesi yok).
 */
@Singleton
class BootDiagnostics @Inject constructor(
    @ApplicationContext private val context: Context,
    private val liveLogs: LiveLogRepository,
) {

    /** Saf çekirdek: birim testleriyle doğrulanır. */
    private val log = BootLog()

    private val _state = MutableStateFlow(BootState())
    val state: StateFlow<BootState> = _state.asStateFlow()

    @Volatile
    private var crashHandlerInstalled = false

    /**
     * Bir başlatma adımını güvenle çalıştırır.
     *
     * @return blok başarılıysa sonucu; hata/istisna durumunda `null`.
     * Blok asla istisna sızdırmaz — önyükleme akışı kesilmez.
     */
    fun <T> step(name: String, block: () -> T): T? = try {
        val value = block()
        record(name, ok = true, detail = "")
        value
    } catch (t: Throwable) {
        // Throwable: LinkageError/OutOfMemoryError gibi hatalar da yutulur
        // (önyükleme dayanıklılığı); ayrıntı loglanır ve UI'a taşınır.
        val detail = "${t.javaClass.simpleName}: ${t.message ?: ""}".take(200)
        Log.e(TAG, "önyükleme adımı düştü: $name → $detail", t)
        record(name, ok = false, detail = detail, error = t)
        null
    }

    /** Adımı kaydeder ve durumu yayınlar. */
    fun record(name: String, ok: Boolean, detail: String = "", error: Throwable? = null) {
        val snapshot = try {
            log.record(name, ok, detail, SystemClock.elapsedRealtime())
        } catch (_: Throwable) {
            emptyList()
        }
        _state.value = BootState(
            steps = snapshot,
            failed = snapshot.count { !it.ok },
            lastCrash = _state.value.lastCrash,
        )
        runCatching {
            if (ok) {
                liveLogs.info("startup", "$name: tamam${detail.takeIf { it.isNotBlank() }?.let { " · $it" }.orEmpty()}")
            } else {
                liveLogs.error("startup", "$name: başarısız · $detail", error)
            }
        }
    }

    /**
     * Yakalanmayan istisna yakalayıcısını kurar (uygulama açılışında BİR KEZ).
     *
     * Önceki (varsayılan) işleyici korunur ve sonunda O ÇAĞRILIR: Android'in
     * normal çökme davranışı (ANR/rapor) bozulmaz.
     */
    fun installCrashHandler() {
        if (crashHandlerInstalled) return
        crashHandlerInstalled = true
        val previous = Thread.getDefaultUncaughtExceptionHandler()
        Thread.setDefaultUncaughtExceptionHandler { thread, error ->
            runCatching { recordCrash(error) }
            // KURTARMA: süreç ölecek olsa bile kullanıcıyı kanıt ekranına
            // al. Uygulama ön planda olduğu için başlatma genelde kabul
            // edilir; başlamazsa bir sonraki açılışta kayıtlar zaten var.
            runCatching {
                val i = android.content.Intent(
                    context,
                    com.xfolder.secure.ui.SafeModeActivity::class.java,
                ).addFlags(
                    android.content.Intent.FLAG_ACTIVITY_NEW_TASK or
                        android.content.Intent.FLAG_ACTIVITY_CLEAR_TOP or
                        android.content.Intent.FLAG_ACTIVITY_SINGLE_TOP,
                )
                context.startActivity(i)
            }
            previous?.uncaughtException(thread, error)
        }
    }

    /** Çökmeyi diske yazar + duruma işler (asla fırlatmaz). */
    fun recordCrash(error: Throwable) {
        val text = buildString {
            appendLine("# X-Vault son çökme")
            appendLine("zaman(boot ms): ${runCatching { SystemClock.elapsedRealtime() }.getOrDefault(0L)}")
            appendLine("süreç: ${runCatching { android.os.Process.myPid() }.getOrDefault(-1)}")
            appendLine("istisna: ${error.javaClass.name}: ${error.message ?: ""}")
            error.stackTrace.take(30).forEach { appendLine("  at $it") }
            var cause = error.cause
            var depth = 0
            while (cause != null && depth < 4) {
                appendLine("neden[$depth]: ${cause.javaClass.name}: ${cause.message ?: ""}")
                cause = cause.cause
                depth++
            }
            appendLine()
            appendLine("## önyükleme adımları")
            log.snapshot().forEach {
                appendLine("  [${if (it.ok) "OK " else "HATA"}] ${it.name} ${it.detail}")
            }
        }.take(MAX_CRASH_BYTES)

        // Süreç sonlanmadan önce canlı günlükte de kalıcı bir hata kaydı bırak.
        runCatching {
            liveLogs.errorAndFlush("crash", "Yakalanmamış uygulama istisnası", error)
        }
        runCatching {
            val dir = File(context.filesDir, "diag").apply { mkdirs() }
            File(dir, "last_crash.txt").writeText(text)
        }
        _state.value = _state.value.copy(lastCrash = text)
        Log.e(TAG, "çökme kaydedildi: ${error.javaClass.simpleName}")
    }

    /** Son çökme metni (Java + native birleşik; yoksa null). */
    fun lastCrash(): String? {
        val cached = _state.value.lastCrash
        val java = cached ?: runCatching {
            File(File(context.filesDir, "diag"), "last_crash.txt")
                .takeIf { it.isFile }?.readText()?.take(MAX_CRASH_BYTES)
        }.getOrNull()
        val native = runCatching {
            File(File(context.filesDir, "diag"), "last_native_crash.txt")
                .takeIf { it.isFile }?.readText()?.take(8 * 1024)
        }.getOrNull()
        return composeCrashReport(java, native)
    }

    /** Kaydı temizler (UI "temizle" eylemi). */
    fun clearCrash() {
        val dir = File(context.filesDir, "diag")
        runCatching { File(dir, "last_crash.txt").delete() }
        runCatching { File(dir, "last_native_crash.txt").delete() }
        _state.value = _state.value.copy(lastCrash = null)
    }

    companion object {

        /**
         * Java + native çökme kayıtlarını tek metinde birleştirir (SAF —
         * birim testleriyle doğrulanır). İkisi de boşsa null.
         */
        fun composeCrashReport(java: String?, native: String?): String? = when {
            java.isNullOrBlank() && native.isNullOrBlank() -> null
            java.isNullOrBlank() -> "# native sinyal kaydı\n$native"
            native.isNullOrBlank() -> java
            else -> "$java\n\n# native sinyal kaydı\n$native"
        }

        private const val TAG = "XFolder:Boot"
        private const val MAX_CRASH_BYTES = 64 * 1024
    }
}

/**
 * Önyükleme durumu (UI modeli).
 *
 * @param steps çalıştırılan adımlar (sırayla).
 * @param failed düşen adım sayısı.
 * @param lastCrash son çökme metni (yoksa null).
 */
data class BootState(
    val steps: List<BootStep> = emptyList(),
    val failed: Int = 0,
    val lastCrash: String? = null,
) {
    val healthy: Boolean get() = failed == 0
}
