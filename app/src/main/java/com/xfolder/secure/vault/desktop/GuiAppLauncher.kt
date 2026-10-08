package com.xfolder.secure.vault.desktop

import com.xfolder.secure.vault.vnc.VncSession
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

/** Masaüstü uygulaması başlatma hata kodları. */
enum class LaunchError(val code: Int, val message: String) {
    SANDBOX_MISSING(1, "sandbox kurulu değil"),
    DESKTOP_UNAVAILABLE(3, "masaüstü oturumu açılamadı"),
    INVALID_EXEC(4, "geçersiz çalıştırılabilir"),
    SPAWN_FAILED(5, "uygulama başlatılamadı"),
    DESKTOP_MISSING(6, "masaüstü paketleri kurulu değil (Masaüstünü kur)"),
    PROGRAM_NOT_FOUND(7, "program konuk sisteminde bulunamadı"),
}

/** Başlatma sonucu (arayüz bunları tüketir). */
sealed interface LaunchResult {
    /** Konuk süreci başlatıldı. [pid] platform PID'si bilinmediğinde -1. */
    data class Started(val pid: Long, val appName: String) : LaunchResult

    /** Terminal uygulaması: GUI yerine uçbirimde açılmalı. */
    data class NeedsTerminal(val app: DesktopApp) : LaunchResult

    data class Failed(val error: LaunchError, val detail: String?) : LaunchResult
}

/**
 * Çalıştırılabilir doğrulaması (fail-closed, saf).
 *  - Boş argv / boş program → [LaunchError.INVALID_EXEC].
 *  - `/` içeren program mutlak olmalı (`bin/x` yasak); mutlak yolda `..` yasak.
 *  - Çıplak adlar (`firefox`) konuk PATH'inde [SandboxRuntime.resolveGuestExecutable] ile çözülür.
 */
fun validateExecArgv(argv: List<String>): LaunchError? {
    if (argv.isEmpty() || argv.size > DesktopEntryParser.MAX_ARGV) {
        return LaunchError.INVALID_EXEC
    }
    val prog = argv[0]
    if (prog.isBlank() || prog.length > DesktopEntryParser.MAX_ARG_CHARS) {
        return LaunchError.INVALID_EXEC
    }
    if ('/' in prog) {
        if (!prog.startsWith("/")) return LaunchError.INVALID_EXEC
        if (prog.split('/').contains("..")) return LaunchError.INVALID_EXEC
    } else if (prog == "." || prog == "..") {
        return LaunchError.INVALID_EXEC
    }
    if (argv.any { it.length > DesktopEntryParser.MAX_ARG_CHARS }) {
        return LaunchError.INVALID_EXEC
    }
    return null
}

/**
 * Masaüstü uygulama başlatıcısı (tekil).
 *
 * Akış: sandbox kurulu mu → argv geçerli mi → terminal uygulaması mı →
 * masaüstü paketleri kurulu mu → program guest PATH'te var mı → Xvnc hazır mı →
 * guest süreci (`DISPLAY=:1`, yalnız AF_UNIX seccomp) başlatılır.
 *
 * Eski X11 köprüsü ve ProcessBuilder yolu KALDIRILDI: GUI süreçleri artık
 * PRoot + seccomp altında, aynı PTY spawn sözleşmesiyle çalışır.
 */
@Singleton
class ProotGuiLauncher @Inject constructor(
    private val config: SandboxConfig,
    private val vnc: VncSession,
) {
    suspend fun launch(app: DesktopApp): LaunchResult = withContext(Dispatchers.IO) {
        if (!config.isInstalled()) {
            return@withContext LaunchResult.Failed(LaunchError.SANDBOX_MISSING, config.distroName)
        }
        validateExecArgv(app.execArgv)?.let {
            return@withContext LaunchResult.Failed(it, app.sourceName)
        }
        if (app.terminalApp) {
            return@withContext LaunchResult.NeedsTerminal(app)
        }
        if (!vnc.desktopInstalled()) {
            return@withContext LaunchResult.Failed(LaunchError.DESKTOP_MISSING, null)
        }
        val program = SandboxRuntime.resolveGuestExecutable(config, app.execArgv[0])
            ?: return@withContext LaunchResult.Failed(LaunchError.PROGRAM_NOT_FOUND, app.execArgv[0])
        vnc.ensureServer().onFailure {
            return@withContext LaunchResult.Failed(LaunchError.DESKTOP_UNAVAILABLE, it.message)
        }
        vnc.launchApp(listOf(program) + app.execArgv.drop(1)).fold(
            onSuccess = { LaunchResult.Started(-1L, app.name) },
            onFailure = { LaunchResult.Failed(LaunchError.SPAWN_FAILED, it.message) },
        )
    }
}
