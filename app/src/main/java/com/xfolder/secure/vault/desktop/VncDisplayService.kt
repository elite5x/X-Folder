package com.xfolder.secure.vault.desktop

import android.content.Context
import android.os.SystemClock
import android.util.Log
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import java.net.InetSocketAddress
import java.net.Socket
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext

/**
 * X-Vault Masaüstü — VNC tabanlı ekran ucu.
 *
 * Eski X11 UNIX-soket köprüsü (`x11_bridge` + `files/x11/X0`) TAMAMEN
 * kaldırıldı. Yerine proot içinde çalışan VNC sunucusu kullanılır:
 *
 *  proot -r <rootfs> … env DISPLAY=:1 Xvfb :1 -screen 0 1024x768x24
 *  proot -r <rootfs> … env DISPLAY=:1 x11vnc -display :1 -rfbport 5900 -localhost -nopw -forever
 *
 *  (TigerVNC mevcutsa tek süreç: `Xvnc :1 -rfbport 5900 …`)
 *
 * Android tarafı `127.0.0.1:5900` üzerinden VNC client ile bağlanır;
 * [DesktopScreen] bu akışı [VncSurfaceView] üzerinde render eder.
 * TCP dinleyici SADECE localhost'a bağlıdır — dış ağa kapalı.
 */

// ──────────────────────────────────────────────────────────────────────────
//  VNC endpoint / durum
// ──────────────────────────────────────────────────────────────────────────

/**
 * VNC uç noktası — Android tarafının bağlanacağı TCP adresi + konuk DISPLAY.
 *
 * @param display Konuk DISPLAY (ör. `:1`). Xvfb display numarası.
 * @param host Android'in bağlanacağı host — güvenlik için daima `127.0.0.1`.
 * @param port VNC RFB portu (5900 → :0, 5901 → :1 …).
 * @param geometry Xvfb geometrisi, örn. `1024x768`.
 */
data class VncEndpoint(
    val display: String = ":1",
    val host: String = "127.0.0.1",
    val port: Int = 5900,
    val geometry: String = "1024x768",
) {
    init {
        require(display.matches(Regex(":[0-9]{1,2}"))) { "geçersiz DISPLAY: $display" }
        require(port in 5900..5999) { "geçersiz VNC portu: $port" }
        require(host == "127.0.0.1" || host == "localhost") { "VNC host yalnızca localhost: $host" }
    }

    /** Konağa aktarılan ortam (`env DISPLAY=:1 …`). */
    fun env(): Map<String, String> = mapOf("DISPLAY" to display)

    /** TCP adresi `host:port`. */
    fun address(): String = "$host:$port"

    /** Display numarası `:1` → `1`. */
    fun displayNumber(): Int = display.removePrefix(":").toInt()
}

/** VNC hata kodları (arayüz mesajlarıyla birlikte). */
enum class VncError(val code: Int, val message: String) {
    VNC_DISABLED(10, "VNC devre dışı"),
    SANDBOX_MISSING(11, "sandbox kurulu değil"),
    BACKEND_MISSING(12, "VNC sunucusu (Xvfb/x11vnc / TigerVNC) bulunamadı"),
    SPAWN_FAILED(13, "VNC sunucusu başlatılamadı"),
    PORT_TIMEOUT(14, "VNC portu zaman aşımına uğradı"),
    INTERRUPTED(15, "VNC başlatma kesildi"),
}

/** VNC yaşam-döngüsü durumu (arayüzde gözlenir). */
sealed interface VncStatus {
    data object Stopped : VncStatus
    data object Starting : VncStatus
    data class Ready(val endpoint: VncEndpoint) : VncStatus
    data class Failed(val error: VncError, val detail: String?) : VncStatus
}

// ──────────────────────────────────────────────────────────────────────────
//  VNC sunucu arka-ucu
// ──────────────────────────────────────────────────────────────────────────

/**
 * VNC sunucusu arka-uç dikişi.
 *
 * Varsayılan gerçekleme [ProotVncBackend] — proot içinde Xvfb + x11vnc
 * (veya TigerVNC Xvnc) başlatır ve `localhost:5900`'ün açılmasını bekler.
 */
interface VncServerBackend {
    val name: String
    suspend fun start(): Result<Unit>
    fun stop()
}

/**
 * Proot içinde VNC sunucusunu başlatan arka-uç.
 *
 * Strateji:
 *  1. Port zaten açıksa → hemen başarı (sunucu zaten çalışıyor).
 *  2. Değilse önce `Xvnc` (TigerVNC tek-süreç) dene.
 *  3. Başarısızsa `Xvfb :1` + `x11vnc -display :1 -rfbport 5900` iki-süreç
 *     moduna düş.
 *
 * Tüm süreçler `--kill-on-exit` ile başlatılır; uygulama ölürse otomatik
 * temizlenir. Çıktılar `/tmp/xvnc.log`, `/tmp/x11vnc.log` altında.
 */
class ProotVncBackend @Inject constructor(
    @ApplicationContext private val appContext: Context,
    private val config: SandboxConfig,
) : VncServerBackend {

    override val name: String =
        "vnc-proot:${config.vncDisplay}:${config.vncPort}"

    private var xvfbProcess: Process? = null
    private var x11vncProcess: Process? = null
    private var xvncProcess: Process? = null

    private val logTag = "XVault:VNC"

    override suspend fun start(): Result<Unit> = withContext(Dispatchers.IO) {
        if (!config.vncEnabled) {
            return@withContext Result.failure(
                IllegalStateException("VNC devre dışı"),
            )
        }
        if (!config.isInstalled()) {
            return@withContext Result.failure(
                IllegalStateException("sandbox kurulu değil: ${config.distroName}"),
            )
        }
        // Zaten çalışıyor mu?
        if (isPortOpen(config.vncHost, config.vncPort, 300)) {
            Log.i(logTag, "VNC zaten açık ${config.vncHost}:${config.vncPort}")
            return@withContext Result.success(Unit)
        }
        // Önceki artıkları temizle.
        stopInternal()

        // Proot öneki.
        val prefix: List<String> = buildProotPrefix()

        // 1) TigerVNC Xvnc tek-süreç denemesi.
        val xvncTried = tryStartXvnc(prefix)
        if (xvncTried) {
            // Xvnc başlatıldı — port açılmasını bekleyecek olan çağıran
            // `VncDisplayService`'dir; burada sadece spawn başarısı dönülür.
            Log.i(logTag, "Xvnc spawn denendi, port bekleniyor")
            return@withContext Result.success(Unit)
        }

        // 2) Xvfb + x11vnc iki-süreç modu.
        val xvfbOk = tryStartXvfb(prefix)
        if (!xvfbOk) {
            return@withContext Result.failure(
                IllegalStateException("Xvfb başlatılamadı (paket kurulu mu? apk add xvfb)"),
            )
        }
        // Xvfb'in soketi oluşturması için kısa bekleme.
        delay(600L)
        val vncOk = tryStartX11vnc(prefix)
        if (!vncOk) {
            stopInternal()
            return@withContext Result.failure(
                IllegalStateException("x11vnc başlatılamadı (paket kurulu mu? apk add x11vnc)"),
            )
        }
        Log.i(logTag, "Xvfb + x11vnc spawn edildi ${config.vncDisplay} → ${config.vncPort}")
        Result.success(Unit)
    }

    override fun stop() {
        stopInternal()
    }

    // ── Dahili yardımcılar ───────────────────────────────────────────────

    private fun buildProotPrefix(): List<String> {
        return if (config.useDirectProot) {
            val proot = requireNotNull(config.directProotBinary) {
                "directProotBinary gerekli"
            }
            listOf(
                proot.absolutePath,
                "-r", config.rootfsDir.absolutePath,
                "-0", "--kill-on-exit",
                "-w", "/",
                "-b", "/dev",
                "-b", "/proc",
                "-b", "/sys",
            )
        } else {
            // proot-distro kipi
            config.loginPrefix
        }
    }

    private fun tryStartXvnc(prefix: List<String>): Boolean {
        // TigerVNC'nin farklı paketlerde adı değişebilir: Xvnc, Xtigervnc, Xvnc :1
        val candidates = listOf("Xvnc", "Xtigervnc", "Xvnc.bin")
        for (bin in candidates) {
            val argv = prefix + listOf(
                "env", "DISPLAY=${config.vncDisplay}",
                bin, config.vncDisplay,
                "-geometry", config.vncGeometry,
                "-depth", config.vncDepth.toString(),
                "-rfbport", config.vncPort.toString(),
                "-localhost",
                "-SecurityTypes", "None",
                "-AlwaysShared",
                "-ac",
                "-pn",
            )
            val proc = spawnOrNull(argv, "xvnc") ?: continue
            // Hemen öldü mü? 400ms bekle.
            Thread.sleep(400)
            try {
                val exit = proc.exitValue()
                // Çıkış kodu varsa → ikili yok veya argüman hatası → dene sonraki
                Log.w(logTag, "$bin hemen çıktı exit=$exit, sonraki aday denenecek")
                proc.destroy()
                continue
            } catch (_: IllegalThreadStateException) {
                // Hâlâ yaşıyor → başarı
                xvncProcess = proc
                Log.i(logTag, "$bin başlatıldı pid~${proc.bestEffortPid()}")
                return true
            }
        }
        return false
    }

    private fun tryStartXvfb(prefix: List<String>): Boolean {
        val display = config.vncDisplay
        val geom = config.vncGeometry
        val depth = config.vncDepth.toString()
        val argv = prefix + listOf(
            "env", "DISPLAY=$display",
            "Xvfb", display,
            "-screen", "0", "${geom}x$depth",
            "-ac",
            "-nolisten", "tcp",
            // VNC tarafı localhost'a bağlanacağı için TCP zaten kapalı
        )
        val proc = spawnOrNull(argv, "xvfb") ?: return false
        xvfbProcess = proc
        Thread.sleep(300)
        return try {
            proc.exitValue()
            Log.w(logTag, "Xvfb hemen çıktı")
            false
        } catch (_: IllegalThreadStateException) {
            Log.i(logTag, "Xvfb başlatıldı pid~${proc.bestEffortPid()}")
            true
        }
    }

    private fun tryStartX11vnc(prefix: List<String>): Boolean {
        val display = config.vncDisplay
        val port = config.vncPort.toString()
        val argv = prefix + listOf(
            "env", "DISPLAY=$display",
            "x11vnc",
            "-display", display,
            "-rfbport", port,
            "-localhost",
            "-nopw",
            "-forever",
            "-shared",
            "-o", "/tmp/x11vnc.log",
            "-bg", // x11vnc kendi arka-plana geçer; proot yine de süreci tutar
        )
        // x11vnc -bg ile hemen çıkar ama VNC portunu açar; bu yüzden
        // spawn başarısı exitValue ile değil, port açılmasıyla ölçülür.
        // Yine de proot tarafı -bg'yi desteklemeyebilir → iki durum da OK.
        val proc = spawnOrNull(argv, "x11vnc")
        if (proc != null) {
            x11vncProcess = proc
            // x11vnc -bg → kısa sürede çıkabilir; bu normal.
            Log.i(logTag, "x11vnc spawn edildi pid~${proc.bestEffortPid()}")
            return true
        }
        return false
    }

    private fun spawnOrNull(argv: List<String>, tag: String): Process? {
        return try {
            Log.i(logTag, "spawn $tag: ${argv.joinToString(" ")}")
            val pb = ProcessBuilder(argv)
                .redirectOutput(File("/dev/null"))
                .redirectError(File("/dev/null"))
            // Host env'den DISPLAY çakışması olmasın
            pb.environment()["DISPLAY"] = config.vncDisplay
            // PRoot temp dizini: Permission denied fix
            val tmpDir = config.prootTmpDir ?: File(File(appContext.cacheDir.absolutePath), "proot-tmp")
            try { File(tmpDir.absolutePath).mkdirs() } catch (_: Exception) {}
            pb.environment()["PROOT_TMP_DIR"] = tmpDir.absolutePath
            pb.start()
        } catch (e: Exception) {
            Log.w(logTag, "$tag spawn hatası: ${e.message}")
            null
        }
    }

    private fun stopInternal() {
        for (proc in listOfNotNull(xvncProcess, x11vncProcess, xvfbProcess)) {
            try {
                proc.destroy()
                // 500ms sonra hâlâ yaşıyorsa zorla öldür
                Thread.sleep(80)
                try {
                    proc.exitValue()
                } catch (_: IllegalThreadStateException) {
                    proc.destroyForcibly()
                }
            } catch (_: Exception) { }
        }
        xvfbProcess = null
        x11vncProcess = null
        xvncProcess = null
    }

    private fun Process.bestEffortPid(): Long = try {
        javaClass.getMethod("pid").invoke(this) as? Long ?: -1L
    } catch (_: Throwable) { -1L }
}

// ──────────────────────────────────────────────────────────────────────────
//  VNC ekran yaşam-döngüsü yöneticisi (tekil)
// ──────────────────────────────────────────────────────────────────────────

/**
 * VNC ekran yaşam-döngüsü yöneticisi (tekil).
 *
 * [ensureReady]: arka-ucu başlatır, `localhost:5900` TCP portunun
 * açılmasını [timeoutMs] boyunca yoklar; hazırsa [VncStatus.Ready] döner.
 * Başarısızlıkta durum akışı [VncStatus.Failed] olur.
 *
 * Eski [X11DisplayService] ile aynı `DisplayStatus` API'sini DESTEKLER
 * (adaptör) — [ProotGuiLauncher] geçişi için [ensureReadyCompat] ve
 * [statusCompat] sağlanmıştır. Yeni kod doğrudan [status] + [VncStatus]
 * kullanmalıdır.
 */
@Singleton
class VncDisplayService @Inject constructor(
    @ApplicationContext private val context: Context,
    private val config: SandboxConfig,
    private val backend: VncServerBackend,
) {

    /** VNC uç noktası (her zaman `127.0.0.1:5900` + `:1`). */
    val endpoint: VncEndpoint
        get() = VncEndpoint(
            display = config.vncDisplay,
            host = config.vncHost,
            port = config.vncPort,
            geometry = config.vncGeometry,
        )

    private val _status = MutableStateFlow<VncStatus>(VncStatus.Stopped)
    val status: StateFlow<VncStatus> = _status.asStateFlow()

    val backendName: String get() = backend.name

    /**
     * VNC sunucusunu hazırlar (idempotent).
     * @param timeoutMs Portun açılmasını bekleme süresi (varsayılan 15 sn;
     *   Xvfb + x11vnc iki-süreç başlatması için yeterli).
     */
    suspend fun ensureReady(timeoutMs: Long = 15_000L): VncStatus =
        withContext(Dispatchers.IO) {
            when (val cur = _status.value) {
                is VncStatus.Ready -> {
                    if (isPortOpen(cur.endpoint.host, cur.endpoint.port, 300)) {
                        return@withContext cur
                    }
                    // Sunucu çökmüş → yeniden dene
                }
                is VncStatus.Starting -> return@withContext cur
                else -> Unit
            }
            _status.value = VncStatus.Starting
            val started = backend.start()
            if (started.isFailure) {
                val e = started.exceptionOrNull()
                val msg = e?.message
                val err = when {
                    msg?.contains("VNC devre dışı") == true -> VncError.VNC_DISABLED
                    msg?.contains("sandbox kurulu değil") == true -> VncError.SANDBOX_MISSING
                    msg?.contains("Xvfb") == true || msg?.contains("x11vnc") == true ||
                        msg?.contains("Xvnc") == true -> VncError.BACKEND_MISSING
                    else -> VncError.SPAWN_FAILED
                }
                return@withContext fail(err, msg)
            }
            val deadline = SystemClock.elapsedRealtime() + timeoutMs
            try {
                while (SystemClock.elapsedRealtime() < deadline) {
                    if (isPortOpen(endpoint.host, endpoint.port, 300)) {
                        val ready = VncStatus.Ready(endpoint)
                        _status.value = ready
                        Log.i("XVault:VNC", "VNC hazır ${endpoint.address()} DISPLAY=${endpoint.display}")
                        return@withContext ready
                    }
                    delay(200L)
                }
            } catch (_: Exception) {
                return@withContext fail(VncError.INTERRUPTED, null)
            }
            fail(VncError.PORT_TIMEOUT, backend.name)
        }

    /** Sunucuyu durdurur ve durumu sıfırlar. */
    fun shutdown() {
        try { backend.stop() } catch (_: Exception) { }
        _status.value = VncStatus.Stopped
    }

    private fun fail(error: VncError, detail: String?): VncStatus {
        val s = VncStatus.Failed(error, detail)
        _status.value = s
        Log.w("XVault:VNC", "VNC hata $error detail=$detail")
        return s
    }

    // ── Eski X11 API ile uyum (geçiş dönemi) ────────────────────────────

    /**
     * Eski [X11DisplayService.ensureReady] imzası için adaptör.
     * Yeni VNC durumunu eski [DisplayStatus] tipine çevirir — böylece
     * [ProotGuiLauncher] kademeli taşınabilir.
     */
    suspend fun ensureReadyCompat(timeoutMs: Long = 15_000L): DisplayStatus {
        return when (val s = ensureReady(timeoutMs)) {
            is VncStatus.Ready -> DisplayStatus.Ready(
                DisplayEndpoint(
                    display = s.endpoint.display,
                    hostSocket = File(context.filesDir, "vnc/${s.endpoint.port}"),
                    guestSocketPath = "/tmp/.X11-unix/X${s.endpoint.displayNumber()}",
                ),
            )
            is VncStatus.Failed -> DisplayStatus.Failed(
                when (s.error) {
                    VncError.VNC_DISABLED, VncError.SANDBOX_MISSING -> DisplayError.BACKEND_UNAVAILABLE
                    VncError.BACKEND_MISSING -> DisplayError.BACKEND_UNAVAILABLE
                    VncError.SPAWN_FAILED -> DisplayError.SPAWN_FAILED
                    VncError.PORT_TIMEOUT -> DisplayError.SOCKET_TIMEOUT
                    VncError.INTERRUPTED -> DisplayError.INTERRUPTED
                },
                s.detail,
            )
            is VncStatus.Starting -> DisplayStatus.Starting
            is VncStatus.Stopped -> DisplayStatus.Stopped
        }
    }
}

// ──────────────────────────────────────────────────────────────────────────
//  TCP yardımcıları
// ──────────────────────────────────────────────────────────────────────────

internal fun isPortOpen(host: String, port: Int, timeoutMs: Int = 300): Boolean {
    return try {
        Socket().use { s ->
            s.tcpNoDelay = true
            s.connect(InetSocketAddress(host, port), timeoutMs)
            true
        }
    } catch (_: Exception) {
        false
    }
}
