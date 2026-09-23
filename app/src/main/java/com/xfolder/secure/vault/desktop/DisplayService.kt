package com.xfolder.secure.vault.desktop

import android.content.Context
import android.os.SystemClock
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext

/**
 * X-Vault Masaüstü — gömülü X11 ekran ucu (DEPRECATED — VNC kullanın).
 *
 * Eski mimari: konuk (`DISPLAY=:0`) ile host arasındaki TEK köprü,
 * uygulama-özel dizindeki UNIX soketiydi: `…/files/x11/X0` → konukta
 * `/tmp/.X11-unix/X0` ([prootBindArgs]). TCP YOKTU.
 *
 * Yeni mimari (VNC): proot içinde `Xvfb :1 + x11vnc/TigerVNC → localhost:5900`,
 * Android `127.0.0.1:5900`'e VNC client ile bağlanır; `x11_bridge` tamamen
 * kaldırıldı. Bu dosya yalnızca geriye dönük test uyumu için korunur —
 * yeni kod [VncDisplayService] / [VncEndpoint] kullanmalıdır.
 *
 * @param display `:0`…`:99` (şırınga koruması: kalıp denetimi).
 * @deprecated VNC
 */
data class DisplayEndpoint(
    val display: String = ":0",
    val hostSocket: File,
    val guestSocketPath: String = "/tmp/.X11-unix/X0",
) {
    init {
        require(display.matches(Regex(":[0-9]{1,2}"))) {
            "geçersiz DISPLAY: $display"
        }
        require(guestSocketPath.startsWith("/tmp/.X11-unix/X")) {
            "beklenmeyen konuk soket yolu: $guestSocketPath"
        }
    }

    /** Konağa aktarılan ortam (`proot … env DISPLAY=:0 …`). */
    fun env(): Map<String, String> = mapOf("DISPLAY" to display)

    /**
     * PRoot bağlama bayrakları (`-b/--bind host:konuk`).
     *
     * ⚠️ GÜVENLİK: [allowRoots] verilirse soket yolu bu köklerin ALTINDA
     * olmalıdır; aksi hâlde bağlama YAPILMAZ (boş liste) — kötü
     * yapılandırılmış bir soket yolu sandbox'a keyfî host dizini açamaz.
     */
    fun bindArgs(flag: String = "--bind", allowRoots: List<File> = emptyList()): List<String> {
        if (allowRoots.isNotEmpty()) {
            val canon = try {
                hostSocket.canonicalPath
            } catch (_: Exception) {
                return emptyList()
            }
            val ok = allowRoots.any { r ->
                val rc = try {
                    r.canonicalPath
                } catch (_: Exception) {
                    return@any false
                }
                canon == rc || canon.startsWith("$rc/")
            }
            if (!ok) return emptyList()
        }
        return listOf(flag, "${hostSocket.absolutePath}:$guestSocketPath")
    }
}

/** Ekran hata kodları (arayüz mesajlarıyla birlikte). */
enum class DisplayError(val code: Int, val message: String) {
    BACKEND_UNAVAILABLE(1, "X11 arka ucu kullanılamıyor"),
    PROVIDER_MISSING(2, "X11 sağlayıcı uygulaması kurulu değil"),
    SPAWN_FAILED(3, "X11 sunucusu başlatılamadı"),
    SOCKET_TIMEOUT(4, "X11 soketi zaman aşımına uğradı"),
    INTERRUPTED(5, "ekran başlatma kesildi"),
}

/** Ekran yaşam-döngüsü durumu (arayüzde gözlenir). */
sealed interface DisplayStatus {
    data object Stopped : DisplayStatus
    data object Starting : DisplayStatus
    data class Ready(val endpoint: DisplayEndpoint) : DisplayStatus
    data class Failed(val error: DisplayError, val detail: String?) : DisplayStatus
}

/**
 * X sunucusu arka-uç dikişi. İki gerçekleme vardır:
 *  - [EmbeddedX11Backend]: gömülü NDK sunucusu (HENÜZ YOK — stub,
 *    fail-closed). `x11_bridge.cpp` gerçek sunucuyla değiştirilince
 *    bu sınıf soket oluşturmayı üstlenir.
 *  - [ExternalX11AppBackend]: harici X11 sağlayıcı uygulamayı
 *    (Termux-X11 tabanlı) intent ile başlatır; soket oluşumu beklenir.
 */
interface XServerBackend {
    val name: String

    /**
     * Sunucuyu başlatır. Soketin GÖZLENMESİ çağırana aittir
     * ([X11DisplayService.ensureReady]).
     */
    suspend fun start(hostSocket: File): Result<Unit>

    /** Sunucuyu durdurur (harici uygulamada boştur). */
    fun stop()
}

/**
 * @deprecated X11 soket köprüsü kaldırıldı — VNC kullanın.
 * Gömülü X11 stub'u artık kullanılmıyor; VNC arka-ucu
 * [com.xfolder.secure.vault.desktop.ProotVncBackend] üzerinden
 * `Xvfb :1 + x11vnc → localhost:5900` sağlar. Bu sınıf yalnızca
 * geriye dönük test uyumu için tutulur ve her zaman başarısız döner.
 */
@Deprecated("VNC tabanlı VncDisplayService kullanın — x11_bridge kaldırıldı")
class EmbeddedX11Backend @Inject constructor() : XServerBackend {
    override val name: String = "embedded-stub-deprecated"

    override suspend fun start(hostSocket: File): Result<Unit> =
        Result.failure(
            UnsupportedOperationException(
                "X11 gömülü sunucusu kaldırıldı — VNC kullanın: " +
                    "SandboxConfig.vncEnabled=true, VncDisplayService.ensureReady() → localhost:5900",
            ),
        )

    override fun stop() {
        // Başlatılmamış sunucu: yapacak iş yok.
    }
}

/**
 * Harici X11 sağlayıcıyı (ayrı APK) başlatır.
 *
 * NOT: Termux-X11 GPL-3.0 lisanslıdır — ayrı paket olarak kurulum,
 * lisans sınırını süreç-seviyesinde korur (bkz. `docs/MODULE_DESKTOP_GUI.md`).
 */
class ExternalX11AppBackend(
    private val context: Context,
    private val packageName: String,
) : XServerBackend {
    override val name: String = "external-app:$packageName"

    override suspend fun start(hostSocket: File): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                val pm = context.packageManager
                val intent = pm.getLaunchIntentForPackage(packageName)
                    ?: throw IllegalStateException("$packageName kurulu değil")
                intent.addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK)
                context.startActivity(intent)
            }
        }

    override fun stop() {
        // Harici uygulamanın yaşam döngüsü kendisine aittir.
    }
}

/**
 * X11 ekran yaşam-döngüsü yöneticisi (DEPRECATED — VNC kullanın).
 *
 * Geriye dönük uyum için korunur; Hilt artık [VncDisplayService] sağlar.
 * Yeni kod doğrudan [VncDisplayService.ensureReady] (localhost:5900) kullanmalıdır.
 * Bu sınıfın [ensureReady] çağrıları VNC adaptörü üzerinden yönlenir.
 */
@Deprecated("VNC tabanlı VncDisplayService kullanın — x11_bridge kaldırıldı")
@Singleton
class X11DisplayService @Inject constructor(
    @ApplicationContext private val context: Context,
    private val backend: XServerBackend,
) {

    /** Host-tarafı soket dosyası (`files/x11/X0`, uygulama-özel). */
    val socketFile: File
        get() = File(File(File(context.filesDir.absolutePath), "x11"), "X0")

    /** Geçerli uç (soket henüz oluşmamış olabilir). */
    val endpoint: DisplayEndpoint
        get() = DisplayEndpoint(hostSocket = socketFile)

    private val _status = MutableStateFlow<DisplayStatus>(DisplayStatus.Stopped)
    val status: StateFlow<DisplayStatus> = _status.asStateFlow()

    val backendName: String get() = backend.name

    suspend fun ensureReady(timeoutMs: Long = 10_000L): DisplayStatus =
        withContext(Dispatchers.IO) {
            when (val cur = _status.value) {
                is DisplayStatus.Ready -> {
                    // VNC adaptöründe port kontrolü, yoksa soket.
                    if (isVncAdapterBackend()) {
                        if (isVncPortOpen()) return@withContext cur
                    } else if (cur.endpoint.hostSocket.exists()) return@withContext cur
                }
                is DisplayStatus.Starting -> return@withContext cur
                else -> Unit
            }
            _status.value = DisplayStatus.Starting
            try {
                socketFile.parentFile?.mkdirs()
            } catch (_: Exception) {
                return@withContext fail(DisplayError.SPAWN_FAILED, "x11 dizini açılamadı")
            }
            val started = backend.start(socketFile)
            if (started.isFailure) {
                val e = started.exceptionOrNull()
                val code = if (e is IllegalStateException &&
                    e.message?.contains("kurulu değil") == true
                ) {
                    DisplayError.PROVIDER_MISSING
                } else {
                    DisplayError.BACKEND_UNAVAILABLE
                }
                return@withContext fail(code, e?.message)
            }
            // VNC adaptöründe UNIX soketi yerine TCP portu beklenir.
            if (isVncAdapterBackend()) {
                val deadline = SystemClock.elapsedRealtime() + timeoutMs
                try {
                    while (SystemClock.elapsedRealtime() < deadline) {
                        if (isVncPortOpen()) {
                            // Geriye dönük uyum için dummy soket dosyası oluştur
                            // (eski kod hostSocket.exists() bekleyebilir).
                            try {
                                socketFile.parentFile?.mkdirs()
                                if (!socketFile.exists()) socketFile.createNewFile()
                            } catch (_: Exception) { }
                            val ready = DisplayStatus.Ready(endpoint)
                            _status.value = ready
                            return@withContext ready
                        }
                        delay(200L)
                    }
                } catch (_: Exception) {
                    return@withContext fail(DisplayError.INTERRUPTED, null)
                }
                return@withContext fail(DisplayError.SOCKET_TIMEOUT, backend.name + " (VNC port 5900 açılmadı)")
            }
            val deadline = SystemClock.elapsedRealtime() + timeoutMs
            try {
                while (SystemClock.elapsedRealtime() < deadline) {
                    if (socketFile.exists()) {
                        val ready = DisplayStatus.Ready(endpoint)
                        _status.value = ready
                        return@withContext ready
                    }
                    delay(100L)
                }
            } catch (_: Exception) {
                return@withContext fail(DisplayError.INTERRUPTED, null)
            }
            fail(DisplayError.SOCKET_TIMEOUT, backend.name)
        }

    private fun isVncAdapterBackend(): Boolean =
        backend.name.startsWith("vnc-adapter") || backend.name.startsWith("vnc-proot")

    private fun isVncPortOpen(host: String = "127.0.0.1", port: Int = 5900): Boolean {
        return try {
            java.net.Socket().use { s ->
                s.connect(java.net.InetSocketAddress(host, port), 300)
                true
            }
        } catch (_: Exception) { false }
    }

    /** Sunucuyu durdurur ve durumu sıfırlar. */
    fun shutdown() {
        try {
            backend.stop()
        } catch (_: Exception) {
            // Yoksay.
        }
        _status.value = DisplayStatus.Stopped
    }

    private fun fail(error: DisplayError, detail: String?): DisplayStatus {
        val s = DisplayStatus.Failed(error, detail)
        _status.value = s
        return s
    }
}
