package com.xfolder.secure.vault.vnc

import android.net.LocalSocket
import android.net.LocalSocketAddress
import android.util.Log
import com.xfolder.secure.vault.desktop.GuestNet
import com.xfolder.secure.vault.desktop.SandboxConfig
import com.xfolder.secure.vault.desktop.SandboxRuntime
import com.xfolder.secure.vault.terminal.PtySession
import com.xfolder.secure.vault.virt.GuestDistro
import com.xfolder.secure.vault.virt.GuestPath
import java.io.File
import java.io.IOException
import java.util.concurrent.CopyOnWriteArrayList
import javax.inject.Inject
import javax.inject.Singleton
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout

/** Masaüstü (VNC) oturum durumu — arayüzde gösterilir. */
sealed interface VncState {
    /** Oturum yok. */
    data object Idle : VncState

    /** Kurulum/hazırlık sürüyor (phase: Türkçe insan-okur etiket). */
    data class Preparing(val phase: String) : VncState

    /** Xvnc başlatılıyor, RFB el sıkışı bekleniyor. */
    data object Starting : VncState

    /** RFB bağlı; çerçeve boyutu. */
    data class Connected(val width: Int, val height: Int) : VncState

    /** Hata (neden metni). */
    data class Failed(val message: String) : VncState
}

/**
 * Rootless masaüstü oturumu: guest'te `Xvnc` (ayrı süreç) + APK'da RFB istemcisi.
 *
 * GÜVENLİK / LİSANS:
 *  - Xvnc GPL-2.0-or-later'dır; yalnız guest rootfs'inde, PRoot altında ayrı bir
 *    süreç olarak çalışır. APK'ya BAĞLANMAZ; kaynak kodu APK'da yoktur.
 *  - Bağlantı yalnız guest UNIX soketidir (TCP dinleyici kapalı); istemci
 *    (bu sınıf + [RfbClient]) Apache-2.0 kodudur.
 *  - Paket kurulumu (`apk add tigervnc`) AĞ gerektirir; yalnız açık kullanıcı
 *    eyleminde, geçici `XV_SECCOMP_NET=1` kipiyle çalışır.
 *  - Guest GUI süreçleri `XV_SECCOMP_UNIX=1` ile başlatılır: yalnız AF_UNIX.
 *
 * Yaşam döngüsü tek bir [Mutex] ile serileştirilir; çerçeve okuma ayrı bir
 * IO işidir ([pumpLoop]).
 */
@Singleton
class VncSession @Inject constructor(
    private val config: SandboxConfig,
) {
    companion object {
        private const val TAG = "XVault:VNC"
        private const val SOCKET_WAIT_MS = 15_000L
        private const val APK_TIMEOUT_MS = 900_000L
        private const val DNS_PRIMARY = "nameserver 1.1.1.1"
        private const val DNS_SECONDARY = "nameserver 8.8.8.8"
    }

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val lifecycle = Mutex()

    private val _state = MutableStateFlow<VncState>(VncState.Idle)
    val state: StateFlow<VncState> = _state.asStateFlow()

    /** Her çerçeve güncellemesinde artar (görünüm yeniden çizer). */
    private val _frameTick = MutableStateFlow(0L)
    val frameTick: StateFlow<Long> = _frameTick.asStateFlow()

    @Volatile
    private var frame: Framebuffer? = null

    @Volatile
    private var rfb: RfbClient? = null

    @Volatile
    private var socket: LocalSocket? = null

    @Volatile
    private var xvnc: PtySession? = null

    private var pump: Job? = null
    private val guiSessions = CopyOnWriteArrayList<PtySession>()

    /** Geçerli çerçeve (bağlı değilse null). */
    fun currentFrame(): Framebuffer? = frame

    /** Guest'te Xvnc var mı? (Paketler kurulu mu?) */
    fun desktopInstalled(): Boolean = SandboxRuntime.resolveGuestExecutable(config, "Xvnc") != null

    /** Açık kullanıcı eylemi: depo yapılandırır, masaüstü paketlerini kurar (AĞ GEREKİR). */
    suspend fun installDesktop(): Result<Unit> = lifecycle.withLock {
        val result = runCatching {
            withContext(Dispatchers.IO) {
                check(config.isInstalled()) { "sandbox kurulu değil" }
                // KÖK NEDEN 1: depo dalı rootfs'in GERÇEK sürümünden okunur.
                // Sabit "v3.22" kullanılırsa ve rootfs başka bir sürümse
                // apk indeksi eşleştiremez → "update başarısız (kod=1)".
                // KÖK NEDEN 2: paket yöneticisi DAĞITIMA GÖRE seçilir. Eskiden
                // sabit `/sbin/apk` vardı; Kali/Debian içinde bu komut yoktur.
                val distro = GuestDistro.detect(config.rootfsDir)
                if (!distro.isSupported) {
                    throw IOException(
                        "konuk dağıtımı tanınamadı; masaüstü kurulumu apk/apt gerektirir",
                    )
                }
                _state.value = VncState.Preparing(
                    "depolar yapılandırılıyor (${distro.label})",
                )
                configureRepositories(distro)
                ensureResolvConf(distro)
                _state.value = VncState.Preparing("paket listesi güncelleniyor")
                runGuestCommand(VncGuest.updateArgv(distro), APK_TIMEOUT_MS)
                _state.value = VncState.Preparing(
                    "masaüstü paketleri kuruluyor (${distro.label})",
                )
                runGuestCommand(VncGuest.addArgv(distro), APK_TIMEOUT_MS)
                check(desktopInstalled()) { "kurulumdan sonra Xvnc bulunamadı" }
            }
        }
        result.onSuccess { _state.value = VncState.Idle }
            .onFailure { _state.value = VncState.Failed("masaüstü kurulumu başarısız: ${it.message}") }
        result
    }

    /** Xvnc'yi (viewer olmadan) başlatır; zaten çalışıyorsa no-op. */
    suspend fun ensureServer(): Result<Unit> = lifecycle.withLock {
        runCatching {
            withContext(Dispatchers.IO) {
                startServerLocked(VncGuest.DEFAULT_WIDTH, VncGuest.DEFAULT_HEIGHT)
            }
        }.onFailure { _state.value = VncState.Failed("masaüstü başlatılamadı: ${it.message}") }
    }

    /** Masaüstünü açar: Xvnc'yi başlatır ve RFB'ye bağlanır. */
    suspend fun connect(
        width: Int = VncGuest.DEFAULT_WIDTH,
        height: Int = VncGuest.DEFAULT_HEIGHT,
    ): Result<Unit> = lifecycle.withLock {
        if (rfb != null) return@withLock Result.success(Unit)
        _state.value = VncState.Starting
        val result = runCatching {
            withContext(Dispatchers.IO) {
                startServerLocked(width, height)
                connectViewerLocked()
            }
        }
        result.onFailure {
            teardownViewer()
            _state.value = VncState.Failed("bağlantı kurulamadı: ${it.message}")
        }
        result
    }

    /** Fare olayı (uzak koordinat). Bağlı değilse yoksayılır. */
    fun pointer(buttonMask: Int, x: Int, y: Int) {
        rfb?.let { runCatching { it.pointer(buttonMask, x, y) } }
    }

    /** Tuş olayı (X11 keysym). Bağlı değilse yoksayılır. */
    fun key(down: Boolean, keysym: Int) {
        rfb?.let { runCatching { it.key(down, keysym) } }
    }

    /**
     * Guest GUI uygulaması başlatır (`DISPLAY=:1`, yalnız AF_UNIX seccomp).
     * [argv] mutlak konuk yolu ile başlamalıdır (çözümleme çağırana aittir).
     */
    suspend fun launchApp(argv: List<String>): Result<Unit> = withContext(Dispatchers.IO) {
        runCatching {
            check(xvnc?.status?.value is PtySession.Status.Running) { "masaüstü çalışmıyor" }
            val session = PtySession(80, 24)
            val cmd = SandboxRuntime.command(
                config,
                argv,
                GuestNet.UNIX_SOCKETS,
                display = VncGuest.DISPLAY,
            )
            check(session.open(cmd, 80, 24)) { "uygulama süreci açılamadı" }
            guiSessions += session
        }
    }

    /** Masaüstü oturumunu tamamen kapatır (görüntüleyici, Xvnc ve GUI süreçleri). */
    suspend fun stop() {
        lifecycle.withLock {
            teardownViewer()
            guiSessions.forEach { runCatching { it.close() } }
            guiSessions.clear()
            runCatching { xvnc?.close() }
            xvnc = null
            _state.value = VncState.Idle
        }
    }

    // ── Yaşam döngüsü yardımcıları (lifecycle kilidi altında) ──────

    private suspend fun startServerLocked(width: Int, height: Int) {
        val running = xvnc
        if (running != null && running.status.value is PtySession.Status.Running) return
        val xvncPath = SandboxRuntime.resolveGuestExecutable(config, "Xvnc")
            ?: throw IOException("masaüstü paketleri kurulu değil (Xvnc yok)")
        val sock = VncGuest.hostSocket(config)
            ?: throw IOException("soket yolu çözülemedi")
        if (!VncGuest.socketPathFits(sock)) throw IOException("soket yolu UNIX sınırını aşıyor")
        sock.parentFile?.mkdirs()
        sock.delete()  // önceki çökmeden kalan soket

        val session = PtySession(120, 40)
        val cmd = SandboxRuntime.command(
            config,
            VncGuest.xvncArgv(xvncPath, width, height),
            GuestNet.UNIX_SOCKETS,
            display = VncGuest.DISPLAY,
        )
        if (!session.open(cmd, 120, 40)) {
            val reason = (session.status.value as? PtySession.Status.Failed)?.message ?: "bilinmiyor"
            throw IOException("Xvnc başlatılamadı: $reason")
        }
        xvnc = session
        awaitSocket(sock, session)
    }

    private suspend fun awaitSocket(sock: File, session: PtySession) {
        val deadline = System.currentTimeMillis() + SOCKET_WAIT_MS
        while (System.currentTimeMillis() < deadline) {
            if (sock.exists()) return
            when (val st = session.status.value) {
                is PtySession.Status.Exited, is PtySession.Status.Failed ->
                    throw IOException("Xvnc beklenmeden kapandı: $st")
                else -> Unit
            }
            delay(100L)
        }
        throw IOException("Xvnc soketi zaman aşımına uğradı (${SOCKET_WAIT_MS} ms)")
    }

    private suspend fun connectViewerLocked() {
        val sock = VncGuest.hostSocket(config) ?: throw IOException("soket yolu çözülemedi")
        val ls = LocalSocket()
        try {
            ls.connect(LocalSocketAddress(sock.absolutePath, LocalSocketAddress.Namespace.FILESYSTEM))
        } catch (e: IOException) {
            runCatching { ls.close() }
            throw e
        }
        socket = ls
        val client = RfbClient(ls.inputStream, ls.outputStream, listener)
        client.handshake()
        rfb = client
        _state.value = VncState.Connected(client.width, client.height)
        pump = scope.launch { pumpLoop(client) }
    }

    private suspend fun pumpLoop(client: RfbClient) {
        try {
            while (currentCoroutineContext().isActive) {
                if (!client.pumpOne()) break
            }
            if (rfb === client) {
                _state.value = VncState.Failed("masaüstü bağlantısı kapandı")
            }
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            Log.w(TAG, "RFB okuma sonlandı: ${e.javaClass.simpleName}")
            if (rfb === client) {
                _state.value = VncState.Failed("bağlantı koptu: ${e.message}")
            }
        } finally {
            if (rfb === client) teardownViewer()
        }
    }

    private val listener = object : RfbClient.Listener {
        override fun onResize(fb: Framebuffer) {
            frame = fb
            if (_state.value is VncState.Connected) {
                _state.value = VncState.Connected(fb.width, fb.height)
            }
        }

        override fun onUpdate(fb: Framebuffer, rects: Int) {
            frame = fb
            _frameTick.value = _frameTick.value + 1L
        }
    }

    @Synchronized
    private fun teardownViewer() {
        rfb = null
        frame = null
        runCatching { socket?.close() }
        socket = null
        pump?.cancel()
        pump = null
    }

    /** Guest'te tek komut çalıştırır (ağ kipi FULL); başarısız çıkış → hata. */
    /**
     * Konuk komutunu çalıştırır (TAM AĞ — kurulum indirme yapar).
     *
     * Başarısızlıkta konuk ekran metni de hataya eklenir: yalnızca
     * "update başarısız (kod=1)" görmek sebebi gizliyordu (depo sürümü
     * uyuşmazlığı mı, DNS mi, ağ mı?) ve teşhis imkânsız oluyordu.
     */
    private suspend fun runGuestCommand(argv: List<String>, timeoutMs: Long) {
        // Ekranı büyük tut: apk'ın hata çıktısı görünür kalsın.
        val cols = 160
        val rows = 100
        val session = PtySession(cols, rows)
        val cmd = SandboxRuntime.command(config, argv, GuestNet.FULL)
        check(session.open(cmd, cols, rows)) { "komut başlatılamadı: ${argv.last()}" }
        try {
            val st = withTimeout(timeoutMs) {
                session.status.first {
                    it is PtySession.Status.Exited || it is PtySession.Status.Failed
                }
            }
            val ok = st is PtySession.Status.Exited && st.code == 0 && !st.bySignal
            if (!ok) {
                val code = (st as? PtySession.Status.Exited)?.code
                val out = guestScreenText(session)
                throw IOException(
                    buildString {
                        append("${argv.last()} başarısız (kod=${code ?: "?"})")
                        if (out.isNotBlank()) {
                            append("\n--- konuk çıktısı ---\n")
                            append(out)
                        }
                    },
                )
            }
        } finally {
            runCatching { session.close() }
        }
    }

    /** Oturumun ekran metni (teşhis için; yalnızca görünür bölge). */
    private fun guestScreenText(session: PtySession): String {
        val f = session.frame.value ?: return ""
        return f.rows
            .map { spans -> spans.joinToString("") { it.text }.trimEnd() }
            .dropLastWhile { it.isBlank() }
            .joinToString("\n")
            .trim()
    }

    private fun writeGuestFile(guestPath: String, content: String) {
        val f = GuestPath.resolve(config.rootfsDir, guestPath)
            ?: throw IOException("geçersiz konuk yolu: $guestPath")
        f.parentFile?.mkdirs()
        f.writeText(content, Charsets.UTF_8)
    }

    /** DNS yoksa genel çözümleyicileri yazar (apk ağ erişimi için). */
    private fun ensureResolvConf(distro: GuestDistro) {
        val f = GuestPath.resolve(config.rootfsDir, "/etc/resolv.conf") ?: return
        if (!f.isFile || f.length() == 0L) {
            writeGuestFile("/etc/resolv.conf", "$DNS_PRIMARY\n$DNS_SECONDARY\n")
        }
    }
    /**
     * Dağıtımın depo dosyasını yazar.
     *
     * Alpine: `/etc/apk/repositories` — rootfs sürümüyle AYNI dal (sabit dal
     *          kullanmak apk indeks uyuşmazlığına yol açıyordu).
     * Debian/Kali/Ubuntu: `/etc/apt/sources.list` varsayılanı genelde
     *          yeterlidir; yalnızca boşsa resmi ayna yazılır.
     */
    private fun configureRepositories(distro: GuestDistro) {
        when (distro) {
            GuestDistro.ALPINE -> {
                val branch = VncGuest.alpineBranch(config.rootfsDir)
                writeGuestFile(
                    "/etc/apk/repositories",
                    VncGuest.repositoriesFile(branch),
                )
            }
            GuestDistro.DEBIAN, GuestDistro.KALI, GuestDistro.UBUNTU -> {
                val f = GuestPath.resolve(config.rootfsDir, "/etc/apt/sources.list")
                if (f != null && (!f.isFile || f.length() == 0L)) {
                    writeGuestFile(
                        "/etc/apt/sources.list",
                        VncGuest.debianSources(distro),
                    )
                }
            }
            GuestDistro.UNKNOWN -> Unit
        }
    }

}
