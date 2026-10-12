package com.xfolder.secure.vault.terminal

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.xfolder.secure.boot.LiveLogRepository
import com.xfolder.secure.vault.desktop.GuestCommand
import com.xfolder.secure.vault.desktop.PreflightProblem
import com.xfolder.secure.vault.desktop.SandboxConfig
import com.xfolder.secure.vault.desktop.SandboxRuntime
import com.xfolder.secure.vault.virt.GuestPath
import com.xfolder.secure.vault.virt.HybridVirtualizationEngine
import com.xfolder.secure.vault.virt.SandboxManager
import dagger.hilt.android.lifecycle.HiltViewModel
import java.io.File
import javax.inject.Inject
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Terminal açılamama nedeni (kullanıcıya somut ve eyleme dönük gösterilir).
 *
 *  - [RootfsProblem]: rootfs yok/bozuk → otomatik kurtarma başlatılır;
 *    arayüz "Rootfs İndir ve Kur" eylemini sunar.
 *  - [RuntimeProblem]: PRoot/yükleyici/geçici dizin eksik → yeniden kurulum
 *    yardımcı OLMAZ; neden listelenir.
 *  - [InstallFailed]: kurulum (ağ, sha256 uyuşmazlığı vb.) başarısız.
 */
sealed interface TerminalFault {
    val message: String

    data class RootfsProblem(override val message: String) : TerminalFault
    data class RuntimeProblem(
        override val message: String,
        val problems: List<PreflightProblem>,
    ) : TerminalFault
    data class InstallFailed(override val message: String) : TerminalFault
}

/**
 * X-Vault Terminal — uçbirim ViewModel'i.
 *
 * Tek etkin [PtySession] barındırır. Açılış sırası:
 *  1. Rootfs bütünlüğü ([SandboxConfig.rootfsCheck]) — bozuksa otomatik
 *     kurtarma (yeniden kurulum) başlar, oturum kurulum bitince açılır.
 *  2. Ön koşullar ([SandboxRuntime.preflight]) — eksikse neden gösterilir.
 *  3. Oturum: `proot -r … -0 …` (tek PRoot kipi, seccomp'lu).
 */
@OptIn(ExperimentalCoroutinesApi::class)
@HiltViewModel
class TerminalViewModel @Inject constructor(
    private val config: SandboxConfig,
    private val virtEngine: HybridVirtualizationEngine,
    private val sandboxManager: SandboxManager,
    private val terminalPrefs: TerminalPrefs,
    private val liveLogs: LiveLogRepository,
) : ViewModel() {

    /** Sanallaştırma motoru durumu (UI rozeti). */
    val virtState: StateFlow<HybridVirtualizationEngine.State> = virtEngine.state

    /**
     * Ağlı geliştirici kabuğu (XV_SECCOMP_NET=1).
     *
     * DURUM GÖRÜNÜR OLSUN DİYE AYRICA YAYINLANIR: kullanıcı "internete
     * çıkamıyorum" dediğinde ağın kapalı mı yoksa DNS/ağ mı bozuk olduğu
     * ayırt edilemiyordu — hiçbir yerde gösterilmiyordu. Değişiklik
     * YALNIZ yeni oturuma düşer (çalışan oturumun izinleri değiştirilemez).
     */
    val netEnabled: StateFlow<Boolean> = terminalPrefs.devNetShell

    private val session = MutableStateFlow<PtySession?>(null)

    val frame: StateFlow<VtFrame?> = session
        .flatMapLatest { it?.frame ?: flowOf(null) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000L), null)

    val title: StateFlow<String> = session
        .flatMapLatest { it?.title ?: flowOf("Terminal") }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000L), "Terminal")

    val status: StateFlow<PtySession.Status> = session
        .flatMapLatest { it?.status ?: flowOf(PtySession.Status.Starting) }
        .stateIn(
            viewModelScope,
            SharingStarted.WhileSubscribed(5_000L),
            PtySession.Status.Starting,
        )

    val bellSeq: StateFlow<Int> = session
        .flatMapLatest { it?.bellSeq ?: flowOf(0) }
        .stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000L), 0)

    private val _installed = MutableStateFlow(config.isInstalled())
    val installed: StateFlow<Boolean> = _installed.asStateFlow()

    /** Sandbox kurulum durumu (ilk-açılış ve yeniden kurulum ilerlemesi). */
    val installState: StateFlow<SandboxManager.InstallState> = sandboxManager.state

    private val _fault = MutableStateFlow<TerminalFault?>(null)
    val fault: StateFlow<TerminalFault?> = _fault.asStateFlow()

    /** Kurulum bitince otomatik-başlatma isteği. */
    private var wantStart = false

    init {
        viewModelScope.launch {
            status.collect { current ->
                when (current) {
                    is PtySession.Status.Failed -> liveLogs.error("terminal", current.message)
                    is PtySession.Status.Exited -> {
                        if (current.bySignal || current.code > 0) {
                            val detail = if (current.bySignal) {
                                "Terminal süreci sinyal ${current.code} ile sonlandı"
                            } else {
                                "Terminal süreci çıkış kodu ${current.code} ile sonlandı"
                            }
                            liveLogs.error("terminal", detail)
                        }
                    }
                    else -> Unit
                }
            }
        }
        viewModelScope.launch {
            sandboxManager.state.collect { st ->
                when (st) {
                    is SandboxManager.InstallState.Failed -> {
                        _fault.value = TerminalFault.InstallFailed(
                            "sandbox kurulumu başarısız: ${st.reason}",
                        )
                    }
                    is SandboxManager.InstallState.Installed -> {
                        _fault.value = null
                        _installed.value = config.isInstalled()
                        if (wantStart && session.value == null) {
                            wantStart = false
                            start()
                        }
                    }
                    else -> Unit
                }
            }
        }
    }

    /** Oturumu başlatır (idempotent — çalışırken çağrı yoksayılır). */
    fun start(cols: Int = 80, rows: Int = 24) {
        if (session.value != null) return
        liveLogs.info("terminal", "Terminal oturumu başlatılıyor")
        _installed.value = config.isInstalled()

        // 1) Rootfs bütünlüğü. Bozuk/eksikse otomatik kurtarma (yeniden kurulum).
        val check = try {
            config.rootfsCheck()
        } catch (t: Throwable) {
            liveLogs.error("terminal", "Rootfs doğrulaması başarısız", t)
            _fault.value = TerminalFault.RootfsProblem(
                "Rootfs doğrulanamadı: ${t.message ?: t.javaClass.simpleName}",
            )
            return
        }
        if (!check.ok) {
            wantStart = true
            val message = "Sandbox kurulu değil veya bozuk (${check.detail}). Otomatik olarak yeniden kuruluyor."
            liveLogs.warning("terminal", message)
            _fault.value = TerminalFault.RootfsProblem(message)
            sandboxManager.startInstall(force = false)
            return
        }

        // 2) Ön koşullar (PRoot, yükleyici, geçici dizin, rootfs).
        val pre = try {
            SandboxRuntime.preflight(config)
        } catch (t: Throwable) {
            liveLogs.error("terminal", "PRoot ön koşul denetimi çalışmadı", t)
            _fault.value = TerminalFault.RuntimeProblem(
                message = t.message ?: t.javaClass.simpleName,
                problems = emptyList(),
            )
            return
        }
        if (!pre.ok) {
            val details = pre.details.joinToString(" • ")
            liveLogs.error("terminal", "PRoot ön koşulu sağlanmadı: $details")
            _fault.value = TerminalFault.RuntimeProblem(
                message = details,
                problems = pre.problems,
            )
            return
        }
        _fault.value = null

        viewModelScope.launch {
            // Kernel page size Android API seviyesinden tahmin edilmez; JNI
            // sysconf(_SC_PAGESIZE) ile runtime ELF'leri ölçülür. ELF ABI
            // başlıkları uygulamanın kendi UID'siyle salt-okunur incelenir.
            val diagnosticReports = try {
                withContext(Dispatchers.IO) {
                    val guestShell = SandboxRuntime.terminalShellGuestPath(config)
                    val guestExecutable = GuestPath.resolve(config.rootfsDir, guestShell)
                    val seccompLibrary = config.prootBinary?.parentFile?.let { File(it, "libxvault.so") }
                    val pageSize = runCatching { PtyNative.nativeSystemPageSizeBytes() }
                        .getOrNull()
                        ?.takeIf { it > 0 }
                    val pageReport = RuntimePageSizeCompatibility.inspect(
                        pageSizeBytes = pageSize,
                        prootBinary = config.prootBinary,
                        loaderBinary = config.prootLoaderBinary,
                        additionalBinaries = listOf("konuk:$guestShell" to guestExecutable),
                    )
                    val abiReport = RuntimeElfAbiCompatibility.inspect(
                        rootfs = config.rootfsDir,
                        guestPath = guestShell,
                        seccompLibrary = seccompLibrary,
                        prootBinary = config.prootBinary,
                        loaderBinary = config.prootLoaderBinary,
                    )
                    pageReport to abiReport
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                liveLogs.warning(
                    "terminal-compatibility",
                    "ELF/sayfa uyumluluk tanılaması yapılamadı; başlatma sürdürülecek",
                    e,
                )
                null
            }
            diagnosticReports?.let { (pageSizeReport, elfAbiReport) ->
                if (pageSizeReport.alignmentConfirmed) {
                    liveLogs.info("terminal-compatibility", pageSizeReport.logLine())
                } else {
                    liveLogs.warning("terminal-compatibility", pageSizeReport.logLine())
                }
                when {
                    elfAbiReport.hasMismatch ->
                        liveLogs.warning("terminal-compatibility", elfAbiReport.logLine())
                    elfAbiReport.complete ->
                        liveLogs.info("terminal-compatibility", elfAbiReport.logLine())
                    else ->
                        liveLogs.warning("terminal-compatibility", elfAbiReport.logLine())
                }
            }

            // Motor seçimi: pKVM varsa pVM, yoksa PRoot. Hata düşse de
            // uçbirim akışı kesilmez (fallback zaten politika içinde).
            runCatching { virtEngine.ensureStarted() }
                .onFailure { liveLogs.warning("terminal", "Sanallaştırma motoru seçilemedi; fallback denenecek", it) }
            try {
                val traceSyscalls = terminalPrefs.consumeProotTraceNextSession()
                if (traceSyscalls) {
                    liveLogs.warning(
                        "terminal",
                        "Tek kullanımlık PRoot syscall tanılaması açık; seccomp ve ağ politikası değişmedi",
                    )
                }
                val spec = buildSpec(traceSyscalls)
                if (spec == null) {
                    liveLogs.error("terminal", "Kabuk yapılandırması oluşturulamadı")
                    _fault.value = TerminalFault.RuntimeProblem(
                        "kabuk yapılandırması oluşturulamadı",
                        emptyList(),
                    )
                    return@launch
                }
                val s = PtySession(
                    initialCols = cols,
                    initialRows = rows,
                    captureProotSyscallTail = traceSyscalls,
                ) { line ->
                    val severe = line.contains("signal 11", ignoreCase = true) ||
                        line.contains("segmentation fault", ignoreCase = true) ||
                        line.contains("cannot link executable", ignoreCase = true) ||
                        line.contains("proot error:", ignoreCase = true)
                    when {
                        severe -> liveLogs.error("terminal-runtime", line)
                        line.startsWith("proot info:", ignoreCase = true) ->
                            liveLogs.info("terminal-runtime", line)
                        else -> liveLogs.warning("terminal-runtime", line)
                    }
                }
                session.value = s
                liveLogs.info("terminal", "PTY/PRoot süreci başlatılıyor")
                if (s.open(spec, cols, rows)) {
                    if (s.ptracePeekPreservesErrno) {
                        liveLogs.warning(
                            "terminal-compatibility",
                            "ptrace PEEKDATA/POKEDATA geçti; JNI libc başarılı PEEKDATA sonrası errno sentinel'ını korudu. Statik PRoot libc'si farklı olabilir; errno-yamalı tracer kullanılmalı.",
                        )
                    } else {
                        liveLogs.info(
                            "terminal-compatibility",
                            "PRoot ptrace(TRACEME/PEEKDATA/POKEDATA) ön denetimi geçti",
                        )
                    }
                }
            } catch (e: Exception) {
                // Başlatma yolundaki her istisna kullanıcıya nedeniyle gösterilir
                // (uygulama çökmez). CancellationException yukarı iletilir.
                if (e is kotlinx.coroutines.CancellationException) throw e
                liveLogs.error("terminal", "Terminal başlatılamadı", e)
                session.value = null
                _fault.value = TerminalFault.RuntimeProblem(
                    "terminal açılamadı: ${e.javaClass.simpleName}: ${e.message ?: "ayrıntı yok"}",
                    emptyList(),
                )
            }
        }
    }

    /**
     * "Rootfs İndir ve Kur": mevcut kurulumu siler ve sıfırdan indirip kurar
     * (sha256 pinli). Kurulum bitince terminal kendiliğinden açılır.
     */
    fun installRootfs() {
        liveLogs.info("sandbox", "Rootfs kurulumu kullanıcı tarafından başlatıldı")
        wantStart = true
        _fault.value = null
        sandboxManager.startInstall(force = true)
    }

    /** Metin gönderir ([paste] → parantezli-yapıştırma sarılabilir). */
    fun sendText(text: String, paste: Boolean = false) {
        val s = session.value ?: return
        viewModelScope.launch { s.writeText(text, paste) }
    }

    /** Ham bayt gönderir (özel tuşlar, kaçışlar). */
    fun sendBytes(data: ByteArray) {
        val s = session.value ?: return
        viewModelScope.launch { s.write(data) }
    }

    /** Satır gönderir (sonuna CR eklenir). */
    fun sendLine(line: String) {
        sendText(if (line.endsWith("\r") || line.endsWith("\n")) line else "$line\r")
    }

    /** Izgara boyutu (Canvas ölçümünden gelir). */
    fun resize(cols: Int, rows: Int) {
        session.value?.resize(cols, rows)
    }

    /** Oturumu kapatıp yeniden başlatır. */
    fun restart(cols: Int = 80, rows: Int = 24) {
        session.value?.close()
        session.value = null
        start(cols, rows)
    }

    /**
     * Konuk beklenmedik şekilde sonlandığında (SIGSYS=31, çıkış 255) bir
     * SONRAKI oturumda PRoot syscall izini (verbose 5) kurar. Tek kullanımlık:
     * oturum başlarken tüketilir (consumeProotTraceNextSession), seccomp ve ağ
     * politikasını DEĞİŞTİRMEZ — yalnızca iz dökümü açar. Böylece kabuğu öldüren
     * syscall ekranda görünür.
     */
    fun armProotTraceForNextSession() {
        terminalPrefs.setProotTraceNextSession(true)
        liveLogs.warning(
            "terminal",
            "Konuk anormal sonlandı; sonraki oturumda PRoot syscall izi açılacak",
        )
    }

    override fun onCleared() {
        session.value?.close()
        session.value = null
        super.onCleared()
    }

    private fun buildSpec(traceSyscalls: Boolean): GuestCommand? =
        SandboxRuntime.terminalShell(
            config,
            netShell = terminalPrefs.devNetShell.value,
            traceSyscalls = traceSyscalls,
        )

    /**
     * Ağı açar/kapatır. Etkisi YALNIZ YENİ oturuma düşer; çalışan oturumun
     * seccomp filtresi değiştirilemez (kernel kısıtı). Bu yüzden rozet
     * "yeni oturum" notu taşır.
     */
    fun setNetEnabled(enabled: Boolean) {
        terminalPrefs.setDevNetShell(enabled)
    }
}
