package com.xfolder.secure.vault.terminal

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.xfolder.secure.vault.desktop.SandboxConfig
import com.xfolder.secure.vault.desktop.X11DisplayService
import com.xfolder.secure.vault.virt.HybridVirtualizationEngine
import com.xfolder.secure.vault.virt.SandboxManager
import dagger.hilt.android.lifecycle.HiltViewModel
import javax.inject.Inject
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/**
 * X-Vault Terminal — uçbirim ViewModel'i.
 *
 * Tek etkin [PtySession] barındırır; oturum akışları
 * ([frame]/[title]/[status]/[bellSeq]) arayüze yansıtılır.
 * [restart] eski oturumu kapatıp yenisini üretir.
 *
 * Kabuk, [SandboxConfig] ile kurulur; X11 soketi mevcutsa konukta
 * `/tmp/.X11-unix/X0` olarak bağlanır (uçbirimden GUI uygulaması
 * başlatma — örn. `firefox &` — çalışır).
 */
@OptIn(ExperimentalCoroutinesApi::class)
@HiltViewModel
class TerminalViewModel @Inject constructor(
    private val config: SandboxConfig,
    private val displayService: X11DisplayService,
    private val virtEngine: HybridVirtualizationEngine,
    private val sandboxManager: SandboxManager,
    private val terminalPrefs: TerminalPrefs,
) : ViewModel() {

    /**
     * Sanallaştırma motoru durumu (UI rozeti).
     *
     * Uçbirim hangi motorda çalıştığını KULLANICIYA SÖYLER:
     * "pKVM korumalı pVM" ya da "PRoot fallback" — sessiz fark YOK.
     */
    val virtState: StateFlow<HybridVirtualizationEngine.State> = virtEngine.state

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

    /** Sandbox kurulum durumu (İzole Alan ilk-açılış kurulumu). */
    val installState: StateFlow<SandboxManager.InstallState> = sandboxManager.state

    private val _error = MutableStateFlow<String?>(null)
    val error: StateFlow<String?> = _error.asStateFlow()

    /** Kurulum bitince otomatik-başlatma isteği (kullanıcı denediyse true). */
    private var wantStart = false

    init {
        // Kurulum bittiğinde bekleyen başlatma isteğini yerine getir
        // (kullanıcı "Yeniden dene"ye bastıysa oturum kendiliğinden açılır).
        viewModelScope.launch {
            sandboxManager.state.collect { st ->
                when (st) {
                    is SandboxManager.InstallState.Failed ->
                        _error.value = "sandbox kurulumu başarısız: ${st.reason}"
                    is SandboxManager.InstallState.Installed -> {
                        _error.value = null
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
        _installed.value = config.isInstalled()
        _error.value = null

        // KAPI (fail-closed): rootfs yoksa uçbirim AÇILMAZ; ilk-açılış
        // kurulumu tetiklenir ve UI ilerlemeyi [installState] üzerinden
        // gösterir. Kurulum bitince init-blok oturumu kendiliğinden açar.
        if (!_installed.value) {
            wantStart = true
            sandboxManager.startInstall()
            return
        }

        viewModelScope.launch {
            // Motor seçimi: pKVM varsa pVM, yoksa PRoot. Hata düşse de
            // uçbirim akışı kesilmez (fallback zaten politika içinde).
            runCatching { virtEngine.ensureStarted() }

            val spec = buildSpec()
            if (spec == null) {
                _error.value = if (!config.isInstalled()) {
                    "sandbox kurulu değil"
                } else {
                    "kabuk yapılandırması eksik (proot ikilisi bulunamadı)"
                }
                return@launch
            }
            val s = PtySession(cols, rows)
            session.value = s
            s.open(spec, cols, rows)
        }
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

    override fun onCleared() {
        session.value?.close()
        session.value = null
        super.onCleared()
    }

    private fun buildSpec(): ShellSpec? {
        if (!config.isInstalled()) return null
        val binds = ArrayList<Pair<String, String>>(1)
        try {
            val socket = displayService.socketFile
            if (socket.exists()) {
                binds.add(socket.absolutePath to displayService.endpoint.guestSocketPath)
            }
        } catch (_: Exception) {
            // Bağlamasız devam (uçbirim çalışır, konuk-GUI çalışmaz).
        }
        return defaultShellSpec(
            config,
            displayService.endpoint.display,
            binds,
            netShell = terminalPrefs.devNetShell.value,
        )
    }
}
