package com.xfolder.secure.vault.desktop

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.xfolder.secure.vault.vnc.Framebuffer
import com.xfolder.secure.vault.vnc.VncSession
import com.xfolder.secure.vault.vnc.VncState
import dagger.hilt.android.lifecycle.HiltViewModel
import javax.inject.Inject
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch

/**
 * X-Vault Masaüstü — ana ekran ViewModel'i.
 *
 * [uiState]: kurulum durumu + uygulama ızgarası + VNC durumu + canlı görünüm
 * bayrağı. [events]: tek-seferlik arayüz olayları. Masaüstü görünümü ROOTLESS
 * VNC'dir (guest Xvnc + APK RFB istemcisi); X11 köprüsü yoktur.
 */
@HiltViewModel
class DesktopViewModel @Inject constructor(
    private val repository: DesktopAppRepository,
    private val launcher: ProotGuiLauncher,
    private val vnc: VncSession,
    private val config: SandboxConfig,
) : ViewModel() {

    data class UiState(
        val installed: Boolean = false,
        val desktopReady: Boolean = false,
        val loading: Boolean = true,
        val apps: List<DesktopApp> = emptyList(),
        val vnc: VncState = VncState.Idle,
        val frameTick: Long = 0L,
        val liveView: Boolean = false,
    )

    sealed interface Event {
        data class AppStarted(val appName: String, val pid: Long) : Event
        data class LaunchFailed(val message: String) : Event
        data class NeedsTerminal(val app: DesktopApp) : Event
        data class DesktopInstallFailed(val message: String) : Event
    }

    private val liveView = MutableStateFlow(false)

    val uiState: StateFlow<UiState> = combine(
        repository.apps,
        vnc.state,
        vnc.frameTick,
        liveView,
    ) { apps, st, tick, live ->
        UiState(
            installed = config.isInstalled(),
            desktopReady = vnc.desktopInstalled(),
            loading = false,
            apps = apps,
            vnc = st,
            frameTick = tick,
            liveView = live,
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000L), UiState())

    private val _events = MutableSharedFlow<Event>(extraBufferCapacity = 8)
    val events: SharedFlow<Event> = _events.asSharedFlow()

    init {
        viewModelScope.launch { repository.refresh() }
        repository.startWatching()
    }

    override fun onCleared() {
        repository.stopWatching()
        super.onCleared()
    }

    /** Izgarayı elle yeniler (bekçi zaten otomatik tarar). */
    fun refresh() {
        viewModelScope.launch { repository.refresh() }
    }

    /** Canlı VNC görünümü ↔ ızgara geçişi. */
    fun setLiveView(visible: Boolean) {
        liveView.value = visible
    }

    /** Masaüstünü açar: Xvnc'yi başlatır ve RFB'ye bağlanır. */
    fun ensureDisplay() {
        viewModelScope.launch { vnc.connect() }
    }

    /** Açık kullanıcı eylemi: masaüstü paketlerini kurar (ağ gerekir). */
    fun installDesktop() {
        viewModelScope.launch {
            vnc.installDesktop().onFailure {
                _events.emit(Event.DesktopInstallFailed(it.message ?: "bilinmeyen hata"))
            }
        }
    }

    /** Uzak fare olayı (RFB koordinatı). */
    fun pointer(buttonMask: Int, x: Int, y: Int) {
        vnc.pointer(buttonMask, x, y)
    }

    /** Uzak tuş olayı (X11 keysym). */
    fun key(down: Boolean, keysym: Int) {
        vnc.key(down, keysym)
    }

    /** Geçerli çerçeve (görünüm çizimi için). */
    fun currentFrame(): Framebuffer? = vnc.currentFrame()

    /** Izgara tıklaması: başlat → başarılıysa canlı görünüme geç. */
    fun launch(app: DesktopApp) {
        viewModelScope.launch {
            when (val r = launcher.launch(app)) {
                is LaunchResult.Started -> {
                    _events.emit(Event.AppStarted(r.appName, r.pid))
                    liveView.value = true
                }
                is LaunchResult.NeedsTerminal -> {
                    _events.emit(Event.NeedsTerminal(r.app))
                }
                is LaunchResult.Failed -> {
                    _events.emit(
                        Event.LaunchFailed(
                            r.detail?.let { "${r.error.message}: $it" } ?: r.error.message,
                        ),
                    )
                }
            }
        }
    }
}
