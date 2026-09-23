package com.xfolder.secure.vault.desktop

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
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
 * X-Vault Masaüstü — ana ekran ViewModel'i (VNC tabanlı).
 *
 * [uiState]: kurulum durumu + uygulama ızgarası + VNC ekran durumu + canlı
 * görünüm bayrağı. [events]: tek-seferlik arayüz olayları. Depo bekçisi
 * yaşam-döngüye bağlıdır (`init` → başlat, `onCleared` → durdur).
 *
 * VNC mimarisi: proot içinde `Xvfb :1 + x11vnc/TigerVNC → localhost:5900`,
 * Android tarafı [VncDisplayService] üzerinden bağlanır ve
 * [VncSurfaceView] ile render eder (x11_bridge tamamen kaldırıldı).
 */
@HiltViewModel
class DesktopViewModel @Inject constructor(
    private val repository: DesktopAppRepository,
    private val launcher: ProotGuiLauncher,
    private val vncService: VncDisplayService,
    private val config: SandboxConfig,
) : ViewModel() {

    data class UiState(
        val installed: Boolean = false,
        val loading: Boolean = true,
        val apps: List<DesktopApp> = emptyList(),
        val display: DisplayStatus = DisplayStatus.Stopped,
        val vncStatus: VncStatus = VncStatus.Stopped,
        val liveView: Boolean = false,
        val backendName: String = "",
    )

    sealed interface Event {
        data class AppStarted(val appName: String, val pid: Long) : Event
        data class LaunchFailed(val message: String) : Event
        data class NeedsTerminal(val app: DesktopApp) : Event
    }

    private val liveView = MutableStateFlow(false)

    val uiState: StateFlow<UiState> = combine(
        repository.apps,
        vncService.status,
        liveView,
    ) { apps, vnc, live ->
        // VNC → eski DisplayStatus uyum haritası (ProotGuiLauncher geçişi için)
        val compat: DisplayStatus = when (vnc) {
            is VncStatus.Ready -> DisplayStatus.Ready(
                DisplayEndpoint(
                    display = vnc.endpoint.display,
                    hostSocket = java.io.File(contextCompatFilesDir(), "vnc/${vnc.endpoint.port}"),
                    guestSocketPath = "/tmp/.X11-unix/X${vnc.endpoint.displayNumber()}",
                ),
            )
            is VncStatus.Failed -> DisplayStatus.Failed(
                when (vnc.error) {
                    VncError.VNC_DISABLED, VncError.SANDBOX_MISSING -> DisplayError.BACKEND_UNAVAILABLE
                    VncError.BACKEND_MISSING -> DisplayError.BACKEND_UNAVAILABLE
                    VncError.SPAWN_FAILED -> DisplayError.SPAWN_FAILED
                    VncError.PORT_TIMEOUT -> DisplayError.SOCKET_TIMEOUT
                    VncError.INTERRUPTED -> DisplayError.INTERRUPTED
                },
                vnc.detail,
            )
            is VncStatus.Starting -> DisplayStatus.Starting
            is VncStatus.Stopped -> DisplayStatus.Stopped
        }
        UiState(
            installed = config.isInstalled(),
            loading = false,
            apps = apps,
            display = compat,
            vncStatus = vnc,
            liveView = live,
            backendName = vncService.backendName,
        )
    }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000L), UiState())

    /** filesDir için basit yedek (injected context yok, config üzerinden). */
    private fun contextCompatFilesDir(): java.io.File {
        return try {
            // vncService içindeki context'e erişemiyoruz; config rootfs üzerinden yaklaşık
            // filesDir'i tahmin et: rootfs = filesDir/sandbox/<distro> → filesDir = rootfs.parent.parent
            val root = config.rootfsDir
            var dir: java.io.File? = root.parentFile?.parentFile
            dir ?: root
        } catch (_: Exception) {
            config.rootfsDir
        }
    }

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

    /** VNC ekranını istenirse önden ısıtır (localhost:5900 port beklemesi). */
    fun ensureDisplay() {
        viewModelScope.launch { vncService.ensureReady() }
    }

    /** Izkona tıklama: başlat → başarılıysa canlı görünüme geç. */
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
                            r.detail?.let { "${r.error.message}: $it" }
                                ?: r.error.message,
                        ),
                    )
                }
            }
        }
    }
}
