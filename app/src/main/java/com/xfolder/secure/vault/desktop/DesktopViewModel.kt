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
 * X-Vault Masaüstü — ana ekran ViewModel'i.
 *
 * [uiState]: kurulum durumu + uygulama ızgarası + ekran durumu + canlı
 * görünüm bayrağı. [events]: tek-seferlik arayüz olayları (snackbar /
 * terminal-yönlendirme). Depo bekçisi yaşam-döngüye bağlıdır
 * (`init` → başlat, `onCleared` → durdur).
 */
@HiltViewModel
class DesktopViewModel @Inject constructor(
    private val repository: DesktopAppRepository,
    private val launcher: ProotGuiLauncher,
    private val displayService: X11DisplayService,
    private val config: SandboxConfig,
) : ViewModel() {

    data class UiState(
        val installed: Boolean = false,
        val loading: Boolean = true,
        val apps: List<DesktopApp> = emptyList(),
        val display: DisplayStatus = DisplayStatus.Stopped,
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
        displayService.status,
        liveView,
    ) { apps, display, live ->
        UiState(
            installed = config.isInstalled(),
            loading = false,
            apps = apps,
            display = display,
            liveView = live,
            backendName = displayService.backendName,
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

    /** Canlı X11 görünümü ↔ ızgara geçişi. */
    fun setLiveView(visible: Boolean) {
        liveView.value = visible
    }

    /** Ekranı istenirse önden ısıtır (soket beklemesi). */
    fun ensureDisplay() {
        viewModelScope.launch { displayService.ensureReady() }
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
