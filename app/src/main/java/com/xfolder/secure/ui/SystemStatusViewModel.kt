package com.xfolder.secure.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.xfolder.secure.boot.BootDiagnostics
import com.xfolder.secure.boot.BootState
import com.xfolder.secure.vault.virt.HybridVirtualizationEngine
import dagger.hilt.android.lifecycle.HiltViewModel
import javax.inject.Inject
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/**
 * Sistem Durumu ekranı görünüm-modeli.
 *
 * Kaynakları akış (flow) olarak toplar; UI yalnızca [uiState]'i gözler.
 * Tüm işlemler `viewModelScope` içindedir → yapılandırma değişiminde
 * sızıntı olmaz, iş yarıda kalırsa iptal edilir.
 */
@HiltViewModel
class SystemStatusViewModel @Inject constructor(
    private val boot: BootDiagnostics,
    private val virtEngine: HybridVirtualizationEngine,
    private val probe: com.xfolder.secure.vault.virt.VirtProbe,
    private val payloads: com.xfolder.secure.vault.virt.PayloadProvider,
    private val battery: com.xfolder.secure.power.BatteryOptimizationHelper,
) : ViewModel() {

    data class UiState(
        val boot: BootState = BootState(),
        val virt: HybridVirtualizationEngine.State = HybridVirtualizationEngine.State(),
        val payloadAvailable: Boolean = false,
        val battery: com.xfolder.secure.power.BatteryReport? = null,
    )

    private val _uiState = MutableStateFlow(UiState())
    val uiState: StateFlow<UiState> = _uiState.asStateFlow()

    init {
        // Başlangıç görüntüsünü derle (bayat veri gösterme).
        _uiState.value = UiState(
            boot = boot.state.value,
            virt = virtEngine.state.value,
            payloadAvailable = payloads.payload() != null,
            battery = runCatching { battery.report() }.getOrNull(),
        )

        viewModelScope.launch {
            boot.state.collect { s -> _uiState.value = _uiState.value.copy(boot = s) }
        }
        viewModelScope.launch {
            virtEngine.state.collect { s -> _uiState.value = _uiState.value.copy(virt = s) }
        }
    }

    /** Motoru (gerekirse) başlatır ve durumu tazeler. */
    fun refresh() {
        viewModelScope.launch {
            runCatching { virtEngine.ensureStarted() }
            _uiState.value = _uiState.value.copy(
                payloadAvailable = runCatching { payloads.payload() != null }.getOrDefault(false),
                battery = runCatching { battery.report() }.getOrNull(),
            )
        }
    }

    /** Yetenekleri yeniden ölçer ve motoru yeniden seçer. */
    fun rerescanVirt() {
        viewModelScope.launch {
            runCatching { virtEngine.refresh() }
            _uiState.value = _uiState.value.copy(
                payloadAvailable = runCatching { payloads.payload() != null }.getOrDefault(false),
                battery = runCatching { battery.report() }.getOrNull(),
            )
        }
    }

    /** Çökme kaydını dosyadan siler. */
    fun clearCrash() {
        runCatching { boot.clearCrash() }
    }

    /** Cihaz yetenek ölçümü (UI "ayrıntı" isteği). */
    fun capability() = runCatching { probe.capability() }.getOrNull()

    /** "Kısıtlamasız batarya" izin diyaloğu (null → ayar ekranı açılmalı). */
    fun unrestrictedBatteryIntent(): android.content.Intent? =
        runCatching { battery.unrestrictedIntent() }.getOrNull()
}
