package com.xfolder.secure.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.xfolder.secure.boot.BootDiagnostics
import com.xfolder.secure.boot.BootState
import com.xfolder.secure.vault.virt.HybridVirtualizationEngine
import com.xfolder.secure.vault.terminal.TerminalPrefs
import com.xfolder.secure.vault.file.BrowserLocation
import com.xfolder.secure.vault.file.VaultFileRepository
import com.xfolder.secure.vault.crypto.PassphraseKdf
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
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
    private val vaultRepo: VaultFileRepository,
    private val terminalPrefs: TerminalPrefs,
) : ViewModel() {

    data class UiState(
        val boot: BootState = BootState(),
        val virt: HybridVirtualizationEngine.State = HybridVirtualizationEngine.State(),
        val payloadAvailable: Boolean = false,
        val battery: com.xfolder.secure.power.BatteryReport? = null,
    )

    private val _uiState = MutableStateFlow(UiState())
    val uiState: StateFlow<UiState> = _uiState.asStateFlow()

    // ── Geliştirici kabuğu (ağ) opt-in'i ────────────────────────────

    private val _devNetShell = MutableStateFlow(false)
    val devNetShell: StateFlow<Boolean> = _devNetShell.asStateFlow()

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
        viewModelScope.launch {
            terminalPrefs.devNetShell.collect { _devNetShell.value = it }
        }
    }


    /** Ağlı geliştirici kabuğu — yalnız YENİ oturumlara düşer. */
    fun setDevNetShell(enabled: Boolean) {
        terminalPrefs.setDevNetShell(enabled)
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

    // ── KURTARMA ZARFI (Crypt14) UI bağlantısı ──────────────────────

    /** Tek kasa girdisinin kurtarma satırı. */
    data class RecoveryEntryUi(val name: String, val hasEnvelope: Boolean)

    data class RecoveryState(
        val entries: List<RecoveryEntryUi> = emptyList(),
        val busy: Boolean = false,
        val message: String? = null,
        val isError: Boolean = false,
    )

    private val _recovery = MutableStateFlow(RecoveryState())
    val recovery: StateFlow<RecoveryState> = _recovery.asStateFlow()

    /** Kasa girdilerini + zarf durumlarını yükler (IO). */
    fun refreshRecovery() {
        viewModelScope.launch {
            val entries = runCatching {
                vaultRepo.list(BrowserLocation.Vault)
            }.getOrDefault(emptyList())
            _recovery.value = _recovery.value.copy(
                entries = entries.map {
                    RecoveryEntryUi(it.name, vaultRepo.hasRecoveryEnvelope(it))
                },
            )
        }
    }

    private fun setBusy(b: Boolean) {
        _recovery.value = _recovery.value.copy(busy = b)
    }

    private fun msg(text: String, isError: Boolean = false) {
        _recovery.value = _recovery.value.copy(message = text, isError = isError)
    }

    /** Kurtarma zarfı oluşturur (parola → DEK ikinci sarma; parola YAZILMAZ). */
    fun enableRecovery(name: String, passphrase: CharArray, confirm: CharArray) {
        val err = RecoveryPolicy.validate(passphrase, confirm)
        if (err != null) {
            msg(err, isError = true)
            return
        }
        viewModelScope.launch {
            setBusy(true)
            try {
                val entry = findEntry(name) ?: return@launch msg("Girdi bulunamadı: $name", true)
                vaultRepo.enableRecoveryPassphrase(entry, passphrase)
                msg("Kurtarma zarfı oluşturuldu: $name")
                refreshRecovery()
            } catch (t: Throwable) {
                msg("Kurtarma zarfı kurulamadı: ${t.message ?: t.javaClass.simpleName}", true)
            } finally {
                PassphraseKdf.zero(passphrase)
                PassphraseKdf.zero(confirm)
                setBusy(false)
            }
        }
    }

    /** Zarfı parolayla açıp DEK'i Keystore sürümüyle sabit-zamanlı karşılaştırır. */
    fun verifyRecovery(name: String, passphrase: CharArray) {
        viewModelScope.launch {
            setBusy(true)
            try {
                val entry = findEntry(name) ?: return@launch msg("Girdi bulunamadı: $name", true)
                val ok = vaultRepo.verifyRecoveryPassphrase(entry, passphrase)
                if (ok) msg("Parola DOĞRULANDI — kurtarma yolu çalışıyor ($name)")
                else msg("Parola yanlış veya zarf bozuk ($name)", isError = true)
            } catch (t: Throwable) {
                msg("Doğrulama hatası: ${t.message ?: t.javaClass.simpleName}", true)
            } finally {
                PassphraseKdf.zero(passphrase)
                setBusy(false)
            }
        }
    }

    /** Keystore kaybında: parola → DEK → GÜNCEL Keystore ile yeniden sarma. */
    fun restoreRecovery(name: String, passphrase: CharArray) {
        viewModelScope.launch {
            setBusy(true)
            try {
                val entry = findEntry(name) ?: return@launch msg("Girdi bulunamadı: $name", true)
                vaultRepo.restoreWithRecoveryPassphrase(entry, passphrase)
                msg("Geri yükleme TAMAM — anahtar yeni Keystore'a sarıldı ($name)")
                refreshRecovery()
            } catch (t: Throwable) {
                msg("Geri yükleme başarısız: ${t.message ?: t.javaClass.simpleName}", true)
            } finally {
                PassphraseKdf.zero(passphrase)
                setBusy(false)
            }
        }
    }

    /** Kurtarma zarfını kaldırır (parola-yolu kapanır; kasa verisi etkilenmez). */
    fun disableRecovery(name: String) {
        viewModelScope.launch {
            setBusy(true)
            try {
                val entry = findEntry(name) ?: return@launch msg("Girdi bulunamadı: $name", true)
                val removed = vaultRepo.disableRecoveryPassphrase(entry)
                if (removed) msg("Kurtarma zarfı kaldırıldı ($name)")
                else msg("Zarf bulunamadı ($name)", true)
                refreshRecovery()
            } finally {
                setBusy(false)
            }
        }
    }

    private suspend fun findEntry(name: String): com.xfolder.secure.vault.file.VaultEntry? =
        withContext(Dispatchers.IO) {
            runCatching {
                vaultRepo.list(BrowserLocation.Vault).firstOrNull { it.name == name }
            }.getOrNull()
        }
}
