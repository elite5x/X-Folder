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
    private val otaManager: com.xfolder.secure.vault.ota.OtaManager,
    private val sandboxManager: com.xfolder.secure.vault.virt.SandboxManager,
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

    // ── OTA GÜNCELLEMELERİ (profesyonel hattın UI bağlantısı) ───────

    data class OtaUi(
        val busy: Boolean = false,
        val message: String? = null,
        val isError: Boolean = false,
    )

    private val _ota = MutableStateFlow(OtaUi())
    val ota: StateFlow<OtaUi> = _ota.asStateFlow()

    /** "Güncellemeleri Denetle": yalnız zarf indirilir + sürüm raporlanır. */
    fun checkOta(manifestUrl: String, payloadUrl: String) {
        if (_ota.value.busy) return
        if (manifestUrl.isBlank() || payloadUrl.isBlank()) {
            _ota.value = OtaUi(message = "zarf ve yük URL'si gerekli", isError = true)
            return
        }
        _ota.value = OtaUi(busy = true)
        viewModelScope.launch {
            _ota.value = try {
                when (val r = otaManager.check(
                    com.xfolder.secure.vault.ota.OtaManager.UpdateSpec(
                        manifestUrl = manifestUrl.trim(),
                        payloadUrl = payloadUrl.trim(),
                    ),
                )) {
                    is com.xfolder.secure.vault.ota.OtaManager.CheckResult.UpToDate ->
                        OtaUi(message = "Güncelsiniz (kurulu=${r.currentVersion}, " +
                            "zarf=${r.info.packageVersion})")
                    is com.xfolder.secure.vault.ota.OtaManager.CheckResult.Available ->
                        OtaUi(message = "GÜNCELLEME VAR: v${r.info.packageVersion} " +
                            "(hedef=${r.info.target}, boyut=${r.info.payloadSize} B) — " +
                            "yüklemek için 'Uygula' düğmesine basın")
                }
            } catch (t: Throwable) {
                OtaUi(message = "denetim başarısız: ${t.message ?: t.javaClass.simpleName}", isError = true)
            }
        }
    }

    /** Tam OTA akışı: indir → doğrula → seal'li RAM → atomik uygula → sürüm commit. */
    fun applyOta(manifestUrl: String, payloadUrl: String) {
        if (_ota.value.busy) return
        if (manifestUrl.isBlank() || payloadUrl.isBlank()) {
            _ota.value = OtaUi(message = "zarf ve yük URL'si gerekli", isError = true)
            return
        }
        _ota.value = OtaUi(busy = true, message = "indiriliyor ve doğrulanıyor…")
        viewModelScope.launch {
            _ota.value = try {
                when (val r = otaManager.update(
                    com.xfolder.secure.vault.ota.OtaManager.UpdateSpec(
                        manifestUrl = manifestUrl.trim(),
                        payloadUrl = payloadUrl.trim(),
                    ),
                )) {
                    is com.xfolder.secure.vault.ota.OtaManager.Result.Applied ->
                        OtaUi(
                            message = "Uygulandı: ${r.info.target} v${r.info.packageVersion} " +
                                "(${r.info.payloadSize} B) → ${r.activeFile.absolutePath}",
                        )
                    is com.xfolder.secure.vault.ota.OtaManager.Result.AlreadyCurrent ->
                        OtaUi(message = "Zaten güncel: v${r.currentVersion} (zarf=${r.info.packageVersion})")
                }
            } catch (t: Throwable) {
                OtaUi(
                    message = "uygulama başarısız: ${t.message ?: t.javaClass.simpleName}",
                    isError = true,
                )
            }
        }
    }

    /** Kalıcı son-kullanılan OTA URL'leri (UI ilk-değerleri). */
    fun loadOtaUrls(): Pair<String, String> =
        terminalPrefs.otaManifestUrl() to terminalPrefs.otaPayloadUrl()

    fun saveOtaUrls(manifest: String, payload: String) =
        terminalPrefs.saveOtaUrls(manifest.trim(), payload.trim())

    // ── DAĞITIM MERKEZİ (OTA'dan bağımsız; PRoot rootfs) ────────────

    val sandboxInstall: StateFlow<com.xfolder.secure.vault.virt.SandboxManager.InstallState> =
        sandboxManager.state

    data class DistroUi(val busy: Boolean = false, val message: String? = null)

    private val _distro = MutableStateFlow(DistroUi())
    val distro: StateFlow<DistroUi> = _distro.asStateFlow()

    /** Kalıcı son dağıtım girişleri (UI ilk-değerleri). */
    fun loadDistro(): Triple<String, String, String> =
        Triple(terminalPrefs.distroLabel(), terminalPrefs.distroUrl(), terminalPrefs.distroSha())

    fun saveDistro(label: String, url: String, sha: String) =
        terminalPrefs.saveDistro(label.trim(), url.trim(), sha.trim())

    /** Dağıtım kısayolu (etiket + URL + opsiyonel pin + not). */
    data class DistroPreset(
        val label: String,
        val url: String,
        val sha256: String? = null,
        val note: String = "",
    )

    /** Resmî rootfs kısayolları (arm64/armhf ABI-duyarlı; pin önerilir). */
    fun distroPresets(): List<DistroPreset> {
        val armhf = android.os.Build.SUPPORTED_ABIS.firstOrNull() == "armeabi-v7a"
        val ub = if (armhf) "armhf" else "arm64"
        val kali = if (armhf) "armhf" else "arm64"
        val archArm = if (armhf) "armv7" else "aarch64"
        // Alpine için aarch64/armv7 seçimi — latest-stable 3.24.2 (edge dizini sürüm dosyası içermez)
        val alpineArch = if (armhf) "armv7" else "aarch64"
        // Debian için termux proot-distro v4.17.3 — son kapsamlı rootfs (v5.x varlık içermez)
        val debianArchSuffix = if (armhf) "arm" else "aarch64"
        return listOf(
            DistroPreset(
                label = "Ubuntu 24.04",
                url = "https://cdimage.ubuntu.com/ubuntu-base/releases/24.04/release/" +
                    "ubuntu-base-24.04.3-base-$ub.tar.gz",
                note = "resmî ubuntu-base; SHA256SUMS aynı dizinde",
            ),
            DistroPreset(
                label = "Debian stable",
                url = "https://github.com/termux/proot-distro/releases/download/v4.17.3/" +
                    "debian-bookworm-$debianArchSuffix-pd-v4.17.3.tar.xz",
                note = "resmî termux/proot-distro v4.17.3 bookworm (.tar.xz, XZ destekli) — " +
                    "latest varlık içermez, bu sürüm güncel stabil",
            ),
            DistroPreset(
                label = "Arch ARM",
                url = "https://os.archlinuxarm.org/os/ArchLinuxARM-$archArm-latest.tar.gz",
                note = "resmî Arch Linux ARM 'latest' (pin değişken)",
            ),
            DistroPreset(
                label = "Kali Linux ARM64",
                url = "https://kali.download/nethunter-images/current/rootfs/" +
                    "kali-nethunter-rootfs-minimal-$kali.tar.xz",
                note = "resmî kali.download minimal rootfs (.tar.xz destekli); SHA256SUMS aynı dizinde",
            ),
            DistroPreset(
                label = "Alpine Linux (edge)",
                url = "https://dl-cdn.alpinelinux.org/alpine/latest-stable/releases/$alpineArch/" +
                    "alpine-minirootfs-3.24.2-$alpineArch.tar.gz",
                note = "resmî Alpine latest-stable 3.24.2 minirootfs (aarch64/armv7); " +
                    "edge dizini tarihli dosya içerir, bu sabit sürüm doğrulanmış",
            ),
            DistroPreset(
                label = "Fedora ARM64",
                url = "https://download.fedoraproject.org/pub/fedora/linux/releases/42/Container/" +
                    "aarch64/images/Fedora-WSL-Base-42-1.1.aarch64.tar.xz",
                note = "resmî Fedora WSL Base 42 (aarch64 tar.xz, XZ destekli); " +
                    "Container-Base OCI yerine düz WSL rootfs — PRoot için doğru",
            ),
        )
    }

    fun installDistro(label: String, url: String, sha256Hex: String) {
        if (_distro.value.busy) return
        if (label.isBlank() || url.isBlank()) {
            _distro.value = DistroUi(message = "ad ve URL gerekli")
            return
        }
        // Buton tıklanınca: URL'den tar.gz indir (ProgressBar göster) → sha256 doğrula → sandbox/<ad> altına çıkart
        _distro.value = DistroUi(busy = true, message = "indiriliyor…")
        viewModelScope.launch {
            val r = sandboxManager.installCustomDistro(
                label = label.trim(),
                url = url.trim(),
                sha256Hex = sha256Hex.trim().takeIf { it.isNotEmpty() },
                localTar = null,
            )
            _distro.value = DistroUi(
                busy = false,
                message = if (r.isSuccess) "Kurulum tamamlandı: ${label.trim()} (sandbox/${label.trim()}) — Terminal'i açın"
                else {
                    val ex = r.exceptionOrNull()
                    val detail = ex?.message?.takeIf { it.isNotBlank() } ?: ex?.javaClass?.simpleName ?: "bilinmeyen hata"
                    android.util.Log.e("SandboxManager", "Kurulum hatası", ex)
                    "kurulum başarısız: $detail"
                },
            )
        }
    }

    /** Picker/kopyalama hataları için kullanıcı-görünür mesaj. */
    fun distroError(msg: String) {
        _distro.value = DistroUi(busy = false, message = msg)
    }

    /** Andronix tarzı: cihazdan seçilen rootfs tar.gz'i kurar. */
    fun installDistroFromLocal(label: String, tar: java.io.File) {
        if (_distro.value.busy) return
        _distro.value = DistroUi(busy = true, message = "yerel tar kuruluyor…")
        viewModelScope.launch {
            val r = sandboxManager.installCustomDistro(
                label = label.trim().ifBlank { "yerel-dagitim" },
                url = null,
                sha256Hex = null,
                localTar = tar,
            )
            _distro.value = DistroUi(
                busy = false,
                message = if (r.isSuccess) "Kurulum tamamlandı: ${label.trim().ifBlank { "yerel-dagitim" }} — Terminal'i açın"
                else {
                    val ex = r.exceptionOrNull()
                    val detail = ex?.message?.takeIf { it.isNotBlank() } ?: ex?.javaClass?.simpleName ?: "bilinmeyen hata"
                    android.util.Log.e("SandboxManager", "Kurulum hatası", ex)
                    "kurulum başarısız: $detail"
                },
            )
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
